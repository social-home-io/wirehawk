// wirehawk core: HTTP/2 server session on nghttp2.
//
// Design notes
//  * Everything runs on the connection's IoThread; no locking.
//  * Input: one read buffer fed to nghttp2_session_mem_recv2().
//  * Output: nghttp2_session_mem_send2() drained into one OutBatch (frame
//    bytes copied, DATA payloads referenced zero-copy through
//    NGHTTP2_DATA_FLAG_NO_COPY) and written with a single gathered write. A
//    new batch is only produced after the previous write completed.
//  * No application callback ever runs inside an nghttp2 callback: such work
//    is queued in `pending` and executed after nghttp2 returned.
//  * Request bodies use manual flow control: bytes are returned to the peer
//    (nghttp2_session_consume) only while the per-stream buffer is below
//    body_high_water, i.e. as fast as the application consumes them.
#include "http2/server_session.hpp"

#include <nghttp2/nghttp2.h>

#include <algorithm>
#include <charconv>
#include <cstring>
#include <unordered_map>

#include "http2/h2_util.hpp"
#include "net/deadline.hpp"
#include "websocket/websocket.hpp"

namespace wh {

namespace {
constexpr size_t kReadBuf = 64 * 1024;
constexpr size_t kBatchCap = 512 * 1024;  // bytes per gathered write

Error closed_error(const char* why = "stream closed") { return Error::make(ErrorKind::closed, why); }

double since(Clock::time_point t, Clock::time_point now) {
  return std::chrono::duration<double>(now - t).count();
}
}  // namespace

class H2Exchange;
using Impl = H2ServerSession::Impl;

// ----------------------------------------------------------------- stream
struct SStream {
  int32_t id = 0;
  std::shared_ptr<H2Exchange> ex;

  // request head
  size_t hdr_bytes = 0;
  size_t hdr_count = 0;
  int reject = 0;  // status for a session-generated error response
  const char* reject_msg = nullptr;
  std::string cookie;
  bool headers_done = false;
  bool dispatched = false;
  bool dispatch_queued = false;
  bool inline_body = false;
  bool tunnel = false;  // extended CONNECT
  bool discard = false; // drop further request data

  // request body
  bool in_eof = false;
  uint64_t received = 0;
  size_t unconsumed = 0;

  // response
  bool resp_started = false;
  bool end_sent = false;
  bool deferred = false;
  bool head_only = false;
  bool out_eof = false;
  h2::OutQueue out;
  Headers trailers;
  h2::DoneFn head_done, finish_done;

  Clock::time_point begin_at, last_in, last_out;
};

// --------------------------------------------------------------- exchange
class H2Exchange final : public Exchange {
 public:
  H2Exchange(IoThread& io, std::shared_ptr<H2ServerSession> owner, Impl* impl, int32_t id)
      : Exchange(io), owner_(std::move(owner)), impl_(impl), id_(id) {}

  void respond(int status, Headers headers, Payload body, DoneCb done) override;
  void start_response(int status, Headers headers, DoneCb done) override;
  void write(Payload chunk, DoneCb done) override;
  void finish(Headers trailers, DoneCb done) override;
  void read_body(ChunkCb cb) override;
  void abort() override;
  void accept_websocket(Headers headers, WsOptions opts, WsCb cb) override;
  const char* http_version() const noexcept override { return "2"; }

  // ---- session side (I/O thread)
  void detach() {
    owner_.reset();
    impl_ = nullptr;
  }
  bool attached() const noexcept { return impl_ != nullptr; }
  void pump();  // deliver buffered body to a waiting reader

  std::deque<Payload> chunks;
  std::string acc;  // DATA bytes not yet sealed into a chunk (coalesces tiny frames)
  void seal() {
    if (acc.empty()) return;
    chunks.push_back(Payload::from_string(std::move(acc)));
    acc = std::string();
  }
  size_t queued = 0;
  bool eof = false;
  Error body_error;
  ChunkCb waiter;
  Clock::time_point wait_since;
  // tunnel (extended CONNECT) reader
  asio::mutable_buffer tunnel_buf;
  IoCallback tunnel_cb;

  std::shared_ptr<H2ServerSession> owner_;
  Impl* impl_;
  int32_t id_;
};

// ------------------------------------------------------------ tunnel stream
// ByteStream over one HTTP/2 stream (RFC 8441), used for WebSocket.
class H2Tunnel final : public ByteStream {
 public:
  H2Tunnel(std::shared_ptr<H2Exchange> ex) : ex_(std::move(ex)) {}
  void read_some(asio::mutable_buffer buf, IoCallback cb) override;
  void write(const std::vector<asio::const_buffer>& bufs, IoCallback cb) override;
  void close() override;
  void shutdown(std::function<void()> done) override;
  bool is_open() override;
  IoThread& io() noexcept override { return ex_->io(); }

 private:
  std::shared_ptr<H2Exchange> ex_;
};

// -------------------------------------------------------------------- Impl
struct H2ServerSession::Impl {
  Impl(H2ServerSession* o, std::shared_ptr<ServerCore> c, std::shared_ptr<Transport> tr,
       std::shared_ptr<const TlsInfo> ti)
      : owner(o), core(std::move(c)), t(std::move(tr)), tls(std::move(ti)), cfg(core->config),
        timer(t->io()), rbuf(std::make_unique<uint8_t[]>(kReadBuf)) {}
  ~Impl() {
    if (ng) nghttp2_session_del(ng);
  }

  H2ServerSession* owner;
  std::shared_ptr<ServerCore> core;
  std::shared_ptr<Transport> t;
  std::shared_ptr<const TlsInfo> tls;
  const ServerConfig& cfg;
  nghttp2_session* ng = nullptr;
  Deadline timer;
  std::unique_ptr<uint8_t[]> rbuf;
  std::string peer_addr, local_addr;
  uint16_t peer_port = 0;

  std::unordered_map<int32_t, std::unique_ptr<SStream>> streams;
  std::vector<std::function<void()>> pending;
  bool running_pending = false;

  h2::OutBatch batch;
  bool reading = false, writing = false, in_ng = false, dirty = false;
  bool closed = false, removed = false, shutting = false, terminating = false;
  bool tick_armed = false;
  Clock::time_point write_started;
  Clock::time_point rst_window{};
  uint32_t rst_count = 0;

  std::shared_ptr<H2ServerSession> self() { return owner->shared_from_this(); }
  SStream* find(int32_t id) {
    auto it = streams.find(id);
    return it == streams.end() ? nullptr : it->second.get();
  }
  void defer(std::function<void()> fn) { pending.push_back(std::move(fn)); }

  // ---- lifecycle
  void start(std::string initial);
  void do_read();
  void on_read(const asio::error_code& ec, size_t n);
  void feed(const uint8_t* data, size_t n);
  void flush();
  void on_written(const asio::error_code& ec);
  void run_pending();
  void maybe_finish();
  void close_now(Error why);
  void close_graceful();
  void finish_streams(Error why);
  void graceful_shutdown();
  void remove_once() {
    if (removed) return;
    removed = true;
    core->remove(owner->id);
  }
  void update_timer();
  void on_timer();
  void terminate(uint32_t code) {
    if (!ng || closed) return;
    nghttp2_session_terminate_session(ng, code);
    terminating = true;
  }

  // ---- stream events
  void on_begin_request(int32_t id);
  int on_header(SStream* s, const nghttp2_frame* frame, std::string_view name, std::string_view value);
  void on_request_headers(SStream* s, bool end_stream);
  void on_data(SStream* s, int32_t id, const uint8_t* data, size_t len);
  void on_end_stream(SStream* s);
  void on_stream_close(int32_t id, uint32_t code);
  void on_rst_received();
  void schedule_dispatch(SStream* s);
  void dispatch(int32_t id);
  void settle(SStream* s);
  void direct_response(SStream* s, int status, const char* msg);
  void reset_stream(int32_t id, uint32_t code);
  void stream_timeout(SStream* s, const char* why);

  // ---- application API (I/O thread, never inside nghttp2)
  bool build_head(SStream* s, int status, const Headers& headers, int64_t content_length,
                  bool keep_user_cl, h2::NvList& nv);
  void respond(int32_t id, int status, Headers headers, Payload body, h2::DoneFn done);
  void start_response(int32_t id, int status, Headers headers, h2::DoneFn done);
  void write(int32_t id, Payload chunk, h2::DoneFn done);
  void finish(int32_t id, Headers trailers, h2::DoneFn done);
  void body_taken(int32_t id);
  void accept_websocket(const std::shared_ptr<H2Exchange>& ex, Headers headers, WsOptions opts,
                        Exchange::WsCb cb);
  void resume(SStream* s) {
    if (s->deferred) {
      s->deferred = false;
      nghttp2_session_resume_data(ng, s->id);
    }
    flush();
  }
  int submit(SStream* s, int status, h2::NvList& nv, bool with_body);

  // ---- nghttp2 glue
  static nghttp2_session_callbacks* callbacks();
  static nghttp2_ssize read_cb(nghttp2_session*, int32_t id, uint8_t*, size_t length, uint32_t* flags,
                               nghttp2_data_source*, void* ud);
};

// ============================================================ nghttp2 glue
namespace {
Impl* I(void* ud) { return static_cast<Impl*>(ud); }

int cb_begin_headers(nghttp2_session*, const nghttp2_frame* f, void* ud) {
  if (f->hd.type == NGHTTP2_HEADERS && f->headers.cat == NGHTTP2_HCAT_REQUEST)
    I(ud)->on_begin_request(f->hd.stream_id);
  return 0;
}

int cb_header(nghttp2_session*, const nghttp2_frame* f, const uint8_t* name, size_t namelen,
              const uint8_t* value, size_t valuelen, uint8_t, void* ud) {
  if (f->hd.type != NGHTTP2_HEADERS) return 0;
  auto* impl = I(ud);
  SStream* s = impl->find(f->hd.stream_id);
  if (!s) return 0;
  return impl->on_header(s, f, {reinterpret_cast<const char*>(name), namelen},
                         {reinterpret_cast<const char*>(value), valuelen});
}

int cb_frame_recv(nghttp2_session*, const nghttp2_frame* f, void* ud) {
  auto* impl = I(ud);
  switch (f->hd.type) {
    case NGHTTP2_HEADERS: {
      SStream* s = impl->find(f->hd.stream_id);
      if (!s) break;
      bool end = (f->hd.flags & NGHTTP2_FLAG_END_STREAM) != 0;
      if (f->headers.cat == NGHTTP2_HCAT_REQUEST)
        impl->on_request_headers(s, end);
      else if (end)
        impl->on_end_stream(s);  // request trailers
      break;
    }
    case NGHTTP2_DATA:
      if (f->hd.flags & NGHTTP2_FLAG_END_STREAM)
        if (SStream* s = impl->find(f->hd.stream_id)) impl->on_end_stream(s);
      break;
    case NGHTTP2_RST_STREAM:
      impl->on_rst_received();
      break;
    default:
      break;
  }
  return 0;
}

int cb_data_chunk(nghttp2_session* ng, uint8_t, int32_t id, const uint8_t* data, size_t len, void* ud) {
  auto* impl = I(ud);
  SStream* s = impl->find(id);
  if (!s) {
    nghttp2_session_consume(ng, id, len);
    return 0;
  }
  impl->on_data(s, id, data, len);
  return 0;
}

int cb_stream_close(nghttp2_session*, int32_t id, uint32_t code, void* ud) {
  I(ud)->on_stream_close(id, code);
  return 0;
}

int cb_frame_send(nghttp2_session*, const nghttp2_frame* f, void* ud) {
  auto* impl = I(ud);
  if (f->hd.type != NGHTTP2_HEADERS && f->hd.type != NGHTTP2_DATA) return 0;
  SStream* s = impl->find(f->hd.stream_id);
  if (!s) return 0;
  if (f->hd.type == NGHTTP2_HEADERS && s->head_done) impl->batch.add_done(std::move(s->head_done));
  if (f->hd.type == NGHTTP2_DATA) s->last_out = Clock::now();
  if (f->hd.flags & NGHTTP2_FLAG_END_STREAM) {
    s->end_sent = true;
    if (s->finish_done) impl->batch.add_done(std::move(s->finish_done));
    if (!s->in_eof) {
      // Response complete before the request body: stop the upload.
      s->discard = true;
      int32_t id = s->id;
      impl->defer([impl, id] { impl->reset_stream(id, NGHTTP2_NO_ERROR); });
    }
  }
  return 0;
}

int cb_send_data(nghttp2_session*, nghttp2_frame* f, const uint8_t* framehd, size_t length,
                 nghttp2_data_source*, void* ud) {
  auto* impl = I(ud);
  SStream* s = impl->find(f->hd.stream_id);
  if (!s || s->out.bytes < length) return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
  impl->batch.append(framehd, 9);
  size_t padlen = f->data.padlen;
  if (padlen > 0) {
    uint8_t b = static_cast<uint8_t>(padlen - 1);
    impl->batch.append(&b, 1);
  }
  s->out.emit(length, impl->batch);
  if (padlen > 1) {
    static const uint8_t zeros[256] = {};
    impl->batch.append(zeros, padlen - 1);
  }
  return 0;
}
}  // namespace

nghttp2_session_callbacks* Impl::callbacks() {
  static nghttp2_session_callbacks* cbs = [] {
    nghttp2_session_callbacks* c = nullptr;
    nghttp2_session_callbacks_new(&c);
    nghttp2_session_callbacks_set_on_begin_headers_callback(c, cb_begin_headers);
    nghttp2_session_callbacks_set_on_header_callback(c, cb_header);
    nghttp2_session_callbacks_set_on_frame_recv_callback(c, cb_frame_recv);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(c, cb_data_chunk);
    nghttp2_session_callbacks_set_on_stream_close_callback(c, cb_stream_close);
    nghttp2_session_callbacks_set_on_frame_send_callback(c, cb_frame_send);
    nghttp2_session_callbacks_set_send_data_callback(c, cb_send_data);
    return c;
  }();
  return cbs;
}

nghttp2_ssize Impl::read_cb(nghttp2_session* ng, int32_t id, uint8_t*, size_t length, uint32_t* flags,
                            nghttp2_data_source*, void* ud) {
  auto* impl = I(ud);
  SStream* s = impl->find(id);
  if (!s) return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
  size_t n = std::min(length, s->out.bytes);
  if (n == 0 && !s->out_eof) {
    s->deferred = true;
    return NGHTTP2_ERR_DEFERRED;
  }
  if (n > 0) *flags |= NGHTTP2_DATA_FLAG_NO_COPY;
  if (s->out_eof && n == s->out.bytes) {
    *flags |= NGHTTP2_DATA_FLAG_EOF;
    if (!s->trailers.empty()) {
      h2::NvList nv;
      for (auto& [k, v] : s->trailers) {
        std::string name = k;
        if (!h2::normalize_field(name, v) || h2::is_connection_specific(name)) continue;
        nv.add(std::move(name), v);
      }
      s->trailers.clear();
      if (nv.size() && nghttp2_submit_trailer(ng, id, nv.data(), nv.size()) == 0)
        *flags |= NGHTTP2_DATA_FLAG_NO_END_STREAM;
    }
  }
  return static_cast<nghttp2_ssize>(n);
}

// =============================================================== lifecycle
void Impl::start(std::string initial) {
  peer_addr = t->remote_address();
  peer_port = t->remote_port();
  local_addr = t->local_address();
  const auto& h2c = cfg.http2;

  nghttp2_option* opt = nullptr;
  nghttp2_option_new(&opt);
  nghttp2_option_set_no_auto_window_update(opt, 1);
  nghttp2_option_set_no_closed_streams(opt, 1);
  nghttp2_option_set_max_continuations(opt, 8);
  nghttp2_option_set_max_outbound_ack(opt, 1000);
  nghttp2_option_set_max_settings(opt, 32);
  nghttp2_option_set_max_deflate_dynamic_table_size(opt, 4096);
  uint64_t rst = std::max<uint32_t>(h2c.max_rst_per_second, 1);
  nghttp2_option_set_stream_reset_rate_limit(opt, rst, rst);
  nghttp2_option_set_max_outbound_queue_size(opt, 10000);
  int rv = nghttp2_session_server_new2(&ng, callbacks(), this, opt);
  nghttp2_option_del(opt);
  if (rv != 0) {
    close_now(Error::make(ErrorKind::internal, "nghttp2_session_server_new2 failed"));
    return;
  }

  std::vector<nghttp2_settings_entry> iv;
  iv.push_back({NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, h2c.max_concurrent_streams});
  iv.push_back({NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE,
                std::min<uint32_t>(h2c.initial_window_size, NGHTTP2_MAX_WINDOW_SIZE)});
  iv.push_back({NGHTTP2_SETTINGS_MAX_FRAME_SIZE,
                std::clamp<uint32_t>(h2c.max_frame_size, 16384u, 16777215u)});
  iv.push_back({NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE, h2c.max_header_list_size});
  iv.push_back({NGHTTP2_SETTINGS_ENABLE_PUSH, 0});
  if (h2c.enable_connect_protocol) iv.push_back({NGHTTP2_SETTINGS_ENABLE_CONNECT_PROTOCOL, 1});
  nghttp2_submit_settings(ng, NGHTTP2_FLAG_NONE, iv.data(), iv.size());
  if (h2c.connection_window_size > NGHTTP2_INITIAL_CONNECTION_WINDOW_SIZE)
    nghttp2_session_set_local_window_size(ng, NGHTTP2_FLAG_NONE, 0,
                                          std::min<uint32_t>(h2c.connection_window_size, NGHTTP2_MAX_WINDOW_SIZE));

  std::weak_ptr<H2ServerSession> weak = self();
  timer.on_expire([weak] {
    if (auto s = weak.lock()) s->impl_->on_timer();
  });
  update_timer();
  if (!initial.empty())
    feed(reinterpret_cast<const uint8_t*>(initial.data()), initial.size());
  else
    flush();
  if (!closed && !terminating) do_read();
}

void Impl::do_read() {
  if (reading || closed || terminating) return;
  reading = true;
  auto keep = self();
  t->read_some(asio::buffer(rbuf.get(), kReadBuf),
               [this, keep](const asio::error_code& ec, size_t n) { on_read(ec, n); });
}

void Impl::on_read(const asio::error_code& ec, size_t n) {
  reading = false;
  if (closed) return;
  if (ec) {
    close_now(closed_error("connection closed by peer"));
    return;
  }
  feed(rbuf.get(), n);
  if (!closed) do_read();
}

void Impl::feed(const uint8_t* data, size_t n) {
  in_ng = true;
  nghttp2_ssize rv = nghttp2_session_mem_recv2(ng, data, n);
  in_ng = false;
  if (rv < 0) {
    // Protocol violation (bad preface, flood, ...): nghttp2 queued a GOAWAY
    // where possible. Flush it and close.
    terminate(NGHTTP2_PROTOCOL_ERROR);
    terminating = true;
  }
  run_pending();
  flush();
  maybe_finish();
}

void Impl::flush() {
  if (closed || !ng) return;
  if (writing || in_ng) {
    dirty = true;
    return;
  }
  dirty = false;
  in_ng = true;
  for (;;) {
    if (batch.bytes() >= kBatchCap) {
      dirty = true;
      break;
    }
    const uint8_t* p = nullptr;
    nghttp2_ssize n = nghttp2_session_mem_send2(ng, &p);
    if (n < 0) {
      in_ng = false;
      close_now(Error::make(ErrorKind::protocol, "http2: " + h2::error_string(static_cast<int>(n))));
      return;
    }
    if (n == 0) break;
    batch.append(p, static_cast<size_t>(n));
  }
  in_ng = false;
  if (!batch.empty()) {
    writing = true;
    write_started = Clock::now();
    auto keep = self();
    t->write(batch.buffers(), [this, keep](const asio::error_code& ec, size_t) { on_written(ec); });
  } else if (batch.has_dones()) {
    for (auto& d : batch.take_dones()) d({});
  }
  run_pending();
}

void Impl::on_written(const asio::error_code& ec) {
  writing = false;
  auto dones = batch.take_dones();
  batch.clear();
  Error err = ec ? Error::make(ErrorKind::closed, "write failed: " + ec.message()) : Error{};
  for (auto& d : dones) d(err);
  if (closed) return;
  if (ec) {
    close_now(err);
    return;
  }
  run_pending();
  flush();
  maybe_finish();
}

void Impl::run_pending() {
  if (running_pending) return;
  running_pending = true;
  while (!pending.empty()) {
    auto work = std::move(pending);
    pending.clear();
    for (auto& fn : work) fn();
  }
  running_pending = false;
}

void Impl::maybe_finish() {
  if (closed || writing || in_ng || !ng) return;
  if (!nghttp2_session_want_read(ng) && !nghttp2_session_want_write(ng)) close_graceful();
}

void Impl::finish_streams(Error why) {
  auto ss = std::move(streams);
  streams.clear();
  std::vector<h2::DoneFn> dones;
  for (auto& [id, s] : ss) {
    s->out.fail_all(dones);
    if (s->head_done) dones.push_back(std::move(s->head_done));
    if (s->finish_done) dones.push_back(std::move(s->finish_done));
    if (auto ex = s->ex) {
      if (!ex->eof && !ex->body_error) ex->body_error = why;
      ex->detach();
      defer([ex] { ex->pump(); });
    }
  }
  for (auto& d : dones) {
    Error e = why;
    defer([d = std::move(d), e]() mutable { d(e); });
  }
}

void Impl::close_now(Error why) {
  if (closed) return;
  closed = true;
  timer.cancel();
  finish_streams(why);
  t->close();
  run_pending();
  remove_once();
}

void Impl::close_graceful() {
  if (closed) return;
  closed = true;
  timer.cancel();
  finish_streams(closed_error("connection closed"));
  run_pending();
  auto keep = self();
  t->shutdown([this, keep] { remove_once(); });
}

void Impl::graceful_shutdown() {
  if (closed) return;
  if (!ng) {
    close_now(closed_error("server shutdown"));
    return;
  }
  shutting = true;
  nghttp2_submit_goaway(ng, NGHTTP2_FLAG_NONE, nghttp2_session_get_last_proc_stream_id(ng),
                        NGHTTP2_NO_ERROR, nullptr, 0);
  flush();
  maybe_finish();
}

void Impl::update_timer() {
  if (closed) return;
  if (streams.empty()) {
    tick_armed = false;
    timer.expire_after(cfg.timeouts.keepalive);
  } else if (!tick_armed) {
    tick_armed = true;
    timer.expire_after(1.0);
  }
}

void Impl::on_timer() {
  if (closed) return;
  auto now = Clock::now();
  if (writing && cfg.timeouts.write > 0 && since(write_started, now) > cfg.timeouts.write) {
    close_now(Error::make(ErrorKind::timeout, "write timeout"));
    return;
  }
  if (streams.empty()) {
    if (writing) {  // keep watching the stalled write
      timer.expire_after(1.0);
      return;
    }
    // Idle keep-alive timeout.
    tick_armed = false;
    if (!shutting) {
      shutting = true;
      nghttp2_submit_goaway(ng, NGHTTP2_FLAG_NONE, nghttp2_session_get_last_proc_stream_id(ng),
                            NGHTTP2_NO_ERROR, nullptr, 0);
      flush();
      maybe_finish();
      if (!closed) timer.expire_after(1.0);  // bound the goodbye
    } else {
      close_now(Error::make(ErrorKind::timeout, "idle timeout"));
    }
    return;
  }
  tick_armed = false;
  std::vector<SStream*> expired_body, expired_write;
  for (auto& [id, sp] : streams) {
    SStream* s = sp.get();
    if (!s->headers_done) {
      if (cfg.timeouts.request_header > 0 && since(s->begin_at, now) > cfg.timeouts.request_header) {
        // A header block left open blocks the whole connection.
        close_now(Error::make(ErrorKind::timeout, "request header timeout"));
        return;
      }
      continue;
    }
    if (s->ex && s->ex->waiter && !s->in_eof && cfg.timeouts.body_read > 0 &&
        since(std::max(s->last_in, s->ex->wait_since), now) > cfg.timeouts.body_read)
      expired_body.push_back(s);
    else if (!s->dispatched && !s->dispatch_queued && !s->in_eof && !s->discard && cfg.timeouts.body_read > 0 &&
             since(s->last_in, now) > cfg.timeouts.body_read)
      expired_body.push_back(s);  // inline body that stopped arriving before dispatch
    else if (s->resp_started && !s->end_sent && s->out.bytes > 0 && cfg.timeouts.write > 0 &&
             since(s->last_out, now) > cfg.timeouts.write)
      expired_write.push_back(s);
  }
  for (auto* s : expired_body) stream_timeout(s, "request body read timeout");
  for (auto* s : expired_write) stream_timeout(s, "response write timeout");
  run_pending();
  update_timer();
  flush();
}

void Impl::stream_timeout(SStream* s, const char* why) {
  if (s->ex && !s->ex->eof && !s->ex->body_error) {
    s->ex->body_error = Error::make(ErrorKind::timeout, why);
    auto ex = s->ex;
    defer([ex] { ex->pump(); });
  }
  s->discard = true;
  reset_stream(s->id, NGHTTP2_CANCEL);
}

void Impl::reset_stream(int32_t id, uint32_t code) {
  if (closed || !ng) return;
  nghttp2_submit_rst_stream(ng, NGHTTP2_FLAG_NONE, id, code);
  flush();
}

// ============================================================ stream events
void Impl::on_begin_request(int32_t id) {
  auto s = std::make_unique<SStream>();
  s->id = id;
  s->begin_at = s->last_in = s->last_out = Clock::now();
  s->ex = std::make_shared<H2Exchange>(t->io(), self(), this, id);
  auto& ex = *s->ex;
  ex.peer.address = peer_addr;
  ex.peer.port = peer_port;
  ex.peer.local_address = local_addr;
  ex.peer.tls = tls;
  ex.head.version_major = 2;
  ex.head.version_minor = 0;
  ex.head.keep_alive = true;
  streams.emplace(id, std::move(s));
  if (streams.size() == 1) update_timer();
}

int Impl::on_header(SStream* s, const nghttp2_frame* frame, std::string_view name, std::string_view value) {
  const auto& lim = cfg.limits;
  s->hdr_bytes += name.size() + value.size();
  // Hard cap regardless of phase (HPACK can amplify a small block).
  if (s->hdr_bytes > lim.max_header_size * 4 + 65536) return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
  if (frame->headers.cat != NGHTTP2_HCAT_REQUEST || s->reject) return 0;  // trailers ignored
  if (s->hdr_bytes > lim.max_header_size) {
    s->reject = 431;
    s->reject_msg = "request header too large";
    return 0;
  }
  auto& h = s->ex->head;
  if (!name.empty() && name[0] == ':') {
    if (name == ":method")
      h.method.assign(value);
    else if (name == ":path") {
      if (value.size() > lim.max_request_line) {  // same rule as HTTP/1 and HTTP/3
        s->reject = 414;
        s->reject_msg = "request target too long";
        return 0;
      }
      h.target.assign(value);
    }
    else if (name == ":scheme")
      h.scheme.assign(value);
    else if (name == ":authority")
      h.authority.assign(value);
    else if (name == ":protocol")
      h.protocol.assign(value);
    return 0;
  }
  if (++s->hdr_count > lim.max_headers) {
    s->reject = 431;
    s->reject_msg = "too many request headers";
    return 0;
  }
  if (name == "cookie") {  // RFC 9113 8.2.3: recombine crumbs
    if (!s->cookie.empty()) s->cookie += "; ";
    s->cookie.append(value);
    return 0;
  }
  h.headers.emplace_back(std::string(name), std::string(value));
  return 0;
}

void Impl::on_request_headers(SStream* s, bool end_stream) {
  s->headers_done = true;
  s->last_in = Clock::now();
  auto& ex = *s->ex;
  auto& h = ex.head;
  if (!s->cookie.empty()) h.headers.emplace_back("cookie", std::move(s->cookie));
  if (end_stream) {
    s->in_eof = true;
    ex.eof = true;
  }
  if (s->reject) {
    direct_response(s, s->reject, s->reject_msg);
    return;
  }
  for (auto& [k, v] : h.headers) {
    if (k == "host") {
      // RFC 9113 8.3.1: Host must identify the same origin as :authority.
      if (h.authority.empty()) {
        h.authority = v;
      } else if (!iequals(h.authority, v)) {
        direct_response(s, 400, "host does not match :authority");
        return;
      }
    } else if (k == "content-length") {
      int64_t n = -1;
      auto r = std::from_chars(v.data(), v.data() + v.size(), n);
      if (r.ec == std::errc() && r.ptr == v.data() + v.size()) h.content_length = n;
    }
  }
  if (!valid_authority(h.authority)) {
    direct_response(s, 400, "invalid authority");
    return;
  }
  // request.secure must reflect this connection, not what the peer claims.
  h.scheme = tls ? "https" : "http";
  if (h.method == "CONNECT") {
    if (h.protocol.empty()) {
      direct_response(s, 405, "CONNECT is not supported");
      return;
    }
    s->tunnel = true;
    ex.body_complete = true;  // the stream payload is the tunnel, not a body
    schedule_dispatch(s);
    return;
  }
  uint64_t max_body = cfg.limits.max_body_size;
  if (max_body && h.content_length > 0 && static_cast<uint64_t>(h.content_length) > max_body) {
    direct_response(s, 413, "request body too large");
    return;
  }
  if (end_stream) {
    ex.body_complete = true;
    schedule_dispatch(s);
    return;
  }
  if (h.content_length >= 0 && static_cast<uint64_t>(h.content_length) <= cfg.limits.inline_body_limit) {
    s->inline_body = true;  // dispatched once END_STREAM arrives
    ex.body.reserve(static_cast<size_t>(h.content_length));
    return;
  }
  schedule_dispatch(s);  // streaming body
}

void Impl::on_data(SStream* s, int32_t id, const uint8_t* data, size_t len) {
  if (!s->ex || s->discard) {
    nghttp2_session_consume(ng, id, len);
    return;
  }
  s->received += len;
  s->last_in = Clock::now();
  auto& ex = *s->ex;
  uint64_t max_body = cfg.limits.max_body_size;
  if (!s->tunnel && max_body && s->received > max_body) {
    nghttp2_session_consume(ng, id, len);
    if (!ex.body_error) ex.body_error = Error::make(ErrorKind::too_large, "request body too large");
    if (!s->dispatched && !s->dispatch_queued) {
      direct_response(s, 413, "request body too large");
    } else {
      auto exp = s->ex;
      defer([exp] { exp->pump(); });
      s->discard = true;
      if (!s->resp_started) {
        direct_response(s, 413, "request body too large");
      } else {
        int32_t sid = s->id;
        defer([this, sid] { reset_stream(sid, NGHTTP2_CANCEL); });
      }
    }
    return;
  }
  if (s->inline_body && !s->dispatched) {
    ex.body.append(reinterpret_cast<const char*>(data), len);
    nghttp2_session_consume(ng, id, len);
    return;
  }
  // Many tiny DATA frames must not become many heap payloads and many
  // handler round trips: append to one buffer, sealed when delivered or
  // once it is big enough to hand out on its own.
  ex.acc.append(reinterpret_cast<const char*>(data), len);
  if (ex.acc.size() >= 64 * 1024) ex.seal();
  ex.queued += len;
  s->unconsumed += len;
  settle(s);
  if (s->dispatched && (ex.waiter || ex.tunnel_cb)) {
    auto exp = s->ex;
    defer([exp] { exp->pump(); });
  }
}

void Impl::settle(SStream* s) {
  if (s->unconsumed == 0) return;
  bool open = !s->ex || s->discard || s->ex->queued <= cfg.limits.body_high_water;
  if (!open) return;
  nghttp2_session_consume(ng, s->id, s->unconsumed);
  s->unconsumed = 0;
}

void Impl::on_end_stream(SStream* s) {
  s->in_eof = true;
  s->last_in = Clock::now();
  if (!s->ex) return;
  s->ex->eof = true;
  if (s->discard) return;
  if (!s->dispatched && s->inline_body) {
    s->ex->body_complete = true;
    schedule_dispatch(s);
    return;
  }
  if (s->dispatched) {
    auto ex = s->ex;
    defer([ex] { ex->pump(); });
  }
}

void Impl::on_rst_received() {
  auto now = Clock::now();
  if (now - rst_window >= std::chrono::seconds(1)) {
    rst_window = now;
    rst_count = 0;
  }
  if (++rst_count > cfg.http2.max_rst_per_second) terminate(NGHTTP2_ENHANCE_YOUR_CALM);
}

void Impl::on_stream_close(int32_t id, uint32_t code) {
  auto it = streams.find(id);
  if (it == streams.end()) return;
  std::unique_ptr<SStream> s = std::move(it->second);
  streams.erase(it);
  if (s->unconsumed) nghttp2_session_consume(ng, id, s->unconsumed);  // connection window
  std::vector<h2::DoneFn> dones;
  s->out.fail_all(dones);
  if (s->head_done) dones.push_back(std::move(s->head_done));
  if (s->finish_done) dones.push_back(std::move(s->finish_done));
  Error err = code == NGHTTP2_NO_ERROR ? closed_error("stream closed")
                                       : Error::make(ErrorKind::closed, "stream reset by peer (" +
                                                                            std::string(nghttp2_http2_strerror(code)) + ")");
  for (auto& d : dones) defer([d = std::move(d), err]() mutable { d(err); });
  if (auto ex = s->ex) {
    if (!ex->eof && !ex->body_error) ex->body_error = err;
    ex->detach();
    defer([ex] { ex->pump(); });
  }
  if (streams.empty()) {
    if (shutting) defer([this] { maybe_finish(); });
    update_timer();
  }
}

void Impl::schedule_dispatch(SStream* s) {
  if (s->dispatch_queued || s->dispatched) return;
  s->dispatch_queued = true;
  int32_t id = s->id;
  defer([this, id] { dispatch(id); });
}

void Impl::dispatch(int32_t id) {
  SStream* s = find(id);
  if (!s || s->dispatched || !s->ex || closed) return;  // e.g. reset before dispatch
  s->dispatched = true;
  auto ex = s->ex;
  if (!ex->body_complete && s->in_eof && ex->queued <= cfg.limits.inline_body_limit && !s->tunnel) {
    // Whole body arrived together with the headers: deliver it inline.
    ex->seal();
    ex->body.reserve(ex->queued);
    for (auto& c : ex->chunks) ex->body.append(c.data, c.size);
    ex->chunks.clear();
    ex->queued = 0;
    ex->body_complete = true;
    settle(s);
    flush();
  }
  if (core->handler) {
    core->handler(ex);
  } else {
    direct_response(s, 500, "no handler");
    flush();
  }
}

void Impl::body_taken(int32_t id) {
  SStream* s = find(id);
  if (!s || closed) return;
  if (s->unconsumed) {
    settle(s);
    flush();
  }
}

void Impl::direct_response(SStream* s, int status, const char* msg) {
  if (s->resp_started) return;
  s->discard = true;
  if (s->ex) {
    // The application never sees this stream.
    s->ex->detach();
    s->ex.reset();
  }
  if (s->unconsumed) {
    nghttp2_session_consume(ng, s->id, s->unconsumed);
    s->unconsumed = 0;
  }
  std::string body = std::string(msg ? msg : "") + "\n";
  h2::NvList nv;
  Headers hs{{"content-type", "text/plain"}};
  build_head(s, status, hs, static_cast<int64_t>(body.size()), false, nv);
  s->resp_started = true;
  s->out.push(Payload::from_string(std::move(body)), nullptr);
  s->out_eof = true;
  submit(s, status, nv, true);
}

// ========================================================= application API
bool Impl::build_head(SStream* s, int status, const Headers& headers, int64_t content_length,
                      bool keep_user_cl, h2::NvList& nv) {
  char num[16];
  auto r = std::to_chars(num, num + sizeof(num), status);
  nv.add(":status", std::string(num, r.ptr));
  bool has_server = false, has_date = false, has_alt = false;
  bool no_cl = status < 200 || status == 204;
  for (auto& [k, v] : headers) {
    if (k == kReasonField) continue;  // no reason phrase in HTTP/2
    std::string name = k;
    if (!h2::normalize_field(name, v)) return false;
    if (h2::is_connection_specific(name)) continue;
    if (name == "content-length" && (!keep_user_cl || no_cl)) continue;
    if (name == "server") has_server = true;
    if (name == "date") has_date = true;
    if (name == "alt-svc") has_alt = true;
    nv.add(std::move(name), v);
  }
  if (!has_server && !cfg.server_header.empty()) nv.add("server", cfg.server_header);
  if (!has_date && cfg.date_header) nv.add("date", std::string(http_date_now()));
  if (!has_alt && !cfg.alt_svc.empty()) nv.add("alt-svc", cfg.alt_svc);
  if (content_length >= 0 && !no_cl && status != 304) {
    r = std::to_chars(num, num + sizeof(num), content_length);
    nv.add("content-length", std::string(num, r.ptr));
  }
  return true;
}

int Impl::submit(SStream* s, int, h2::NvList& nv, bool with_body) {
  nghttp2_data_provider2 prd{};
  prd.source.ptr = nullptr;
  prd.read_callback = &Impl::read_cb;
  s->last_out = Clock::now();
  int rv = nghttp2_submit_response2(ng, s->id, nv.data(), nv.size(), with_body ? &prd : nullptr);
  flush();
  return rv;
}

void Impl::respond(int32_t id, int status, Headers headers, Payload body, h2::DoneFn done) {
  SStream* s = find(id);
  if (closed || !s || s->resp_started) {
    if (done) done(Error::make(ErrorKind::invalid, "response already sent or stream closed"));
    return;
  }
  if (status < 200 || status > 999) {
    if (done) done(Error::make(ErrorKind::invalid, "invalid status"));
    return;
  }
  s->head_only = s->ex->head.method == "HEAD" || status == 204 || status == 304;
  h2::NvList nv;
  bool keep_cl = head_keeps_length(s->ex->head.method == "HEAD", body.size, headers);
  if (!build_head(s, status, headers, keep_cl ? -1 : static_cast<int64_t>(body.size), keep_cl, nv)) {
    if (done) done(Error::make(ErrorKind::invalid, "invalid header (bad name or CR/LF/NUL in value)"));
    return;
  }
  s->resp_started = true;
  s->finish_done = std::move(done);
  bool with_body = !s->head_only && body.size > 0;
  if (with_body) s->out.push(std::move(body), nullptr);
  s->out_eof = true;
  int rv = submit(s, status, nv, with_body);
  if (rv != 0) {
    // The stream may be gone (rst) by now; fail if we still own the callback.
    if (SStream* s2 = find(id); s2 && s2->finish_done) {
      auto d = std::move(s2->finish_done);
      d(Error::make(ErrorKind::closed, "http2: " + h2::error_string(rv)));
    }
  }
}

void Impl::start_response(int32_t id, int status, Headers headers, h2::DoneFn done) {
  SStream* s = find(id);
  if (closed || !s || s->resp_started) {
    if (done) done(Error::make(ErrorKind::invalid, "response already started or stream closed"));
    return;
  }
  if (status < 200 || status > 999) {
    if (done) done(Error::make(ErrorKind::invalid, "invalid status"));
    return;
  }
  s->head_only = s->ex->head.method == "HEAD" || status == 204 || status == 304;
  h2::NvList nv;
  if (!build_head(s, status, headers, -1, true, nv)) {
    if (done) done(Error::make(ErrorKind::invalid, "invalid header (bad name or CR/LF/NUL in value)"));
    return;
  }
  s->resp_started = true;
  s->head_done = std::move(done);
  if (s->head_only) s->out_eof = true;
  int rv = submit(s, status, nv, !s->head_only);
  if (rv != 0) {
    if (SStream* s2 = find(id); s2 && s2->head_done) {
      auto d = std::move(s2->head_done);
      d(Error::make(ErrorKind::closed, "http2: " + h2::error_string(rv)));
    }
  }
}

void Impl::write(int32_t id, Payload chunk, h2::DoneFn done) {
  SStream* s = find(id);
  if (closed || !s || !s->resp_started || (s->out_eof && !s->head_only)) {
    if (done) done(closed_error("response not writable"));
    return;
  }
  if (s->head_only || chunk.empty()) {
    if (done) done({});
    return;
  }
  s->out.push(std::move(chunk), std::move(done));
  resume(s);
}

void Impl::finish(int32_t id, Headers trailers, h2::DoneFn done) {
  SStream* s = find(id);
  if (closed || !s || !s->resp_started || (s->out_eof && !s->head_only) || s->finish_done) {
    if (done) done(closed_error("response not writable"));
    return;
  }
  if (s->head_only) {
    if (s->end_sent) {
      if (done) done({});
    } else {
      s->finish_done = std::move(done);
    }
    return;
  }
  s->out_eof = true;
  s->trailers = std::move(trailers);
  s->finish_done = std::move(done);
  resume(s);
}

void Impl::accept_websocket(const std::shared_ptr<H2Exchange>& ex, Headers headers, WsOptions opts,
                            Exchange::WsCb cb) {
  SStream* s = find(ex->id_);
  if (closed || !s) {
    cb(nullptr, closed_error("stream closed"));
    return;
  }
  if (!s->tunnel || !iequals(ex->head.protocol, "websocket")) {
    cb(nullptr, Error::make(ErrorKind::invalid, "not an extended CONNECT (RFC 8441) websocket request"));
    return;
  }
  if (s->resp_started) {
    cb(nullptr, Error::make(ErrorKind::invalid, "response already started"));
    return;
  }
  h2::NvList nv;
  if (!build_head(s, 200, headers, -1, false, nv)) {
    cb(nullptr, Error::make(ErrorKind::invalid, "invalid handshake header"));
    return;
  }
  s->resp_started = true;
  submit(s, 200, nv, true);
  opts.is_client = false;
  auto ws = WebSocket::create(std::make_shared<H2Tunnel>(ex), opts, "");
  cb(ws, {});
  ws->start();
}

// ================================================================ exchange
void H2Exchange::pump() {
  seal();
  if (tunnel_cb) {
    auto& ctx = io_.context();
    if (!chunks.empty()) {
      Payload& p = chunks.front();
      size_t n = std::min(p.size, tunnel_buf.size());
      std::memcpy(tunnel_buf.data(), p.data, n);
      p.data += n;
      p.size -= n;
      queued -= n;
      if (p.size == 0) chunks.pop_front();
      auto cb = std::move(tunnel_cb);
      tunnel_cb = nullptr;
      if (impl_) impl_->body_taken(id_);
      asio::post(ctx, [cb = std::move(cb), n] { cb({}, n); });
    } else if (eof || body_error) {
      auto cb = std::move(tunnel_cb);
      tunnel_cb = nullptr;
      auto ec = eof ? asio::error::make_error_code(asio::error::misc_errors::eof)
                    : asio::error::make_error_code(asio::error::connection_reset);
      asio::post(ctx, [cb = std::move(cb), ec] { cb(ec, 0); });
    }
    return;
  }
  if (!waiter) return;
  if (!chunks.empty()) {
    auto cb = std::move(waiter);
    waiter = nullptr;
    Payload p = std::move(chunks.front());
    chunks.pop_front();
    queued -= p.size;
    if (impl_) impl_->body_taken(id_);
    cb(std::move(p), false, {});
  } else if (eof) {
    auto cb = std::move(waiter);
    waiter = nullptr;
    cb({}, true, {});
  } else if (body_error) {
    auto cb = std::move(waiter);
    waiter = nullptr;
    cb({}, false, body_error);
  } else if (!impl_) {
    auto cb = std::move(waiter);
    waiter = nullptr;
    cb({}, false, closed_error("stream closed"));
  }
}

void H2Exchange::respond(int status, Headers headers, Payload body, DoneCb done) {
  auto self = std::static_pointer_cast<H2Exchange>(shared_from_this());
  on_io([self, status, headers = std::move(headers), body = std::move(body), done = std::move(done)]() mutable {
    if (!self->impl_) {
      if (done) done(closed_error("stream closed"));
      return;
    }
    self->impl_->respond(self->id_, status, std::move(headers), std::move(body), std::move(done));
  });
}

void H2Exchange::start_response(int status, Headers headers, DoneCb done) {
  auto self = std::static_pointer_cast<H2Exchange>(shared_from_this());
  on_io([self, status, headers = std::move(headers), done = std::move(done)]() mutable {
    if (!self->impl_) {
      if (done) done(closed_error("stream closed"));
      return;
    }
    self->impl_->start_response(self->id_, status, std::move(headers), std::move(done));
  });
}

void H2Exchange::write(Payload chunk, DoneCb done) {
  auto self = std::static_pointer_cast<H2Exchange>(shared_from_this());
  on_io([self, chunk = std::move(chunk), done = std::move(done)]() mutable {
    if (!self->impl_) {
      if (done) done(closed_error("stream closed"));
      return;
    }
    self->impl_->write(self->id_, std::move(chunk), std::move(done));
  });
}

void H2Exchange::finish(Headers trailers, DoneCb done) {
  auto self = std::static_pointer_cast<H2Exchange>(shared_from_this());
  on_io([self, trailers = std::move(trailers), done = std::move(done)]() mutable {
    if (!self->impl_) {
      if (done) done(closed_error("stream closed"));
      return;
    }
    self->impl_->finish(self->id_, std::move(trailers), std::move(done));
  });
}

void H2Exchange::read_body(ChunkCb cb) {
  auto self = std::static_pointer_cast<H2Exchange>(shared_from_this());
  on_io([self, cb = std::move(cb)]() mutable {
    if (self->body_complete) {
      if (!self->body.empty()) {
        Payload p = Payload::from_string(std::move(self->body));
        self->body.clear();
        cb(std::move(p), false, {});
      } else {
        cb({}, true, {});
      }
      return;
    }
    if (self->waiter || self->tunnel_cb) {
      cb({}, false, Error::make(ErrorKind::invalid, "concurrent body reads"));
      return;
    }
    self->waiter = std::move(cb);
    self->wait_since = Clock::now();
    self->pump();
  });
}

void H2Exchange::abort() {
  auto self = std::static_pointer_cast<H2Exchange>(shared_from_this());
  on_io([self] {
    if (self->impl_) self->impl_->reset_stream(self->id_, NGHTTP2_INTERNAL_ERROR);
  });
}

void H2Exchange::accept_websocket(Headers headers, WsOptions opts, WsCb cb) {
  auto self = std::static_pointer_cast<H2Exchange>(shared_from_this());
  on_io([self, headers = std::move(headers), opts, cb = std::move(cb)]() mutable {
    if (!self->impl_) {
      cb(nullptr, closed_error("stream closed"));
      return;
    }
    self->impl_->accept_websocket(self, std::move(headers), opts, std::move(cb));
  });
}

// ================================================================== tunnel
void H2Tunnel::read_some(asio::mutable_buffer buf, IoCallback cb) {
  auto ex = ex_;
  if (ex->tunnel_cb || ex->waiter) {
    asio::post(ex->io().context(), [cb = std::move(cb)] { cb(asio::error::in_progress, 0); });
    return;
  }
  ex->tunnel_buf = buf;
  ex->tunnel_cb = std::move(cb);
  ex->pump();
  if (ex->tunnel_cb && !ex->impl_) {
    // Stream gone and nothing buffered.
    auto c = std::move(ex->tunnel_cb);
    ex->tunnel_cb = nullptr;
    asio::post(ex->io().context(), [c = std::move(c)] { c(asio::error::connection_reset, 0); });
  }
}

void H2Tunnel::write(const std::vector<asio::const_buffer>& bufs, IoCallback cb) {
  std::string data;
  size_t total = 0;
  for (auto& b : bufs) total += b.size();
  data.reserve(total);
  for (auto& b : bufs) data.append(static_cast<const char*>(b.data()), b.size());
  if (!ex_->impl_) {
    asio::post(ex_->io().context(), [cb = std::move(cb)] { cb(asio::error::broken_pipe, 0); });
    return;
  }
  ex_->impl_->write(ex_->id_, Payload::from_string(std::move(data)), [cb = std::move(cb), total](Error e) {
    if (e)
      cb(asio::error::broken_pipe, 0);
    else
      cb({}, total);
  });
}

void H2Tunnel::close() {
  if (ex_->impl_) ex_->impl_->reset_stream(ex_->id_, NGHTTP2_CANCEL);
}

void H2Tunnel::shutdown(std::function<void()> done) {
  if (!ex_->impl_) {
    if (done) done();
    return;
  }
  ex_->impl_->finish(ex_->id_, {}, [done = std::move(done)](Error) {
    if (done) done();
  });
}

bool H2Tunnel::is_open() { return ex_->impl_ != nullptr; }

// ========================================================= H2ServerSession
H2ServerSession::H2ServerSession(std::shared_ptr<ServerCore> core, std::shared_ptr<Transport> t,
                                 std::shared_ptr<const TlsInfo> tls)
    : impl_(std::make_unique<Impl>(this, std::move(core), std::move(t), std::move(tls))) {
  io = &impl_->t->io();
}

H2ServerSession::~H2ServerSession() = default;

void H2ServerSession::start(std::string initial) { impl_->start(std::move(initial)); }
void H2ServerSession::graceful_shutdown() { impl_->graceful_shutdown(); }
void H2ServerSession::force_close() { impl_->close_now(closed_error("server shutdown")); }

}  // namespace wh
