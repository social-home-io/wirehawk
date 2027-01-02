// wirehawk core: HTTP/2 server session internals shared by
// server_session.cpp (session lifecycle, nghttp2 glue, request side) and
// server_exchange.cpp (exchanges, response side). Private to http2/.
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
//  * Request bodies use manual flow control. Stream-level credit is returned
//    (nghttp2_session_consume_stream) while the stream's buffer is below
//    body_high_water. Connection-level credit for streamed bodies is only
//    returned once the application took the bytes (or they were discarded),
//    so connection_window_size bounds the streamed request-body bytes
//    buffered per connection, as HTTP/3's initial_max_data does (without
//    it, max_concurrent_streams x (body_high_water + initial_window_size)
//    could be buffered). Inline bodies (<= inline_body_limit, collected
//    before dispatch) are credited at once: holding their credit could
//    deadlock concurrent uploads that each wait for their END_STREAM.
#pragma once

#include <nghttp2/nghttp2.h>

#include <atomic>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include "http2/h2_util.hpp"
#include "http2/server_session.hpp"
#include "net/deadline.hpp"
#include "server/request_head.hpp"
#include "server/response_head.hpp"

namespace wh {

class H2Exchange;
using Impl = H2ServerSession::Impl;

inline Error h2_closed_error(const char* why = "stream closed") { return Error::make(ErrorKind::closed, why); }

// ----------------------------------------------------------------- stream
struct SStream {
  int32_t id = 0;
  std::shared_ptr<H2Exchange> ex;

  // request head
  FieldSection fields;
  RequestReject reject;  // answered by the session (direct_response)
  bool headers_done = false;
  bool dispatched = false;
  bool dispatch_queued = false;
  bool inline_body = false;
  bool tunnel = false;   // extended CONNECT
  bool discard = false;  // drop further request data
  // The body is over the cap, or a read of it timed out, and the handler has
  // yet to answer: further data is dropped without returning stream credit,
  // so the client cannot go on uploading. The end of the response resets the
  // stream.
  bool body_refused = false;

  // request body
  bool in_eof = false;
  uint64_t received = 0;
  size_t unconsumed = 0;  // stream-level credit not yet returned
  size_t conn_owed = 0;   // queued for the application, connection credit not yet returned

  // response
  bool resp_started = false;
  bool end_sent = false;
  bool deferred = false;
  bool head_only = false;
  bool out_eof = false;
  // Streamed response with a Content-Length: bytes still owed (-1: none).
  int64_t out_remaining = -1;
  h2::OutQueue out;
  Headers trailers;
  h2::DoneFn head_done, finish_done;

  Clock::time_point begin_at, last_in, last_out;
  double write_timeout = 0;    // the exchange's, once the response starts; <= 0: none
  bool write_expired = false;  // the application was told so: no more output

  // The application or its data waits for the client to take output.
  bool awaits_output() const { return out.bytes > 0 || head_done || finish_done; }
};

// --------------------------------------------------------------- exchange
class H2Exchange final : public Exchange {
 public:
  H2Exchange(IoThread& io, std::weak_ptr<Engine> engine, std::shared_ptr<H2ServerSession> owner, Impl* impl, int32_t id)
      : Exchange(io, std::move(engine)), owner_(std::move(owner)), impl_(impl), id_(id) {}
  ~H2Exchange() override {
    if (left_behind_) left_behind_->fetch_sub(1, std::memory_order_relaxed);
  }

  const char* http_version() const noexcept override { return "2"; }
  bool attached() const noexcept override { return impl_ != nullptr; }
  void detach() {
    owner_.reset();
    impl_ = nullptr;
  }
  int32_t id() const noexcept { return id_; }
  // The stream ended before the response did: counted until the application drops the exchange, in any thread.
  void leave_behind(std::shared_ptr<std::atomic<uint32_t>> count) noexcept {
    count->fetch_add(1, std::memory_order_relaxed);
    left_behind_ = std::move(count);
  }

 protected:
  void do_respond(int status, Headers headers, Payload body, DoneCb done, bool notify_head) override;
  void do_start_response(int status, Headers headers, DoneCb done) override;
  void do_write(Payload chunk, DoneCb done) override;
  void do_finish(Headers trailers, DoneCb done) override;
  void do_abort(bool connection) override;
  std::function<void()> connection_abort() override;
  bool finish_resets() const noexcept override;
  std::shared_ptr<FileWorkers> file_workers() const override;
  const std::shared_ptr<WebSocketLimit>& websocket_limit() const override;
  void do_accept_websocket(Headers headers, WsOptions opts, WsCb cb) override;
  void on_body_consumed(size_t n) override;
  void on_body_rejected() override;
  void on_out_of_memory() noexcept override;

 private:
  std::shared_ptr<H2ServerSession> owner_;
  Impl* impl_;
  int32_t id_;
  std::shared_ptr<std::atomic<uint32_t>> left_behind_;  // the session's, see leave_behind()
};

// -------------------------------------------------------------------- Impl
struct H2ServerSession::Impl {
  static constexpr size_t kReadBuf = 64 * 1024;
  static constexpr size_t kBatchCap = 512 * 1024;  // bytes per gathered write
  // Lingering close (TCP and TLS): after the final frames (GOAWAY) and the
  // FIN, input is drained and discarded for at most this long / this many
  // bytes before the socket is closed. Closing with unread input sends a
  // RST, and some stacks (macOS) then drop data the client has received
  // but not yet read: the GOAWAY would be lost.
  static constexpr double kLingerSeconds = 2.0;
  static constexpr size_t kLingerBytes = 256 * 1024;

  Impl(H2ServerSession* o, std::shared_ptr<ServerCore> c, std::shared_ptr<Transport> tr,
       std::shared_ptr<const TlsInfo> ti)
      : owner(o),
        core(std::move(c)),
        t(std::move(tr)),
        tls(std::move(ti)),
        cfg(core->config),
        alt_svc(!t->is_adopted()),
        timer(t->io()),
        rbuf(std::make_unique_for_overwrite<uint8_t[]>(kReadBuf)) {}
  ~Impl() {
    if (ng) nghttp2_session_del(ng);
  }

  H2ServerSession* owner;
  std::shared_ptr<ServerCore> core;
  std::shared_ptr<Transport> t;
  std::shared_ptr<const TlsInfo> tls;
  const ServerConfig& cfg;
  // Whether responses advertise the server's HTTP/3 listener: not on an
  // adopted connection, see ListenerKind::adopted.
  const bool alt_svc;
  nghttp2_session* ng = nullptr;
  Deadline timer;
  std::unique_ptr<uint8_t[]> rbuf;
  std::string peer_addr, local_addr;
  uint16_t peer_port = 0, local_port = 0;
  uint32_t peer_listener = 0;                     // PeerInfo::listener
  std::shared_ptr<const void> peer_listener_tag;  // PeerInfo::listener_tag

  std::unordered_map<int32_t, std::unique_ptr<SStream>> streams;
  std::vector<std::function<void()>> pending;
  bool running_pending = false;

  h2::OutBatch batch;
  bool reading = false, writing = false, in_ng = false, dirty = false;
  bool closed = false, removed = false, shutting = false, terminating = false;
  bool closed_for_write_timeout = false;  // close_now(Loss::write_timeout): what the write in flight reports
  bool tick_armed = false;
  bool lingering = false;
  bool linger_half_closed = false;
  size_t linger_left = 0;
  Clock::time_point write_started;
  // The most patient response with data in `batch` (<= 0: none has any).
  double batch_write_timeout = 0;
  Clock::time_point rst_window{};
  uint32_t rst_count = 0;
  // Exchanges whose stream was reset, by either side, while the application worked on them. They take
  // places of max_concurrent_streams: a client could otherwise start any number of handlers by
  // resetting its streams, or by making the session reset them. Null until there is one.
  std::shared_ptr<std::atomic<uint32_t>> left_behind;
  uint32_t admitted = 0;       // open streams whose request went to the application
  bool fault_counted = false;  // an error that may be why the connection closes

  std::shared_ptr<H2ServerSession> self() { return owner->shared_from_this(); }
  SStream* find(int32_t id) {
    auto it = streams.find(id);
    return it == streams.end() ? nullptr : it->second.get();
  }
  void defer(std::function<void()> fn) { pending.push_back(std::move(fn)); }
  // Deliver body state to the application after nghttp2 returned.
  void defer_pump(const std::shared_ptr<H2Exchange>& ex) {
    defer([ex] { ex->pump(); });
  }
  // The exchange leaves its stream, whatever has no memory here.
  void release(const std::shared_ptr<H2Exchange>& ex, const Error& why) {
    ex->release_body(why.copy());
    ex->detach();
    try {
      defer_pump(ex);
    } catch (const std::bad_alloc&) {
      ex->abandon();
      throw;
    }
  }
  // Runs f(), a step that has nobody to throw to: as H1ServerConn::step().
  template <class F>
  void step(F&& f) {
    auto keep = self();
    try {
      f();
    } catch (const std::bad_alloc&) {
      give_up();
    }
  }

  // ---- lifecycle (server_session.cpp)
  void start(std::string initial);
  void do_read();
  void on_read(const asio::error_code& ec, size_t n);
  void feed(const uint8_t* data, size_t n);
  void flush();
  void on_written(const asio::error_code& ec);
  void run_pending();
  void maybe_finish();
  // `loss`: what the streams' exchanges lose the connection to, if that is known (Exchange::lost_to).
  void close_now(Error why, Loss loss = Loss::none);
  void give_up();
  void close_graceful();
  bool stop_linger();
  void linger_notify();
  void linger_half_close();
  void linger_read();
  void on_linger_read(const asio::error_code& ec, size_t n);
  void finish_linger();
  void finish_streams(Error why, Loss loss);
  void graceful_shutdown();
  void remove_once() {
    if (removed) return;
    removed = true;
    core->remove(owner->id);
  }
  void update_timer();
  void on_timer();
  double stalled_write_limit() const;
  // The write in flight stalls: responses that waited their own write timeout
  // for it end, although the connection waits for a more patient one.
  void expire_batched(Clock::time_point now);
  // Fails what the application waits for, and resets the stream. (While a
  // write stalls, the reset itself waits: nothing else would tell it.)
  void write_timed_out(SStream* s);
  // Before the errors of its writes: who gets one knows that the client is lost.
  void lost_to_write_timeout(SStream* s);
  // GOAWAY (INTERNAL_ERROR), then close once it is written: an application
  // dropping the whole connection (Exchange::abort(true)). A peer that does
  // not read is cut off by the write timeout like any stalled connection.
  void abort_connection() {
    terminate(NGHTTP2_INTERNAL_ERROR);
    flush();
    maybe_finish();
  }
  void terminate(uint32_t code) {
    if (!ng || closed) return;
    nghttp2_session_terminate_session(ng, code);
    terminating = true;
  }

  // ---- stream events (server_session.cpp)
  void on_begin_request(int32_t id);
  int on_header(SStream* s, const nghttp2_frame* frame, std::string_view name, std::string_view value);
  void on_request_headers(SStream* s, bool end_stream);
  void on_data(SStream* s, int32_t id, const uint8_t* data, size_t len);
  void on_end_stream(SStream* s);
  void on_stream_close(int32_t id, uint32_t code);
  void on_rst_received();
  void on_goaway_sent(uint32_t code);
  void refused(RefusalReason reason) {
    if (cfg.refusals) cfg.refusals->count(reason, peer_addr);
  }
  void schedule_dispatch(SStream* s);
  void dispatch(int32_t id);
  void settle(SStream* s);
  void consume_connection(SStream* s, size_t n);
  void reset_stream(int32_t id, uint32_t code);
  void stream_timeout(SStream* s, const char* why);

  // ---- response side (server_exchange.cpp; I/O thread, never inside nghttp2)
  bool build_head(const std::string& method, int status, const Headers& headers, int64_t body_size, h2::NvList& nv,
                  ResponseFraming& framing);
  void direct_response(SStream* s, int status, const char* msg);
  void respond(int32_t id, int status, Headers headers, Payload body, h2::DoneFn done, bool notify_head);
  void start_response(int32_t id, int status, Headers headers, h2::DoneFn done);
  void write(int32_t id, Payload chunk, h2::DoneFn done);
  void finish(int32_t id, Headers trailers, h2::DoneFn done);
  void body_taken(int32_t id, size_t n);
  void body_rejected(int32_t id);
  void accept_websocket(const std::shared_ptr<H2Exchange>& ex, Headers headers, WsOptions opts, Exchange::WsCb cb);
  void resume(SStream* s) {
    if (s->deferred) {
      s->deferred = false;
      nghttp2_session_resume_data(ng, s->id);
    }
    flush();
  }
  int submit(SStream* s, h2::NvList& nv, bool with_body);

  // ---- nghttp2 glue (server_session.cpp)
  static nghttp2_session_callbacks* callbacks();
  static nghttp2_ssize read_cb(nghttp2_session*, int32_t id, uint8_t*, size_t length, uint32_t* flags,
                               nghttp2_data_source*, void* ud);
};

}  // namespace wh
