// wirehawk core: HTTP/2 server session on nghttp2 - session lifecycle,
// nghttp2 glue and the request side. Responses and exchanges live in
// server_exchange.cpp; design notes in server_session_impl.hpp.
#include <algorithm>
#include <limits>
#include <tuple>
#include <utility>

#include "base/unwind.hpp"
#include "http2/server_session_impl.hpp"

namespace wh {

namespace {
double since(Clock::time_point t, Clock::time_point now) { return std::chrono::duration<double>(now - t).count(); }

double no_limit_if_off(double timeout) { return timeout > 0 ? timeout : std::numeric_limits<double>::infinity(); }
}  // namespace

// ============================================================ nghttp2 glue
namespace {
Impl* I(void* ud) { return static_cast<Impl*>(ud); }

int cb_begin_headers(nghttp2_session*, const nghttp2_frame* f, void* ud) {
  if (f->hd.type == NGHTTP2_HEADERS && f->headers.cat == NGHTTP2_HCAT_REQUEST) I(ud)->on_begin_request(f->hd.stream_id);
  return 0;
}

int cb_header(nghttp2_session*, const nghttp2_frame* f, const uint8_t* name, size_t namelen, const uint8_t* value,
              size_t valuelen, uint8_t, void* ud) {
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
      if (SStream* s = impl->find(f->hd.stream_id); s && s->ex) s->ex->lost_to(Loss::client);
      impl->on_rst_received();
      break;
    default: break;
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

// An error of the stream or of the connection. A refused stream is none: the
// client may not know the limit on concurrent streams yet.
int cb_invalid_frame(nghttp2_session*, const nghttp2_frame* f, int code, void* ud) {
  if (code == NGHTTP2_ERR_REFUSED_STREAM) return 0;
  // While nghttp2 decodes the header block of a request, this code stands for
  // max_header_list_size only (invalid fields: NGHTTP2_ERR_HTTP_HEADER).
  const bool request = f->hd.type == NGHTTP2_HEADERS && f->headers.cat == NGHTTP2_HCAT_REQUEST;
  const SStream* s = request && code == NGHTTP2_ERR_PROTO ? I(ud)->find(f->hd.stream_id) : nullptr;
  I(ud)->fault_counted = true;
  I(ud)->refused(s && !s->headers_done ? RefusalReason::head_too_large : RefusalReason::malformed);
  return 0;
}

int cb_frame_not_send(nghttp2_session* ng, const nghttp2_frame* f, int, void* ud) {
  // nghttp2 handles DATA failures separately and never reports them here.
  if (f->hd.type != NGHTTP2_HEADERS) return 0;
  // Submission can succeed but encoding can still fail (e.g. a large
  // header block). Queue the reset in this send pass. on_stream_close
  // releases the exchange and fails any pending application callbacks.
  if (I(ud)->find(f->hd.stream_id) &&
      nghttp2_submit_rst_stream(ng, NGHTTP2_FLAG_NONE, f->hd.stream_id, NGHTTP2_INTERNAL_ERROR) != 0)
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  return 0;
}

int cb_frame_send(nghttp2_session*, const nghttp2_frame* f, void* ud) {
  auto* impl = I(ud);
  if (f->hd.type == NGHTTP2_GOAWAY) impl->on_goaway_sent(f->goaway.error_code);
  if (f->hd.type != NGHTTP2_HEADERS && f->hd.type != NGHTTP2_DATA) return 0;
  SStream* s = impl->find(f->hd.stream_id);
  if (!s) return 0;
  // libc++ can leave a moved-from std::function callable. Clear both slots
  // with std::exchange so stream cleanup cannot invoke either callback twice.
  if (f->hd.type == NGHTTP2_HEADERS && s->head_done) {
    impl->batch.add_done(std::exchange(s->head_done, {}), s->id, s->write_timeout);
  }
  if (f->hd.type == NGHTTP2_DATA) s->last_out = Clock::now();
  if (f->hd.flags & NGHTTP2_FLAG_END_STREAM) {
    s->end_sent = true;
    if (s->finish_done) impl->batch.add_done(std::exchange(s->finish_done, {}), s->id, s->write_timeout);
    if (!s->in_eof) {
      // Response complete before the request body: stop the upload.
      s->discard = true;
      int32_t id = s->id;
      impl->defer([impl, id] { impl->reset_stream(id, NGHTTP2_NO_ERROR); });
    }
  }
  return 0;
}

int cb_send_data(nghttp2_session*, nghttp2_frame* f, const uint8_t* framehd, size_t length, nghttp2_data_source*,
                 void* ud) {
  auto* impl = I(ud);
  SStream* s = impl->find(f->hd.stream_id);
  if (!s || s->out.bytes < length) return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
  impl->batch.append(framehd, 9);
  size_t padlen = f->data.padlen;
  if (padlen > 0) {
    uint8_t b = static_cast<uint8_t>(padlen - 1);
    impl->batch.append(&b, 1);
  }
  s->out.emit(length, impl->batch, s->id, s->write_timeout);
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
    nghttp2_session_callbacks_set_on_invalid_frame_recv_callback(c, cb_invalid_frame);
    nghttp2_session_callbacks_set_on_frame_send_callback(c, cb_frame_send);
    nghttp2_session_callbacks_set_on_frame_not_send_callback(c, cb_frame_not_send);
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
  impl->batch_write_timeout = std::max(impl->batch_write_timeout, no_limit_if_off(s->write_timeout));
  if (s->out_eof && n == s->out.bytes) {
    *flags |= NGHTTP2_DATA_FLAG_EOF;
    if (!s->trailers.empty()) {
      h2::NvList nv;
      for_each_trailer(s->trailers, [&nv](std::string_view k, std::string_view v) {
        std::string name(k);
        to_lower_inplace(name);
        nv.add(std::move(name), std::string(v));
      });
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
  std::tie(local_addr, local_port) = t->local_endpoint();
  peer_listener = t->listener();
  peer_listener_tag = t->listener_tag();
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
  iv.push_back(
      {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, std::min<uint32_t>(h2c.initial_window_size, NGHTTP2_MAX_WINDOW_SIZE)});
  iv.push_back({NGHTTP2_SETTINGS_MAX_FRAME_SIZE, std::clamp<uint32_t>(h2c.max_frame_size, 16384u, 16777215u)});
  iv.push_back({NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE, h2c.max_header_list_size});
  iv.push_back({NGHTTP2_SETTINGS_ENABLE_PUSH, 0});
  if (h2c.enable_connect_protocol) iv.push_back({NGHTTP2_SETTINGS_ENABLE_CONNECT_PROTOCOL, 1});
  nghttp2_submit_settings(ng, NGHTTP2_FLAG_NONE, iv.data(), iv.size());
  if (h2c.connection_window_size > NGHTTP2_INITIAL_CONNECTION_WINDOW_SIZE)
    nghttp2_session_set_local_window_size(
        ng, NGHTTP2_FLAG_NONE, 0,
        static_cast<int32_t>(std::min<uint32_t>(h2c.connection_window_size, NGHTTP2_MAX_WINDOW_SIZE)));

  std::weak_ptr<H2ServerSession> weak = self();
  timer.on_expire([weak] {
    if (auto s = weak.lock()) s->impl_->step([&] { s->impl_->on_timer(); });
  });
  t->set_on_lost([weak] {
    if (auto s = weak.lock()) s->give_up();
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
  // As in H1ServerConn::do_read(): the read is what keeps the session.
  t->read_some(asio::buffer(rbuf.get(), kReadBuf), [this, keep](const asio::error_code& ec, size_t n) {
    try {
      on_read(ec, n);
    }
    WH_RETHROW_FORCED_UNWIND
    catch (...) {
      give_up();
    }
  });
}

void Impl::on_read(const asio::error_code& ec, size_t n) {
  reading = false;
  if (lingering) {  // a read issued before the close: its bytes are drained input
    if (t->ssl())
      linger_notify();  // cancelled or completed before cancel took effect
    else
      on_linger_read(ec, n);
    return;
  }
  if (closed) return;
  if (ec) {
    close_now(h2_closed_error("connection closed by peer"), Loss::client);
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
    if (rv != NGHTTP2_ERR_NOMEM && rv != NGHTTP2_ERR_CALLBACK_FAILURE) {
      fault_counted = true;
      refused(RefusalReason::malformed);
    }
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
    if (streams.empty() && batch.has_dones()) update_timer();  // a handler still waits for this write
    auto keep = self();
    t->write(batch.buffers(), [this, keep](const asio::error_code& ec, size_t) { step([&] { on_written(ec); }); });
  } else if (batch.has_dones()) {
    for (auto& d : batch.take_dones()) d({});
  }
  run_pending();
}

void Impl::on_written(const asio::error_code& ec) {
  writing = false;
  batch_write_timeout = 0;
  auto dones = batch.take_dones();
  batch.clear();
  // The write that close_now() cut off for its timeout reports that, not "operation aborted".
  Error err = !ec                        ? Error{}
              : closed_for_write_timeout ? Error::make(ErrorKind::closed, loss_text(Loss::write_timeout))
                                         : Error::make(ErrorKind::closed, "write failed: " + ec.message());
  for (auto& d : dones) d(err.copy());
  if (closed) return;
  if (ec) {
    close_now(err, Loss::client);  // the socket took no more
    return;
  }
  if (streams.empty() && tick_armed) update_timer();  // idle from now on
  run_pending();
  flush();
  maybe_finish();
}

void Impl::run_pending() {
  if (running_pending) return;
  struct Scope {  // also if a callback throws
    bool& flag;
    ~Scope() { flag = false; }
  } scope{running_pending = true};
  while (!pending.empty()) {
    auto work = std::move(pending);
    pending.clear();
    // Without memory in one of them the session is over, but the others still tell what they have to.
    for (auto& fn : work) step(fn);
  }
}

void Impl::maybe_finish() {
  if (closed || writing || in_ng || !ng) return;
  if (!nghttp2_session_want_read(ng) && !nghttp2_session_want_write(ng)) close_graceful();
}

void Impl::finish_streams(Error why, Loss loss) {
  // One by one, so that give_up() finds those that this had no memory for.
  std::vector<h2::DoneFn> dones;
  while (!streams.empty()) {
    const auto s = std::move(streams.extract(streams.begin()).mapped());
    if (auto ex = s->ex) {
      ex->lost_to(loss);
      release(ex, why);
    }
    s->out.fail_all(dones);
    if (s->head_done) dones.push_back(std::move(s->head_done));
    if (s->finish_done) dones.push_back(std::move(s->finish_done));
  }
  for (auto& d : dones) defer([d = std::move(d), e = why.copy()]() mutable { d(std::move(e)); });
}

void Impl::close_now(Error why, Loss loss) {
  if (lingering) {  // force_close() during the drain
    finish_linger();
    return;
  }
  if (closed) return;
  closed = true;
  closed_for_write_timeout = loss == Loss::write_timeout;
  timer.cancel();
  finish_streams(why, loss);
  t->close();
  run_pending();
  remove_once();
}

void Impl::give_up() {
  auto keep = self();
  t->reset_on_close();  // as H1ServerConn::give_up()
  try {
    close_now(h2_closed_error("connection closed"), Loss::closed);
  }
  WH_RETHROW_FORCED_UNWIND
  catch (...) {  // again without memory, for what the close tells: the rest of it follows here
  }
  closed = true;
  lingering = false;
  t->close();
  remove_once();
  // Streams that the close did not reach: their exchanges hold the session, which holds them.
  // Whoever waits is told, for the rest of what a stream had by the end of its callbacks (Told).
  while (!streams.empty()) {
    const auto s = std::move(streams.extract(streams.begin()).mapped());
    if (!s->ex) continue;
    s->ex->detach();
    s->ex->abandon();
  }
  try {
    run_pending();  // (or the call of it that this one is inside of)
  }
  WH_RETHROW_FORCED_UNWIND
  catch (...) {
  }
  // Of the write in flight only the callbacks, as in H1ServerConn::give_up().
  while (batch.has_dones()) {
    const auto done = batch.take_done();
    try {
      done(Error::make(ErrorKind::closed, "connection closed"));
    }
    WH_RETHROW_FORCED_UNWIND
    catch (...) {
    }
  }
}

void Impl::close_graceful() {
  if (closed) return;
  closed = true;
  timer.cancel();
  finish_streams(h2_closed_error("connection closed"), Loss::none);
  run_pending();
  lingering = true;
  linger_left = kLingerBytes;
  timer.expire_after(kLingerSeconds);
  if (!t->ssl()) {
    linger_half_close();  // an outstanding TCP read becomes the first drain read
  } else if (!reading) {
    linger_notify();
  } else {
    // As in HTTP/1, finish the TLS read before initiating close_notify.
    // No write is outstanding here. on_read resumes the close.
    asio::error_code ec;
    t->socket().cancel(ec);
    if (ec) finish_linger();
  }
}

void Impl::linger_notify() {
  auto keep = self();
  t->send_close_notify([this, keep] { step([&] { linger_half_close(); }); });
}

void Impl::linger_half_close() {
  if (!lingering) return;  // deadline or force_close during close_notify
  asio::error_code ec;
  linger_half_closed = true;
  t->socket().shutdown(tcp::socket::shutdown_send, ec);
  if (ec || stop_linger())
    finish_linger();
  else if (!reading)
    linger_read();
}

// During stop, drain only input already queued. Never wait for the peer
// to send more or close its side. Allow TLS shutdown to finish before closing.
bool Impl::stop_linger() {
  asio::error_code ec;
  return linger_half_closed && core->draining.load() && t->socket().available(ec) == 0;
}

void Impl::linger_read() {
  auto keep = self();
  t->socket().async_read_some(
      asio::buffer(rbuf.get(), std::min(kReadBuf, linger_left)),
      [this, keep](const asio::error_code& ec, size_t n) { step([&] { on_linger_read(ec, n); }); });
}

void Impl::on_linger_read(const asio::error_code& ec, size_t n) {
  if (!lingering) return;
  if (ec || n >= linger_left) {  // EOF (the client closed), an error, or enough
    finish_linger();
    return;
  }
  linger_left -= n;
  if (stop_linger())
    finish_linger();
  else
    linger_read();
}

void Impl::finish_linger() {
  if (!lingering) return;
  lingering = false;
  auto keep = self();
  timer.cancel();
  t->close();
  remove_once();
}

void Impl::graceful_shutdown() {
  if (lingering) {
    if (stop_linger()) finish_linger();
    return;
  }
  if (closed) return;
  if (!ng) {
    close_now(h2_closed_error("server shutdown"), Loss::stopped);
    return;
  }
  shutting = true;
  nghttp2_submit_goaway(ng, NGHTTP2_FLAG_NONE, nghttp2_session_get_last_proc_stream_id(ng), NGHTTP2_NO_ERROR, nullptr,
                        0);
  flush();
  maybe_finish();
}

void Impl::update_timer() {
  if (closed) return;
  if (streams.empty() && !writing) {
    tick_armed = false;
    timer.expire_after(cfg.timeouts.keepalive);
  } else if (!tick_armed) {
    tick_armed = true;
    timer.expire_after(1.0);
  }
}

// How long the connection may take none of the output in flight: as long as
// the most patient response waiting for it, else the server's write timeout.
double Impl::stalled_write_limit() const {
  double limit = batch_write_timeout;
  for (const auto& [id, s] : streams)
    if (s->resp_started && s->out.bytes > 0) limit = std::max(limit, no_limit_if_off(s->write_timeout));
  return limit > 0 ? limit : no_limit_if_off(cfg.timeouts.write);
}

// For the handler a write timeout is a lost client: the writes fail as closed.
void Impl::expire_batched(Clock::time_point now) {
  std::vector<int32_t> ids;
  auto dones = batch.take_expired(since(write_started, now), ids);
  for (int32_t id : ids)
    if (SStream* s = find(id)) lost_to_write_timeout(s);
  for (auto& d : dones) defer([d = std::move(d)] { d(Error::make(ErrorKind::closed, "response write timeout")); });
  for (int32_t id : ids)
    if (SStream* s = find(id)) write_timed_out(s);
}

void Impl::lost_to_write_timeout(SStream* s) {
  if (!s->ex) return;
  s->ex->lost_to(Loss::write_timeout);
  if (s->ex->peer_watched())
    defer([ex = s->ex] {
      if (ex->peer_watched()) ex->peer_lost();
    });
}

void Impl::write_timed_out(SStream* s) {
  if (s->write_expired) return;
  s->write_expired = true;
  lost_to_write_timeout(s);
  std::vector<h2::DoneFn> dones;
  s->out.fail_all(dones);
  if (s->head_done) dones.push_back(std::exchange(s->head_done, {}));
  if (s->finish_done) dones.push_back(std::exchange(s->finish_done, {}));
  for (auto& d : dones) defer([d = std::move(d)] { d(Error::make(ErrorKind::closed, "response write timeout")); });
  stream_timeout(s, "response write timeout");
}

void Impl::on_timer() {
  if (lingering) {  // the drain took too long: close (a late RST is the client's doing)
    finish_linger();
    return;
  }
  if (closed) return;
  auto now = Clock::now();
  if (writing && since(write_started, now) > stalled_write_limit()) {
    close_now(Error::make(ErrorKind::closed, "response write timeout"), Loss::write_timeout);
    return;
  }
  if (writing) {
    expire_batched(now);
    run_pending();
    if (closed) return;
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
      nghttp2_submit_goaway(ng, NGHTTP2_FLAG_NONE, nghttp2_session_get_last_proc_stream_id(ng), NGHTTP2_NO_ERROR,
                            nullptr, 0);
      flush();
      maybe_finish();
      if (!closed) timer.expire_after(1.0);  // bound the goodbye
    } else {
      close_now(Error::make(ErrorKind::timeout, "idle timeout"));
    }
    return;
  }
  tick_armed = false;
  // Ids, not pointers: a timeout resets its stream, which may run
  // on_stream_close (erasing streams) before the next one is handled.
  std::vector<int32_t> expired_body, expired_write;
  for (auto& [id, sp] : streams) {
    SStream* s = sp.get();
    if (!s->headers_done) {
      if (cfg.timeouts.request_header > 0 && since(s->begin_at, now) > cfg.timeouts.request_header) {
        // A header block left open blocks the whole connection.
        refused(RefusalReason::slow_head);
        close_now(Error::make(ErrorKind::timeout, "request header timeout"));
        return;
      }
      continue;
    }
    // (A dispatched reader waiting for body bytes has the exchange's own
    // body timeout.)
    const auto& to = cfg.timeouts;
    if (!s->dispatched && !s->dispatch_queued && !s->in_eof && !s->discard &&
        ((to.body_read > 0 && since(s->last_in, now) > to.body_read) ||
         (to.body_total > 0 && since(s->begin_at, now) > to.body_total)))
      expired_body.push_back(s->id);  // inline body that stopped arriving, or took too long, before dispatch
    else if (s->resp_started && !s->end_sent && !s->write_expired && s->awaits_output() && s->write_timeout > 0 &&
             since(s->last_out, now) > s->write_timeout)
      expired_write.push_back(s->id);
  }
  for (int32_t id : expired_body) {
    if (closed) return;
    if (SStream* s = find(id)) stream_timeout(s, "request body read timeout");
  }
  for (int32_t id : expired_write) {
    if (closed) return;
    if (SStream* s = find(id)) write_timed_out(s);
  }
  run_pending();
  update_timer();
  flush();
}

void Impl::stream_timeout(SStream* s, const char* why) {
  if (s->ex && !s->ex->body_finished()) {
    s->ex->body_fail(Error::make(ErrorKind::timeout, why));
    defer_pump(s->ex);
  }
  s->discard = true;
  settle(s);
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
  s->ex = std::make_shared<H2Exchange>(t->io(), core->engine, self(), this, id);
  auto& ex = *s->ex;
  ex.peer.address = peer_addr;
  ex.peer.port = peer_port;
  ex.peer.local_address = local_addr;
  ex.peer.local_port = local_port;
  ex.peer.listener = peer_listener;
  ex.peer.listener_tag = peer_listener_tag;
  ex.peer.tls = tls;
  ex.head.version_major = 2;
  ex.head.version_minor = 0;
  ex.head.keep_alive = true;
  ex.set_body_timeout(cfg.timeouts.body_read);
  ex.init_body_total(cfg.timeouts.body_total,
                     std::min<size_t>({cfg.limits.body_high_water, cfg.http2.initial_window_size,
                                       std::max<size_t>(cfg.http2.connection_window_size, 65535)}));
  ex.set_write_timeout(cfg.timeouts.write);
  s->write_timeout = cfg.timeouts.write;
  ex.init_body_limit(cfg.limits.max_body_size);
  streams.emplace(id, std::move(s));
  if (streams.size() == 1) update_timer();
}

int Impl::on_header(SStream* s, const nghttp2_frame* frame, std::string_view name, std::string_view value) {
  bool request = frame->headers.cat == NGHTTP2_HCAT_REQUEST && s->ex;
  bool ok = request ? s->fields.add(s->ex->head, cfg.limits, name, value)
                    : s->fields.add_trailer(cfg.limits, name, value);  // trailers are ignored
  if (ok) return 0;
  if (request) refused(RefusalReason::head_too_large);
  return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;  // far past the limit: reset the stream
}

void Impl::on_request_headers(SStream* s, bool end_stream) {
  s->headers_done = true;
  s->begin_at = s->last_in = Clock::now();  // from here on: of the body
  auto& ex = *s->ex;
  auto& h = ex.head;
  if (end_stream) {
    s->in_eof = true;
    ex.body_end();
  }
  s->reject = s->fields.finish(h, tls != nullptr, cfg.allowed_hosts);
  if (s->reject) {
    refused(refusal_of_status(s->reject.status));
    direct_response(s, s->reject.status, s->reject.reason);
    return;
  }
  if (h.method == "CONNECT") {  // extended CONNECT (plain CONNECT was rejected)
    // The stream payload is the tunnel: streamed through the body queue
    // (ExchangeStream), as on HTTP/3.
    s->tunnel = true;
    schedule_dispatch(s);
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
  if (s->body_refused) {
    nghttp2_session_consume_connection(ng, len);
    return;
  }
  s->received += len;
  s->last_in = Clock::now();
  auto& ex = *s->ex;
  // The cap applies once the application committed it (first read); until
  // then, flow control bounds what is buffered.
  uint64_t max_body = ex.body_limit_committed() ? ex.body_limit() : 0;
  if (!s->tunnel && max_body && s->received > max_body) {
    ex.body_fail(Error::make(ErrorKind::too_large, "request body too large"));
    // Only dispatched exchanges have a committed cap: the handler answers.
    defer_pump(s->ex);
    s->unconsumed += len;
    s->conn_owed += len;
    if (!s->resp_started) {
      s->body_refused = true;
      settle(s);
    } else {
      s->discard = true;
      settle(s);
      int32_t sid = s->id;
      defer([this, sid] { reset_stream(sid, NGHTTP2_CANCEL); });
    }
    return;
  }
  if (s->inline_body && !s->dispatched) {
    ex.body.append(reinterpret_cast<const char*>(data), len);
    nghttp2_session_consume(ng, id, len);
    return;
  }
  ex.body_append(reinterpret_cast<const char*>(data), len);  // coalesced into chunks
  s->unconsumed += len;
  s->conn_owed += len;
  settle(s);
  if (s->dispatched && ex.body_waiting()) defer_pump(s->ex);
}

void Impl::settle(SStream* s) {
  bool abandoned = !s->ex || s->discard;
  if (abandoned || s->body_refused) consume_connection(s, s->conn_owed);  // nobody will take the queued bytes
  if (s->unconsumed == 0) return;
  if (!abandoned && s->body_refused) return;
  if (!abandoned && s->ex->body_queued() > cfg.limits.body_high_water) return;
  nghttp2_session_consume_stream(ng, s->id, s->unconsumed);
  s->unconsumed = 0;
}

// Return connection-level credit for up to `n` queued bytes of `s` (taken
// by the application or discarded).
void Impl::consume_connection(SStream* s, size_t n) {
  n = std::min(n, s->conn_owed);
  if (n == 0) return;
  s->conn_owed -= n;
  nghttp2_session_consume_connection(ng, n);
}

void Impl::on_end_stream(SStream* s) {
  s->in_eof = true;
  s->last_in = Clock::now();
  if (!s->ex) return;
  s->ex->body_end();
  if (s->discard) return;
  if (!s->dispatched && s->inline_body) {
    s->ex->body_complete = true;
    schedule_dispatch(s);
    return;
  }
  if (s->dispatched) defer_pump(s->ex);
}

// nghttp2 reports only some of the errors for which it closes the connection.
void Impl::on_goaway_sent(uint32_t code) {
  if (fault_counted || code == NGHTTP2_NO_ERROR || code == NGHTTP2_INTERNAL_ERROR) return;
  refused(code == NGHTTP2_ENHANCE_YOUR_CALM ? RefusalReason::too_many_resets : RefusalReason::malformed);
}

void Impl::on_rst_received() {
  auto now = Clock::now();
  if (now - rst_window >= std::chrono::seconds(1)) {
    rst_window = now;
    rst_count = 0;
  }
  if (++rst_count <= cfg.http2.max_rst_per_second) return;
  // Once: more of them may have been read already.
  if (rst_count - 1 == cfg.http2.max_rst_per_second) {
    fault_counted = true;
    refused(RefusalReason::too_many_resets);
  }
  terminate(NGHTTP2_ENHANCE_YOUR_CALM);
}

void Impl::on_stream_close(int32_t id, uint32_t code) {
  auto it = streams.find(id);
  if (it == streams.end()) return;
  std::unique_ptr<SStream> s = std::move(it->second);
  streams.erase(it);
  // The stream is gone: its queued bytes no longer hold connection credit
  // (the application may still read them from the detached exchange).
  if (s->conn_owed) nghttp2_session_consume_connection(ng, s->conn_owed);
  Error err = h2_closed_error("stream closed");
  try {
    if (s->dispatched) --admitted;
    if (s->ex && s->dispatched && !s->end_sent) {
      if (!left_behind) left_behind = std::make_shared<std::atomic<uint32_t>>(0);
      s->ex->leave_behind(left_behind);
    }
    if (code != NGHTTP2_NO_ERROR) err.message = "stream reset (" + std::string(nghttp2_http2_strerror(code)) + ")";
    std::vector<h2::DoneFn> dones;
    s->out.fail_all(dones);
    if (s->head_done) dones.push_back(std::move(s->head_done));
    if (s->finish_done) dones.push_back(std::move(s->finish_done));
    for (auto& d : dones) defer([d = std::move(d), err]() mutable { d(err); });
  } catch (const std::bad_alloc&) {  // the session is over, and no longer knows this stream
    if (s->ex) {
      s->ex->detach();
      s->ex->abandon();
    }
    throw;
  }
  if (s->ex) release(s->ex, err);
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
  if (const uint32_t n = left_behind ? left_behind->load(std::memory_order_relaxed) : 0;
      n > 0 && n + admitted >= cfg.http2.max_concurrent_streams) {
    reset_stream(id, NGHTTP2_REFUSED_STREAM);  // the client may send it again
    return;
  }
  s->dispatched = true;
  ++admitted;
  auto ex = s->ex;
  if (!ex->body_complete && s->in_eof && !ex->body_failed() && ex->body_queued() <= cfg.limits.inline_body_limit &&
      !s->tunnel) {
    // Whole body arrived together with the headers: deliver it inline.
    ex->body_to_inline();
    consume_connection(s, s->conn_owed);  // handed over with the request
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

// ========================================================= H2ServerSession
H2ServerSession::H2ServerSession(std::shared_ptr<ServerCore> core, std::shared_ptr<Transport> t,
                                 std::shared_ptr<const TlsInfo> tls)
    : impl_(std::make_unique<Impl>(this, std::move(core), std::move(t), std::move(tls))) {
  io = &impl_->t->io();
}

H2ServerSession::~H2ServerSession() = default;

void H2ServerSession::start(std::string initial) { impl_->start(std::move(initial)); }
void H2ServerSession::graceful_shutdown() {
  impl_->step([this] { impl_->graceful_shutdown(); });
}
void H2ServerSession::force_close() {
  try {
    impl_->close_now(h2_closed_error("server shutdown"), Loss::stopped);
  }
  WH_RETHROW_FORCED_UNWIND
  catch (...) {  // as H1ServerConn::force_close()
    impl_->give_up();
  }
}
void H2ServerSession::give_up() { impl_->give_up(); }

}  // namespace wh
