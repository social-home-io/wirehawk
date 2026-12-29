// wirehawk core: HTTP/2 server exchanges and the response side of the
// session (see server_session_impl.hpp).
#include <charconv>
#include <utility>

#include "http2/server_session_impl.hpp"
#include "server/exchange_stream.hpp"
#include "websocket/websocket.hpp"

namespace wh {

// ================================================================ exchange
// A hook may detach this exchange (dropping owner_, the session's last
// owner) while the session is still working: each keeps its own reference.
void H2Exchange::do_respond(int status, Headers headers, Payload body, DoneCb done, bool notify_head) {
  auto keep = owner_;
  auto* impl = impl_;
  impl->step([&] { impl->respond(id_, status, std::move(headers), std::move(body), std::move(done), notify_head); });
}

void H2Exchange::do_start_response(int status, Headers headers, DoneCb done) {
  auto keep = owner_;
  auto* impl = impl_;
  impl->step([&] { impl->start_response(id_, status, std::move(headers), std::move(done)); });
}

void H2Exchange::do_write(Payload chunk, DoneCb done) {
  auto keep = owner_;
  auto* impl = impl_;
  impl->step([&] { impl->write(id_, std::move(chunk), std::move(done)); });
}

void H2Exchange::do_finish(Headers trailers, DoneCb done) {
  auto keep = owner_;
  auto* impl = impl_;
  impl->step([&] { impl->finish(id_, std::move(trailers), std::move(done)); });
}

void H2Exchange::do_abort(bool connection) {
  auto keep = owner_;
  auto* impl = impl_;  // the reset may detach this exchange
  impl->step([&] {
    impl->reset_stream(id_, NGHTTP2_INTERNAL_ERROR);
    if (connection) impl->abort_connection();
  });
}

std::function<void()> H2Exchange::connection_abort() {
  return [session = std::weak_ptr(owner_), impl = impl_] {
    if (auto keep = session.lock()) impl->step([&] { impl->abort_connection(); });
  };
}

bool H2Exchange::finish_resets() const noexcept {
  const SStream* s = impl_->find(id_);
  return s && s->out_remaining > 0;
}

std::shared_ptr<FileWorkers> H2Exchange::file_workers() const { return impl_->core->file_workers; }

const std::shared_ptr<WebSocketLimit>& H2Exchange::websocket_limit() const { return impl_->core->websockets; }

void H2Exchange::do_accept_websocket(Headers headers, WsOptions opts, WsCb cb) {
  auto keep = owner_;
  auto* impl = impl_;
  impl->step([&] {
    impl->accept_websocket(std::static_pointer_cast<H2Exchange>(shared_from_this()), std::move(headers), opts,
                           std::move(cb));
  });
}

void H2Exchange::on_out_of_memory() noexcept {
  auto keep = owner_;
  impl_->give_up();
}

void H2Exchange::on_body_consumed(size_t n) {
  auto keep = owner_;
  auto* impl = impl_;
  impl->step([&] { impl->body_taken(id_, n); });
}

void H2Exchange::on_body_rejected() {
  auto keep = owner_;
  auto* impl = impl_;
  impl->step([&] { impl->body_rejected(id_); });
}

// ========================================================= response side
bool Impl::build_head(const std::string& method, int status, const Headers& headers, int64_t body_size, h2::NvList& nv,
                      ResponseFraming& f) {
  char num[24];
  auto r = std::to_chars(num, num + sizeof(num), status);
  nv.add(":status", std::string(num, r.ptr));
  bool ok = build_response_head(cfg, method, status, headers, body_size, /*http1=*/false, alt_svc, f,
                                [&nv](std::string_view k, std::string_view v) {
                                  std::string name(k);
                                  to_lower_inplace(name);
                                  nv.add(std::move(name), std::string(v));
                                });
  if (!ok) return false;
  if (f.content_length >= 0) {
    r = std::to_chars(num, num + sizeof(num), f.content_length);
    nv.add("content-length", std::string(num, r.ptr));
  }
  return true;
}

int Impl::submit(SStream* s, h2::NvList& nv, bool with_body) {
  nghttp2_data_provider2 prd{};
  prd.source.ptr = nullptr;
  prd.read_callback = &Impl::read_cb;
  s->last_out = Clock::now();
  int rv = nghttp2_submit_response2(ng, s->id, nv.data(), nv.size(), with_body ? &prd : nullptr);
  flush();
  return rv;
}

void Impl::direct_response(SStream* s, int status, const char* msg) {
  if (s->resp_started) return;
  s->discard = true;
  std::string method;
  if (s->ex) {
    // The application never sees this stream (or loses it).
    method = s->ex->head.method;
    release(std::exchange(s->ex, nullptr), h2_closed_error());
  }
  settle(s);  // discarded: return all credit
  std::string body = std::string(msg ? msg : "") + "\n";
  h2::NvList nv;
  ResponseFraming f;
  Headers hs{{"content-type", "text/plain"}};
  hs.insert(hs.end(), cfg.error_headers.begin(), cfg.error_headers.end());
  s->resp_started = true;
  if (!build_head(method, status, hs, static_cast<int64_t>(body.size()), nv, f)) {
    reset_stream(s->id, NGHTTP2_INTERNAL_ERROR);  // never leave the stream without an answer
    return;
  }
  s->head_only = f.no_content;
  if (!f.no_content) s->out.push(Payload::from_string(std::move(body)), nullptr);
  s->out_eof = true;
  const int32_t id = s->id;  // submit() flushes: the stream may be gone afterwards
  if (submit(s, nv, !f.no_content) != 0) reset_stream(id, NGHTTP2_INTERNAL_ERROR);
}

void Impl::respond(int32_t id, int status, Headers headers, Payload body, h2::DoneFn done, bool notify_head) {
  SStream* s = find(id);
  if (closed || !s || !s->ex || s->resp_started) {
    if (done) done(Error::make(ErrorKind::invalid, "response already sent or stream closed"));
    return;
  }
  h2::NvList nv;
  ResponseFraming f;
  if (!build_head(s->ex->head.method, status, headers, static_cast<int64_t>(body.size), nv, f)) {
    if (done) done(Error::make(ErrorKind::invalid, "invalid status or header (CR/LF/NUL or bad name)"));
    // An access-log notification only observes the outcome. It cannot
    // submit a replacement or reset a rejected response.
    if (notify_head || !done) reset_stream(id, NGHTTP2_INTERNAL_ERROR);
    return;
  }
  s->head_only = f.no_content;
  s->resp_started = true;
  s->write_timeout = s->ex->write_timeout();
  (notify_head ? s->head_done : s->finish_done) = std::move(done);
  bool with_body = !s->head_only && body.size > 0;
  if (with_body) s->out.push(std::move(body), nullptr);
  s->out_eof = true;
  int rv = submit(s, nv, with_body);
  if (rv != 0) {
    // The stream may be gone (rst) by now; fail if we still own the callback.
    if (SStream* s2 = find(id)) {
      auto d = std::exchange(notify_head ? s2->head_done : s2->finish_done, {});
      reset_stream(id, NGHTTP2_INTERNAL_ERROR);
      if (d) d(Error::make(ErrorKind::closed, "http2: " + h2::error_string(rv)));
    }
  }
}

void Impl::start_response(int32_t id, int status, Headers headers, h2::DoneFn done) {
  SStream* s = find(id);
  if (closed || !s || !s->ex || s->resp_started) {
    if (done) done(Error::make(ErrorKind::invalid, "response already started or stream closed"));
    return;
  }
  h2::NvList nv;
  ResponseFraming f;
  if (!build_head(s->ex->head.method, status, headers, kStreamedBody, nv, f)) {
    if (done)
      done(Error::make(ErrorKind::invalid, "invalid status or header (CR/LF/NUL or bad name)"));
    else
      reset_stream(id, NGHTTP2_INTERNAL_ERROR);
    return;
  }
  s->head_only = f.no_content;
  s->resp_started = true;
  s->write_timeout = s->ex->write_timeout();
  s->out_remaining = f.no_content ? -1 : f.content_length;
  s->head_done = std::move(done);
  if (s->head_only) s->out_eof = true;
  int rv = submit(s, nv, !s->head_only);
  if (rv != 0) {
    if (SStream* s2 = find(id)) {
      auto d = std::exchange(s2->head_done, {});
      reset_stream(id, NGHTTP2_INTERNAL_ERROR);
      if (d) d(Error::make(ErrorKind::closed, "http2: " + h2::error_string(rv)));
    }
  }
}

void Impl::write(int32_t id, Payload chunk, h2::DoneFn done) {
  SStream* s = find(id);
  if (closed || !s || !s->resp_started || s->write_expired || (s->out_eof && !s->head_only)) {
    if (done) done(h2_closed_error("response not writable"));
    return;
  }
  if (s->out_remaining >= 0 && chunk.size > static_cast<uint64_t>(s->out_remaining)) {
    // Refused whole; finish() then resets the stream (shortfall).
    if (done) done(Error::make(ErrorKind::invalid, "write exceeds the declared Content-Length"));
    return;
  }
  if (s->head_only || chunk.empty()) {
    if (done) done({});
    return;
  }
  if (s->out_remaining >= 0) s->out_remaining -= static_cast<int64_t>(chunk.size);
  if (!s->awaits_output()) s->last_out = Clock::now();  // the wait for the client starts now
  s->out.push(std::move(chunk), std::move(done));
  resume(s);
}

void Impl::finish(int32_t id, Headers trailers, h2::DoneFn done) {
  SStream* s = find(id);
  if (closed || !s || !s->resp_started || s->write_expired || (s->out_eof && !s->head_only) || s->finish_done) {
    if (done) done(h2_closed_error("response not writable"));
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
  if (s->out_remaining > 0) {
    // Fewer bytes than declared: never end the stream as if complete.
    reset_stream(id, NGHTTP2_INTERNAL_ERROR);
    if (done) done(short_response_error());
    return;
  }
  if (!s->awaits_output()) s->last_out = Clock::now();
  s->out_eof = true;
  s->trailers = std::move(trailers);
  s->finish_done = std::move(done);
  resume(s);
}

void Impl::body_taken(int32_t id, size_t n) {
  SStream* s = find(id);
  if (!s || closed) return;
  if (!s->unconsumed && !s->conn_owed) return;
  consume_connection(s, n);
  settle(s);
  flush();
}

void Impl::body_rejected(int32_t id) {
  // Over the committed cap, as for a body that grows past it (on_data), or a read timed out.
  SStream* s = find(id);
  if (!s || closed || s->body_refused) return;
  if (!s->resp_started) {
    s->body_refused = true;  // the handler answers
    settle(s);
  } else {
    s->discard = true;
    settle(s);
    reset_stream(id, NGHTTP2_CANCEL);
  }
  flush();
}

void Impl::accept_websocket(const std::shared_ptr<H2Exchange>& ex, Headers headers, WsOptions opts, Exchange::WsCb cb) {
  SStream* s = find(ex->id());
  if (closed || !s) {
    cb(nullptr, h2_closed_error("stream closed"));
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
  ResponseFraming f;
  if (!build_head(ex->head.method, 200, headers, kStreamedBody, nv, f)) {
    cb(nullptr, Error::make(ErrorKind::invalid, "invalid handshake header"));
    return;
  }
  s->resp_started = true;
  submit(s, nv, true);
  opts.is_client = false;
  auto ws = WebSocket::create(std::make_shared<ExchangeStream>(ex), opts, "");
  ws->set_keepalive(core->engine);  // the application may hold it past the server's shutdown
  cb(ws, {});
  ws->start();
}

}  // namespace wh
