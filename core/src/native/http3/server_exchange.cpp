// wirehawk core: HTTP/3 server exchanges and the response side of a
// connection. See server_internal.hpp.
#include <charconv>

#include "http3/server_internal.hpp"
#include "server/exchange_stream.hpp"
#include "websocket/websocket.hpp"

namespace wh::h3::srv {

// ================================================================ exchange
H3Exchange::H3Exchange(IoThread& io, std::shared_ptr<H3ServerConn> c, int64_t stream_id)
    : Exchange(io, c->core_engine()), conn(std::move(c)), sid(stream_id) {
  credit_conn = conn;
  released = conn->released_streams;
}

H3Exchange::~H3Exchange() {
  if (!owes_credit) return;
  // May run on any thread (the application drops the last reference). Never
  // lock the connection here: if it went away meanwhile, this thread would
  // drop its last reference and run ~H3ServerConn (asio timers, ngtcp2)
  // outside its I/O thread. The Engine reference keeps io_ alive while
  // submitting; the connection is only locked on its own thread.
  released->fetch_add(1, std::memory_order_relaxed);
  auto give_back = [w = credit_conn] {
    if (auto c = w.lock()) c->step([&] { c->return_stream_credit(); });
  };
  auto engine = engine_.lock();
  if (!engine) return;  // the connection went with its engine
  try {
    if (io_.in_thread())
      give_back();
    else
      io_.submit(give_back);
  } catch (const std::bad_alloc&) {  // the next exchange, or the next packet, gives it back
  }
}

// The connection may close the stream (resetting `conn`) during a call:
// each hook keeps its own reference.
void H3Exchange::do_respond(int status, Headers headers, Payload body, DoneCb done, bool /*notify_head*/) {
  auto c = conn;
  c->step([&] { c->ex_respond(this, status, std::move(headers), std::move(body), std::move(done)); });
}

void H3Exchange::do_start_response(int status, Headers headers, DoneCb done) {
  auto c = conn;
  c->step([&] { c->ex_start(this, status, std::move(headers), std::move(done)); });
}

void H3Exchange::do_write(Payload chunk, DoneCb done) {
  auto c = conn;
  c->step([&] { c->ex_write(this, std::move(chunk), std::move(done)); });
}

void H3Exchange::do_write_ahead(Payload chunk, DoneCb done) {
  auto c = conn;
  c->step([&] { c->ex_write(this, std::move(chunk), std::move(done), /*until_acked=*/true); });
}

void H3Exchange::do_finish(Headers trailers, DoneCb done) {
  auto c = conn;
  c->step([&] { c->ex_finish(this, std::move(trailers), std::move(done)); });
}

void H3Exchange::do_abort(bool connection) {
  auto c = conn;
  c->step([&] {
    c->ex_abort(this, NGHTTP3_H3_INTERNAL_ERROR);
    if (connection) c->abort_connection();
  });
}

std::function<void()> H3Exchange::connection_abort() {
  return [w = std::weak_ptr(conn)] {
    if (auto c = w.lock()) c->step([&] { c->abort_connection(); });
  };
}

std::shared_ptr<FileWorkers> H3Exchange::file_workers() const { return conn->file_workers(); }

const std::shared_ptr<WebSocketLimit>& H3Exchange::websocket_limit() const { return conn->websocket_limit(); }

void H3Exchange::do_accept_websocket(Headers headers, WsOptions opts, WsCb cb) {
  auto c = conn;
  c->step([&] {
    c->ex_websocket(std::static_pointer_cast<H3Exchange>(shared_from_this()), std::move(headers), opts, std::move(cb));
  });
}

void H3Exchange::on_out_of_memory() noexcept {
  auto c = conn;
  c->out_of_memory();
}

void H3Exchange::on_body_consumed(size_t n) {
  auto c = conn;
  c->step([&] { c->ex_body_consumed(this, n); });
}

void H3Exchange::on_body_rejected() {
  auto c = conn;
  c->step([&] { c->ex_body_rejected(this); });
}

// ========================================================= response side
bool H3ServerConn::build_response(const std::string& method, int status, const Headers& headers, int64_t body_size,
                                  FieldList& out, ResponseFraming& f) {
  char num[24];
  auto r = std::to_chars(num, num + sizeof(num), status);
  out.add(":status", std::string_view(num, static_cast<size_t>(r.ptr - num)));
  // No Alt-Svc: the client is already on HTTP/3.
  bool ok = build_response_head(cfg_, method, status, headers, body_size, /*http1=*/false, /*alt_svc=*/false, f,
                                [&out](std::string_view k, std::string_view v) { out.add_lower(k, v); });
  if (!ok) return false;
  if (f.content_length >= 0) {
    r = std::to_chars(num, num + sizeof(num), f.content_length);
    out.add("content-length", std::string_view(num, static_cast<size_t>(r.ptr - num)));
  }
  return true;
}

void H3ServerConn::ex_respond(H3Exchange* ex, int status, Headers headers, Payload body, Exchange::DoneCb done) {
  if (ex->closed || ex->resp_started || !h3_ || !usable_state()) {
    if (done) done(Error::make(ErrorKind::invalid, "response already sent or stream closed"));
    return;
  }
  FieldList nv;
  ResponseFraming f;
  if (!build_response(ex->head.method, status, headers, static_cast<int64_t>(body.size), nv, f)) {
    if (done)
      done(Error::make(ErrorKind::invalid, "invalid status or header (CR/LF/NUL or bad name)"));
    else
      ex_abort(ex, NGHTTP3_H3_INTERNAL_ERROR);  // nobody to tell: don't leave the stream hanging
    return;
  }
  ex->resp_started = true;
  ex->head_only = f.no_content;
  bool no_body = ex->head_only || body.empty();
  nghttp3_data_reader dr{FromC<h3_read_data>::call};
  int rv;
  if (no_body) {
    rv = nghttp3_conn_submit_response(h3_, ex->sid, nv.nv.data(), nv.nv.size(), nullptr);
  } else {
    ex->last_out = Clock::now();
    ex->outq.push_back({std::move(body), nullptr});
    ex->resp_finished = true;
    ex->final_done = std::move(done);
    rv = nghttp3_conn_submit_response(h3_, ex->sid, nv.nv.data(), nv.nv.size(), &dr);
  }
  if (checked(rv) != 0) {
    ex->outq.clear();
    // NOLINTNEXTLINE(bugprone-use-after-move): with no_body it was not moved above
    auto d = no_body ? std::move(done) : std::move(ex->final_done);
    ex->final_done = nullptr;
    if (d) d(Error::make(ErrorKind::protocol, std::string("cannot submit response: ") + nghttp3_strerror(rv)));
    ex_abort(ex, NGHTTP3_H3_INTERNAL_ERROR);
    return;
  }
  if (no_body) {
    ex->resp_finished = true;
    ex->fin_read = true;
    stop_reading(ex);
    if (done) done({});
  }
  schedule_flush();
}

// Submits a streamed response head; the error is returned synchronously.
Error H3ServerConn::submit_head(H3Exchange* ex, int status, const Headers& headers) {
  if (ex->closed || ex->resp_started || !h3_ || !usable_state())
    return Error::make(ErrorKind::invalid, "response already started or stream closed");
  FieldList nv;
  ResponseFraming f;
  if (!build_response(ex->head.method, status, headers, kStreamedBody, nv, f))
    return Error::make(ErrorKind::invalid, "invalid status or header (CR/LF/NUL or bad name)");
  ex->resp_started = true;
  ex->head_only = f.no_content;
  ex->out_remaining = f.no_content ? -1 : f.content_length;
  nghttp3_data_reader dr{FromC<h3_read_data>::call};
  int rv = nghttp3_conn_submit_response(h3_, ex->sid, nv.nv.data(), nv.nv.size(), ex->head_only ? nullptr : &dr);
  if (checked(rv) != 0) {
    ex_abort(ex, NGHTTP3_H3_INTERNAL_ERROR);
    return Error::make(ErrorKind::protocol, std::string("cannot submit response: ") + nghttp3_strerror(rv));
  }
  if (ex->head_only) ex->fin_read = true;
  schedule_flush();
  return {};
}

void H3ServerConn::ex_start(H3Exchange* ex, int status, Headers headers, Exchange::DoneCb done) {
  Error e = submit_head(ex, status, headers);
  if (done)
    done(std::move(e));
  else if (e && !ex->resp_started && !ex->closed)  // the head could not be built
    ex_abort(ex, NGHTTP3_H3_INTERNAL_ERROR);
}

Error H3ServerConn::not_writable_error(const H3Exchange* ex) const {
  if (ex->close_err) return ex->close_err;
  if (!usable_state()) return closing_error();
  return closed_error("response not writable");
}

void H3ServerConn::ex_write(H3Exchange* ex, Payload chunk, Exchange::DoneCb done, bool until_acked) {
  if (ex->closed || ex->aborted || !ex->resp_started || ex->resp_finished || !usable_state()) {
    if (done) done(not_writable_error(ex));
    return;
  }
  if (ex->out_remaining >= 0 && chunk.size > static_cast<uint64_t>(ex->out_remaining)) {
    // Refused whole; finish() then resets the stream (shortfall).
    if (done) done(Error::make(ErrorKind::invalid, "write exceeds the declared Content-Length"));
    return;
  }
  if (ex->head_only || chunk.empty()) {
    if (done) done({});
    return;
  }
  if (ex->out_remaining >= 0) ex->out_remaining -= static_cast<int64_t>(chunk.size);
  if (ex->outq.empty() && ex->unacked == 0) ex->last_out = Clock::now();
  ex->outq.push_back({std::move(chunk), std::move(done), until_acked});
  checked(nghttp3_conn_resume_stream(h3_, ex->sid));
  schedule_flush();
}

void H3ServerConn::ex_finish(H3Exchange* ex, Headers trailers, Exchange::DoneCb done) {
  if (ex->closed || ex->aborted || !ex->resp_started || ex->resp_finished || !usable_state()) {
    if (done) done(not_writable_error(ex));
    return;
  }
  if (ex->out_remaining > 0) {
    // Fewer bytes than declared: never end the stream as if complete.
    ex_abort(ex, NGHTTP3_H3_INTERNAL_ERROR);
    if (done) done(short_response_error());
    return;
  }
  ex->resp_finished = true;
  if (ex->head_only) {
    stop_reading(ex);
    if (done) done({});
    return;
  }
  for_each_trailer(trailers, [ex](std::string_view k, std::string_view v) {
    std::string name(k);
    to_lower_inplace(name);
    ex->trailers.emplace_back(std::move(name), std::string(v));
  });
  ex->final_done = std::move(done);
  checked(nghttp3_conn_resume_stream(h3_, ex->sid));
  schedule_flush();
}

nghttp3_ssize H3ServerConn::read_data(H3Exchange* ex, nghttp3_vec* vec, size_t veccnt, uint32_t* pflags) {
  size_t n = 0;
  while (n < veccnt && !ex->outq.empty()) {
    auto& o = ex->outq.front();
    vec[n].base = reinterpret_cast<uint8_t*>(const_cast<char*>(o.data.data));
    vec[n].len = o.data.size;
    ++n;
    ex->unacked += o.data.size;
    H3Exchange::Inflight inf{std::move(o.data), 0, nullptr};
    if (o.done) {
      if (!o.until_acked && ex->unacked <= kSendHighWater)
        later([d = std::move(o.done)] { d({}); });
      else
        inf.done = std::move(o.done);
    }
    ex->inflight.push_back(std::move(inf));
    ex->outq.pop_front();
  }
  if (ex->outq.empty() && ex->resp_finished) {
    *pflags |= NGHTTP3_DATA_FLAG_EOF;
    ex->fin_read = true;
    if (!ex->trailers.empty()) {
      FieldList tl;
      for (auto& [k, v] : ex->trailers) tl.add(k, v);
      if (checked(nghttp3_conn_submit_trailers(h3_, ex->sid, tl.nv.data(), tl.nv.size())) == 0)
        *pflags |= NGHTTP3_DATA_FLAG_NO_END_STREAM;
    }
    auto it = streams_.find(ex->sid);
    if (it != streams_.end()) {
      later([this, sp = it->second] { stop_reading(sp.get()); });
      if (ex->inflight.empty() && n == 0 && ex->final_done) {
        later([d = std::move(ex->final_done)] { d({}); });
        ex->final_done = nullptr;
      }
    }
    return static_cast<nghttp3_ssize>(n);
  }
  if (n == 0) return NGHTTP3_ERR_WOULDBLOCK;
  return static_cast<nghttp3_ssize>(n);
}

void H3ServerConn::on_acked(H3Exchange* ex, uint64_t n) {
  ex->last_out = Clock::now();
  ex->unacked = ex->unacked >= n ? ex->unacked - n : 0;
  while (n > 0 && !ex->inflight.empty()) {
    auto& f = ex->inflight.front();
    size_t take = static_cast<size_t>(std::min<uint64_t>(n, f.data.size - f.acked));
    f.acked += take;
    n -= take;
    if (f.acked >= f.data.size) {
      if (f.done) later([d = std::move(f.done)] { d({}); });
      ex->inflight.pop_front();
    }
  }
  if (ex->fin_read && ex->inflight.empty() && ex->outq.empty() && ex->final_done) {
    later([d = std::move(ex->final_done)] { d({}); });
    ex->final_done = nullptr;
  }
}

void H3ServerConn::ex_abort(H3Exchange* ex, uint64_t code) {
  ex->aborted = true;
  if (ex->closed || !conn_ || !usable_state()) return;
  checked(ngtcp2_conn_shutdown_stream(conn_, 0, ex->sid, code));
  if (h3_) nghttp3_conn_shutdown_stream_write(h3_, ex->sid);
  if (!ex->body_finished()) {
    ex->body_fail(closed_error("stream aborted"));
    ex->pump();
  }
  release_body_credit(ex);
  schedule_flush();
  if (!has_live_streams()) arm_idle();  // see has_live_streams()
}

void H3ServerConn::abort_connection() {
  if (closed() || !usable_state()) return;
  close_application(NGHTTP3_H3_INTERNAL_ERROR, "aborted");
}

nghttp3_ssize H3ServerConn::h3_read_data(nghttp3_conn*, int64_t, nghttp3_vec* vec, size_t veccnt, uint32_t* pflags,
                                         void* ud, void* sud) {
  if (!sud) {
    *pflags |= NGHTTP3_DATA_FLAG_EOF;
    return 0;
  }
  return S(ud)->read_data(static_cast<H3Exchange*>(sud), vec, veccnt, pflags);
}

int H3ServerConn::h3_acked_stream_data(nghttp3_conn*, int64_t, uint64_t datalen, void* ud, void* sud) {
  if (sud) S(ud)->on_acked(static_cast<H3Exchange*>(sud), datalen);
  return 0;
}

void H3ServerConn::send_error_response(const std::shared_ptr<H3Exchange>& ex, int status, const std::string& why) {
  if (ex->closed || ex->resp_started || ex->aborted) return;
  Headers hs{{"content-type", "text/plain"}};
  hs.insert(hs.end(), cfg_.error_headers.begin(), cfg_.error_headers.end());
  ex_respond(ex.get(), status, std::move(hs), Payload::from_string(why + "\n"), nullptr);
  stop_reading(ex.get());
}

void H3ServerConn::ex_body_rejected(H3Exchange* ex) {
  if (ex->resp_started) {
    stop_reading(ex);
    return;
  }
  ex->body_refused = true;  // the handler answers
  release_body_credit(ex);
}

void H3ServerConn::ex_websocket(const std::shared_ptr<H3Exchange>& ex, Headers headers, WsOptions opts,
                                Exchange::WsCb cb) {
  if (ex->closed || ex->resp_started || !h3_) {
    cb(nullptr, Error::make(ErrorKind::invalid, "cannot accept websocket: response started or stream closed"));
    return;
  }
  if (ex->head.method != "CONNECT" || !iequals(ex->head.protocol, "websocket") || !cfg_.http3.enable_connect_protocol) {
    cb(nullptr, Error::make(ErrorKind::invalid, "not an RFC 9220 WebSocket request"));
    return;
  }
  if (Error e = submit_head(ex.get(), 200, headers)) {
    cb(nullptr, std::move(e));
    return;
  }
  opts.is_client = false;
  auto ws = WebSocket::create(std::make_shared<ExchangeStream>(ex), opts, std::string());
  ws->set_keepalive(core_->engine);  // the application may hold it past the server's shutdown
  cb(ws, {});
  ws->start();
}

}  // namespace wh::h3::srv
