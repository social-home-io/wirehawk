#include "http1/client_conn.hpp"

#include <algorithm>
#include <charconv>
#include <cstring>

namespace wh {

namespace {
bool valid_target(std::string_view t) {
  if (t.empty()) return false;
  for (unsigned char c : t)
    if (c <= 0x20 || c == 0x7f) return false;  // no whitespace / control chars
  return true;
}

bool is_framing_header(std::string_view k) {
  return iequals(k, "content-length") || iequals(k, "transfer-encoding") || iequals(k, "connection") ||
         iequals(k, "keep-alive") || iequals(k, "upgrade") || iequals(k, "te") ||
         iequals(k, "proxy-connection");
}

bool method_has_body_semantics(std::string_view m) { return m == "POST" || m == "PUT" || m == "PATCH"; }
}  // namespace

struct H1ClientCallbacks {
  static H1ClientConn* self(llhttp_t* p) { return static_cast<H1ClientConn*>(p->data); }
  static int on_message_begin(llhttp_t* p) {
    auto* c = self(p);
    c->headers_.clear();
    c->reason_.clear();
    c->field_.clear();
    c->value_.clear();
    c->head_bytes_ = 0;
    return 0;
  }
  static int on_header_field(llhttp_t* p, const char* at, size_t n) {
    auto* c = self(p);
    c->head_bytes_ += n;
    if (c->head_bytes_ > c->opts_.limits.max_header_size) return -1;
    c->field_.append(at, n);
    return 0;
  }
  static int on_header_value(llhttp_t* p, const char* at, size_t n) {
    auto* c = self(p);
    c->head_bytes_ += n;
    if (c->head_bytes_ > c->opts_.limits.max_header_size) return -1;
    c->value_.append(at, n);
    return 0;
  }
  static int on_header_value_complete(llhttp_t* p) {
    auto* c = self(p);
    if (c->headers_.size() >= c->opts_.limits.max_headers) return -1;
    c->headers_.emplace_back(std::move(c->field_), std::move(c->value_));
    c->field_.clear();
    c->value_.clear();
    return 0;
  }
  static int on_headers_complete(llhttp_t* p) {
    auto* c = self(p);
    int status = p->status_code;
    if (!c->cur_) return -1;
    if (status >= 100 && status < 200) return 0;  // informational: skipped
    // Only "chunked" is implemented; anything else (gzip, chunked) would hand
    // out a body that is still encoded.
    size_t codings = 0;
    for (auto& [k, v] : c->headers_) {
      if (!iequals(k, "transfer-encoding")) continue;
      std::string_view tv = v;
      while (!tv.empty() && (tv.front() == ' ' || tv.front() == '\t')) tv.remove_prefix(1);
      while (!tv.empty() && (tv.back() == ' ' || tv.back() == '\t')) tv.remove_suffix(1);
      if (++codings > 1 || !iequals(tv, "chunked")) {
        c->fail_current(Error::make(ErrorKind::protocol, "invalid HTTP response: unsupported transfer coding"), true);
        return -1;
      }
    }
    c->head_done_ = true;
    if (auto owner = c->owner.lock()) {
      for (auto& [k, v] : c->headers_)
        if (iequals(k, "alt-svc")) owner->alt_svc(c->origin, v);
    }
    if (!c->cur_->deliver_head(status, std::move(c->headers_), p->http_minor == 0 ? "1.0" : "1.1", c->tls_,
                               c->remote_addr_, c->remote_port_, std::move(c->reason_)))
      return -1;
    c->headers_.clear();
    if (c->cur_->req.stream) {
      std::weak_ptr<ClientConn> weak = c->shared_from_this();
      std::weak_ptr<PendingRequest> wpr = c->cur_;
      c->cur_->set_on_drain([weak] {
        auto s = std::static_pointer_cast<H1ClientConn>(weak.lock());
        if (!s || !s->cur_ || !s->cur_->release()) return;
        s->step([&] {
          s->cur_->arm_deadline();
          s->do_read();
        });
      });
      c->cur_->set_on_cancel([weak, wpr] {
        auto s = std::static_pointer_cast<H1ClientConn>(weak.lock());
        auto p = wpr.lock();
        if (s && p && s->cur_ == p)
          s->fail_current(Error::make(ErrorKind::cancelled, "response closed before completion"), true);
      });
    }
    if (c->cur_->req.method == "HEAD") return 1;  // no body follows
    return 0;
  }
  static int on_body(llhttp_t* p, const char* at, size_t n) {
    auto* c = self(p);
    if (!c->cur_ || !c->cur_->deliver_data(at, n)) return -1;
    return 0;
  }
  static int on_message_complete(llhttp_t* p) {
    auto* c = self(p);
    int status = p->status_code;
    if (status >= 100 && status < 200 && status != 101) return 0;  // wait for the final response
    c->keep_alive_ = c->keep_alive_ && llhttp_should_keep_alive(p) != 0;
    return HPE_PAUSED;
  }
  static const llhttp_settings_t& settings() {
    static const llhttp_settings_t s = [] {
      llhttp_settings_t st;
      llhttp_settings_init(&st);
      st.on_message_begin = on_message_begin;
      st.on_header_field = on_header_field;
      st.on_header_value = on_header_value;
      st.on_header_value_complete = on_header_value_complete;
      st.on_headers_complete = on_headers_complete;
      st.on_status = [](llhttp_t* p, const char* at, size_t n) {
        auto& reason = self(p)->reason_;
        for (size_t i = 0; i < n && reason.size() < 256; ++i) {
          unsigned char ch = at[i];
          if (ch >= 32 && (ch < 127 || ch >= 160)) reason += at[i];
        }
        return 0;
      };
      st.on_body = on_body;
      st.on_message_complete = on_message_complete;
      return st;
    }();
    return s;
  }
};

H1ClientConn::H1ClientConn(std::shared_ptr<Transport> t, std::shared_ptr<const TlsInfo> tls, Origin o,
                           H1ClientOptions opts, std::weak_ptr<ConnOwner> own)
    : t_(std::move(t)), tls_(std::move(tls)), opts_(std::move(opts)) {
  origin = std::move(o);
  owner = std::move(own);
  remote_addr_ = t_->remote_address();
  remote_port_ = t_->remote_port();
  llhttp_init(&parser_, HTTP_RESPONSE, &H1ClientCallbacks::settings());
  parser_.data = this;
  rbuf_ = std::make_unique_for_overwrite<char[]>(rcap_);
}

H1ClientConn::~H1ClientConn() = default;

void H1ClientConn::start() {
  // The write timeout bounds a stalled upload, not the whole request: every
  // bit of progress re-arms it.
  std::weak_ptr<ClientConn> weak = shared_from_this();
  t_->set_write_progress([weak] {
    auto s = std::static_pointer_cast<H1ClientConn>(weak.lock());
    if (!s || !s->writing_ || !s->cur_ || s->cur_->done()) return;
    s->step([&] { s->cur_->arm_deadline(); });
  });
  if (t_->ssl())
    t_->set_on_lost([weak] {
      if (auto s = std::static_pointer_cast<H1ClientConn>(weak.lock())) s->out_of_memory();
    });
  do_read();
}

void H1ClientConn::out_of_memory() {
  auto keep = shared_from_this();
  fail_current(no_memory_error(), true);
}

// The server also makes progress while the socket has no room yet, and after
// the last bytes went into it. Called before each write with a part of a body.
void H1ClientConn::watch_taken() {
  if (!taken_)
    taken_ = std::make_unique<TakenWatch>(
        *t_,
        [this](uint64_t) {
          auto keep = shared_from_this();
          step([&] {
            if (body_timeout() > 0) cur_->arm_deadline();
          });
        },
        [this](uint64_t) { return body_timeout(); });
  taken_->start(body_timeout());
}

// How long the server may take nothing of the current request's body (0: no
// limit, or no body).
double H1ClientConn::body_timeout() const {
  return cur_ && !cur_->done() && (cur_->req.has_body || cur_->req.upload) ? cur_->stall_timeout() : 0;
}

std::string H1ClientConn::serialize(const ClientRequest& r, Error& err) {
  if (!is_token(r.method)) {
    err = Error::make(ErrorKind::invalid, "invalid HTTP method");
    return {};
  }
  if (!valid_target(r.target)) {
    err = Error::make(ErrorKind::invalid, "invalid request target (whitespace or control characters)");
    return {};
  }
  std::string out;
  out.reserve(128 + r.headers.size() * 48);
  out += r.method;
  out += ' ';
  if (opts_.absolute_form) {
    out += origin.scheme;
    out += "://";
    out += origin.authority();
  }
  out += r.target;
  out += " HTTP/1.1\r\n";
  bool has_host = false;
  for (auto& [k, v] : r.headers) {
    if (!is_token(k) || !is_valid_field_value(v)) {
      err = Error::make(ErrorKind::invalid, "invalid header name or value: " + printable(k, 64));
      return {};
    }
    if (is_framing_header(k)) continue;
    if (iequals(k, "host")) has_host = true;
  }
  if (!has_host) {
    out += "Host: ";
    out += origin.authority();
    out += "\r\n";
  }
  for (auto& [k, v] : r.headers) {
    if (is_framing_header(k)) continue;
    out += k;
    out += ": ";
    out += v;
    out += "\r\n";
  }
  if (opts_.force_close) out += "Connection: close\r\n";
  if (opts_.absolute_form && !opts_.proxy_authorization.empty()) {
    out += "Proxy-Authorization: ";
    out += opts_.proxy_authorization;
    out += "\r\n";
  }
  if (r.upload) {
    if (r.upload->length.empty()) out += "Transfer-Encoding: chunked\r\n";
    else out += "Content-Length: " + r.upload->length + "\r\n";
  } else if (r.has_body || method_has_body_semantics(r.method)) {
    char num[24];
    auto res = std::to_chars(num, num + sizeof(num), r.body.size);
    out += "Content-Length: ";
    out.append(num, res.ptr);
    out += "\r\n";
  }
  out += "\r\n";
  return out;
}

void H1ClientConn::submit(std::shared_ptr<PendingRequest> pr) {
  if (!t_->io().in_thread()) {  // connection state is owned by its I/O thread
    auto self = shared_from_this();
    t_->io().submit([self, pr = std::move(pr)]() mutable { self->submit(std::move(pr)); });
    return;
  }
  if (closed_ || cur_) {
    pr->fail(Error::make(ErrorKind::closed, "connection not usable"));
    return;
  }
  Error err;
  out_head_ = serialize(pr->req, err);
  if (opts_.force_close) keep_alive_ = false;  // closed once this response ended
  if (err) {
    pr->fail(err);
    if (auto o = owner.lock()) o->conn_available(this);
    return;
  }
  cur_ = std::move(pr);
  head_done_ = false;
  got_bytes_ = false;
  llhttp_init(&parser_, HTTP_RESPONSE, &H1ClientCallbacks::settings());
  parser_.data = this;

  step([&] {
    std::weak_ptr<ClientConn> weak = shared_from_this();
    std::weak_ptr<PendingRequest> wpr = cur_;
    cur_->deadline.on_expire([weak, wpr] {
      auto s = std::static_pointer_cast<H1ClientConn>(weak.lock());
      auto p = wpr.lock();
      if (!s || !p || s->cur_ != p) return;
      s->step([&] {
        if (s->taken_ && !s->write_error_) {
          s->taken_->look();
          if (p->deadline.is_set()) return;  // the server took something since the last look
        }
        s->fail_current(s->write_error_ && !s->got_bytes_ ? s->write_error_ : p->timeout_error(), true);
      });
    });
    // Cancelled by the application: the response can no longer be skipped
    // reliably, so the connection goes (and frees its pool slot).
    cur_->set_abort([weak, wpr] {
      auto s = std::static_pointer_cast<H1ClientConn>(weak.lock());
      auto p = wpr.lock();
      if (s && p && s->cur_ == p) s->fail_current(Error::make(ErrorKind::cancelled, "request cancelled"), true);
    });

    std::vector<asio::const_buffer> bufs;
    bufs.emplace_back(out_head_.data(), out_head_.size());
    if (cur_->req.has_body && cur_->req.body.size) bufs.emplace_back(cur_->req.body.data, cur_->req.body.size);
    cur_->sent_any = true;
    writing_ = true;
    cur_->request_starts();
    cur_->arm_deadline();
    if (cur_->req.has_body || cur_->req.upload) watch_taken();
    auto self = std::static_pointer_cast<H1ClientConn>(shared_from_this());
    auto pr_keep = cur_;
    t_->write(bufs, [self, pr_keep](const asio::error_code& ec, size_t) {
      // Cleared first: the response may have completed (and the connection
      // been closed) while this write was still in flight.
      self->writing_ = false;
      if (self->cur_ != pr_keep) return;
      self->step([&] {
        if (ec) {
          throw_if_no_memory(ec);
          self->write_failed(Error::make(ErrorKind::closed, "write failed: " + ec.message()));
          return;
        }
        if (pr_keep->req.upload && !pr_keep->done()) {
          self->writing_ = true;
          self->pull_upload();
          return;
        }
        if (!pr_keep->done()) {
          pr_keep->request_sent();
          pr_keep->arm_deadline();
        }
      });
    });
    do_read();
  });
}

void H1ClientConn::pull_upload() {
  std::weak_ptr<ClientConn> weak = shared_from_this();
  std::weak_ptr<PendingRequest> request = cur_;
  cur_->await_producer();
  cur_->req.upload->pull(t_->io(), [weak, request](Payload chunk) {
    auto s = std::static_pointer_cast<H1ClientConn>(weak.lock());
    auto pr = request.lock();
    if (!s || !pr || s->cur_ != pr || pr->done()) return;
    s->step([&] {
      pr->await_write();
      bool eof = chunk.empty();
      bool chunked = s->cur_->req.upload->length.empty();
      auto done = [s, pr, eof, chunk](const asio::error_code& ec, size_t) {
        if (s->cur_ != pr || pr->done()) return;
        s->step([&] {
          if (ec) {
            throw_if_no_memory(ec);
            s->write_failed(Error::make(ErrorKind::closed, "upload failed: " + ec.message()));
          } else if (eof) {
            s->writing_ = false;
            pr->upload_complete();
            pr->arm_deadline();
          } else {
            s->pull_upload();
          }
        });
      };
      if (!chunked && eof) return done({}, 0);
      std::vector<asio::const_buffer> bufs;
      if (chunked) {
        char num[24];
        auto res = std::to_chars(num, num + sizeof(num), chunk.size, 16);
        s->out_head_.assign(num, res.ptr);
        s->out_head_ += "\r\n";
        bufs.emplace_back(asio::buffer(s->out_head_));
      }
      if (!eof) bufs.emplace_back(chunk.data, chunk.size);
      if (chunked) bufs.emplace_back("\r\n", 2);
      s->watch_taken();
      s->t_->write(bufs, std::move(done));
    });
  });
}

void H1ClientConn::write_failed(Error e) {
  // The server may have answered early (413, 401) and closed. Its answer can
  // still be in the socket's receive buffer: read until it is complete, or
  // until the read side ends as well, which fails the request.
  writing_ = false;
  keep_alive_ = false;
  write_error_ = std::move(e);
  t_->stop_sending();
  auto pr = cur_;
  if (!pr->done()) pr->upload_dropped();
}

void H1ClientConn::do_read() {
  if (reading_ || closed_) return;
  if (cur_ && cur_->head_delivered() && !cur_->wants_more()) {
    cur_->hold_back();
    cur_->arm_deadline();
    return;
  }
  reading_ = true;
  auto self = std::static_pointer_cast<H1ClientConn>(shared_from_this());
  t_->read_some(asio::buffer(rbuf_.get(), rcap_),
                [self](const asio::error_code& ec, size_t n) { self->step([&] { self->on_read(ec, n); }); });
}

void H1ClientConn::on_read(const asio::error_code& ec, size_t n) {
  reading_ = false;
  if (closed_) return;
  if (ec) {
    throw_if_no_memory(ec);
    if (!cur_) {
      shutdown(Error::make(ErrorKind::closed, "connection closed by peer"));
      return;
    }
    // EOF may legitimately terminate a close-delimited body (a reset never
    // does, nor TLS without close_notify). llhttp then completes the message:
    // on_message_complete pauses.
    if (ec == asio::error::eof && got_bytes_ && head_done_ && llhttp_get_errno(&parser_) == HPE_OK &&
        llhttp_finish(&parser_) == HPE_PAUSED) {
      keep_alive_ = false;
      finish_response();
      return;
    }
    if (!got_bytes_ && served_ > 0) {
      // Stale keep-alive connection: let the pool retry on a fresh one.
      auto pr = std::move(cur_);
      cur_.reset();
      closed_ = true;
      t_->close();
      auto o = owner.lock();
      retry_or_fail(pr, write_error_ ? std::move(write_error_) : Error::make(ErrorKind::closed, "connection closed before response"),
                    false);
      if (o) o->conn_closed(this);
      return;
    }
    fail_current(write_error_ && !got_bytes_
                     ? write_error_
                     : Error::make(ErrorKind::closed, "connection closed before response completed"),
                 true);
    return;
  }
  if (!cur_) {
    shutdown(Error::make(ErrorKind::protocol, "unexpected data on idle connection"));
    return;
  }
  got_bytes_ = true;
  if (!cur_->done()) {
    // The server answers, possibly before the upload finished.
    cur_->server_spoke();
  }
  llhttp_errno_t err = llhttp_execute(&parser_, rbuf_.get(), n);
  if (err == HPE_PAUSED) {
    const char* pos = llhttp_get_error_pos(&parser_);
    if (pos != rbuf_.get() + n) keep_alive_ = false;  // trailing garbage: don't reuse
    finish_response();
    return;
  }
  if (err == HPE_PAUSED_UPGRADE) {
    keep_alive_ = false;
    finish_response();
    return;
  }
  if (err != HPE_OK) {
    if (!cur_) return;  // already failed in a callback
    std::string reason = llhttp_get_error_reason(&parser_) ? llhttp_get_error_reason(&parser_) : "parse error";
    fail_current(Error::make(head_bytes_ > opts_.limits.max_header_size ? ErrorKind::too_large : ErrorKind::protocol,
                             "invalid HTTP response: " + reason),
                 true);
    return;
  }
  do_read();
}

void H1ClientConn::finish_response() {
  auto pr = std::move(cur_);
  cur_.reset();
  ++served_;
  idle_since = Clock::now();
  auto self = shared_from_this();
  // The server answered before the request body was fully written (e.g. an
  // early 401/413): the rest of the body is still going out on this socket,
  // so it must not carry another request. Close it instead of pooling it.
  if (writing_) keep_alive_ = false;
  if (!keep_alive_) {
    closed_ = true;
    t_->close();
  }
  try {
    pr->deliver_end({});
  } catch (const std::bad_alloc&) {
    pr->fail(no_memory_error());
  }
  auto o = owner.lock();
  if (closed_) {
    if (o) o->conn_closed(this);
    return;
  }
  do_read();  // watch the idle connection for server-side close
  if (o) o->conn_available(this);
}

void H1ClientConn::fail_current(Error e, bool close_conn) {
  auto keep = shared_from_this();
  auto pr = std::move(cur_);
  cur_.reset();
  if (close_conn) {
    closed_ = true;
    t_->close();
  }
  if (pr) pr->fail(std::move(e));
  if (auto o = owner.lock()) {
    if (closed_)
      o->conn_closed(this);
    else
      o->conn_available(this);
  }
}

void H1ClientConn::shutdown(Error e) {
  if (closed_) return;
  auto keep = shared_from_this();
  closed_ = true;
  t_->close();
  auto pr = std::move(cur_);
  cur_.reset();
  if (pr) pr->fail(std::move(e));
  if (auto o = owner.lock()) o->conn_closed(this);
}

void H1ClientConn::close() {
  if (!t_->io().in_thread()) {
    auto self = shared_from_this();
    t_->io().submit([self] { self->close(); });
    return;
  }
  shutdown(Error::make(ErrorKind::cancelled, "connection closed"));
}

// ======================================================================
// WebSocket client handshake
// ======================================================================
namespace {
struct WsHs : std::enable_shared_from_this<WsHs> {
  std::shared_ptr<Transport> t;
  std::shared_ptr<const TlsInfo> tls;
  WsOptions opts;
  WsHandshakeCb cb;
  std::string key;
  std::string out;
  llhttp_t parser{};
  llhttp_settings_t settings{};
  std::string field, value;
  Headers headers;
  size_t head_bytes = 0;
  bool head_done = false;
  int status = 0;
  char buf[16384];
  std::string leftover, refusal;
  std::shared_ptr<asio::steady_timer> timer;
  bool finished = false;

  void done(std::shared_ptr<WebSocket> ws, std::shared_ptr<ClientResponse> r, std::string ext, Error e) {
    if (finished) return;
    finished = true;
    if (timer) timer->cancel();
    t->set_on_lost(nullptr);
    if (e) t->close();
    auto c = std::move(cb);
    c(std::move(ws), std::move(r), std::move(ext), std::move(e));
  }

  template <class F>
  void step(F&& f) {
    try {
      f();
    } catch (const std::bad_alloc&) {
      done(nullptr, nullptr, {}, no_memory_error());
    }
  }
};

void read_answer(const std::shared_ptr<WsHs>& hs);

void on_answer(const std::shared_ptr<WsHs>& hs, const asio::error_code& ec, size_t n) {
  if (hs->finished) return;
  if (ec && !hs->head_done) {
    throw_if_no_memory(ec);
    hs->done(nullptr, nullptr, {}, Error::make(ErrorKind::closed, "connection closed during websocket handshake"));
    return;
  }
  llhttp_errno_t err = ec ? HPE_OK : llhttp_execute(&hs->parser, hs->buf, n);
  if (err == HPE_OK && !ec) {
    read_answer(hs);
    return;
  }
  if (err != HPE_OK && err != HPE_PAUSED && err != HPE_PAUSED_UPGRADE) {
    hs->done(nullptr, nullptr, {}, Error::make(ErrorKind::protocol, "invalid websocket handshake response"));
    return;
  }
  const char* pos = err == HPE_OK ? hs->buf + n : llhttp_get_error_pos(&hs->parser);
  hs->leftover.assign(pos, static_cast<size_t>(hs->buf + n - pos));
  auto resp = std::make_shared<ClientResponse>();
  resp->status = hs->status;
  resp->version = "1.1";
  resp->headers = hs->headers;
  resp->tls = hs->tls;
  resp->remote_address = hs->t->remote_address();
  resp->remote_port = hs->t->remote_port();
  if (hs->status != 101) {
    resp->body = std::move(hs->refusal);
    hs->done(nullptr, resp, {},
             Error::make(ErrorKind::protocol, "websocket handshake rejected with status " + std::to_string(hs->status)));
    return;
  }
  bool upgrade_ok = false, conn_ok = false, accept_ok = false;
  std::string ext;
  int ext_count = 0;
  std::string expected = ws::accept_key(hs->key);
  for (auto& [k, v] : hs->headers) {
    if (iequals(k, "upgrade") && iequals(v, "websocket")) upgrade_ok = true;
    if (iequals(k, "connection") && v.size() >= 7) {
      std::string lv = v;
      to_lower_inplace(lv);
      if (lv.find("upgrade") != std::string::npos) conn_ok = true;
    }
    if (iequals(k, "sec-websocket-accept") && v == expected) accept_ok = true;
    if (iequals(k, "sec-websocket-extensions")) {
      ext = v;
      ++ext_count;
    }
  }
  if (!upgrade_ok || !conn_ok || !accept_ok) {
    hs->done(nullptr, resp, {}, Error::make(ErrorKind::protocol, "invalid websocket handshake (Upgrade/Connection/Accept)"));
    return;
  }
  WsOptions o2 = hs->opts;
  o2.compress = false;
  if (!ext.empty()) {
    if (ext_count > 1 || !hs->opts.compress || !ws::accept_deflate_client(ext, o2)) {
      hs->done(nullptr, resp, {}, Error::make(ErrorKind::protocol, "server selected an unsupported websocket extension"));
      return;
    }
  }
  auto sock = WebSocket::create(hs->t, o2, std::move(hs->leftover));
  hs->done(sock, resp, ext, {});
  try {
    sock->start();
  } catch (const std::bad_alloc&) {
    sock->give_up();  // it has gone to the caller
  }
}

void read_answer(const std::shared_ptr<WsHs>& hs) {
  hs->t->read_some(asio::buffer(hs->buf), [hs](const asio::error_code& ec, size_t n) {
    hs->step([&] { on_answer(hs, ec, n); });
  });
}
}  // namespace

void h1_websocket_handshake(std::shared_ptr<Transport> t, std::shared_ptr<const TlsInfo> tls,
                            const ClientRequest& req, WsOptions opts, WsHandshakeCb cb) {
  auto hs = std::make_shared<WsHs>();
  hs->t = std::move(t);
  hs->tls = std::move(tls);
  hs->opts = opts;
  hs->opts.is_client = true;
  hs->cb = std::move(cb);
  hs->key = ws::make_key();
  std::string& o = hs->out;
  if (!valid_target(req.target)) {
    hs->done(nullptr, nullptr, {}, Error::make(ErrorKind::invalid, "invalid request target"));
    return;
  }
  o = "GET " + req.target + " HTTP/1.1\r\n";
  bool has_host = false;
  for (auto& [k, v] : req.headers) {
    if (!is_token(k) || !is_valid_field_value(v)) {
      hs->done(nullptr, nullptr, {}, Error::make(ErrorKind::invalid, "invalid header: " + printable(k, 64)));
      return;
    }
    if (iequals(k, "host")) has_host = true;
  }
  if (!has_host) o += "Host: " + req.origin.authority() + "\r\n";
  o += "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + hs->key + "\r\n";
  if (opts.compress) o += "Sec-WebSocket-Extensions: " + ws::deflate_offer(opts) + "\r\n";
  for (auto& [k, v] : req.headers) {
    if (is_framing_header(k) || iequals(k, "sec-websocket-key") || iequals(k, "sec-websocket-version") ||
        iequals(k, "sec-websocket-extensions"))
      continue;
    o += k + ": " + v + "\r\n";
  }
  o += "\r\n";

  llhttp_settings_init(&hs->settings);
  hs->settings.on_header_field = [](llhttp_t* p, const char* at, size_t n) {
    auto* h = static_cast<WsHs*>(p->data);
    h->head_bytes += n;
    if (h->head_bytes > 64 * 1024) return -1;
    h->field.append(at, n);
    return 0;
  };
  hs->settings.on_header_value = [](llhttp_t* p, const char* at, size_t n) {
    auto* h = static_cast<WsHs*>(p->data);
    h->head_bytes += n;
    if (h->head_bytes > 64 * 1024) return -1;
    h->value.append(at, n);
    return 0;
  };
  hs->settings.on_header_value_complete = [](llhttp_t* p) {
    auto* h = static_cast<WsHs*>(p->data);
    if (h->headers.size() > 256) return -1;
    h->headers.emplace_back(std::move(h->field), std::move(h->value));
    h->field.clear();
    h->value.clear();
    return 0;
  };
  hs->settings.on_headers_complete = [](llhttp_t* p) {
    auto* h = static_cast<WsHs*>(p->data);
    h->status = p->status_code;
    h->head_done = true;
    return h->status == 101 ? 2 : 0;
  };
  hs->settings.on_body = [](llhttp_t* p, const char* at, size_t n) {
    auto& body = static_cast<WsHs*>(p->data)->refusal;
    constexpr size_t cap = 16384;
    body.append(at, std::min(n, cap - body.size()));
    return body.size() == cap ? int(HPE_PAUSED) : 0;
  };
  hs->settings.on_message_complete = [](llhttp_t*) {
    return int(HPE_PAUSED);
  };
  llhttp_init(&hs->parser, HTTP_RESPONSE, &hs->settings);
  hs->parser.data = hs.get();

  hs->timer = std::make_shared<asio::steady_timer>(hs->t->io().context());
  hs->timer->expires_after(timer_duration(req.read_timeout > 0 ? req.read_timeout : 30.0));
  hs->timer->async_wait([hs](const asio::error_code& ec) {
    if (ec || hs->finished) return;
    hs->step([&] {
      if (hs->head_done && hs->status != 101) {
        auto resp = std::make_shared<ClientResponse>();
        resp->status = hs->status;
        resp->headers = hs->headers;
        resp->body = std::move(hs->refusal);
        hs->done(nullptr, resp, {}, Error::make(ErrorKind::protocol, "websocket handshake rejected"));
      } else {
        hs->done(nullptr, nullptr, {}, Error::make(ErrorKind::timeout, "websocket handshake timeout"));
      }
    });
  });
  if (hs->t->ssl())
    hs->t->set_on_lost([weak = std::weak_ptr<WsHs>(hs)] {
      if (auto h = weak.lock()) h->done(nullptr, nullptr, {}, no_memory_error());
    });

  std::vector<asio::const_buffer> bufs{asio::buffer(hs->out)};
  hs->t->write(bufs, [hs](const asio::error_code& ec, size_t) {
    hs->step([&] {
      if (ec) {
        throw_if_no_memory(ec);
        hs->done(nullptr, nullptr, {}, Error::make(ErrorKind::closed, "websocket handshake write failed"));
        return;
      }
      read_answer(hs);
    });
  });
}

// ---------------------------------------------------------- WebSocketDial
void WebSocketOpening::discard() {
  if (place) place->leave();
  std::shared_ptr<WebSocket> ws;
  {
    std::lock_guard lk(mu_);
    discarded_ = true;
    ws = session_.lock();
  }
  if (ws) ws->abort();
}

bool WebSocketOpening::deliver(const std::shared_ptr<WebSocket>& ws) {
  std::lock_guard lk(mu_);
  if (discarded_) return false;
  session_ = ws;
  return true;
}

WebSocketDial::WebSocketDial(std::shared_ptr<Transport> t, std::shared_ptr<const TlsInfo> tls, Origin o,
                             std::weak_ptr<ConnOwner> own)
    : io_(t->io()), t_(std::move(t)), tls_(std::move(tls)) {
  origin = std::move(o);
  owner = std::move(own);
  single_use = websocket = true;
}

WebSocketDial::~WebSocketDial() {
  if (!t_) return;
  if (io_.in_thread()) {
    t_->close();
    return;
  }
  // The last owner of the pool went on another thread, and the handshake may be using the transport on its own.
  try {
    io_.try_submit([t = std::move(t_)] { t->close(); });
  } catch (const std::bad_alloc&) {
    // The timeout of the handshake ends it.
  }
}

void WebSocketDial::submit(std::shared_ptr<PendingRequest> pr) {
  cur_ = std::move(pr);
  cur_->sent_any = true;
  cur_->deadline.clear();  // of the connect: the handshake has its own
  step([&] {
    std::weak_ptr<ClientConn> weak = shared_from_this();
    cur_->set_abort([weak] {  // (the request then fails by itself)
      if (auto self = std::static_pointer_cast<WebSocketDial>(weak.lock())) self->leave();
    });
    // Not in here: a handshake may fail at once, and the pool is still busy with its queue.
    io_.submit([weak] {
      if (auto self = std::static_pointer_cast<WebSocketDial>(weak.lock())) self->step([&] { self->start(); });
    });
  });
}

template <class F>
void WebSocketDial::step(F&& f) {
  try {
    f();
  } catch (const std::bad_alloc&) {
    if (auto pr = leave()) pr->fail(no_memory_error());
  }
}

void WebSocketDial::start() {
  if (!cur_) return;
  // Not kept by the handshake: with the pool, both are gone.
  std::weak_ptr<ClientConn> weak = shared_from_this();
  h1_websocket_handshake(t_, tls_, cur_->req, cur_->req.websocket->opts,
                         [weak](std::shared_ptr<WebSocket> ws, std::shared_ptr<ClientResponse> resp, std::string ext,
                                Error e) {
                           if (auto self = std::static_pointer_cast<WebSocketDial>(weak.lock()))
                             self->answered(std::move(ws), std::move(resp), std::move(ext), std::move(e));
                           else if (ws)
                             ws->abort();
                         });
}

void WebSocketDial::answered(std::shared_ptr<WebSocket> ws, std::shared_ptr<ClientResponse> resp,
                             std::string extensions, Error e) {
  if (!cur_) {  // cancelled, or the pool was closed: nobody takes the session
    if (ws) ws->abort();
    return;
  }
  WsConnectResult& r = cur_->req.websocket->result;
  try {
    if (resp) {
      bool chosen = false;
      for (auto& [k, v] : resp->headers)
        if (iequals(k, "sec-websocket-protocol")) r.subprotocol += (std::exchange(chosen, true) ? ", " : "") + v;
    }
    // RFC 6455 4.1: the server selects one token.
    if (!e && !r.subprotocol.empty() && !is_token(r.subprotocol)) {
      e = Error::make(ErrorKind::protocol,
                      "invalid Sec-WebSocket-Protocol in handshake response: " + printable(r.subprotocol, 64));
      ws->abort();
      ws = nullptr;
    }
  } catch (const std::bad_alloc&) {
    e = no_memory_error();
    if (ws) ws->abort();
    ws = nullptr;
  }
  auto& place = cur_->req.websocket->place;
  if (!e && place && !place->opened()) {  // cancelled a moment ago, and this thread has yet to hear of it
    e = Error::make(ErrorKind::cancelled, "request cancelled");
    ws->abort();
    ws = nullptr;
  }
  if (!e) {
    t_.reset();  // the WebSocket has it
    ws->set_place(place);
  }
  r.ws = std::move(ws);
  r.response = resp;
  r.extensions = std::move(extensions);
  auto pr = leave();
  if (e)
    pr->fail(std::move(e));
  else
    pr->upgraded(std::move(resp));
}

std::shared_ptr<PendingRequest> WebSocketDial::leave() {
  auto self = shared_from_this();
  if (auto t = std::exchange(t_, nullptr)) t->close();
  auto pr = std::exchange(cur_, nullptr);
  if (auto o = owner.lock()) o->conn_closed(this);
  return pr;
}

void WebSocketDial::close() {
  if (!io_.in_thread()) {
    io_.submit([self = shared_from_this()] { self->close(); });
    return;
  }
  if (auto pr = leave()) pr->fail(Error::make(ErrorKind::closed, "client closed"));
}

}  // namespace wh
