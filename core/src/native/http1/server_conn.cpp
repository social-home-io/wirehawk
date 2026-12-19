#include "http1/server_conn.hpp"

#include <charconv>
#include <cstring>

#include "websocket/websocket.hpp"

namespace wh {

namespace {
// Read buffer: small while idle (memory per keep-alive connection), grown
// on demand for large heads/uploads, shrunk again between requests.
constexpr size_t kInitialReadBuf = 4 * 1024;
constexpr size_t kMaxReadBuf = 64 * 1024;

const char* kBadRequest =
    "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s";

bool header_has_token(std::string_view value, std::string_view token) {
  // Comma separated, case-insensitive token search (e.g. Connection: keep-alive, Upgrade)
  size_t i = 0;
  while (i < value.size()) {
    while (i < value.size() && (value[i] == ' ' || value[i] == '\t' || value[i] == ',')) ++i;
    size_t j = i;
    while (j < value.size() && value[j] != ',') ++j;
    size_t k = j;
    while (k > i && (value[k - 1] == ' ' || value[k - 1] == '\t')) --k;
    if (iequals(value.substr(i, k - i), token)) return true;
    i = j;
  }
  return false;
}
}  // namespace

// ---------------------------------------------------------------- llhttp glue
struct H1Callbacks {
  static H1ServerConn* self(llhttp_t* p) { return static_cast<H1ServerConn*>(p->data); }

  static int on_message_begin(llhttp_t* p) {
    auto* c = self(p);
    c->phase_ = H1ServerConn::Phase::head;
    c->set_deadline(c->cfg_.timeouts.request_header);
    c->cur_ = std::make_shared<H1Exchange>(c->t_->io(), c->shared_from_this());
    c->cur_->peer.address = c->t_->remote_address();
    c->cur_->peer.port = c->t_->remote_port();
    c->cur_->peer.tls = c->tls_;
    c->cur_->head.scheme = c->tls_ ? "https" : "http";
    return 0;
  }
  static int on_url(llhttp_t* p, const char* at, size_t n) {
    auto* c = self(p);
    if (c->url_.size() + n > c->cfg_.limits.max_request_line) {
      c->fail_request(414, "request target too long");
      return -1;
    }
    c->url_.append(at, n);
    return 0;
  }
  static int on_header_field(llhttp_t* p, const char* at, size_t n) {
    auto* c = self(p);
    c->head_bytes_ += n;
    if (c->head_bytes_ > c->cfg_.limits.max_header_size) {
      c->fail_request(431, "request header too large");
      return -1;
    }
    c->field_.append(at, n);
    return 0;
  }
  static int on_header_value(llhttp_t* p, const char* at, size_t n) {
    auto* c = self(p);
    c->head_bytes_ += n;
    if (c->head_bytes_ > c->cfg_.limits.max_header_size) {
      c->fail_request(431, "request header too large");
      return -1;
    }
    c->value_.append(at, n);
    return 0;
  }
  static int on_header_value_complete(llhttp_t* p) {
    auto* c = self(p);
    if (c->headers_done_) {
      // Chunked trailer field: never merge into the request headers (a front
      // proxy only sanitises the header section). Count it against the
      // limits and drop it.
      c->field_.clear();
      c->value_.clear();
      if (++c->trailer_count_ > c->cfg_.limits.max_headers) {
        c->fail_request(431, "too many trailer fields");
        return -1;
      }
      return 0;
    }
    auto& hs = c->cur_->head.headers;
    if (hs.size() >= c->cfg_.limits.max_headers) {
      c->fail_request(431, "too many request headers");
      return -1;
    }
    hs.emplace_back(std::move(c->field_), std::move(c->value_));
    c->field_.clear();
    c->value_.clear();
    return 0;
  }
  static int on_headers_complete(llhttp_t* p) {
    auto* c = self(p);
    c->headers_done_ = true;
    auto& ex = *c->cur_;
    auto& h = ex.head;
    h.method = llhttp_method_name(static_cast<llhttp_method_t>(p->method));
    h.target = std::move(c->url_);
    c->url_.clear();
    h.version_major = p->http_major;
    h.version_minor = p->http_minor;
    h.keep_alive = llhttp_should_keep_alive(p) != 0;
    h.upgrade = p->upgrade != 0;

    if (h.version_major != 1) {  // HTTP/0.9 ("GET /x") or e.g. "HTTP/2.0" on a request line
      c->fail_request(505, "HTTP version not supported");
      return -1;
    }
    int host_count = 0, te_count = 0;
    bool chunked = (p->flags & F_CHUNKED) != 0;
    for (auto& [k, v] : h.headers) {
      if (iequals(k, "host")) {
        ++host_count;
        h.authority = v;
      } else if (iequals(k, "expect")) {
        if (iequals(v, "100-continue")) h.expect_continue = true;
      } else if (iequals(k, "transfer-encoding")) {
        // Only "chunked" is implemented; anything else (gzip, chunked) would
        // hand the application a still-encoded body.
        std::string_view tv = v;
        while (!tv.empty() && (tv.front() == ' ' || tv.front() == '\t')) tv.remove_prefix(1);
        while (!tv.empty() && (tv.back() == ' ' || tv.back() == '\t')) tv.remove_suffix(1);
        if (++te_count > 1 || !iequals(tv, "chunked")) {
          c->fail_request(501, "unsupported transfer coding");
          return -1;
        }
      }
    }
    if (te_count && h.version_minor == 0) {  // RFC 9112 6.1: faulty framing
      c->fail_request(400, "transfer-encoding in an HTTP/1.0 request");
      return -1;
    }
    // RFC 9112 3.2.2: absolute-form target; its authority replaces Host.
    if (h.target.size() > 7 && (h.target.compare(0, 7, "http://") == 0 || h.target.compare(0, 8, "https://") == 0)) {
      size_t start = h.target.find("://") + 3;
      size_t slash = h.target.find_first_of("/?", start);
      std::string auth = h.target.substr(start, slash == std::string::npos ? std::string::npos : slash - start);
      if (auth.empty() || auth.find('@') != std::string::npos) {
        c->fail_request(400, "invalid absolute-form target");
        return -1;
      }
      std::string rest = slash == std::string::npos ? "/" : h.target.substr(slash);
      if (rest.front() == '?') rest.insert(rest.begin(), '/');
      h.target = std::move(rest);
      // The Host header must not disagree with what routing uses.
      for (auto& [k, v] : h.headers)
        if (iequals(k, "host")) v = auth;
      h.authority = std::move(auth);
    }
    // RFC 9112 3.2: exactly one Host header for HTTP/1.1
    if ((h.version_major == 1 && h.version_minor >= 1 && host_count != 1) || host_count > 1) {
      c->fail_request(400, "missing or duplicate Host header");
      return -1;
    }
    if (!valid_authority(h.authority)) {
      c->fail_request(400, "invalid Host header");
      return -1;
    }
    if (h.method == "CONNECT") {
      c->fail_request(405, "CONNECT is not supported");
      return -1;
    }
    if (p->flags & F_CONTENT_LENGTH) h.content_length = static_cast<int64_t>(p->content_length);
    uint64_t max_body = c->cfg_.limits.max_body_size;
    if (max_body && h.content_length > 0 && static_cast<uint64_t>(h.content_length) > max_body) {
      c->fail_request(413, "request body too large");
      return -1;
    }
    bool has_body = chunked || h.content_length > 0;
    if (h.upgrade && has_body) {
      // The body would be interleaved with the upgraded protocol's bytes.
      c->fail_request(400, "upgrade request with a body");
      return -1;
    }
    if (!has_body) {
      ex.body_complete = true;
      c->streaming_ = false;
      return 0;
    }
    if (chunked || static_cast<uint64_t>(h.content_length) > c->cfg_.limits.inline_body_limit) {
      c->streaming_ = true;
      return HPE_PAUSED;  // dispatch now, body streams afterwards
    }
    c->streaming_ = false;
    c->phase_ = H1ServerConn::Phase::body_inline;
    c->set_deadline(c->cfg_.timeouts.body_read);
    ex.body.reserve(static_cast<size_t>(h.content_length));
    if (h.expect_continue && !c->continue_sent_) {
      c->continue_sent_ = true;
      H1ServerConn::OutItem it;
      it.head = "HTTP/1.1 100 Continue\r\n\r\n";
      c->queue_write(std::move(it));
    }
    return 0;
  }
  static int on_body(llhttp_t* p, const char* at, size_t n) {
    auto* c = self(p);
    auto& ex = *c->cur_;
    if (!c->streaming_) {
      ex.body.append(at, n);
      return 0;
    }
    uint64_t max_body = c->cfg_.limits.max_body_size;
    c->total_streamed_ += n;
    if (max_body && c->total_streamed_ > max_body) {
      ex.body_error = Error::make(ErrorKind::too_large, "request body too large");
      c->keep_alive_ = false;
      return -1;  // parse() reports it to the waiter
    }
    // Coalesce: tiny chunks become one payload per parser pass, delivered by
    // parse() once llhttp_execute has returned.
    ex.queued += n;
    c->body_acc_.append(at, n);
    return 0;
  }
  static int on_message_complete(llhttp_t* p) {
    auto* c = self(p);
    c->message_done_ = true;
    if (c->streaming_) {
      c->cur_->eof = true;  // delivered by parse() after llhttp_execute returns
    } else {
      c->cur_->body_complete = true;
    }
    return HPE_PAUSED;
  }

  static const llhttp_settings_t& settings() {
    static const llhttp_settings_t s = [] {
      llhttp_settings_t st;
      llhttp_settings_init(&st);
      st.on_message_begin = on_message_begin;
      st.on_url = on_url;
      st.on_header_field = on_header_field;
      st.on_header_value = on_header_value;
      st.on_header_value_complete = on_header_value_complete;
      st.on_headers_complete = on_headers_complete;
      st.on_body = on_body;
      st.on_message_complete = on_message_complete;
      return st;
    }();
    return s;
  }
};

// ------------------------------------------------------------- H1ServerConn
H1ServerConn::H1ServerConn(std::shared_ptr<ServerCore> core, std::shared_ptr<Transport> t,
                           std::shared_ptr<const TlsInfo> tls)
    : core_(std::move(core)), t_(std::move(t)), tls_(std::move(tls)), cfg_(core_->config),
      deadline_(t_->io()) {
  io = &t_->io();
  llhttp_init(&parser_, HTTP_REQUEST, &H1Callbacks::settings());
  parser_.data = this;
  rcap_ = kInitialReadBuf;
  rbuf_ = std::make_unique<char[]>(rcap_);
}

H1ServerConn::~H1ServerConn() = default;

void H1ServerConn::resize_buffer(size_t cap) {
  // Only called while no read is pending (the buffer is not in use by asio).
  size_t used = rend_ - rbeg_;
  if (cap < used) cap = used;
  auto nb = std::make_unique<char[]>(cap);
  if (used) std::memcpy(nb.get(), rbuf_.get() + rbeg_, used);
  rbuf_ = std::move(nb);
  rcap_ = cap;
  rend_ = used;
  rbeg_ = 0;
}

void H1ServerConn::start(std::string initial) {
  std::weak_ptr<H1ServerConn> weak = shared_from_this();
  deadline_.on_expire([weak] {
    if (auto s = weak.lock()) s->on_deadline();
  });
  set_deadline(cfg_.timeouts.keepalive);
  if (!initial.empty()) {
    while (rcap_ < initial.size() && rcap_ < kMaxReadBuf) resize_buffer(rcap_ * 2);
    std::memcpy(rbuf_.get(), initial.data(), std::min(initial.size(), rcap_));
    rend_ = std::min(initial.size(), rcap_);
    parse();
  } else {
    do_read();
  }
}

void H1ServerConn::set_deadline(double seconds) { deadline_.expire_after(seconds); }

void H1ServerConn::on_deadline() {
  if (phase_ == Phase::closed || phase_ == Phase::upgraded) return;
  if (phase_ == Phase::head && rend_ > rbeg_ && !response_started_) {
    fail_request(408, "request header timeout");
    return;
  }
  if (cur_ && phase_ == Phase::dispatched_streaming && !cur_->eof) {
    cur_->body_error = Error::make(ErrorKind::timeout, "request body read timeout");
    notify_body_waiter();
  }
  close_now();
}

void H1ServerConn::do_read() {
  if (reading_ || phase_ == Phase::closed || phase_ == Phase::upgraded || read_eof_) return;
  if (rbeg_ == rend_) {
    rbeg_ = rend_ = 0;
    // Between requests: give back a buffer that grew for a large message.
    if (rcap_ > kInitialReadBuf && (phase_ == Phase::idle || phase_ == Phase::head)) resize_buffer(kInitialReadBuf);
  }
  if (rend_ == rcap_) {
    if (rbeg_ > 0) {
      std::memmove(rbuf_.get(), rbuf_.get() + rbeg_, rend_ - rbeg_);
      rend_ -= rbeg_;
      rbeg_ = 0;
    } else if (rcap_ < kMaxReadBuf) {
      resize_buffer(rcap_ * 2);
    } else {
      fail_request(431, "request head too large");
      return;
    }
  }
  reading_ = true;
  auto self = shared_from_this();
  t_->read_some(asio::buffer(rbuf_.get() + rend_, rcap_ - rend_),
                [self](const asio::error_code& ec, size_t n) { self->on_read(ec, n); });
}

void H1ServerConn::on_read(const asio::error_code& ec, size_t n) {
  reading_ = false;
  if (phase_ == Phase::closed) return;
  if (ec) {
    read_eof_ = true;
    if (cur_ && streaming_ && !cur_->eof) {
      cur_->body_error = Error::make(ErrorKind::closed, "client closed connection during body");
      notify_body_waiter();
    }
    // Peer went away: if nothing is in flight, close; otherwise finish the
    // response (half-close) and close afterwards.
    if (!cur_ || response_done_ || phase_ == Phase::idle || phase_ == Phase::head) {
      close_now();
    } else {
      keep_alive_ = false;
    }
    return;
  }
  rend_ += n;
  // A read that filled the buffer suggests more is queued: read bigger next time.
  if (rend_ == rcap_ && rcap_ < kMaxReadBuf) resize_buffer(rcap_ * 2);
  parse();
}

void H1ServerConn::parse() {
  // Handlers may respond or ask for more body inline, which lands back here
  // (after_response / want_body). Never re-enter llhttp_execute: note the
  // request and let the outermost call run another pass.
  if (in_parse_) {
    reparse_ = true;
    return;
  }
  auto keep = weak_from_this().lock();
  in_parse_ = true;
  do {
    reparse_ = false;
    parse_once();
  } while (reparse_ && phase_ != Phase::closed);
  in_parse_ = false;
}

void H1ServerConn::parse_once() {
  while (rbeg_ < rend_ && !paused_ && phase_ != Phase::closed) {
    const char* start = rbuf_.get() + rbeg_;
    llhttp_errno_t err = llhttp_execute(&parser_, start, rend_ - rbeg_);
    if (err == HPE_OK) {
      rbeg_ = rend_;
      if (streaming_) notify_body_waiter();
      break;
    }
    if (err == HPE_PAUSED || err == HPE_PAUSED_UPGRADE) {
      const char* pos = llhttp_get_error_pos(&parser_);
      rbeg_ += static_cast<size_t>(pos - start);
      if (!cur_) {
        // Only reachable if the parser state and ours diverged; fail closed.
        close_now();
        return;
      }
      if (err == HPE_PAUSED_UPGRADE) {
        // The request was an Upgrade; everything after it belongs to the
        // new protocol. Dispatch and stop parsing HTTP/1.
        message_done_ = true;
        cur_->body_complete = true;
        paused_ = true;
        dispatch();
        return;
      }
      if (message_done_) {
        // full request available (or streaming body finished)
        paused_ = true;
        if (!streaming_)
          dispatch();
        else
          notify_body_waiter();  // remaining body + EOF
        return;
      }
      // paused at headers_complete in streaming mode
      llhttp_resume(&parser_);
      dispatch();
      continue;
    }
    if (phase_ == Phase::closed) return;
    if (streaming_ && cur_ && cur_->body_error) notify_body_waiter();
    // Parse error: 400 unless a more specific failure was already sent.
    if (!response_started_) {
      const char* reason = llhttp_get_error_reason(&parser_);
      fail_request(400, reason ? reason : "bad request");
    }
    return;
  }
  if (phase_ == Phase::closed || paused_) return;
  if (streaming_ && cur_ && cur_->queued >= cfg_.limits.body_high_water) return;  // backpressure
  do_read();
}

void H1ServerConn::dispatch() {
  if (!cur_) return;
  phase_ = streaming_ && !message_done_ ? Phase::dispatched_streaming : Phase::waiting_response;
  if (phase_ == Phase::waiting_response) deadline_.clear();
  else set_deadline(cfg_.timeouts.body_read);
  response_started_ = response_done_ = false;
  keep_alive_ = cur_->head.keep_alive && cfg_.http1.keepalive && !shutting_down_;
  if (core_->handler) core_->handler(cur_);
}

void H1ServerConn::notify_body_waiter() {
  // A consumer usually asks for the next chunk from inside its callback; loop
  // here instead of recursing once per queued chunk.
  flush_body();
  if (delivering_) return;
  auto keep = weak_from_this().lock();  // callbacks may drop the last reference
  delivering_ = true;
  while (cur_ && cur_->waiter) {
    auto ex = cur_;
    H1Exchange::ChunkCb cb;
    if (!ex->chunks.empty()) {
      cb = std::move(ex->waiter);
      ex->waiter = nullptr;
      Payload p = std::move(ex->chunks.front());
      ex->chunks.pop_front();
      ex->queued -= p.size;
      cb(std::move(p), false, {});
    } else if (ex->body_error) {
      cb = std::move(ex->waiter);
      ex->waiter = nullptr;
      cb({}, false, ex->body_error);
    } else if (ex->eof) {
      cb = std::move(ex->waiter);
      ex->waiter = nullptr;
      cb({}, true, {});
    } else {
      break;
    }
  }
  delivering_ = false;
}

void H1ServerConn::want_body(H1Exchange* ex) {
  if (ex != cur_.get()) return;
  if (ex->head.expect_continue && !continue_sent_ && !response_started_) {
    continue_sent_ = true;
    OutItem it;
    it.head = "HTTP/1.1 100 Continue\r\n\r\n";
    queue_write(std::move(it));
  }
  notify_body_waiter();
  if (!ex->eof && !ex->body_error && ex->queued < cfg_.limits.body_high_water && !paused_) {
    if (rbeg_ < rend_)
      parse();
    else
      do_read();
  }
}

std::string H1ServerConn::build_head(int status, Headers& headers, int64_t content_length,
                                     bool chunked, bool& keep_alive, bool head_only) {
  std::string out;
  out.reserve(256 + headers.size() * 48);
  out += cur_ && cur_->head.version_minor == 0 ? "HTTP/1.0 " : "HTTP/1.1 ";
  char num[16];
  auto r = std::to_chars(num, num + sizeof(num), status);
  out.append(num, r.ptr);
  out += ' ';
  std::string_view reason = reason_phrase(status);
  for (auto& [k, v] : headers)
    if (k == kReasonField) reason = v;  // validated: no CR/LF/NUL
  out += reason;
  out += "\r\n";
  bool has_date = false, has_server = false, has_alt = false, user_close = false;
  for (auto& [k, v] : headers) {
    if (k == kReasonField) continue;
    if (iequals(k, "content-length") || iequals(k, "transfer-encoding")) {
      if (head_only && iequals(k, "content-length") && content_length < 0) {
        // HEAD responses may advertise the length of the GET body
      } else {
        continue;  // framing headers are ours
      }
    }
    if (iequals(k, "connection")) {
      if (header_has_token(v, "close")) user_close = true;
      continue;
    }
    if (iequals(k, "date")) has_date = true;
    if (iequals(k, "server")) has_server = true;
    if (iequals(k, "alt-svc")) has_alt = true;
    out += k;
    out += ": ";
    out += v;
    out += "\r\n";
  }
  if (!has_server && !cfg_.server_header.empty()) {
    out += "Server: ";
    out += cfg_.server_header;
    out += "\r\n";
  }
  if (!has_date && cfg_.date_header) {
    out += "Date: ";
    out += http_date_now();
    out += "\r\n";
  }
  if (!has_alt && !cfg_.alt_svc.empty()) {
    out += "Alt-Svc: ";
    out += cfg_.alt_svc;
    out += "\r\n";
  }
  if (user_close || shutting_down_ || core_->draining.load(std::memory_order_relaxed))
    keep_alive = false;
  bool no_body_status = status < 200 || status == 204 || status == 304;
  if (chunked) {
    out += "Transfer-Encoding: chunked\r\n";
  } else if (content_length >= 0 && !no_body_status) {
    out += "Content-Length: ";
    r = std::to_chars(num, num + sizeof(num), content_length);
    out.append(num, r.ptr);
    out += "\r\n";
  } else if (content_length < 0 && !no_body_status && !head_only) {
    keep_alive = false;  // close-delimited body (HTTP/1.0 streaming)
  }
  bool is_10 = cur_ && cur_->head.version_minor == 0;
  if (!keep_alive)
    out += "Connection: close\r\n";
  else if (is_10)
    out += "Connection: keep-alive\r\n";
  out += "\r\n";
  return out;
}

static bool validate_headers(const Headers& hs) {
  for (auto& [k, v] : hs)
    if ((k != kReasonField && !is_token(k)) || !is_valid_field_value(v)) return false;
  return true;
}

void H1ServerConn::send_full(H1Exchange* ex, int status, Headers headers, Payload body,
                             Exchange::DoneCb done) {
  if (ex != cur_.get() || response_started_ || phase_ == Phase::closed) {
    if (done) done(Error::make(ErrorKind::invalid, "response already sent or connection closed"));
    return;
  }
  if (status < 200 || status > 999 || !validate_headers(headers)) {
    if (done) done(Error::make(ErrorKind::invalid, "invalid status or header (CR/LF/NUL or bad name)"));
    return;
  }
  response_started_ = true;
  response_ending_ = true;
  // Responding before the whole request body arrived: can't reuse the connection.
  if (!message_done_) keep_alive_ = false;
  bool head_only = cur_->head.method == "HEAD";
  bool no_body = head_only || status == 204 || status == 304;
  OutItem it;
  int64_t cl = head_keeps_length(head_only, body.size, headers) ? -1 : static_cast<int64_t>(body.size);
  it.head = build_head(status, headers, cl, false, keep_alive_, head_only);
  if (!no_body) it.body = std::move(body);
  it.done = std::move(done);
  it.last = true;
  set_deadline(cfg_.timeouts.write);
  queue_write(std::move(it));
}

void H1ServerConn::send_head(H1Exchange* ex, int status, Headers headers, Exchange::DoneCb done) {
  if (ex != cur_.get() || response_started_ || phase_ == Phase::closed) {
    if (done) done(Error::make(ErrorKind::invalid, "response already started or connection closed"));
    return;
  }
  if (status < 200 || status > 999 || !validate_headers(headers)) {
    if (done) done(Error::make(ErrorKind::invalid, "invalid status or header (CR/LF/NUL or bad name)"));
    return;
  }
  response_started_ = true;
  if (!message_done_) keep_alive_ = false;
  response_head_only_ = cur_->head.method == "HEAD" || status == 204 || status == 304;
  int64_t cl = -1;
  for (auto& [k, v] : headers) {
    if (iequals(k, "content-length")) {
      int64_t n = 0;
      auto res = std::from_chars(v.data(), v.data() + v.size(), n);
      if (res.ec == std::errc() && res.ptr == v.data() + v.size() && n >= 0) cl = n;
    }
  }
  response_chunked_ = cl < 0 && cur_->head.version_minor >= 1 && !response_head_only_;
  OutItem it;
  it.head = build_head(status, headers, cl, response_chunked_, keep_alive_, response_head_only_);
  it.done = std::move(done);
  set_deadline(cfg_.timeouts.write);
  queue_write(std::move(it));
}

void H1ServerConn::send_chunk(H1Exchange* ex, Payload chunk, Exchange::DoneCb done) {
  if (ex != cur_.get() || !response_started_ || response_done_ || response_ending_ || phase_ == Phase::closed) {
    if (done) done(Error::make(ErrorKind::closed, "response not writable"));
    return;
  }
  OutItem it;
  it.done = std::move(done);
  if (response_head_only_ || chunk.empty()) {
    queue_write(std::move(it));
    return;
  }
  if (response_chunked_) {
    char hex[24];
    auto r = std::to_chars(hex, hex + sizeof(hex), chunk.size, 16);
    it.head.assign(hex, r.ptr);
    it.head += "\r\n";
    it.tail = "\r\n";
  }
  it.body = std::move(chunk);
  set_deadline(cfg_.timeouts.write);
  queue_write(std::move(it));
}

void H1ServerConn::send_end(H1Exchange* ex, Headers trailers, Exchange::DoneCb done) {
  if (ex != cur_.get() || !response_started_ || response_done_ || response_ending_ || phase_ == Phase::closed) {
    if (done) done(Error::make(ErrorKind::closed, "response not writable"));
    return;
  }
  response_ending_ = true;
  OutItem it;
  if (response_chunked_) {
    it.head = "0\r\n";
    for (auto& [k, v] : trailers) {
      if (!is_token(k) || !is_valid_field_value(v)) continue;
      it.head += k + ": " + v + "\r\n";
    }
    it.head += "\r\n";
  }
  it.done = std::move(done);
  it.last = true;
  queue_write(std::move(it));
}

void H1ServerConn::abort_exchange(H1Exchange* ex) {
  if (ex != cur_.get()) return;
  close_now();
}

void H1ServerConn::queue_write(OutItem item) {
  outq_.push_back(std::move(item));
  if (!writing_) flush();
}

void H1ServerConn::flush() {
  if (outq_.empty() || phase_ == Phase::closed) return;
  writing_ = true;
  wbufs_.clear();
  inflight_.clear();
  // Coalesce everything queued into one gathered write.
  while (!outq_.empty() && inflight_.size() < 64) {
    inflight_.push_back(std::move(outq_.front()));
    outq_.pop_front();
  }
  for (auto& it : inflight_) {
    if (!it.head.empty()) wbufs_.emplace_back(it.head.data(), it.head.size());
    if (it.body.size) wbufs_.emplace_back(it.body.data, it.body.size);
    if (!it.tail.empty()) wbufs_.emplace_back(it.tail.data(), it.tail.size());
  }
  auto self = shared_from_this();
  t_->write(wbufs_, [self](const asio::error_code& ec, size_t) { self->on_written(ec); });
}

void H1ServerConn::on_written(const asio::error_code& ec) {
  writing_ = false;
  auto done_items = std::move(inflight_);
  inflight_.clear();
  bool finished = false;
  Error err = ec ? Error::make(ErrorKind::closed, "write failed: " + ec.message()) : Error{};
  for (auto& it : done_items) {
    if (it.done) it.done(err);
    if (it.last) finished = true;
  }
  if (ec) {
    close_now();
    return;
  }
  if (finished) {
    response_done_ = true;
    after_response();
    if (phase_ == Phase::closed) return;
  }
  if (!outq_.empty()) flush();
  else if (closing_) close_now();
}

void H1ServerConn::after_response() {
  if (phase_ == Phase::upgraded) return;
  // A refused Upgrade leaves llhttp in upgrade mode and the peer may already
  // be speaking the new protocol: never parse further bytes as HTTP/1.
  bool can_continue = keep_alive_ && message_done_ && !read_eof_ && !shutting_down_ &&
                      !(cur_ && cur_->head.upgrade) && !core_->draining.load(std::memory_order_relaxed);
  if (cur_) {
    release_exchange(*cur_, "response finished before body was read");
  }
  cur_.reset();
  if (!can_continue) {
    closing_ = true;
    paused_ = true;  // never parse (or answer) bytes after the last response
    if (!writing_ && outq_.empty()) {
      phase_ = Phase::closed;
      deadline_.cancel();
      auto self = shared_from_this();
      t_->shutdown([self] { self->core_->remove(self->id); });
    }
    return;
  }
  reset_message();
  set_deadline(cfg_.timeouts.keepalive);
  llhttp_resume(&parser_);
  paused_ = false;
  parse();
}

void H1ServerConn::reset_message() {
  phase_ = Phase::idle;
  url_.clear();
  field_.clear();
  value_.clear();
  head_bytes_ = 0;
  streaming_ = false;
  message_done_ = false;
  headers_done_ = false;
  trailer_count_ = 0;
  body_acc_.clear();
  continue_sent_ = false;
  total_streamed_ = 0;
  response_started_ = response_done_ = response_ending_ = response_chunked_ = response_head_only_ = false;
}

void H1ServerConn::fail_request(int status, const char* why) {
  if (phase_ == Phase::closed) return;
  response_started_ = true;
  keep_alive_ = false;
  paused_ = true;
  if (cur_) {
    release_exchange(*cur_, why);
    cur_.reset();
  }
  char buf[512];
  std::string msg = why;
  msg += "\n";
  int n = std::snprintf(buf, sizeof(buf), kBadRequest, status, reason_phrase(status), msg.size(), msg.c_str());
  OutItem it;
  it.head.assign(buf, static_cast<size_t>(std::max(0, std::min(n, static_cast<int>(sizeof(buf) - 1)))));
  closing_ = true;
  queue_write(std::move(it));
}

void H1ServerConn::flush_body() {
  if (body_acc_.empty() || !cur_) return;
  cur_->chunks.push_back(Payload::from_string(std::move(body_acc_)));
  body_acc_ = std::string();
}

// Detach the exchange from this connection and complete a pending body read:
// the waiter usually captures the exchange itself, so leaving it set would
// keep the exchange (and its buffers) alive forever.
void H1ServerConn::release_exchange(H1Exchange& ex, const char* why) {
  ex.detach();
  if (!ex.waiter) return;
  auto cb = std::move(ex.waiter);
  ex.waiter = nullptr;
  if (ex.eof && ex.chunks.empty())
    cb({}, true, {});
  else
    cb({}, false, Error::make(ErrorKind::closed, why));
}

void H1ServerConn::close_now() {
  if (phase_ == Phase::closed) return;
  // Releasing the exchange and leaving the core may drop the last owners.
  auto keep = shared_from_this();
  phase_ = Phase::closed;
  deadline_.cancel();
  if (cur_) {
    release_exchange(*cur_, "connection closed");
    cur_.reset();
  }
  for (auto& it : outq_)
    if (it.done) it.done(Error::make(ErrorKind::closed, "connection closed"));
  outq_.clear();
  t_->close();
  core_->remove(id);
}

void H1ServerConn::graceful_shutdown() {
  shutting_down_ = true;
  if (phase_ == Phase::idle && !writing_) close_now();
}

void H1ServerConn::force_close() { close_now(); }

void H1ServerConn::upgrade_websocket(H1Exchange* ex, Headers headers, WsOptions opts,
                                     Exchange::WsCb cb) {
  if (ex != cur_.get() || response_started_ || phase_ == Phase::closed) {
    cb(nullptr, Error::make(ErrorKind::invalid, "cannot upgrade: response already started"));
    return;
  }
  if (!validate_headers(headers)) {
    cb(nullptr, Error::make(ErrorKind::invalid, "invalid handshake header"));
    return;
  }
  response_started_ = true;
  std::string head = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n";
  for (auto& [k, v] : headers) {
    if (iequals(k, "upgrade") || iequals(k, "connection")) continue;
    head += k + ": " + v + "\r\n";
  }
  if (!cfg_.server_header.empty()) head += "Server: " + cfg_.server_header + "\r\n";
  head += "\r\n";
  phase_ = Phase::upgraded;
  deadline_.cancel();
  std::string leftover(rbuf_.get() + rbeg_, rend_ - rbeg_);
  rbeg_ = rend_ = 0;
  auto head_ptr = std::make_shared<std::string>(std::move(head));
  auto self = shared_from_this();
  opts.is_client = false;
  std::vector<asio::const_buffer> bufs{asio::buffer(*head_ptr)};
  auto do_upgrade = [self, head_ptr, leftover = std::move(leftover), opts, cb = std::move(cb)](
                        const asio::error_code& ec, size_t) mutable {
    if (self->cur_) {
      self->release_exchange(*self->cur_, "connection upgraded");
      self->cur_.reset();
    }
    if (ec) {
      self->t_->close();
      self->core_->remove(self->id);
      cb(nullptr, Error::make(ErrorKind::closed, "handshake write failed"));
      return;
    }
    auto ws = WebSocket::create(self->t_, opts, std::move(leftover));
    auto core = self->core_;
    auto id = self->id;
    ws->set_on_close([core, id] { core->remove(id); });
    cb(ws, {});
    ws->start();
  };
  if (writing_ || !outq_.empty()) {
    // Wait for pending output (e.g. 100-continue) by queueing behind it.
    OutItem it;
    it.head = *head_ptr;
    auto shared_cb = std::make_shared<decltype(do_upgrade)>(std::move(do_upgrade));
    it.done = [shared_cb](Error e) {
      (*shared_cb)(e ? asio::error::make_error_code(asio::error::broken_pipe) : asio::error_code{}, 0);
    };
    it.last = false;
    queue_write(std::move(it));
    return;
  }
  writing_ = true;
  t_->write(bufs, [self, fn = std::move(do_upgrade)](const asio::error_code& ec, size_t n) mutable {
    self->writing_ = false;
    fn(ec, n);
  });
}

// --------------------------------------------------------------- H1Exchange
void H1Exchange::respond(int status, Headers headers, Payload body, DoneCb done) {
  auto self = std::static_pointer_cast<H1Exchange>(shared_from_this());
  on_io([self, status, headers = std::move(headers), body = std::move(body), done = std::move(done)]() mutable {
    if (!self->conn_) {
      if (done) done(Error::make(ErrorKind::closed, "connection closed"));
      return;
    }
    std::shared_ptr<H1ServerConn>(self->conn_)->send_full(self.get(), status, std::move(headers), std::move(body), std::move(done));
  });
}

void H1Exchange::start_response(int status, Headers headers, DoneCb done) {
  auto self = std::static_pointer_cast<H1Exchange>(shared_from_this());
  on_io([self, status, headers = std::move(headers), done = std::move(done)]() mutable {
    if (!self->conn_) {
      if (done) done(Error::make(ErrorKind::closed, "connection closed"));
      return;
    }
    std::shared_ptr<H1ServerConn>(self->conn_)->send_head(self.get(), status, std::move(headers), std::move(done));
  });
}

void H1Exchange::write(Payload chunk, DoneCb done) {
  auto self = std::static_pointer_cast<H1Exchange>(shared_from_this());
  on_io([self, chunk = std::move(chunk), done = std::move(done)]() mutable {
    if (!self->conn_) {
      if (done) done(Error::make(ErrorKind::closed, "connection closed"));
      return;
    }
    std::shared_ptr<H1ServerConn>(self->conn_)->send_chunk(self.get(), std::move(chunk), std::move(done));
  });
}

void H1Exchange::finish(Headers trailers, DoneCb done) {
  auto self = std::static_pointer_cast<H1Exchange>(shared_from_this());
  on_io([self, trailers = std::move(trailers), done = std::move(done)]() mutable {
    if (!self->conn_) {
      if (done) done(Error::make(ErrorKind::closed, "connection closed"));
      return;
    }
    std::shared_ptr<H1ServerConn>(self->conn_)->send_end(self.get(), std::move(trailers), std::move(done));
  });
}

void H1Exchange::read_body(ChunkCb cb) {
  auto self = std::static_pointer_cast<H1Exchange>(shared_from_this());
  on_io([self, cb = std::move(cb)]() mutable {
    if (self->body_complete) {
      // Body was delivered inline; hand it out once, then EOF.
      if (!self->body.empty()) {
        Payload p = Payload::from_string(std::move(self->body));
        self->body.clear();
        cb(std::move(p), false, {});
      } else {
        cb({}, true, {});
      }
      return;
    }
    if (self->waiter) {
      cb({}, false, Error::make(ErrorKind::invalid, "concurrent body reads"));
      return;
    }
    self->waiter = std::move(cb);
    if (self->conn_) {
      std::shared_ptr<H1ServerConn>(self->conn_)->want_body(self.get());
    } else {
      auto w = std::move(self->waiter);
      self->waiter = nullptr;
      if (!self->chunks.empty()) {
        Payload p = std::move(self->chunks.front());
        self->chunks.pop_front();
        w(std::move(p), false, {});
      } else if (self->eof) {
        w({}, true, {});
      } else {
        w({}, false, self->body_error ? self->body_error : Error::make(ErrorKind::closed, "connection closed"));
      }
    }
  });
}

void H1Exchange::abort() {
  auto self = std::static_pointer_cast<H1Exchange>(shared_from_this());
  on_io([self] {
    if (self->conn_) std::shared_ptr<H1ServerConn>(self->conn_)->abort_exchange(self.get());
  });
}

void H1Exchange::accept_websocket(Headers headers, WsOptions opts, WsCb cb) {
  auto self = std::static_pointer_cast<H1Exchange>(shared_from_this());
  on_io([self, headers = std::move(headers), opts, cb = std::move(cb)]() mutable {
    if (!self->conn_) {
      cb(nullptr, Error::make(ErrorKind::closed, "connection closed"));
      return;
    }
    std::shared_ptr<H1ServerConn>(self->conn_)->upgrade_websocket(self.get(), std::move(headers), opts, std::move(cb));
  });
}

}  // namespace wh
