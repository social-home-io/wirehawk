#include "http1/server_conn.hpp"

#include <fcntl.h>
#include <sys/socket.h>

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <cstring>
#include <tuple>

#include "base/unwind.hpp"
#include "server/request_head.hpp"
#include "websocket/websocket.hpp"

namespace wh {

// The transport of an upgraded connection that still had a read pending (it
// watched for the peer's end): what that read gets is the first input here.
class H1ResumedStream final : public ByteStream, public std::enable_shared_from_this<H1ResumedStream> {
 public:
  explicit H1ResumedStream(std::shared_ptr<Transport> t) : t_(std::move(t)) {}
  // The pending read has ended.
  void arrived(const asio::error_code& ec, std::string data) {
    ec_ = ec;
    data_ = std::move(data);
    pending_ = false;
    if (auto cb = std::exchange(cb_, {})) deliver(buf_, std::move(cb));
  }
  void read_some(asio::mutable_buffer buf, IoCallback cb) override {
    if (pending_) {
      buf_ = buf;
      cb_ = std::move(cb);
    } else if (ec_ || off_ < data_.size()) {
      t_->io().submit(
          [self = shared_from_this(), buf, cb = std::move(cb)]() mutable { self->deliver(buf, std::move(cb)); });
    } else {
      t_->read_some(buf, std::move(cb));
    }
  }
  void write(const std::vector<asio::const_buffer>& bufs, IoCallback cb) override { t_->write(bufs, std::move(cb)); }
  void close() override { t_->close(); }
  void abort() override { t_->abort(); }
  void shutdown(std::function<void()> done) override { t_->shutdown(std::move(done)); }
  void reset_on_close() override { t_->reset_on_close(); }
  void set_on_lost(std::function<void()> fn) noexcept override { t_->set_on_lost(std::move(fn)); }
  bool is_open() override { return t_->is_open(); }
  IoThread& io() noexcept override { return t_->io(); }

 private:
  void deliver(asio::mutable_buffer buf, IoCallback cb) {
    const size_t n = asio::buffer_copy(buf, asio::buffer(data_) + off_);
    off_ += n;
    cb(n ? asio::error_code{} : ec_, n);
  }

  const std::shared_ptr<Transport> t_;
  bool pending_ = true;
  asio::error_code ec_;
  std::string data_;
  size_t off_ = 0;
  asio::mutable_buffer buf_;
  IoCallback cb_;
};

namespace {
// Read buffer: small while idle (memory per keep-alive connection), grown
// on demand for large heads/uploads, shrunk again between requests.
constexpr size_t kInitialReadBuf = 4 * 1024;
constexpr size_t kMaxReadBuf = 64 * 1024;
// Pipelining: no further request is answered while more than this waits to be written.
constexpr size_t kMaxReadAheadBytes = 64 * 1024;
// Lingering close: after the last response, input the server did not read
// (a refused or unread body, pipelined requests) is drained and discarded
// for at most this long / this many bytes before the socket closes.
// Closing with unread input makes the kernel send RST, which can destroy
// the response before the client read it (macOS discards it outright).
constexpr double kLingerSeconds = 2.0;
constexpr double kLingerStopSeconds = 0.05;  // between checks while the server stops
constexpr size_t kLingerBytes = 256 * 1024;
// Both bounds count from when the client's kernel has the whole response.
// Until then the drain goes on, as long as the client keeps reading (the
// write timeout): a file sent with sendfile() leaves megabytes in the socket.

// An HTTP/1.1 connection upgraded to a WebSocket stays registered with the
// server, under the connection's id, through this adapter: shutdown reaches
// the session (graceful: closing handshake with 1001 Going Away, bounded by
// the session's close timeout; force: abort). The session owns the adapter
// (WebSocket::set_keepalive), which keeps the server core and its Engine
// alive until the session has ended or is dropped.
class H1WsConnection final : public ServerConnection {
 public:
  explicit H1WsConnection(std::shared_ptr<ServerCore> core) : core_(std::move(core)) {}
  // The session can be dropped without ever closing (e.g. while reads are
  // paused by backpressure): never leave a stale registry entry behind.
  ~H1WsConnection() override { core_->remove(id); }
  void attach(const std::shared_ptr<WebSocket>& ws) { ws_ = ws; }
  void graceful_shutdown() override {
    if (auto ws = ws_.lock()) ws->close(1001, "server shutting down", nullptr);
  }
  void force_close() override {
    if (auto ws = ws_.lock())
      ws->abort();
    else
      core_->remove(id);
  }

 private:
  std::shared_ptr<ServerCore> core_;
  std::weak_ptr<WebSocket> ws_;
};
}  // namespace

// ---------------------------------------------------------------- llhttp glue
struct H1Callbacks {
  static H1ServerConn* self(llhttp_t* p) { return static_cast<H1ServerConn*>(p->data); }

  static int on_message_begin(llhttp_t* p) {
    auto* c = self(p);
    c->phase_ = H1ServerConn::Phase::head;
    c->set_deadline(c->cfg_.timeouts.request_header);
    c->cur_ = std::make_shared<H1Exchange>(c->t_->io(), c->core_->engine, c->shared_from_this());
    c->cur_->peer.address = c->t_->remote_address();
    c->cur_->peer.port = c->t_->remote_port();
    c->cur_->peer.local_address = c->local_addr_;
    c->cur_->peer.local_port = c->local_port_;
    c->cur_->peer.tls = c->tls_;
    c->cur_->peer.listener = c->t_->listener();
    c->cur_->peer.listener_tag = c->t_->listener_tag();
    c->cur_->head.scheme = c->tls_ ? "https" : "http";
    c->cur_->set_body_timeout(c->cfg_.timeouts.body_read);
    c->cur_->init_body_total(c->cfg_.timeouts.body_total, c->cfg_.limits.body_high_water);
    c->cur_->set_write_timeout(c->cfg_.timeouts.write);
    c->cur_->init_body_limit(c->cfg_.limits.max_body_size);
    return 0;
  }
  static int on_url(llhttp_t* p, const char* at, size_t n) {
    auto* c = self(p);
    if (target_too_long(c->url_.size() + n, c->cfg_.limits)) {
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
    // The scheme is case-insensitive (RFC 3986 3.1): HTTP://h/p is absolute-form too.
    std::string_view tgt = h.target;
    if (tgt.size() > 7 && (iequals(tgt.substr(0, 7), "http://") || iequals(tgt.substr(0, 8), "https://"))) {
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
    bool held = false;
    if (p->flags & F_CONTENT_LENGTH) {
      // llhttp accepts any uint64 length; one beyond int64 would turn
      // negative below and bypass every body limit.
      if (p->content_length > static_cast<uint64_t>(INT64_MAX)) {
        c->fail_request(413, "request body too large");
        return -1;
      }
      h.content_length = static_cast<int64_t>(p->content_length);
      // Over the server-wide cap: the route or a middleware may still
      // raise it. Dispatch without reading a byte of the body; the first
      // read decides (it fails, or the body flows).
      uint64_t max_body = c->cfg_.limits.max_body_size;
      held = max_body && p->content_length > max_body;
    }
    if (RequestReject r = check_request(h, c->cfg_.allowed_hosts)) {
      c->fail_request(r.status, r.reason);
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
    if (held || chunked || static_cast<uint64_t>(h.content_length) > c->cfg_.limits.inline_body_limit) {
      c->streaming_ = true;
      c->held_ = held;
      return HPE_PAUSED;  // dispatch now, body streams afterwards
    }
    c->streaming_ = false;
    c->phase_ = H1ServerConn::Phase::body_inline;
    c->body_from_ = Clock::now();
    c->arm_inline_deadline();
    ex.body.reserve(static_cast<size_t>(h.content_length));
    // Within the server-wide cap and small: the go-ahead comes at once and
    // the body is read inline (with a route that lowered the cap, the
    // handler's read fails). A held body gets its 100 on the first read.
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
      // Defence in depth: an inline body never exceeds its declared length
      // (itself capped by inline_body_limit); anything else is a framing bug.
      uint64_t cap = std::min<uint64_t>(static_cast<uint64_t>(std::max<int64_t>(ex.head.content_length, 0)),
                                        c->cfg_.limits.inline_body_limit);
      if (ex.body.size() + n > cap) {
        c->fail_request(413, "request body too large");
        return -1;
      }
      ex.body.append(at, n);
      return 0;
    }
    // The cap applies once the application committed it (first read);
    // until then, backpressure bounds what is buffered.
    uint64_t max_body = ex.body_limit_committed() ? ex.body_limit() : 0;
    c->total_streamed_ += n;
    if (max_body && c->total_streamed_ > max_body) {
      ex.body_fail(Error::make(ErrorKind::too_large, "request body too large"));
      c->keep_alive_ = false;
      return -1;  // parse_once() reports it to the reader; the handler answers
    }
    // Delivered by parse() once llhttp_execute has returned.
    ex.body_append(at, n);
    return 0;
  }
  static int on_message_complete(llhttp_t* p) {
    auto* c = self(p);
    c->message_done_ = true;
    if (c->streaming_) {
      c->cur_->body_end();  // delivered by parse() after llhttp_execute returns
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
    : core_(std::move(core)),
      t_(std::move(t)),
      tls_(std::move(tls)),
      cfg_(core_->config),
      alt_svc_(!t_->is_adopted()),
      deadline_(t_->io()),
      write_deadline_(t_->io()) {
  io = &t_->io();
  llhttp_init(&parser_, HTTP_REQUEST, &H1Callbacks::settings());
  parser_.data = this;
  rcap_ = kInitialReadBuf;
  rbuf_ = std::make_unique_for_overwrite<char[]>(rcap_);
}

H1ServerConn::~H1ServerConn() {
  // The read that the session waits for went without its callback (Transport::set_on_lost()): it
  // would wait for good, and hold itself with that.
  if (!resumed_ || t_->io().stopped()) return;
  try {
    resumed_->arrived(asio::error::operation_aborted, {});
  } catch (...) {
  }
}

void H1ServerConn::resize_buffer(size_t cap) {
  // Only called while no read is pending (the buffer is not in use by asio).
  size_t used = rend_ - rbeg_;
  if (cap < used) cap = used;
  auto nb = std::make_unique_for_overwrite<char[]>(cap);
  if (used) std::memcpy(nb.get(), rbuf_.get() + rbeg_, used);
  rbuf_ = std::move(nb);
  rcap_ = cap;
  rend_ = used;
  rbeg_ = 0;
}

void H1ServerConn::start(std::string initial) {
  std::tie(local_addr_, local_port_) = t_->local_endpoint();
  std::weak_ptr<H1ServerConn> weak = shared_from_this();
  deadline_.on_expire([weak] {
    if (auto s = weak.lock()) s->step([&] { s->on_deadline(); });
  });
  write_deadline_.on_expire([weak] {
    if (auto s = weak.lock()) s->step([&] { s->on_write_deadline(); });
  });
  t_->set_on_lost([weak] {
    if (auto s = weak.lock()) s->give_up();
  });
  // The write timeout bounds a stall, not a whole (possibly huge) gathered
  // write: every bit of progress re-arms it.
  t_->set_write_progress([weak] {
    auto s = weak.lock();
    if (s && s->writing_ && s->phase_ != Phase::upgraded)
      s->step([&] { s->write_deadline_.expire_after(s->write_timeout_); });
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

// An inline body: body_read from the last progress on, but at most body_total from its start.
void H1ServerConn::arm_inline_deadline() {
  double seconds = cfg_.timeouts.body_read;
  if (const double total = cfg_.timeouts.body_total; total > 0) {
    const double left = total - std::chrono::duration<double>(Clock::now() - body_from_).count();
    seconds = std::min(seconds > 0 ? seconds : total, std::max(left, 0.001));  // 0 would be no deadline
  }
  set_deadline(seconds);
}

void H1ServerConn::on_deadline() {
  if (lingering_) {
    on_linger_deadline();
    return;
  }
  if (phase_ == Phase::closed || phase_ == Phase::upgraded) return;
  if (phase_ == Phase::head && rend_ > rbeg_ && !response_started_) {
    fail_request(408, "request header timeout");
    return;
  }
  if (phase_ == Phase::idle && (writing_ || !outq_.empty())) {
    // Idle time counts from the last response's write (which has its own
    // deadline), not from when it was queued.
    set_deadline(cfg_.timeouts.keepalive);
    return;
  }
  if (cur_ && phase_ == Phase::dispatched_streaming && !cur_->body_eof()) {
    cur_->body_fail(Error::make(ErrorKind::timeout, "request body read timeout"));
    cur_->pump();
  } else if (phase_ == Phase::head && !response_started_ && cfg_.refusals) {
    cfg_.refusals->count(RefusalReason::slow_head, t_->remote_address());
  }
  close_now();
}

void H1ServerConn::on_write_deadline() {
  if (phase_ == Phase::closed || phase_ == Phase::upgraded || !writing_) return;
  // The peer stopped reading. The connection is unusable.
  if (cur_ && phase_ == Phase::dispatched_streaming && !cur_->body_finished()) {
    cur_->body_fail(Error::make(ErrorKind::timeout, "response write timeout"));
    cur_->pump();
  }
  close_now(Loss::write_timeout);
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
  // The read is what keeps the connection: if what it brings has no memory and nothing else is
  // under way, the connection would be gone with its place in the server's books still taken.
  t_->read_some(asio::buffer(rbuf_.get() + rend_, rcap_ - rend_), [self](const asio::error_code& ec, size_t n) {
    try {
      self->on_read(ec, n);
    }
    WH_RETHROW_FORCED_UNWIND
    catch (...) {
      self->give_up();
    }
  });
}

void H1ServerConn::on_read(const asio::error_code& ec, size_t n) {
  reading_ = false;
  if (lingering_) {  // a read issued before the close: its bytes are drained input
    if (ec == asio::error::operation_aborted && !linger_half_closed_) {
      linger_read();  // cancelled by linger_close() (TLS): on to close_notify
      return;
    }
    on_linger_read(ec, n);
    return;
  }
  // watch_peer() started this read, then the connection became a WebSocket. It
  // must learn the end too, also if stop() closed the connection meanwhile.
  if (auto stream = std::exchange(resumed_, {})) {
    // Without memory to hand these bytes over they are lost, and the session's stream ends here: it
    // hears of that as of any read that failed. What arrived() itself throws is the session's, which
    // goes on if it came out of the application's receiver (see give_up()).
    std::string data;
    asio::error_code end = ec;
    try {
      data.assign(rbuf_.get() + rend_, n);
    }
    WH_RETHROW_FORCED_UNWIND
    catch (...) {
      end = asio::error::no_memory;
    }
    stream->arrived(end, std::move(data));
    return;
  }
  if (phase_ == Phase::closed) return;
  if (ec) {
    read_eof_ = true;
    if (cur_) cur_->lost_to(Loss::client);  // whatever ends the exchange from here on
    if (cur_ && streaming_ && !cur_->body_eof()) {
      cur_->body_fail(Error::make(ErrorKind::closed, "client closed connection during body"));
      cur_->pump();
      if (phase_ == Phase::closed) return;
    }
    if (cur_ && cur_->peer_watched()) {
      keep_alive_ = false;
      auto keep = cur_;
      keep->peer_lost();  // may end the exchange
      if (phase_ == Phase::closed) return;
    }
    // Peer went away (or half-closed). A request that reached the handler gets
    // its response first; one that didn't (its inline body is incomplete now)
    // never will: close once queued responses are written.
    if (!cur_ || phase_ == Phase::idle || phase_ == Phase::head || phase_ == Phase::body_inline)
      close_after_output();
    else
      keep_alive_ = false;
    return;
  }
  rend_ += n;
  // A read that filled the buffer suggests more is queued: read bigger next time.
  if (rend_ == rcap_ && rcap_ < kMaxReadBuf) resize_buffer(rcap_ * 2);
  parse();
}

void H1ServerConn::parse() {
  // Handlers may respond or ask for more body inline, which lands back here
  // (response_queued / body_wanted). Never re-enter llhttp_execute: note the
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
      if (streaming_ && cur_) cur_->pump();
      if (phase_ == Phase::body_inline) arm_inline_deadline();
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
          cur_->pump();  // remaining body + EOF
        if (cur_ && phase_ != Phase::closed) watch_peer(cur_.get());
        return;
      }
      // paused at headers_complete in streaming mode
      llhttp_resume(&parser_);
      dispatch();
      if (held_ && phase_ != Phase::closed) {
        paused_ = true;  // not a byte of the body until a read admits it (body_wanted)
        return;
      }
      continue;
    }
    if (phase_ == Phase::closed) return;
    const char* reason = llhttp_get_error_reason(&parser_);
    if (streaming_ && cur_) {
      if (cur_->body_error().kind == ErrorKind::too_large) {  // set by on_body
        H1Exchange* ex = cur_.get();
        body_rejected(ex);
        ex->pump();
        return;
      }
      // A response is already under way, so no error response can be sent:
      // the body reader learns about the malformed body instead.
      if (response_started_ && !cur_->body_finished())
        cur_->body_fail(Error::make(ErrorKind::protocol,
                                    std::string("malformed request body: ") + (reason ? reason : "parse error")));
      if (cur_->body_failed()) {
        cur_->pump();
        if (phase_ == Phase::closed) return;
      }
    }
    // Parse error: 400 unless a more specific failure was already sent.
    if (!response_started_) {
      fail_request(400, reason ? reason : "bad request");
    } else {
      keep_alive_ = false;  // close once the started response is complete
      paused_ = true;       // llhttp is in its error state: never parse further
    }
    return;
  }
  if (phase_ == Phase::closed || paused_) return;
  if (streaming_ && cur_ && cur_->body_queued() >= cfg_.limits.body_high_water) return;  // backpressure
  do_read();
}

void H1ServerConn::dispatch() {
  if (!cur_) return;
  phase_ = streaming_ && !message_done_ ? Phase::dispatched_streaming : Phase::waiting_response;
  // Handler time is not bounded; a reader waiting for body bytes is (the
  // exchange's body timeout). Only the read-side deadline is cleared: a
  // pipelined earlier response may still be being written (write_deadline_).
  deadline_.clear();
  response_started_ = false;
  keep_alive_ = cur_->head.keep_alive && cfg_.http1.keepalive && !shutting_down_;
  if (core_->handler) core_->handler(cur_);
}

void H1ServerConn::body_wanted(H1Exchange* ex) {
  // Never after a rejection (body_rejected()): no go-ahead, no more input.
  if (ex != cur_.get() || ex->body_failed()) return;
  // The read committed a cap the declared length fits in.
  if (held_) {
    held_ = false;
    paused_ = false;
  }
  if (ex->head.expect_continue && !continue_sent_ && !response_started_) {
    continue_sent_ = true;
    OutItem it;
    it.head = "HTTP/1.1 100 Continue\r\n\r\n";
    queue_write(std::move(it));
  }
  if (!ex->body_finished() && ex->body_queued() < cfg_.limits.body_high_water && !paused_) {
    if (rbeg_ < rend_)
      parse();
    else
      do_read();
  }
}

void H1ServerConn::watch_peer(H1Exchange* ex) {
  if (ex != cur_.get() || !ex->peer_watched()) return;
  if (read_eof_) {
    ex->peer_lost();
    return;
  }
  // The rest of the body is read as the application asks for it, which finds
  // the end, too. After that, one read stays pending. Bytes it gets are the
  // next request's: parsed after this one, and nothing is read beyond them.
  if (message_done_ && rbeg_ == rend_) do_read();
}

void H1ServerConn::body_rejected(H1Exchange* ex) {
  // Over the committed cap, or a read timed out. Either takes a handler that
  // reads, so it is running and answers (or finishes the response it
  // started). The rest of the body is never read: the connection closes
  // after that response.
  if (ex != cur_.get()) return;
  keep_alive_ = false;
  paused_ = true;
}

bool H1ServerConn::build_head(int status, const Headers& headers, int64_t body_size, bool& keep_alive, std::string& out,
                              ResponseFraming& f, bool& chunked) {
  const bool is10 = cur_->head.version_minor == 0;
  out.reserve(256 + headers.size() * 48);
  out += is10 ? "HTTP/1.0 " : "HTTP/1.1 ";
  char num[24];
  auto r = std::to_chars(num, num + sizeof(num), status);
  out.append(num, r.ptr);
  out += ' ';
  out += response_reason(status, headers);
  out += "\r\n";
  bool ok = build_response_head(cfg_, cur_->head.method, status, headers, body_size, /*http1=*/true, alt_svc_, f,
                                [&out](std::string_view k, std::string_view v) {
                                  out += k;
                                  out += ": ";
                                  out += v;
                                  out += "\r\n";
                                });
  if (!ok) return false;
  if (f.close || shutting_down_ || core_->draining.load(std::memory_order_relaxed)) keep_alive = false;
  chunked = false;
  if (f.content_length >= 0) {
    out += "Content-Length: ";
    r = std::to_chars(num, num + sizeof(num), f.content_length);
    out.append(num, r.ptr);
    out += "\r\n";
  } else if (!f.no_content && body_size == kStreamedBody) {
    if (is10)
      keep_alive = false;  // close-delimited body
    else
      chunked = true;
  }
  if (chunked) out += "Transfer-Encoding: chunked\r\n";
  if (!keep_alive)
    out += "Connection: close\r\n";
  else if (is10)
    out += "Connection: keep-alive\r\n";
  out += "\r\n";
  return true;
}

void H1ServerConn::send_full(H1Exchange* ex, int status, Headers headers, Payload body, Exchange::DoneCb done) {
  if (ex != cur_.get() || response_started_ || phase_ == Phase::closed) {
    if (done) done(Error::make(ErrorKind::invalid, "response already sent or connection closed"));
    return;
  }
  // Responding before the whole request body arrived: can't reuse the connection.
  bool keep_alive = keep_alive_ && message_done_;
  OutItem it;
  ResponseFraming f;
  bool chunked;
  if (!build_head(status, headers, static_cast<int64_t>(body.size), keep_alive, it.head, f, chunked)) {
    // Nobody to tell (fire-and-forget respond): never leave the client
    // waiting for a response that will not come.
    if (done)
      done(Error::make(ErrorKind::invalid, "invalid status or header (CR/LF/NUL or bad name)"));
    else
      close_now();
    return;
  }
  keep_alive_ = keep_alive;
  response_started_ = true;
  response_ending_ = true;
  if (!f.no_content) it.body = std::move(body);
  it.done = std::move(done);
  it.last = true;
  queue_write(std::move(it));
  response_queued();
}

void H1ServerConn::send_head(H1Exchange* ex, int status, Headers headers, Exchange::DoneCb done) {
  if (ex != cur_.get() || response_started_ || phase_ == Phase::closed) {
    if (done) done(Error::make(ErrorKind::invalid, "response already started or connection closed"));
    return;
  }
  bool keep_alive = keep_alive_ && message_done_;
  OutItem it;
  ResponseFraming f;
  bool chunked;
  if (!build_head(status, headers, kStreamedBody, keep_alive, it.head, f, chunked)) {
    // Nobody to tell (fire-and-forget respond): never leave the client
    // waiting for a response that will not come.
    if (done)
      done(Error::make(ErrorKind::invalid, "invalid status or header (CR/LF/NUL or bad name)"));
    else
      close_now();
    return;
  }
  keep_alive_ = keep_alive;
  response_started_ = true;
  response_head_only_ = f.no_content;
  response_chunked_ = chunked;
  response_remaining_ = f.no_content ? -1 : f.content_length;
  it.done = std::move(done);
  queue_write(std::move(it));
}

void H1ServerConn::send_chunk(H1Exchange* ex, Payload chunk, Exchange::DoneCb done) {
  if (ex != cur_.get() || !response_started_ || response_ending_ || phase_ == Phase::closed) {
    if (done) done(Error::make(ErrorKind::closed, "response not writable"));
    return;
  }
  if (response_remaining_ >= 0 && chunk.size > static_cast<uint64_t>(response_remaining_)) {
    // Refused whole: a declared length is a promise about the framing. The
    // response can no longer end cleanly, so the connection will not be
    // reused (send_end closes it on the shortfall).
    keep_alive_ = false;
    if (done) done(Error::make(ErrorKind::invalid, "write exceeds the declared Content-Length"));
    return;
  }
  OutItem it;
  it.done = std::move(done);
  if (response_head_only_ || chunk.empty()) {
    queue_write(std::move(it));
    return;
  }
  if (response_remaining_ >= 0) response_remaining_ -= static_cast<int64_t>(chunk.size);
  if (response_chunked_) {
    char hex[24];
    auto r = std::to_chars(hex, hex + sizeof(hex), chunk.size, 16);
    it.head.assign(hex, r.ptr);
    it.head += "\r\n";
    it.tail = "\r\n";
  }
  it.body = std::move(chunk);
  queue_write(std::move(it));
}

// The socket for `file`, once for all of its parts.
bool H1ServerConn::attach_socket(FileBody& file) {
  // asio passes MSG_DONTWAIT and may leave the socket itself blocking.
  asio::error_code ec;
  t_->socket().native_non_blocking(true, ec);
  file.sock = ec ? -1 : ::fcntl(t_->socket().native_handle(), F_DUPFD_CLOEXEC, 0);
  file.workers = core_->file_workers;
  return file.sock >= 0;
}

void H1ServerConn::send_file_chunk(H1Exchange* ex, std::shared_ptr<FileBody> file, Exchange::DoneCb done) {
  auto fail = [&](Error e) {
    if (done) done(std::move(e));
  };
  if (ex != cur_.get() || !response_started_ || response_ending_ || phase_ == Phase::closed)
    return fail(Error::make(ErrorKind::closed, "response not writable"));
  if (response_remaining_ < 0 || file->remaining > static_cast<uint64_t>(response_remaining_)) {
    keep_alive_ = false;
    return fail(Error::make(ErrorKind::invalid, "a file response needs its exact Content-Length"));
  }
  if (file->sock < 0 && !attach_socket(*file))
    return fail(Error::make(ErrorKind::internal, "cannot duplicate the socket"));
  response_remaining_ -= static_cast<int64_t>(file->remaining);
  OutItem it;
  it.file = std::move(file);
  it.done = std::move(done);
  queue_write(std::move(it));
}

// As with send_full(), the application is done with the exchange once the
// response is queued; an abort until the file is out goes to abort_file().
void H1ServerConn::send_file(H1Exchange* ex, int status, Headers headers, std::shared_ptr<FileBody> file,
                             Exchange::DoneCb done) {
  auto fail = [&](Error e) {
    if (done) done(std::move(e));
  };
  if (!attach_socket(*file)) return fail(Error::make(ErrorKind::internal, "cannot duplicate the socket"));
  // send_head() reports a refused head at once, through this callback.
  auto refused = std::make_shared<Error>();
  send_head(ex, status, std::move(headers), [refused](Error e) { *refused = std::move(e); });
  if (*refused) return fail(*refused);
  if (phase_ == Phase::closed) return fail(Error::make(ErrorKind::closed, "connection closed"));
  if (response_head_only_) return send_end(ex, {}, std::move(done));
  if (response_remaining_ < 0 || static_cast<uint64_t>(response_remaining_) != file->remaining) {
    keep_alive_ = false;
    return fail(Error::make(ErrorKind::invalid, "a file response needs its exact Content-Length"));
  }
  response_remaining_ = 0;
  response_ending_ = true;
  OutItem it;
  it.file = std::move(file);
  it.done = std::move(done);
  it.last = true;
  queue_write(std::move(it));
  response_queued();
}

void H1ServerConn::abort_file(const std::weak_ptr<FileBody>& file) {
  if (!file.expired()) close_now();
}

// The file item is in flight (writing_): a worker sends until the socket is
// full, then the I/O thread waits for it to drain, and so on.
void H1ServerConn::send_file_part(std::shared_ptr<FileBody> file) {
  constexpr uint64_t kBudget = 4 * 1024 * 1024;  // then it is another file's turn
  // The write timeout bounds a peer that stopped reading, not a slow disk.
  write_deadline_.clear();
  auto workers = file->workers;
  bool queued = workers->post([self = shared_from_this(), file]() mutable {
    auto progress = wh::send_file_part(*file, kBudget);
    auto engine = self->core_->engine;  // keeps the I/O thread while submitting
    auto& thread = self->t_->io();
    // The write waits for this answer, and the connection for the write.
    thread.submit_patiently([self = std::move(self), file = std::move(file), progress]() mutable {
      self->step([&] { self->on_file_part(std::move(file), progress); });
    });
  });
  if (!queued) {
    // Not from here: flush() runs inside send_file().
    t_->io().submit([self = shared_from_this()] {
      self->step([&] { self->on_output(Error::make(ErrorKind::internal, "cannot start a file worker thread")); });
    });
  }
}

void H1ServerConn::on_file_part(std::shared_ptr<FileBody> file, FileProgress progress) {
  using State = FileProgress::State;
  if (phase_ == Phase::closed) return on_written(asio::error::operation_aborted);
  if (const auto ec = t_->kernel_tls_error()) return on_written(ec);
  switch (progress.state) {
    case State::more: return send_file_part(std::move(file));
    case State::done:
      file.reset();  // before the callbacks: nothing is left to abort
      return on_written({});
    case State::truncated: return on_output(short_response_error());
    case State::read_failed:
      return on_output(
          Error::make(ErrorKind::internal,
                      "file read failed: " + asio::error_code(progress.error, asio::system_category()).message()));
    case State::write_failed: return on_written(asio::error_code(progress.error, asio::system_category()));
    case State::blocked: break;
  }
  write_deadline_.expire_after(write_timeout_);
  t_->socket().async_wait(tcp::socket::wait_write,
                          [self = shared_from_this(), file = std::move(file)](const asio::error_code& ec) mutable {
                            self->step([&] {
                              if (ec || self->phase_ == Phase::closed)
                                return self->on_written(ec ? ec : asio::error::operation_aborted);
                              self->send_file_part(std::move(file));
                            });
                          });
}

void H1ServerConn::send_end(H1Exchange* ex, Headers trailers, Exchange::DoneCb done) {
  if (ex != cur_.get() || !response_started_ || response_ending_ || phase_ == Phase::closed) {
    if (done) done(Error::make(ErrorKind::closed, "response not writable"));
    return;
  }
  response_ending_ = true;
  Error shortfall;
  if (response_remaining_ > 0) {
    // Fewer bytes than declared: the peer would read the next response as
    // the rest of this body. Flush what was sent, then close.
    keep_alive_ = false;
    shortfall = short_response_error();
  }
  OutItem it;
  if (response_chunked_) {
    it.head = "0\r\n";
    for_each_trailer(trailers, [&it](std::string_view k, std::string_view v) {
      it.head += k;
      it.head += ": ";
      it.head += v;
      it.head += "\r\n";
    });
    it.head += "\r\n";
  }
  if (shortfall && done)
    it.done = [done = std::move(done), shortfall](Error e) { done(e ? e : shortfall); };
  else
    it.done = std::move(done);
  it.last = true;
  queue_write(std::move(it));
  response_queued();
}

void H1ServerConn::abort_exchange(H1Exchange* ex) {
  if (ex != cur_.get()) return;
  // A close-delimited body (HTTP/1.0, no Content-Length) ends where the
  // connection does: a FIN would pass the truncated body off as complete.
  // Reset the connection instead (SO_LINGER 0 makes close() send RST).
  // Bodies with a Content-Length or chunked framing are visibly cut short,
  // and a WebSocket handshake (upgraded) has no body to pass off.
  if (phase_ != Phase::upgraded && response_started_ && !response_ending_ && !response_head_only_ &&
      !response_chunked_ && response_remaining_ < 0) {
    t_->reset_on_close();
  }
  close_now();
}

void H1ServerConn::queue_write(OutItem item) {
  item.write_timeout = cur_ ? cur_->write_timeout() : cfg_.timeouts.write;
  unwritten_bytes_ += item.size();
  if (item.file) ++unwritten_files_;
  outq_.push_back(std::move(item));
  if (!writing_) flush();
}

void H1ServerConn::flush() {
  // A completion callback may have started the next write already.
  if (writing_ || outq_.empty() || phase_ == Phase::closed) return;
  writing_ = true;
  write_timeout_ = outq_.front().write_timeout;
  if (phase_ != Phase::upgraded) write_deadline_.expire_after(write_timeout_);
  wbufs_.clear();
  inflight_.clear();
  if (outq_.front().file) {
    writing_file_ = true;
    auto file = std::move(outq_.front().file);
    inflight_.push_back(std::move(outq_.front()));
    outq_.pop_front();
    send_file_part(std::move(file));
    return;
  }
  // Coalesce everything queued (up to a file or another timeout) into one gathered write.
  while (!outq_.empty() && !outq_.front().file && outq_.front().write_timeout == write_timeout_ &&
         inflight_.size() < 64) {
    inflight_.push_back(std::move(outq_.front()));
    outq_.pop_front();
  }
  for (auto& it : inflight_) {
    if (!it.head.empty()) wbufs_.emplace_back(it.head.data(), it.head.size());
    if (it.body.size) wbufs_.emplace_back(it.body.data, it.body.size);
    if (!it.tail.empty()) wbufs_.emplace_back(it.tail.data(), it.tail.size());
  }
  auto self = shared_from_this();
  // As for the read: with nothing else pending, a step without memory in here would leave a
  // connection that nothing ends, and that an application holding its exchange keeps for good.
  t_->write(wbufs_, [self](const asio::error_code& ec, size_t) {
    try {
      self->on_written(ec);
    }
    WH_RETHROW_FORCED_UNWIND
    catch (...) {
      self->give_up();
    }
  });
}

void H1ServerConn::on_written(const asio::error_code& ec) {
  if (!ec) return on_output({});
  // The write that close_now() cut off: its caller gets the cause, not "operation aborted".
  if (write_timed_out_) return on_output(Error::make(ErrorKind::closed, loss_text(Loss::write_timeout)));
  if (cur_) cur_->lost_to(Loss::client);  // the socket took no more
  on_output(Error::make(ErrorKind::closed, "write failed: " + ec.message()));
}

void H1ServerConn::on_output(const Error& err) {
  if (writing_file_) --unwritten_files_;
  writing_ = writing_file_ = false;
  write_deadline_.clear();  // re-armed by flush() if more output is queued
  auto done_items = std::move(inflight_);
  inflight_.clear();
  for (auto& it : done_items) {
    unwritten_bytes_ -= it.size();
    it.body = {};  // before the callbacks: they may write again, with the same memory
  }
  size_t finished = 0;
  for (auto& it : done_items) {
    if (it.done) it.done(err.copy());
    if (it.last) ++finished;
  }
  if (err) {
    close_now();
    return;
  }
  if (phase_ == Phase::closed || phase_ == Phase::upgraded) return;
  pending_responses_ -= std::min(pending_responses_, finished);
  if (advance_waiting_ && may_read_ahead()) {
    advance();
    if (phase_ == Phase::closed || writing_) return;
  }
  if (!outq_.empty()) {
    flush();
  } else if (closing_ || (shutting_down_ && phase_ == Phase::idle)) {
    close_after_output();
  } else if (phase_ == Phase::idle) {
    set_deadline(cfg_.timeouts.keepalive);
  }
}

// The current response is completely queued.
void H1ServerConn::response_queued() {
  ++pending_responses_;
  advance();
}

// Whether to answer another pipelined request before the queued responses are
// written. They wait for as long as the peer doesn't read, so only small ones
// may pile up: no file, and little memory.
bool H1ServerConn::may_read_ahead() const noexcept {
  return !pending_responses_ ||
         (pending_responses_ < cfg_.http1.max_pipelined && !unwritten_files_ && unwritten_bytes_ <= kMaxReadAheadBytes);
}

// Move on to the next request once the current response is queued (or, past
// the pipelining limits, once enough of the responses has been written).
void H1ServerConn::advance() {
  advance_waiting_ = false;
  if (phase_ == Phase::upgraded || phase_ == Phase::closed) return;
  // A refused Upgrade leaves llhttp in upgrade mode and the peer may already
  // be speaking the new protocol: never parse further bytes as HTTP/1.
  bool can_continue = keep_alive_ && message_done_ && !read_eof_ && !shutting_down_ && !(cur_ && cur_->head.upgrade) &&
                      !core_->draining.load(std::memory_order_relaxed);
  if (can_continue && !may_read_ahead()) {
    advance_waiting_ = true;  // on_written() calls back
    return;
  }
  if (cur_) {
    release_exchange(*cur_, "response finished before body was read");
    cur_.reset();
  }
  if (!can_continue) {
    close_after_output(/*graceful=*/true);  // never parse (or answer) bytes after the last response
    return;
  }
  reset_message();
  set_deadline(cfg_.timeouts.keepalive);  // writes in flight have write_deadline_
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
  continue_sent_ = false;
  total_streamed_ = 0;
  held_ = false;
  response_started_ = response_ending_ = response_chunked_ = response_head_only_ = false;
  response_remaining_ = -1;
}

void H1ServerConn::fail_request(int status, const char* why) {
  if (phase_ == Phase::closed) return;
  keep_alive_ = false;
  paused_ = true;
  if (response_started_) {
    // The handler's response is already on the wire (e.g. the trailers of a
    // streamed upload broke a limit): an error head would corrupt it. Fail
    // the body reader instead; the connection closes once the started
    // response is complete. Inside llhttp the caller (parse_once) delivers
    // the error after llhttp_execute returned.
    if (cur_ && !cur_->body_finished()) {
      cur_->body_fail(Error::make(ErrorKind::protocol, why));
      if (!in_parse_) cur_->pump();
    }
    return;
  }
  // Not a body past a limit, nor what goes wrong under a handler: those are the application's matter.
  if (cfg_.refusals && status != 413 && !(streaming_ && cur_))
    cfg_.refusals->count(refusal_of_status(status), t_->remote_address());
  response_started_ = true;
  if (cur_) {
    release_exchange(*cur_, why);
    cur_.reset();
  }
  std::string msg = why;
  msg += '\n';
  OutItem it;
  std::string& out = it.head;
  char num[24];
  out.reserve(160 + msg.size());
  out += "HTTP/1.1 ";
  auto r = std::to_chars(num, num + sizeof(num), status);
  out.append(num, r.ptr);
  out += ' ';
  out += reason_phrase(status);
  out += "\r\nContent-Type: text/plain\r\nContent-Length: ";
  r = std::to_chars(num, num + sizeof(num), msg.size());
  out.append(num, r.ptr);
  out += "\r\nConnection: close\r\n";
  for (const auto& [k, v] : cfg_.error_headers) {  // ServerConfig.error_headers (validated in Python)
    out += k;
    out += ": ";
    out += v;
    out += "\r\n";
  }
  out += "\r\n";
  out += msg;
  closing_ = true;
  queue_write(std::move(it));
}

// Detach the exchange from this connection and complete a pending body read
// (the reader usually captures the exchange itself: leaving it pending
// would keep the exchange and its buffers alive forever).
void H1ServerConn::release_exchange(H1Exchange& ex, const char* why) {
  ex.detach();
  ex.release_body(Error::make(ErrorKind::closed, why));
  ex.pump();
}

// Stop reading and close the connection once every queued response has been
// written: after the last response of a keep-alive connection with a
// graceful transport shutdown (TLS close_notify), otherwise at once.
void H1ServerConn::close_after_output(bool graceful) {
  if (phase_ == Phase::closed) return;
  closing_ = true;
  paused_ = true;
  if (graceful) graceful_close_ = true;
  if (writing_ || !outq_.empty()) return;  // on_written() comes back here
  // Kernel TLS: the kernel may still hold a record that didn't fit into the socket, which no call tells us, and
  // drops it with the connection.
  if (t_->kernel_tls() || has_unread_input()) {
    linger_close();
    return;
  }
  if (!graceful_close_) {
    close_now();
    return;
  }
  auto self = shared_from_this();
  phase_ = Phase::closed;
  deadline_.cancel();
  write_deadline_.cancel();
  if (cur_) {
    release_exchange(*cur_, "connection closed");
    cur_.reset();
  }
  t_->shutdown([self] { self->core_->remove(self->id); });
}

// Input the client sent that this connection will never read: the rest of
// the current request (a refused, unread or held body), bytes already
// buffered (pipelined requests) or waiting in the kernel.
bool H1ServerConn::has_unread_input() {
  if (read_eof_ || phase_ == Phase::upgraded) return false;
  if (rend_ > rbeg_) return true;
  if (phase_ != Phase::idle && !message_done_) return true;
  asio::error_code ec;
  return t_->socket().available(ec) > 0 && !ec;
}

// Half-close, then drain and discard input (bounded by kLingerSeconds and
// kLingerBytes once the response left) until the client closes, then
// close: the client reads the whole response instead of a reset. TLS sends close_notify before the
// FIN, so even a close-delimited (HTTP/1.0) response ends cleanly; the
// drain then reads the TCP socket itself (records discarded undecrypted).
void H1ServerConn::linger_close() {
  auto keep = shared_from_this();
  phase_ = Phase::closed;
  deadline_.cancel();
  write_deadline_.cancel();
  if (cur_) {
    release_exchange(*cur_, "connection closed");
    cur_.reset();
  }
  lingering_ = true;
  linger_left_ = kLingerBytes;
  linger_unsent_ = t_->unacked();
  linger_stalled_ = 0;
  // on_linger_deadline() ends the drain. stop() may have begun before it.
  deadline_.expire_after(shutting_down_ ? kLingerStopSeconds : kLingerSeconds);
  if (!reading_) {
    linger_read();
    return;
  }
  // A read is in flight (the handler answered mid-upload): the close must
  // not wait for the client's next bytes.
  if (!t_->ssl()) {
    // Plain TCP: half-close now; that read goes on as the first drain read.
    linger_half_closed_ = true;
    asio::error_code ec;
    t_->socket().shutdown(tcp::socket::shutdown_send, ec);
    if (ec) finish_linger();
    return;
  }
  // TLS: close_notify cannot be written while the stream's read operation
  // runs. Cancel it; on_read() sees operation_aborted and goes on to
  // close_notify. A cancelled read only abandons a partial record (still
  // buffered, never decrypted; nothing reads the stream afterwards).
  asio::error_code ec;
  t_->socket().cancel(ec);
  if (ec) finish_linger();
}

void H1ServerConn::linger_read() {
  if (!lingering_) return;
  if (!linger_half_closed_) {
    linger_half_closed_ = true;
    auto self = shared_from_this();
    // close_notify first (TLS); the half-close and drain follow whatever
    // its outcome. The deadline bounds a peer that does not read it.
    t_->send_close_notify([self] { self->step([&] { self->linger_half_close(); }); });
    return;
  }
  reading_ = true;
  auto self = shared_from_this();
  t_->socket().async_read_some(asio::buffer(rbuf_.get(), rcap_), [self](const asio::error_code& ec, size_t n) {
    self->reading_ = false;
    self->step([&] { self->on_linger_read(ec, n); });
  });
}

void H1ServerConn::linger_half_close() {
  if (!lingering_) return;  // ended (deadline, force_close) while close_notify was written
  // With kernel TLS a FIN would overtake records that the kernel still holds: on_linger_deadline() sends it.
  if (t_->kernel_tls()) {
    deadline_.expire_after(kLingerStopSeconds);
  } else {
    asio::error_code ec;
    t_->socket().shutdown(tcp::socket::shutdown_send, ec);
    if (ec) {
      finish_linger();
      return;
    }
  }
  linger_read();
}

void H1ServerConn::on_linger_read(const asio::error_code& ec, size_t n) {
  if (!lingering_) return;
  if (ec) {  // EOF (the client closed) or an error
    if (ec == asio::error::eof && t_->kernel_tls()) {
      // Closed for sending only, it may still read. on_linger_deadline() ends that, or an error of the
      // socket. This wait also keeps the connection alive: the deadline doesn't.
      linger_eof_ = true;
      deadline_.expire_after(kLingerStopSeconds);
      t_->socket().async_wait(tcp::socket::wait_error, [self = shared_from_this()](const asio::error_code&) {
        self->step([&] { self->finish_linger(); });
      });
      return;
    }
    finish_linger();
    return;
  }
  // Input counts once the response has left (on_linger_deadline() bounds the time until then).
  if (!t_->unacked()) {
    if (n >= linger_left_) {
      finish_linger();
      return;
    }
    linger_left_ -= n;
  }
  rbeg_ = rend_ = 0;
  linger_read();
}

void H1ServerConn::on_linger_deadline() {
  // Kernel TLS: until the response has left, it is looked at often. The FIN waits for it, and so
  // does a client that has ended its output, for which there is nothing more to drain.
  const bool holds_fin = t_->kernel_tls() && !linger_fin_;
  const double step = shutting_down_ || holds_fin ? kLingerStopSeconds : kLingerSeconds;
  const size_t unsent = t_->unacked();
  const bool was_sending = linger_unsent_ > 0;
  linger_stalled_ = unsent < linger_unsent_ ? 0 : linger_stalled_ + step;
  linger_unsent_ = unsent;
  const double limit = write_timeout_;
  // The response just left: the client still gets its time to read and close. With kernel TLS the
  // next look also tells whether a last record followed, which only the kernel knew of.
  if (unsent ? limit <= 0 || linger_stalled_ < limit : was_sending && (!shutting_down_ || t_->kernel_tls())) {
    deadline_.expire_after(step);
    return;
  }
  if (holds_fin && !unsent && !linger_eof_ && !shutting_down_) {
    linger_fin_ = true;
    asio::error_code ec;
    t_->socket().shutdown(tcp::socket::shutdown_send, ec);
    if (!ec) {
      deadline_.expire_after(kLingerSeconds);
      return;
    }
  }
  finish_linger();
}

void H1ServerConn::finish_linger() {
  if (!lingering_) return;
  lingering_ = false;
  auto keep = shared_from_this();
  deadline_.cancel();
  t_->close();
  core_->remove(id);
}

void H1ServerConn::close_now(Loss why) {
  if (lingering_) {  // force_close() during the drain
    finish_linger();
    return;
  }
  if (phase_ == Phase::closed) return;
  // Releasing the exchange and leaving the core may drop the last owners.
  auto keep = shared_from_this();
  phase_ = Phase::closed;
  deadline_.cancel();
  write_deadline_.cancel();
  write_timed_out_ = why == Loss::write_timeout;
  const char* text = write_timed_out_ ? loss_text(why) : "connection closed";
  if (cur_) {
    cur_->lost_to(why);
    release_exchange(*cur_, text);
    cur_.reset();
  }
  for (auto& it : outq_)
    if (it.done) it.done(Error::make(ErrorKind::closed, text));
  outq_.clear();
  if (writing_file_) {
    // The worker's duplicate would keep the connection open until its call
    // returns: end it now, which also makes that call fail.
    asio::error_code ec;
    t_->socket().shutdown(tcp::socket::shutdown_both, ec);
  }
  t_->close();
  core_->remove(id);
}

void H1ServerConn::graceful_shutdown() {
  shutting_down_ = true;
  step([this] {
    if (lingering_ && t_->kernel_tls())
      deadline_.expire_after(kLingerStopSeconds);
    else if (lingering_)  // once the response is out, stop() need not wait for the drain
      on_linger_deadline();
    else if (phase_ == Phase::idle)
      close_after_output();
  });
}

void H1ServerConn::force_close() {
  auto keep = shared_from_this();
  try {
    close_now(Loss::stopped);
  }
  WH_RETHROW_FORCED_UNWIND
  catch (...) {  // no memory for what the close tells: it is forced all the same, and nobody else would end it
    give_up();
  }
}

void H1ServerConn::give_up() {
  if (phase_ == Phase::upgraded && !id) return;  // a WebSocket's, which has the entry and ends by itself
  auto keep = shared_from_this();
  // As a connection that broke, not one that ended: a client must not take what it got for whole.
  // Before the close, which is what tells it.
  t_->reset_on_close();
  try {
    close_now(Loss::closed);
  }
  WH_RETHROW_FORCED_UNWIND
  catch (...) {  // again without memory, for what the close tells: the rest of it follows here
  }
  phase_ = Phase::closed;
  lingering_ = false;
  t_->close();
  core_->remove(id);
  // Whoever still waits is told. Each callback leaves its place first: it may come back here.
  if (auto ex = std::exchange(cur_, nullptr)) {
    ex->detach();
    ex->abandon();
  }
  // Of the write in flight only the callbacks: it may still refer to the bytes, or it was lost with
  // the memory and will never end.
  const auto tell = [](Exchange::DoneCb& done) {
    if (!done) return;
    try {
      std::exchange(done, nullptr)(Error::make(ErrorKind::closed, "connection closed"));
    }
    WH_RETHROW_FORCED_UNWIND
    catch (...) {
    }
  };
  for (auto& it : inflight_) tell(it.done);
  while (!outq_.empty()) {
    OutItem it = std::move(outq_.front());
    outq_.pop_front();
    tell(it.done);
  }
}

void H1ServerConn::upgrade_websocket(H1Exchange* ex, Headers headers, WsOptions opts, Exchange::WsCb cb) {
  if (ex != cur_.get() || response_started_ || phase_ == Phase::closed) {
    cb(nullptr, Error::make(ErrorKind::invalid, "cannot upgrade: response already started"));
    return;
  }
  std::string head = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n";
  bool has_server = false;
  for (auto& [k, v] : headers) {
    if (k == kReasonField) continue;
    if (!is_token(k) || !is_valid_field_value(v)) {
      cb(nullptr, Error::make(ErrorKind::invalid, "invalid handshake header"));
      return;
    }
    switch (classify_response_field(k)) {
      case ResponseField::plain:
      case ResponseField::date:
      case ResponseField::alt_svc: break;
      case ResponseField::server: has_server = true; break;
      default: continue;  // framing and connection-specific fields are ours
    }
    head.append(k).append(": ").append(v).append("\r\n");
  }
  if (!has_server && !cfg_.server_header.empty()) head += "Server: " + cfg_.server_header + "\r\n";
  head += "\r\n";
  response_started_ = true;
  phase_ = Phase::upgraded;
  // From here the connection is the WebSocket's to end, which does not exist before the handshake
  // is written: a step without memory on the way there ends it here.
  try {
    deadline_.cancel();
    write_deadline_.cancel();
    t_->set_write_progress(nullptr);  // the WebSocket keeps its own write timeout
    std::string leftover(rbuf_.get() + rbeg_, rend_ - rbeg_);
    std::shared_ptr<ByteStream> stream = t_;
    if (reading_)
      stream = resumed_ = std::make_shared<H1ResumedStream>(t_);  // the read goes on behind rend_
    else
      rbeg_ = rend_ = 0;
    auto head_ptr = std::make_shared<std::string>(std::move(head));
    auto self = shared_from_this();
    opts.is_client = false;
    std::vector<asio::const_buffer> bufs{asio::buffer(*head_ptr)};
    auto do_upgrade = [self, head_ptr, stream = std::move(stream), leftover = std::move(leftover), opts,
                       cb = std::move(cb)](const asio::error_code& ec, size_t) mutable {
      std::shared_ptr<WebSocket> ws;
      const auto core = self->core_;
      const auto id = self->id;
      bool told = false;  // `cb` was called
      try {
        if (self->cur_) {
          self->release_exchange(*self->cur_, "connection upgraded");
          self->cur_.reset();
        }
        if (ec) {
          self->t_->close();
          self->core_->remove(self->id);
          told = true;
          cb(nullptr, Error::make(ErrorKind::closed, "handshake write failed"));
          return;
        }
        ws = WebSocket::create(std::move(stream), opts, std::move(leftover));
        auto conn = std::make_shared<H1WsConnection>(core);
        conn->io = self->io;
        conn->attach(ws);
        core->replace(id, conn);  // the session now answers for this connection
        self->id = 0;             // and has its entry: this object no longer ends it (give_up())
        ws->set_keepalive(conn);
        ws->add_on_close([core, id] { core->remove(id); });
        bool shutting = self->shutting_down_ || core->draining.load();
        told = true;
        cb(ws, {});
        ws->start();
        if (shutting) ws->close(1001, "server shutting down", nullptr);  // missed the broadcast
      }
      WH_RETHROW_FORCED_UNWIND
      catch (...) {
        // Out of memory around the handover. Before it this object still answers for the connection;
        // after it the session does, which may hold itself through what the application gave it and
        // has no read yet that would tell it of its end. Its entry goes with it (H1WsConnection).
        if (self->id)
          self->give_up();
        else
          ws->give_up();
        // Whoever waits for the session hears that there is none.
        if (!told) {
          try {
            cb(nullptr, Error::make(ErrorKind::closed, "out of memory during the upgrade"));
          }
          WH_RETHROW_FORCED_UNWIND
          catch (...) {
          }
        }
      }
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
  WH_RETHROW_FORCED_UNWIND
  catch (...) {
    give_up();
    throw;
  }
}

}  // namespace wh
