// wirehawk core: HTTP/3 server (ngtcp2 + nghttp3).
//
// Design notes
// * One UDP socket per listener, owned by the listener's I/O thread; every
//   QUIC connection of the listener lives on that thread. Reads are batched
//   (recvmmsg); each connection touched by a batch is flushed once afterwards
//   so ACKs and responses coalesce into few (GSO) sends.
// * Connections are found by any of their source connection ids (plus the
//   client's original destination id). Unknown short-header packets get a
//   stateless reset (token = HKDF(listener secret, cid)), unknown versions a
//   Version Negotiation packet.
// * Address validation: a Retry with an AEAD-protected token (ngtcp2_crypto
//   retry token v2, bound to the client address, 10 s lifetime) is sent to
//   new clients while >= retry_threshold() handshakes are in progress on the
//   listener (default 128; 0 = always). Amplification limits before
//   validation are enforced by ngtcp2.
// * Request bodies: small bodies with a known Content-Length (<=
//   inline_body_limit) are collected before dispatch (body_complete). All
//   others are dispatched at the end of the header section and streamed via
//   read_body(); QUIC flow-control credit for a stream is only returned as
//   the application consumes chunks, so a slow consumer stalls the peer
//   instead of growing buffers.
// * Response DoneCb semantics: start_response() completes once the header
//   section is queued; write() completes when its chunk has been handed to
//   QUIC for transmission while the stream has < 1 MiB unacknowledged data,
//   otherwise when the chunk is acknowledged by the peer; respond() and
//   finish() complete when the peer has acknowledged the whole response
//   (immediately for bodiless HEAD/204/304 responses). Pending callbacks
//   fail with ErrorKind::closed when the stream is reset or the connection
//   dies. Every callback fires exactly once, never from inside an
//   ngtcp2/nghttp3 callback.
#include "http3/server.hpp"

#include <atomic>
#include <charconv>
#include <climits>
#include <deque>
#include <unordered_map>

#include "http3/h3_config.hpp"
#include "http3/h3_fields.hpp"
#include "http3/quic_conn.hpp"
#include "net/deadline.hpp"
#include "net/stream.hpp"
#include "websocket/websocket.hpp"

namespace wh {

namespace h3 {

namespace {
std::atomic<size_t> g_retry_threshold{128};
}
void set_retry_threshold(size_t n) noexcept { g_retry_threshold.store(n); }
size_t retry_threshold() noexcept { return g_retry_threshold.load(); }

namespace {

constexpr size_t kScidLen = 18;
constexpr uint64_t kSendHighWater = 1024 * 1024;
constexpr uint64_t kUniStreamData = 256 * 1024;
constexpr unsigned kStatelessResetPerSecond = 256;
// Request body bytes are coalesced into chunks of up to this size before
// they are handed to the application (one Payload per DATA callback would
// cost an allocation and a wakeup per tiny QUIC frame).
constexpr size_t kCoalesce = 64 * 1024;

class H3Listener;
class H3ServerConn;
class H3Exchange;

Error closed_error(const char* what = "connection closed") { return Error::make(ErrorKind::closed, what); }

// Deferred work goes through IoThread::submit rather than asio::post: tasks
// still queued when the I/O thread stops are dropped by IoThread::stop(), so
// captured exchanges/connections (which reach ServerCore and thus the Engine)
// cannot keep the Engine alive through its own io_context.
template <class F>
void post(IoThread& io, F&& f) {
  io.submit(std::forward<F>(f));
}

// ----------------------------------------------------------------- exchange
class H3Exchange final : public Exchange {
 public:
  H3Exchange(IoThread& io, std::shared_ptr<H3ServerConn> c, int64_t stream_id);
  ~H3Exchange() override;

  void respond(int status, Headers headers, Payload body, DoneCb done) override;
  void start_response(int status, Headers headers, DoneCb done) override;
  void write(Payload chunk, DoneCb done) override;
  void finish(Headers trailers, DoneCb done) override;
  void read_body(ChunkCb cb) override;
  void abort() override;
  void accept_websocket(Headers headers, WsOptions opts, WsCb cb) override;
  const char* http_version() const noexcept override { return "3"; }

  // Hand the next body chunk / EOF / error to a waiting reader.
  void pump();
  // Move coalesced body bytes into `chunks`.
  void seal() {
    if (acc.empty()) return;
    chunks.push_back(Payload::from_string(std::move(acc)));
    acc = std::string();
  }

  // ---- I/O-thread state, driven by H3ServerConn
  std::shared_ptr<H3ServerConn> conn;  // null once the stream is closed
  const int64_t sid;
  // request
  size_t hdr_bytes = 0;
  size_t hdr_count = 0;
  int reject = 0;
  std::string reject_why;
  std::string host;      // Host header (checked against :authority)
  int host_count = 0;
  std::string cookie;    // RFC 9114 4.2.1: cookie crumbs joined with "; "
  bool headers_done = false;
  bool aborted = false;
  bool pump_posted = false;
  Clock::time_point begin_at = Clock::now();
  Clock::time_point last_in = begin_at;
  Clock::time_point last_out = begin_at;
  // A stream that reached the application keeps its slot in the peer's
  // stream limit until the application drops the exchange; otherwise a
  // request-then-reset loop would start unbounded handlers.
  std::weak_ptr<H3ServerConn> credit_conn;
  bool owes_credit = false;
  bool dispatched = false;
  bool inline_body = false;
  bool req_fin = false;
  uint64_t received = 0;
  std::deque<Payload> chunks;
  std::string acc;  // body bytes not yet sealed into `chunks`
  size_t queued = 0;
  size_t credit_owed = 0;
  bool eof = false;
  Error body_error;
  ChunkCb waiter;
  std::unique_ptr<Deadline> body_deadline;
  // response
  bool resp_started = false;
  bool head_only = false;
  bool resp_finished = false;  // finish()/respond() queued the end
  bool fin_read = false;       // EOF handed to nghttp3
  bool stop_reading_sent = false;
  Headers trailers;
  struct Out {
    Payload data;
    DoneCb done;
  };
  std::deque<Out> outq;
  struct Inflight {
    Payload data;
    size_t acked = 0;
    DoneCb done;
  };
  std::deque<Inflight> inflight;
  uint64_t unacked = 0;
  DoneCb final_done;
  bool closed = false;
};

// ------------------------------------------------- WebSocket over a stream
class H3WsStream final : public ByteStream, public std::enable_shared_from_this<H3WsStream> {
 public:
  explicit H3WsStream(std::shared_ptr<H3Exchange> ex) : ex_(std::move(ex)) {}
  void read_some(asio::mutable_buffer buf, IoCallback cb) override;
  void write(const std::vector<asio::const_buffer>& bufs, IoCallback cb) override;
  void close() override;
  void shutdown(std::function<void()> done) override;
  bool is_open() override { return open_; }
  IoThread& io() noexcept override { return ex_->io(); }

 private:
  std::shared_ptr<H3Exchange> ex_;
  Payload cur_;
  size_t off_ = 0;
  bool eof_ = false;
  bool open_ = true;
};

// ------------------------------------------------------------- connection
class H3ServerConn final : public QuicConnBase,
                           public ServerConnection,
                           public std::enable_shared_from_this<H3ServerConn> {
 public:
  H3ServerConn(std::shared_ptr<H3Listener> l, std::shared_ptr<ServerCore> core, IoThread& io);
  ~H3ServerConn() override = default;

  bool init(const ngtcp2_pkt_hd& hd, const ngtcp2_cid* odcid, const uint8_t* token, size_t tokenlen,
            ngtcp2_token_type token_type, const RxPacket& p);

  void graceful_shutdown() override;
  void force_close() override;

  // ---- exchange operations (I/O thread)
  void ex_respond(H3Exchange* ex, int status, Headers headers, Payload body, Exchange::DoneCb done);
  void ex_start(H3Exchange* ex, int status, Headers headers, Exchange::DoneCb done);
  void ex_write(H3Exchange* ex, Payload chunk, Exchange::DoneCb done);
  void ex_finish(H3Exchange* ex, Headers trailers, Exchange::DoneCb done);
  void ex_want_body(H3Exchange* ex);
  void ex_body_consumed(H3Exchange* ex, size_t n);
  void ex_abort(H3Exchange* ex, uint64_t code);
  void ex_websocket(const std::shared_ptr<H3Exchange>& ex, Headers headers, WsOptions opts, Exchange::WsCb cb);

  std::vector<std::string> cids;  // registered in the listener
  bool counted_handshake = false;
  bool in_dirty = false;

 protected:
  UdpSocket& sock() override;
  void request_writable() override;
  void on_closed(const Error& err) override;
  void on_closing() override;

 private:
  static H3ServerConn* S(void* ud) { return static_cast<H3ServerConn*>(static_cast<QuicConnBase*>(ud)); }
  // ngtcp2 callbacks
  static int cb_handshake_completed(ngtcp2_conn*, void* ud);
  static int cb_recv_stream_data(ngtcp2_conn*, uint32_t flags, int64_t sid, uint64_t, const uint8_t* data,
                                 size_t len, void* ud, void*);
  static int cb_acked_stream_data_offset(ngtcp2_conn*, int64_t sid, uint64_t, uint64_t datalen, void* ud,
                                         void*);
  static int cb_stream_close(ngtcp2_conn*, uint32_t flags, int64_t sid, uint64_t rx, uint64_t tx, void* ud,
                             void*);
  static int cb_stream_reset(ngtcp2_conn*, int64_t sid, uint64_t, uint64_t, void* ud, void*);
  static int cb_stream_stop_sending(ngtcp2_conn*, int64_t sid, uint64_t, void* ud, void*);
  static int cb_extend_max_remote_streams_bidi(ngtcp2_conn*, uint64_t max_streams, void* ud);
  static int cb_extend_max_stream_data(ngtcp2_conn*, int64_t sid, uint64_t, void* ud, void*);
  static int cb_get_new_connection_id(ngtcp2_conn*, ngtcp2_cid* cid, ngtcp2_stateless_reset_token* token,
                                      size_t cidlen, void* ud);
  static int cb_remove_connection_id(ngtcp2_conn*, const ngtcp2_cid* cid, void* ud);
  static int cb_recv_tx_key(ngtcp2_conn*, ngtcp2_encryption_level level, void* ud);
  // nghttp3 callbacks
  static int h3_acked_stream_data(nghttp3_conn*, int64_t sid, uint64_t datalen, void* ud, void* sud);
  static int h3_recv_data(nghttp3_conn*, int64_t sid, const uint8_t* data, size_t len, void* ud, void* sud);
  static int h3_deferred_consume(nghttp3_conn*, int64_t sid, size_t n, void* ud, void*);
  static int h3_begin_headers(nghttp3_conn*, int64_t sid, void* ud, void*);
  static int h3_recv_header(nghttp3_conn*, int64_t sid, int32_t token, nghttp3_rcbuf* name,
                            nghttp3_rcbuf* value, uint8_t flags, void* ud, void* sud);
  static int h3_end_headers(nghttp3_conn*, int64_t sid, int fin, void* ud, void* sud);
  static int h3_end_stream(nghttp3_conn*, int64_t sid, void* ud, void* sud);
  static int h3_stop_sending(nghttp3_conn*, int64_t sid, uint64_t code, void* ud, void*);
  static int h3_reset_stream(nghttp3_conn*, int64_t sid, uint64_t code, void* ud, void*);
  static nghttp3_ssize h3_read_data(nghttp3_conn*, int64_t sid, nghttp3_vec* vec, size_t veccnt,
                                    uint32_t* pflags, void* ud, void* sud);

  bool setup_h3();
  void on_req_header(H3Exchange* ex, int32_t token, std::string_view name, std::string_view value);
  void on_req_headers_end(H3Exchange* ex, bool fin);
  void on_req_data(H3Exchange* ex, const uint8_t* data, size_t len);
  void on_req_end(H3Exchange* ex);
  void on_acked(H3Exchange* ex, uint64_t n);
  void on_stream_closed(int64_t sid, bool tx_error);
  nghttp3_ssize read_data(H3Exchange* ex, nghttp3_vec* vec, size_t veccnt, uint32_t* pflags);
  void dispatch(const std::shared_ptr<H3Exchange>& ex);
  void send_error_response(const std::shared_ptr<H3Exchange>& ex, int status, const std::string& why);
  bool build_response(H3Exchange* ex, int status, Headers& headers, int64_t content_length, FieldList& out);
  void stop_reading(H3Exchange* ex);
  static void finalize_stream(const std::shared_ptr<H3Exchange>& ex, bool clean, const Error& err);
  void check_drained();
  void remove_from_core();
  void arm_stream_timer();
  void on_stream_timer();
  void stream_timeout(H3Exchange* ex, const char* why);
  bool on_peer_reset();

 public:
  // An exchange that held back its stream credit was released.
  void return_stream_credit();

 private:
  // The listener owns its connections (H3Listener::conns); connections only
  // hold a weak reference back so a connection still in its closing/draining
  // period when the I/O thread stops cannot form a reference cycle. The UDP
  // socket is shared so packets can be sent without locking the listener.
  std::weak_ptr<H3Listener> listener_;
  std::shared_ptr<UdpSocket> sock_;
  std::shared_ptr<ServerCore> core_;
  const ServerConfig& cfg_;
  std::unordered_map<int64_t, std::shared_ptr<H3Exchange>> streams_;
  std::shared_ptr<const TlsInfo> tls_info_;
  asio::steady_timer goaway_timer_;
  asio::steady_timer stream_timer_;
  bool stream_timer_armed_ = false;
  Clock::time_point rst_window_{};
  uint32_t rst_count_ = 0;
  bool shutting_down_ = false;
  bool shutdown_sent_ = false;
  bool removed_ = false;

  friend class H3Listener;
};

// --------------------------------------------------------------- listener
class H3Listener final : public Http3Listener {
 public:
  H3Listener(std::shared_ptr<ServerCore> c, IoThread& i, std::shared_ptr<TlsContext> t)
      : core(std::move(c)), io(i), tls(std::move(t)), sock_holder(std::make_shared<UdpSocket>(i)), sock(*sock_holder) {
    random_bytes(reset_secret, sizeof(reset_secret));
    random_bytes(token_secret, sizeof(token_secret));
  }
  ~H3Listener() override = default;

  Error bind(const std::string& addr, uint16_t port, bool reuse_port) {
    asio::error_code ec;
    auto a = asio::ip::make_address(addr.empty() ? "0.0.0.0" : addr, ec);
    if (ec) return Error::make(ErrorKind::invalid, "invalid HTTP/3 listen address " + addr);
    Error e = sock.open_bind(asio::ip::udp::endpoint(a, port), reuse_port);
    if (e) return e;
    port_ = sock.local_addr().port();
    return {};
  }

  void start() override {
    auto self = shared();
    io.submit([self] {
      if (self->started_ || self->stopping_) return;
      self->started_ = true;
      self->arm_read();
    });
  }

  void stop() override {
    auto self = shared();
    io.submit([self] {
      if (self->stopping_) return;
      self->stopping_ = true;
      std::vector<std::shared_ptr<H3ServerConn>> live;
      for (auto& [p, c] : self->conns) live.push_back(c);
      for (auto& c : live) c->graceful_shutdown();
      self->maybe_close_socket();
    });
  }

  uint16_t port() const noexcept override { return port_; }
  bool stopping() const noexcept { return stopping_; }

  std::shared_ptr<H3Listener> shared() { return std::static_pointer_cast<H3Listener>(shared_from_this()); }

  void register_cid(const std::string& key, H3ServerConn* c) {
    by_cid[key] = c;
    c->cids.push_back(key);
  }
  void unregister_cid(const std::string& key, H3ServerConn* c) {
    auto it = by_cid.find(key);
    if (it != by_cid.end() && it->second == c) by_cid.erase(it);
    auto& v = c->cids;
    for (size_t i = 0; i < v.size(); ++i)
      if (v[i] == key) {
        v[i] = std::move(v.back());
        v.pop_back();
        break;
      }
  }

  bool by_cid_contains(const std::string& key) const { return by_cid.count(key) != 0; }

  void handshake_done(H3ServerConn* c) {
    if (c->counted_handshake) {
      c->counted_handshake = false;
      if (handshaking) --handshaking;
    }
  }

  void conn_gone(H3ServerConn* c) {
    for (auto& k : c->cids) {
      auto it = by_cid.find(k);
      if (it != by_cid.end() && it->second == c) by_cid.erase(it);
    }
    c->cids.clear();
    handshake_done(c);
    conns.erase(c);
    maybe_close_socket();
  }

  void want_write(const std::shared_ptr<H3ServerConn>& c) {
    blocked_.push_back(c);
    if (write_armed_) return;
    write_armed_ = true;
    // Socket/asio handlers hold the listener weakly: the Server owns it, and a
    // handler left queued in a stopped io_context must not keep it alive.
    std::weak_ptr<H3Listener> w = shared();
    sock.wait_write([w](const asio::error_code& ec) {
      auto self = w.lock();
      if (!self) return;
      self->write_armed_ = false;
      if (ec) return;
      auto list = std::move(self->blocked_);
      self->blocked_.clear();
      for (auto& w : list)
        if (auto c = w.lock()) c->on_writable();
    });
  }

  // Send a datagram that does not belong to a connection (VN, Retry, reset).
  void send_raw(const RxPacket& p, const uint8_t* data, size_t len) {
    size_t sent = 0;
    (void)sock.send(&p.local, p.remote, 0, data, len, 0, sent);
  }

  std::shared_ptr<ServerCore> core;
  IoThread& io;
  std::shared_ptr<TlsContext> tls;
  std::shared_ptr<UdpSocket> sock_holder;
  UdpSocket& sock;
  uint8_t reset_secret[32];
  uint8_t token_secret[32];

 private:
  void maybe_close_socket() {
    if (stopping_ && conns.empty() && sock.is_open()) sock.close();
  }

  void arm_read() {
    if (read_armed_ || !sock.is_open()) return;
    read_armed_ = true;
    std::weak_ptr<H3Listener> w = shared();
    sock.wait_read([w](const asio::error_code& ec) {
      auto self = w.lock();
      if (!self) return;
      self->read_armed_ = false;
      if (ec) return;
      self->on_readable();
    });
  }

  void on_readable() {
    for (int round = 0; round < 16; ++round) {
      if (!sock.is_open()) return;
      asio::error_code ec;
      size_t n = sock.recv_batch(rx_, ec);
      for (auto& p : rx_) on_packet(p);
      if (n < UdpSocket::kBatch) {
        flush_dirty();
        if (ec == asio::error::bad_descriptor) return;
        arm_read();
        return;
      }
    }
    flush_dirty();
    std::weak_ptr<H3Listener> w = shared();
    asio::post(io.context(), [w] {
      if (auto self = w.lock()) self->on_readable();
    });
  }

  void flush_dirty() {
    auto list = std::move(dirty_);
    dirty_.clear();
    for (auto& c : list) {
      c->in_dirty = false;
      c->flush();
    }
  }

  void mark_dirty(const std::shared_ptr<H3ServerConn>& c) {
    if (c->in_dirty || c->closed()) return;
    c->in_dirty = true;
    dirty_.push_back(c);
  }

  void on_packet(const RxPacket& p) {
    ngtcp2_version_cid vc;
    int rv = ngtcp2_pkt_decode_version_cid(&vc, p.data, p.len, kScidLen);
    if (rv == NGTCP2_ERR_VERSION_NEGOTIATION) {
      send_version_negotiation(vc, p);
      return;
    }
    if (rv != 0) return;
    auto it = by_cid.find(cid_key(vc.dcid, vc.dcidlen));
    if (it != by_cid.end()) {
      auto cit = conns.find(it->second);
      if (cit == conns.end()) return;
      auto c = cit->second;
      c->on_datagram(p);
      mark_dirty(c);
      return;
    }
    if (!(p.data[0] & 0x80)) {
      send_stateless_reset(vc, p);
      return;
    }
    accept(p);
  }

  void accept(const RxPacket& p) {
    if (stopping_ || core->draining.load(std::memory_order_relaxed)) return;
    ngtcp2_pkt_hd hd;
    if (ngtcp2_accept(&hd, p.data, p.len) != 0) return;
    if (hd.type == NGTCP2_PKT_0RTT) return;
    auto max_conns = core->config.limits.max_connections;
    if (max_conns && core->connection_count() >= max_conns) {
      send_close(hd, p, NGTCP2_CONNECTION_REFUSED);
      return;
    }
    ngtcp2_cid odcid;
    bool have_odcid = false;
    const uint8_t* token = nullptr;
    size_t tokenlen = 0;
    ngtcp2_token_type tt = NGTCP2_TOKEN_TYPE_UNKNOWN;
    if (hd.tokenlen && hd.token[0] == NGTCP2_CRYPTO_TOKEN_MAGIC_RETRY2) {
      if (ngtcp2_crypto_verify_retry_token2(&odcid, hd.token, hd.tokenlen, token_secret, sizeof(token_secret),
                                            hd.version, p.remote.sa(), p.remote.len, &hd.dcid,
                                            10 * NGTCP2_SECONDS, now_ts()) != 0) {
        send_close(hd, p, NGTCP2_INVALID_TOKEN);
        return;
      }
      have_odcid = true;
      token = hd.token;
      tokenlen = hd.tokenlen;
      tt = NGTCP2_TOKEN_TYPE_RETRY;
    }
    if (!have_odcid && handshaking >= retry_threshold()) {
      send_retry(hd, p);
      return;
    }
    auto c = std::make_shared<H3ServerConn>(shared(), core, io);
    c->bind_self(c);
    if (!c->init(hd, have_odcid ? &odcid : nullptr, token, tokenlen, tt, p)) return;
    conns.emplace(c.get(), c);
    c->counted_handshake = true;
    ++handshaking;
    core->add(c);
    c->on_datagram(p);
    mark_dirty(c);
  }

  void send_version_negotiation(const ngtcp2_version_cid& vc, const RxPacket& p) {
    if (p.len < 1200) return;  // only answer padded client Initials
    uint8_t buf[256];
    uint8_t r;
    random_bytes(&r, 1);
    uint32_t sv[] = {NGTCP2_PROTO_VER_V1};
    auto n = ngtcp2_pkt_write_version_negotiation(buf, sizeof(buf), r, vc.scid, vc.scidlen, vc.dcid, vc.dcidlen,
                                                  sv, 1);
    if (n > 0) send_raw(p, buf, static_cast<size_t>(n));
  }

  void send_retry(const ngtcp2_pkt_hd& hd, const RxPacket& p) {
    ngtcp2_cid scid;
    scid.datalen = kScidLen;
    random_bytes(scid.data, scid.datalen);
    uint8_t token[NGTCP2_CRYPTO_MAX_RETRY_TOKENLEN2];
    auto tl = ngtcp2_crypto_generate_retry_token2(token, token_secret, sizeof(token_secret), hd.version,
                                                  p.remote.sa(), p.remote.len, &scid, &hd.dcid, now_ts());
    if (tl < 0) return;
    uint8_t buf[1500];
    auto n = ngtcp2_crypto_write_retry(buf, sizeof(buf), hd.version, &hd.scid, &scid, &hd.dcid, token,
                                       static_cast<size_t>(tl));
    if (n > 0) send_raw(p, buf, static_cast<size_t>(n));
  }

  void send_close(const ngtcp2_pkt_hd& hd, const RxPacket& p, uint64_t code) {
    uint8_t buf[1500];
    auto n = ngtcp2_crypto_write_connection_close(buf, sizeof(buf), hd.version, &hd.scid, &hd.dcid, code,
                                                  nullptr, 0);
    if (n > 0) send_raw(p, buf, static_cast<size_t>(n));
  }

  void send_stateless_reset(const ngtcp2_version_cid& vc, const RxPacket& p) {
    // The reset must be shorter than the packet that triggered it.
    if (p.len < 1 + NGTCP2_MIN_STATELESS_RESET_RANDLEN + NGTCP2_STATELESS_RESET_TOKENLEN + 1) return;
    auto now = Clock::now();
    if (now - sr_epoch_ > std::chrono::seconds(1)) {
      sr_epoch_ = now;
      sr_count_ = 0;
    }
    if (++sr_count_ > kStatelessResetPerSecond) return;
    ngtcp2_cid cid;
    ngtcp2_cid_init(&cid, vc.dcid, vc.dcidlen);
    ngtcp2_stateless_reset_token tok;
    if (ngtcp2_crypto_generate_stateless_reset_token(tok.data, reset_secret, sizeof(reset_secret), &cid) != 0)
      return;
    size_t randlen = std::min<size_t>(p.len - 1 - NGTCP2_STATELESS_RESET_TOKENLEN - 1, 1200);
    uint8_t rnd[1200];
    random_bytes(rnd, randlen);
    uint8_t buf[1300];
    auto n = ngtcp2_pkt_write_stateless_reset2(buf, sizeof(buf), &tok, rnd, randlen);
    if (n > 0) send_raw(p, buf, static_cast<size_t>(n));
  }

  std::unordered_map<std::string, H3ServerConn*> by_cid;
  std::unordered_map<H3ServerConn*, std::shared_ptr<H3ServerConn>> conns;
  size_t handshaking = 0;
  uint16_t port_ = 0;
  bool started_ = false;
  bool stopping_ = false;
  bool read_armed_ = false;
  bool write_armed_ = false;
  std::vector<std::weak_ptr<H3ServerConn>> blocked_;
  std::vector<std::shared_ptr<H3ServerConn>> dirty_;
  std::vector<RxPacket> rx_;
  Clock::time_point sr_epoch_{};
  unsigned sr_count_ = 0;
};

// ======================================================== H3ServerConn impl
H3ServerConn::H3ServerConn(std::shared_ptr<H3Listener> l, std::shared_ptr<ServerCore> core, IoThread& iot)
    : QuicConnBase(iot),
      listener_(l),
      sock_(l->sock_holder),
      core_(std::move(core)),
      cfg_(core_->config),
      goaway_timer_(iot.context()),
      stream_timer_(iot.context()) {
  ServerConnection::io = &iot;
}

UdpSocket& H3ServerConn::sock() { return *sock_; }
void H3ServerConn::request_writable() {
  if (auto l = listener_.lock()) l->want_write(shared_from_this());
}

void H3ServerConn::on_closing() {
  // During listener shutdown do not linger for the 3*PTO closing/draining
  // period: the CONNECTION_CLOSE has been sent (or the peer's received), and
  // the listener wants to close its socket as soon as every connection is gone.
  auto l = listener_.lock();
  if (!l || !l->stopping()) return;
  std::weak_ptr<H3ServerConn> w = shared_from_this();
  post(io_, [w] {
    if (auto c = w.lock()) c->terminate(c->closing_error());
  });
}

bool H3ServerConn::init(const ngtcp2_pkt_hd& hd, const ngtcp2_cid* odcid, const uint8_t* token,
                        size_t tokenlen, ngtcp2_token_type token_type, const RxPacket& p) {
  auto listener = listener_.lock();
  if (!listener) return false;
  remote_ = p.remote;
  local_ = p.local;
  const auto& h3cfg = cfg_.http3;

  ngtcp2_cid scid;
  scid.datalen = kScidLen;
  random_bytes(scid.data, scid.datalen);

  static constexpr ngtcp2_callbacks callbacks = [] {
    ngtcp2_callbacks cb{};
    cb.recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
    cb.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
    cb.handshake_completed = cb_handshake_completed;
    cb.encrypt = ngtcp2_crypto_encrypt_cb;
    cb.decrypt = ngtcp2_crypto_decrypt_cb;
    cb.hp_mask = ngtcp2_crypto_hp_mask_cb;
    cb.recv_stream_data = cb_recv_stream_data;
    cb.acked_stream_data_offset = cb_acked_stream_data_offset;
    cb.rand = ngtcp2_rand_cb;
    cb.remove_connection_id = cb_remove_connection_id;
    cb.update_key = ngtcp2_crypto_update_key_cb;
    cb.stream_reset = cb_stream_reset;
    cb.extend_max_remote_streams_bidi = cb_extend_max_remote_streams_bidi;
    cb.extend_max_stream_data = cb_extend_max_stream_data;
    cb.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    cb.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    cb.stream_stop_sending = cb_stream_stop_sending;
    cb.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
    cb.recv_tx_key = cb_recv_tx_key;
    cb.get_new_connection_id2 = cb_get_new_connection_id;
    cb.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;
    cb.stream_close2 = cb_stream_close;
    return cb;
  }();

  ngtcp2_settings settings;
  ngtcp2_settings_default(&settings);
  settings.initial_ts = now_ts();
  settings.token = token;
  settings.tokenlen = tokenlen;
  settings.token_type = token_type;
  settings.handshake_timeout = seconds_to_duration(cfg_.timeouts.tls_handshake > 0 ? cfg_.timeouts.tls_handshake : 10);
  // Fixed windows: flow-control credit is only returned as the application
  // consumes request bodies, which bounds per-stream buffering.
  settings.max_window = h3cfg.initial_max_data;
  settings.max_stream_window = h3cfg.initial_max_stream_data;
  uint32_t pn;
  random_bytes(reinterpret_cast<uint8_t*>(&pn), sizeof(pn));
  settings.initial_pkt_num = pn & 0x7fffffff;

  ngtcp2_transport_params params;
  ngtcp2_transport_params_default(&params);
  params.initial_max_stream_data_bidi_local = h3cfg.initial_max_stream_data;
  params.initial_max_stream_data_bidi_remote = h3cfg.initial_max_stream_data;
  params.initial_max_stream_data_uni = kUniStreamData;
  params.initial_max_data = h3cfg.initial_max_data;
  params.initial_max_streams_bidi = h3cfg.max_streams_bidi;
  params.initial_max_streams_uni = 3;  // control + QPACK encoder/decoder
  params.max_idle_timeout = seconds_to_duration(h3cfg.idle_timeout);
  params.active_connection_id_limit = 4;
  params.max_udp_payload_size = UdpSocket::kSlot;
  params.stateless_reset_token_present = 1;
  if (ngtcp2_crypto_generate_stateless_reset_token(params.stateless_reset_token, listener->reset_secret,
                                                   sizeof(listener->reset_secret), &scid) != 0)
    return false;
  if (odcid) {
    params.original_dcid = *odcid;
    params.retry_scid = hd.dcid;
    params.retry_scid_present = 1;
  } else {
    params.original_dcid = hd.dcid;
  }
  params.original_dcid_present = 1;

  ngtcp2_path path{local_.ng(), remote_.ng(), nullptr};
  if (ngtcp2_conn_server_new(&conn_, &hd.scid, &scid, &path, hd.version, &callbacks, &settings, &params,
                             nullptr, static_cast<QuicConnBase*>(this)) != 0)
    return false;
  ssl_ = SSL_new(listener->tls->native());
  if (!ssl_) return false;
  SSL_set_app_data(ssl_, &conn_ref_);
  SSL_set_accept_state(ssl_);
  ngtcp2_conn_set_tls_native_handle(conn_, ssl_);

  listener->register_cid(cid_key(hd.dcid), this);
  listener->register_cid(cid_key(scid), this);
  return true;
}

bool H3ServerConn::setup_h3() {
  if (h3_) return true;
  if (ngtcp2_conn_get_streams_uni_left2(conn_) < 3) return false;
  static constexpr nghttp3_callbacks callbacks = [] {
    nghttp3_callbacks cb{};
    cb.acked_stream_data = h3_acked_stream_data;
    cb.recv_data = h3_recv_data;
    cb.deferred_consume = h3_deferred_consume;
    cb.begin_headers = h3_begin_headers;
    cb.recv_header = h3_recv_header;
    cb.end_headers = h3_end_headers;
    cb.stop_sending = h3_stop_sending;
    cb.end_stream = h3_end_stream;
    cb.reset_stream = h3_reset_stream;
    cb.rand = nghttp3_rand_cb;
    return cb;
  }();
  nghttp3_settings settings;
  nghttp3_settings_default(&settings);
  settings.max_field_section_size = cfg_.limits.max_header_size + cfg_.limits.max_request_line + 1024;
  settings.qpack_max_dtable_capacity = 4096;
  settings.qpack_encoder_max_dtable_capacity = 4096;
  settings.qpack_blocked_streams = 100;
  settings.enable_connect_protocol = cfg_.http3.enable_connect_protocol ? 1 : 0;
  if (nghttp3_conn_server_new(&h3_, &callbacks, &settings, nghttp3_mem_default(),
                              static_cast<QuicConnBase*>(this)) != 0)
    return false;
  auto* params = ngtcp2_conn_get_local_transport_params2(conn_);
  nghttp3_conn_set_max_client_streams_bidi(h3_, params->initial_max_streams_bidi);
  int64_t ctrl, enc, dec;
  if (ngtcp2_conn_open_uni_stream(conn_, &ctrl, nullptr) != 0 || nghttp3_conn_bind_control_stream(h3_, ctrl) != 0)
    return false;
  if (ngtcp2_conn_open_uni_stream(conn_, &enc, nullptr) != 0 || ngtcp2_conn_open_uni_stream(conn_, &dec, nullptr) != 0 ||
      nghttp3_conn_bind_qpack_streams(h3_, enc, dec) != 0)
    return false;
  return true;
}

// ---- ngtcp2 callbacks
int H3ServerConn::cb_handshake_completed(ngtcp2_conn*, void* ud) {
  auto* c = S(ud);
  c->state_ = State::active;
  c->tls_info_ = std::make_shared<TlsInfo>(TlsContext::info(c->ssl_));
  if (auto l = c->listener_.lock()) l->handshake_done(c);
  return 0;
}

int H3ServerConn::cb_recv_tx_key(ngtcp2_conn*, ngtcp2_encryption_level level, void* ud) {
  if (level != NGTCP2_ENCRYPTION_LEVEL_1RTT) return 0;
  return S(ud)->setup_h3() ? 0 : NGTCP2_ERR_CALLBACK_FAILURE;
}

int H3ServerConn::cb_recv_stream_data(ngtcp2_conn* conn, uint32_t flags, int64_t sid, uint64_t,
                                      const uint8_t* data, size_t len, void* ud, void*) {
  auto* c = S(ud);
  if (!c->setup_h3()) return NGTCP2_ERR_CALLBACK_FAILURE;
  auto n = nghttp3_conn_read_stream2(c->h3_, sid, data, len, (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0,
                                     ngtcp2_conn_get_timestamp(conn));
  if (n < 0) {
    ngtcp2_ccerr_set_application_error(&c->last_error_,
                                       nghttp3_err_infer_quic_app_error_code(static_cast<int>(n)), nullptr, 0);
    return NGTCP2_ERR_CALLBACK_FAILURE;
  }
  c->consume(sid, static_cast<size_t>(n));
  return 0;
}

int H3ServerConn::cb_acked_stream_data_offset(ngtcp2_conn*, int64_t sid, uint64_t, uint64_t datalen, void* ud,
                                              void*) {
  auto* c = S(ud);
  if (!c->h3_) return 0;
  if (nghttp3_conn_add_ack_offset(c->h3_, sid, datalen) != 0) return NGTCP2_ERR_CALLBACK_FAILURE;
  return 0;
}

int H3ServerConn::cb_stream_close(ngtcp2_conn*, uint32_t flags, int64_t sid, uint64_t rx, uint64_t tx,
                                  void* ud, void*) {
  auto* c = S(ud);
  if (c->h3_) {
    int rv = nghttp3_conn_close_stream2(c->h3_, flags, sid, rx, tx);
    if (rv != 0 && rv != NGHTTP3_ERR_STREAM_NOT_FOUND) {
      ngtcp2_ccerr_set_application_error(&c->last_error_, nghttp3_err_infer_quic_app_error_code(rv), nullptr, 0);
      return NGTCP2_ERR_CALLBACK_FAILURE;
    }
  }
  // ngtcp2 does not re-grant stream credit by itself. A request that
  // reached the application gets its credit back when the exchange is
  // released (H3Exchange::~H3Exchange), not when the peer closes the stream.
  if (!ngtcp2_conn_is_local_stream2(c->conn_, sid)) {
    if (ngtcp2_is_bidi_stream(sid)) {
      auto it = c->streams_.find(sid);
      bool defer = it != c->streams_.end() && it->second->dispatched;
      if (defer)
        it->second->owes_credit = true;
      else
        ngtcp2_conn_extend_max_streams_bidi(c->conn_, 1);
    } else {
      ngtcp2_conn_extend_max_streams_uni(c->conn_, 1);
    }
  }
  if (ngtcp2_is_bidi_stream(sid))
    c->on_stream_closed(sid, (flags & NGTCP2_STREAM_CLOSE2_FLAG_TX_APP_ERROR_CODE_SET) != 0 &&
                                 tx != NGHTTP3_H3_NO_ERROR);
  return 0;
}

int H3ServerConn::cb_stream_reset(ngtcp2_conn*, int64_t sid, uint64_t, uint64_t, void* ud, void*) {
  auto* c = S(ud);
  auto it = c->streams_.find(sid);
  // A reset answering our own STOP_SENDING is not the peer's doing.
  bool solicited = it != c->streams_.end() && it->second->stop_reading_sent;
  if (!solicited && !c->on_peer_reset()) return NGTCP2_ERR_CALLBACK_FAILURE;
  if (c->h3_ && nghttp3_conn_shutdown_stream_read(c->h3_, sid) != 0) return NGTCP2_ERR_CALLBACK_FAILURE;
  if (it != c->streams_.end()) {
    auto ex = it->second;
    if (!ex->eof && !ex->body_error) {
      ex->body_error = Error::make(ErrorKind::closed, "client reset the request stream");
      post(c->io_, [ex] { ex->pump(); });
    }
  }
  return 0;
}

int H3ServerConn::cb_stream_stop_sending(ngtcp2_conn*, int64_t sid, uint64_t, void* ud, void*) {
  auto* c = S(ud);
  if (!c->on_peer_reset()) return NGTCP2_ERR_CALLBACK_FAILURE;
  if (c->h3_ && nghttp3_conn_shutdown_stream_read(c->h3_, sid) != 0) return NGTCP2_ERR_CALLBACK_FAILURE;
  return 0;
}

int H3ServerConn::cb_extend_max_remote_streams_bidi(ngtcp2_conn*, uint64_t max_streams, void* ud) {
  auto* c = S(ud);
  if (c->h3_) nghttp3_conn_set_max_client_streams_bidi(c->h3_, max_streams);
  return 0;
}

int H3ServerConn::cb_extend_max_stream_data(ngtcp2_conn*, int64_t sid, uint64_t, void* ud, void*) {
  auto* c = S(ud);
  if (c->h3_ && nghttp3_conn_unblock_stream(c->h3_, sid) != 0) return NGTCP2_ERR_CALLBACK_FAILURE;
  return 0;
}

int H3ServerConn::cb_get_new_connection_id(ngtcp2_conn*, ngtcp2_cid* cid, ngtcp2_stateless_reset_token* token,
                                           size_t cidlen, void* ud) {
  auto* c = S(ud);
  auto l = c->listener_.lock();
  if (!l) return NGTCP2_ERR_CALLBACK_FAILURE;
  for (int attempt = 0; attempt < 8; ++attempt) {
    cid->datalen = cidlen;
    random_bytes(cid->data, cidlen);
    auto key = cid_key(*cid);
    if (l->by_cid_contains(key)) continue;
    if (ngtcp2_crypto_generate_stateless_reset_token(token->data, l->reset_secret, sizeof(l->reset_secret), cid) !=
        0)
      return NGTCP2_ERR_CALLBACK_FAILURE;
    l->register_cid(key, c);
    return 0;
  }
  return NGTCP2_ERR_CALLBACK_FAILURE;
}

int H3ServerConn::cb_remove_connection_id(ngtcp2_conn*, const ngtcp2_cid* cid, void* ud) {
  auto* c = S(ud);
  if (auto l = c->listener_.lock()) l->unregister_cid(cid_key(*cid), c);
  return 0;
}

// ---- nghttp3 callbacks
int H3ServerConn::h3_acked_stream_data(nghttp3_conn*, int64_t, uint64_t datalen, void* ud, void* sud) {
  if (sud) S(ud)->on_acked(static_cast<H3Exchange*>(sud), datalen);
  return 0;
}

int H3ServerConn::h3_recv_data(nghttp3_conn*, int64_t sid, const uint8_t* data, size_t len, void* ud,
                               void* sud) {
  auto* c = S(ud);
  if (!sud) {
    c->consume(sid, len);
    return 0;
  }
  c->on_req_data(static_cast<H3Exchange*>(sud), data, len);
  return 0;
}

int H3ServerConn::h3_deferred_consume(nghttp3_conn*, int64_t sid, size_t n, void* ud, void*) {
  S(ud)->consume(sid, n);
  return 0;
}

int H3ServerConn::h3_begin_headers(nghttp3_conn*, int64_t sid, void* ud, void*) {
  auto* c = S(ud);
  if (c->streams_.count(sid)) return 0;
  auto ex = std::make_shared<H3Exchange>(c->io_, c->shared_from_this(), sid);
  ex->peer.address = c->remote_.ip();
  ex->peer.port = c->remote_.port();
  ex->peer.local_address = c->local_.ip();
  ex->peer.tls = c->tls_info_;
  ex->head.scheme = "https";
  ex->head.version_major = 3;
  ex->head.version_minor = 0;
  c->streams_.emplace(sid, ex);
  nghttp3_conn_set_stream_user_data(c->h3_, sid, ex.get());
  c->arm_stream_timer();
  return 0;
}

int H3ServerConn::h3_recv_header(nghttp3_conn*, int64_t, int32_t token, nghttp3_rcbuf* name,
                                 nghttp3_rcbuf* value, uint8_t, void* ud, void* sud) {
  if (sud) S(ud)->on_req_header(static_cast<H3Exchange*>(sud), token, rcbuf_view(name), rcbuf_view(value));
  return 0;
}

int H3ServerConn::h3_end_headers(nghttp3_conn*, int64_t, int fin, void* ud, void* sud) {
  if (sud) S(ud)->on_req_headers_end(static_cast<H3Exchange*>(sud), fin != 0);
  return 0;
}

int H3ServerConn::h3_end_stream(nghttp3_conn*, int64_t, void* ud, void* sud) {
  if (sud) S(ud)->on_req_end(static_cast<H3Exchange*>(sud));
  return 0;
}

int H3ServerConn::h3_stop_sending(nghttp3_conn*, int64_t sid, uint64_t code, void* ud, void*) {
  auto* c = S(ud);
  if (ngtcp2_conn_shutdown_stream_read(c->conn_, 0, sid, code) != 0) return NGHTTP3_ERR_CALLBACK_FAILURE;
  return 0;
}

int H3ServerConn::h3_reset_stream(nghttp3_conn*, int64_t sid, uint64_t code, void* ud, void*) {
  auto* c = S(ud);
  if (ngtcp2_conn_shutdown_stream_write(c->conn_, 0, sid, code) != 0) return NGHTTP3_ERR_CALLBACK_FAILURE;
  return 0;
}

nghttp3_ssize H3ServerConn::h3_read_data(nghttp3_conn*, int64_t, nghttp3_vec* vec, size_t veccnt,
                                         uint32_t* pflags, void* ud, void* sud) {
  if (!sud) {
    *pflags |= NGHTTP3_DATA_FLAG_EOF;
    return 0;
  }
  return S(ud)->read_data(static_cast<H3Exchange*>(sud), vec, veccnt, pflags);
}

// ---- request side
void H3ServerConn::on_req_header(H3Exchange* ex, int32_t token, std::string_view name, std::string_view value) {
  ex->hdr_bytes += name.size() + value.size() + 32;
  ex->last_in = Clock::now();
  const auto& lim = cfg_.limits;
  if (!ex->aborted && ex->hdr_bytes > 4 * (lim.max_header_size + lim.max_request_line)) {
    // Far past the limit: stop decoding this field section altogether.
    ex->aborted = true;
    std::weak_ptr<H3ServerConn> w = shared_from_this();
    int64_t sid = ex->sid;
    post(io_, [w, sid] {
      auto c = w.lock();
      if (!c) return;
      auto it = c->streams_.find(sid);
      if (it != c->streams_.end()) c->ex_abort(it->second.get(), NGHTTP3_H3_EXCESSIVE_LOAD);
    });
    return;
  }
  if (ex->reject) return;
  if (ex->hdr_bytes > lim.max_header_size + lim.max_request_line) {
    ex->reject = 431;
    ex->reject_why = "request header too large";
    return;
  }
  auto& h = ex->head;
  switch (token) {
    case NGHTTP3_QPACK_TOKEN__METHOD:
      h.method.assign(value);
      return;
    case NGHTTP3_QPACK_TOKEN__PATH:
      if (value.size() > lim.max_request_line) {
        ex->reject = 414;
        ex->reject_why = "request target too long";
        return;
      }
      h.target.assign(value);
      return;
    case NGHTTP3_QPACK_TOKEN__SCHEME:
      h.scheme.assign(value);
      return;
    case NGHTTP3_QPACK_TOKEN__AUTHORITY:
      h.authority.assign(value);
      return;
    case NGHTTP3_QPACK_TOKEN__PROTOCOL:
      h.protocol.assign(value);
      return;
    default:
      break;
  }
  if (!name.empty() && name[0] == ':') return;  // nghttp3 rejects unknown pseudo headers
  if (++ex->hdr_count > lim.max_headers) {
    ex->reject = 431;
    ex->reject_why = "too many request headers";
    return;
  }
  if (token == NGHTTP3_QPACK_TOKEN_CONTENT_LENGTH) {
    int64_t n = -1;
    auto r = std::from_chars(value.data(), value.data() + value.size(), n);
    if (r.ec == std::errc() && r.ptr == value.data() + value.size() && n >= 0) h.content_length = n;
  } else if (token == NGHTTP3_QPACK_TOKEN_HOST) {
    ++ex->host_count;
    ex->host.assign(value);
  } else if (token == NGHTTP3_QPACK_TOKEN_COOKIE) {
    if (!ex->cookie.empty()) ex->cookie += "; ";
    ex->cookie.append(value);
    return;  // added as one field at the end of the header section
  }
  h.headers.emplace_back(std::string(name), std::string(value));
}

void H3ServerConn::on_req_headers_end(H3Exchange* ex, bool fin) {
  auto it = streams_.find(ex->sid);
  if (it == streams_.end()) return;
  auto sp = it->second;
  auto& h = ex->head;
  if (fin) ex->req_fin = true;
  ex->headers_done = true;
  if (ex->aborted) return;
  h.scheme = "https";  // QUIC is always TLS; ignore what the peer claims
  if (!ex->cookie.empty()) {
    h.headers.emplace_back("cookie", std::move(ex->cookie));
    ex->cookie = std::string();
  }
  if (!ex->reject) {
    uint64_t max_body = cfg_.limits.max_body_size;
    if (h.authority.empty()) h.authority = ex->host;
    if (ex->host_count > 1 || (ex->host_count == 1 && !iequals(ex->host, h.authority))) {
      // RFC 9114 4.3.1: Host and :authority must agree.
      ex->reject = 400;
      ex->reject_why = "Host does not match :authority";
    } else if (!valid_authority(h.authority)) {
      ex->reject = 400;
      ex->reject_why = "invalid authority";
    } else if (h.method == "CONNECT" && h.protocol.empty()) {
      ex->reject = 405;
      ex->reject_why = "CONNECT is not supported";
    } else if (max_body && h.content_length > 0 && static_cast<uint64_t>(h.content_length) > max_body) {
      ex->reject = 413;
      ex->reject_why = "request body too large";
    }
  }
  if (ex->reject) {
    int status = ex->reject;
    std::string why = ex->reject_why;
    std::weak_ptr<H3ServerConn> w = shared_from_this();
    post(io_, [w, sp, status, why] {
      if (auto c = w.lock()) c->send_error_response(sp, status, why);
    });
    return;
  }
  if (fin) {
    ex->body_complete = true;
    dispatch(sp);
  } else if (h.content_length >= 0 && static_cast<uint64_t>(h.content_length) <= cfg_.limits.inline_body_limit &&
             h.method != "CONNECT") {
    ex->inline_body = true;
    ex->body.reserve(static_cast<size_t>(h.content_length));
  } else {
    ex->body_complete = false;
    dispatch(sp);
  }
}

void H3ServerConn::dispatch(const std::shared_ptr<H3Exchange>& ex) {
  if (ex->dispatched || ex->aborted) return;
  ex->dispatched = true;
  auto core = core_;
  post(io_, [core, ex] {
    if (ex->closed && !ex->body_complete) return;  // reset before the app saw it
    if (core->handler) core->handler(ex);
  });
}

void H3ServerConn::on_req_data(H3Exchange* ex, const uint8_t* data, size_t len) {
  ex->received += len;
  ex->last_in = Clock::now();
  if (ex->inline_body && !ex->dispatched) {
    ex->body.append(reinterpret_cast<const char*>(data), len);
    consume(ex->sid, len);
    return;
  }
  if (!ex->dispatched || ex->eof || ex->body_error) {
    consume(ex->sid, len);  // discarded
    return;
  }
  uint64_t max_body = cfg_.limits.max_body_size;
  if (max_body && ex->received > max_body) {
    ex->body_error = Error::make(ErrorKind::too_large, "request body too large");
    consume(ex->sid, len);
    auto it = streams_.find(ex->sid);
    if (it != streams_.end()) {
      auto sp = it->second;
      std::weak_ptr<H3ServerConn> w = shared_from_this();
      post(io_, [w, sp] {
        if (auto c = w.lock()) c->stop_reading(sp.get());
        sp->pump();
      });
    }
    return;
  }
  ex->acc.append(reinterpret_cast<const char*>(data), len);
  ex->queued += len;
  if (ex->acc.size() >= kCoalesce) ex->seal();
  if (ex->waiter && !ex->pump_posted) {
    auto it = streams_.find(ex->sid);
    if (it != streams_.end()) {
      auto sp = it->second;
      sp->pump_posted = true;
      post(io_, [sp] {
        sp->pump_posted = false;
        sp->pump();
      });
    }
  }
}

void H3ServerConn::on_req_end(H3Exchange* ex) {
  ex->req_fin = true;
  auto it = streams_.find(ex->sid);
  if (it == streams_.end()) return;
  auto sp = it->second;
  if (ex->inline_body && !ex->dispatched) {
    ex->body_complete = true;
    dispatch(sp);
    return;
  }
  if (!ex->eof) {
    ex->eof = true;
    if (ex->waiter) post(io_, [sp] { sp->pump(); });
  }
}

void H3ServerConn::ex_want_body(H3Exchange* ex) {
  ex->pump();
  if (ex->waiter && !ex->closed && cfg_.timeouts.body_read > 0) {
    if (!ex->body_deadline) {
      ex->body_deadline = std::make_unique<Deadline>(io_);
      std::weak_ptr<Exchange> wex = ex->shared_from_this();
      ex->body_deadline->on_expire([wex] {
        auto e = std::static_pointer_cast<H3Exchange>(wex.lock());
        if (!e || e->eof || e->body_error || !e->waiter) return;
        e->body_error = Error::make(ErrorKind::timeout, "request body read timeout");
        if (auto c = e->conn) c->stop_reading(e.get());
        e->pump();
      });
    }
    ex->body_deadline->expire_after(cfg_.timeouts.body_read);
  }
}

void H3ServerConn::ex_body_consumed(H3Exchange* ex, size_t n) {
  ex->credit_owed += n;
  if (ex->queued < cfg_.limits.body_high_water && ex->credit_owed && !ex->closed) {
    consume(ex->sid, ex->credit_owed);
    ex->credit_owed = 0;
    schedule_flush();
  }
}

void H3ServerConn::stop_reading(H3Exchange* ex) {
  if (ex->closed || ex->stop_reading_sent || ex->req_fin || !conn_ || !usable_state()) return;
  ex->stop_reading_sent = true;
  ngtcp2_conn_shutdown_stream_read(conn_, 0, ex->sid, NGHTTP3_H3_NO_ERROR);
  schedule_flush();
}

// ---- response side
bool H3ServerConn::build_response(H3Exchange* ex, int status, Headers& headers, int64_t content_length,
                                  FieldList& out) {
  char num[24];
  auto r = std::to_chars(num, num + sizeof(num), status);
  out.add(":status", std::string_view(num, static_cast<size_t>(r.ptr - num)));
  bool has_server = false, has_date = false;
  for (auto& [k, v] : headers) {
    if (k == kReasonField) continue;  // no reason phrase in HTTP/3
    if (!is_token(k) || !is_valid_field_value(v)) return false;
    std::string name = k;
    to_lower_inplace(name);
    if (is_connection_specific(name)) continue;
    if (name == "content-length" && content_length >= 0) continue;
    if (name == "server") has_server = true;
    if (name == "date") has_date = true;
    out.add(name, v);
  }
  if (content_length >= 0 && status != 204 && status != 304) {
    r = std::to_chars(num, num + sizeof(num), content_length);
    out.add("content-length", std::string_view(num, static_cast<size_t>(r.ptr - num)));
  }
  if (!has_server && !cfg_.server_header.empty()) out.add("server", cfg_.server_header);
  if (!has_date && cfg_.date_header) out.add("date", http_date_now());
  return true;
}

void H3ServerConn::ex_respond(H3Exchange* ex, int status, Headers headers, Payload body, Exchange::DoneCb done) {
  if (ex->closed || ex->resp_started || !h3_ || !usable_state()) {
    if (done) done(Error::make(ErrorKind::invalid, "response already sent or stream closed"));
    return;
  }
  FieldList nv;
  int64_t cl = head_keeps_length(ex->head.method == "HEAD", body.size, headers) ? -1
                                                                               : static_cast<int64_t>(body.size);
  if (status < 200 || status > 999 || !build_response(ex, status, headers, cl, nv)) {
    if (done) done(Error::make(ErrorKind::invalid, "invalid status or header (CR/LF/NUL or bad name)"));
    return;
  }
  ex->resp_started = true;
  ex->head_only = ex->head.method == "HEAD" || status == 204 || status == 304;
  bool no_body = ex->head_only || body.empty();
  nghttp3_data_reader dr{h3_read_data};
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
  if (rv != 0) {
    ex->outq.clear();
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

void H3ServerConn::ex_start(H3Exchange* ex, int status, Headers headers, Exchange::DoneCb done) {
  if (ex->closed || ex->resp_started || !h3_ || !usable_state()) {
    if (done) done(Error::make(ErrorKind::invalid, "response already started or stream closed"));
    return;
  }
  FieldList nv;
  if (status < 200 || status > 999 || !build_response(ex, status, headers, -1, nv)) {
    if (done) done(Error::make(ErrorKind::invalid, "invalid status or header (CR/LF/NUL or bad name)"));
    return;
  }
  ex->resp_started = true;
  ex->head_only = ex->head.method == "HEAD" || status == 204 || status == 304;
  nghttp3_data_reader dr{h3_read_data};
  int rv = nghttp3_conn_submit_response(h3_, ex->sid, nv.nv.data(), nv.nv.size(), ex->head_only ? nullptr : &dr);
  if (rv != 0) {
    if (done) done(Error::make(ErrorKind::protocol, std::string("cannot submit response: ") + nghttp3_strerror(rv)));
    ex_abort(ex, NGHTTP3_H3_INTERNAL_ERROR);
    return;
  }
  if (ex->head_only) ex->fin_read = true;
  schedule_flush();
  if (done) done({});
}

void H3ServerConn::ex_write(H3Exchange* ex, Payload chunk, Exchange::DoneCb done) {
  if (ex->closed || !ex->resp_started || ex->resp_finished || !usable_state()) {
    if (done) done(closed_error("response not writable"));
    return;
  }
  if (ex->head_only || chunk.empty()) {
    if (done) done({});
    return;
  }
  if (ex->outq.empty() && ex->unacked == 0) ex->last_out = Clock::now();
  ex->outq.push_back({std::move(chunk), std::move(done)});
  nghttp3_conn_resume_stream(h3_, ex->sid);
  schedule_flush();
}

void H3ServerConn::ex_finish(H3Exchange* ex, Headers trailers, Exchange::DoneCb done) {
  if (ex->closed || !ex->resp_started || ex->resp_finished || !usable_state()) {
    if (done) done(closed_error("response not writable"));
    return;
  }
  ex->resp_finished = true;
  if (ex->head_only) {
    stop_reading(ex);
    if (done) done({});
    return;
  }
  for (auto& [k, v] : trailers) {
    if (!is_token(k) || !is_valid_field_value(v)) continue;
    std::string name = k;
    to_lower_inplace(name);
    if (is_connection_specific(name) || name == "content-length") continue;
    ex->trailers.emplace_back(std::move(name), v);
  }
  ex->final_done = std::move(done);
  nghttp3_conn_resume_stream(h3_, ex->sid);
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
      if (ex->unacked <= kSendHighWater)
        post(io_, [d = std::move(o.done)] { d({}); });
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
      if (nghttp3_conn_submit_trailers(h3_, ex->sid, tl.nv.data(), tl.nv.size()) == 0)
        *pflags |= NGHTTP3_DATA_FLAG_NO_END_STREAM;
    }
    auto it = streams_.find(ex->sid);
    if (it != streams_.end()) {
      auto sp = it->second;
      std::weak_ptr<H3ServerConn> w = shared_from_this();
      post(io_, [w, sp] {
        if (auto c = w.lock()) c->stop_reading(sp.get());
      });
      if (ex->inflight.empty() && n == 0 && ex->final_done) {
        post(io_, [d = std::move(ex->final_done)] { d({}); });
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
      if (f.done) post(io_, [d = std::move(f.done)] { d({}); });
      ex->inflight.pop_front();
    }
  }
  if (ex->fin_read && ex->inflight.empty() && ex->outq.empty() && ex->final_done) {
    post(io_, [d = std::move(ex->final_done)] { d({}); });
    ex->final_done = nullptr;
  }
}

void H3ServerConn::ex_abort(H3Exchange* ex, uint64_t code) {
  ex->aborted = true;
  if (ex->closed || !conn_ || !usable_state()) return;
  ngtcp2_conn_shutdown_stream(conn_, 0, ex->sid, code);
  if (h3_) nghttp3_conn_shutdown_stream_write(h3_, ex->sid);
  if (!ex->eof && !ex->body_error) {
    ex->body_error = closed_error("stream aborted");
    ex->pump();
  }
  schedule_flush();
}

void H3ServerConn::send_error_response(const std::shared_ptr<H3Exchange>& ex, int status, const std::string& why) {
  if (ex->closed || ex->resp_started || ex->aborted) return;
  Headers hs{{"content-type", "text/plain"}};
  ex_respond(ex.get(), status, std::move(hs), Payload::from_string(why + "\n"), nullptr);
  stop_reading(ex.get());
}

void H3ServerConn::on_stream_closed(int64_t sid, bool tx_error) {
  auto it = streams_.find(sid);
  if (it == streams_.end()) return;
  auto ex = it->second;
  streams_.erase(it);
  bool clean = !tx_error && ex->fin_read;
  Error err = clean ? Error{} : closed_error("stream closed before the response completed");
  std::weak_ptr<H3ServerConn> w = shared_from_this();
  post(io_, [w, ex, clean, err] {
    finalize_stream(ex, clean, err);
    if (auto c = w.lock()) c->check_drained();
  });
  ex->closed = true;
}

void H3ServerConn::finalize_stream(const std::shared_ptr<H3Exchange>& ex, bool clean, const Error& err) {
  ex->closed = true;
  std::vector<Exchange::DoneCb> ok, failed;
  for (auto& f : ex->inflight)
    if (f.done) (clean ? ok : failed).push_back(std::move(f.done));
  ex->inflight.clear();
  for (auto& o : ex->outq)
    if (o.done) failed.push_back(std::move(o.done));
  ex->outq.clear();
  if (ex->final_done) (clean ? ok : failed).push_back(std::move(ex->final_done));
  ex->final_done = nullptr;
  if (!ex->eof && !ex->body_error && !ex->body_complete)
    ex->body_error = closed_error("request stream closed");
  if (ex->body_deadline) ex->body_deadline->cancel();
  ex->conn.reset();
  for (auto& d : ok) d({});
  for (auto& d : failed) d(err ? err : closed_error());
  ex->pump();
}

void H3ServerConn::check_drained() {
  if (!shutdown_sent_ || !h3_ || !usable_state()) return;
  if (nghttp3_conn_is_drained2(h3_)) {
    close_application(NGHTTP3_H3_NO_ERROR, "");
    remove_from_core();
  }
}

bool H3ServerConn::on_peer_reset() {
  // Rapid-reset mitigation (shares the HTTP/2 budget): a peer that cancels
  // more than max_rst_per_second requests is closed with EXCESSIVE_LOAD.
  auto now = Clock::now();
  if (now - rst_window_ >= std::chrono::seconds(1)) {
    rst_window_ = now;
    rst_count_ = 0;
  }
  uint32_t limit = cfg_.http2.max_rst_per_second;
  if (limit && ++rst_count_ > limit) {
    ngtcp2_ccerr_set_application_error(&last_error_, NGHTTP3_H3_EXCESSIVE_LOAD, nullptr, 0);
    return false;
  }
  return true;
}

void H3ServerConn::return_stream_credit() {
  if (!conn_ || !usable_state()) return;
  ngtcp2_conn_extend_max_streams_bidi(conn_, 1);
  schedule_flush();
}

void H3ServerConn::arm_stream_timer() {
  if (stream_timer_armed_ || streams_.empty()) return;
  stream_timer_armed_ = true;
  stream_timer_.expires_after(std::chrono::seconds(1));
  std::weak_ptr<H3ServerConn> w = shared_from_this();
  stream_timer_.async_wait([w](const asio::error_code& ec) {
    if (ec) return;
    if (auto c = w.lock()) c->on_stream_timer();
  });
}

void H3ServerConn::on_stream_timer() {
  stream_timer_armed_ = false;
  if (!usable_state()) return;
  const auto& to = cfg_.timeouts;
  auto now = Clock::now();
  auto since = [now](Clock::time_point t) { return std::chrono::duration<double>(now - t).count(); };
  std::vector<std::pair<std::shared_ptr<H3Exchange>, const char*>> expired;
  for (auto& [sid, ex] : streams_) {
    if (ex->aborted || ex->closed) continue;
    if (!ex->headers_done) {
      if (to.request_header > 0 && since(ex->begin_at) > to.request_header)
        expired.emplace_back(ex, "request header timeout");
    } else if (ex->inline_body && !ex->dispatched && !ex->req_fin && to.body_read > 0 &&
               since(ex->last_in) > to.body_read) {
      expired.emplace_back(ex, "request body read timeout");  // inline body stopped arriving
    } else if (ex->resp_started && (ex->unacked > 0 || !ex->outq.empty()) && to.write > 0 &&
               since(ex->last_out) > to.write) {
      expired.emplace_back(ex, "response write timeout");  // peer stopped reading / acking
    }
  }
  for (auto& [ex, why] : expired) stream_timeout(ex.get(), why);
  if (!expired.empty()) flush();
  arm_stream_timer();
}

void H3ServerConn::stream_timeout(H3Exchange* ex, const char* why) {
  if (!ex->eof && !ex->body_error) ex->body_error = Error::make(ErrorKind::timeout, why);
  ex_abort(ex, NGHTTP3_H3_REQUEST_CANCELLED);
}

void H3ServerConn::remove_from_core() {
  if (removed_) return;
  removed_ = true;
  core_->remove(id);
}

void H3ServerConn::graceful_shutdown() {
  if (state_ == State::closing || state_ == State::draining) {
    // Already on its way out; when the listener is stopping this drops the
    // remaining closing/draining period (see on_closing()).
    on_closing();
    remove_from_core();
    return;
  }
  if (shutting_down_ || closed()) return;
  shutting_down_ = true;
  if (!h3_ || state_ != State::active) {
    close_application(NGHTTP3_H3_NO_ERROR, "server shutting down");
    remove_from_core();
    return;
  }
  nghttp3_conn_submit_shutdown_notice(h3_);
  flush();
  // Give in-flight requests a round trip to arrive, then send the final
  // GOAWAY carrying the last accepted stream id.
  auto delay = std::max<ngtcp2_duration>(2 * ngtcp2_conn_get_pto2(conn_), 50 * NGTCP2_MILLISECONDS);
  goaway_timer_.expires_after(std::chrono::nanoseconds(delay));
  std::weak_ptr<H3ServerConn> w = shared_from_this();
  goaway_timer_.async_wait([w](const asio::error_code& ec) {
    if (ec) return;
    auto c = w.lock();
    if (!c || !c->usable_state() || !c->h3_) return;
    nghttp3_conn_shutdown(c->h3_);
    c->shutdown_sent_ = true;
    c->flush();
    c->check_drained();
  });
}

void H3ServerConn::force_close() {
  if (closed()) {
    remove_from_core();
    return;
  }
  if (usable_state()) close_application(NGHTTP3_H3_NO_ERROR, "server shutting down");
  remove_from_core();
}

void H3ServerConn::on_closed(const Error& err) {
  auto self = shared_from_this();
  goaway_timer_.cancel();
  stream_timer_.cancel();
  stream_timer_armed_ = false;
  auto streams = std::move(streams_);
  streams_.clear();
  for (auto& [sid, ex] : streams) finalize_stream(ex, false, err ? err : closed_error());
  if (auto l = listener_.lock()) l->conn_gone(this);
  remove_from_core();
}

void H3ServerConn::ex_websocket(const std::shared_ptr<H3Exchange>& ex, Headers headers, WsOptions opts,
                                Exchange::WsCb cb) {
  if (ex->closed || ex->resp_started || !h3_) {
    cb(nullptr, Error::make(ErrorKind::invalid, "cannot accept websocket: response started or stream closed"));
    return;
  }
  if (ex->head.method != "CONNECT" || !iequals(ex->head.protocol, "websocket") ||
      !cfg_.http3.enable_connect_protocol) {
    cb(nullptr, Error::make(ErrorKind::invalid, "not an RFC 9220 WebSocket request"));
    return;
  }
  Error err;
  bool ok = false;
  ex_start(ex.get(), 200, std::move(headers), [&](Error e) {
    err = std::move(e);
    ok = !err;
  });
  if (!ok) {
    cb(nullptr, err ? err : Error::make(ErrorKind::invalid, "cannot accept websocket"));
    return;
  }
  if (ex->body_deadline) ex->body_deadline->cancel();
  auto stream = std::make_shared<H3WsStream>(ex);
  opts.is_client = false;
  auto ws = WebSocket::create(stream, opts, std::string());
  cb(ws, {});
  ws->start();
}

// =================================================== H3Exchange methods
H3Exchange::H3Exchange(IoThread& io, std::shared_ptr<H3ServerConn> c, int64_t stream_id)
    : Exchange(io), conn(std::move(c)), sid(stream_id) {
  credit_conn = conn;
}

H3Exchange::~H3Exchange() {
  if (!owes_credit) return;
  // May run on any thread (the application drops the last reference). A
  // live connection keeps its I/O thread alive, so submitting is safe.
  if (auto c = credit_conn.lock()) {
    std::weak_ptr<H3ServerConn> w = c;
    c->thread().submit([w] {
      if (auto cc = w.lock()) cc->return_stream_credit();
    });
  }
}

void H3Exchange::pump() {
  if (!waiter) return;
  seal();
  if (!chunks.empty()) {
    Payload p = std::move(chunks.front());
    chunks.pop_front();
    queued -= p.size;
    if (body_deadline) body_deadline->clear();
    auto cb = std::move(waiter);
    waiter = nullptr;
    if (auto c = conn) c->ex_body_consumed(this, p.size);
    cb(std::move(p), false, {});
    return;
  }
  if (body_error) {
    if (body_deadline) body_deadline->cancel();
    auto cb = std::move(waiter);
    waiter = nullptr;
    cb({}, false, body_error);
  } else if (eof) {
    if (body_deadline) body_deadline->cancel();
    auto cb = std::move(waiter);
    waiter = nullptr;
    cb({}, true, {});
  }
}

void H3Exchange::respond(int status, Headers headers, Payload body, DoneCb done) {
  auto self = std::static_pointer_cast<H3Exchange>(shared_from_this());
  on_io([self, status, headers = std::move(headers), body = std::move(body), done = std::move(done)]() mutable {
    auto c = self->conn;
    if (!c) {
      if (done) done(closed_error());
      return;
    }
    c->ex_respond(self.get(), status, std::move(headers), std::move(body), std::move(done));
  });
}

void H3Exchange::start_response(int status, Headers headers, DoneCb done) {
  auto self = std::static_pointer_cast<H3Exchange>(shared_from_this());
  on_io([self, status, headers = std::move(headers), done = std::move(done)]() mutable {
    auto c = self->conn;
    if (!c) {
      if (done) done(closed_error());
      return;
    }
    c->ex_start(self.get(), status, std::move(headers), std::move(done));
  });
}

void H3Exchange::write(Payload chunk, DoneCb done) {
  auto self = std::static_pointer_cast<H3Exchange>(shared_from_this());
  on_io([self, chunk = std::move(chunk), done = std::move(done)]() mutable {
    auto c = self->conn;
    if (!c) {
      if (done) done(closed_error());
      return;
    }
    c->ex_write(self.get(), std::move(chunk), std::move(done));
  });
}

void H3Exchange::finish(Headers trailers, DoneCb done) {
  auto self = std::static_pointer_cast<H3Exchange>(shared_from_this());
  on_io([self, trailers = std::move(trailers), done = std::move(done)]() mutable {
    auto c = self->conn;
    if (!c) {
      if (done) done(closed_error());
      return;
    }
    c->ex_finish(self.get(), std::move(trailers), std::move(done));
  });
}

void H3Exchange::read_body(ChunkCb cb) {
  auto self = std::static_pointer_cast<H3Exchange>(shared_from_this());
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
    if (self->waiter) {
      cb({}, false, Error::make(ErrorKind::invalid, "concurrent body reads"));
      return;
    }
    self->waiter = std::move(cb);
    if (auto c = self->conn) {
      c->ex_want_body(self.get());
    } else {
      if (!self->eof && !self->body_error) self->body_error = closed_error();
      self->pump();
    }
  });
}

void H3Exchange::abort() {
  auto self = std::static_pointer_cast<H3Exchange>(shared_from_this());
  on_io([self] {
    if (auto c = self->conn) c->ex_abort(self.get(), NGHTTP3_H3_INTERNAL_ERROR);
  });
}

void H3Exchange::accept_websocket(Headers headers, WsOptions opts, WsCb cb) {
  auto self = std::static_pointer_cast<H3Exchange>(shared_from_this());
  on_io([self, headers = std::move(headers), opts, cb = std::move(cb)]() mutable {
    auto c = self->conn;
    if (!c) {
      cb(nullptr, closed_error());
      return;
    }
    c->ex_websocket(self, std::move(headers), opts, std::move(cb));
  });
}

// ================================================== H3WsStream methods
void H3WsStream::read_some(asio::mutable_buffer buf, IoCallback cb) {
  auto self = shared_from_this();
  if (cur_.size > off_) {
    size_t n = std::min(buf.size(), cur_.size - off_);
    std::memcpy(buf.data(), cur_.data + off_, n);
    off_ += n;
    if (off_ >= cur_.size) {
      cur_ = Payload();
      off_ = 0;
    }
    io().submit([cb = std::move(cb), n] { cb({}, n); });
    return;
  }
  if (eof_ || !open_) {
    io().submit([cb = std::move(cb)] { cb(asio::error::eof, 0); });
    return;
  }
  auto cbp = std::make_shared<IoCallback>(std::move(cb));
  ex_->read_body([self, buf, cbp](Payload p, bool eof, Error err) {
    if (err || eof || p.size == 0) {
      self->eof_ = true;
      auto ec = err ? asio::error_code(asio::error::connection_reset) : asio::error_code(asio::error::eof);
      self->io().submit([cbp, ec] { (*cbp)(ec, 0); });
      return;
    }
    self->cur_ = std::move(p);
    self->off_ = 0;
    size_t n = std::min(buf.size(), self->cur_.size);
    std::memcpy(buf.data(), self->cur_.data, n);
    self->off_ = n;
    if (self->off_ >= self->cur_.size) {
      self->cur_ = Payload();
      self->off_ = 0;
    }
    self->io().submit([cbp, n] { (*cbp)({}, n); });
  });
}

void H3WsStream::write(const std::vector<asio::const_buffer>& bufs, IoCallback cb) {
  std::string data;
  size_t total = 0;
  for (auto& b : bufs) total += b.size();
  data.reserve(total);
  for (auto& b : bufs) data.append(static_cast<const char*>(b.data()), b.size());
  if (!open_) {
    io().submit([cb = std::move(cb)] { cb(asio::error::broken_pipe, 0); });
    return;
  }
  ex_->write(Payload::from_string(std::move(data)), [cb = std::move(cb), total](Error e) {
    cb(e ? asio::error_code(asio::error::broken_pipe) : asio::error_code(), e ? 0 : total);
  });
}

void H3WsStream::close() {
  // WebSocket::finish_close() calls close() right after its close frame was
  // accepted by write(). Unlike a TCP socket, resetting the QUIC stream here
  // would discard that still-unsent frame, so end the stream with FIN (queued
  // data is flushed first) and fall back to RESET_STREAM only if that fails.
  if (!open_) return;
  open_ = false;
  auto ex = ex_;
  ex->finish({}, [ex](Error e) {
    if (e) ex->abort();
  });
}

void H3WsStream::shutdown(std::function<void()> done) {
  if (!open_) {
    if (done) done();
    return;
  }
  open_ = false;
  ex_->finish({}, [done = std::move(done)](Error) {
    if (done) done();
  });
}

}  // namespace
}  // namespace h3

// ================================================== public entry point
Error Http3Listener::create(std::shared_ptr<ServerCore> core, IoThread& io, const std::string& addr, uint16_t port,
                            std::shared_ptr<TlsContext> tls, bool reuse_port, std::shared_ptr<Http3Listener>& out) {
  if (!tls) return Error::make(ErrorKind::invalid, "HTTP/3 needs a TLS context");
  if (!core) return Error::make(ErrorKind::invalid, "HTTP/3 listener without server core");
  if (!h3::configure_quic_ctx(tls->native(), true))
    return Error::make(ErrorKind::tls, "cannot configure TLS context for QUIC");
  auto l = std::make_shared<h3::H3Listener>(std::move(core), io, std::move(tls));
  if (Error e = l->bind(addr, port, reuse_port)) return e;
  out = l;
  return {};
}

}  // namespace wh
