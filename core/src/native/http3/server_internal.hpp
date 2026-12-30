// wirehawk core: HTTP/3 server internals (ngtcp2 + nghttp3), shared by
// server_listener.cpp (UDP socket, connection ids, Retry / Version
// Negotiation / stateless reset), server_conn.cpp (one QUIC connection and
// the request side) and server_exchange.cpp (exchanges and the response
// side). Private to http3/; the public interface is http3/server.hpp.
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
//   others are dispatched at the end of the header section and streamed
//   through the Exchange body queue; QUIC flow-control credit (stream and
//   connection) for queued bytes is only returned as the application
//   consumes chunks, so a slow consumer stalls the peer instead of growing
//   buffers. Credit for queued bytes nobody will read (the body failed, the
//   stream closed) is returned at once: initial_max_data bounds what is
//   buffered per connection and must not leak away with unread bodies.
// * Connections without requests close after timeouts.keepalive (QUIC
//   PINGs keep the transport's idle timer alive, not this one).
// * Response DoneCb semantics: start_response() completes once the header
//   section is queued; write() completes when its chunk has been handed to
//   QUIC for transmission while the stream has < 1 MiB unacknowledged data,
//   otherwise (and always for write_ahead()) when the chunk is acknowledged
//   by the peer; respond() and
//   finish() complete when the peer has acknowledged the whole response
//   (immediately for bodiless HEAD/204/304 responses). Pending callbacks
//   fail with ErrorKind::closed when the stream is reset or the connection
//   dies. Every callback fires exactly once, never from inside an
//   ngtcp2/nghttp3 callback.
#pragma once

#include <atomic>
#include <deque>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include "http3/h3_fields.hpp"
#include "http3/quic_conn.hpp"
#include "http3/server.hpp"
#include "net/deadline.hpp"
#include "server/request_head.hpp"
#include "server/response_head.hpp"

namespace wh::h3::srv {

inline constexpr size_t kScidLen = 18;
inline constexpr uint64_t kSendHighWater = 1024 * 1024;
inline constexpr uint64_t kUniStreamData = 256 * 1024;
inline constexpr unsigned kStatelessResetPerSecond = 256;

class H3Listener;
class H3ServerConn;

inline Error closed_error(const char* what = "connection closed") { return Error::make(ErrorKind::closed, what); }

// ----------------------------------------------------------------- exchange
class H3Exchange final : public Exchange {
 public:
  H3Exchange(IoThread& io, std::shared_ptr<H3ServerConn> c, int64_t stream_id);
  ~H3Exchange() override;

  const char* http_version() const noexcept override { return "3"; }
  bool attached() const noexcept override { return conn != nullptr; }

  // ---- I/O-thread state, driven by H3ServerConn
  std::shared_ptr<H3ServerConn> conn;  // null once the stream is closed
  const int64_t sid;
  // request
  FieldSection fields;
  RequestReject reject;  // answered by the connection (send_error_response)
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
  std::shared_ptr<std::atomic<uint32_t>> released;  // the connection's, see return_stream_credit()
  bool owes_credit = false;
  bool dispatched = false;
  bool inline_body = false;
  bool req_fin = false;
  bool tunnel = false;  // extended CONNECT: the body is the tunnel, never size-limited
  uint64_t received = 0;
  size_t uncredited = 0;   // queued bytes whose flow-control credit was not returned yet
  size_t credit_owed = 0;  // of those, consumed by the application (<= uncredited)
  // The body is over the cap, or a read of it timed out, and the handler has
  // yet to answer: further data is dropped without returning stream credit,
  // so the client cannot go on uploading. The end of the response stops the
  // stream (stop_reading()).
  bool body_refused = false;
  // response
  bool resp_started = false;
  bool head_only = false;
  bool resp_finished = false;  // finish()/respond() queued the end
  // Streamed response with a Content-Length: bytes still owed (-1: none).
  int64_t out_remaining = -1;
  bool fin_read = false;  // EOF handed to nghttp3
  bool stop_reading_sent = false;
  Headers trailers;
  struct Out {
    Payload data;
    DoneCb done;
    bool until_acked = false;  // `done` waits for the peer's acknowledgment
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
  Error close_err;  // why the stream ended uncleanly (reported to later writes)

 protected:
  void do_respond(int status, Headers headers, Payload body, DoneCb done, bool /*notify_head*/) override;
  void do_start_response(int status, Headers headers, DoneCb done) override;
  void do_write(Payload chunk, DoneCb done) override;
  // A reset drops what QUIC has not sent yet.
  void do_write_ahead(Payload chunk, DoneCb done) override;
  void do_finish(Headers trailers, DoneCb done) override;
  void do_abort(bool connection) override;
  std::function<void()> connection_abort() override;
  bool finish_resets() const noexcept override { return out_remaining > 0; }
  std::shared_ptr<FileWorkers> file_workers() const override;
  const std::shared_ptr<WebSocketLimit>& websocket_limit() const override;
  void do_accept_websocket(Headers headers, WsOptions opts, WsCb cb) override;
  void on_body_consumed(size_t n) override;
  void on_body_rejected() override;
  void on_out_of_memory() noexcept override;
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
  std::weak_ptr<Engine> core_engine() const { return core_->engine; }
  const std::shared_ptr<FileWorkers>& file_workers() const noexcept { return core_->file_workers; }
  const std::shared_ptr<WebSocketLimit>& websocket_limit() const noexcept { return core_->websockets; }

  // ---- exchange operations (I/O thread; server_exchange.cpp)
  void ex_respond(H3Exchange* ex, int status, Headers headers, Payload body, Exchange::DoneCb done);
  void ex_start(H3Exchange* ex, int status, Headers headers, Exchange::DoneCb done);
  void ex_write(H3Exchange* ex, Payload chunk, Exchange::DoneCb done, bool until_acked = false);
  // The error for a write/finish that can no longer go out: the stream's or
  // the connection's close reason when known, else a plain "not writable".
  Error not_writable_error(const H3Exchange* ex) const;
  void ex_finish(H3Exchange* ex, Headers trailers, Exchange::DoneCb done);
  void ex_body_consumed(H3Exchange* ex, size_t n);
  void ex_abort(H3Exchange* ex, uint64_t code);
  // CONNECTION_CLOSE (H3_INTERNAL_ERROR): the application dropped the whole
  // connection (Exchange::abort(true)).
  void abort_connection();
  void ex_websocket(const std::shared_ptr<H3Exchange>& ex, Headers headers, WsOptions opts, Exchange::WsCb cb);
  // Send STOP_SENDING for the request side (body no longer wanted).
  void stop_reading(H3Exchange* ex);
  // The body is over the exchange's committed cap, or a read of it timed out:
  // take no more of it. The handler answers, unless its response started.
  void ex_body_rejected(H3Exchange* ex);
  // Gives the peer the stream credit of the exchanges that were released meanwhile. They count
  // themselves in released_streams, so that none is lost if there is no memory to say it.
  void return_stream_credit();
  const std::shared_ptr<std::atomic<uint32_t>> released_streams = std::make_shared<std::atomic<uint32_t>>(0);
  // Nobody will read the queued request bytes: return their credit.
  void release_body_credit(H3Exchange* ex);

  std::vector<std::string> cids;  // registered in the listener
  bool counted_handshake = false;
  bool in_dirty = false;

 protected:
  UdpSocket& sock() override;
  void request_writable() override;
  void on_closed(const Error& err) override;
  void on_closing() override;
  // The peer is told if there is memory for that, and the connection ends now.
  void give_up() override;

 private:
  void end_untold();
  // Runs f() on the I/O thread later, as a step of its own.
  // Deferred work goes through IoThread::submit rather than asio::post: tasks
  // still queued when the I/O thread stops are dropped by IoThread::stop(), so
  // captured exchanges/connections (which reach ServerCore and thus the Engine)
  // cannot keep the Engine alive through its own io_context.
  template <class F>
  void later(F&& f) {
    io_.submit([self = shared_from_this(), f = std::forward<F>(f)] { self->step(f); });
  }
  static H3ServerConn* S(void* ud) { return static_cast<H3ServerConn*>(static_cast<QuicConnBase*>(ud)); }
  // ngtcp2 callbacks
  static int cb_handshake_completed(ngtcp2_conn*, void* ud);
  static int cb_recv_stream_data(ngtcp2_conn*, uint32_t flags, int64_t sid, uint64_t, const uint8_t* data, size_t len,
                                 void* ud, void*);
  static int cb_acked_stream_data_offset(ngtcp2_conn*, int64_t sid, uint64_t, uint64_t datalen, void* ud, void*);
  static int cb_stream_close(ngtcp2_conn*, uint32_t flags, int64_t sid, uint64_t rx, uint64_t tx, void* ud, void*);
  static int cb_stream_reset(ngtcp2_conn*, int64_t sid, uint64_t, uint64_t, void* ud, void*);
  static int cb_stream_stop_sending(ngtcp2_conn*, int64_t sid, uint64_t, void* ud, void*);
  static int cb_extend_max_remote_streams_bidi(ngtcp2_conn*, uint64_t max_streams, void* ud);
  static int cb_extend_max_stream_data(ngtcp2_conn*, int64_t sid, uint64_t, void* ud, void*);
  static int cb_get_new_connection_id(ngtcp2_conn*, ngtcp2_cid* cid, ngtcp2_stateless_reset_token* token, size_t cidlen,
                                      void* ud);
  static int cb_remove_connection_id(ngtcp2_conn*, const ngtcp2_cid* cid, void* ud);
  static int cb_recv_tx_key(ngtcp2_conn*, ngtcp2_encryption_level level, void* ud);
  // nghttp3 callbacks
  static int h3_acked_stream_data(nghttp3_conn*, int64_t sid, uint64_t datalen, void* ud, void* sud);
  static int h3_recv_data(nghttp3_conn*, int64_t sid, const uint8_t* data, size_t len, void* ud, void* sud);
  static int h3_deferred_consume(nghttp3_conn*, int64_t sid, size_t n, void* ud, void*);
  static int h3_begin_headers(nghttp3_conn*, int64_t sid, void* ud, void*);
  static int h3_recv_header(nghttp3_conn*, int64_t sid, int32_t token, nghttp3_rcbuf* name, nghttp3_rcbuf* value,
                            uint8_t flags, void* ud, void* sud);
  static int h3_end_headers(nghttp3_conn*, int64_t sid, int fin, void* ud, void* sud);
  static int h3_end_stream(nghttp3_conn*, int64_t sid, void* ud, void* sud);
  static int h3_stop_sending(nghttp3_conn*, int64_t sid, uint64_t code, void* ud, void*);
  static int h3_reset_stream(nghttp3_conn*, int64_t sid, uint64_t code, void* ud, void*);
  static nghttp3_ssize h3_read_data(nghttp3_conn*, int64_t sid, nghttp3_vec* vec, size_t veccnt, uint32_t* pflags,
                                    void* ud, void* sud);

  bool setup_h3();
  // request side (server_conn.cpp)
  void on_req_header(H3Exchange* ex, std::string_view name, std::string_view value);
  void on_req_headers_end(H3Exchange* ex, bool fin);
  void on_req_data(H3Exchange* ex, const uint8_t* data, size_t len);
  void on_req_end(H3Exchange* ex);
  void on_stream_closed(int64_t sid, bool tx_error);
  H3Exchange* open_request_stream(int64_t sid);
  bool has_live_streams() const;
  void arm_drain_deadline();
  void dispatch(const std::shared_ptr<H3Exchange>& ex);
  void post_pump(const std::shared_ptr<H3Exchange>& ex);
  static void finalize_stream(const std::shared_ptr<H3Exchange>& ex, bool clean, const Error& err);
  static void tell_stream(H3Exchange& stream, bool clean, const Error& err);
  void wind_down();  // graceful_shutdown()
  void check_drained();
  void remove_from_core();
  void arm_stream_timer();
  void on_stream_timer();
  void keep_alive(bool on);
  void arm_idle();
  void on_idle();
  void stream_timeout(const std::shared_ptr<H3Exchange>& ex, const char* why);
  void fail_writes(H3Exchange* ex, const Error& err);
  bool on_peer_reset();
  // response side (server_exchange.cpp)
  void on_acked(H3Exchange* ex, uint64_t n);
  nghttp3_ssize read_data(H3Exchange* ex, nghttp3_vec* vec, size_t veccnt, uint32_t* pflags);
  void send_error_response(const std::shared_ptr<H3Exchange>& ex, int status, const std::string& why);
  bool build_response(const std::string& method, int status, const Headers& headers, int64_t body_size, FieldList& out,
                      ResponseFraming& framing);
  Error submit_head(H3Exchange* ex, int status, const Headers& headers);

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
  bool keep_alive_ = false;
  Deadline idle_;  // no request streams for timeouts.keepalive
  bool idle_bound_ = false;
  Clock::time_point rst_window_{};
  uint32_t rst_count_ = 0;
  void refused(RefusalReason reason) const {
    if (cfg_.refusals) cfg_.refusals->count(reason, remote_.ip());
  }
  bool shutting_down_ = false;
  bool shutdown_sent_ = false;
  bool removed_ = false;
};

// --------------------------------------------------------------- listener
class H3Listener final : public Http3Listener {
 public:
  H3Listener(std::shared_ptr<ServerCore> c, IoThread& i, std::shared_ptr<TlsContext> t);
  ~H3Listener() override = default;

  Error bind(const std::string& addr, uint16_t port, bool reuse_port, bool v6_only);
  Error inherit(int socket);
  void start() override;
  void stop(std::shared_ptr<void> token) override;
  void set_tls(std::shared_ptr<TlsContext> t) override { tls.set(std::move(t)); }
  uint16_t port() const noexcept override { return port_; }
  bool stopping() const noexcept { return stopping_; }

  std::shared_ptr<H3Listener> shared() { return std::static_pointer_cast<H3Listener>(shared_from_this()); }

  void register_cid(const std::string& key, H3ServerConn* c);
  void unregister_cid(const std::string& key, H3ServerConn* c);
  bool by_cid_contains(const std::string& key) const { return by_cid.count(key) != 0; }
  void handshake_done(H3ServerConn* c);
  void conn_gone(H3ServerConn* c);
  void want_write(const std::shared_ptr<H3ServerConn>& c);
  // Send a datagram that does not belong to a connection (VN, Retry, reset).
  void send_raw(const RxPacket& p, const uint8_t* data, size_t len);

  std::shared_ptr<ServerCore> core;
  IoThread& io;
  TlsSlot tls;
  std::shared_ptr<UdpSocket> sock_holder;
  UdpSocket& sock;
  uint8_t reset_secret[32];
  uint8_t token_secret[32];

 private:
  void maybe_close_socket();
  void arm_read();
  void on_readable();  // needs no memory of its own: nothing else would read from the socket again
  void flush_dirty();
  void mark_dirty(const std::shared_ptr<H3ServerConn>& c);
  void on_packet(const RxPacket& p);
  void accept(const RxPacket& p);
  void send_version_negotiation(const ngtcp2_version_cid& vc, const RxPacket& p);
  void send_retry(const ngtcp2_pkt_hd& hd, const RxPacket& p);
  void send_close(const ngtcp2_pkt_hd& hd, const RxPacket& p, uint64_t code);
  void send_stateless_reset(const ngtcp2_version_cid& vc, const RxPacket& p);

  std::unordered_map<std::string, H3ServerConn*> by_cid;
  std::unordered_map<H3ServerConn*, std::shared_ptr<H3ServerConn>> conns;
  size_t handshaking = 0;
  uint16_t port_ = 0;
  bool started_ = false;
  bool stopping_ = false;
  std::shared_ptr<void> stop_token_;  // see stop(); released when the socket is closed
  bool read_armed_ = false;
  HandlerRoom read_room_;  // for the wait, or for the next turn of on_readable()
  bool write_armed_ = false;
  std::vector<std::weak_ptr<H3ServerConn>> blocked_;
  std::vector<std::shared_ptr<H3ServerConn>> dirty_;
  std::vector<std::shared_ptr<H3ServerConn>> flushing_;  // flush_dirty()'s; both keep their capacity
  std::vector<RxPacket> rx_;
  Clock::time_point sr_epoch_{};
  unsigned sr_count_ = 0;
};

}  // namespace wh::h3::srv
