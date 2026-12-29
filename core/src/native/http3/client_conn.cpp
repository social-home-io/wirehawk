// wirehawk core: HTTP/3 client connection (ngtcp2 + nghttp3).
//
// * One connected UDP socket per connection (connect_h3 tries each resolved address).
// * Requests are multiplexed on bidirectional streams; when the peer's
//   stream limit is exhausted they wait locally until MAX_STREAMS arrives.
// * Response bodies: flow-control credit is returned to the server only
//   while the PendingRequest wants more data (streaming backpressure).
// * The connect callback fires exactly once (handshake done, or error);
//   owner->conn_closed fires exactly once for a connection that was handed
//   out, after it can no longer carry requests.
#include "http3/client_conn.hpp"

#include <charconv>
#include <deque>
#include <optional>
#include <unordered_map>
#include <utility>

#include "client/dial_handler.hpp"
#include "http3/h3_fields.hpp"
#include "http3/quic_conn.hpp"

namespace wh {
namespace h3 {
namespace {

constexpr size_t kClientScidLen = 16;
constexpr size_t kClientDcidLen = 18;
constexpr uint64_t kUniStreamData = 256 * 1024;

struct CStream {
  int64_t sid = -1;
  std::shared_ptr<PendingRequest> pr;
  Payload body;
  bool body_handed = false;
  size_t unacked = 0;
  bool upload_eof = false;
  bool stopped = false;  // the server wants no more of the body (STOP_SENDING)
  Headers headers;
  int status = 0;
  size_t hdr_bytes = 0;
  bool head_delivered = false;
  bool finished = false;   // pr has been completed or failed
  size_t credit_owed = 0;  // received, but not yet returned to the stream's window
  bool drain_hooked = false;
  // The QUIC stream is closed, but nghttp3 still holds the response: it waits
  // for the QPACK encoder stream. nghttp3 keeps a pointer to this object until
  // its stream_close callback.
  bool quic_closed = false;
};

class H3ClientConn final : public QuicConnBase, public ClientConn {
 public:
  H3ClientConn(IoThread& io, std::shared_ptr<TlsContext> tls, const ClientConnLimits& limits)
      : QuicConnBase(io), limits_(limits), sock_(io), connect_timer_(io.context()) {
    tls_ = std::move(tls);
  }
  ~H3ClientConn() override = default;

  std::shared_ptr<H3ClientConn> self() { return std::static_pointer_cast<H3ClientConn>(shared_from_this()); }

  // ---- ClientConn
  const char* version() const noexcept override { return "3"; }
  bool multiplexed() const noexcept override { return true; }
  size_t active() const noexcept override { return streams_.size() + waiting_.size(); }
  size_t capacity() const noexcept override {
    if (!conn_ || state_ != State::active) return 0;
    return streams_.size() + static_cast<size_t>(ngtcp2_conn_get_streams_bidi_left2(conn_));
  }
  bool usable() const noexcept override { return state_ == State::active && !goaway_ && !closing_req_ && h3_; }
  void submit(std::shared_ptr<PendingRequest> pr) override;
  void close() override;

  // Connect to one already-resolved endpoint; connect_h3() walks the list.
  void connect(const asio::ip::udp::endpoint& ep, double timeout, H3ConnectCb cb);

 protected:
  UdpSocket& sock() override { return sock_; }
  void request_writable() override;
  void on_closed(const Error& err) override;
  void on_closing() override;
  void on_stream_written(int64_t sid) override;
  void give_up() override;

 private:
  static H3ClientConn* C(void* ud) { return static_cast<H3ClientConn*>(static_cast<QuicConnBase*>(ud)); }
  // ngtcp2
  static int cb_handshake_completed(ngtcp2_conn*, void* ud);
  static int cb_recv_stream_data(ngtcp2_conn*, uint32_t flags, int64_t sid, uint64_t, const uint8_t* data, size_t len,
                                 void* ud, void*);
  void pull_upload(int64_t sid);
  static int cb_acked_stream_data_offset(ngtcp2_conn*, int64_t sid, uint64_t, uint64_t datalen, void* ud, void*);
  static int cb_stream_close(ngtcp2_conn*, uint32_t flags, int64_t sid, uint64_t rx, uint64_t tx, void* ud, void*);
  static int cb_stream_reset(ngtcp2_conn*, int64_t sid, uint64_t, uint64_t, void* ud, void*);
  static int cb_stream_stop_sending(ngtcp2_conn*, int64_t sid, uint64_t, void* ud, void*);
  static int cb_recv_stop_sending(ngtcp2_conn*, int64_t sid, uint64_t, void* ud, void*);
  static int cb_extend_max_local_streams_bidi(ngtcp2_conn*, uint64_t, void* ud);
  static int cb_extend_max_stream_data(ngtcp2_conn*, int64_t sid, uint64_t, void* ud, void*);
  static int cb_get_new_connection_id(ngtcp2_conn*, ngtcp2_cid* cid, ngtcp2_stateless_reset_token* token, size_t cidlen,
                                      void* ud);
  // nghttp3
  static int h3_acked_stream_data(nghttp3_conn*, int64_t sid, uint64_t n, void* ud, void* sud);
  static int h3_stream_close(nghttp3_conn*, uint32_t flags, int64_t sid, uint64_t rx, uint64_t, void* ud, void*);
  static int h3_recv_data(nghttp3_conn*, int64_t sid, const uint8_t* data, size_t len, void* ud, void* sud);
  static int h3_deferred_consume(nghttp3_conn*, int64_t sid, size_t n, void* ud, void*);
  static int h3_recv_header(nghttp3_conn*, int64_t sid, int32_t token, nghttp3_rcbuf* name, nghttp3_rcbuf* value,
                            uint8_t, void* ud, void* sud);
  static int h3_end_headers(nghttp3_conn*, int64_t sid, int fin, void* ud, void* sud);
  static int h3_end_stream(nghttp3_conn*, int64_t sid, void* ud, void* sud);
  static int h3_stop_sending(nghttp3_conn*, int64_t sid, uint64_t code, void* ud, void*);
  static int h3_reset_stream(nghttp3_conn*, int64_t sid, uint64_t code, void* ud, void*);
  static int h3_shutdown(nghttp3_conn*, int64_t id, void* ud);
  static nghttp3_ssize h3_read_data(nghttp3_conn*, int64_t sid, nghttp3_vec* vec, size_t veccnt, uint32_t* pflags,
                                    void* ud, void* sud);

  bool init_quic(const asio::ip::udp::endpoint& ep, Error& err);
  bool setup_h3();
  void arm_read();
  void on_readable();
  void submit_or_fail(const std::shared_ptr<PendingRequest>& pr);  // where nobody is there to be thrown at
  // If one of these throws, `pr` is still the caller's, and the books are as they were. (Where it was ngtcp2 that had
  // no memory, the connection ends with its next step.)
  void do_submit(const std::shared_ptr<PendingRequest>& pr);
  void open_stream(const std::shared_ptr<PendingRequest>& pr);
  void open_waiting();
  void reset_stream(int64_t sid, uint64_t code);
  void fail_stream(const std::shared_ptr<CStream>& cs, Error err);
  void on_stream_closed(int64_t sid, bool rx_error, uint64_t rx_code);
  void on_goaway(int64_t id);
  void fire_connect(Error err);
  void fail_everything(const Error& err);
  void notify_available();
  void maybe_finish_goaway();
  void start_stream(const std::shared_ptr<CStream>& cs, const FieldList& nv);
  void drop_waiting(const Error& err);  // they go to another connection, or fail
  // Runs f() from a task of its own, as a step.
  template <class F>
  void later(F&& f) {
    asio::post(io_.context(), [s = self(), f = std::forward<F>(f)] { s->step(f); });
  }

  ClientConnLimits limits_;
  UdpSocket sock_;
  asio::steady_timer connect_timer_;
  H3ConnectCb connect_cb_;
  bool handed_out_ = false;
  bool closed_notified_ = false;
  bool goaway_ = false;
  bool closing_req_ = false;
  bool streams_added_ = false;
  bool reading_ = false;
  std::shared_ptr<const TlsInfo> tls_info_;
  std::string remote_ip_;
  uint16_t remote_port_ = 0;
  std::unordered_map<int64_t, std::shared_ptr<CStream>> streams_;
  std::deque<std::shared_ptr<PendingRequest>> waiting_;
  std::vector<RxPacket> rx_;
};

// ------------------------------------------------------------- connecting
void H3ClientConn::connect(const asio::ip::udp::endpoint& ep, double timeout, H3ConnectCb cb) {
  connect_cb_ = std::move(cb);
  step([&] {
    if (timeout > 0) {
      connect_timer_.expires_after(timer_duration(timeout));
      std::weak_ptr<H3ClientConn> w = self();
      connect_timer_.async_wait([w](const asio::error_code& ec) {
        if (ec) return;
        auto c = w.lock();
        if (!c || !c->connect_cb_) return;
        c->step([&] {
          c->terminal_error_ =
              Error::make(ErrorKind::timeout, "HTTP/3 connect timed out", ErrorDetail::connect_timeout);
          c->fire_connect(c->terminal_error_);
          c->close();  // at once: no closing period
        });
      });
    }
    Error err;
    if (!init_quic(ep, err)) {
      terminate(err);
      return;
    }
    arm_read();
    flush();
  });
}

bool H3ClientConn::init_quic(const asio::ip::udp::endpoint& ep, Error& err) {
  if (Error e = sock_.open_connect(ep)) {
    err = std::move(e);
    return false;
  }
  remote_ = SockAddr::from(ep);
  local_ = sock_.local_addr();
  remote_ip_ = remote_.ip();
  remote_port_ = remote_.port();

  static constexpr ngtcp2_callbacks callbacks = [] {
    ngtcp2_callbacks cb{};
    cb.client_initial = ngtcp2_crypto_client_initial_cb;
    cb.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
    cb.handshake_completed = FromC<cb_handshake_completed>::call;
    cb.encrypt = ngtcp2_crypto_encrypt_cb;
    cb.decrypt = ngtcp2_crypto_decrypt_cb;
    cb.hp_mask = ngtcp2_crypto_hp_mask_cb;
    cb.recv_stream_data = FromC<cb_recv_stream_data>::call;
    cb.acked_stream_data_offset = FromC<cb_acked_stream_data_offset>::call;
    cb.recv_retry = ngtcp2_crypto_recv_retry_cb;
    cb.extend_max_local_streams_bidi = FromC<cb_extend_max_local_streams_bidi>::call;
    cb.rand = ngtcp2_rand_cb;
    cb.update_key = ngtcp2_crypto_update_key_cb;
    cb.stream_reset = FromC<cb_stream_reset>::call;
    cb.extend_max_stream_data = FromC<cb_extend_max_stream_data>::call;
    cb.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    cb.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    cb.stream_stop_sending = FromC<cb_stream_stop_sending>::call;
    cb.recv_stop_sending = FromC<cb_recv_stop_sending>::call;
    cb.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
    cb.get_new_connection_id2 = FromC<cb_get_new_connection_id>::call;
    cb.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;
    cb.stream_close2 = FromC<cb_stream_close>::call;
    return cb;
  }();

  ngtcp2_cid dcid, scid;
  dcid.datalen = kClientDcidLen;
  random_bytes(dcid.data, dcid.datalen);
  scid.datalen = kClientScidLen;
  random_bytes(scid.data, scid.datalen);

  ngtcp2_settings settings;
  ngtcp2_settings_default(&settings);
  settings.initial_ts = now_ts();
  settings.handshake_timeout = seconds_to_duration(30);
  settings.max_window = limits_.h3_initial_max_data;
  settings.max_stream_window = limits_.h3_initial_max_stream_data;

  ngtcp2_transport_params params;
  ngtcp2_transport_params_default(&params);
  params.initial_max_stream_data_bidi_local = limits_.h3_initial_max_stream_data;
  params.initial_max_stream_data_bidi_remote = 0;
  params.initial_max_stream_data_uni = kUniStreamData;
  params.initial_max_data = limits_.h3_initial_max_data;
  params.initial_max_streams_bidi = 0;
  params.initial_max_streams_uni = 3;
  params.max_idle_timeout = seconds_to_duration(limits_.h3_idle_timeout);
  params.active_connection_id_limit = 4;
  params.max_udp_payload_size = UdpSocket::kSlot;

  ngtcp2_path path{local_.ng(), remote_.ng(), nullptr};
  if (int rv = checked(ngtcp2_conn_client_new(&conn_, &dcid, &scid, &path, NGTCP2_PROTO_VER_V1, &callbacks, &settings,
                                              &params, &quic_mem_, static_cast<QuicConnBase*>(this)));
      rv != 0) {
    err = Error::make(ErrorKind::internal, std::string("ngtcp2_conn_client_new: ") + ngtcp2_strerror(rv));
    return false;
  }
  ssl_ = SSL_new(tls_->native());
  if (!ssl_) {
    err = Error::make(ErrorKind::tls, "SSL_new failed");
    return false;
  }
  SSL_set_app_data(ssl_, &conn_ref_);
  SSL_set_connect_state(ssl_);
  static const uint8_t kAlpn[] = {2, 'h', '3'};
  SSL_set_alpn_protos(ssl_, kAlpn, sizeof(kAlpn));
  if (!tls_->prepare_client(ssl_, origin.host, err)) return false;
  ngtcp2_conn_set_tls_native_handle(conn_, ssl_);
  return true;
}

bool H3ClientConn::setup_h3() {
  if (h3_) return true;
  if (ngtcp2_conn_get_streams_uni_left2(conn_) < 3) return false;
  static constexpr nghttp3_callbacks callbacks = [] {
    nghttp3_callbacks cb{};
    cb.recv_data = FromC<h3_recv_data>::call;
    cb.acked_stream_data = FromC<h3_acked_stream_data>::call;
    cb.deferred_consume = FromC<h3_deferred_consume>::call;
    cb.recv_header = FromC<h3_recv_header>::call;
    cb.end_headers = FromC<h3_end_headers>::call;
    cb.stop_sending = FromC<h3_stop_sending>::call;
    cb.end_stream = FromC<h3_end_stream>::call;
    cb.reset_stream = FromC<h3_reset_stream>::call;
    cb.stream_close2 = FromC<h3_stream_close>::call;
    cb.shutdown = FromC<h3_shutdown>::call;
    cb.rand = nghttp3_rand_cb;
    return cb;
  }();
  nghttp3_settings settings;
  nghttp3_settings_default(&settings);
  settings.max_field_section_size = limits_.max_header_size;
  settings.qpack_max_dtable_capacity = 4096;
  settings.qpack_encoder_max_dtable_capacity = 4096;
  settings.qpack_blocked_streams = 100;
  if (checked(nghttp3_conn_client_new(&h3_, &callbacks, &settings, &h3_mem_, static_cast<QuicConnBase*>(this))) != 0)
    return false;
  int64_t ctrl, enc, dec;
  return checked(ngtcp2_conn_open_uni_stream(conn_, &ctrl, nullptr)) == 0 &&
         checked(nghttp3_conn_bind_control_stream(h3_, ctrl)) == 0 &&
         checked(ngtcp2_conn_open_uni_stream(conn_, &enc, nullptr)) == 0 &&
         checked(ngtcp2_conn_open_uni_stream(conn_, &dec, nullptr)) == 0 &&
         checked(nghttp3_conn_bind_qpack_streams(h3_, enc, dec)) == 0;
}

void H3ClientConn::arm_read() {
  if (reading_ || !sock_.is_open()) return;
  sock_.wait_read([s = self()](const asio::error_code& ec) {
    s->reading_ = false;
    if (ec) return;
    s->step([&] { s->on_readable(); });
  });
  reading_ = true;
}

void H3ClientConn::on_readable() {
  for (int round = 0; round < 16; ++round) {
    if (closed() || !sock_.is_open()) return;
    asio::error_code ec;
    size_t n = sock_.recv_batch(rx_, ec);
    for (auto& p : rx_) {
      on_datagram(p);
      if (closed()) return;
    }
    if (ec && ec != asio::error::would_block && ec != asio::error::try_again) {
      if (state_ == State::handshaking) {
        terminate(Error::make(ErrorKind::connect, "HTTP/3 connect failed: " + ec.message()));
        return;
      }
      // ICMP errors on an established connection: let QUIC recover.
    }
    if (n < UdpSocket::kBatch) {
      flush();
      arm_read();
      return;
    }
  }
  flush();
  later([this] { on_readable(); });
}

void H3ClientConn::request_writable() {
  sock_.wait_write([s = self()](const asio::error_code& ec) {
    if (ec) return;
    s->step([&] { s->on_writable(); });
  });
}

void H3ClientConn::fire_connect(Error err) {
  if (!connect_cb_) return;
  auto cb = std::move(connect_cb_);
  connect_cb_ = nullptr;
  connect_timer_.cancel();
  if (err) {
    cb(nullptr, std::move(err));
  } else {
    handed_out_ = true;
    cb(self(), {});
  }
}

// ---- ngtcp2 callbacks
int H3ClientConn::cb_handshake_completed(ngtcp2_conn*, void* ud) {
  auto* c = C(ud);
  const unsigned char* alpn = nullptr;
  unsigned int alpnlen = 0;
  SSL_get0_alpn_selected(c->ssl_, &alpn, &alpnlen);
  if (alpnlen != 2 || std::memcmp(alpn, "h3", 2) != 0) {
    c->terminal_error_ = Error::make(ErrorKind::tls, "server did not negotiate ALPN h3");
    return NGTCP2_ERR_CALLBACK_FAILURE;
  }
  Error err;
  if (!c->tls_->verify_peer(c->ssl_, err)) {
    c->terminal_error_ = std::move(err);
    return NGTCP2_ERR_CALLBACK_FAILURE;
  }
  if (!c->setup_h3()) {
    c->terminal_error_ = Error::make(ErrorKind::protocol, "server does not allow HTTP/3 control streams");
    return NGTCP2_ERR_CALLBACK_FAILURE;
  }
  c->tls_info_ = std::make_shared<TlsInfo>(TlsContext::info(c->ssl_));
  c->state_ = State::active;
  c->idle_since = Clock::now();
  c->later([c] {
    if (c->state_ == State::active) c->fire_connect({});
  });
  return 0;
}

int H3ClientConn::cb_recv_stream_data(ngtcp2_conn* conn, uint32_t flags, int64_t sid, uint64_t, const uint8_t* data,
                                      size_t len, void* ud, void*) {
  auto* c = C(ud);
  if (!c->setup_h3()) return NGTCP2_ERR_CALLBACK_FAILURE;
  auto n = nghttp3_conn_read_stream2(c->h3_, sid, data, len, (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0,
                                     ngtcp2_conn_get_timestamp(conn));
  if (n < 0) return c->h3_failed(n);
  c->consume(sid, static_cast<size_t>(n));
  return 0;
}

int H3ClientConn::cb_acked_stream_data_offset(ngtcp2_conn*, int64_t sid, uint64_t, uint64_t datalen, void* ud, void*) {
  auto* c = C(ud);
  if (c->h3_ && checked(nghttp3_conn_add_ack_offset(c->h3_, sid, datalen)) != 0) return NGTCP2_ERR_CALLBACK_FAILURE;
  // Upload progress: the timeouts bound a stall, not the whole body. Header
  // ACKs must not extend the deadline before a part of it is handed off.
  if (auto it = c->streams_.find(sid); it != c->streams_.end()) {
    auto& cs = *it->second;
    if (!cs.finished && cs.unacked) cs.pr->arm_deadline();
  }
  return 0;
}

int H3ClientConn::cb_stream_close(ngtcp2_conn*, uint32_t flags, int64_t sid, uint64_t rx, uint64_t tx, void* ud,
                                  void*) {
  auto* c = C(ud);
  int rv = NGHTTP3_ERR_STREAM_NOT_FOUND;
  if (c->h3_) {
    // Calls on_stream_closed(), now or once the response is no longer blocked.
    rv = nghttp3_conn_close_stream2(c->h3_, flags, sid, rx, tx);
    if (rv != 0 && rv != NGHTTP3_ERR_STREAM_NOT_FOUND) return c->h3_failed(rv);
  }
  if (!ngtcp2_conn_is_local_stream2(c->conn_, sid) && !ngtcp2_is_bidi_stream(sid))
    ngtcp2_conn_extend_max_streams_uni(c->conn_, 1);
  if (rv != 0)
    c->on_stream_closed(sid, (flags & NGTCP2_STREAM_CLOSE2_FLAG_RX_APP_ERROR_CODE_SET) != 0, rx);
  else if (auto it = c->streams_.find(sid); it != c->streams_.end())
    it->second->quic_closed = true;
  return 0;
}

int H3ClientConn::cb_stream_reset(ngtcp2_conn*, int64_t sid, uint64_t, uint64_t, void* ud, void*) {
  auto* c = C(ud);
  if (c->h3_ && checked(nghttp3_conn_shutdown_stream_read(c->h3_, sid)) != 0) return NGTCP2_ERR_CALLBACK_FAILURE;
  return 0;
}

int H3ClientConn::cb_stream_stop_sending(ngtcp2_conn*, int64_t sid, uint64_t, void* ud, void*) {
  auto* c = C(ud);
  if (c->h3_ && checked(nghttp3_conn_shutdown_stream_read(c->h3_, sid)) != 0) return NGTCP2_ERR_CALLBACK_FAILURE;
  return 0;
}

int H3ClientConn::cb_recv_stop_sending(ngtcp2_conn*, int64_t sid, uint64_t, void* ud, void*) {
  auto* c = C(ud);
  if (auto it = c->streams_.find(sid); it != c->streams_.end() && !it->second->finished && !it->second->stopped) {
    it->second->stopped = true;
    it->second->pr->upload_dropped();
  }
  return 0;
}

int H3ClientConn::cb_extend_max_local_streams_bidi(ngtcp2_conn*, uint64_t, void* ud) {
  auto* c = C(ud);
  if (c->state_ != State::active) return 0;
  if (c->streams_added_) return 0;  // once for all that were read together
  c->later([c] {
    c->streams_added_ = false;
    c->open_waiting();
    c->notify_available();
  });
  c->streams_added_ = true;
  return 0;
}

int H3ClientConn::cb_extend_max_stream_data(ngtcp2_conn*, int64_t sid, uint64_t, void* ud, void*) {
  auto* c = C(ud);
  if (c->h3_ && checked(nghttp3_conn_unblock_stream(c->h3_, sid)) != 0) return NGTCP2_ERR_CALLBACK_FAILURE;
  return 0;
}

int H3ClientConn::cb_get_new_connection_id(ngtcp2_conn*, ngtcp2_cid* cid, ngtcp2_stateless_reset_token* token,
                                           size_t cidlen, void*) {
  cid->datalen = cidlen;
  random_bytes(cid->data, cidlen);
  random_bytes(token->data, sizeof(token->data));
  return 0;
}

// ---- nghttp3 callbacks
int H3ClientConn::h3_acked_stream_data(nghttp3_conn*, int64_t sid, uint64_t n, void* ud, void* sud) {
  auto* cs = static_cast<CStream*>(sud);
  if (!cs || cs->finished || !cs->unacked) return 0;
  cs->unacked -= std::min<uint64_t>(n, cs->unacked);
  if (cs->unacked) return 0;
  cs->body = {};  // no retransmissions need this buffer after the final ACK
  if (cs->pr->req.upload) {
    C(ud)->pull_upload(sid);
  } else {
    cs->pr->request_sent();
    cs->pr->arm_deadline();
  }
  return 0;
}

int H3ClientConn::h3_stream_close(nghttp3_conn*, uint32_t flags, int64_t sid, uint64_t rx, uint64_t, void* ud, void*) {
  C(ud)->on_stream_closed(sid, (flags & NGHTTP3_STREAM_CLOSE_FLAG_RX_APP_ERROR_CODE_SET) != 0, rx);
  return 0;
}

int H3ClientConn::h3_recv_header(nghttp3_conn*, int64_t sid, int32_t token, nghttp3_rcbuf* name, nghttp3_rcbuf* value,
                                 uint8_t, void* ud, void* sud) {
  auto* c = C(ud);
  auto* cs = static_cast<CStream*>(sud);
  if (!cs || cs->finished) return 0;
  auto n = rcbuf_view(name), v = rcbuf_view(value);
  cs->hdr_bytes += n.size() + v.size() + 32;
  if (token == NGHTTP3_QPACK_TOKEN__STATUS) {
    int st = 0;
    std::from_chars(v.data(), v.data() + v.size(), st);
    cs->status = st;
    return 0;
  }
  if (cs->hdr_bytes > c->limits_.max_header_size || cs->headers.size() >= c->limits_.max_headers) {
    auto it = c->streams_.find(sid);
    if (it != c->streams_.end()) {
      c->later([c, sp = it->second] {
        sp->pr->deliver_end(Error::make(ErrorKind::too_large, "response header section too large"));
        c->reset_stream(sp->sid, NGHTTP3_H3_EXCESSIVE_LOAD);
      });
    }
    cs->finished = true;
    return 0;
  }
  cs->headers.emplace_back(std::string(n), std::string(v));
  return 0;
}

int H3ClientConn::h3_end_headers(nghttp3_conn*, int64_t sid, int, void* ud, void* sud) {
  auto* c = C(ud);
  auto* cs = static_cast<CStream*>(sud);
  if (!cs || cs->finished) return 0;
  cs->pr->server_spoke();
  if (cs->status >= 100 && cs->status < 200) {  // interim response: wait for the final one
    cs->headers.clear();
    cs->status = 0;
    cs->hdr_bytes = 0;
    return 0;
  }
  if (cs->head_delivered) return 0;  // trailers are ignored
  cs->head_delivered = true;
  auto& pr = cs->pr;
  // Alt-Svc on an HTTP/3 response refreshes (or `clear`s) the alternative.
  if (auto o = c->owner.lock())
    for (auto& [k, v] : cs->headers)
      if (k == "alt-svc") o->alt_svc(c->origin, v);
  if (!pr->deliver_head(cs->status, std::move(cs->headers), "3", c->tls_info_, c->remote_ip_, c->remote_port_)) {
    cs->finished = true;
    c->later([c, sid] { c->reset_stream(sid, NGHTTP3_H3_REQUEST_CANCELLED); });
    return 0;
  }
  if (pr->req.stream) {
    std::weak_ptr<H3ClientConn> w = c->self();
    pr->set_on_cancel([w, sid] {
      auto s = w.lock();
      if (!s) return;
      s->step([&] {
        s->later([c = s.get(), sid] {
          auto it = c->streams_.find(sid);
          if (it == c->streams_.end()) return;
          c->fail_stream(it->second, Error::make(ErrorKind::cancelled, "response stream closed"));
          c->reset_stream(sid, NGHTTP3_H3_REQUEST_CANCELLED);
        });
      });
    });
  }
  return 0;
}

int H3ClientConn::h3_recv_data(nghttp3_conn*, int64_t sid, const uint8_t* data, size_t len, void* ud, void* sud) {
  auto* c = C(ud);
  auto* cs = static_cast<CStream*>(sud);
  if (!cs || cs->finished || !cs->head_delivered) {
    c->consume(sid, len);
    return 0;
  }
  auto& pr = cs->pr;
  pr->server_spoke();
  if (!pr->deliver_data(reinterpret_cast<const char*>(data), len)) {
    cs->finished = true;
    c->consume(sid, len);
    c->later([c, sid] { c->reset_stream(sid, NGHTTP3_H3_REQUEST_CANCELLED); });
    return 0;
  }
  if (pr->wants_more()) {
    if (pr->release()) cs->pr->arm_deadline();
    c->consume(sid, len);
    checked(ngtcp2_conn_extend_max_stream_offset(c->conn_, sid, std::exchange(cs->credit_owed, 0)));
    return 0;
  }
  // The connection's window is shared: a stream whose caller is slow holds
  // back only its own, or a few of them would stop every other request.
  c->extend_connection(len);
  cs->credit_owed += len;
  // The caller is slow: soon the server may send no more. That silence is not
  // the server's (the drain hook starts the clock again).
  pr->hold_back();
  cs->pr->arm_deadline();
  if (!cs->drain_hooked) {
    cs->drain_hooked = true;
    std::weak_ptr<H3ClientConn> w = c->self();
    pr->set_on_drain([w, sid] {
      auto s = w.lock();
      if (!s) return;
      auto it = s->streams_.find(sid);
      if (it == s->streams_.end()) return;
      auto& sp = it->second;
      if (!sp->credit_owed || !sp->pr->wants_more()) return;
      s->step([&] {
        if (s->conn_) checked(ngtcp2_conn_extend_max_stream_offset(s->conn_, sid, sp->credit_owed));
        sp->credit_owed = 0;
        sp->pr->release();
        if (!sp->pr->done()) sp->pr->arm_deadline();
        s->schedule_flush();
      });
    });
  }
  return 0;
}

int H3ClientConn::h3_deferred_consume(nghttp3_conn*, int64_t sid, size_t n, void* ud, void*) {
  C(ud)->consume(sid, n);
  return 0;
}

int H3ClientConn::h3_end_stream(nghttp3_conn*, int64_t sid, void* ud, void* sud) {
  auto* cs = static_cast<CStream*>(sud);
  if (!cs || cs->finished) return 0;
  if (!cs->head_delivered)
    cs->pr->deliver_end(Error::make(ErrorKind::protocol, "HTTP/3 response ended without a final header section"));
  else
    cs->pr->deliver_end({});
  cs->finished = true;  // only now: that may have had no memory, and then the request has yet to end
  if (cs->pr->req.upload && !cs->upload_eof) {
    auto* c = C(ud);
    c->later([c, sid] { c->reset_stream(sid, NGHTTP3_H3_REQUEST_CANCELLED); });
  }
  return 0;
}

int H3ClientConn::h3_stop_sending(nghttp3_conn*, int64_t sid, uint64_t code, void* ud, void*) {
  if (checked(ngtcp2_conn_shutdown_stream_read(C(ud)->conn_, 0, sid, code)) != 0) return NGHTTP3_ERR_CALLBACK_FAILURE;
  return 0;
}

int H3ClientConn::h3_reset_stream(nghttp3_conn*, int64_t sid, uint64_t code, void* ud, void*) {
  if (checked(ngtcp2_conn_shutdown_stream_write(C(ud)->conn_, 0, sid, code)) != 0) return NGHTTP3_ERR_CALLBACK_FAILURE;
  return 0;
}

int H3ClientConn::h3_shutdown(nghttp3_conn*, int64_t id, void* ud) {
  auto* c = C(ud);
  c->goaway_ = true;
  c->later([c, id] { c->on_goaway(id); });
  return 0;
}

nghttp3_ssize H3ClientConn::h3_read_data(nghttp3_conn*, int64_t, nghttp3_vec* vec, size_t veccnt, uint32_t* pflags,
                                         void*, void* sud) {
  auto* cs = static_cast<CStream*>(sud);
  if (cs && cs->pr->req.upload && !cs->upload_eof) {
    if (cs->body_handed || cs->body.empty()) return NGHTTP3_ERR_WOULDBLOCK;
  } else {
    *pflags |= NGHTTP3_DATA_FLAG_EOF;
  }
  if (!cs || cs->body_handed || cs->body.empty() || veccnt == 0) return 0;
  cs->body_handed = true;
  cs->unacked = cs->body.size;
  vec[0].base = reinterpret_cast<uint8_t*>(const_cast<char*>(cs->body.data));
  vec[0].len = cs->body.size;
  return 1;
}

void H3ClientConn::pull_upload(int64_t sid) {
  auto it = streams_.find(sid);
  if (it == streams_.end() || it->second->finished || it->second->stopped) return;
  std::weak_ptr<H3ClientConn> weak = self();
  it->second->pr->await_producer();
  it->second->pr->req.upload->pull(io_, [weak, sid](Payload chunk) {
    auto s = weak.lock();
    if (!s || !s->h3_) return;
    auto it = s->streams_.find(sid);
    if (it == s->streams_.end() || it->second->finished || it->second->stopped) return;
    auto& cs = *it->second;
    s->step([&] {
      cs.body = std::move(chunk);
      cs.body_handed = false;
      cs.upload_eof = cs.body.empty();
      if (cs.upload_eof) {
        cs.pr->producer_done();
        cs.pr->arm_deadline();
        cs.pr->upload_complete();
      } else {
        cs.pr->await_write();
      }
      checked(nghttp3_conn_resume_stream(s->h3_, sid));
      s->schedule_flush();
    });
  });
}

// ---- requests
void H3ClientConn::submit(std::shared_ptr<PendingRequest> pr) {
  if (!io_.in_thread() || in_lib_) {  // in_lib_ is I/O-thread state: test the thread first
    later([this, pr = std::move(pr)] {
      submit_or_fail(pr);
      notify_available();  // if it failed at once
    });
    return;
  }
  do_submit(pr);
}

void H3ClientConn::do_submit(const std::shared_ptr<PendingRequest>& pr) {
  if (pr->done()) return;
  if (!usable()) {
    retry_or_fail(pr, Error::make(ErrorKind::closed, "HTTP/3 connection is closing"), true);
    return;
  }
  if (ngtcp2_conn_get_streams_bidi_left2(conn_) == 0) {
    waiting_.push_back(pr);
    return;
  }
  open_stream(pr);
}

void H3ClientConn::submit_or_fail(const std::shared_ptr<PendingRequest>& pr) {
  try {
    do_submit(pr);
  } catch (const std::bad_alloc&) {
    pr->fail(no_memory_error());
  }
}

void H3ClientConn::open_waiting() {
  while (!waiting_.empty() && usable() && ngtcp2_conn_get_streams_bidi_left2(conn_) > 0) {
    auto pr = std::move(waiting_.front());
    waiting_.pop_front();
    submit_or_fail(pr);
  }
}

void H3ClientConn::open_stream(const std::shared_ptr<PendingRequest>& pr) {
  const auto& req = pr->req;
  FieldList nv;
  nv.add(":method", req.method);
  nv.add(":scheme", "https");
  nv.add(":authority", origin.authority());
  nv.add(":path", req.target.empty() ? std::string("/") : req.target);
  bool has_cl = false;
  for (auto& [k, v] : req.headers) {
    if (!is_token(k) || !is_valid_field_value(v)) {
      pr->fail(Error::make(ErrorKind::invalid, "invalid request header: " + printable(k, 64)));
      return;
    }
    std::string name = k;
    to_lower_inplace(name);
    if (is_connection_specific(name) || name == "host") continue;
    if (name == "te" && !iequals(v, "trailers")) continue;
    if (name == "content-length") {
      if (req.has_body && !req.upload) continue;
      has_cl = true;
    }
    nv.add(name, v);
  }
  (void)has_cl;
  if (req.has_body && !req.upload) nv.add("content-length", std::to_string(req.body.size));

  auto cs = std::make_shared<CStream>();
  cs->pr = pr;
  if (req.has_body) cs->body = req.body;
  // Its place among the streams before there is a stream: that needs no memory to get its id then.
  streams_.emplace(-1, cs);
  int64_t sid = -1;
  int rv = ngtcp2_conn_open_bidi_stream(conn_, &sid, nullptr);
  auto place = streams_.extract(-1);
  if (checked(rv) == NGTCP2_ERR_STREAM_ID_BLOCKED) {
    waiting_.push_front(pr);
    return;
  }
  if (rv != 0) {
    retry_or_fail(pr, Error::make(ErrorKind::closed, std::string("cannot open stream: ") + ngtcp2_strerror(rv)), true);
    return;
  }
  cs->sid = sid;
  place.key() = sid;
  streams_.insert(std::move(place));
  step([&] { start_stream(cs, nv); });
}

void H3ClientConn::start_stream(const std::shared_ptr<CStream>& cs, const FieldList& nv) {
  const int64_t sid = cs->sid;
  const auto pr = cs->pr;
  const auto& req = pr->req;
  nghttp3_data_reader dr{FromC<h3_read_data>::call};
  const int rv = checked(nghttp3_conn_submit_request(h3_, sid, nv.nv.data(), nv.nv.size(),
                                                     cs->body.empty() && !req.upload ? nullptr : &dr, cs.get()));
  if (rv != 0) {
    Error err = Error::make(ErrorKind::invalid, std::string("cannot submit request: ") + nghttp3_strerror(rv));
    checked(ngtcp2_conn_shutdown_stream(conn_, 0, sid, NGHTTP3_H3_REQUEST_CANCELLED));
    streams_.erase(sid);
    pr->fail(std::move(err));
    schedule_flush();
    return;
  }
  std::weak_ptr<H3ClientConn> w = self();
  pr->deadline.on_expire([w, sid] {
    auto s = w.lock();
    if (!s) return;
    auto it = s->streams_.find(sid);
    if (it == s->streams_.end()) return;
    auto sp = it->second;
    if (sp->finished) return;
    s->step([&] {
      s->fail_stream(sp, sp->pr->timeout_error());
      s->reset_stream(sid, NGHTTP3_H3_REQUEST_CANCELLED);
    });
  });
  if (!cs->body.empty()) pr->request_starts();
  pr->arm_deadline();
  pr->set_abort([w, sid] {
    auto s = w.lock();
    if (!s) return;
    auto it = s->streams_.find(sid);
    if (it == s->streams_.end() || it->second->finished) return;
    it->second->finished = true;  // the caller fails the request
    s->step([&] { s->reset_stream(sid, NGHTTP3_H3_REQUEST_CANCELLED); });
  });
  if (req.upload) pull_upload(sid);
  idle_since = Clock::now();
  schedule_flush();
}

void H3ClientConn::on_stream_written(int64_t sid) {
  auto it = streams_.find(sid);
  if (it != streams_.end()) it->second->pr->sent_any = true;
}

void H3ClientConn::fail_stream(const std::shared_ptr<CStream>& cs, Error err) {
  if (cs->finished) return;
  cs->finished = true;
  cs->pr->deliver_end(std::move(err));
}

void H3ClientConn::reset_stream(int64_t sid, uint64_t code) {
  if (!conn_ || !usable_state()) return;
  auto it = streams_.find(sid);
  if (it == streams_.end() || !it->second->quic_closed) {
    checked(ngtcp2_conn_shutdown_stream(conn_, 0, sid, code));
    if (h3_) nghttp3_conn_shutdown_stream_write(h3_, sid);
    schedule_flush();
  }
  // The response may wait for the QPACK encoder stream: without this nghttp3
  // would keep the stream until the missing entries arrive, maybe for ever.
  // Posted: this may run in one of its callbacks.
  later([this, sid] {
    if (!h3_ || !usable_state()) return;
    auto cs = streams_.find(sid);
    if (cs == streams_.end()) return;
    checked(nghttp3_conn_shutdown_stream_read(h3_, sid));
    if (cs->second->quic_closed)  // only nghttp3 still knows it
      checked(in_lib([&] { return nghttp3_conn_close_stream2(h3_, 0, sid, 0, 0); }));
    schedule_flush();
  });
}

void H3ClientConn::on_stream_closed(int64_t sid, bool rx_error, uint64_t rx_code) {
  auto it = streams_.find(sid);
  if (it == streams_.end()) return;
  auto cs = it->second;
  // What needs memory comes first: until then the request is still one of the connection's.
  const bool rejected = rx_error && rx_code == NGHTTP3_H3_REQUEST_REJECTED;
  later([this, retry = rejected && !cs->finished ? cs->pr : nullptr] {
    // The server guarantees it did not process the request.
    if (retry) retry_or_fail(retry, Error::make(ErrorKind::closed, "request rejected by HTTP/3 server"), true);
    open_waiting();
    maybe_finish_goaway();
    notify_available();
  });
  streams_.erase(it);
  if (!cs->finished) {
    cs->finished = true;
    if (!rejected) {
      char buf[64];
      std::snprintf(buf, sizeof(buf), "HTTP/3 stream reset by peer (0x%llx)", static_cast<unsigned long long>(rx_code));
      cs->pr->deliver_end(
          Error::make(rx_error ? ErrorKind::protocol : ErrorKind::closed, rx_error ? buf : "HTTP/3 stream closed"));
    }
  }
  if (streams_.empty()) idle_since = Clock::now();
}

void H3ClientConn::on_goaway(int64_t id) {
  // Requests on streams >= id were not (and will not be) processed.
  std::vector<std::shared_ptr<CStream>> unprocessed;
  for (auto& [sid, cs] : streams_)
    if (sid >= id && !cs->finished) unprocessed.push_back(cs);
  for (auto& cs : unprocessed) {
    if (cs->finished) continue;
    cs->finished = true;
    retry_or_fail(cs->pr, Error::make(ErrorKind::closed, "HTTP/3 GOAWAY: request not processed"), true);
    reset_stream(cs->sid, NGHTTP3_H3_REQUEST_CANCELLED);
  }
  drop_waiting(Error::make(ErrorKind::closed, "HTTP/3 GOAWAY"));
  maybe_finish_goaway();
  notify_available();
}

void H3ClientConn::maybe_finish_goaway() {
  if (!goaway_ || !usable_state()) return;
  bool busy = false;
  for (auto& [sid, cs] : streams_)
    if (!cs->finished) busy = true;
  if (!busy) close_application(NGHTTP3_H3_NO_ERROR, "");
}

void H3ClientConn::notify_available() {
  if (!handed_out_ || !usable_state()) return;
  auto o = owner.lock();
  if (!o) return;
  if (usable())
    o->conn_available(this);
  else
    o->conn_changed(this, false);
}

void H3ClientConn::close() {
  // ngtcp2 is single-threaded (and asserts monotonic timestamps per
  // connection): only ever drive it from this connection's I/O thread, and
  // never re-enter it from one of its own callbacks.
  if (!io_.in_thread()) return later([this] { close(); });
  step([this] {
    if (in_lib_) return later([this] { close(); });
    closing_req_ = true;
    if (!usable_state()) return;
    if (!conn_) {
      terminate(Error::make(ErrorKind::cancelled, "connection closed"));
      return;
    }
    const bool established = state_ == State::active;
    close_application(NGHTTP3_H3_NO_ERROR, "");
    // Tell the server once; there is nothing yet that a closing period protects.
    if (!established) terminate(closing_error());
  });
}

void H3ClientConn::give_up() {
  terminal_error_ = no_memory_error();
  try {
    if (usable_state()) close_application(NGHTTP3_H3_INTERNAL_ERROR, "");
  } catch (const std::bad_alloc&) {  // the server finds out by its idle timeout, or by a packet that nobody takes
  }
  if (closed())
    on_closed(no_memory_error());  // it may have been in there that there was no memory
  else
    terminate(no_memory_error());
}

void H3ClientConn::drop_waiting(const Error& err) {
  while (!waiting_.empty()) {
    const auto pr = std::move(waiting_.front());
    waiting_.pop_front();
    retry_or_fail(pr, err.copy(), true);
  }
}

// Each is told once, and taken out of the books just before: if this runs out of memory, the next
// time (give_up()) goes on with the rest.
void H3ClientConn::fail_everything(const Error& err) {
  Error e = err ? err : Error::make(ErrorKind::closed, "HTTP/3 connection closed");
  if (connect_cb_) {
    Error ce = e;
    if (ce.kind == ErrorKind::closed && state_ != State::active)
      ce = Error::make(ErrorKind::connect, "HTTP/3 handshake failed: " + ce.message);
    fire_connect(ce);
  }
  while (!streams_.empty()) {
    const auto cs = std::move(streams_.begin()->second);
    streams_.erase(streams_.begin());
    if (cs->finished) continue;
    cs->finished = true;
    if (!cs->pr->sent_any)
      retry_or_fail(cs->pr, e.copy(), true);
    else
      cs->pr->deliver_end(e.copy());
  }
  drop_waiting(e);
  if (handed_out_ && !closed_notified_) {
    closed_notified_ = true;
    const auto tell_owner = [s = self()] {
      if (auto o = s->owner.lock()) o->conn_closed(s.get());
    };
    try {
      asio::post(io_.context(), tell_owner);
    } catch (const std::bad_alloc&) {
      tell_owner();  // the pool can take that, too
    }
  }
}

void H3ClientConn::on_closing() {
  // Report outside of any library callback.
  later([this] { fail_everything(closing_error()); });
}

void H3ClientConn::on_closed(const Error& err) {
  auto s = self();
  connect_timer_.cancel();
  fail_everything(err);
  sock_.close();
}

}  // namespace
}  // namespace h3

namespace {

// Resolves the origin and tries each address in order on a fresh QUIC
// connection: UDP has no connect-time failure, so e.g. "localhost" -> ::1
// with the server bound to 127.0.0.1 only shows up as an ICMP error during
// the handshake. The time budget is shared so a black-holed first address
// cannot starve the others.
struct H3Dialer : std::enable_shared_from_this<H3Dialer> {
  H3Dialer(IoThread& io_, Origin o, uint16_t p, std::shared_ptr<TlsContext> t, const ClientConnLimits& l,
           double timeout, std::weak_ptr<ConnOwner> ow, DnsUse d, H3ConnectCb c)
      : io(io_),
        origin(std::move(o)),
        port(p),
        tls(std::move(t)),
        limits(l),
        owner(std::move(ow)),
        cb(std::move(c)),
        dns(std::move(d)),
        resolver(io_.context()),
        timer(io_.context()),
        hurry_timer(io_.context()) {
    if (timeout > 0) deadline = Clock::now() + timer_duration(timeout);
  }

  static constexpr double kNoDeadline = 10 * 365 * 86400.0;
  static constexpr double kAttemptNoDeadline = 5.0;  // per non-final attempt without a caller timeout

  IoThread& io;
  Origin origin;
  uint16_t port;
  std::shared_ptr<TlsContext> tls;
  ClientConnLimits limits;
  std::weak_ptr<ConnOwner> owner;
  H3ConnectCb cb;
  DnsUse dns;  // its resolver is released once the lookup starts (see Connector::dns_wait)
  std::weak_ptr<DnsWaiter> dns_wait;
  asio::ip::udp::resolver resolver;
  asio::steady_timer timer;  // for the lookup: its time is up, or its handler was lost
  bool lost = false;
  asio::steady_timer hurry_timer;
  std::optional<Clock::time_point> deadline;
  std::vector<asio::ip::udp::endpoint> eps;
  size_t next = 0;
  std::weak_ptr<ClientConn> dialing;  // the connection of the current attempt

  void finish(std::shared_ptr<ClientConn> c, Error e) {
    if (!cb) return;  // given up: its connection is closed
    auto f = std::exchange(cb, {});
    end_lookup();
    f(std::move(c), std::move(e));
  }

  // Must not throw: the callback is still to be told.
  void end_lookup() {
    timer.cancel();
    hurry_timer.cancel();
    try {
      resolver.cancel();
      if (auto w = dns_wait.lock()) w->cancel();
    } catch (const std::bad_alloc&) {
      // It goes on for nobody.
    }
    dns_wait.reset();
  }

  void give_up() {
    if (!cb) return;
    cb = nullptr;
    end_lookup();
    if (auto c = dialing.lock()) c->close();
  }

  // For its handlers, see DialHandler.
  bool over() const noexcept { return !cb; }
  void lose() {
    lost = true;
    timer.cancel();
  }
  void fail(Error e) { finish(nullptr, std::move(e)); }
  template <class F>
  auto safely(F f) {
    return DialHandler<H3Dialer, F>(shared_from_this(), std::move(f));
  }

  void hurry(double seconds) {
    const auto until = Clock::now() + timer_duration(seconds);
    if (!cb || (deadline && *deadline <= until)) return;
    try {
      hurry_timer.expires_at(until);  // also during an attempt, which has a timer for its first timeout
      hurry_timer.async_wait([self = shared_from_this()](const asio::error_code& ec) {
        if (ec || !self->cb) return;
        auto conn = self->dialing.lock();
        self->finish(nullptr, timed_out());
        if (conn) conn->close();
      });
      deadline = until;
    } catch (const std::bad_alloc&) {
      // It takes its own time then.
    }
  }

  static Error timed_out() {
    return Error::make(ErrorKind::timeout, "HTTP/3 connect timed out", ErrorDetail::connect_timeout);
  }

  double remaining() const {
    if (!deadline) return 0;
    return std::chrono::duration<double>(*deadline - Clock::now()).count();
  }

  void start() {
    auto self = shared_from_this();
    // Also without a deadline: lose() needs it until the lookup is over. The attempts have timers of their own.
    timer.expires_at(deadline ? *deadline : Clock::now() + timer_duration(kNoDeadline));
    timer.async_wait([self](const asio::error_code& ec) {
      if (self->lost) return self->finish(nullptr, no_memory_error());
      if (ec || !self->eps.empty()) return;  // attempts carry their own timers
      self->finish(nullptr, timed_out());
    });
    if (!origin.pin.empty()) {
      // Pinned: exactly the vetted addresses, no DNS lookup.
      for (const auto& a : origin.pin) {
        asio::error_code ec;
        auto addr = pinned_address(a, ec);
        if (ec) {
          // Posted, like the dial below: never from inside the caller's stack.
          asio::post(io.context(), [self, e = Error::make(ErrorKind::invalid,
                                                          "invalid pinned address: " + printable(a, 64))]() mutable {
            self->finish(nullptr, std::move(e));
          });
          return;
        }
        eps.emplace_back(addr, port);
      }
      timer.cancel();
      asio::post(io.context(), safely([self] { self->attempt(); }));
      return;
    }
    if (dns) {
      // The native resolver; the deadline timer above still bounds it.
      auto r = std::move(dns.resolver);
      dns_wait = r->resolve(origin.host, deadline ? remaining() : 0, copyable(safely([self](DnsAnswer a, Error e) {
                              if (!self->cb) return;
                              self->dns_wait.reset();
                              if (e) {
                                self->finish(nullptr, std::move(e));
                                return;
                              }
                              for (const auto& addr : a.addresses) self->eps.emplace_back(addr, self->port);
                              self->timer.cancel();
                              self->attempt();
                            })),
                            dns.tag);
      return;
    }
    resolver.async_resolve(
        origin.host, std::to_string(port),
        safely([self](const asio::error_code& ec, asio::ip::udp::resolver::results_type res) {
          if (!self->cb) return;
          if (ec || res.empty()) {
            self->finish(nullptr, Error::make(ErrorKind::connect, "cannot resolve " + self->origin.host + ": " +
                                                                      (ec ? ec.message() : "no addresses")));
            return;
          }
          for (const auto& r : res) self->eps.push_back(r.endpoint());
          self->timer.cancel();
          self->attempt();
        }));
  }

  void attempt() {
    if (!cb) return;
    const size_t left = eps.size() - next;
    double budget;
    if (deadline) {
      double rem = remaining();
      if (rem <= 0) {
        finish(nullptr, timed_out());
        return;
      }
      budget = left > 1 ? rem / static_cast<double>(left) : rem;
    } else {
      budget = left > 1 ? kAttemptNoDeadline : 0;  // last one: QUIC handshake timeout
    }
    auto ep = eps[next++];
    auto c = std::make_shared<h3::H3ClientConn>(io, tls, limits);
    c->bind_self(std::static_pointer_cast<void>(c));
    c->origin = origin;
    c->peer = canonical_address(ep.address());
    c->owner = owner;
    dialing = c;
    auto self = shared_from_this();
    c->connect(ep, budget, copyable(safely([self](std::shared_ptr<ClientConn> conn, Error e) {
                 bool retryable = e && (e.kind == ErrorKind::connect || e.kind == ErrorKind::timeout);
                 if (retryable && self->next < self->eps.size() && (!self->deadline || self->remaining() > 0)) {
                   // Leave the failed connection's callback stack before dialling again.
                   asio::post(self->io.context(), self->safely([self] { self->attempt(); }));
                   return;
                 }
                 self->finish(std::move(conn), std::move(e));
               })));
  }
};

}  // namespace

H3Dial connect_h3(IoThread& io, const Origin& origin, uint16_t port, std::shared_ptr<TlsContext> tls,
                  const ClientConnLimits& limits, double timeout, std::weak_ptr<ConnOwner> owner, DnsUse dns,
                  H3ConnectCb cb) {
  if (!io.in_thread()) {
    const auto told = std::make_shared<H3ConnectCb>(std::move(cb));
    io.submit([&io, origin, port, tls = std::move(tls), limits, timeout, owner = std::move(owner), dns = std::move(dns),
               told] {
      try {
        connect_h3(io, origin, port, tls, limits, timeout, owner, dns,
                   [told](std::shared_ptr<ClientConn> c, Error e) { (*told)(std::move(c), std::move(e)); });
      } catch (const std::bad_alloc&) {
        (*told)(nullptr, no_memory_error());
      }
    });
    return {};
  }
  Error bad;
  if (!tls)
    bad = Error::make(ErrorKind::invalid, "HTTP/3 needs a TLS context");
  else if (!h3::configure_quic_ctx(tls->native(), false))
    bad = Error::make(ErrorKind::tls, "cannot configure TLS context for QUIC");
  auto d = std::make_shared<H3Dialer>(io, origin, port ? port : origin.port, std::move(tls), limits, timeout,
                                      std::move(owner), std::move(dns), std::move(cb));
  std::weak_ptr<H3Dialer> weak = d;
  H3Dial dial{[weak] {
                if (auto dialer = weak.lock()) dialer->give_up();
              },
              [weak](double seconds) {
                if (auto dialer = weak.lock()) dialer->hurry(seconds);
              }};
  try {
    if (bad)
      asio::post(io.context(), [d, bad = std::move(bad)]() mutable { d->finish(nullptr, std::move(bad)); });
    else
      d->start();
  } catch (const std::bad_alloc&) {
    d->give_up();  // the caller has the exception, and `cb` is not called
    throw;
  }
  return dial;
}

}  // namespace wh
