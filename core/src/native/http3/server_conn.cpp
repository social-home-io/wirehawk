// wirehawk core: one HTTP/3 server connection - QUIC/HTTP/3 setup, the
// ngtcp2/nghttp3 callbacks, the request side, stream timers and shutdown.
// The response side is in server_exchange.cpp. See server_internal.hpp.
#include <climits>

#include "base/unwind.hpp"
#include "http3/server_internal.hpp"

namespace wh::h3::srv {

// ======================================================== H3ServerConn impl
H3ServerConn::H3ServerConn(std::shared_ptr<H3Listener> l, std::shared_ptr<ServerCore> core, IoThread& iot)
    : QuicConnBase(iot),
      listener_(l),
      sock_(l->sock_holder),
      core_(std::move(core)),
      cfg_(core_->config),
      goaway_timer_(iot.context()),
      stream_timer_(iot.context()),
      idle_(iot) {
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
  later([this] { terminate(closing_error()); });
}

void H3ServerConn::give_up() {
  auto self = shared_from_this();
  try {
    if (usable_state()) close_application(NGHTTP3_H3_INTERNAL_ERROR, "");
  }
  WH_RETHROW_FORCED_UNWIND
  catch (...) {  // the peer finds out by its idle timeout, or by a reset when it sends again
  }
  // No closing period: its streams would wait for the end of it.
  end_untold();
}

// The end without memory to tell anybody of it: the listener and the books wait for nothing of
// this connection any more. What on_closed() does last, if it did not get there.
void H3ServerConn::end_untold() {
  auto self = shared_from_this();
  try {
    terminate({});
  }
  WH_RETHROW_FORCED_UNWIND
  catch (...) {
  }
  if (auto l = listener_.lock()) l->conn_gone(this);
  remove_from_core();
}

bool H3ServerConn::init(const ngtcp2_pkt_hd& hd, const ngtcp2_cid* odcid, const uint8_t* token, size_t tokenlen,
                        ngtcp2_token_type token_type, const RxPacket& p) {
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
    cb.handshake_completed = FromC<cb_handshake_completed>::call;
    cb.encrypt = ngtcp2_crypto_encrypt_cb;
    cb.decrypt = ngtcp2_crypto_decrypt_cb;
    cb.hp_mask = ngtcp2_crypto_hp_mask_cb;
    cb.recv_stream_data = FromC<cb_recv_stream_data>::call;
    cb.acked_stream_data_offset = FromC<cb_acked_stream_data_offset>::call;
    cb.rand = ngtcp2_rand_cb;
    cb.remove_connection_id = FromC<cb_remove_connection_id>::call;
    cb.update_key = ngtcp2_crypto_update_key_cb;
    cb.stream_reset = FromC<cb_stream_reset>::call;
    cb.extend_max_remote_streams_bidi = FromC<cb_extend_max_remote_streams_bidi>::call;
    cb.extend_max_stream_data = FromC<cb_extend_max_stream_data>::call;
    cb.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    cb.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    cb.stream_stop_sending = FromC<cb_stream_stop_sending>::call;
    cb.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
    cb.recv_tx_key = FromC<cb_recv_tx_key>::call;
    cb.get_new_connection_id2 = FromC<cb_get_new_connection_id>::call;
    cb.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;
    cb.stream_close2 = FromC<cb_stream_close>::call;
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
  if (ngtcp2_conn_server_new(&conn_, &hd.scid, &scid, &path, hd.version, &callbacks, &settings, &params, &quic_mem_,
                             static_cast<QuicConnBase*>(this)) != 0)
    return false;
  tls_ = listener->tls.get();
  ssl_ = SSL_new(tls_->native());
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
    cb.acked_stream_data = FromC<h3_acked_stream_data>::call;
    cb.recv_data = FromC<h3_recv_data>::call;
    cb.deferred_consume = FromC<h3_deferred_consume>::call;
    cb.begin_headers = FromC<h3_begin_headers>::call;
    cb.recv_header = FromC<h3_recv_header>::call;
    cb.end_headers = FromC<h3_end_headers>::call;
    cb.stop_sending = FromC<h3_stop_sending>::call;
    cb.end_stream = FromC<h3_end_stream>::call;
    cb.reset_stream = FromC<h3_reset_stream>::call;
    cb.rand = nghttp3_rand_cb;
    return cb;
  }();
  nghttp3_settings settings;
  nghttp3_settings_default(&settings);
  settings.max_field_section_size = FieldSection::limit(cfg_.limits) + 1024;
  settings.qpack_max_dtable_capacity = 4096;
  settings.qpack_encoder_max_dtable_capacity = 4096;
  settings.qpack_blocked_streams = 100;
  settings.enable_connect_protocol = cfg_.http3.enable_connect_protocol ? 1 : 0;
  if (nghttp3_conn_server_new(&h3_, &callbacks, &settings, &h3_mem_, static_cast<QuicConnBase*>(this)) != 0)
    return false;
  auto* params = ngtcp2_conn_get_local_transport_params2(conn_);
  nghttp3_conn_set_max_client_streams_bidi(h3_, params->initial_max_streams_bidi);
  int64_t ctrl, enc, dec;
  if (ngtcp2_conn_open_uni_stream(conn_, &ctrl, nullptr) != 0 || nghttp3_conn_bind_control_stream(h3_, ctrl) != 0)
    return false;
  if (ngtcp2_conn_open_uni_stream(conn_, &enc, nullptr) != 0 ||
      ngtcp2_conn_open_uni_stream(conn_, &dec, nullptr) != 0 || nghttp3_conn_bind_qpack_streams(h3_, enc, dec) != 0)
    return false;
  return true;
}

// ---- ngtcp2 callbacks
int H3ServerConn::cb_handshake_completed(ngtcp2_conn*, void* ud) {
  auto* c = S(ud);
  c->state_ = State::active;
  c->tls_info_ = std::make_shared<TlsInfo>(TlsContext::info(c->ssl_));
  if (auto l = c->listener_.lock()) l->handshake_done(c);
  if (c->streams_.empty()) c->arm_idle();
  return 0;
}

int H3ServerConn::cb_recv_tx_key(ngtcp2_conn*, ngtcp2_encryption_level level, void* ud) {
  if (level != NGTCP2_ENCRYPTION_LEVEL_1RTT) return 0;
  return S(ud)->setup_h3() ? 0 : NGTCP2_ERR_CALLBACK_FAILURE;
}

int H3ServerConn::cb_recv_stream_data(ngtcp2_conn* conn, uint32_t flags, int64_t sid, uint64_t, const uint8_t* data,
                                      size_t len, void* ud, void*) {
  auto* c = S(ud);
  if (!c->setup_h3()) return NGTCP2_ERR_CALLBACK_FAILURE;
  // A request stream counts from its first byte, not from its HEADERS
  // frame: a peer sending only part of a frame is still bounded by the
  // request_header timeout and keeps the connection from going idle.
  if (ngtcp2_is_bidi_stream(sid) && !ngtcp2_conn_is_local_stream2(conn, sid)) c->open_request_stream(sid);
  auto n = nghttp3_conn_read_stream2(c->h3_, sid, data, len, (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0,
                                     ngtcp2_conn_get_timestamp(conn));
  if (n < 0) {
    if (n != NGHTTP3_ERR_NOMEM && n != NGHTTP3_ERR_CALLBACK_FAILURE) c->refused(RefusalReason::malformed);
    return c->h3_failed(n);
  }
  c->consume(sid, static_cast<size_t>(n));
  return 0;
}

int H3ServerConn::cb_acked_stream_data_offset(ngtcp2_conn*, int64_t sid, uint64_t, uint64_t datalen, void* ud, void*) {
  auto* c = S(ud);
  if (!c->h3_) return 0;
  if (checked(nghttp3_conn_add_ack_offset(c->h3_, sid, datalen)) != 0) return NGTCP2_ERR_CALLBACK_FAILURE;
  return 0;
}

int H3ServerConn::cb_stream_close(ngtcp2_conn*, uint32_t flags, int64_t sid, uint64_t rx, uint64_t tx, void* ud,
                                  void*) {
  auto* c = S(ud);
  if (c->h3_) {
    int rv = nghttp3_conn_close_stream2(c->h3_, flags, sid, rx, tx);
    if (rv != 0 && rv != NGHTTP3_ERR_STREAM_NOT_FOUND) return c->h3_failed(rv);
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
    c->on_stream_closed(sid,
                        (flags & NGTCP2_STREAM_CLOSE2_FLAG_TX_APP_ERROR_CODE_SET) != 0 && tx != NGHTTP3_H3_NO_ERROR);
  return 0;
}

int H3ServerConn::cb_stream_reset(ngtcp2_conn*, int64_t sid, uint64_t, uint64_t, void* ud, void*) {
  auto* c = S(ud);
  auto it = c->streams_.find(sid);
  // A reset answering our own STOP_SENDING is not the peer's doing.
  bool solicited = it != c->streams_.end() && it->second->stop_reading_sent;
  if (!solicited && !c->on_peer_reset()) return NGTCP2_ERR_CALLBACK_FAILURE;
  if (c->h3_ && checked(nghttp3_conn_shutdown_stream_read(c->h3_, sid)) != 0) return NGTCP2_ERR_CALLBACK_FAILURE;
  if (it != c->streams_.end()) {
    auto ex = it->second;
    if (!ex->body_finished()) {
      ex->body_fail(Error::make(ErrorKind::closed, "client reset the request stream"));
      c->post_pump(ex);
    }
    c->release_body_credit(ex.get());
  }
  return 0;
}

int H3ServerConn::cb_stream_stop_sending(ngtcp2_conn*, int64_t sid, uint64_t, void* ud, void*) {
  auto* c = S(ud);
  if (!c->on_peer_reset()) return NGTCP2_ERR_CALLBACK_FAILURE;
  if (c->h3_ && checked(nghttp3_conn_shutdown_stream_read(c->h3_, sid)) != 0) return NGTCP2_ERR_CALLBACK_FAILURE;
  return 0;
}

int H3ServerConn::cb_extend_max_remote_streams_bidi(ngtcp2_conn*, uint64_t max_streams, void* ud) {
  auto* c = S(ud);
  if (c->h3_) nghttp3_conn_set_max_client_streams_bidi(c->h3_, max_streams);
  return 0;
}

int H3ServerConn::cb_extend_max_stream_data(ngtcp2_conn*, int64_t sid, uint64_t, void* ud, void*) {
  auto* c = S(ud);
  if (c->h3_ && checked(nghttp3_conn_unblock_stream(c->h3_, sid)) != 0) return NGTCP2_ERR_CALLBACK_FAILURE;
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
    if (ngtcp2_crypto_generate_stateless_reset_token(token->data, l->reset_secret, sizeof(l->reset_secret), cid) != 0)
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
int H3ServerConn::h3_recv_data(nghttp3_conn*, int64_t sid, const uint8_t* data, size_t len, void* ud, void* sud) {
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
  H3Exchange* ex = c->open_request_stream(sid);
  if (ex && !ex->aborted) nghttp3_conn_set_stream_user_data(c->h3_, sid, ex);
  return 0;
}

// The exchange of a peer-opened request stream, created on its first byte.
H3Exchange* H3ServerConn::open_request_stream(int64_t sid) {
  if (auto it = streams_.find(sid); it != streams_.end()) return it->second.get();
  auto ex = std::make_shared<H3Exchange>(io_, shared_from_this(), sid);
  ex->peer.address = remote_.ip();
  ex->peer.port = remote_.port();
  // Only Linux tells where a datagram arrived on a socket for all interfaces.
  if (std::string local = local_.ip(); local != "0.0.0.0" && local != "::") {
    ex->peer.local_address = std::move(local);
    ex->peer.local_port = local_.port();
  }
  ex->peer.tls = tls_info_;
  ex->head.scheme = "https";
  ex->head.version_major = 3;
  ex->head.version_minor = 0;
  ex->set_body_timeout(cfg_.timeouts.body_read);
  ex->init_body_total(cfg_.timeouts.body_total,
                      static_cast<size_t>(std::min<uint64_t>({cfg_.limits.body_high_water, cfg_.http3.initial_max_data,
                                                              cfg_.http3.initial_max_stream_data})));
  ex->set_write_timeout(cfg_.timeouts.write);
  ex->init_body_limit(cfg_.limits.max_body_size);
  streams_.emplace(sid, ex);
  idle_.clear();
  arm_stream_timer();
  return ex.get();
}

// A stream the application never saw that was aborted (e.g. its header
// section timed out) waits only for the peer to acknowledge the reset; a
// peer that never does must not keep the connection from going idle.
bool H3ServerConn::has_live_streams() const {
  for (auto& [sid, ex] : streams_)
    if (ex->dispatched || !ex->aborted) return true;
  return false;
}

int H3ServerConn::h3_recv_header(nghttp3_conn*, int64_t, int32_t, nghttp3_rcbuf* name, nghttp3_rcbuf* value, uint8_t,
                                 void* ud, void* sud) {
  if (sud) S(ud)->on_req_header(static_cast<H3Exchange*>(sud), rcbuf_view(name), rcbuf_view(value));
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
  if (checked(ngtcp2_conn_shutdown_stream_read(c->conn_, 0, sid, code)) != 0) return NGHTTP3_ERR_CALLBACK_FAILURE;
  return 0;
}

int H3ServerConn::h3_reset_stream(nghttp3_conn*, int64_t sid, uint64_t code, void* ud, void* sud) {
  auto* c = S(ud);
  // nghttp3 stops decoding a field section past max_field_section_size. Trailers are no head.
  auto* ex = static_cast<H3Exchange*>(sud);
  if (code == NGHTTP3_H3_EXCESSIVE_LOAD && ex && !ex->headers_done && !ex->aborted)
    c->refused(RefusalReason::head_too_large);
  if (checked(ngtcp2_conn_shutdown_stream_write(c->conn_, 0, sid, code)) != 0) return NGHTTP3_ERR_CALLBACK_FAILURE;
  return 0;
}

// ---- request side
void H3ServerConn::on_req_header(H3Exchange* ex, std::string_view name, std::string_view value) {
  ex->last_in = Clock::now();
  if (ex->aborted) return;
  if (!ex->fields.add(ex->head, cfg_.limits, name, value)) {
    // Far past the limit: stop decoding this field section altogether.
    ex->aborted = true;
    if (!ex->headers_done) refused(RefusalReason::head_too_large);
    later([this, sid = ex->sid] {
      auto it = streams_.find(sid);
      if (it != streams_.end()) ex_abort(it->second.get(), NGHTTP3_H3_EXCESSIVE_LOAD);
    });
  }
}

void H3ServerConn::on_req_headers_end(H3Exchange* ex, bool fin) {
  auto it = streams_.find(ex->sid);
  if (it == streams_.end()) return;
  auto sp = it->second;
  auto& h = ex->head;
  if (fin) ex->req_fin = true;
  ex->headers_done = true;
  ex->begin_at = Clock::now();  // from here on: of the body
  if (ex->aborted) return;
  ex->reject = ex->fields.finish(h, /*tls=*/true, cfg_.allowed_hosts);  // QUIC is always TLS
  if (ex->reject) {
    int status = ex->reject.status;
    refused(refusal_of_status(status));
    std::string why = ex->reject.reason;
    later([this, sp, status, why] { send_error_response(sp, status, why); });
    return;
  }
  ex->tunnel = h.method == "CONNECT";  // extended CONNECT (plain CONNECT was rejected)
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
  later([this, ex] {
    if (ex->closed && !ex->body_complete) return;  // reset before the app saw it
    if (core_->handler) core_->handler(ex);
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
  if (ex->body_refused) {
    extend_connection(len);
    return;
  }
  if (!ex->dispatched || ex->body_finished()) {
    consume(ex->sid, len);  // discarded
    return;
  }
  // The cap applies once the application committed it (first read); until
  // then, flow control bounds what is buffered.
  uint64_t max_body = ex->body_limit_committed() ? ex->body_limit() : 0;
  if (!ex->tunnel && max_body && ex->received > max_body) {
    ex->body_fail(Error::make(ErrorKind::too_large, "request body too large"));
    ex->uncredited += len;
    if (!ex->resp_started) ex->body_refused = true;
    release_body_credit(ex);
    auto it = streams_.find(ex->sid);
    if (it != streams_.end()) {
      auto sp = it->second;
      later([this, sp] {
        ex_body_rejected(sp.get());
        sp->pump();
      });
    }
    return;
  }
  ex->body_append(reinterpret_cast<const char*>(data), len);  // coalesced into chunks
  ex->uncredited += len;
  if (ex->body_waiting()) {
    auto it = streams_.find(ex->sid);
    if (it != streams_.end()) post_pump(it->second);
  }
}

// Deliver body state to the application outside the nghttp3 callback;
// coalesced while one delivery is pending.
void H3ServerConn::post_pump(const std::shared_ptr<H3Exchange>& ex) {
  if (ex->pump_posted) return;
  ex->pump_posted = true;
  later([ex] {
    ex->pump_posted = false;
    ex->pump();
  });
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
  if (!ex->body_finished()) {
    ex->body_end();
    if (ex->body_waiting()) post_pump(sp);
  }
}

void H3ServerConn::ex_body_consumed(H3Exchange* ex, size_t n) {
  // Bytes whose credit was already released (release_body_credit) owe nothing.
  ex->credit_owed = std::min(ex->credit_owed + n, ex->uncredited);
  if (ex->body_queued() < cfg_.limits.body_high_water && ex->credit_owed && !ex->closed) {
    consume(ex->sid, ex->credit_owed);
    ex->uncredited -= ex->credit_owed;
    ex->credit_owed = 0;
    schedule_flush();
  }
}

void H3ServerConn::release_body_credit(H3Exchange* ex) {
  size_t n = ex->uncredited;
  ex->uncredited = ex->credit_owed = 0;
  if (n == 0 || !conn_ || !usable_state()) return;
  if (ex->closed || ex->body_refused)  // the stream is gone or gets no more credit
    extend_connection(n);
  else
    consume(ex->sid, n);
  schedule_flush();
}

void H3ServerConn::stop_reading(H3Exchange* ex) {
  if (ex->closed || ex->stop_reading_sent || !conn_ || !usable_state()) return;
  release_body_credit(ex);  // the rest of the body is not wanted
  if (ex->req_fin) return;
  ex->stop_reading_sent = true;
  checked(ngtcp2_conn_shutdown_stream_read(conn_, 0, ex->sid, NGHTTP3_H3_NO_ERROR));
  schedule_flush();
}

void H3ServerConn::on_stream_closed(int64_t sid, bool tx_error) {
  auto it = streams_.find(sid);
  if (it == streams_.end()) {
    // Not a request we track (e.g. rejected by nghttp3): it may still have
    // been what kept nghttp3 from being drained after the final GOAWAY.
    if (shutdown_sent_) later([this] { check_drained(); });
    return;
  }
  auto ex = it->second;
  const bool clean = !tx_error && ex->fin_read;
  // First: until this is certain the stream stays among those that the end of the connection tells.
  later([this, ex, clean, err = clean ? Error{} : closed_error("stream closed before the response completed")] {
    finalize_stream(ex, clean, err);
    check_drained();
  });
  streams_.erase(it);
  ex->closed = true;
  if (!ex->aborted) ex->lost_to(Loss::client);  // not this side's doing: the client reset or stopped the stream
  release_body_credit(ex.get());                // unread request bytes must not keep connection credit
  if (!has_live_streams()) arm_idle();
}

void H3ServerConn::finalize_stream(const std::shared_ptr<H3Exchange>& ex, bool clean, const Error& err) {
  ex->closed = true;
  try {
    tell_stream(*ex, clean, err);
  } catch (const std::bad_alloc&) {
    ex->conn.reset();
    ex->abandon();
    // The callbacks that are left tell by their end (Told).
    while (!ex->inflight.empty()) {
      const auto done = std::move(ex->inflight.front().done);
      ex->inflight.pop_front();
    }
    while (!ex->outq.empty()) {
      const auto done = std::move(ex->outq.front().done);
      ex->outq.pop_front();
    }
    const auto done = std::exchange(ex->final_done, nullptr);
  }
}

void H3ServerConn::tell_stream(H3Exchange& stream, bool clean, const Error& err) {
  auto* const ex = &stream;
  if (!clean) ex->close_err = err ? err.copy() : closed_error();
  std::vector<Exchange::DoneCb> ok, failed;
  for (auto& f : ex->inflight)
    if (f.done) (clean ? ok : failed).push_back(std::move(f.done));
  ex->inflight.clear();
  for (auto& o : ex->outq)
    if (o.done) failed.push_back(std::move(o.done));
  ex->outq.clear();
  if (ex->final_done) (clean ? ok : failed).push_back(std::move(ex->final_done));
  ex->final_done = nullptr;
  ex->release_body(closed_error("request stream closed"));
  ex->conn.reset();
  for (auto& d : ok) d({});
  for (auto& d : failed) d(err ? err.copy() : closed_error());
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
    refused(RefusalReason::too_many_resets);
    ngtcp2_ccerr_set_application_error(&last_error_, NGHTTP3_H3_EXCESSIVE_LOAD, nullptr, 0);
    return false;
  }
  return true;
}

void H3ServerConn::return_stream_credit() {
  if (released_streams->load(std::memory_order_relaxed) == 0 || !conn_ || !usable_state()) return;
  ngtcp2_conn_extend_max_streams_bidi(conn_, released_streams->exchange(0, std::memory_order_relaxed));
  schedule_flush();
}

void H3ServerConn::arm_stream_timer() {
  if (stream_timer_armed_ || streams_.empty()) return;
  stream_timer_.expires_after(std::chrono::seconds(1));
  std::weak_ptr<H3ServerConn> w = shared_from_this();
  stream_timer_.async_wait([w](const asio::error_code& ec) {
    if (ec) return;
    if (auto c = w.lock()) c->step([&] { c->on_stream_timer(); });
  });
  stream_timer_armed_ = true;
}

void H3ServerConn::on_stream_timer() {
  stream_timer_armed_ = false;
  if (!usable_state()) return;
  const auto& to = cfg_.timeouts;
  auto now = Clock::now();
  auto since = [now](Clock::time_point t) { return std::chrono::duration<double>(now - t).count(); };
  std::vector<std::pair<std::shared_ptr<H3Exchange>, const char*>> expired;
  bool sending = false;
  for (auto& [sid, ex] : streams_) {
    if (ex->aborted || ex->closed) continue;
    const bool unsent = ex->resp_started && (ex->unacked > 0 || !ex->outq.empty());
    sending |= unsent;
    if (!ex->headers_done) {
      if (to.request_header > 0 && since(ex->begin_at) > to.request_header) {
        refused(RefusalReason::slow_head);
        expired.emplace_back(ex, "request header timeout");
      }
    } else if (ex->inline_body && !ex->dispatched && !ex->req_fin &&
               ((to.body_read > 0 && since(ex->last_in) > to.body_read) ||
                (to.body_total > 0 && since(ex->begin_at) > to.body_total))) {
      expired.emplace_back(ex, "request body read timeout");  // inline body stopped arriving, or took too long
    } else if (unsent && ex->write_timeout() > 0 && since(ex->last_out) > ex->write_timeout()) {
      ex->lost_to(Loss::write_timeout);
      expired.emplace_back(ex, "response write timeout");  // peer stopped reading / acking
    }
  }
  for (auto& [ex, why] : expired) stream_timeout(ex, why);
  if (!expired.empty()) flush();
  keep_alive(sending);
  arm_stream_timer();
}

// A client that takes no more of a response (a paused video) may send nothing
// either: without PINGs the QUIC idle timeout would end the connection before
// the response's write timeout. A client that is gone doesn't answer them.
void H3ServerConn::keep_alive(bool on) {
  if (on == keep_alive_ || !conn_ || !usable_state()) return;
  keep_alive_ = on;
  ngtcp2_duration idle = seconds_to_duration(cfg_.http3.idle_timeout);
  const auto* peer = ngtcp2_conn_get_remote_transport_params2(conn_);
  if (peer && peer->max_idle_timeout && (!idle || peer->max_idle_timeout < idle)) idle = peer->max_idle_timeout;
  ngtcp2_conn_set_keep_alive_timeout(conn_, on && idle ? idle / 2 : UINT64_MAX);
  update_timer();
}

void H3ServerConn::arm_idle() {
  if (!idle_bound_) {
    idle_bound_ = true;
    std::weak_ptr<H3ServerConn> w = weak_from_this();
    idle_.on_expire([w] {
      if (auto c = w.lock()) c->step([&] { c->on_idle(); });
    });
  }
  idle_.expire_after(cfg_.timeouts.keepalive);  // <= 0: disabled
}

void H3ServerConn::on_idle() {
  // Like an idle HTTP/1.1 or HTTP/2 connection: GOAWAY, then close.
  if (has_live_streams() || !usable_state() || shutting_down_) return;
  graceful_shutdown();
}

// The stream closes only once the peer acknowledged the reset, which a peer
// that is gone never does: the handler does not wait for that.
void H3ServerConn::stream_timeout(const std::shared_ptr<H3Exchange>& ex, const char* why) {
  ex->body_fail(Error::make(ErrorKind::timeout, why));
  ex_abort(ex.get(), NGHTTP3_H3_REQUEST_CANCELLED);
  // Told first, as on HTTP/1.1 and HTTP/2: who gets the error of a write knows that the client is lost,
  // and hears nothing more about it when the stream closes.
  if (ex->loss_known() && ex->peer_watched())
    later([ex] {
      if (ex->peer_watched()) ex->peer_lost();
    });
  fail_writes(ex.get(), closed_error(why));
  if (ex->body_waiting()) post_pump(ex);
}

// Fail the pending writes and finish, once: nothing is left for on_acked() or
// finalize_stream() to report. Only the callbacks go. nghttp3 and ngtcp2 refer
// to the payloads until the stream closes (finalize_stream() drops them).
void H3ServerConn::fail_writes(H3Exchange* ex, const Error& err) {
  ex->close_err = err;
  auto fail = [this, &err](Exchange::DoneCb& done) {
    if (done) later([d = std::exchange(done, {}), err] { d(err); });
  };
  for (auto& f : ex->inflight) fail(f.done);
  for (auto& o : ex->outq) fail(o.done);
  fail(ex->final_done);
}

void H3ServerConn::remove_from_core() {
  if (removed_) return;
  removed_ = true;
  core_->remove(id);
}

void H3ServerConn::graceful_shutdown() {
  step([this] { wind_down(); });
}

void H3ServerConn::wind_down() {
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
  checked(nghttp3_conn_submit_shutdown_notice(h3_));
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
    c->step([&] {
      checked(nghttp3_conn_shutdown(c->h3_));
      c->shutdown_sent_ = true;
      c->flush();
      c->check_drained();
      if (c->usable_state()) c->arm_drain_deadline();
    });
  });
}

// After the final GOAWAY nghttp3 reports the connection drained once every
// stream closed; a peer that never acknowledges a reset (or holds a stream
// we do not track) would keep the connection forever. Live streams keep it
// open: each is bounded by its own timeouts (request_header, body_read,
// write) or is being served by the application. Otherwise it is closed
// timeouts.request_header after the GOAWAY.
void H3ServerConn::arm_drain_deadline() {
  double secs = cfg_.timeouts.request_header > 0 ? cfg_.timeouts.request_header : 30.0;
  goaway_timer_.expires_after(timer_duration(secs));
  std::weak_ptr<H3ServerConn> w = shared_from_this();
  goaway_timer_.async_wait([w](const asio::error_code& ec) {
    if (ec) return;
    auto c = w.lock();
    if (!c || !c->usable_state() || !c->h3_) return;
    c->step([&] {
      if (c->has_live_streams()) {
        c->arm_drain_deadline();
        return;
      }
      c->close_application(NGHTTP3_H3_NO_ERROR, "");
      c->remove_from_core();
    });
  });
}

void H3ServerConn::force_close() {
  auto self = shared_from_this();
  if (closed()) {
    // Also from the listener: on_closed() may not have got there (a callback that threw).
    if (auto l = listener_.lock()) l->conn_gone(this);
    remove_from_core();
    return;
  }
  try {
    for (auto& [sid, ex] : streams_) ex->lost_to(Loss::stopped);
    if (usable_state()) close_application(NGHTTP3_H3_NO_ERROR, "server shutting down");
    remove_from_core();
    // A loop that runs sees the close to its end. One that has stopped (Engine::stop()) never
    // would: the connection would keep its requests, and they the connection, for ever.
    if (!io_.stopped()) return;
  }
  WH_RETHROW_FORCED_UNWIND
  catch (...) {  // no memory to tell the peer or the requests: it ends here all the same
  }
  end_untold();
}

void H3ServerConn::on_closed(const Error& err) {
  auto self = shared_from_this();
  goaway_timer_.cancel();
  stream_timer_.cancel();
  stream_timer_armed_ = false;
  idle_.cancel();
  auto streams = std::move(streams_);
  streams_.clear();
  for (auto& [sid, ex] : streams) {
    if (peer_closed()) ex->lost_to(Loss::client);
    finalize_stream(ex, false, err);
  }
  if (auto l = listener_.lock()) l->conn_gone(this);
  remove_from_core();
}

}  // namespace wh::h3::srv
