// wirehawk core: HTTP/3 server listener - the UDP socket, connection-id
// routing, Retry / Version Negotiation / stateless reset, and the public
// Http3Listener::create entry point. See server_internal.hpp.
#include <atomic>
#include <new>
#include <utility>

#include "http3/h3_config.hpp"
#include "http3/server_internal.hpp"

namespace wh {

namespace h3 {

namespace {
std::atomic<size_t> g_retry_threshold{128};
}
void set_retry_threshold(size_t n) noexcept { g_retry_threshold.store(n); }
size_t retry_threshold() noexcept { return g_retry_threshold.load(); }

namespace srv {

H3Listener::H3Listener(std::shared_ptr<ServerCore> c, IoThread& i, std::shared_ptr<TlsContext> t)
    : core(std::move(c)), io(i), tls(std::move(t)), sock_holder(std::make_shared<UdpSocket>(i)), sock(*sock_holder) {
  rx_.reserve(UdpSocket::kBatch);
  random_bytes(reset_secret, sizeof(reset_secret));
  random_bytes(token_secret, sizeof(token_secret));
}

Error H3Listener::bind(const std::string& addr, uint16_t port, bool reuse_port, bool v6_only) {
  asio::error_code ec;
  auto a = asio::ip::make_address(addr, ec);
  if (ec) return Error::make(ErrorKind::invalid, "invalid HTTP/3 listen address " + addr);
  Error e = sock.open_bind(asio::ip::udp::endpoint(a, port), reuse_port, v6_only);
  if (e) return e;
  port_ = sock.local_addr().port();
  return {};
}

Error H3Listener::inherit(int socket) {
  if (Error e = sock.open_inherited(socket)) return e;
  port_ = sock.local_addr().port();
  return {};
}

void H3Listener::start() {
  // Weak: see Server::start().
  io.submit([weak = std::weak_ptr<H3Listener>(shared())] {
    auto self = weak.lock();
    if (!self || self->started_ || self->stopping_) return;
    self->started_ = true;
    self->arm_read();
  });
}

void H3Listener::stop(std::shared_ptr<void> token) {
  io.try_submit([listener = shared(), token = std::move(token)]() mutable {
    auto self = std::move(listener);
    if (self->stopping_) return;
    self->stopping_ = true;
    self->stop_token_ = std::move(token);
    std::vector<std::shared_ptr<H3ServerConn>> live;
    try {
      for (auto& [p, c] : self->conns) live.push_back(c);
    } catch (const std::bad_alloc&) {  // the server's own round reaches the rest, or its deadline
    }
    for (auto& c : live) c->graceful_shutdown();
    self->maybe_close_socket();
  });
}

void H3Listener::register_cid(const std::string& key, H3ServerConn* c) {
  c->cids.push_back(key);  // first: conn_gone() undoes what is in there
  by_cid[key] = c;
}

void H3Listener::unregister_cid(const std::string& key, H3ServerConn* c) {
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

void H3Listener::handshake_done(H3ServerConn* c) {
  if (c->counted_handshake) {
    c->counted_handshake = false;
    if (handshaking) --handshaking;
  }
}

void H3Listener::conn_gone(H3ServerConn* c) {
  for (auto& k : c->cids) {
    auto it = by_cid.find(k);
    if (it != by_cid.end() && it->second == c) by_cid.erase(it);
  }
  c->cids.clear();
  handshake_done(c);
  conns.erase(c);
  maybe_close_socket();
}

void H3Listener::want_write(const std::shared_ptr<H3ServerConn>& c) {
  if (write_armed_) {
    blocked_.push_back(c);
    return;
  }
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
      if (auto c = w.lock()) c->step([&] { c->on_writable(); });
  });
  write_armed_ = true;  // only now: there was memory for it
  blocked_.push_back(c);
}

void H3Listener::send_raw(const RxPacket& p, const uint8_t* data, size_t len) {
  size_t sent = 0;
  (void)sock.send(&p.local, p.remote, 0, data, len, 0, sent);
}

void H3Listener::maybe_close_socket() {
  if (!stopping_ || !conns.empty()) return;
  if (sock.is_open()) sock.close();
  auto token = std::exchange(stop_token_, nullptr);  // released on return
}

void H3Listener::arm_read() {
  if (read_armed_ || !sock.is_open()) return;
  std::weak_ptr<H3Listener> w = shared();
  sock.wait_read(read_room_, [w](const asio::error_code& ec) {
    auto self = w.lock();
    if (!self) return;
    self->read_armed_ = false;
    if (ec) return;
    self->on_readable();
  });
  read_armed_ = true;
}

void H3Listener::on_readable() {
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
  asio::post(io.context(), read_room_.bind([w] {
    if (auto self = w.lock()) self->on_readable();
  }));
}

void H3Listener::flush_dirty() {
  flushing_.swap(dirty_);
  for (auto& c : flushing_) {
    c->in_dirty = false;
    c->step([&] { c->flush(); });
  }
  flushing_.clear();
}

void H3Listener::mark_dirty(const std::shared_ptr<H3ServerConn>& c) {
  if (c->in_dirty || c->closed()) return;
  dirty_.push_back(c);
  c->in_dirty = true;
}

// Without memory only the connection ends that needed it, see QuicConnBase::step(). What has no
// connection (yet) is dropped, as if the datagram was lost: a client sends its first one again.
void H3Listener::on_packet(const RxPacket& p) try {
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
    c->step([&] {
      c->return_stream_credit();
      c->on_datagram(p);
      mark_dirty(c);
    });
    return;
  }
  if (!(p.data[0] & 0x80)) {
    send_stateless_reset(vc, p);
    return;
  }
  accept(p);
} catch (const std::bad_alloc&) {
}

void H3Listener::accept(const RxPacket& p) {
  if (stopping_ || core->draining.load(std::memory_order_relaxed)) return;
  ngtcp2_pkt_hd hd;
  if (ngtcp2_accept(&hd, p.data, p.len) != 0) return;
  if (hd.type == NGTCP2_PKT_0RTT) return;
  if (core->connections->full()) {  // no Retry then either; a Retry itself takes no slot
    if (auto& r = core->config.refusals) r->count(RefusalReason::connections);  // the address may be forged
    send_close(hd, p, NGTCP2_CONNECTION_REFUSED);
    return;
  }
  ngtcp2_cid odcid;
  bool have_odcid = false;
  const uint8_t* token = nullptr;
  size_t tokenlen = 0;
  ngtcp2_token_type tt = NGTCP2_TOKEN_TYPE_UNKNOWN;
  if (hd.tokenlen && hd.token[0] == NGTCP2_CRYPTO_TOKEN_MAGIC_RETRY2) {
    if (ngtcp2_crypto_verify_retry_token2(&odcid, hd.token, hd.tokenlen, token_secret, sizeof(token_secret), hd.version,
                                          p.remote.sa(), p.remote.len, &hd.dcid, 10 * NGTCP2_SECONDS, now_ts()) != 0) {
      send_close(hd, p, NGTCP2_INVALID_TOKEN);
      return;
    }
    have_odcid = true;
    token = hd.token;
    tokenlen = hd.tokenlen;
    tt = NGTCP2_TOKEN_TYPE_RETRY;
  }
  const auto peer = p.remote.endpoint().address();
  // Without a token the address may be forged: such connections get at most
  // half of a client's slots, so nobody can use up the slots of another.
  ConnectionSlots slots;  // every return below gives back what it took
  if (!have_odcid && (handshaking >= retry_threshold() || !core->clients->acquire(peer, slots.client, true))) {
    send_retry(hd, p);
    return;
  }
  const bool client_limit = have_odcid && !core->clients->acquire(peer, slots.client);
  if (client_limit || !core->connections->acquire(slots.total)) {
    if (auto& r = core->config.refusals) {
      const auto reason = client_limit ? RefusalReason::client_connections : RefusalReason::connections;
      have_odcid ? r->count(reason, peer) : r->count(reason);
    }
    send_close(hd, p, NGTCP2_CONNECTION_REFUSED);
    return;
  }
  auto c = std::make_shared<H3ServerConn>(shared(), core, io);
  c->bind_self(c);
  c->step([&] {  // its end undoes what is registered by then
    if (!c->init(hd, have_odcid ? &odcid : nullptr, token, tokenlen, tt, p)) return;
    conns.emplace(c.get(), c);
    c->counted_handshake = true;
    ++handshaking;
    // Registered even if stop() just began: H3Listener::stop(), queued on this
    // thread, shuts it down like every other connection in `conns`.
    (void)core->add(c, std::move(slots), true);
    c->on_datagram(p);
    mark_dirty(c);
  });
}

void H3Listener::send_version_negotiation(const ngtcp2_version_cid& vc, const RxPacket& p) {
  if (p.len < 1200) return;  // only answer padded client Initials
  uint8_t buf[256];
  uint8_t r;
  random_bytes(&r, 1);
  uint32_t sv[] = {NGTCP2_PROTO_VER_V1};
  auto n = ngtcp2_pkt_write_version_negotiation(buf, sizeof(buf), r, vc.scid, vc.scidlen, vc.dcid, vc.dcidlen, sv, 1);
  if (n > 0) send_raw(p, buf, static_cast<size_t>(n));
}

void H3Listener::send_retry(const ngtcp2_pkt_hd& hd, const RxPacket& p) {
  ngtcp2_cid scid;
  scid.datalen = kScidLen;
  random_bytes(scid.data, scid.datalen);
  uint8_t token[NGTCP2_CRYPTO_MAX_RETRY_TOKENLEN2];
  auto tl = ngtcp2_crypto_generate_retry_token2(token, token_secret, sizeof(token_secret), hd.version, p.remote.sa(),
                                                p.remote.len, &scid, &hd.dcid, now_ts());
  if (tl < 0) return;
  uint8_t buf[1500];
  auto n = ngtcp2_crypto_write_retry(buf, sizeof(buf), hd.version, &hd.scid, &scid, &hd.dcid, token,
                                     static_cast<size_t>(tl));
  if (n > 0) send_raw(p, buf, static_cast<size_t>(n));
}

void H3Listener::send_close(const ngtcp2_pkt_hd& hd, const RxPacket& p, uint64_t code) {
  uint8_t buf[1500];
  auto n = ngtcp2_crypto_write_connection_close(buf, sizeof(buf), hd.version, &hd.scid, &hd.dcid, code, nullptr, 0);
  if (n > 0) send_raw(p, buf, static_cast<size_t>(n));
}

void H3Listener::send_stateless_reset(const ngtcp2_version_cid& vc, const RxPacket& p) {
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
  if (ngtcp2_crypto_generate_stateless_reset_token(tok.data, reset_secret, sizeof(reset_secret), &cid) != 0) return;
  size_t randlen = std::min<size_t>(p.len - 1 - NGTCP2_STATELESS_RESET_TOKENLEN - 1, 1200);
  uint8_t rnd[1200];
  random_bytes(rnd, randlen);
  uint8_t buf[1300];
  auto n = ngtcp2_pkt_write_stateless_reset2(buf, sizeof(buf), &tok, rnd, randlen);
  if (n > 0) send_raw(p, buf, static_cast<size_t>(n));
}
}  // namespace srv
}  // namespace h3

// ================================================== public entry point
Error Http3Listener::prepare_tls(const std::shared_ptr<TlsContext>& tls) {
  if (!tls) return Error::make(ErrorKind::invalid, "HTTP/3 needs a TLS context");
  if (!h3::configure_quic_ctx(tls->native(), true))
    return Error::make(ErrorKind::tls, "cannot configure TLS context for QUIC");
  return {};
}

Error Http3Listener::create(std::shared_ptr<ServerCore> core, IoThread& io, const std::string& addr, uint16_t port,
                            std::shared_ptr<TlsContext> tls, bool reuse_port, bool v6_only, int socket,
                            std::shared_ptr<Http3Listener>& out) {
  if (!core) return Error::make(ErrorKind::invalid, "HTTP/3 listener without server core");
  if (!core->config.http3.enabled)
    return Error::make(ErrorKind::invalid, "HTTP/3 is disabled (http3.enabled is false)");
  if (Error e = prepare_tls(tls)) return e;
  auto l = std::make_shared<h3::srv::H3Listener>(std::move(core), io, std::move(tls));
  if (Error e = socket < 0 ? l->bind(addr, port, reuse_port, v6_only) : l->inherit(socket)) return e;
  out = l;
  return {};
}

}  // namespace wh
