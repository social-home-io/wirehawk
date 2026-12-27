#include "http3/quic_conn.hpp"

#include <array>

namespace wh::h3 {

namespace {
constexpr int kMaxWriteRounds = 32;  // aggregated sends per flush before yielding

// The allocator of ngtcp2 or nghttp3 (default_mem()), which sets `*failed` when it fails.
template <class Mem, const Mem* (*default_mem)()>
Mem telling_mem(bool* failed) {
  static constexpr auto seen = [](void* p, size_t n, void* told) {
    if (!p && n) *static_cast<bool*>(told) = true;
    return p;
  };
  return {failed,
          [](size_t n, void* told) { return seen(default_mem()->malloc(n, nullptr), n, told); },
          [](void* p, void*) { default_mem()->free(p, nullptr); },
          [](size_t n, size_t size, void* told) { return seen(default_mem()->calloc(n, size, nullptr), n * size, told); },
          [](void* p, size_t n, void* told) { return seen(default_mem()->realloc(p, n, nullptr), n, told); }};
}
}  // namespace

QuicConnBase::QuicConnBase(IoThread& io)
    : io_(io),
      quic_mem_(telling_mem<ngtcp2_mem, ngtcp2_mem_default>(&no_memory_)),
      h3_mem_(telling_mem<nghttp3_mem, nghttp3_mem_default>(&no_memory_)),
      timer_(io.context()) {
  ngtcp2_ccerr_default(&last_error_);
  conn_ref_.get_conn = [](ngtcp2_crypto_conn_ref* ref) -> ngtcp2_conn* {
    return static_cast<QuicConnBase*>(ref->user_data)->conn_;
  };
  conn_ref_.user_data = this;
}

QuicConnBase::~QuicConnBase() {
  if (h3_) nghttp3_conn_del(h3_);
  if (conn_) ngtcp2_conn_del(conn_);
  if (ssl_) SSL_free(ssl_);
}

void QuicConnBase::on_datagram(const RxPacket& p) {
  switch (state_) {
    case State::closed:
    case State::draining:
      return;
    case State::closing:
      // Answer with our CONNECTION_CLOSE at an exponentially decreasing rate.
      ++close_rx_count_;
      if ((close_rx_count_ & (close_rx_count_ - 1)) == 0) send_close_packet();
      return;
    default:
      break;
  }
  ngtcp2_path path{p.local.ng(), p.remote.ng(), nullptr};
  ngtcp2_pkt_info pi{};
  pi.ecn = p.ecn;
  const int rv = in_lib([&] { return ngtcp2_conn_read_pkt(conn_, &path, &pi, p.data, p.len, now_ts()); });
  if (rv != 0) handle_error(rv);
}

void QuicConnBase::handle_error(int rv) {
  if (state_ == State::closed || state_ == State::draining) return;
  switch (checked(rv)) {
    case NGTCP2_ERR_DRAINING:
      start_draining();
      return;
    case NGTCP2_ERR_CLOSING:
      return;
    case NGTCP2_ERR_DROP_CONN:
    case NGTCP2_ERR_RETRY:
      terminate(terminal_error_ ? terminal_error_ : Error::make(ErrorKind::closed, "connection dropped"));
      return;
    case NGTCP2_ERR_IDLE_CLOSE:
      terminate(terminal_error_ ? terminal_error_ : Error::make(ErrorKind::closed, "idle timeout"));
      return;
    case NGTCP2_ERR_HANDSHAKE_TIMEOUT:
      terminate(Error::make(ErrorKind::timeout, "QUIC handshake timed out", ErrorDetail::connect_timeout));
      return;
    case NGTCP2_ERR_CRYPTO:
      if (!last_error_.error_code)
        ngtcp2_ccerr_set_tls_alert(&last_error_, ngtcp2_conn_get_tls_alert2(conn_), nullptr, 0);
      break;
    default:
      if (!last_error_.error_code) ngtcp2_ccerr_set_liberr(&last_error_, rv, nullptr, 0);
      break;
  }
  if (!terminal_error_) {
    if (rv == NGTCP2_ERR_CRYPTO) {
      std::string msg = "TLS handshake failed";
      if (const std::string cert = ssl_ ? TlsContext::verify_failure(ssl_) : std::string(); !cert.empty()) {
        msg += ": " + cert;
      } else if (uint8_t alert = ngtcp2_conn_get_tls_alert2(conn_)) {
        msg += ": alert ";
        msg += SSL_alert_desc_string_long(alert);
      }
      terminal_error_ = Error::make(ErrorKind::tls, std::move(msg));
    } else {
      terminal_error_ = Error::make(ErrorKind::protocol, std::string("QUIC error: ") + ngtcp2_strerror(rv));
    }
  }
  close_connection();
}

int QuicConnBase::h3_failed(nghttp3_ssize rv) {
  ngtcp2_ccerr_set_application_error(
      &last_error_, nghttp3_err_infer_quic_app_error_code(static_cast<int>(checked(rv))), nullptr, 0);
  return NGTCP2_ERR_CALLBACK_FAILURE;
}

void QuicConnBase::close_application(uint64_t code, const char* reason) {
  ngtcp2_ccerr e;
  ngtcp2_ccerr_default(&e);
  ngtcp2_ccerr_set_application_error(&e, code, reinterpret_cast<const uint8_t*>(reason),
                                     reason ? std::strlen(reason) : 0);
  close_connection(&e);
}

void QuicConnBase::close_connection(const ngtcp2_ccerr* err) {
  if (state_ == State::closing || state_ == State::draining || state_ == State::closed) return;
  if (!conn_) {
    terminate(closing_error());
    return;
  }
  if (err) last_error_ = *err;
  if (ngtcp2_conn_in_closing_period2(conn_) || ngtcp2_conn_in_draining_period2(conn_)) {
    start_draining();
    return;
  }
  closebuf_.resize(std::max<size_t>(ngtcp2_conn_get_path_max_tx_udp_payload_size2(conn_), 1200));
  ngtcp2_path_storage ps;
  ngtcp2_path_storage_zero(&ps);
  ngtcp2_pkt_info pi{};
  auto n = ngtcp2_conn_write_connection_close(conn_, &ps.path, &pi, closebuf_.data(), closebuf_.size(),
                                              &last_error_, now_ts());
  if (n <= 0) {
    // Nothing to send (e.g. no keys yet): just go away.
    terminate(closing_error());
    return;
  }
  closebuf_.resize(static_cast<size_t>(n));
  pending_remote_.set(reinterpret_cast<const sockaddr*>(ps.path.remote.addr), ps.path.remote.addrlen);
  pending_local_.set(reinterpret_cast<const sockaddr*>(ps.path.local.addr), ps.path.local.addrlen);
  state_ = State::closing;
  blocked_ = false;
  pending_.clear();
  send_close_packet();
  arm_close_timer();
  on_closing();
}

void QuicConnBase::send_close_packet() {
  if (closebuf_.empty()) return;
  size_t sent = 0;
  (void)sock().send(&pending_local_, pending_remote_, 0, closebuf_.data(), closebuf_.size(), 0, sent);
}

void QuicConnBase::start_draining() {
  if (state_ == State::draining || state_ == State::closed) return;
  state_ = State::draining;
  peer_closed_ = conn_ && ngtcp2_conn_in_draining_period2(conn_);  // not the closing period of this side's own close
  blocked_ = false;
  pending_.clear();
  arm_close_timer();
  on_closing();
}

void QuicConnBase::arm_close_timer() {
  ngtcp2_duration pto = conn_ ? ngtcp2_conn_get_pto2(conn_) : NGTCP2_SECONDS;
  ++timer_gen_;
  armed_ = UINT64_MAX;
  timer_.expires_after(std::chrono::nanoseconds(pto * 3));
  uint64_t gen = timer_gen_;
  std::weak_ptr<void> w = weak_;
  timer_.async_wait([this, w, gen](const asio::error_code& ec) {
    if (ec) return;
    auto keep = w.lock();
    if (!keep || gen != timer_gen_) return;
    step([this] { terminate(closing_error()); });
  });
}

Error QuicConnBase::closing_error() const {
  if (terminal_error_) return terminal_error_;
  const ngtcp2_ccerr* e = &last_error_;
  if (state_ == State::draining && conn_) e = ngtcp2_conn_get_ccerr(const_cast<ngtcp2_conn*>(conn_));
  bool clean = (e->type == NGTCP2_CCERR_TYPE_TRANSPORT && e->error_code == NGTCP2_NO_ERROR) ||
               (e->type == NGTCP2_CCERR_TYPE_APPLICATION && e->error_code == NGHTTP3_H3_NO_ERROR) ||
               e->type == NGTCP2_CCERR_TYPE_IDLE_CLOSE;
  if (clean) return Error::make(ErrorKind::closed, "connection closed");
  return Error::make(ErrorKind::protocol, "connection closed: " + describe_ccerr(*e));
}

void QuicConnBase::terminate(Error err) {
  if (state_ == State::closed) return;
  state_ = State::closed;
  ++timer_gen_;
  timer_.cancel();
  blocked_ = false;
  pending_.clear();
  on_closed(err);
}

void QuicConnBase::update_timer() {
  if (!conn_ || !usable_state()) return;
  ngtcp2_tstamp exp = ngtcp2_conn_get_expiry(conn_);
  if (exp == armed_) return;
  armed_ = exp;
  ++timer_gen_;
  if (exp == UINT64_MAX) {
    timer_.cancel();
    return;
  }
  timer_.expires_at(ts_to_time(exp));
  uint64_t gen = timer_gen_;
  std::weak_ptr<void> w = weak_;
  timer_.async_wait([this, w, gen](const asio::error_code& ec) {
    if (ec) return;
    auto keep = w.lock();
    if (!keep || gen != timer_gen_) return;
    armed_ = UINT64_MAX;
    if (!usable_state()) return;
    step([this] {
      if (const int rv = in_lib([this] { return ngtcp2_conn_handle_expiry(conn_, now_ts()); }); rv != 0)
        handle_error(rv);
      else
        flush();
    });
  });
}

void QuicConnBase::consume(int64_t sid, size_t n) {
  if (!conn_ || !usable_state() || n == 0) return;
  checked(ngtcp2_conn_extend_max_stream_offset(conn_, sid, n));
  ngtcp2_conn_extend_max_offset(conn_, n);
}

void QuicConnBase::extend_connection(size_t n) {
  if (!conn_ || !usable_state() || n == 0) return;
  ngtcp2_conn_extend_max_offset(conn_, n);
}

void QuicConnBase::schedule_flush() {
  if (flush_scheduled_ || !usable_state()) return;
  flush_scheduled_ = true;
  std::weak_ptr<void> w = weak_;
  asio::post(io_.context(), [this, w] {
    auto keep = w.lock();
    if (!keep) return;
    flush_scheduled_ = false;
    step([this] { flush(); });
  });
}

void QuicConnBase::flush() {
  if (in_flush_ || !usable_state() || blocked_ || !conn_) return;
  in_flush_ = true;
  bool more = write_loop();
  in_flush_ = false;
  if (!usable_state()) return;
  if (more) schedule_flush();
  update_timer();
}

void QuicConnBase::on_writable() {
  if (!blocked_) return;
  size_t sent = 0;
  auto r = sock().send(&pending_local_, pending_remote_, pending_ecn_, pending_.data(), pending_.size(),
                       pending_gso_, sent);
  if (r == UdpSocket::SendResult::blocked) {
    pending_.erase(pending_.begin(), pending_.begin() + static_cast<ptrdiff_t>(sent));
    request_writable();
    return;
  }
  blocked_ = false;
  pending_.clear();
  flush();
}

bool QuicConnBase::write_loop() {
  static thread_local std::vector<uint8_t> buf(UdpSocket::kMaxGsoBytes + 4096);
  size_t maxpkt = ngtcp2_conn_get_max_tx_udp_payload_size2(conn_);
  size_t buflen = sock().gso_enabled() ? UdpSocket::kMaxGsoBytes : maxpkt;
  buflen = std::max(buflen, maxpkt);
  for (int round = 0; round < kMaxWriteRounds; ++round) {
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_pkt_info pi{};
    size_t gso = 0;
    const auto n = in_lib([&] {
      return ngtcp2_conn_write_aggregate_pkt(conn_, &ps.path, &pi, buf.data(), buflen, &gso,
                                             FromC<write_pkt_cb>::call, now_ts());
    });
    if (n < 0) {
      handle_error(static_cast<int>(n));
      return false;
    }
    if (n == 0) return false;
    SockAddr rem, loc;
    rem.set(reinterpret_cast<const sockaddr*>(ps.path.remote.addr), ps.path.remote.addrlen);
    loc.set(reinterpret_cast<const sockaddr*>(ps.path.local.addr), ps.path.local.addrlen);
    size_t sent = 0;
    auto r = sock().send(&loc, rem, pi.ecn, buf.data(), static_cast<size_t>(n), gso, sent);
    if (r == UdpSocket::SendResult::blocked) {
      pending_.assign(buf.data() + sent, buf.data() + n);
      pending_gso_ = gso;
      pending_ecn_ = pi.ecn;
      pending_remote_ = rem;
      pending_local_ = loc;
      blocked_ = true;
      request_writable();
      return false;
    }
    if (r == UdpSocket::SendResult::error && state_ == State::handshaking) {
      terminate(Error::make(ErrorKind::connect, "QUIC peer unreachable (ICMP error)"));
      return false;
    }
  }
  return true;
}

ngtcp2_ssize QuicConnBase::write_pkt_cb(ngtcp2_conn*, ngtcp2_path* path, ngtcp2_pkt_info* pi, uint8_t* dest,
                                        size_t destlen, ngtcp2_tstamp ts, void* ud) {
  return static_cast<QuicConnBase*>(ud)->write_pkt(path, pi, dest, destlen, ts);
}

ngtcp2_ssize QuicConnBase::write_pkt(ngtcp2_path* path, ngtcp2_pkt_info* pi, uint8_t* dest, size_t destlen,
                                     ngtcp2_tstamp ts) {
  std::array<nghttp3_vec, 16> vec;
  for (;;) {
    int64_t sid = -1;
    int fin = 0;
    nghttp3_ssize sveccnt = 0;
    if (h3_ && ngtcp2_conn_get_max_data_left2(conn_)) {
      sveccnt = nghttp3_conn_writev_stream(h3_, &sid, &fin, vec.data(), vec.size());
      if (sveccnt < 0) return h3_failed(sveccnt);
    }
    ngtcp2_ssize ndatalen = -1;
    uint32_t flags = NGTCP2_WRITE_STREAM_FLAG_MORE | NGTCP2_WRITE_STREAM_FLAG_PADDING;
    if (fin) flags |= NGTCP2_WRITE_STREAM_FLAG_FIN;
    auto nwrite = ngtcp2_conn_writev_stream(conn_, path, pi, dest, destlen, &ndatalen, flags, sid,
                                            reinterpret_cast<const ngtcp2_vec*>(vec.data()),
                                            static_cast<size_t>(sveccnt), ts);
    if (nwrite < 0) {
      switch (checked(nwrite)) {
        case NGTCP2_ERR_STREAM_DATA_BLOCKED:
          nghttp3_conn_block_stream(h3_, sid);
          continue;
        case NGTCP2_ERR_STREAM_SHUT_WR:
        case NGTCP2_ERR_STREAM_NOT_FOUND:
          nghttp3_conn_shutdown_stream_write(h3_, sid);
          continue;
        case NGTCP2_ERR_WRITE_MORE:
          if (int rv = nghttp3_conn_add_write_offset(h3_, sid, static_cast<uint64_t>(ndatalen)); rv != 0)
            return h3_failed(rv);
          if (ndatalen > 0) on_stream_written(sid);
          continue;
        default:
          ngtcp2_ccerr_set_liberr(&last_error_, static_cast<int>(nwrite), nullptr, 0);
          return NGTCP2_ERR_CALLBACK_FAILURE;
      }
    }
    if (ndatalen >= 0 && sid >= 0) {
      if (int rv = nghttp3_conn_add_write_offset(h3_, sid, static_cast<uint64_t>(ndatalen)); rv != 0)
        return h3_failed(rv);
      on_stream_written(sid);
    }
    return nwrite;
  }
}

}  // namespace wh::h3
