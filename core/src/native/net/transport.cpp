#include "net/transport.hpp"

#include <sys/ioctl.h>
#include <sys/socket.h>
#if defined(__linux__)
#include <linux/sockios.h>
#endif

#include <algorithm>

namespace wh {

size_t Transport::unacked() {
  const int fd = socket().native_handle();
  int n = 0;
#if defined(__linux__)
  if (::ioctl(fd, SIOCOUTQ, &n) != 0) return 0;
#elif defined(__APPLE__)
  socklen_t len = sizeof(n);
  if (::getsockopt(fd, SOL_SOCKET, SO_NWRITE, &n, &len) != 0) return 0;
#else
  (void)fd;
#endif
  return n > 0 ? static_cast<size_t>(n) : 0;
}

uint64_t Transport::taken() {
  const uint64_t sent = written(), queued = unacked();
  return sent > queued ? sent - queued : 0;
}

namespace {
constexpr double kShortest = 0.01;  // seconds between two looks
}

void TakenWatch::start(double timeout) {
  if (!(timeout > 0)) return;
  const double interval = std::max(timeout / 4, kShortest);
  if (on_ && interval_ <= interval) return;
  if (on_)
    look();  // what the peer took so far is no progress for whoever waits from now on
  else
    seen_ = std::max(seen_, t_.taken());
  on_ = true;
  interval_ = interval;
  tick_.expire_after(interval);
}

void TakenWatch::look() {
  const uint64_t before = seen_;
  seen_ = std::max(seen_, t_.taken());
  const double timeout = seen_ < t_.written() ? awaited_(seen_) : 0;
  on_ = timeout > 0;
  if (on_) {
    interval_ = std::max(timeout / 4, kShortest);
    tick_.expire_after(interval_);
  } else {
    tick_.clear();
  }
  if (seen_ != before) moved_(before);
}

std::string Transport::remote_address() {
  if (unix_) return kUnixPeerAddress;
  if (peer_) return peer_->address().to_string();
  asio::error_code ec;
  auto ep = socket().remote_endpoint(ec);
  return ec ? std::string() : ep.address().to_string();
}

uint16_t Transport::remote_port() {
  if (unix_) return 0;
  if (peer_) return peer_->port();
  asio::error_code ec;
  auto ep = socket().remote_endpoint(ec);
  return ec ? 0 : ep.port();
}

std::string Transport::local_address() {
  if (unix_ || listener_) return {};  // a Unix domain socket or an adopted one: not an address of this host
  asio::error_code ec;
  auto ep = socket().local_endpoint(ec);
  return ec ? std::string() : ep.address().to_string();
}

namespace {
SSL_CTX* up_ref(SSL_CTX* c) {
  SSL_CTX_up_ref(c);
  return c;
}
}  // namespace

TlsTransport::TlsTransport(IoThread& io, tcp::socket s, std::shared_ptr<TlsContext> ctx,
                           std::optional<tcp::endpoint> peer)
    : Transport(io, std::move(peer)),
      ctx_(std::move(ctx)),
      asio_ctx_(up_ref(ctx_->native())),
      stream_(std::move(s), asio_ctx_) {}

void TlsTransport::handshake(asio::ssl::stream_base::handshake_type type,
                             std::function<void(const asio::error_code&)> cb) {
  stream_.async_handshake(type, std::move(cb));
}

void TlsTransport::shutdown(std::function<void()> done) {
  auto self = std::static_pointer_cast<TlsTransport>(shared_from_this());
  auto timer = std::make_shared<asio::steady_timer>(io_.context());
  timer->expires_after(std::chrono::seconds(2));
  timer->async_wait([self](const asio::error_code& ec) {
    if (!ec) self->close();
  });
  stream_.async_shutdown([self, timer, done = std::move(done)](const asio::error_code&) {
    timer->cancel();
    self->close();
    if (done) done();
  });
}

void TlsTransport::send_close_notify(std::function<void()> done) {
  // Behave as if the peer's close_notify had arrived: SSL_shutdown() then
  // only writes ours and reports completion, so the shutdown operation ends
  // once it is written instead of reading (and waiting) for the peer's.
  SSL* s = stream_.native_handle();
  SSL_set_shutdown(s, SSL_get_shutdown(s) | SSL_RECEIVED_SHUTDOWN);
  auto self = std::static_pointer_cast<TlsTransport>(shared_from_this());
  stream_.async_shutdown([self, done = std::move(done)](const asio::error_code&) { done(); });
}

}  // namespace wh
