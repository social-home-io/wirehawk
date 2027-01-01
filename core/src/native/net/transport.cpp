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
  if (is_unix()) return kUnixPeerAddress;
  if (peer_) return peer_->address().to_string();
  asio::error_code ec;
  auto ep = socket().remote_endpoint(ec);
  return ec ? std::string() : ep.address().to_string();
}

uint16_t Transport::remote_port() {
  if (is_unix()) return 0;
  if (peer_) return peer_->port();
  asio::error_code ec;
  auto ep = socket().remote_endpoint(ec);
  return ec ? 0 : ep.port();
}

std::string Transport::local_address() {
  if (kind_ != ListenerKind::ip) return {};
  asio::error_code ec;
  auto ep = socket().local_endpoint(ec);
  return ec ? std::string() : ep.address().to_string();
}

uint16_t Transport::local_port() {
  if (kind_ != ListenerKind::ip) return 0;
  asio::error_code ec;
  auto ep = socket().local_endpoint(ec);
  return ec ? 0 : ep.port();
}

}  // namespace wh
