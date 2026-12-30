#include "http3/quic_util.hpp"

#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_boringssl.h>
#include <openssl/rand.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <mutex>

#include "net/v6_only.hpp"

#if !defined(_WIN32)
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <unistd.h>

#include "base/fd.hpp"
#endif

#if defined(__linux__)
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#endif

namespace wh::h3 {

void random_bytes(uint8_t* dest, size_t len) {
  if (len && RAND_bytes(dest, len) != 1) {
    std::fprintf(stderr, "wirehawk: RAND_bytes failed\n");
    std::abort();
  }
}

void ngtcp2_rand_cb(uint8_t* dest, size_t destlen, const ngtcp2_rand_ctx*) { random_bytes(dest, destlen); }
void nghttp3_rand_cb(uint8_t* dest, size_t destlen) { random_bytes(dest, destlen); }

bool configure_quic_ctx(SSL_CTX* ctx, bool server) {
  static std::mutex mu;
  static int idx = SSL_CTX_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
  static char marker_server = 's', marker_client = 'c';
  std::lock_guard lk(mu);
  void* mark = SSL_CTX_get_ex_data(ctx, idx);
  if (mark) return true;
  int rv = server ? ngtcp2_crypto_boringssl_configure_server_context(ctx)
                  : ngtcp2_crypto_boringssl_configure_client_context(ctx);
  if (rv != 0) return false;
  SSL_CTX_set_ex_data(ctx, idx, server ? &marker_server : &marker_client);
  return true;
}

asio::ip::udp::endpoint SockAddr::endpoint() const {
  asio::ip::udp::endpoint ep;
  std::memcpy(ep.data(), &ss, std::min<size_t>(len, sizeof(ss)));
  ep.resize(len);
  return ep;
}

std::string SockAddr::ip() const { return unmapped(endpoint().address()).to_string(); }

uint16_t SockAddr::port() const noexcept {
  if (ss.ss_family == AF_INET) return ntohs(reinterpret_cast<const sockaddr_in*>(&ss)->sin_port);
  if (ss.ss_family == AF_INET6) return ntohs(reinterpret_cast<const sockaddr_in6*>(&ss)->sin6_port);
  return 0;
}

std::string describe_ccerr(const ngtcp2_ccerr& e) {
  std::string out;
  switch (e.type) {
    case NGTCP2_CCERR_TYPE_TRANSPORT: out = "QUIC transport error 0x"; break;
    case NGTCP2_CCERR_TYPE_APPLICATION: out = "HTTP/3 error 0x"; break;
    case NGTCP2_CCERR_TYPE_VERSION_NEGOTIATION: return "version negotiation failed";
    case NGTCP2_CCERR_TYPE_IDLE_CLOSE: return "idle timeout";
    default: out = "error 0x";
  }
  char buf[32];
  std::snprintf(buf, sizeof(buf), "%llx", static_cast<unsigned long long>(e.error_code));
  out += buf;
  if (e.reasonlen) {
    out += ": ";
    out += printable(std::string_view(reinterpret_cast<const char*>(e.reason), e.reasonlen), 128);
  }
  return out;
}

// ------------------------------------------------------------------ UdpSocket
#if defined(__linux__)
struct UdpSocket::Impl {
  mmsghdr msgs[kBatch];
  iovec iovs[kBatch];
  sockaddr_storage names[kBatch];
  alignas(cmsghdr) char ctrl[kBatch][256];
};
#else
struct UdpSocket::Impl {};
#endif

UdpSocket::UdpSocket(IoThread& io) : io_(io), sock_(io.context()) {}
UdpSocket::~UdpSocket() { close(); }

void UdpSocket::close() {
  asio::error_code ec;
  if (sock_.is_open()) sock_.close(ec);
}

void UdpSocket::setup_options() {
  asio::error_code ec;
  sock_.non_blocking(true, ec);
  rxbuf_ = std::make_unique_for_overwrite<uint8_t[]>(kSlot * kBatch);
  impl_ = std::make_unique_for_overwrite<Impl>();  // recv_batch() fills in what it passes to the kernel
  asio::socket_base::receive_buffer_size rbs(4 * 1024 * 1024);
  sock_.set_option(rbs, ec);
  asio::socket_base::send_buffer_size sbs(4 * 1024 * 1024);
  sock_.set_option(sbs, ec);
#if !defined(_WIN32)
  int fd = sock_.native_handle();
  int one = 1;
  // ECN: receive TOS/TCLASS on every datagram.
  if (v6_) {
    ::setsockopt(fd, IPPROTO_IPV6, IPV6_RECVTCLASS, &one, sizeof(one));
    ::setsockopt(fd, IPPROTO_IP, IP_RECVTOS, &one, sizeof(one));  // v4-mapped traffic
  } else {
    ::setsockopt(fd, IPPROTO_IP, IP_RECVTOS, &one, sizeof(one));
  }
#if defined(__linux__)
  if (wildcard_) {
    if (v6_) {
      pktinfo_ = ::setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, sizeof(one)) == 0;
      ::setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &one, sizeof(one));
    } else {
      pktinfo_ = ::setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &one, sizeof(one)) == 0;
    }
  }
  // Path MTU discovery: never fragment (QUIC does its own PMTUD).
  int pmtu = IP_PMTUDISC_PROBE;
  ::setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &pmtu, sizeof(pmtu));
  if (v6_) {
    int pmtu6 = IPV6_PMTUDISC_PROBE;
    ::setsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &pmtu6, sizeof(pmtu6));
  }
  // UDP GSO probe.
  int seg = 0;
  socklen_t sl = sizeof(seg);
  gso_ = ::getsockopt(fd, IPPROTO_UDP, UDP_SEGMENT, &seg, &sl) == 0;
  if (const char* env = std::getenv("WIREHAWK_H3_NO_GSO"); env && *env == '1') gso_ = false;
#endif
#endif
}

Error UdpSocket::open_bind(const asio::ip::udp::endpoint& ep, bool reuse_port, bool v6_only) {
  asio::error_code ec;
  sock_.open(ep.protocol(), ec);
  if (ec) return Error::make_bind("udp socket", ec);
  v6_ = ep.address().is_v6();
  wildcard_ = ep.address().is_unspecified();
  if (v6_) {
    if (Error e = set_v6_only(sock_, v6_only)) {
      close();
      return e;
    }
  }
  sock_.set_option(asio::socket_base::reuse_address(true), ec);
#if defined(SO_REUSEPORT) && !defined(_WIN32)
  if (reuse_port) {
    int one = 1;
    ::setsockopt(sock_.native_handle(), SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
  }
#else
  (void)reuse_port;
#endif
  sock_.bind(ep, ec);
  if (ec) {
    close();
    return Error::make_bind("udp bind " + ep.address().to_string() + ":" + std::to_string(ep.port()), ec);
  }
  local_ = SockAddr::from(sock_.local_endpoint(ec));
  setup_options();
  return {};
}

Error UdpSocket::open_inherited(int socket) {
#if defined(_WIN32)
  (void)socket;
  return Error::make(ErrorKind::invalid, "sockets cannot be inherited on Windows");
#else
  sockaddr_storage local{};
  socklen_t len = sizeof(local);
  Fd fd(::fcntl(socket, F_DUPFD_CLOEXEC, 0));
  if (!fd || ::getsockname(fd.get(), reinterpret_cast<sockaddr*>(&local), &len) != 0)
    return Error::make_bind("inherit a UDP socket", std::error_code(errno, std::generic_category()));
  asio::error_code ec;
  sock_.assign(local.ss_family == AF_INET6 ? asio::ip::udp::v6() : asio::ip::udp::v4(), fd.get(), ec);
  if (ec) return Error::make_bind("inherit a UDP socket", ec);
  (void)fd.release();  // the socket's
  const auto ep = sock_.local_endpoint(ec);
  v6_ = ep.address().is_v6();
  wildcard_ = ep.address().is_unspecified();
  local_ = SockAddr::from(ep);
  setup_options();
  return {};
#endif
}

Error UdpSocket::open_connect(const asio::ip::udp::endpoint& remote) {
  asio::error_code ec;
  sock_.open(remote.protocol(), ec);
  if (ec) return Error::make(ErrorKind::connect, "udp socket: " + ec.message());
  v6_ = remote.address().is_v6();
  sock_.connect(remote, ec);
  if (ec) {
    close();
    return Error::make(ErrorKind::connect, "udp connect: " + ec.message());
  }
  connected_ = true;
  local_ = SockAddr::from(sock_.local_endpoint(ec));
  setup_options();
  return {};
}

#if !defined(_WIN32)
namespace {
void parse_cmsgs(msghdr& mh, RxPacket& p, const SockAddr& bound) {
  p.local = bound;
  for (cmsghdr* c = CMSG_FIRSTHDR(&mh); c; c = CMSG_NXTHDR(&mh, c)) {
    if (c->cmsg_level == IPPROTO_IP &&
        (c->cmsg_type == IP_TOS
#if defined(IP_RECVTOS) && defined(__APPLE__)
         || c->cmsg_type == IP_RECVTOS
#endif
         ) &&
        c->cmsg_len) {
      unsigned char tos = *reinterpret_cast<unsigned char*>(CMSG_DATA(c));
      p.ecn = tos & 0x3;
    } else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_TCLASS) {
      int tc = 0;
      std::memcpy(&tc, CMSG_DATA(c), sizeof(tc));
      p.ecn = static_cast<uint8_t>(tc & 0x3);
    }
#if defined(__linux__)
    else if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO) {
      in_pktinfo pi;
      std::memcpy(&pi, CMSG_DATA(c), sizeof(pi));
      if (bound.family() == AF_INET) {
        auto* sin = reinterpret_cast<sockaddr_in*>(&p.local.ss);
        sin->sin_addr = pi.ipi_addr;
      } else {
        // v4 traffic on a dual-stack socket: express as v4-mapped IPv6
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&p.local.ss);
        std::memset(&sin6->sin6_addr, 0, sizeof(sin6->sin6_addr));
        sin6->sin6_addr.s6_addr[10] = 0xff;
        sin6->sin6_addr.s6_addr[11] = 0xff;
        std::memcpy(&sin6->sin6_addr.s6_addr[12], &pi.ipi_addr, 4);
      }
    } else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_PKTINFO) {
      in6_pktinfo pi;
      std::memcpy(&pi, CMSG_DATA(c), sizeof(pi));
      auto* sin6 = reinterpret_cast<sockaddr_in6*>(&p.local.ss);
      if (bound.family() == AF_INET6) sin6->sin6_addr = pi.ipi6_addr;
    }
#endif
  }
}
}  // namespace
#endif

size_t UdpSocket::recv_batch(std::vector<RxPacket>& out, asio::error_code& ec) {
  out.clear();
  ec.clear();
  if (!sock_.is_open()) {
    ec = asio::error::bad_descriptor;
    return 0;
  }
#if defined(__linux__)
  int fd = sock_.native_handle();
  auto& im = *impl_;
  for (size_t i = 0; i < kBatch; ++i) {
    im.iovs[i].iov_base = rxbuf_.get() + i * kSlot;
    im.iovs[i].iov_len = kSlot;
    msghdr& mh = im.msgs[i].msg_hdr;
    std::memset(&mh, 0, sizeof(mh));
    mh.msg_name = &im.names[i];
    mh.msg_namelen = sizeof(sockaddr_storage);
    mh.msg_iov = &im.iovs[i];
    mh.msg_iovlen = 1;
    mh.msg_control = im.ctrl[i];
    mh.msg_controllen = sizeof(im.ctrl[i]);
    im.msgs[i].msg_len = 0;
  }
  int n;
  do {
    n = ::recvmmsg(fd, im.msgs, kBatch, MSG_DONTWAIT, nullptr);
  } while (n < 0 && errno == EINTR);
  if (n < 0) {
    if (errno != EAGAIN && errno != EWOULDBLOCK) ec = asio::error_code(errno, asio::system_category());
    return 0;
  }
  for (int i = 0; i < n; ++i) {
    msghdr& mh = im.msgs[i].msg_hdr;
    if (mh.msg_flags & MSG_TRUNC) continue;
    RxPacket p;
    p.data = rxbuf_.get() + static_cast<size_t>(i) * kSlot;
    p.len = im.msgs[i].msg_len;
    p.remote.set(reinterpret_cast<sockaddr*>(&im.names[i]), mh.msg_namelen);
    parse_cmsgs(mh, p, local_);
    if (connected_ && p.remote.len == 0) p.remote = SockAddr::from(sock_.remote_endpoint(ec)), ec.clear();
    out.push_back(p);
  }
  return out.size();
#elif !defined(_WIN32)
  int fd = sock_.native_handle();
  for (size_t i = 0; i < kBatch; ++i) {
    RxPacket p;
    iovec iov{rxbuf_.get() + i * kSlot, kSlot};
    alignas(cmsghdr) char ctrl[256];
    msghdr mh{};
    mh.msg_name = &p.remote.ss;
    mh.msg_namelen = sizeof(p.remote.ss);
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = ctrl;
    mh.msg_controllen = sizeof(ctrl);
    ssize_t r;
    do {
      r = ::recvmsg(fd, &mh, MSG_DONTWAIT);
    } while (r < 0 && errno == EINTR);
    if (r < 0) {
      if (errno != EAGAIN && errno != EWOULDBLOCK) ec = asio::error_code(errno, asio::system_category());
      break;
    }
    if (mh.msg_flags & MSG_TRUNC) continue;
    p.remote.len = mh.msg_namelen;
    if (connected_ && p.remote.len == 0) p.remote = SockAddr::from(sock_.remote_endpoint(ec)), ec.clear();
    p.data = static_cast<uint8_t*>(iov.iov_base);
    p.len = static_cast<size_t>(r);
    parse_cmsgs(mh, p, local_);
    out.push_back(p);
  }
  return out.size();
#else
  for (size_t i = 0; i < kBatch; ++i) {
    asio::ip::udp::endpoint from;
    size_t r = sock_.receive_from(asio::buffer(rxbuf_.get() + i * kSlot, kSlot), from, 0, ec);
    if (ec) {
      if (ec == asio::error::would_block || ec == asio::error::message_size) ec.clear();
      break;
    }
    RxPacket p;
    p.data = rxbuf_.get() + i * kSlot;
    p.len = r;
    p.remote = SockAddr::from(from);
    p.local = local_;
    out.push_back(p);
  }
  return out.size();
#endif
}

// Returns 0 on success, or an errno value.
int UdpSocket::send_one(const SockAddr* local, const SockAddr& remote, unsigned ecn, const uint8_t* data, size_t len,
                        size_t gso) {
#if !defined(_WIN32)
  int fd = sock_.native_handle();
  iovec iov{const_cast<uint8_t*>(data), len};
  msghdr mh{};
  if (!connected_) {
    mh.msg_name = const_cast<sockaddr*>(remote.sa());
    mh.msg_namelen = remote.len;
  }
  mh.msg_iov = &iov;
  mh.msg_iovlen = 1;
  alignas(cmsghdr) char ctrl[CMSG_SPACE(sizeof(int)) + CMSG_SPACE(sizeof(uint16_t)) + CMSG_SPACE(64)];
  std::memset(ctrl, 0, sizeof(ctrl));
  size_t clen = 0;
  mh.msg_control = ctrl;
  mh.msg_controllen = sizeof(ctrl);
  cmsghdr* c = CMSG_FIRSTHDR(&mh);
  // Is the peer reached over IPv4 (possibly v4-mapped on a dual-stack socket)?
  bool v4 = remote.family() == AF_INET;
  if (!v4 && remote.family() == AF_INET6) {
    auto* s6 = reinterpret_cast<const sockaddr_in6*>(&remote.ss);
    v4 = IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr);
  }
  if (ecn_ && ecn) {
    if (v4) {
      c->cmsg_level = IPPROTO_IP;
      c->cmsg_type = IP_TOS;
      c->cmsg_len = CMSG_LEN(sizeof(int));
      int tos = static_cast<int>(ecn);
      std::memcpy(CMSG_DATA(c), &tos, sizeof(tos));
      clen += CMSG_SPACE(sizeof(int));
    } else {
      c->cmsg_level = IPPROTO_IPV6;
      c->cmsg_type = IPV6_TCLASS;
      c->cmsg_len = CMSG_LEN(sizeof(int));
      int tc = static_cast<int>(ecn);
      std::memcpy(CMSG_DATA(c), &tc, sizeof(tc));
      clen += CMSG_SPACE(sizeof(int));
    }
    c = reinterpret_cast<cmsghdr*>(ctrl + clen);
  }
#if defined(__linux__)
  if (gso && gso < len) {
    c->cmsg_level = SOL_UDP;
    c->cmsg_type = UDP_SEGMENT;
    c->cmsg_len = CMSG_LEN(sizeof(uint16_t));
    uint16_t seg = static_cast<uint16_t>(gso);
    std::memcpy(CMSG_DATA(c), &seg, sizeof(seg));
    clen += CMSG_SPACE(sizeof(uint16_t));
    c = reinterpret_cast<cmsghdr*>(ctrl + clen);
  }
  if (pktinfo_ && local && !connected_) {
    if (v4) {
      in_pktinfo pi{};
      if (local->family() == AF_INET) {
        pi.ipi_spec_dst = reinterpret_cast<const sockaddr_in*>(&local->ss)->sin_addr;
      } else {
        auto* s6 = reinterpret_cast<const sockaddr_in6*>(&local->ss);
        std::memcpy(&pi.ipi_spec_dst, &s6->sin6_addr.s6_addr[12], 4);
      }
      if (pi.ipi_spec_dst.s_addr != 0) {
        c->cmsg_level = IPPROTO_IP;
        c->cmsg_type = IP_PKTINFO;
        c->cmsg_len = CMSG_LEN(sizeof(pi));
        std::memcpy(CMSG_DATA(c), &pi, sizeof(pi));
        clen += CMSG_SPACE(sizeof(pi));
      }
    } else if (local->family() == AF_INET6) {
      in6_pktinfo pi{};
      pi.ipi6_addr = reinterpret_cast<const sockaddr_in6*>(&local->ss)->sin6_addr;
      if (!IN6_IS_ADDR_UNSPECIFIED(&pi.ipi6_addr)) {
        c->cmsg_level = IPPROTO_IPV6;
        c->cmsg_type = IPV6_PKTINFO;
        c->cmsg_len = CMSG_LEN(sizeof(pi));
        std::memcpy(CMSG_DATA(c), &pi, sizeof(pi));
        clen += CMSG_SPACE(sizeof(pi));
      }
    }
  }
#else
  (void)local;
  (void)gso;
#endif
  mh.msg_controllen = clen;
  if (clen == 0) mh.msg_control = nullptr;
  ssize_t r;
  do {
    r = ::sendmsg(fd, &mh, 0);
  } while (r < 0 && errno == EINTR);
  return r < 0 ? errno : 0;
#else
  (void)local;
  (void)ecn;
  (void)gso;
  asio::error_code ec;
  if (connected_)
    sock_.send(asio::buffer(data, len), 0, ec);
  else
    sock_.send_to(asio::buffer(data, len), remote.endpoint(), 0, ec);
  if (ec == asio::error::would_block) return EAGAIN;
  return ec ? ec.value() : 0;
#endif
}

UdpSocket::SendResult UdpSocket::send(const SockAddr* local, const SockAddr& remote, unsigned ecn, const uint8_t* data,
                                      size_t len, size_t gso, size_t& sent) {
  sent = 0;
  if (!sock_.is_open()) return SendResult::error;
  if (gso == 0 || gso >= len) gso = 0;
  if (gso && gso_) {
    int e = send_one(local, remote, ecn, data, len, gso);
    if (e == 0) {
      sent = len;
      return SendResult::ok;
    }
    if (e == EAGAIN || e == EWOULDBLOCK) return SendResult::blocked;
    if (e == EIO || e == EINVAL || e == EOPNOTSUPP) {
      gso_ = false;  // e.g. NIC without checksum offload: fall back for good
    } else {
      return SendResult::error;
    }
  }
  size_t step = gso ? gso : len;
  while (sent < len) {
    size_t n = std::min(step, len - sent);
    int e = send_one(local, remote, ecn, data + sent, n, 0);
    if (e == EINVAL && (ecn_ || pktinfo_)) {
      // Kernel refused our ancillary data: retry once without it.
      ecn_ = false;
      pktinfo_ = false;
      e = send_one(local, remote, ecn, data + sent, n, 0);
    }
    if (e == EAGAIN || e == EWOULDBLOCK) return SendResult::blocked;
    if (e != 0) {
      // ICMP-induced errors (ECONNREFUSED on connected sockets) and the like:
      // drop the datagram; QUIC loss recovery or the caller handles it.
      if (e == ECONNREFUSED || e == EHOSTUNREACH || e == ENETUNREACH) return SendResult::error;
      sent += n;
      continue;
    }
    sent += n;
  }
  return SendResult::ok;
}

}  // namespace wh::h3
