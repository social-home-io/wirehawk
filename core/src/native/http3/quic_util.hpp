// wirehawk core: QUIC plumbing shared by the HTTP/3 server and client:
// timestamps, randomness, a batched non-blocking UDP socket (recvmmsg,
// UDP GSO, ECN and packet-info on Linux; portable fallbacks elsewhere) and
// a one-time ngtcp2 crypto configuration of an SSL_CTX.
#pragma once

#include <asio.hpp>

#include <ngtcp2/ngtcp2.h>
#include <openssl/ssl.h>

#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "base/common.hpp"
#include "base/io.hpp"

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netinet/in.h>
#include <sys/socket.h>
#endif

namespace wh::h3 {

inline ngtcp2_tstamp now_ts() noexcept {
  return static_cast<ngtcp2_tstamp>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count());
}
inline Clock::time_point ts_to_time(ngtcp2_tstamp ts) noexcept {
  return Clock::time_point(std::chrono::duration_cast<Clock::duration>(std::chrono::nanoseconds(ts)));
}
// Like timer_duration(): NaN and values <= 0 are 0, and ten years is the most
// (a cast that doesn't fit is undefined). A positive value is at least 1 ns,
// as 0 can mean "no timeout".
inline ngtcp2_duration seconds_to_duration(double s) noexcept {
  if (!(s > 0)) return 0;
  if (s > kMaxTimerSeconds) s = kMaxTimerSeconds;
  const auto ns = static_cast<ngtcp2_duration>(s * static_cast<double>(NGTCP2_SECONDS));
  return ns > 0 ? ns : 1;
}

// Cryptographically secure random bytes (aborts on RNG failure).
void random_bytes(uint8_t* dest, size_t len);
void ngtcp2_rand_cb(uint8_t* dest, size_t destlen, const ngtcp2_rand_ctx* ctx);
void nghttp3_rand_cb(uint8_t* dest, size_t destlen);

// Configure an SSL_CTX for ngtcp2 (QUIC method etc.) exactly once, even when
// shared between threads.
bool configure_quic_ctx(SSL_CTX* ctx, bool server);

struct SockAddr {
  sockaddr_storage ss{};
  socklen_t len = 0;

  sockaddr* sa() noexcept { return reinterpret_cast<sockaddr*>(&ss); }
  const sockaddr* sa() const noexcept { return reinterpret_cast<const sockaddr*>(&ss); }
  int family() const noexcept { return ss.ss_family; }
  ngtcp2_addr ng() const noexcept {
    return ngtcp2_addr{const_cast<ngtcp2_sockaddr*>(reinterpret_cast<const ngtcp2_sockaddr*>(&ss)),
                       static_cast<ngtcp2_socklen>(len)};
  }
  void set(const sockaddr* a, size_t n) noexcept {
    n = std::min(n, sizeof(ss));
    std::memcpy(&ss, a, n);
    len = static_cast<socklen_t>(n);
  }
  static SockAddr from(const asio::ip::udp::endpoint& ep) {
    SockAddr s;
    s.set(ep.data(), ep.size());
    return s;
  }
  asio::ip::udp::endpoint endpoint() const;
  std::string ip() const;  // v4-mapped IPv6 addresses are printed as IPv4
  uint16_t port() const noexcept;
};

struct RxPacket {
  uint8_t* data = nullptr;
  size_t len = 0;
  SockAddr remote;
  SockAddr local;
  uint8_t ecn = 0;
};

// A non-blocking UDP socket used by exactly one I/O thread.
class UdpSocket {
 public:
  static constexpr size_t kSlot = 4096;    // max datagram we accept
  static constexpr size_t kBatch = 64;     // datagrams per recvmmsg
  static constexpr size_t kMaxGsoBytes = 60000;

  explicit UdpSocket(IoThread& io);
  ~UdpSocket();
  UdpSocket(const UdpSocket&) = delete;
  UdpSocket& operator=(const UdpSocket&) = delete;

  Error open_bind(const asio::ip::udp::endpoint& ep, bool reuse_port, bool v6_only);
  Error open_connect(const asio::ip::udp::endpoint& remote);

  // Read up to kBatch datagrams without blocking. Returns the number read;
  // 0 with !ec means "would block". Packets point into internal buffers that
  // stay valid until the next call.
  size_t recv_batch(std::vector<RxPacket>& out, asio::error_code& ec);

  enum class SendResult { ok, blocked, error };
  // Send `len` bytes; with gso > 0 the buffer holds packets of `gso` bytes
  // (last one may be shorter). On `blocked`, `sent` bytes (a multiple of gso)
  // went out and the rest must be retried after writability.
  SendResult send(const SockAddr* local, const SockAddr& remote, unsigned ecn, const uint8_t* data,
                  size_t len, size_t gso, size_t& sent);

  void wait_read(std::function<void(const asio::error_code&)> cb);
  void wait_write(std::function<void(const asio::error_code&)> cb);
  void close();
  bool is_open() const { return sock_.is_open(); }
  bool gso_enabled() const noexcept { return gso_; }
  SockAddr local_addr() const { return local_; }
  // Largest buffer worth handing to send() in one call.
  size_t max_send_buffer(size_t pkt_size) const noexcept {
    return gso_ ? std::max(pkt_size, kMaxGsoBytes - kMaxGsoBytes % std::max<size_t>(pkt_size, 1)) : pkt_size;
  }
  IoThread& io() noexcept { return io_; }

 private:
  void setup_options();
  int send_one(const SockAddr* local, const SockAddr& remote, unsigned ecn, const uint8_t* data,
               size_t len, size_t gso);

  IoThread& io_;
  asio::ip::udp::socket sock_;
  bool connected_ = false;
  bool v6_ = false;
  bool wildcard_ = false;  // bound to INADDR_ANY: use packet info
  bool gso_ = false;
  bool ecn_ = true;
  bool pktinfo_ = false;
  SockAddr local_;
  std::unique_ptr<uint8_t[]> rxbuf_;  // not zeroed: only what arrives touches its pages
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// Encode a connection id as a map key.
inline std::string cid_key(const uint8_t* data, size_t len) {
  return std::string(reinterpret_cast<const char*>(data), len);
}
inline std::string cid_key(const ngtcp2_cid& c) { return cid_key(c.data, c.datalen); }

// Human readable description of a closing connection error.
std::string describe_ccerr(const ngtcp2_ccerr& e);

}  // namespace wh::h3
