#include "net/kernel_tls.hpp"

#if defined(__linux__)

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hkdf.h>
#include <openssl/mem.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <string_view>

namespace wh {

namespace {
// The kernel's interface (linux/tls.h). Its headers in the manylinux images
// are older than TLS 1.3 and two of the ciphers.
constexpr int kTcpUlp = 31;   // TCP_ULP
constexpr int kSolTls = 282;  // SOL_TLS
constexpr int kTlsTx = 1;     // TLS_TX
constexpr int kSetRecordType = 1;  // TLS_SET_RECORD_TYPE

struct Info {  // tls_crypto_info
  uint16_t version;
  uint16_t cipher_type;
};
// Salt and IV are the nonce, in this order. With TLS 1.2 the IV is the part
// that each AES-GCM record carries; the kernel counts it up like the sequence
// number.
template <uint16_t Type, size_t Key, size_t Salt, size_t Iv>
struct Crypto {
  static constexpr uint16_t kType = Type;
  static constexpr size_t kSalt = Salt;
  Info info;
  uint8_t iv[Iv];
  uint8_t key[Key];
  uint8_t salt[Salt];
  uint8_t rec_seq[8];
};
template <uint16_t Type, size_t Key, size_t Iv>
struct Crypto<Type, Key, 0, Iv> {
  static constexpr uint16_t kType = Type;
  static constexpr size_t kSalt = 0;
  Info info;
  uint8_t iv[Iv];
  uint8_t key[Key];
  uint8_t rec_seq[8];
};
using Aes128Gcm = Crypto<51, 16, 4, 8>;
using Aes256Gcm = Crypto<52, 32, 4, 8>;
using ChaCha20Poly1305 = Crypto<54, 32, 0, 12>;
static_assert(sizeof(Aes128Gcm) == 40 && sizeof(Aes256Gcm) == 56 && sizeof(ChaCha20Poly1305) == 56);

constexpr size_t kNonce = 12;  // of all three

// Copies of keys don't stay on the stack.
template <class T>
struct Secret {
  T value{};
  ~Secret() { OPENSSL_cleanse(&value, sizeof(value)); }
};

// HKDF-Expand-Label without a context (RFC 8446, 7.1).
bool expand_label(uint8_t* out, size_t len, const EVP_MD* md, bssl::Span<const uint8_t> secret,
                  std::string_view label) noexcept {
  constexpr std::string_view kPrefix = "tls13 ";
  uint8_t info[32];
  size_t n = 0;
  info[n++] = 0;
  info[n++] = static_cast<uint8_t>(len);
  info[n++] = static_cast<uint8_t>(kPrefix.size() + label.size());
  std::memcpy(info + n, kPrefix.data(), kPrefix.size());
  n += kPrefix.size();
  std::memcpy(info + n, label.data(), label.size());
  n += label.size();
  info[n++] = 0;
  return HKDF_expand(out, len, md, secret.data(), secret.size(), info, n) == 1;
}

// The key and the nonce of the next record that `ssl` would send (TLS 1.3: before the sequence number goes in).
bool write_keys(const SSL* ssl, const SSL_CIPHER* cipher, uint8_t* key, size_t key_len, size_t salt_len,
                const uint8_t (&seq)[8], uint8_t (&nonce)[kNonce]) noexcept {
  if (SSL_version(ssl) == TLS1_3_VERSION) {
    bssl::Span<const uint8_t> read, write;
    const EVP_MD* md = SSL_CIPHER_get_handshake_digest(cipher);
    return md && bssl::SSL_get_traffic_secrets(ssl, &read, &write) && expand_label(key, key_len, md, write, "key") &&
           expand_label(nonce, kNonce, md, write, "iv");
  }
  if (SSL_version(ssl) != TLS1_2_VERSION) return false;
  // The client's key, ours, the client's IV, ours. An AEAD has no MAC keys.
  const size_t iv_len = salt_len ? salt_len : kNonce;
  Secret<uint8_t[2 * (32 + kNonce)]> block;
  const size_t size = 2 * (key_len + iv_len);
  if (SSL_get_key_block_len(ssl) != size || !SSL_generate_key_block(ssl, block.value, size)) return false;
  std::memcpy(key, block.value + key_len, key_len);
  std::memcpy(nonce, block.value + 2 * key_len + iv_len, iv_len);
  // The rest is explicit, and AWS-LC has used the sequence numbers so far.
  if (salt_len) std::memcpy(nonce + salt_len, seq, sizeof(seq));
  return true;
}

template <class C>
bool start(int fd, const SSL* ssl, const SSL_CIPHER* cipher) noexcept {
  Secret<C> c;
  Secret<uint8_t[kNonce]> nonce;
  c.value.info = {static_cast<uint16_t>(SSL_version(ssl)), C::kType};
  const uint64_t next = SSL_get_write_sequence(ssl);
  for (int i = 0; i < 8; ++i) c.value.rec_seq[i] = static_cast<uint8_t>(next >> (56 - 8 * i));
  if (!write_keys(ssl, cipher, c.value.key, sizeof(c.value.key), C::kSalt, c.value.rec_seq, nonce.value)) return false;
  if constexpr (C::kSalt != 0) std::memcpy(c.value.salt, nonce.value, C::kSalt);
  std::memcpy(c.value.iv, nonce.value + C::kSalt, sizeof(c.value.iv));
  // Without TLS_TX a socket with the ULP sends what it is given, as before.
  return ::setsockopt(fd, IPPROTO_TCP, kTcpUlp, "tls", 3) == 0 &&
         ::setsockopt(fd, kSolTls, kTlsTx, &c.value, sizeof(c.value)) == 0;
}
}  // namespace

bool kernel_tls_available() noexcept {
  const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return false;
  // Known, but refused: the socket isn't connected.
  const bool known = ::setsockopt(fd, IPPROTO_TCP, kTcpUlp, "tls", 3) == 0 || errno == ENOTCONN;
  ::close(fd);
  return known;
}

bool kernel_tls_start(int fd, const SSL* ssl) noexcept {
  const SSL_CIPHER* cipher = SSL_get_current_cipher(ssl);
  if (!cipher || !SSL_is_server(ssl) || SSL_in_init(ssl)) return false;
  bool ok = false;
  switch (SSL_CIPHER_get_cipher_nid(cipher)) {
    case NID_aes_128_gcm:
      ok = start<Aes128Gcm>(fd, ssl, cipher);
      break;
    case NID_aes_256_gcm:
      ok = start<Aes256Gcm>(fd, ssl, cipher);
      break;
    case NID_chacha20_poly1305:
      ok = start<ChaCha20Poly1305>(fd, ssl, cipher);
      break;
    default:
      break;
  }
  ERR_clear_error();
  return ok;
}

int kernel_tls_send_alert(int fd, std::array<uint8_t, 2> alert) noexcept {
  iovec data{alert.data(), alert.size()};
  alignas(cmsghdr) char control[CMSG_SPACE(1)] = {};
  msghdr msg{};
  msg.msg_iov = &data;
  msg.msg_iovlen = 1;
  msg.msg_control = control;
  msg.msg_controllen = sizeof(control);
  cmsghdr* const c = CMSG_FIRSTHDR(&msg);
  c->cmsg_level = kSolTls;
  c->cmsg_type = kSetRecordType;
  c->cmsg_len = CMSG_LEN(1);
  *CMSG_DATA(c) = SSL3_RT_ALERT;
  ssize_t sent;
  do {
    sent = ::sendmsg(fd, &msg, MSG_DONTWAIT | MSG_NOSIGNAL);
  } while (sent < 0 && errno == EINTR);
  if (sent >= 0) return 0;
  return errno == EWOULDBLOCK ? EAGAIN : errno;
}

bool kernel_tls_lost(int fd) noexcept {
  pollfd p{fd, 0, 0};  // POLLERR and POLLHUP need not be asked for; a peer that only closed its side is neither
  return ::poll(&p, 1, 0) > 0;
}

}  // namespace wh

#else

#include <cerrno>

namespace wh {
bool kernel_tls_available() noexcept { return false; }
bool kernel_tls_start(int, const SSL*) noexcept { return false; }
int kernel_tls_send_alert(int, std::array<uint8_t, 2>) noexcept { return ENOTSUP; }
bool kernel_tls_lost(int) noexcept { return false; }
}  // namespace wh

#endif
