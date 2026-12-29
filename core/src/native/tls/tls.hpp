// wirehawk core: TLS configuration on top of AWS-LC.
#pragma once

#include <openssl/ssl.h>

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "base/common.hpp"

namespace wh {

struct TlsOptions {
  bool server = false;

  // ---- peer verification
  bool verify = true;                    // client: verify server chain
  bool check_hostname = true;            // client: RFC 6125 name check
  bool use_system_store = true;          // load the OS trust store
  std::string ca_file;                   // PEM bundle path
  std::string ca_dir;                    // hashed directory
  std::string ca_data;                   // PEM text
  std::vector<std::string> pins_sha256;  // base64(sha256(SPKI)) pins (client only)

  // ---- our own certificate (server cert, or client cert for mTLS)
  std::string cert_file;  // PEM chain
  std::string key_file;   // PEM key
  std::string cert_data;  // PEM chain text
  std::string key_data;   // PEM key text
  std::string key_password;
  std::string pkcs12_file;
  std::string pkcs12_data;
  std::string pkcs12_password;

  // ---- server only: client certificate policy: "none" | "optional" | "required"
  std::string client_auth = "none";

  // ---- protocol knobs
  int min_version = TLS1_2_VERSION;
  int max_version = 0;            // 0 = highest supported
  std::string ciphers;            // TLS <= 1.2 cipher list; TLS 1.3 suites are fixed
  std::vector<std::string> alpn;  // preference order
  // NSS key log (debugging only): a private regular file, see open_keylog().
  std::string keylog_file;
  bool quic = false;  // configure for QUIC (ngtcp2)
};

struct TlsInfo {
  std::string version;
  std::string cipher;
  std::string alpn;
  std::string sni;
  std::string peer_cert_der;                // leaf
  std::vector<std::string> peer_chain_der;  // leaf first
  bool session_reused = false;
};

// Shared ownership comes from the object itself (enable_shared_from_this), so
// a reference taken from Python does not hold the Python object: the last one
// may be dropped on an I/O thread, which must not wait for the GIL.
class TlsContext : public std::enable_shared_from_this<TlsContext> {
 public:
  ~TlsContext();
  static std::shared_ptr<TlsContext> create(const TlsOptions& opts, Error& err);

  SSL_CTX* native() const noexcept { return ctx_; }
  const TlsOptions& options() const noexcept { return opts_; }

  // Per-connection client setup: SNI, hostname verification.
  bool prepare_client(SSL* ssl, const std::string& host, Error& err) const;
  // Post-handshake checks (certificate pinning).
  bool verify_peer(SSL* ssl, Error& err) const;

  // Append one line to the key log, if there is one. Any thread, never throws.
  void write_keylog(const char* line) const noexcept;
  // End the key log for good and close its file, though connections or Python
  // objects may keep the context alive. TLS works on, unlogged. Any thread, idempotent.
  void stop_keylog() noexcept;

  static TlsInfo info(SSL* ssl);
  static std::string last_error_string();
  // After a failed handshake: "certificate verify failed: <reason>" if the peer's
  // certificate was the cause, else empty.
  static std::string verify_failure(const SSL* ssl);

 private:
  TlsContext() = default;
  SSL_CTX* ctx_ = nullptr;
  TlsOptions opts_;
  void close_keylog() const noexcept;
  // Set once in create(), back to -1 when closed.
  mutable std::atomic<int> keylog_fd_{-1};
  // Bit 0: stopped. Above it: how many threads are in write_keylog(). The file
  // is closed when it is stopped and nobody writes, by stop_keylog() or by the
  // last writer, so a line never goes to a descriptor that was closed and
  // reused. No lock: one held by another thread at fork() would stay locked in
  // the child. A writer counted at fork() stays counted there, which only
  // leaves the child's descriptor open until the context goes.
  mutable std::atomic<uint32_t> keylog_state_{0};
  std::vector<std::string> alpn_wire_;
  std::vector<std::string> pins_raw_;  // decoded 32-byte digests

  friend int alpn_select_cb(SSL*, const unsigned char**, unsigned char*, const unsigned char*, unsigned int, void*);
};

// The context a listener gives to new connections. Replaced while the server
// runs (any thread); every connection keeps the context it started with.
class TlsSlot {
 public:
  explicit TlsSlot(std::shared_ptr<TlsContext> ctx) : ctx_(std::move(ctx)) {}
  std::shared_ptr<TlsContext> get() const {
    std::lock_guard lk(mu_);
    return ctx_;
  }
  void set(std::shared_ptr<TlsContext> ctx) {
    std::lock_guard lk(mu_);
    ctx_.swap(ctx);  // the old context is released after the lock
  }

 private:
  mutable std::mutex mu_;
  std::shared_ptr<TlsContext> ctx_;
};

}  // namespace wh
