#include "tls/tls.hpp"

#include <asio/ip/address.hpp>

#include <openssl/base64.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <system_error>
#include <utility>

#if defined(_WIN32)
#include <windows.h>
#include <wincrypt.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>
#endif

namespace wh {

namespace {

struct BioDel { void operator()(BIO* b) const { BIO_free(b); } };
struct X509Del { void operator()(X509* x) const { X509_free(x); } };
struct DerDel { void operator()(uint8_t* p) const { OPENSSL_free(p); } };
struct PkeyDel { void operator()(EVP_PKEY* k) const { EVP_PKEY_free(k); } };
using BioPtr = std::unique_ptr<BIO, BioDel>;
using X509Ptr = std::unique_ptr<X509, X509Del>;
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyDel>;

int password_cb(char* buf, int size, int /*rwflag*/, void* userdata) {
  auto* pw = static_cast<const std::string*>(userdata);
  if (!pw || pw->empty()) return 0;
  int n = static_cast<int>(pw->size());
  if (n > size) return 0;
  std::memcpy(buf, pw->data(), static_cast<size_t>(n));
  return n;
}

bool read_file(const std::string& path, std::string& out) {
  std::ifstream f(path, std::ios::binary);
  if (!f) return false;
  std::ostringstream ss;
  ss << f.rdbuf();
  out = ss.str();
  return true;
}

Error tls_err(std::string what) {
  std::string detail = TlsContext::last_error_string();
  if (!detail.empty()) what += ": " + detail;
  return Error::make(ErrorKind::tls, std::move(what));
}

bool load_pem_bundle_into_store(X509_STORE* store, const std::string& pem) {
  BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
  if (!bio) return false;
  int added = 0;
  for (;;) {
    X509Ptr x(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
    if (!x) break;
    if (X509_STORE_add_cert(store, x.get())) ++added;
  }
  ERR_clear_error();  // end-of-data "error"
  return added > 0;
}

bool load_system_store(SSL_CTX* ctx) {
  X509_STORE* store = SSL_CTX_get_cert_store(ctx);
  bool ok = false;
  const char* env_file = std::getenv("SSL_CERT_FILE");
  const char* env_dir = std::getenv("SSL_CERT_DIR");
  if ((env_file && *env_file) || (env_dir && *env_dir)) {
    ok = SSL_CTX_load_verify_locations(ctx, env_file && *env_file ? env_file : nullptr,
                                       env_dir && *env_dir ? env_dir : nullptr) == 1;
    ERR_clear_error();
    if (ok) return true;
  }
#if defined(_WIN32)
  for (const wchar_t* name : {L"ROOT", L"CA"}) {
    HCERTSTORE hs = CertOpenSystemStoreW(0, name);
    if (!hs) continue;
    PCCERT_CONTEXT c = nullptr;
    while ((c = CertEnumCertificatesInStore(hs, c)) != nullptr) {
      const unsigned char* p = c->pbCertEncoded;
      X509Ptr x(d2i_X509(nullptr, &p, static_cast<long>(c->cbCertEncoded)));
      if (x && X509_STORE_add_cert(store, x.get())) ok = true;
    }
    CertCloseStore(hs, 0);
  }
  ERR_clear_error();
  return ok;
#else
  static const char* kFiles[] = {
      "/etc/ssl/certs/ca-certificates.crt",                 // Debian/Ubuntu/Gentoo/Alpine
      "/etc/pki/tls/certs/ca-bundle.crt",                   // Fedora/RHEL 6
      "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",  // CentOS/RHEL 7+
      "/etc/ssl/ca-bundle.pem",                             // OpenSUSE
      "/etc/pki/tls/cacert.pem",                            // OpenELEC
      "/etc/ssl/cert.pem",                                  // macOS, Alpine, OpenBSD
      "/usr/local/etc/openssl/cert.pem",                    // Homebrew
      "/usr/local/share/certs/ca-root-nss.crt",             // FreeBSD
  };
  for (const char* f : kFiles) {
    std::string pem;
    if (read_file(f, pem) && load_pem_bundle_into_store(store, pem)) return true;
  }
  static const char* kDirs[] = {"/etc/ssl/certs", "/etc/pki/tls/certs"};
  for (const char* d : kDirs) {
    if (SSL_CTX_load_verify_locations(ctx, nullptr, d) == 1) ok = true;
  }
  ERR_clear_error();
  (void)store;
  return ok;
#endif
}

// Private ex_data slot for the owning TlsContext, apart from app_data (index 0).
int ctx_index() {
  static const int idx = SSL_CTX_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
  return idx;
}

void keylog_cb(const SSL* ssl, const char* line) {
  auto* tc = static_cast<const TlsContext*>(SSL_CTX_get_ex_data(SSL_get_SSL_CTX(ssl), ctx_index()));
  if (tc) tc->write_keylog(line);
}

// Open the key log for appending; -1 and `err` when it is refused. Whoever
// reads the file can decrypt the traffic, so it must be a regular file that
// only we can access. The checks look at the opened file, not at the path,
// which could name another file by then. An existing file is never changed. A
// new one that is refused (a file system may report access for others whatever
// the mode) stays, empty: we could only remove it by its path.
int open_keylog(const std::string& path, Error& err) {
  auto refuse = [&](const std::string& why) {
    err = Error::make(ErrorKind::tls, "cannot use keylog_file " + path + ": " + why);
    return -1;
  };
#if defined(_WIN32)
  return refuse("not supported on Windows");
#else
  // O_NONBLOCK: opening a FIFO must not wait for a reader (no effect on regular files).
  constexpr int kFlags = O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;
  int fd;
  do {
    fd = ::open(path.c_str(), kFlags, S_IRUSR | S_IWUSR);
  } while (fd < 0 && errno == EINTR);
  if (fd < 0) return refuse("cannot open: " + std::generic_category().message(errno));
  struct stat st {};
  const char* why = nullptr;
  if (::fstat(fd, &st) != 0) {
    why = "cannot check its permissions";
  } else if (!S_ISREG(st.st_mode)) {
    why = "not a regular file";
  } else if (st.st_uid != ::geteuid()) {
    why = "not owned by the user of this process";
  } else if (st.st_nlink != 1) {
    why = "it has another hard link";
  } else if ((st.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
    why = "group or others have access to it (chmod 600)";
  }
  if (!why) return fd;
  ::close(fd);
  return refuse(why);
#endif
}

bool use_cert_and_key(SSL_CTX* ctx, X509* leaf, STACK_OF(X509)* chain, EVP_PKEY* key, Error& err) {
  if (SSL_CTX_use_certificate(ctx, leaf) != 1) { err = tls_err("cannot use certificate"); return false; }
  if (chain) {
    for (size_t i = 0; i < sk_X509_num(chain); ++i) {
      if (SSL_CTX_add1_chain_cert(ctx, sk_X509_value(chain, i)) != 1) {
        err = tls_err("cannot add chain certificate");
        return false;
      }
    }
  }
  if (SSL_CTX_use_PrivateKey(ctx, key) != 1) { err = tls_err("cannot use private key"); return false; }
  if (SSL_CTX_check_private_key(ctx) != 1) {
    err = tls_err("private key does not match certificate");
    return false;
  }
  return true;
}

bool load_pem_identity(SSL_CTX* ctx, const std::string& cert_pem, const std::string& key_pem,
                       const std::string& password, Error& err) {
  BioPtr cb(BIO_new_mem_buf(cert_pem.data(), static_cast<int>(cert_pem.size())));
  X509Ptr leaf(PEM_read_bio_X509_AUX(cb.get(), nullptr, nullptr, nullptr));
  if (!leaf) { err = tls_err("cannot parse certificate PEM"); return false; }
  STACK_OF(X509)* chain = sk_X509_new_null();
  for (;;) {
    X509* x = PEM_read_bio_X509(cb.get(), nullptr, nullptr, nullptr);
    if (!x) break;
    sk_X509_push(chain, x);
  }
  ERR_clear_error();
  const std::string& kp = key_pem.empty() ? cert_pem : key_pem;
  BioPtr kb(BIO_new_mem_buf(kp.data(), static_cast<int>(kp.size())));
  PkeyPtr key(PEM_read_bio_PrivateKey(kb.get(), nullptr, password_cb,
                                      const_cast<std::string*>(&password)));
  bool ok = false;
  if (!key) {
    err = tls_err("cannot parse private key (wrong password?)");
  } else {
    ok = use_cert_and_key(ctx, leaf.get(), chain, key.get(), err);
  }
  sk_X509_pop_free(chain, X509_free);
  return ok;
}

bool load_pkcs12(SSL_CTX* ctx, const std::string& data, const std::string& password, Error& err) {
  const uint8_t* p = reinterpret_cast<const uint8_t*>(data.data());
  PKCS12* p12 = d2i_PKCS12(nullptr, &p, static_cast<long>(data.size()));
  if (!p12) { err = tls_err("cannot parse PKCS#12 data"); return false; }
  EVP_PKEY* key = nullptr;
  X509* cert = nullptr;
  STACK_OF(X509)* ca = nullptr;
  int rc = PKCS12_parse(p12, password.c_str(), &key, &cert, &ca);
  PKCS12_free(p12);
  bool ok = false;
  if (rc != 1 || !key || !cert) {
    err = tls_err("cannot decrypt PKCS#12 (wrong password?)");
  } else {
    ok = use_cert_and_key(ctx, cert, ca, key, err);
  }
  EVP_PKEY_free(key);
  X509_free(cert);
  if (ca) sk_X509_pop_free(ca, X509_free);
  return ok;
}

std::string wire_alpn(const std::vector<std::string>& protos) {
  std::string w;
  for (auto& p : protos) {
    if (p.empty() || p.size() > 255) continue;
    w.push_back(static_cast<char>(p.size()));
    w += p;
  }
  return w;
}

// The option whose path has an embedded NUL, or nullptr. The C API would open
// the file named by the part before it, one the caller did not name.
const char* path_with_nul(const TlsOptions& o) {
  const std::pair<const char*, const std::string&> paths[] = {
      {"ca_file", o.ca_file},   {"ca_path", o.ca_dir},           {"cert_file", o.cert_file},
      {"key_file", o.key_file}, {"pkcs12_file", o.pkcs12_file}, {"keylog_file", o.keylog_file},
  };
  for (const auto& [name, path] : paths)
    if (path.find('\0') != std::string::npos) return name;
  return nullptr;
}

}  // namespace

int alpn_select_cb(SSL*, const unsigned char** out, unsigned char* outlen,
                   const unsigned char* in, unsigned int inlen, void* arg) {
  auto* tc = static_cast<TlsContext*>(arg);
  // Server preference order: walk our list, pick the first the client offers.
  for (auto& mine : tc->opts_.alpn) {
    unsigned int i = 0;
    while (i < inlen) {
      unsigned int len = in[i];
      if (i + 1 + len > inlen) break;
      if (len == mine.size() && std::memcmp(in + i + 1, mine.data(), len) == 0) {
        *out = in + i + 1;
        *outlen = static_cast<unsigned char>(len);
        return SSL_TLSEXT_ERR_OK;
      }
      i += 1 + len;
    }
  }
  return SSL_TLSEXT_ERR_ALERT_FATAL;
}

TlsContext::~TlsContext() {
  if (ctx_) SSL_CTX_free(ctx_);
  close_keylog();  // nobody writes any more
}

void TlsContext::close_keylog() const noexcept {
#if !defined(_WIN32)
  const int fd = keylog_fd_.exchange(-1);
  if (fd >= 0) ::close(fd);
#endif
}

void TlsContext::stop_keylog() noexcept {
  if ((keylog_state_.fetch_or(1) >> 1) == 0) close_keylog();  // else the last writer does it
}

void TlsContext::write_keylog(const char* line) const noexcept {
#if !defined(_WIN32)
  if ((keylog_state_.fetch_add(2) & 1) == 0) {  // not stopped: the file stays open until we leave
    const int fd = keylog_fd_.load();
    // One write per line: with O_APPEND, lines of other threads, contexts and
    // processes never mix with it. A failure (disk full) must not break the handshake.
    char newline = '\n';
    const iovec parts[] = {{const_cast<char*>(line), std::strlen(line)}, {&newline, 1}};
    while (::writev(fd, parts, 2) < 0 && errno == EINTR) {
    }
  }
  if (keylog_state_.fetch_sub(2) == 3) close_keylog();  // stopped meanwhile, and we were the last
#else
  (void)line;
#endif
}

std::string TlsContext::last_error_string() {
  std::string out;
  unsigned long e;
  char buf[256];
  while ((e = ERR_get_error()) != 0) {
    ERR_error_string_n(e, buf, sizeof(buf));
    if (!out.empty()) out += "; ";
    out += buf;
  }
  return out;
}

std::string TlsContext::verify_failure(const SSL* ssl) {
  // Not from the error of the handshake: that is the first one in the queue, for a bad
  // signature in the chain the one of ECDSA or RSA, and not SSL_R_CERTIFICATE_VERIFY_FAILED.
  // With SSL_VERIFY_NONE there is a result too, but it does not end the handshake. With
  // verification on, a bad one always does.
  if (SSL_get_verify_mode(ssl) == SSL_VERIFY_NONE) return {};
  const long result = SSL_get_verify_result(ssl);
  // X509_V_ERR_INVALID_CALL: its value until a certificate was verified.
  if (result == X509_V_OK || result == X509_V_ERR_INVALID_CALL) return {};
  return std::string("certificate verify failed: ") + X509_verify_cert_error_string(result);
}

std::shared_ptr<TlsContext> TlsContext::create(const TlsOptions& o, Error& err) {
  ERR_clear_error();
  // First, and also for options this context does not use: no file is opened before.
  if (const char* name = path_with_nul(o)) {
    err = Error::make(ErrorKind::tls, std::string("invalid ") + name + ": the path contains a NUL byte");
    return nullptr;
  }
  if (o.server && !o.pins_sha256.empty()) {  // only clients check pins
    err = Error::make(ErrorKind::invalid, "certificate pins are not supported on a server");
    return nullptr;
  }
  std::shared_ptr<TlsContext> tc(new TlsContext());
  tc->opts_ = o;
  SSL_CTX* ctx = SSL_CTX_new(TLS_method());
  if (!ctx) { err = tls_err("SSL_CTX_new failed"); return nullptr; }
  tc->ctx_ = ctx;
  SSL_CTX_set_ex_data(ctx, ctx_index(), tc.get());

  int minv = o.quic ? TLS1_3_VERSION : (o.min_version ? o.min_version : TLS1_2_VERSION);
  if (minv < TLS1_2_VERSION) minv = TLS1_2_VERSION;  // never below TLS 1.2
  SSL_CTX_set_min_proto_version(ctx, static_cast<uint16_t>(minv));
  if (o.max_version) SSL_CTX_set_max_proto_version(ctx, static_cast<uint16_t>(o.max_version));
  SSL_CTX_set_mode(ctx, SSL_MODE_RELEASE_BUFFERS);
  if (!o.ciphers.empty() && SSL_CTX_set_strict_cipher_list(ctx, o.ciphers.c_str()) != 1) {
    err = tls_err("invalid cipher list");
    return nullptr;
  }

  // ---- trust anchors
  bool need_trust = o.server ? (o.client_auth != "none") : o.verify;
  if (need_trust) {
    bool any = false;
    if (!o.ca_file.empty() || !o.ca_dir.empty()) {
      if (SSL_CTX_load_verify_locations(ctx, o.ca_file.empty() ? nullptr : o.ca_file.c_str(),
                                        o.ca_dir.empty() ? nullptr : o.ca_dir.c_str()) != 1) {
        err = tls_err("cannot load CA locations");
        return nullptr;
      }
      any = true;
    }
    if (!o.ca_data.empty()) {
      if (!load_pem_bundle_into_store(SSL_CTX_get_cert_store(ctx), o.ca_data)) {
        err = tls_err("cannot parse CA data");
        return nullptr;
      }
      any = true;
    }
    if (!any && o.use_system_store && !o.server) {
      if (!load_system_store(ctx)) {
        err = Error::make(ErrorKind::tls, "no system trust store found; pass ca_file/ca_data");
        return nullptr;
      }
    }
  }

  if (o.server) {
    if (o.client_auth == "required") {
      SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
    } else if (o.client_auth == "optional") {
      SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
    } else if (o.client_auth == "none") {
      SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
    } else {
      err = Error::make(ErrorKind::invalid, "client_auth must be none, optional or required");
      return nullptr;
    }
    if (o.client_auth != "none" && !o.ca_file.empty()) {
      if (auto* names = SSL_load_client_CA_file(o.ca_file.c_str())) SSL_CTX_set_client_CA_list(ctx, names);
      ERR_clear_error();
    }
    if (!o.alpn.empty()) SSL_CTX_set_alpn_select_cb(ctx, alpn_select_cb, tc.get());
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_SERVER);
  } else {
    SSL_CTX_set_verify(ctx, o.verify ? SSL_VERIFY_PEER : SSL_VERIFY_NONE, nullptr);
    if (!o.alpn.empty()) {
      std::string w = wire_alpn(o.alpn);
      SSL_CTX_set_alpn_protos(ctx, reinterpret_cast<const uint8_t*>(w.data()), w.size());
    }
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT);
  }

  // ---- own identity
  if (!o.pkcs12_file.empty() || !o.pkcs12_data.empty()) {
    std::string data = o.pkcs12_data;
    if (data.empty() && !read_file(o.pkcs12_file, data)) {
      err = Error::make(ErrorKind::tls, "cannot read PKCS#12 file: " + o.pkcs12_file);
      return nullptr;
    }
    if (!load_pkcs12(ctx, data, o.pkcs12_password, err)) return nullptr;
  } else if (!o.cert_file.empty() || !o.cert_data.empty()) {
    std::string cert = o.cert_data, key = o.key_data;
    if (cert.empty() && !read_file(o.cert_file, cert)) {
      err = Error::make(ErrorKind::tls, "cannot read certificate file: " + o.cert_file);
      return nullptr;
    }
    if (key.empty() && !o.key_file.empty() && !read_file(o.key_file, key)) {
      err = Error::make(ErrorKind::tls, "cannot read key file: " + o.key_file);
      return nullptr;
    }
    if (!load_pem_identity(ctx, cert, key, o.key_password, err)) return nullptr;
  } else if (o.server) {
    err = Error::make(ErrorKind::invalid, "a server TLS context needs a certificate and key");
    return nullptr;
  }

  for (auto& pin : o.pins_sha256) {
    std::string s = pin;
    if (s.rfind("sha256/", 0) == 0) s = s.substr(7);
    uint8_t out[64];
    size_t outlen = 0;
    if (EVP_DecodeBase64(out, &outlen, sizeof(out), reinterpret_cast<const uint8_t*>(s.data()),
                         s.size()) != 1 ||
        outlen != SHA256_DIGEST_LENGTH) {
      err = Error::make(ErrorKind::invalid, "invalid certificate pin (expect base64 SHA-256): " + pin);
      return nullptr;
    }
    tc->pins_raw_.emplace_back(reinterpret_cast<char*>(out), outlen);
  }

  if (!o.keylog_file.empty()) {  // last: a context that fails creates no file
    const int fd = open_keylog(o.keylog_file, err);
    if (fd < 0) return nullptr;
    tc->keylog_fd_ = fd;
    SSL_CTX_set_keylog_callback(ctx, keylog_cb);
  }
  return tc;
}

bool TlsContext::prepare_client(SSL* ssl, const std::string& host, Error& err) const {
  asio::error_code ec;
  (void)asio::ip::make_address(host, ec);
  const bool is_ip = !ec;
  if (!is_ip && !host.empty()) SSL_set_tlsext_host_name(ssl, host.c_str());
  if (opts_.verify && opts_.check_hostname) {
    X509_VERIFY_PARAM* param = SSL_get0_param(ssl);
    X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    int rc = is_ip ? X509_VERIFY_PARAM_set1_ip_asc(param, host.c_str())
                   : X509_VERIFY_PARAM_set1_host(param, host.data(), host.size());
    if (rc != 1) {
      err = tls_err("cannot set verification host");
      return false;
    }
  }
  return true;
}

bool TlsContext::verify_peer(SSL* ssl, Error& err) const {
  if (pins_raw_.empty()) return true;
  X509* leaf = SSL_get_peer_certificate(ssl);
  if (!leaf) {
    err = Error::make(ErrorKind::tls, "certificate pinning: no peer certificate");
    return false;
  }
  uint8_t* der = nullptr;
  int len = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(leaf), &der);
  X509_free(leaf);
  if (len <= 0) {
    err = Error::make(ErrorKind::tls, "certificate pinning: cannot encode public key");
    return false;
  }
  uint8_t digest[SHA256_DIGEST_LENGTH];
  SHA256(der, static_cast<size_t>(len), digest);
  OPENSSL_free(der);
  for (auto& p : pins_raw_)
    if (CRYPTO_memcmp(p.data(), digest, sizeof(digest)) == 0) return true;
  err = Error::make(ErrorKind::tls, "certificate pinning: public key does not match any pin");
  return false;
}

TlsInfo TlsContext::info(SSL* ssl) {
  TlsInfo i;
  if (!ssl) return i;
  i.version = SSL_get_version(ssl);
  if (const SSL_CIPHER* c = SSL_get_current_cipher(ssl)) i.cipher = SSL_CIPHER_get_name(c);
  const unsigned char* a = nullptr;
  unsigned int alen = 0;
  SSL_get0_alpn_selected(ssl, &a, &alen);
  if (a) i.alpn.assign(reinterpret_cast<const char*>(a), alen);
  if (const char* sn = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name)) i.sni = sn;
  i.session_reused = SSL_session_reused(ssl) == 1;
  if (STACK_OF(X509)* chain = SSL_get_peer_full_cert_chain(ssl)) {
    for (size_t k = 0; k < sk_X509_num(chain); ++k) {
      uint8_t* der = nullptr;
      int len = i2d_X509(sk_X509_value(chain, k), &der);
      const std::unique_ptr<uint8_t, DerDel> owner(der);  // also if there is no memory for the copy
      if (len > 0) i.peer_chain_der.emplace_back(reinterpret_cast<char*>(der), static_cast<size_t>(len));
    }
  }
  if (!i.peer_chain_der.empty()) i.peer_cert_der = i.peer_chain_der.front();
  return i;
}

}  // namespace wh
