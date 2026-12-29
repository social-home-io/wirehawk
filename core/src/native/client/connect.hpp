// wirehawk core: establishing a client connection (client/connect.cpp): the
// lookup, TCP with Happy Eyeballs or a Unix domain socket, proxy tunnels and
// TLS. Used by the connection pool, and by whatever else dials out.
#pragma once

#include <functional>
#include <memory>
#include <string>

#include "base/io.hpp"
#include "client/dns.hpp"
#include "client/request.hpp"
#include "net/transport.hpp"

namespace wh {

struct ProxyOptions {
  std::string scheme;  // "" (none) | "http" | "https" | "socks5" | "socks5h"
  std::string host;
  uint16_t port = 0;
  std::string authorization;  // Proxy-Authorization header value (HTTP proxies)
  std::string username;       // SOCKS5 user/pass auth
  std::string password;
  std::shared_ptr<TlsContext> tls;  // for https:// proxies
};

struct ConnectSpec {
  Origin origin;
  double timeout = 10.0;
  double happy_eyeballs_delay = 0.25;
  std::string local_address;
  // Not empty: connect to this Unix domain socket instead of the origin's
  // address. A path of at most kUnixPathMax bytes, or on Linux an abstract
  // name: a NUL and up to kUnixPathMax more bytes. No lookup, no proxy and no
  // local_address; `origin` still names the host for TLS. The transport
  // reports kUnixPeerAddress as its peer.
  std::string unix_path;
  std::shared_ptr<const ProxyOptions> proxy;
  bool force_tunnel = false;        // CONNECT even for plaintext origins (WebSocket)
  std::shared_ptr<TlsContext> tls;  // null: plaintext
  DnsUse dns;                       // no resolver: getaddrinfo (asio resolver)
};
using ConnectCb = std::function<void(std::shared_ptr<Transport>, std::shared_ptr<const TlsInfo>, Error)>;
// A connect that runs. On its I/O thread only.
struct ConnectAttempt {
  // End it now: the lookup, every socket and a TLS handshake that runs are
  // given up, and the callback is called once, from a later task, with
  // ErrorKind::cancelled. Nothing happens once the callback was called: it
  // runs once in every case.
  virtual void cancel() = 0;

 protected:
  ~ConnectAttempt() = default;
};
// TCP (+proxy) (+TLS) connect with Happy Eyeballs (RFC 8305), or a connect to
// a Unix domain socket (+TLS). Never blocks; on the thread of `io`. `cb` is
// called once on that thread, never from inside this call, unless the engine
// stops first: then it is destroyed there, uncalled. A name that does not
// resolve fails with ErrorKind::connect and ErrorDetail::resolve, addresses
// that cannot be reached with ErrorKind::connect and no detail, and the
// deadline (`timeout`, for the lookup and all the rest together) with
// ErrorKind::timeout. Out of memory: this throws and `cb` is never called, or `cb` gets
// no_memory_error(). However it ends, nothing of it is left open. The result
// is for cancel(), and expires when the attempt is over.
std::weak_ptr<ConnectAttempt> connect_transport(IoThread& io, ConnectSpec spec, ConnectCb cb);

// The longest path of a Unix domain socket, in bytes (sun_path less its NUL).
extern const size_t kUnixPathMax;
// `path` (ConnectSpec::unix_path) for a message: an abstract name as "@name".
std::string unix_path_shown(const std::string& path);

}  // namespace wh
