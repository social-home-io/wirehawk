// wirehawk core: HTTP/3 client connection (ngtcp2 + nghttp3).
// CONTRACT: used by client/pool.cpp. Keep this public interface stable.
#pragma once

#include <functional>
#include <memory>

#include "client/conn.hpp"
#include "client/dns.hpp"

namespace wh {

using H3ConnectCb = std::function<void(std::shared_ptr<ClientConn>, Error)>;

// Open a QUIC connection to origin.host:port (UDP) and complete the
// handshake. `tls` was created with TlsOptions.quic = true, ALPN {"h3"}.
// The callback runs on `io`. `dns`: the native resolver for the name (null:
// getaddrinfo); unused when the origin is pinned.
// Returns a function that gives the dial up, on `io`: the callback isn't
// called any more. (Empty when called on another thread.) On `io` the callback
// never runs before this returns.
std::function<void()> connect_h3(IoThread& io, const Origin& origin, uint16_t port, std::shared_ptr<TlsContext> tls,
                const ClientConnLimits& limits, double timeout, std::weak_ptr<ConnOwner> owner,
                DnsUse dns, H3ConnectCb cb);

}  // namespace wh
