// wirehawk core: HTTP/2 client connection (nghttp2).
// CONTRACT: used by client/pool.cpp. Keep this public interface stable.
#pragma once

#include <memory>

#include "client/conn.hpp"
#include "net/transport.hpp"

namespace wh {

// Create and start an HTTP/2 client connection over an established
// transport (TLS with ALPN "h2", or plaintext prior knowledge).
std::shared_ptr<ClientConn> make_h2_client_conn(std::shared_ptr<Transport> t,
                                                std::shared_ptr<const TlsInfo> tls,
                                                const Origin& origin,
                                                const ClientConnLimits& limits,
                                                std::weak_ptr<ConnOwner> owner);

}  // namespace wh
