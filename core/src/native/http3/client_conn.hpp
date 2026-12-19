// wirehawk core: HTTP/3 client connection (ngtcp2 + nghttp3).
// CONTRACT: used by client/pool.cpp. Keep this public interface stable.
#pragma once

#include <functional>
#include <memory>

#include "client/conn.hpp"

namespace wh {

using H3ConnectCb = std::function<void(std::shared_ptr<ClientConn>, Error)>;

// Open a QUIC connection to origin.host:port (UDP) and complete the
// handshake. `tls` was created with TlsOptions.quic = true, ALPN {"h3"}.
// The callback runs on `io`.
void connect_h3(IoThread& io, const Origin& origin, uint16_t port, std::shared_ptr<TlsContext> tls,
                const ClientConnLimits& limits, double timeout, std::weak_ptr<ConnOwner> owner,
                H3ConnectCb cb);

}  // namespace wh
