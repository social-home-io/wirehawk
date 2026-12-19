// wirehawk core: HTTP/3 (QUIC) server listener (ngtcp2 + nghttp3).
// CONTRACT: used by server/server.cpp. Keep this public interface stable.
#pragma once

#include <memory>
#include <string>

#include "server/server.hpp"

namespace wh {

class Http3Listener : public std::enable_shared_from_this<Http3Listener> {
 public:
  // Bind a UDP socket on addr:port. `tls` was created with TlsOptions.quic = true
  // and ALPN {"h3"}; the listener configures it for ngtcp2.
  static Error create(std::shared_ptr<ServerCore> core, IoThread& io, const std::string& addr,
                      uint16_t port, std::shared_ptr<TlsContext> tls, bool reuse_port,
                      std::shared_ptr<Http3Listener>& out);
  virtual ~Http3Listener() = default;
  virtual void start() = 0;  // thread-safe
  virtual void stop() = 0;   // thread-safe; graceful (GOAWAY) then close
  virtual uint16_t port() const noexcept = 0;
};

}  // namespace wh
