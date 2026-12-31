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
  // and ALPN {"h3"}; the listener configures it for ngtcp2. With `socket` (not -1), use a duplicate of that UDP
  // socket, which is bound to addr:port already.
  static Error create(std::shared_ptr<ServerCore> core, IoThread& io, const std::string& addr, uint16_t port,
                      std::shared_ptr<TlsContext> tls, bool reuse_port, bool v6_only, int socket,
                      std::shared_ptr<Http3Listener>& out);
  virtual ~Http3Listener() = default;
  // Configure `tls` (as for create()) for ngtcp2; a listener needs that done.
  static Error prepare_tls(const std::shared_ptr<TlsContext>& tls);
  // Use `tls`, prepared, for new connections. Thread-safe.
  virtual void set_tls(std::shared_ptr<TlsContext> tls) = 0;
  virtual void start() = 0;  // thread-safe
  // Thread-safe; graceful (GOAWAY) then close. The socket closes with the last
  // connection; `token` is released then, or at once if the I/O thread is stopped.
  virtual void stop(std::shared_ptr<void> token) = 0;
  virtual uint16_t port() const noexcept = 0;
};

}  // namespace wh
