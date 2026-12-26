// wirehawk core: HTTP/2 server session (nghttp2).
// CONTRACT: used by server/server.cpp. Keep this public interface stable.
#pragma once

#include <memory>
#include <string>

#include "net/transport.hpp"
#include "server/server.hpp"

namespace wh {

class H2ServerSession final : public ServerConnection,
                              public std::enable_shared_from_this<H2ServerSession> {
 public:
  H2ServerSession(std::shared_ptr<ServerCore> core, std::shared_ptr<Transport> t,
                  std::shared_ptr<const TlsInfo> tls);
  ~H2ServerSession() override;
  // `initial` holds bytes already read from the socket (h2c preface sniffing).
  void start(std::string initial);
  void graceful_shutdown() override;  // GOAWAY, finish in-flight streams
  void force_close() override;
  // As H1ServerConn::give_up().
  void give_up();

  struct Impl;

 private:
  std::unique_ptr<Impl> impl_;
};

}  // namespace wh
