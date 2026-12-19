// TEMPORARY stub, replaced by the real HTTP/3 implementation.
#include "http3/client_conn.hpp"
#include "http3/server.hpp"
namespace wh {
Error Http3Listener::create(std::shared_ptr<ServerCore>, IoThread&, const std::string&, uint16_t,
                            std::shared_ptr<TlsContext>, bool, std::shared_ptr<Http3Listener>&) {
  return Error::make(ErrorKind::internal, "HTTP/3 not built yet");
}
void connect_h3(IoThread& io, const Origin&, uint16_t, std::shared_ptr<TlsContext>, const ClientConnLimits&,
                double, std::weak_ptr<ConnOwner>, H3ConnectCb cb) {
  io.submit([cb] { cb(nullptr, Error::make(ErrorKind::internal, "HTTP/3 not built yet")); });
}
}  // namespace wh
