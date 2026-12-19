// TEMPORARY stub, replaced by the real HTTP/2 implementation.
#include "http2/client_conn.hpp"
#include "http2/server_session.hpp"
namespace wh {
struct H2ServerSession::Impl {};
H2ServerSession::H2ServerSession(std::shared_ptr<ServerCore>, std::shared_ptr<Transport> t,
                                 std::shared_ptr<const TlsInfo>) { t->close(); }
H2ServerSession::~H2ServerSession() = default;
void H2ServerSession::start(std::string) {}
void H2ServerSession::graceful_shutdown() {}
void H2ServerSession::force_close() {}
std::shared_ptr<ClientConn> make_h2_client_conn(std::shared_ptr<Transport>, std::shared_ptr<const TlsInfo>,
                                                const Origin&, const ClientConnLimits&, std::weak_ptr<ConnOwner>) {
  return nullptr;
}
}  // namespace wh
