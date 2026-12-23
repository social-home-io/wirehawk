#include "net/transport.hpp"

namespace wh {

std::string Transport::remote_address() {
  if (peer_) return peer_->address().to_string();
  asio::error_code ec;
  auto ep = socket().remote_endpoint(ec);
  return ec ? std::string() : ep.address().to_string();
}

uint16_t Transport::remote_port() {
  if (peer_) return peer_->port();
  asio::error_code ec;
  auto ep = socket().remote_endpoint(ec);
  return ec ? 0 : ep.port();
}

std::string Transport::local_address() {
  asio::error_code ec;
  auto ep = socket().local_endpoint(ec);
  return ec ? std::string() : ep.address().to_string();
}

namespace {
SSL_CTX* up_ref(SSL_CTX* c) {
  SSL_CTX_up_ref(c);
  return c;
}
}  // namespace

TlsTransport::TlsTransport(IoThread& io, tcp::socket s, std::shared_ptr<TlsContext> ctx,
                           std::optional<tcp::endpoint> peer)
    : Transport(io, std::move(peer)),
      ctx_(std::move(ctx)),
      asio_ctx_(up_ref(ctx_->native())),
      stream_(std::move(s), asio_ctx_) {}

void TlsTransport::handshake(asio::ssl::stream_base::handshake_type type,
                             std::function<void(const asio::error_code&)> cb) {
  stream_.async_handshake(type, std::move(cb));
}

void TlsTransport::shutdown(std::function<void()> done) {
  auto self = std::static_pointer_cast<TlsTransport>(shared_from_this());
  auto timer = std::make_shared<asio::steady_timer>(io_.context());
  timer->expires_after(std::chrono::seconds(2));
  timer->async_wait([self](const asio::error_code& ec) {
    if (!ec) self->close();
  });
  stream_.async_shutdown([self, timer, done = std::move(done)](const asio::error_code&) {
    timer->cancel();
    self->close();
    if (done) done();
  });
}

void TlsTransport::send_close_notify(std::function<void()> done) {
  // Behave as if the peer's close_notify had arrived: SSL_shutdown() then
  // only writes ours and reports completion, so the shutdown operation ends
  // once it is written instead of reading (and waiting) for the peer's.
  SSL* s = stream_.native_handle();
  SSL_set_shutdown(s, SSL_get_shutdown(s) | SSL_RECEIVED_SHUTDOWN);
  auto self = std::static_pointer_cast<TlsTransport>(shared_from_this());
  stream_.async_shutdown([self, done = std::move(done)](const asio::error_code&) { done(); });
}

}  // namespace wh
