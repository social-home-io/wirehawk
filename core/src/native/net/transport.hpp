// wirehawk core: byte-stream transports (plain TCP and TLS over TCP).
#pragma once

#include <asio.hpp>
#include <asio/ssl.hpp>

#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "base/io.hpp"
#include "net/stream.hpp"
#include "tls/tls.hpp"

namespace wh {

using tcp = asio::ip::tcp;

class Transport : public ByteStream, public std::enable_shared_from_this<Transport> {
 public:
  explicit Transport(IoThread& io) : io_(io) {}
  virtual ~Transport() = default;

  virtual void read_some(asio::mutable_buffer buf, IoCallback cb) = 0;
  virtual void write(const std::vector<asio::const_buffer>& bufs, IoCallback cb) = 0;
  virtual void close() = 0;
  // Graceful close (TLS close_notify, then TCP shutdown), bounded in time.
  virtual void shutdown(std::function<void()> done) = 0;
  virtual tcp::socket& socket() = 0;
  virtual SSL* ssl() { return nullptr; }
  virtual bool is_open() = 0;

  IoThread& io() noexcept override { return io_; }
  std::string remote_address();
  uint16_t remote_port();
  std::string local_address();

 protected:
  IoThread& io_;
};

class TcpTransport final : public Transport {
 public:
  TcpTransport(IoThread& io, tcp::socket s) : Transport(io), sock_(std::move(s)) {}
  void read_some(asio::mutable_buffer buf, IoCallback cb) override {
    sock_.async_read_some(buf, std::move(cb));
  }
  void write(const std::vector<asio::const_buffer>& bufs, IoCallback cb) override {
    asio::async_write(sock_, bufs, std::move(cb));
  }
  void close() override {
    asio::error_code ec;
    sock_.close(ec);
  }
  void shutdown(std::function<void()> done) override {
    asio::error_code ec;
    sock_.shutdown(tcp::socket::shutdown_send, ec);
    sock_.close(ec);
    if (done) done();
  }
  tcp::socket& socket() override { return sock_; }
  bool is_open() override { return sock_.is_open(); }

 private:
  tcp::socket sock_;
};

class TlsTransport final : public Transport {
 public:
  TlsTransport(IoThread& io, tcp::socket s, std::shared_ptr<TlsContext> ctx);
  void handshake(asio::ssl::stream_base::handshake_type type,
                 std::function<void(const asio::error_code&)> cb);
  void read_some(asio::mutable_buffer buf, IoCallback cb) override {
    stream_.async_read_some(buf, std::move(cb));
  }
  void write(const std::vector<asio::const_buffer>& bufs, IoCallback cb) override {
    asio::async_write(stream_, bufs, std::move(cb));
  }
  void close() override {
    asio::error_code ec;
    stream_.lowest_layer().close(ec);
  }
  void shutdown(std::function<void()> done) override;
  tcp::socket& socket() override { return stream_.next_layer(); }
  SSL* ssl() override { return stream_.native_handle(); }
  bool is_open() override { return stream_.lowest_layer().is_open(); }
  const std::shared_ptr<TlsContext>& context() const { return ctx_; }

 private:
  std::shared_ptr<TlsContext> ctx_;
  asio::ssl::context asio_ctx_;
  asio::ssl::stream<tcp::socket> stream_;
};

}  // namespace wh
