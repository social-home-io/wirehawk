// wirehawk core: byte-stream transports (plain TCP and TLS over TCP).
#pragma once

#include <asio.hpp>
#include <asio/ssl.hpp>

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "base/io.hpp"
#include "net/stream.hpp"
#include "tls/tls.hpp"

namespace wh {

using tcp = asio::ip::tcp;

class Transport : public ByteStream, public std::enable_shared_from_this<Transport> {
 public:
  // `peer`: its address, if known already (accept() reports it). Without it
  // the socket is asked, which fails once the peer has reset the connection.
  explicit Transport(IoThread& io, std::optional<tcp::endpoint> peer = {}) : io_(io), peer_(std::move(peer)) {}
  ~Transport() override = default;

  // shutdown(): graceful close (TLS close_notify, then TCP shutdown),
  // bounded in time.
  virtual tcp::socket& socket() = 0;
  virtual SSL* ssl() { return nullptr; }
  // TLS: send close_notify without waiting for the peer's, leaving the
  // socket open (the caller may still half-close and read it); `done` runs
  // once it was written or failed. Plain TCP: `done` runs at once.
  virtual void send_close_notify(std::function<void()> done) { done(); }
  // A write failed, but what the peer sent before may still be read. Ends our
  // side of the connection, so that a peer that is still there closes it too.
  void stop_sending() {
    asio::error_code ec;
    socket().shutdown(tcp::socket::shutdown_send, ec);
  }

  IoThread& io() noexcept override { return io_; }
  std::string remote_address();
  uint16_t remote_port();
  std::string local_address();

  // Called on the I/O thread whenever a write in flight moves bytes, so a
  // write timeout can bound a stall rather than the whole write.
  void set_write_progress(std::function<void()> fn) {
    progress_ = fn ? std::make_shared<std::function<void()>>(std::move(fn)) : nullptr;
  }

 protected:
  // asio completion condition: transfer_all, reporting progress.
  struct ProgressCondition {
    std::shared_ptr<std::function<void()>> fn;
    size_t seen = 0;
    size_t operator()(const asio::error_code& ec, size_t n) {
      if (n != seen) {
        seen = n;
        (*fn)();
      }
      return ec ? 0 : 65536;  // asio::transfer_all()'s chunk limit
    }
  };
  template <class Stream>
  void write_on(Stream& s, const std::vector<asio::const_buffer>& bufs, IoCallback cb) {
    if (progress_)
      asio::async_write(s, bufs, ProgressCondition{progress_}, std::move(cb));
    else
      asio::async_write(s, bufs, std::move(cb));
  }

  IoThread& io_;
  const std::optional<tcp::endpoint> peer_;
  std::shared_ptr<std::function<void()>> progress_;
};

class TcpTransport final : public Transport {
 public:
  TcpTransport(IoThread& io, tcp::socket s, std::optional<tcp::endpoint> peer = {})
      : Transport(io, std::move(peer)), sock_(std::move(s)) {}
  void read_some(asio::mutable_buffer buf, IoCallback cb) override {
    sock_.async_read_some(buf, std::move(cb));
  }
  void write(const std::vector<asio::const_buffer>& bufs, IoCallback cb) override {
    write_on(sock_, bufs, std::move(cb));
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
  TlsTransport(IoThread& io, tcp::socket s, std::shared_ptr<TlsContext> ctx, std::optional<tcp::endpoint> peer = {});
  void handshake(asio::ssl::stream_base::handshake_type type,
                 std::function<void(const asio::error_code&)> cb);
  void read_some(asio::mutable_buffer buf, IoCallback cb) override {
    stream_.async_read_some(buf, std::move(cb));
  }
  void write(const std::vector<asio::const_buffer>& bufs, IoCallback cb) override {
    write_on(stream_, bufs, std::move(cb));
  }
  void close() override {
    asio::error_code ec;
    stream_.lowest_layer().close(ec);
  }
  void shutdown(std::function<void()> done) override;
  void send_close_notify(std::function<void()> done) override;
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
