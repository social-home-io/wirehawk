// wirehawk core: HTTP/1.1 client connection and WebSocket client handshake.
#pragma once

#include <llhttp.h>

#include <memory>
#include <mutex>
#include <string>

#include "client/conn.hpp"
#include "net/transport.hpp"
#include "websocket/websocket.hpp"

namespace wh {

struct H1ClientOptions {
  bool absolute_form = false;      // plain HTTP via an HTTP proxy
  std::string proxy_authorization;  // sent with absolute-form requests
  bool force_close = false;         // "Connection: close" and no reuse (PoolOptions)
  ClientConnLimits limits;
};

class H1ClientConn final : public ClientConn {
 public:
  H1ClientConn(std::shared_ptr<Transport> t, std::shared_ptr<const TlsInfo> tls, Origin origin,
               H1ClientOptions opts, std::weak_ptr<ConnOwner> owner);
  ~H1ClientConn() override;

  void start();
  const char* version() const noexcept override { return "1.1"; }
  bool multiplexed() const noexcept override { return false; }
  size_t active() const noexcept override { return cur_ ? 1 : 0; }
  size_t capacity() const noexcept override { return 1; }
  bool usable() const noexcept override { return !closed_ && !cur_ && !writing_ && keep_alive_; }
  void submit(std::shared_ptr<PendingRequest> pr) override;
  void close() override;

 private:
  friend struct H1ClientCallbacks;
  // Each step of the connection that something else than the pool begins.
  template <class F>
  void step(F&& f) {
    try {
      f();
    } catch (const std::bad_alloc&) {
      out_of_memory();
    }
  }
  // Nobody would go on with what a step was about to do: the connection ends, and its request.
  void out_of_memory();
  void pull_upload();
  void write_failed(Error e);
  void do_read();
  void watch_taken();
  double body_timeout() const;
  // Not while a write is under way: its deadline runs.
  void on_read(const asio::error_code& ec, size_t n);
  void finish_response();
  void fail_current(Error e, bool close_conn);
  void shutdown(Error e);
  std::string serialize(const ClientRequest& r, Error& err);

  std::shared_ptr<Transport> t_;
  std::unique_ptr<TakenWatch> taken_;  // made for the first request with a body
  std::shared_ptr<const TlsInfo> tls_;
  H1ClientOptions opts_;
  std::string remote_addr_;
  uint16_t remote_port_ = 0;

  llhttp_t parser_{};
  std::unique_ptr<char[]> rbuf_;
  size_t rcap_ = 64 * 1024;
  bool reading_ = false;
  bool closed_ = false;
  bool keep_alive_ = true;
  bool head_done_ = false;
  bool writing_ = false;  // request bytes still being written (write vs read timeout)
  bool got_bytes_ = false;
  Error write_error_;  // sending the request failed; reported if no response arrived before
  uint64_t served_ = 0;

  std::string field_, value_, reason_;
  Headers headers_;
  size_t head_bytes_ = 0;
  std::shared_ptr<PendingRequest> cur_;
  std::string out_head_;
};

struct WsConnectResult {
  std::shared_ptr<WebSocket> ws;
  std::shared_ptr<ClientResponse> response;  // handshake response
  std::string subprotocol;
  std::string extensions;
};

// ClientRequest::websocket
struct WebSocketOpening {
  WsOptions opts;
  std::shared_ptr<WebSocketPlace> place;  // null: there is no limit
  WsConnectResult result;  // set before the request ends: also of a handshake that was answered, but failed

  // Any thread: nobody takes a result any more. Ends the session if there is one by now.
  void discard();
  // I/O thread: `ws` goes to the caller now. False: discard() came first, and the session is the callee's to end.
  bool deliver(const std::shared_ptr<WebSocket>& ws);

 private:
  std::mutex mu_;
  bool discarded_ = false;
  std::weak_ptr<WebSocket> session_;
};

// A connection for the handshake of one WebSocket. It is gone for its owner once that is over: the WebSocket has the
// transport then.
class WebSocketDial final : public ClientConn {
 public:
  WebSocketDial(std::shared_ptr<Transport> t, std::shared_ptr<const TlsInfo> tls, Origin origin,
                std::weak_ptr<ConnOwner> owner);
  ~WebSocketDial() override;

  const char* version() const noexcept override { return "1.1"; }
  bool multiplexed() const noexcept override { return false; }
  size_t active() const noexcept override { return cur_ ? 1 : 0; }
  size_t capacity() const noexcept override { return 1; }
  bool usable() const noexcept override { return t_ && !cur_; }
  void submit(std::shared_ptr<PendingRequest> pr) override;  // on the I/O thread
  void close() override;

 private:
  // Out of memory: the handshake fails.
  template <class F>
  void step(F&& f);
  void start();
  void answered(std::shared_ptr<WebSocket> ws, std::shared_ptr<ClientResponse> resp, std::string extensions, Error e);
  // Out of the pool. Returns the request, which has not ended.
  std::shared_ptr<PendingRequest> leave();

  IoThread& io_;
  std::shared_ptr<Transport> t_;  // null: it has left
  std::shared_ptr<const TlsInfo> tls_;
  std::shared_ptr<PendingRequest> cur_;
};

// Perform an RFC 6455 client handshake over `t` (already connected, TLS
// done). `req.headers` may carry Sec-WebSocket-Protocol, Origin, auth, ...
using WsHandshakeCb = std::function<void(std::shared_ptr<WebSocket>, std::shared_ptr<ClientResponse>,
                                         std::string extensions, Error)>;
void h1_websocket_handshake(std::shared_ptr<Transport> t, std::shared_ptr<const TlsInfo> tls,
                            const ClientRequest& req, WsOptions opts, WsHandshakeCb cb);

}  // namespace wh
