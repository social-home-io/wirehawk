// wirehawk core: one server-side request/response exchange, independent of
// the HTTP version that carries it.
#pragma once

#include <functional>
#include <memory>
#include <string>

#include "base/common.hpp"
#include "base/io.hpp"
#include "tls/tls.hpp"
#include "websocket/options.hpp"

namespace wh {

class WebSocket;

struct RequestHead {
  std::string method;
  std::string target;     // raw request-target (path + query)
  std::string scheme;     // "http" / "https"
  std::string authority;  // Host / :authority
  std::string protocol;   // :protocol of extended CONNECT (RFC 8441/9220)
  uint8_t version_major = 1;
  uint8_t version_minor = 1;
  Headers headers;
  int64_t content_length = -1;
  bool keep_alive = true;
  bool expect_continue = false;
  bool upgrade = false;  // HTTP/1.1 Upgrade request
};

struct PeerInfo {
  std::string address;
  uint16_t port = 0;
  std::string local_address;
  std::shared_ptr<const TlsInfo> tls;  // null for plaintext
};

class Exchange : public std::enable_shared_from_this<Exchange> {
 public:
  using DoneCb = std::function<void(Error)>;
  using ChunkCb = std::function<void(Payload chunk, bool eof, Error err)>;
  using WsCb = std::function<void(std::shared_ptr<WebSocket>, Error)>;

  explicit Exchange(IoThread& io) : io_(io) {}
  virtual ~Exchange() = default;

  RequestHead head;
  std::string body;            // complete body when body_complete
  bool body_complete = false;  // false: stream via read_body()
  PeerInfo peer;

  // All methods are thread-safe; callbacks run on the exchange's I/O thread.
  virtual void respond(int status, Headers headers, Payload body, DoneCb done) = 0;
  virtual void start_response(int status, Headers headers, DoneCb done) = 0;
  virtual void write(Payload chunk, DoneCb done) = 0;
  virtual void finish(Headers trailers, DoneCb done) = 0;
  virtual void read_body(ChunkCb cb) = 0;
  virtual void abort() = 0;
  virtual void accept_websocket(Headers headers, WsOptions opts, WsCb cb) = 0;
  virtual const char* http_version() const noexcept = 0;

  IoThread& io() noexcept { return io_; }

 protected:
  template <class F>
  void on_io(F&& f) {
    if (io_.in_thread())
      f();
    else
      io_.submit(std::forward<F>(f));
  }
  IoThread& io_;
};

using RequestHandler = std::function<void(std::shared_ptr<Exchange>)>;

}  // namespace wh
