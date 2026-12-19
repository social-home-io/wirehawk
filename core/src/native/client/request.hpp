// wirehawk core: client request/response model shared by HTTP/1.1, HTTP/2
// and HTTP/3 client connections.
#pragma once

#include <deque>
#include <functional>
#include <memory>
#include <string>

#include "base/common.hpp"
#include "base/io.hpp"
#include "codec/decoder.hpp"
#include "net/deadline.hpp"
#include "tls/tls.hpp"

namespace wh {

struct Origin {
  std::string scheme;  // "http" | "https"
  std::string host;    // no brackets for IPv6
  uint16_t port = 0;
  std::string key() const { return scheme + "://" + host + ":" + std::to_string(port); }
  bool secure() const { return scheme == "https" || scheme == "wss"; }
  // Host header / :authority value (brackets IPv6, omits default port)
  std::string authority() const;
};

struct ClientRequest {
  std::string method = "GET";
  Origin origin;
  std::string target = "/";  // path + query (origin-form)
  Headers headers;           // excluding Host / framing headers
  Payload body;
  bool has_body = false;
  double connect_timeout = 10.0;
  double read_timeout = 30.0;   // idle gap while waiting for response bytes
  double write_timeout = 30.0;
  double pool_timeout = 30.0;   // waiting for a free connection
  bool stream = false;          // false: buffer the whole body natively
  bool decompress = true;
  uint64_t max_body_size = 0;   // buffered mode limit (0 = unlimited)
  uint64_t max_decoded_size = 256ull * 1024 * 1024;  // decompressed output cap, both modes (0 = unlimited)
  int version = 0;              // 0 = negotiate, 1 = HTTP/1.1 only, 2 = require h2, 3 = h3
};

class ResponseBody;

struct ClientResponse {
  int status = 0;
  std::string version;  // "1.1", "2", "3"
  Headers headers;
  std::string body;  // buffered mode
  std::shared_ptr<ResponseBody> stream;  // streaming mode
  std::shared_ptr<const TlsInfo> tls;
  std::string remote_address;
  uint16_t remote_port = 0;
};

using ResponseCb = std::function<void(std::shared_ptr<ClientResponse>, Error)>;
using ChunkCb = std::function<void(Payload chunk, bool eof, Error err)>;

// Streaming response body: the connection pushes, the user pulls.
class ResponseBody : public std::enable_shared_from_this<ResponseBody> {
 public:
  explicit ResponseBody(IoThread& io) : io_(io) {}

  // ---- connection side (I/O thread)
  void push(Payload p);
  void finish(Error err);
  bool wants_more() const noexcept { return queued_ < high_water_ && !cancelled_; }
  void set_on_drain(std::function<void()> fn) { on_drain_ = std::move(fn); }
  void set_on_cancel(std::function<void()> fn) { on_cancel_ = std::move(fn); }

  // ---- consumer side (thread-safe)
  void read(ChunkCb cb);
  void cancel();
  IoThread& io() noexcept { return io_; }

 private:
  void pump();
  IoThread& io_;
  std::deque<Payload> chunks_;
  size_t queued_ = 0;
  size_t high_water_ = 1024 * 1024;
  bool eof_ = false;
  bool cancelled_ = false;
  Error err_;
  ChunkCb waiter_;
  std::function<void()> on_drain_;
  std::function<void()> on_cancel_;
};

// A request in flight. Connections drive it through deliver_* calls on the
// I/O thread; it handles decompression, buffering, limits and the callback.
class PendingRequest : public std::enable_shared_from_this<PendingRequest> {
 public:
  PendingRequest(IoThread& io, ClientRequest r, ResponseCb cb);
  ~PendingRequest();

  ClientRequest req;
  IoThread& io;

  // ---- called by connections
  // Returns false when the request has been failed (e.g. bad encoding).
  bool deliver_head(int status, Headers headers, const char* version,
                    std::shared_ptr<const TlsInfo> tls, const std::string& addr, uint16_t port);
  bool deliver_data(const char* data, size_t n);
  void deliver_end(Error err);
  void fail(Error err);
  // Abandon the request (the application cancelled it): run the
  // connection's abort hook (HTTP/1.1 closes the connection, HTTP/2 and
  // HTTP/3 reset the stream), then fail it with ErrorKind::cancelled.
  void cancel();
  // Connection side: how to abandon this request on the wire. Cleared when
  // the request finishes or is re-queued.
  void set_abort(std::function<void()> fn) { abort_ = std::move(fn); }
  bool cancelled() const noexcept { return cancelled_; }
  bool done() const noexcept { return finished_; }
  bool head_delivered() const noexcept { return resp_ != nullptr; }
  // Backpressure for streaming mode: true when the connection may read more.
  bool wants_more() const;
  void set_on_drain(std::function<void()> fn);
  void set_on_cancel(std::function<void()> fn);
  // Connection-level: was any byte of this request written? (retry safety)
  bool sent_any = false;
  int retries = 0;
  // Read deadline management
  Deadline deadline;

 private:
  void fire(Error err);
  ResponseCb cb_;
  std::shared_ptr<ClientResponse> resp_;
  std::unique_ptr<ContentDecoder> decoder_;
  uint64_t received_ = 0;
  bool finished_ = false;
  bool fired_ = false;
  bool cancelled_ = false;
  std::function<void()> abort_;
};

}  // namespace wh
