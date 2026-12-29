// wirehawk core: client request/response model shared by HTTP/1.1, HTTP/2
// and HTTP/3 client connections.
#pragma once

#include <algorithm>
#include <atomic>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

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
  // Pinned connect addresses (numeric, canonical, in dial order; see
  // set_pin). Non-empty: the connection goes to exactly these addresses
  // without a DNS lookup, while TLS SNI, certificate verification and the
  // Host header keep using `host`. Through a proxy, the tunnel (CONNECT or
  // SOCKS5) is opened to pin[0] instead of the name. Not part of key(): the
  // pool hands a pinned request only a connection whose peer is in `pin`.
  std::vector<std::string> pin;
  // pin joined with ',' (set_pin): groups the dials that may serve a request.
  // The pool prefixes it for ClientRequest::version and ::fresh_connection.
  std::string pin_id;
  std::string key() const { return scheme + "://" + host + ":" + std::to_string(port); }
  // A connection to `peer` (canonical address; "" = unknown) may carry this request.
  bool allows_peer(const std::string& peer) const;
  bool secure() const { return scheme == "https" || scheme == "wss"; }
  // Host header / :authority value (brackets IPv6, omits default port)
  std::string authority() const;
};

// Most pinned addresses per request (more are refused).
inline constexpr size_t kMaxPinnedAddresses = 64;

// Set `o.pin` from numeric addresses (IPv4, IPv6, IPv6 with a scope id;
// no brackets, no port): each is parsed, IPv4-mapped IPv6 becomes IPv4,
// duplicates are dropped and the order is kept. Anything else (a name, an
// empty string, too many entries) is ErrorKind::invalid. No DNS lookup.
Error set_pin(Origin& o, const std::vector<std::string>& addresses);
// Parse one pinned address (as stored by set_pin). Fails closed: callers
// must not dial anything when `ec` is set.
asio::ip::address pinned_address(const std::string& a, asio::error_code& ec);
// `a` as set_pin stores addresses (IPv4-mapped IPv6 as IPv4).
std::string canonical_address(const asio::ip::address& a);

// One outstanding demand per request. A zero-length payload ends the body.
// The producer hands the continuation back to the connection's I/O thread.
struct Upload {
  virtual ~Upload() = default;
  virtual void pull(IoThread& io, std::function<void(Payload)> consume) = 0;
  virtual bool detach_for_retry() = 0;
  // The producer needs nobody waiting for the response: hand its head over at
  // once, also while the body is still being sent.
  virtual bool early_response() const noexcept { return false; }
  // The request has ended, successfully or not: the connection and its I/O
  // thread may go away. On that thread, or where the request is dropped.
  virtual void ended() {}
  std::string length;  // empty for unknown size
};

struct WebSocketOpening;

struct ClientRequest {
  std::shared_ptr<Upload> upload;
  std::string method = "GET";
  Origin origin;
  std::string target = "/";  // path + query (origin-form)
  Headers headers;           // excluding Host / framing headers
  Payload body;
  bool has_body = false;
  double connect_timeout = 10.0;
  double read_timeout = 30.0;  // idle gap while waiting for response bytes
  double write_timeout = 30.0;
  double pool_timeout = 30.0;  // waiting for a free connection
  // Deadline for the whole exchange, from submission until the last body
  // byte (streamed bodies included), across connect retries. 0 = none.
  double total_timeout = 0.0;
  bool stream = false;  // false: buffer the whole body natively
  bool decompress = true;
  uint64_t max_body_size = 0;                        // buffered mode limit (0 = unlimited)
  uint64_t max_decoded_size = 256ull * 1024 * 1024;  // decompressed output cap, both modes (0 = unlimited)
  int version = 0;                                   // 0 = negotiate, 1 = HTTP/1.1 only, 2 = require h2, 3 = h3
  // A connection opened for this request alone, closed once it ended: never
  // a pooled one, which the server may be closing (bodies that can be sent
  // only once).
  bool fresh_connection = false;
  // The opening handshake of a WebSocket (Pool::websocket()): needs a connection of its own, which leaves the pool
  // with the end of the handshake.
  std::shared_ptr<WebSocketOpening> websocket;
};

class ResponseBody;

struct ClientResponse {
  int status = 0;
  std::string reason;
  std::string version;  // "1.1", "2", "3"
  Headers headers;
  std::string body;                      // buffered mode
  std::shared_ptr<ResponseBody> stream;  // streaming mode
  std::shared_ptr<const TlsInfo> tls;
  std::string remote_address;
  uint16_t remote_port = 0;
};

// Calls back a caller, whose own lack of memory in there is nothing that whoever calls could do something about: the
// connection and the pool go on.
template <class Cb, class... Args>
void tell(Cb& cb, Args&&... args) {
  try {
    cb(std::forward<Args>(args)...);
  } catch (const std::bad_alloc&) {
  }
}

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
  // An owner of the I/O thread (Engine): the application may hold the body past the client's end.
  // Set before the body is handed out; released once the body is over.
  void set_keepalive(std::shared_ptr<void> k);
  // Cancelled, or ended and read to the end. Nothing of the body changes any more, and the I/O
  // thread may be gone. In post(), or on the I/O thread.
  bool over() const noexcept { return cancelled_ || (eof_ && chunks_.empty()); }

  // ---- consumer side (thread-safe). Callbacks run on the I/O thread; once the body is over, on
  // the calling thread before the call returns.
  void read(ChunkCb cb);
  void cancel();
  // Runs `f` on the I/O thread, never inside this call; once the body is over, here and now.
  template <class F>
  void post(F&& f) {
    std::function<void()> task = std::forward<F>(f);
    if (!submit(task)) task();
  }
  // On the I/O thread, while the body is not over(); from elsewhere, post().
  IoThread& io() noexcept { return io_; }

 private:
  // Queues `task` on the I/O thread. False, and `task` is as before: the body is over.
  bool submit(std::function<void()>& task);
  // In a fork() child of the process that made the body.
  bool inherited() const noexcept { return fork_ != fork_generation(); }
  // Whether the caller is on the I/O thread, and the body still uses that.
  bool in_thread();
  void pump();
  void tell_end(ChunkCb& cb) const;
  void release_if_over();
  const unsigned fork_ = fork_generation();
  // Guards the two fields below, never held while a callback runs. A loop that was stopped destroys a
  // task under it: whoever submits one keeps what it holds, so that nothing ends there.
  std::mutex mu_;
  std::shared_ptr<void> keepalive_;  // null: whoever made the body sees to it (or it is released)
  bool released_ = false;            // the body is over: no use of io_ from now on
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

// A pool's responses that move much data right now (any thread reads it).
using BulkCounter = std::shared_ptr<std::atomic<uint32_t>>;

// A request in flight. Connections drive it through deliver_* calls on the
// I/O thread; it handles decompression, buffering, limits and the callback.
class PendingRequest : public std::enable_shared_from_this<PendingRequest> {
 public:
  // If it throws (out of memory), `r` and `cb` stay with the caller.
  PendingRequest(IoThread& io, ClientRequest&& r, ResponseCb&& cb);
  ~PendingRequest();

  ClientRequest req;
  IoThread& io;

  // ---- called by connections
  // Returns false when the request has been failed (e.g. bad encoding).
  bool deliver_head(int status, Headers headers, const char* version, std::shared_ptr<const TlsInfo> tls,
                    const std::string& addr, uint16_t port, std::string reason = {});
  // No more of the body will be sent: a streamed response may go to the caller.
  void upload_complete();
  // About to be sent again, body included.
  void restart_upload() { upload_complete_ = producing_ = sending_ = held_back_ = false; }
  // The producer of the upload was asked for a chunk and hasn't answered yet.
  bool producing() const noexcept { return producing_; }
  // The caller is slow, so the server may be unable to send more: its silence
  // doesn't count until the caller takes more. release() tells if it was held.
  void hold_back() noexcept { held_back_ = true; }
  bool release() noexcept { return std::exchange(held_back_, false); }
  bool held_back() const noexcept { return held_back_; }
  // The request starts to go out, or has gone out, with its body if that is
  // complete. Chunks of an upload are tracked by await_write() and
  // await_producer().
  void request_starts() noexcept { sending_ = true; }
  void request_sent() noexcept { sending_ = false; }
  bool sending() const noexcept { return sending_; }
  // Arms the deadline for what the exchange waits for now. While a part of the
  // body goes out, that is the server taking it. Otherwise the server speaks
  // next, or nobody has to: only the total deadline bounds the producer, unless
  // the caller already has the response and waits for the server.
  void arm_deadline() {
    if (sending_)
      arm_write_deadline();
    else if (held_back_ || (producing_ && !with_caller()))
      deadline.clear();
    else
      deadline.expire_after(req.read_timeout);
  }
  void await_producer() {
    producing_ = true;
    sending_ = false;
    arm_deadline();
  }
  // Bytes of the response arrived: wait this long for the next ones. Not while
  // the caller gets the response only after the upload: the producer decides.
  // What arrives while the caller is slow changes nothing. Neither does what
  // comes before the final head (an interim response, a part of the head) while
  // the request goes out: the server takes nothing of it that way.
  void server_spoke() {
    if (!held_back_ && (!sending_ || head_delivered())) arm_deadline();
  }
  // The upload has ended: the server speaks next.
  void producer_done() { producing_ = sending_ = false; }
  // The server takes no more of the body, and the rest never goes out.
  void upload_dropped() {
    producer_done();
    arm_deadline();
    // A streamed response held back for the upload: the caller has to read it,
    // or reading would pause for good once enough of it is queued.
    upload_complete();
  }
  // A chunk of the upload goes out now.
  void await_write() {
    producing_ = false;
    sending_ = true;
    arm_deadline();
  }
  // The shorter one of the timeouts that bound a stall of the server (0: none).
  double stall_timeout() const {
    const double read = std::max(req.read_timeout, 0.0), write = std::max(req.write_timeout, 0.0);
    return read > 0 && write > 0 ? std::min(read, write) : std::max(read, write);
  }
  // What an expired deadline of this request means.
  Error timeout_error() const {
    if (sending_ && !head_delivered())
      return Error::make(ErrorKind::timeout, "write timeout", ErrorDetail::write_timeout);
    return Error::make(ErrorKind::timeout, "read timeout", ErrorDetail::read_timeout);
  }
  bool deliver_data(const char* data, size_t n);
  void deliver_end(Error err);
  void fail(Error err);
  // The handshake of a WebSocket succeeded: ends the request with the answer to it.
  void upgraded(std::shared_ptr<ClientResponse> answer);
  // Abandon the request (the application cancelled it): run the
  // connection's abort hook (HTTP/1.1 closes the connection, HTTP/2 and
  // HTTP/3 reset the stream), then fail it with ErrorKind::cancelled.
  void cancel();
  // The total deadline expired: fail the request with a total timeout,
  // then abandon it on the wire (as cancel() does).
  void expire_total();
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
  // ---- pool side, while the request waits for a connection (I/O thread)
  std::string key;  // Origin::key() of `req`
  // Enqueue order (Pool::queue_seq_): a dial fails only requests that were
  // already waiting when it started.
  uint64_t queue_seq = 0;
  // Where the pool timeout (plus connect timeout) of this wait ends.
  Clock::time_point wait_until = Clock::time_point::max();
  // A dial now serves this request (its own or a shared one): `deadline`
  // runs its connect timeout, and its expiry is a connect timeout.
  bool dialing = false;
  // Counts this response while its body moves much data (count_bulk()).
  BulkCounter bulk;
  // Its part in the pool's connection limits, until it ends (PoolSlots).
  std::shared_ptr<void> slot;
  // Read deadline management (pool: the wait for a connection)
  Deadline deadline;
  // ClientRequest::total_timeout (armed by the pool, never moved)
  Deadline total_deadline;

 private:
  // This much of a body within one interval is work for its I/O thread. Event
  // streams, small answers and readers that pause don't get there, or leave
  // again after a quiet interval.
  static constexpr uint64_t kBulkBytes = 256 * 1024;
  static constexpr double kBulkInterval = 1;  // seconds

  // The caller was given the response, which is not held back for the upload.
  bool with_caller() const {
    return req.stream && head_delivered() && (!req.upload || upload_complete_ || req.upload->early_response());
  }
  void arm_write_deadline() {
    const double read = req.read_timeout, write = req.write_timeout;
    if (!head_delivered())
      deadline.expire_after(write);
    else if ((held_back_ && with_caller()) || read <= 0 || write <= 0)
      deadline.clear();  // the caller is slow, or one of the two is off
    else
      deadline.expire_after(std::max(read, write));  // the exchange is a read as well
  }

  void fire(Error err);
  void count_bulk(size_t n);
  void leave_bulk() noexcept;
  void end_upload();
  ResponseCb cb_;
  std::shared_ptr<ClientResponse> resp_;
  std::unique_ptr<ContentDecoder> decoder_;
  uint64_t received_ = 0;
  size_t announced_ = 0;  // Content-Length of a body to buffer as it is, at most max_body_size; 0: unknown
  bool in_bulk_ = false;
  uint64_t interval_bytes_ = 0;
  Clock::time_point interval_start_{};
  std::unique_ptr<Deadline> bulk_quiet_;  // made for the first large body
  bool finished_ = false;
  bool upload_complete_ = false;
  bool producing_ = false;
  bool sending_ = false;
  bool held_back_ = false;
  bool fired_ = false;
  bool cancelled_ = false;
  std::function<void()> abort_;
};

}  // namespace wh
