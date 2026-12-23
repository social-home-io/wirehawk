// wirehawk core: forwards a server request to a client connection and the
// answer back, on the I/O threads. The language runtime decides twice per
// exchange (what to send, what to answer); no body chunk passes through it.
#pragma once

#include <atomic>
#include <functional>
#include <memory>
#include <mutex>

#include "client/pool.hpp"
#include "server/exchange.hpp"

namespace wh {

// The body of a server request as the body of a client request. Pull-driven:
// one chunk is read from the exchange when the client connection has written
// the one before, so a slow upstream slows the sender down (flow control).
//
// Runs on two I/O threads, the exchange's and the client connection's.
class ForwardBody final : public Upload, public std::enable_shared_from_this<ForwardBody> {
 public:
  explicit ForwardBody(std::shared_ptr<Exchange> ex) : ex_(std::move(ex)) {}
  // With the complete body, which the application has read.
  ForwardBody(std::shared_ptr<Exchange> ex, Payload body)
      : ex_(std::move(ex)), inline_(std::move(body)), attached_(true), whole_(true) {}

  // Fill in `r`'s body: inline if it arrived whole, else this as the upload.
  // An error: the body is over the exchange's cap.
  Error attach(ClientRequest& r);
  // The request that carries the body: cancelled when the body can't be
  // completed (a truncated body must not look whole) or the peer goes away.
  void bind(std::shared_ptr<RequestHandle> request);

  // Why the *exchange* ended the request, if it did (any thread).
  Error failure() const;

  // ---- Upload (the client connection's I/O thread)
  void pull(IoThread& io, std::function<void(Payload)> consume) override;
  bool detach_for_retry() override;
  bool early_response() const noexcept override { return true; }
  void ended() override;

 private:
  void on_chunk(Payload chunk, bool eof, Error err);
  void fail(Error e);
  void dispatch(Payload chunk);  // with mu_ held

  const std::shared_ptr<Exchange> ex_;
  Payload inline_;  // kept: a failed connect is retried with the same body
  mutable std::mutex mu_;
  std::shared_ptr<RequestHandle> request_;
  std::function<void(Payload)> consumer_;
  IoThread* io_ = nullptr;
  bool ended_ = false;     // the client request: `consumer_` and `io_` are gone for good
  bool attached_ = false;
  bool whole_ = false;     // `inline_` is the body, not (only) the upload
  bool reading_ = false;
  bool supplied_ = false;  // a connection took part of the body: no retry
  bool buffered_ = false;  // `pending_` waits for a connection to ask
  Payload pending_;
  Error failure_;
};

// How a relayed response ended.
struct RelayResult {
  // The peer went away (or takes no output): nobody is left to answer.
  bool peer_gone = false;
  // The upstream's response broke off. The exchange was aborted, so that the
  // peer doesn't take the part it got for the whole response.
  Error error;
};
using RelayCb = std::function<void(RelayResult)>;

// Send `status`, `headers` and the body from `body` as the response of `ex`.
// Reads the next chunk once the one before was written. Thread-safe; `done`
// runs exactly once, on an I/O thread. If the peer goes away first, `body` is
// cancelled, also while the upstream is silent.
void relay_response(std::shared_ptr<Exchange> ex, int status, Headers headers, std::shared_ptr<ResponseBody> body,
                    RelayCb done);

}  // namespace wh
