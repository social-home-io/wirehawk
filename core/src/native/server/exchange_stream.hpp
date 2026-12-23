// wirehawk core: a ByteStream over one exchange's request body and response
// (an HTTP/2 or HTTP/3 extended-CONNECT tunnel, RFC 8441 / RFC 9220), used
// to run a WebSocket on a single stream.
#pragma once

#include <memory>

#include "net/stream.hpp"
#include "server/exchange.hpp"

namespace wh {

class ExchangeStream final : public ByteStream, public std::enable_shared_from_this<ExchangeStream> {
 public:
  // Call on the exchange's I/O thread once the 2xx response head is queued.
  // Disables the request-body read timeout (an idle tunnel is not a stalled
  // upload).
  explicit ExchangeStream(std::shared_ptr<Exchange> ex);
  void read_some(asio::mutable_buffer buf, IoCallback cb) override;
  void write(const std::vector<asio::const_buffer>& bufs, IoCallback cb) override;
  void close() override;
  // Resets the stream; the connection's other streams go on.
  void abort() override;
  void shutdown(std::function<void()> done) override;
  bool is_open() override { return open_ && ex_->attached(); }
  IoThread& io() noexcept override { return ex_->io(); }

 private:
  size_t take(asio::mutable_buffer buf);
  std::shared_ptr<Exchange> ex_;
  Payload cur_;  // body chunk partially handed to the reader
  size_t off_ = 0;
  bool eof_ = false;
  bool open_ = true;
};

}  // namespace wh
