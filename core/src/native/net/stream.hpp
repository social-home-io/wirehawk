// wirehawk core: minimal bidirectional byte stream (TCP, TLS or an HTTP/2
// or HTTP/3 stream carrying a tunnel such as WebSocket).
#pragma once

#include <asio.hpp>

#include <functional>
#include <memory>
#include <vector>

#include "base/io.hpp"

namespace wh {

using IoCallback = std::function<void(const asio::error_code&, size_t)>;

class ByteStream {
 public:
  virtual ~ByteStream() = default;
  virtual void read_some(asio::mutable_buffer buf, IoCallback cb) = 0;
  virtual void write(const std::vector<asio::const_buffer>& bufs, IoCallback cb) = 0;
  virtual void close() = 0;
  // close(), without a wait for the output given to write(): the peer does not
  // take it. (On a stream whose close() ends it after that output.)
  virtual void abort() { close(); }
  virtual void shutdown(std::function<void()> done) = 0;
  // The close that follows tells the peer that the connection broke, if the stream has a way to.
  virtual void reset_on_close() {}
  // See Transport.
  virtual void set_on_lost(std::function<void()>) noexcept {}
  virtual bool is_open() = 0;
  virtual IoThread& io() noexcept = 0;
};

}  // namespace wh
