// wirehawk core: client connection interface implemented by HTTP/1.1,
// HTTP/2 and HTTP/3 client connections. All methods run on the pool's I/O
// thread.
#pragma once

#include <memory>
#include <string>

#include "client/request.hpp"

namespace wh {

class ClientConn;

// Implemented by the pool; connections report state changes through it.
class ConnOwner {
 public:
  virtual ~ConnOwner() = default;
  // The connection can take (more) requests.
  virtual void conn_available(ClientConn* c) = 0;
  // The connection is gone (closed, GOAWAY drained, error).
  virtual void conn_closed(ClientConn* c) = 0;
  // Alt-Svc advertisement seen on a response (for HTTP/3 discovery).
  virtual void alt_svc(const Origin& o, const std::string& value) = 0;
  // A request failed on a reused connection before any response byte
  // arrived (stale keep-alive). Returns true if the owner re-queued it.
  virtual bool retry(std::shared_ptr<PendingRequest> /*pr*/) { return false; }
};

struct ClientConnLimits {
  size_t max_header_size = 64 * 1024;
  size_t max_headers = 256;
  // HTTP/2
  uint32_t h2_initial_window_size = 4 * 1024 * 1024;
  uint32_t h2_connection_window_size = 16 * 1024 * 1024;
  uint32_t h2_max_header_list_size = 64 * 1024;
  // HTTP/3
  uint64_t h3_initial_max_data = 16 * 1024 * 1024;
  uint64_t h3_initial_max_stream_data = 4 * 1024 * 1024;
  double h3_idle_timeout = 30.0;
};

class ClientConn : public std::enable_shared_from_this<ClientConn> {
 public:
  virtual ~ClientConn() = default;

  virtual const char* version() const noexcept = 0;  // "1.1", "2", "3"
  virtual bool multiplexed() const noexcept = 0;
  virtual size_t active() const noexcept = 0;       // requests in flight
  virtual size_t capacity() const noexcept = 0;     // max concurrent requests
  virtual bool usable() const noexcept = 0;         // accepts new requests
  virtual void submit(std::shared_ptr<PendingRequest> pr) = 0;
  virtual void close() = 0;

  Origin origin;
  Clock::time_point idle_since = Clock::now();
  std::weak_ptr<ConnOwner> owner;
};

}  // namespace wh
