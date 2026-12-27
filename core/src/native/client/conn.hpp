// wirehawk core: client connection interface implemented by HTTP/1.1,
// HTTP/2 and HTTP/3 client connections. All state lives on the connection's
// I/O thread; submit() and close() may be called from any thread (they hop
// to the I/O thread), the rest only on it.
#pragma once

#include <list>
#include <memory>
#include <string>

#include "client/request.hpp"

namespace wh {

class ClientConn;

// Implemented by the pool; connections report state changes through it. A connection holds on to itself while it
// calls: the pool may let go of it. Nothing here throws for want of memory.
class ConnOwner {
 public:
  virtual ~ConnOwner() = default;
  // The connection can take (more) requests.
  virtual void conn_available(ClientConn* c) = 0;
  // It takes no more requests (GOAWAY, a failed write, a stall), one it still has ended
  // since, or the server changed how many it takes. `fewer`: only that number
  // went down, so nothing that waits can go on.
  virtual void conn_changed(ClientConn* /*c*/, bool /*fewer*/) {}
  // HTTP/2: the server said how many requests this connection takes at once, maybe the same as before. If that is
  // news for the connection, conn_available() or conn_changed() follows.
  virtual void conn_limit(ClientConn* /*c*/, size_t /*requests*/) {}
  // The connection is gone (closed, GOAWAY drained, error).
  virtual void conn_closed(ClientConn* c) = 0;
  // Alt-Svc advertisement seen on a response (for HTTP/3 discovery).
  virtual void alt_svc(const Origin& o, const std::string& value) = 0;
  // A request failed before any response byte arrived (stale keep-alive,
  // refused stream, GOAWAY, connection lost before sending). Returns true if
  // the owner re-queued it. A request whose bytes may have reached the
  // server (pr->sent_any) is only retried when its method is idempotent.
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
  // Out of memory: the request or the whole connection fails, or this throws with the connection as it was, and the
  // caller fails the request.
  virtual void submit(std::shared_ptr<PendingRequest> pr) = 0;
  virtual void close() = 0;

  // Hand `pr` back to the owner for another attempt when that is safe, else
  // fail it with `err`. `unprocessed`: the peer guaranteed the request was
  // not processed (HTTP/2 REFUSED_STREAM, GOAWAY above its stream, HTTP/3
  // REQUEST_REJECTED) or it was never sent: any method may be retried.
  void retry_or_fail(const std::shared_ptr<PendingRequest>& pr, Error err, bool unprocessed) {
    if (pr->done()) return;
    if (unprocessed) pr->sent_any = false;
    if (!pr->head_delivered() && !pr->cancelled())
      if (auto o = owner.lock())
        if (o->retry(pr)) return;
    pr->fail(std::move(err));
  }

  Origin origin;
  // The address actually connected to (canonical; the tunnel target through
  // a proxy, "" when unknown): a pinned request only uses a connection whose
  // peer is among its vetted addresses (Origin::allows_peer).
  std::string peer;
  Clock::time_point idle_since = Clock::now();
  // capacity() at most, until the server has said its own limit: what it said on another connection.
  size_t expected_capacity = SIZE_MAX;
  uint64_t dispatched = 0;  // requests the pool handed to this connection (I/O thread)
  // Dialled for a ClientRequest::fresh_connection: carries such a request, and only one.
  bool single_use = false;
  // Dialled for a ClientRequest::websocket, and single_use.
  bool websocket = false;
  // Of its pool, on the I/O thread.
  std::string pool_key;  // Origin::key(); empty: not in there yet
  // Its place in the list of idle connections, which gives it back: no memory is needed to get into the list.
  std::list<ClientConn*> idle_node{this};
  const std::list<ClientConn*>::iterator idle_pos = idle_node.begin();
  bool idle_listed = false;
  std::weak_ptr<ConnOwner> owner;
};

}  // namespace wh
