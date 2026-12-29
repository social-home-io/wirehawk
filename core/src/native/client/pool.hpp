// wirehawk core: client connection pool (per-origin, HTTP/1.1 + HTTP/2
// multiplexing + HTTP/3 via Alt-Svc), proxies and connection setup.
#pragma once

#include <atomic>

#include <deque>
#include <list>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include "base/io.hpp"
#include "client/conn.hpp"
#include "client/connect.hpp"
#include "client/dns.hpp"
#include "client/request.hpp"
#include "client/slots.hpp"
#include "http1/client_conn.hpp"
#include "net/transport.hpp"
#include "websocket/websocket.hpp"

namespace wh {

struct PoolOptions {
  std::shared_ptr<TlsContext> tls;       // client TLS context (ALPN h2, http/1.1)
  std::shared_ptr<TlsContext> tls_h1;    // same trust, ALPN http/1.1 (WebSocket, proxies)
  std::shared_ptr<TlsContext> quic_tls;  // TLS 1.3 context for HTTP/3
  size_t max_connections = 100;
  size_t max_connections_per_host = 0;  // 0 = no per-host limit
  // Null: none. All pools with the same one count together.
  std::shared_ptr<WebSocketLimit> websocket_limit;
  double keepalive_expiry = 30.0;  // idle connections close after this (0 = never)
  // No keep-alive: every connection carries one request and is closed once
  // its response ended (HTTP/1.1 also sends "Connection: close").
  bool force_close = false;
  bool http1 = true;
  bool http2 = true;
  bool http3 = false;  // use HTTP/3 when forced or advertised via Alt-Svc
  double happy_eyeballs_delay = 0.25;
  std::string local_address;
  // Not empty: every connection of the pool goes to this Unix domain socket
  // (ConnectSpec::unix_path), whatever the origin of the request; the origin
  // still gives Host, TLS name and the key of the connection. One pool has
  // one such target or none, so a connection through a socket is never
  // handed to a request meant for TCP, or for another socket. What needs an
  // IP address is off then (Pool::Pool): HTTP/3 and Alt-Svc, the proxy, the
  // resolver and local_address.
  std::string unix_path;
  ProxyOptions proxy;
  ClientConnLimits limits;
  // enabled: resolve names with the native resolver (client/dns.hpp)
  // instead of getaddrinfo, for every connect (TCP, QUIC, proxies) and for
  // Pool::resolve().
  DnsOptions dns;
};

using WsConnectCb = std::function<void(WsConnectResult, Error)>;

class Pool;
struct Submission;

// Cancels one submitted request or WebSocket connect, from any thread.
// cancel() is idempotent and harmless once the operation completed. A
// request still waiting for a connection leaves the queue; one in flight is
// abandoned on the wire (HTTP/1.1: the connection is closed; HTTP/2 and
// HTTP/3: the stream is reset), which frees its pool slot. Either way its
// callback runs with ErrorKind::cancelled (unless it already ran).
class RequestHandle : public std::enable_shared_from_this<RequestHandle> {
 public:
  void cancel();
  // cancel() of a caller that takes no result any more. If the handshake of a WebSocket is over by now, this ends the
  // session, wherever its result is on the way to the caller, and its place is free from now on.
  void discard();

 private:
  friend class Pool;
  friend class WaitQueue;
  std::weak_ptr<Pool> pool_;
  // The pool whose Pool::inflight_ counts the request until its response head
  // or error. Set before the callback can run, and only the callback reads it.
  std::weak_ptr<Pool> counted_;
  // The request went to the WaitQueue. Set before anybody else has the handle.
  bool queued_ = false;
  // Under the mutex of the WaitQueue: the request as long as it waits, then
  // the handle for the pool that got it (none: it ended before).
  Submission* waiting_ = nullptr;
  std::shared_ptr<RequestHandle> placed_;
  // I/O thread only.
  std::weak_ptr<PendingRequest> pr_;
  std::weak_ptr<DnsWaiter> dns_;  // Pool::resolve() in progress
  // Of a WebSocket. Under a limit, cancel() gives its place back on the calling thread, unless the handshake is over.
  // Set before anybody can call that.
  std::shared_ptr<WebSocketOpening> opening_;
  bool cancelled_ = false;
};
using RequestHandlePtr = std::shared_ptr<RequestHandle>;

// A request on its way to the I/O thread of a pool. It ends once, whatever becomes of it: with a PendingRequest,
// which takes the callback, or with fail(), at the latest from the destructor (the I/O thread has stopped).
// In between, it may wait in a WaitQueue.
struct Submission {
  ClientRequest req;
  ResponseCb cb;
  RequestHandlePtr handle;
  Sharing sharing = Sharing::maybe;
  std::shared_ptr<void> slot;  // PoolSlots

  // ---- If it waited in a WaitQueue. That one writes these under its mutex.
  std::string key;          // Origin::key()
  uint64_t ticket = 0;      // the order in the queue; 0: it wasn't there
  RequestHandlePtr placed;  // cancels it in the pool that got it, which needn't be the one of `handle`
  std::list<std::shared_ptr<Submission>>* group = nullptr;
  std::list<std::shared_ptr<Submission>>::iterator at;
  // Where its pool timeout and its total timeout end.
  Clock::time_point pool_until = Clock::time_point::max(), total_until = Clock::time_point::max();
  void start_clocks();
  // The timeout that has ended at `now`, the earlier one of the two.
  Error expired(Clock::time_point now) const;
  // After the wait: what is left of them becomes the timeouts of the request, or one has ended.
  Error resume();

  Submission(ClientRequest r, ResponseCb c, RequestHandlePtr h)
      : req(std::move(r)), cb(std::move(c)), handle(std::move(h)) {}
  ~Submission() {
    if (cb) fail(Error::make(ErrorKind::cancelled, "request abandoned"));
  }
  Submission(const Submission&) = delete;
  Submission& operator=(const Submission&) = delete;
  // Does nothing once the callback was taken.
  void fail(Error e);
};
using SubmissionPtr = std::shared_ptr<Submission>;

class Pool : public ConnOwner, public std::enable_shared_from_this<Pool> {
 public:
  static std::shared_ptr<Pool> create(std::shared_ptr<Engine> engine, PoolOptions opts);
  ~Pool() override;

  // Thread-safe. The handle cancels the operation (see RequestHandle).
  // Callbacks run on the pool's I/O thread, with two exceptions, both with
  // ErrorKind::cancelled: dropping the last Pool reference can abandon a
  // queued request, whose callback then runs synchronously on the dropping
  // thread; and so can stopping the engine, or a request() after that.
  // Out of memory: either throws, and `cb` is never called, or `cb` gets an error, perhaps before this returns.
  RequestHandlePtr request(ClientRequest req, ResponseCb cb);
  // The handshake is a request: it waits for a connection as they do, and counts towards the limits until it ends.
  RequestHandlePtr websocket(ClientRequest handshake, WsOptions opts, WsConnectCb cb);
  // Thread-safe. Resolve `host` with the native resolver (PoolOptions::dns;
  // ErrorKind::invalid without one). `timeout` > 0 bounds the lookup
  // (ErrorDetail::connect_timeout). The callback runs on the I/O thread;
  // the handle cancels the lookup. Closing the pool fails it.
  RequestHandlePtr resolve(std::string host, double timeout, DnsCb cb);
  // Fails waiters and WebSocket connects and closes all connections; `done` runs (on the I/O thread)
  // once that has happened. On an engine that was stopped or halted nothing runs the close: `done`
  // is then called where that is found out, on this thread before close() returns, or by an
  // Engine::stop() that is at the loop, on the thread that stops the engine (a close that the loop
  // had taken, or one that it refused meanwhile, see IoThread::try_submit()). So `done` takes no
  // lock that either of them holds. It is called once; if close() throws for lack of memory, once
  // or not at all. Never in a fork() child (nothing of the parent's is called there), and not while
  // a halt keeps a close that it found in the queue.
  // Engine::stop() does the same for the pool, on the thread that stops the engine: a request that
  // waits or is in flight gets its result then, and no later one is taken. Not after a halt.
  void close(std::function<void()> done = {});

  IoThread& io() noexcept { return io_; }
  // Requests submitted whose response head has not arrived yet (any thread).
  uint32_t inflight() const noexcept { return inflight_.load(std::memory_order_relaxed); }
  // How busy the I/O thread is with this pool (any thread): a response that
  // moves much data weighs as much as eight requests that wait for theirs
  // (PoolGroup.SPILL).
  uint32_t load() const noexcept { return inflight() + 8 * bulk_->load(std::memory_order_relaxed); }
  // Any thread; what was submitted counts at once.
  const PoolSlots& slots() const noexcept { return *slots_; }
  const PoolOptions& options() const noexcept { return opts_; }

  // ConnOwner
  void conn_available(ClientConn* c) override;
  void conn_changed(ClientConn* c, bool fewer) override;
  void conn_limit(ClientConn* c, size_t requests) override;
  void conn_closed(ClientConn* c) override;
  void alt_svc(const Origin& o, const std::string& value) override;
  bool retry(std::shared_ptr<PendingRequest> pr) override;

  // Any thread (the binding reads it from Python).
  size_t connection_count() const noexcept { return total_conns_.load(std::memory_order_relaxed); }
  // Origins the pool keeps state for (connections, waiters or dials); for tests.
  size_t origin_count() const noexcept { return origins_.load(std::memory_order_relaxed); }

 private:
  Pool(std::shared_ptr<Engine> engine, PoolOptions opts);

  struct Host {
    const std::string* key = nullptr;  // Origin::key(): the one in hosts_
    Origin origin;
    std::vector<std::shared_ptr<ClientConn>> conns;
    std::deque<std::shared_ptr<PendingRequest>> waiting;
    size_t connecting = 0;
    // Dials in flight per Origin::pin_id ("" = unpinned, any version), counted in `connecting`.
    std::unordered_map<std::string, size_t> connecting_by_pin;
    // Advertised HTTP/3 dials in flight by pin_id: to shorten one for a request that joins it.
    std::unordered_map<std::string, std::function<void(double seconds)>> h3_dials;
    bool h2_known = false;       // previous ALPN said h2: don't open parallel conns
    size_t h2_limit = SIZE_MAX;  // requests at once on one connection, as the server said last
    bool h3_racing = false;      // Alt-Svc upgrade dialling next to a TCP connection
    // No new one before this, after requests took the slot of the last ones.
    Clock::time_point race_after{};
    double race_pause = 0;  // seconds, doubles each time
    // What slots_ knows of the connections.
    struct Told {
      size_t multiplexed = 0, capacity = 0, others = 0;
      bool operator==(const Told&) const = default;
    } told;
    uint64_t starved_seq = 0;  // its key in starved_; 0: not in there
    uint64_t woken = 0;        // the last wake_pass() it had its turn in
    uint64_t scanned = 0;      // the last find_unwanted() that looked at it
    int busy = 0;              // dispatch() works on it: it stays in hosts_
    bool unused() const noexcept { return conns.empty() && waiting.empty() && !connecting && !h3_racing; }
  };
  struct AltSvc {
    uint16_t port = 0;
    Clock::time_point expires;
  };

  friend class RequestHandle;
  friend class WaitQueue;
  void cancel(RequestHandle& h);
  // Why `req` can't be sent, if so. Any thread.
  Error check(const ClientRequest& req) const;
  // Hands the request to the I/O thread. Any thread. false: that has stopped. If it throws, `s` has not ended.
  bool start(const SubmissionPtr& s);
  // There: makes a PendingRequest of it, or fails it. If it throws, one of the two still has the callback.
  void begin(Submission& s);
  // From here on, running out of memory fails requests (or connections) and is no exception for the caller.
  void enqueue(std::shared_ptr<PendingRequest> pr);
  void unqueue(const std::shared_ptr<PendingRequest>& pr);
  // Serves the requests of `h`, as far as there are connections and room for new ones. Forgets `h` if it is unused
  // then.
  void dispatch(Host& h);
  void release(Host& h);  // the end of its `busy`
  // Out of memory: a request that waits at `h` fails, first of all one that no dial serves. false: there is none.
  bool fail_waiter(Host& h, bool undialed_only);
  // The part of dispatch() that serves requests. `race`: one is to start afterwards. If it throws (out of memory), it
  // may have served some, and can be called again.
  void serve(Host& h, bool race);
  // HTTP/3 was advertised while the origin has only TCP connections.
  bool wants_race(const Host& h) const;
  // Dial HTTP/3 in the background if the limits leave room for it. An idle
  // connection of the same origin makes room.
  void start_race(Host& h, const Origin& dial, double timeout);
  // A request needs the slot of a background dial: give the dial up.
  bool abandon_race(const Host& h);
  bool abandon_any_race(const Host& first);  // `first`'s if it has one
  // A pin with more dials than requests that wait for one: those were cancelled, have timed out or got another
  // connection. Such a dial goes on, for a later request or as an idle connection, until somebody needs its place.
  // Null: there is none.
  const std::string* unwanted(const Host& h) const;
  // The origin that has had such a dial for the longest.
  Host* find_unwanted();
  bool abandon_unwanted(Host* h);  // the last one of `h`, which may be null
  void abandon(uint64_t dial);     // its place is free at once, and on_connected() hears nothing of it
  void tell_slots(Host& h);
  void erase_host(std::unordered_map<std::string, Host>::iterator it);
  // requested: HTTP/3 if the request forces it, else TCP; advertised: HTTP/3
  // because of Alt-Svc; race: likewise, but in the background next to TCP (not
  // counted in Host::connecting). Decided once, by the caller: Alt-Svc expires.
  // websocket: TCP, for the handshake of a WebSocket.
  enum class Dial { requested, advertised, race, websocket };
  // The longest an advertised HTTP/3 dial keeps requests from TCP, in seconds:
  // a lost first packet is sent again after about one.
  static constexpr double kAdvertisedDial = 2.0;
  // How long such a dial may take, given the shortest connect timeout of those that wait.
  static double advertised_dial(double shortest) { return std::min(shortest / 2, kAdvertisedDial); }
  // Dial for `dial` (a waiting request's origin: its pin decides the addresses).
  // `fresh`: the connection is for one request with fresh_connection.
  // If it throws (out of memory), there is no dial.
  void open_connection(Host& h, const Origin& dial, double timeout, int version, bool fresh, Dial mode);
  // The end of a dial (a key of dials_).
  void on_connected(uint64_t dial, std::shared_ptr<ClientConn> c, Error err);
  void uncount_dial(Host& h, const std::string& dial_pin) noexcept;
  // A dial now serves `pr`: its connect timeout replaces the pool timeout
  // (once per wait).
  static void start_connect_clock(PendingRequest& pr);
  // Its connect timeout in seconds; non-positive (or NaN) counts as 0: expired.
  static double connect_timeout(const PendingRequest& pr);
  // The timeout for a dial serving `pr`: what is left of its connect timeout.
  static double dial_timeout(const PendingRequest& pr);
  // Nobody waits for `h` any more: its dials still resolving give up.
  void abandon_lookups_if_unwanted(const Host& h);
  // The request `seq` of `h` needs a connection but max_connections is
  // reached: remember it, so that a slot freed on another origin (or an idle
  // connection there that can be evicted) wakes `h`. It must be the oldest
  // request that really lacks a slot: others leave their slot to it.
  // If it throws (out of memory), nothing has changed.
  void mark_starved(Host& h, uint64_t seq);
  void forget_starved(Host& h);
  // An origin other than `h` waits for a slot with a request queued before `seq`.
  bool older_starved(uint64_t seq, const Host& h) const;
  void list_idle(ClientConn& c);
  void unlist_idle(ClientConn& c);
  // A connection slot was freed or an idle connection became evictable:
  // dispatch the starved origins (from a later task, never re-entrant).
  void wake_starved();
  void arm_wake();
  void wake_pass();
  void fail_starved();  // nothing could wake them any more
  // `c` closes once its first request ended.
  bool one_request(const ClientConn& c) const noexcept { return opts_.force_close || c.single_use; }
  // `c` may carry `req` (version, pin, keep-alive), capacity aside.
  bool serves(const ClientRequest& req, const ClientConn& c) const;
  bool any_idle();
  // Drop `it` once nothing refers to it (no connection, waiter or dial).
  void forget_if_unused(const std::string& key);
  void forget_if_unused(Host& h);
  // Take the least recently used idle connection of `h` that `pred` accepts
  // out of the pool (counts included) and return it, for the caller to close.
  template <class Pred>
  std::shared_ptr<ClientConn> detach_idle(Host& h, Pred pred);
  // The least recently idle connection of an origin other than `h`, likewise.
  std::shared_ptr<ClientConn> detach_idle_elsewhere(const Host& h);
  void reap_idle();
  void fail_waiting(Host& h, const Error& e);
  bool use_h3(const Host& h, int version, bool pinned = false) const;

  std::shared_ptr<Engine> engine_;

  std::atomic<uint32_t> inflight_{0};
  const BulkCounter bulk_ = std::make_shared<std::atomic<uint32_t>>(0);
  IoThread& io_;
  PoolOptions opts_;
  const std::shared_ptr<PoolSlots> slots_;
  std::shared_ptr<WaitQueue> queue_;           // of the group; null: requests wait here
  size_t shard_ = 0;                           // this pool in the group
  asio::steady_timer queue_alarm_;             // WaitQueue::expire(), for the first pool of the group
  std::shared_ptr<const ProxyOptions> proxy_;  // shared by dials that can outlive this pool
  std::shared_ptr<DnsResolver> dns_;           // opts_.dns.enabled; I/O thread only
  std::unordered_map<std::string, Host> hosts_;
  std::unordered_map<std::string, AltSvc> alt_svc_;
  // Origins whose advertised HTTP/3 endpoint failed: ignore Alt-Svc until then.
  std::unordered_map<std::string, Clock::time_point> alt_svc_broken_;
  std::atomic<size_t> total_conns_{0};  // written on the I/O thread only
  std::atomic<size_t> origins_{0};      // hosts_.size(), for origin_count()
  void count_origins() noexcept { origins_.store(hosts_.size(), std::memory_order_relaxed); }
  bool closed_ = false;
  void end_all(const Error& why);  // close(), on the pool's thread or when that has stopped
  IoThread::Ticket parked_;        // end_all() when the loop stops
  uint64_t queue_seq_ = 0;         // PendingRequest::queue_seq
  // Origins waiting for a slot under max_connections, by the queue_seq of
  // their oldest request that lacked one when marked.
  std::map<uint64_t, Host*> starved_;
  // A dial in flight.
  struct Dialing {
    Host* host;  // stays in hosts_ meanwhile, until the pool closes
    std::string pin;
    uint64_t seq;             // requests queued when it started
    Clock::time_point until;  // its deadline
    bool race;
    bool alt_svc;  // HTTP/3 that only Alt-Svc asked for, so TCP is left if it failed
    // What gives it up.
    std::weak_ptr<ConnectAttempt> tcp;
    std::function<void()> h3;
  };
  std::map<uint64_t, Dialing> dials_;  // the oldest first
  uint64_t dial_no_ = 0;
  uint64_t scan_no_ = 0;  // counts find_unwanted()
  // Idle connections, least recently idle first: eviction candidates
  // (entries are re-checked when used).
  std::list<ClientConn*> idle_;
  // Never expires: its wait is armed as long as an origin starves, and cancelling it needs no memory.
  asio::steady_timer wake_timer_;
  bool wake_armed_ = false;
  bool wake_posted_ = false;
  bool waking_ = false;    // inside wake_pass()
  uint64_t wake_no_ = 0;   // counts them
  uint64_t progress_ = 0;  // requests handed out + dials opened (wake_pass)
  asio::steady_timer reaper_;
  bool reaper_armed_ = false;
};

}  // namespace wh
