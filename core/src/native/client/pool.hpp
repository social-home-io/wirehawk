// wirehawk core: client connection pool (per-origin, HTTP/1.1 + HTTP/2
// multiplexing + HTTP/3 via Alt-Svc), proxies and connection setup.
#pragma once

#include <atomic>

#include <deque>
#include <memory>
#include <string>
#include <unordered_map>
#include <list>
#include <set>
#include <vector>

#include "base/io.hpp"
#include "client/conn.hpp"
#include "client/dns.hpp"
#include "client/request.hpp"
#include "client/slots.hpp"
#include "net/transport.hpp"
#include "websocket/websocket.hpp"

namespace wh {

struct ProxyOptions {
  std::string scheme;  // "" (none) | "http" | "https" | "socks5" | "socks5h"
  std::string host;
  uint16_t port = 0;
  std::string authorization;  // Proxy-Authorization header value (HTTP proxies)
  std::string username;       // SOCKS5 user/pass auth
  std::string password;
  std::shared_ptr<TlsContext> tls;  // for https:// proxies
};

struct PoolOptions {
  std::shared_ptr<TlsContext> tls;       // client TLS context (ALPN h2, http/1.1)
  std::shared_ptr<TlsContext> tls_h1;    // same trust, ALPN http/1.1 (WebSocket, proxies)
  std::shared_ptr<TlsContext> quic_tls;  // TLS 1.3 context for HTTP/3
  size_t max_connections = 100;
  size_t max_connections_per_host = 0;  // 0 = no per-host limit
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

struct WsConnectResult {
  std::shared_ptr<WebSocket> ws;
  std::shared_ptr<ClientResponse> response;  // handshake response
  std::string subprotocol;
  std::string extensions;
};
using WsConnectCb = std::function<void(WsConnectResult, Error)>;

class Pool;
struct Submission;

// Making it allocates nothing: the text is short enough for the string itself.
inline Error no_memory_error() { return Error::make(ErrorKind::internal, "out of memory"); }

// Cancels one submitted request or WebSocket connect, from any thread.
// cancel() is idempotent and harmless once the operation completed. A
// request still waiting for a connection leaves the queue; one in flight is
// abandoned on the wire (HTTP/1.1: the connection is closed; HTTP/2 and
// HTTP/3: the stream is reset), which frees its pool slot. Either way its
// callback runs with ErrorKind::cancelled (unless it already ran).
class RequestHandle : public std::enable_shared_from_this<RequestHandle> {
 public:
  void cancel();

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
  WsConnectCb connected_;               // WebSocket connect in progress
  std::weak_ptr<Transport> transport_;  // its handshake
  std::weak_ptr<DnsWaiter> dns_;         // Pool::resolve() in progress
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
    if (cb) fail(Error::make(ErrorKind::cancelled, "request abandoned"));  // (the text needs memory)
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
  RequestHandlePtr websocket(ClientRequest handshake, WsOptions opts, WsConnectCb cb);
  // Thread-safe. Resolve `host` with the native resolver (PoolOptions::dns;
  // ErrorKind::invalid without one). `timeout` > 0 bounds the lookup
  // (ErrorDetail::connect_timeout). The callback runs on the I/O thread;
  // the handle cancels the lookup. Closing the pool fails it.
  RequestHandlePtr resolve(std::string host, double timeout, DnsCb cb);
  // Fails waiters and WebSocket connects and closes all connections; `done` runs (on the I/O thread)
  // once that has happened, or not at all if the engine was stopped.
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
    Origin origin;
    std::vector<std::shared_ptr<ClientConn>> conns;
    std::deque<std::shared_ptr<PendingRequest>> waiting;
    size_t connecting = 0;
    // Dials in flight per Origin::pin_id ("" = unpinned, any version), counted in `connecting`.
    std::unordered_map<std::string, size_t> connecting_by_pin;
    // Advertised HTTP/3 dials in flight by pin_id: to shorten one for a request that joins it.
    std::unordered_map<std::string, std::function<void(double seconds)>> h3_dials;
    bool h2_known = false;  // previous ALPN said h2: don't open parallel conns
    bool h3_racing = false;  // Alt-Svc upgrade dialling next to a TCP connection
    // No new one before this, after requests took the slot of the last ones.
    Clock::time_point race_after{};
    double race_pause = 0;  // seconds, doubles each time
    // What slots_ knows of the connections.
    struct Told {
      size_t multiplexed = 0, capacity = 0, others = 0;
      bool operator==(const Told&) const = default;
    } told;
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
  // A WebSocket connect ended: reports it, unless that happened before.
  static void ws_connected(RequestHandle& h, WsConnectResult r, Error e);
  void enqueue(std::shared_ptr<PendingRequest> pr);
  void unqueue(const std::shared_ptr<PendingRequest>& pr);
  void dispatch(Host& h);
  // The part of dispatch() that serves requests. `race`: one is to start afterwards.
  void serve(Host& h, bool race);
  // HTTP/3 was advertised while the origin has only TCP connections.
  bool wants_race(const Host& h) const;
  // Dial HTTP/3 in the background if the limits leave room for it. An idle
  // connection of the same origin makes room.
  void start_race(Host& h, const Origin& dial, double timeout);
  // A request needs the slot of a background dial: give the dial up.
  bool abandon_race(const std::string& key);
  bool abandon_any_race(const std::string& first);  // `first`'s if it has one
  void tell_slots(Host& h);
  void erase_host(std::unordered_map<std::string, Host>::iterator it);
  // requested: HTTP/3 if the request forces it, else TCP; advertised: HTTP/3
  // because of Alt-Svc; race: likewise, but in the background next to TCP (not
  // counted in Host::connecting). Decided once, by the caller: Alt-Svc expires.
  enum class Dial { requested, advertised, race };
  // The longest an advertised HTTP/3 dial keeps requests from TCP, in seconds:
  // a lost first packet is sent again after about one.
  static constexpr double kAdvertisedDial = 2.0;
  // How long such a dial may take, given the shortest connect timeout of those that wait.
  static double advertised_dial(double shortest) { return std::min(shortest / 2, kAdvertisedDial); }
  // Dial for `dial` (a waiting request's origin: its pin decides the addresses).
  // `fresh`: the connection is for one request with fresh_connection.
  void open_connection(Host& h, const Origin& dial, double timeout, int version, bool fresh, Dial mode);
  // `dial_seq`: requests queued when the dial started; `dial_until`: its deadline;
  // `alt_svc`: HTTP/3 that only Alt-Svc asked for, so TCP is left if it failed.
  void on_connected(const std::string& key, const std::string& dial_pin, uint64_t dial_seq,
                    Clock::time_point dial_until, std::shared_ptr<ClientConn> c, Error err, Dial mode,
                    bool alt_svc);
  // A dial now serves `pr`: its connect timeout replaces the pool timeout
  // (once per wait).
  static void start_connect_clock(PendingRequest& pr);
  // Its connect timeout in seconds; non-positive (or NaN) counts as 0: expired.
  static double connect_timeout(const PendingRequest& pr);
  // The timeout for a dial serving `pr`: what is left of its connect timeout.
  static double dial_timeout(const PendingRequest& pr);
  // Nobody waits for `h` any more: its dials still resolving give up.
  void abandon_lookups_if_unwanted(const std::string& key, const Host& h);
  // The request `seq` of `h` needs a connection but max_connections is
  // reached: remember it, so that a slot freed on another origin (or an idle
  // connection there that can be evicted) wakes `h`. It must be the oldest
  // request that really lacks a slot: others leave their slot to it.
  void mark_starved(const Host& h, uint64_t seq);
  void forget_starved(const std::string& key);
  // An origin other than `h` waits for a slot with a request queued before `seq`.
  bool older_starved(uint64_t seq, const Host& h) const;
  void list_idle(ClientConn& c);
  void unlist_idle(ClientConn& c);
  // A connection slot was freed or an idle connection became evictable:
  // dispatch the starved origins (posted, never re-entrant).
  void wake_starved();
  void wake_pass();
  // `c` closes once its first request ended.
  bool one_request(const ClientConn& c) const noexcept { return opts_.force_close || c.single_use; }
  // `c` may carry `req` (version, pin, keep-alive), capacity aside.
  bool serves(const ClientRequest& req, const ClientConn& c) const;
  bool any_idle();
  // Drop `it` once nothing refers to it (no connection, waiter or dial).
  void forget_if_unused(const std::string& key);
  // Take the least recently used idle connection of `h` that `pred` accepts
  // out of the pool (counts included) and return it, for the caller to close.
  template <class Pred>
  std::shared_ptr<ClientConn> detach_idle(Host& h, Pred pred);
  // The least recently idle connection of an origin other than `key`, likewise.
  std::shared_ptr<ClientConn> detach_idle_elsewhere(const std::string& key);
  void reap_idle();
  void fail_waiting(Host& h, const Error& e);
  bool use_h3(const Host& h, int version, bool pinned = false) const;

  std::shared_ptr<Engine> engine_;

  std::atomic<uint32_t> inflight_{0};
  const BulkCounter bulk_ = std::make_shared<std::atomic<uint32_t>>(0);
  IoThread& io_;
  PoolOptions opts_;
  const std::shared_ptr<PoolSlots> slots_;
  std::shared_ptr<WaitQueue> queue_;  // of the group; null: requests wait here
  size_t shard_ = 0;                  // this pool in the group
  asio::steady_timer queue_alarm_;    // WaitQueue::expire(), for the first pool of the group
  std::shared_ptr<const ProxyOptions> proxy_;  // shared by dials that can outlive this pool
  std::shared_ptr<DnsResolver> dns_;  // opts_.dns.enabled; I/O thread only
  std::unordered_map<std::string, Host> hosts_;
  std::unordered_map<RequestHandle*, RequestHandlePtr> ws_connects_;  // in progress
  std::unordered_map<std::string, AltSvc> alt_svc_;
  // Origins whose advertised HTTP/3 endpoint failed: ignore Alt-Svc until then.
  std::unordered_map<std::string, Clock::time_point> alt_svc_broken_;
  std::atomic<size_t> total_conns_{0};  // written on the I/O thread only
  std::atomic<size_t> origins_{0};      // hosts_.size(), for origin_count()
  void count_origins() noexcept { origins_.store(hosts_.size(), std::memory_order_relaxed); }
  bool closed_ = false;
  uint64_t queue_seq_ = 0;  // PendingRequest::queue_seq
  // Origins waiting for a slot under max_connections, by the queue_seq of
  // their oldest request that lacked one when marked.
  std::set<std::pair<uint64_t, std::string>> starved_;
  std::unordered_map<std::string, uint64_t> starved_at_;
  // Background HTTP/3 dials (Host::h3_racing) by origin: what gives them up.
  std::unordered_map<std::string, std::function<void()>> races_;
  // Idle connections, least recently idle first: eviction candidates
  // (entries are re-checked when used).
  std::list<ClientConn*> idle_;
  bool wake_posted_ = false;
  bool waking_ = false;     // inside wake_pass()
  uint64_t progress_ = 0;   // requests handed out + dials opened (wake_pass)
  asio::steady_timer reaper_;
  bool reaper_armed_ = false;
};

// ---- connection establishment (client/connect.cpp)
struct ConnectSpec {
  Origin origin;
  double timeout = 10.0;
  double happy_eyeballs_delay = 0.25;
  std::string local_address;
  // Not empty: connect to this Unix domain socket instead of the origin's
  // address. A path of at most kUnixPathMax bytes, or on Linux an abstract
  // name: a NUL and up to kUnixPathMax more bytes. No lookup, no proxy and no
  // local_address; `origin` still names the host for TLS. The transport
  // reports kUnixPeerAddress as its peer.
  std::string unix_path;
  std::shared_ptr<const ProxyOptions> proxy;
  bool force_tunnel = false;  // CONNECT even for plaintext origins (WebSocket)
  std::shared_ptr<TlsContext> tls;  // null: plaintext
  DnsUse dns;  // no resolver: getaddrinfo (asio resolver)
};
using ConnectCb = std::function<void(std::shared_ptr<Transport>, std::shared_ptr<const TlsInfo>, Error)>;
// TCP (+proxy) (+TLS) connect with Happy Eyeballs (RFC 8305), or a connect to
// a Unix domain socket (+TLS).
void connect_transport(IoThread& io, ConnectSpec spec, ConnectCb cb);

// The longest path of a Unix domain socket, in bytes (sun_path less its NUL).
extern const size_t kUnixPathMax;
// `path` (ConnectSpec::unix_path) for a message: an abstract name as "@name".
std::string unix_path_shown(const std::string& path);

}  // namespace wh
