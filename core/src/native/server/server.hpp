// wirehawk core: listeners, connection registry and graceful shutdown.
#pragma once

#include <atomic>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "base/io.hpp"
#include "net/memory_transport.hpp"
#include "net/transport.hpp"
#include "server/client_limit.hpp"
#include "server/config.hpp"
#include "server/connection_limit.hpp"
#include "server/exchange.hpp"
#include "server/file_send.hpp"
#include "tls/tls.hpp"

namespace wh {

class ServerConnection {
 public:
  virtual ~ServerConnection() = default;
  // Both are invoked on the connection's own I/O thread.
  virtual void graceful_shutdown() = 0;
  virtual void force_close() = 0;
  IoThread* io = nullptr;
  uint64_t id = 0;
  // PeerInfo::listener of its exchanges. Set before ServerCore::add().
  uint32_t listener = 0;
};

class ServerCore;

// A connection that a TCP (listener 0) or Unix listener accepted, or an
// adopted listener was given, and that is not registered yet: it waits for its
// I/O thread or is in the TLS handshake or the h2c preface sniff. The close of
// a Unix or adopted listener and the server's stop close these and wait for
// them as well (ServerCore::hold). Gone with its last copy.
// Also what an owner of the listener without a connection keeps (ServerCore::own).
struct ListenerHold {
  ListenerHold(std::shared_ptr<ServerCore> c, uint32_t l, uint64_t k) : core(std::move(c)), listener(l), key(k) {}
  ~ListenerHold();
  ListenerHold(const ListenerHold&) = delete;
  ListenerHold& operator=(const ListenerHold&) = delete;
  const std::shared_ptr<ServerCore> core;
  const uint32_t listener;
  const uint64_t key;
};

// What a connection holds from its admission, before any handshake, until it is
// gone: handed from the listener to the handshake and from there to the
// registry (ServerCore::add), never taken a second time. Copies share the slots.
struct ConnectionSlots {
  ConnectionLimiter::SlotPtr total;  // null without a limit
  ClientLimiter::SlotPtr client;     // null without a limit for this client
  // Not for QUIC: until the connection is registered or closed, see
  // ListenerHold. ServerCore::add() lets go of it.
  std::shared_ptr<ListenerHold> pending;
};

// The places of a connection in the server's limits, without the connection: they are free again
// when the last holder lets go.
struct CountedSlots {
  ConnectionLimiter::SlotPtr total;
  ClientLimiter::SlotPtr client;
};

// Why an owner must let go at once.
enum class Forced {
  deadline,          // the patience of a close or a stop is over
  server_destroyed,  // the Server object went without a stop: nobody drains the listener any more
  engine_stopped,    // the last of the engine's threads has stopped: nothing is served any more
};

// Somebody that a Unix or adopted listener must wait for although it has no
// connection of it (yet): what feeds the listener, while it is idle. Both are
// called from any thread and without a lock of the server held, and possibly
// while or after the owner lets go: they hold nothing that this would make
// dangle, and neither blocks. They may call into the server. Their order is
// not promised: `drain` may still come, or be running, when `force` was called,
// and the drains of closes that race may come out of order: the earliest
// deadline holds. Either may be called before own() has returned and set its
// `out`. `force(Forced::engine_stopped)`, and the `done` of a drain that the
// engine's stop completes, run inside Engine::stop(), which holds the engine's
// teardown lock: nothing there stops or halts the engine.
// Nothing is called in a fork() child, and nothing of an owner that own() refused.
struct ListenerOwner {
  // The listener drains: finish, and let go by `deadline` at the latest. Again,
  // with the new one, each time the deadline moves to an earlier time (a later
  // close or stop with less patience). Not after `force`, except as said above.
  std::function<void(Clock::time_point deadline)> drain;
  // Let go now. At most once, and whether the listener drains or not.
  std::function<void(Forced why)> force;
};

// What ServerCore::own() says. Of the reasons that hold, the first in this order.
enum class Owned {
  taken,           // the listener waits for the owner
  stopped,         // the server stops, is stopped or was destroyed
  engine_stopped,  // no thread serves anything: the engine's threads were told to stop, or this is a fork() child
  closed,          // no such listener: it is being closed, its close is done, or it never was
};

// What became of a connection given to adopt() or adopt_memory(): served, or
// why not. Of the reasons that hold, the server's (stopped) is given before
// the listener's (draining, no_listener), and those before the connection's,
// in this order.
enum class Adopted {
  taken,             // it is served
  no_listener,       // no such adopted listener: there never was one, or its close is done
  draining,          // the listener is being closed and takes no more
  stopped,           // the server is stopped or destroyed, or stops
  address,           // the declared peer is no address of a peer: the unspecified one
  client_limit,      // ServerLimits::max_connections_per_client
  connection_limit,  // ServerLimits::max_connections
  loop_stopped,      // the thread that was to serve it has stopped, or was told to
};

// Whether a listener answered for the connection. If none did, nothing was
// done at all: a descriptor given to adopt() is still the caller's then, and
// otherwise the server's, which closes it (at once, if it refused it).
constexpr bool took_descriptor(Adopted a) noexcept {
  return a != Adopted::no_listener && a != Adopted::draining && a != Adopted::stopped;
}

class ServerCore : public std::enable_shared_from_this<ServerCore> {
 public:
  ServerCore(std::shared_ptr<Engine> e, ServerConfig c, RequestHandler h)
      : config(std::move(c)),
        handler(std::move(h)),
        engine(std::move(e)),
        file_workers(std::make_shared<FileWorkers>(config.file_threads)),
        connections(std::make_shared<ConnectionLimiter>(config.limits.max_connections)),
        clients(std::make_shared<ClientLimiter>(config.limits)),
        websockets(
            std::make_shared<WebSocketLimit>(config.limits.max_websockets ? config.limits.max_websockets : SIZE_MAX)),
        accept_failures(config.on_accept_failure) {}
  ~ServerCore() {
    for (auto& ticket : parked_) ticket.release();
  }

  // Mutated only by Server::listen() before start(); read-only afterwards.
  ServerConfig config;
  const RequestHandler handler;
  const std::shared_ptr<Engine> engine;
  const std::shared_ptr<FileWorkers> file_workers;
  const std::shared_ptr<ConnectionLimiter> connections;
  const std::shared_ptr<ClientLimiter> clients;
  // Counts them without a limit, too.
  const std::shared_ptr<WebSocketLimit> websockets;
  AcceptFailures accept_failures;
  void refused(RefusalReason reason, const asio::ip::address& peer) const {
    if (config.refusals) config.refusals->count(reason, peer);
  }
  // Never throws: the listener has to go on.
  void accept_failed(const std::error_code& ec) noexcept {
    try {
      accept_failures.failed(ec.value());
    } catch (...) {  // out of memory: the report is lost, the failure is counted
    }
  }
  // Set when the server's stop begins, and never cleared.
  std::atomic<bool> draining{false};

  // Registers `c`. Returns false (and does not register it) once stop() has
  // begun draining: checked under the registry lock, so a connection is
  // either in stop()'s shutdown broadcast or refused here. `always` registers
  // it regardless (HTTP/3: the listener's own stop shuts it down). `slots`
  // are held until the connection is removed. A connection of a Unix or
  // adopted listener (`c->listener`) is refused as well once that listener
  // drains or is gone.
  [[nodiscard]] bool add(const std::shared_ptr<ServerConnection>& c, ConnectionSlots slots, bool always = false);
  void remove(uint64_t id);
  // A loop that its owner serves (IoThread::enter) ends while the server
  // goes on. From the thread that serves it, before it stops the loop:
  // every connection of the loop is closed as stop() without a grace period
  // closes it. One that waited for its handler lets go of the exchange, which
  // would otherwise keep it, its slots and this object for ever: a stopped
  // loop runs nothing that could end it.
  void forsake(const IoThread& loop);
  // From Server, once: the server hears of Engine::stop(), with or without an owner or a drain.
  // When the last thread has stopped, it closes every connection on the engine's threads as
  // forsake() does, on the thread that stops the engine: nothing else ever would, and a connection
  // that keeps its exchange keeps this object and the engine with it. Not after a halt, which is
  // silent, nor in a fork() child.
  void watch_engine() {
    if (!quiet()) park();
  }
  // Every thread of the engine was told to stop: nothing new is begun on them.
  bool engine_stopped() const { return told_to_stop(); }
  // Let `c` answer for the registered connection `id` (an HTTP/1.1
  // connection that became a WebSocket). No-op if `id` is gone.
  void replace(uint64_t id, const std::shared_ptr<ServerConnection>& c);
  // Registered connections: not the accepted sockets that wait for a busy I/O
  // thread, nor those in a TLS handshake or h2c preface sniff. `connections`
  // counts all of them, too. With `listener`: those of that Unix or adopted
  // listener only (0 once its close is done, whatever is left of them).
  size_t connection_count(uint32_t listener = 0);
  // Shut the connections down; with `listener`, those of that Unix or adopted listener only.
  void broadcast(bool force, uint32_t listener = 0);

  // The life of a Unix or adopted listener here: open_listener() when it is
  // bound or opened, drain() when it is closed. Nothing is kept of it once its
  // drain is complete: what it took and still comes late (add(), hold(),
  // own(), watch(), adopt()) is refused like that of a draining one. `tls`
  // and `tag` are those of an adopted listener (AdoptedListenSpec). False, and
  // nothing is opened: the server stops, is stopped or was destroyed.
  [[nodiscard]] bool open_listener(uint32_t listener, ListenerKind kind, std::shared_ptr<TlsContext> tls = nullptr,
                                   std::shared_ptr<const void> tag = nullptr);
  // Whether the adopted listener ends TLS. None: there is no such adopted
  // listener (any more), or it is being closed.
  std::optional<bool> ends_tls(uint32_t listener);
  // Another context for its new connections. Not to turn TLS on or off
  // (ends_tls() tells); no-op where that gives none.
  void set_tls(uint32_t listener, std::shared_ptr<TlsContext> tls);
  // Server::adopt() and Server::adopt_memory(), which say what these do. Here
  // for a caller that has no Server to ask: these need this object alone, on
  // any thread, and whatever becomes of the Server meanwhile (stopped, or
  // destroyed on another thread: Adopted::stopped from then on).
  Adopted adopt(uint32_t listener, int fd, const tcp::endpoint& peer);
  // `counted`, with Adopted::taken: what the connection counts against in the server's limits, for a
  // caller whose own handle must count for longer than the server's connection does.
  Adopted adopt_memory(uint32_t listener, const tcp::endpoint& peer, std::unique_ptr<MemoryTransport::Peer> app,
                       IoThread* io, std::shared_ptr<MemoryTransport>& out, CountedSlots* counted = nullptr);
  // The one drain of `listener` (a Unix or adopted one), or with 0 of the
  // whole server, which is that of every such listener and of all connections.
  // The first call begins it (true): add(), hold(), own(), watch() and adopt()
  // take no more, connections in the TLS handshake or the h2c preface sniff
  // are closed (they have no request yet that patience would be for), owners
  // are told (ListenerOwner::drain) and the registered connections shut down
  // gracefully. At `deadline` what is left is force-closed and the owners are
  // told so. The drain is complete when the last registered connection, hold
  // and owner has let go; `done` runs then, once, on the thread that sees it.
  // Thread-safe.
  //
  // Every later call joins (false): its `done` runs with the first one's, and
  // a `deadline` before the current one replaces it, which the owners are told
  // (never a later one: the first was a promise to its caller). The server's
  // drain joins every listener's that runs, and a listener's that begins is
  // part of the server's. `done` runs at once for a drain that is complete, a
  // listener that never was, or one that is not of `kind` where that is given.
  //
  // The deadline bounds it for everything but an owner, whose code may still
  // run and which the drain always waits for. After the forced end these are
  // not waited for: a hold (its connection is queued for a thread that has not
  // come to it), what lives on a manual loop (its owner may not serve it any
  // more; the close waits in its queue), and after kForcedWait more a
  // registered connection whose I/O thread did not get to close it. A thread
  // that is not stuck closes its connections long before that, and the drain
  // is complete the moment the last one is gone. The deadline is kept by
  // every thread of the engine, so one of them that is stuck delays nothing.
  //
  // Once the last of the engine's threads has stopped nothing makes progress:
  // every drain is complete then, on the stopping thread, and all owners are
  // told `force`. Not before that: while one thread runs, what it serves may
  // still be in use. In a fork() child every drain is complete at once and no
  // owner is called: their code and their threads belong to the parent. The
  // same holds for a drain that is asked for, or joined, after Engine::halt()
  // has returned: a halt is terminal and reports nothing, also not to a later
  // Engine::stop(). A drain that comes while Engine::stop() still waits for
  // its last thread is not complete yet: that thread completes it, and tells
  // the owners `force`, when it has stopped.
  bool drain(uint32_t listener, Clock::time_point deadline, std::function<void()> done,
             std::optional<ListenerKind> kind = std::nullopt);
  static constexpr std::chrono::milliseconds kForcedWait{50};
  // The Unix and adopted listeners that are open or drain.
  size_t listener_count();
  // For a connection that `listener` (0: a TCP one) just accepted or was given.
  // Null: the listener is closed or the server stops, close the socket.
  [[nodiscard]] std::shared_ptr<ListenerHold> hold(uint32_t listener);
  // For a listening socket of `listener` (0: one of the server's own) that is
  // about to be closed: the drain is complete only when the result is let go
  // of, deadline or not. Null: nothing would wait for it (the engine has
  // stopped, a fork() child, no such listener).
  [[nodiscard]] std::shared_ptr<ListenerHold> closing(uint32_t listener);
  // For an owner of `listener` that has no connection. With Owned::taken the
  // drain waits until `out` is let go of, the deadline or not. With any other
  // result `out` is null and nothing of `owner` is ever called.
  [[nodiscard]] Owned own(uint32_t listener, ListenerOwner owner, std::shared_ptr<ListenerHold>& out);
  // The server object is destroyed: every owner that has not heard `force` is
  // told so (Forced::server_destroyed), and from now on own(), adopt() and
  // open_listener() answer as for a stopped server. Drains that run go on.
  void forsake_owners();
  // `t` is the transport of the held connection, to close with the listener.
  // False: the listener is closed or the server stops, close `t`.
  [[nodiscard]] bool watch(const ListenerHold& hold, const std::shared_ptr<Transport>& t);

  // Start serving an accepted socket (runs on the socket's I/O thread).
  // `slots` were taken when it was accepted; no limit is checked here.
  void serve_tcp(IoThread& io, tcp::socket sock, const tcp::endpoint& peer, std::shared_ptr<TlsContext> tls,
                 ConnectionSlots slots);
  // The same for a connection of a Unix or an adopted listener: `fd` is a
  // connected stream socket of any family, which this takes over, and `peer`
  // the address that stands for its other end (none: a Unix socket's). Closed
  // at once if the listener was closed since the accept (`slots.pending`
  // tells). With `tls` the server side of a TLS handshake comes first.
  void serve_fd(IoThread& io, int fd, ListenerRef listener, std::optional<tcp::endpoint> peer,
                std::shared_ptr<TlsContext> tls, ConnectionSlots slots);
  // The same for a connection without a socket that the adopted listener of
  // `t` (set_listener) was given; on the I/O thread of `t`.
  void serve_memory(std::shared_ptr<MemoryTransport> t, ConnectionSlots slots);

 private:
  // The TLS handshake, bounded by ServerTimeouts::tls_handshake, then HTTP/2 or HTTP/1.1 as ALPN says.
  // T: TlsTransport or MemoryTransport.
  template <class T>
  void serve_tls(std::shared_ptr<T> t, ConnectionSlots slots);
  void serve_plain(std::shared_ptr<Transport> t, ConnectionSlots slots);
  void start_h1(std::shared_ptr<Transport> t, std::shared_ptr<const TlsInfo> info, std::string initial,
                ConnectionSlots slots);
  void start_h2(std::shared_ptr<Transport> t, std::shared_ptr<const TlsInfo> info, std::string initial,
                ConnectionSlots slots);
  // C: H1ServerConn or H2ServerSession, registered. Calls its start(); never throws.
  template <class C>
  void begin(C& c, std::string initial);

  std::mutex mu_;
  struct Entry {
    std::weak_ptr<ServerConnection> conn;
    ConnectionSlots slots;
    uint32_t listener = 0;
    bool manual = false;  // lives on a manual loop
  };
  struct Held {
    std::weak_ptr<Transport> transport;          // once watch() knows it
    std::shared_ptr<const ListenerOwner> owner;  // own(), closing()
    bool forced = false;                         // the owner was told
  };
  // Everything a drain's end needs is made when it begins, where a failure can
  // still be reported: the end runs in destructors (~ListenerHold(), on any
  // thread) and asks for no memory.
  struct Drain {
    Clock::time_point deadline;
    bool forced = false;     // the deadline came
    bool abandoned = false;  // and kForcedWait after it
    std::vector<std::function<void()>> waiters;
    // The deadline on each of the engine's threads, by its index: whichever comes to it first
    // forces the end. A timer is used on its thread only, by one that holds it; it is destroyed
    // where the drain ends.
    std::vector<std::shared_ptr<Timer>> timers;
    // What is left of a closed listener, see Ended.
    std::shared_ptr<TlsSlot> tls;
    std::shared_ptr<const void> tag;
    std::unordered_map<uint64_t, Held> pending;
    std::unique_ptr<Drain> next;  // in Ended
  };
  // What a Unix or adopted listener has, from open_listener() until its drain
  // is complete. The server has one as well (server_), for all connections,
  // its own listening sockets and what these accepted (pending).
  struct Group {
    ListenerKind kind = ListenerKind::unix_socket;
    std::shared_ptr<TlsSlot> tls;     // adopted; holds null for plaintext
    std::shared_ptr<const void> tag;  // adopted: AdoptedListenSpec::tag
    size_t count = 0;                 // registered connections
    size_t manual_count = 0;          // of them, on a manual loop
    size_t owners = 0;                // of `pending`
    std::unique_ptr<Drain> drain;
    std::unordered_map<uint64_t, Held> pending;  // by ListenerHold::key
  };
  using Groups = std::unordered_map<uint32_t, Group>;
  using Owners = std::vector<std::shared_ptr<const ListenerOwner>>;  // drain(): who hears of it
  // What is left to do, and to destroy, once the lock is released: an owner's
  // callbacks and a listener's tag are the application's, and their
  // destructors may come back here.
  // The drains that ended, in the order in which they did: linked, not copied.
  struct Ended {
    Ended() = default;
    Ended(const Ended&) = delete;
    Ended& operator=(const Ended&) = delete;
    ~Ended() {
      while (first) first = std::move(first->next);  // not one inside the other: there may be many
    }
    void add(std::unique_ptr<Drain> d) noexcept {
      *last = std::move(d);
      last = &(*last)->next;
    }
    std::function<void()> now;  // drain(): there was nothing to wait for
    std::unique_ptr<Drain> first;
    std::unique_ptr<Drain>* last = &first;
  };
  friend struct ListenerHold;
  void release(const ListenerHold& hold);
  std::shared_ptr<ListenerHold> new_hold(uint32_t listener);
  // With mu_ held.
  Group* find(uint32_t which);  // 0: the server's
  // The same, null also once it takes no connections any more: it drains, or the server stops.
  Group* taking(uint32_t which);
  bool refuses() const { return forsaken_ || draining.load(); }  // as a stopped server does
  // No thread will ever say that it has stopped, and no owner is called: a fork() child has none of
  // the threads, and its owners are the parent's; an engine that is halted, or is being halted, is
  // silent for good.
  bool quiet() const;
  // Every thread of the engine was told to stop; the last may still run until Engine::stop() has
  // it. own() takes nobody then. A drain still waits for that thread, see drain().
  bool told_to_stop() const;
  // What the owners hear when the last thread has stopped: nothing after a halt.
  std::optional<Forced> stop_reason() const;
  static void keep(Group& group, const ListenerHold& hold, std::shared_ptr<const ListenerOwner> owner);
  bool complete(const Group& group) const;
  // Ends the drain of `which` if it is complete (`every`: of each listener), and then the server's.
  void settle(uint32_t which, Ended& ended, bool every = false);
  void tell_owners(Ended& ended, uint32_t which, Forced why) noexcept;
  // Without it. Never throws: a waiter that does is not heard, and the others are told.
  void finish(Ended& ended) noexcept;
  void park();  // once: thread_stopped() as each of the engine's threads stops
  void thread_stopped();
  void engine_gone();                         // the last of them has
  void arm(uint32_t which, size_t thread);    // the deadline of that drain, on that thread of the engine
  void force(uint32_t which, size_t thread);  // its forced end
  // kForcedWait later: no connection is waited for any more. `told`: they were at the deadline.
  void abandon(uint32_t which, bool told);
  void abandon(uint32_t which, Ended& ended);  // the same, with what ended before it; finish() is the caller's
  // Nothing makes progress any more: every drain is complete, now and from
  // here on. The owners hear `why`, or nothing at all (a fork() child).
  void give_up(std::optional<Forced> why);
  // What adopt() and adopt_memory() have in common: the hold of the connection
  // and what it needs of its listener, or why it is refused.
  struct Admission {
    ConnectionSlots slots;
    std::shared_ptr<TlsContext> tls;
    std::shared_ptr<const void> tag;
  };
  Adopted admit(uint32_t listener, const asio::ip::address& peer, Admission& admission);
  std::unordered_map<uint64_t, Entry> conns_;
  Groups groups_;
  Group server_;  // count: all of conns_
  std::atomic<uint64_t> next_id_{1};
  bool stop_done_ = false;                // the server's drain is complete
  bool forsaken_ = false;                 // forsake_owners()
  bool over_ = false;                     // give_up()
  std::mutex park_mu_;                    // parked_: set once, by park()
  std::vector<IoThread::Ticket> parked_;  // one per thread of the engine
  std::atomic<size_t> running_{0};        // of those threads, once parked
};

struct ListenSpec {
  std::vector<std::string> addresses = {"127.0.0.1"};  // IP literals, all bound to one port
  uint16_t port = 0;
  bool ipv6_only = false;           // an IPv6 wildcard address doesn't take IPv4 connections
  std::shared_ptr<TlsContext> tls;  // TCP listener TLS
  bool reuse_port = false;
  int backlog = 1024;
  bool http3 = false;  // also listen on UDP (QUIC)
  std::shared_ptr<TlsContext> quic_tls;
  // For HTTP/3, one per entry of `addresses` or none at all: a UDP socket that is bound to it already, of which the
  // server takes a duplicate; -1: it opens one. For worker processes, see WorkerSupervisor in server.py.
  std::vector<int> udp_sockets;
};

// A Unix domain socket to listen on, for plaintext HTTP/1.1 and (if
// Http2Settings::cleartext is set) HTTP/2 with prior knowledge.
struct UnixListenSpec {
  std::string path;      // absolute; the socket file is created there and removed when the listener closes
  unsigned mode = 0600;  // permission bits of the socket file
  int64_t group = -1;    // group id that gets the socket file; -1: the process's
  int backlog = 1024;
  // Anything the application wants to find again as PeerInfo::listener_tag of
  // the listener's requests. The listener, its connections and their
  // exchanges share it: it is released when the last of them is gone, on
  // whatever thread that happens.
  std::shared_ptr<const void> tag;
};

// A listener without a socket of its own: the application hands it connected
// stream sockets (Server::adopt), each with the address that stands for its
// peer. Plaintext HTTP/1.1 and (if Http2Settings::cleartext is set) HTTP/2
// with prior knowledge, or with `tls` what a TLS listener on TCP serves.
struct AdoptedListenSpec {
  std::shared_ptr<TlsContext> tls;  // null: plaintext
  std::shared_ptr<const void> tag;  // as UnixListenSpec::tag
};

class Http3Listener;

// Replacement TLS contexts of the listeners of one listen() call, as in its ListenSpec.
struct ListenerTls {
  std::shared_ptr<TlsContext> tcp;
  std::shared_ptr<TlsContext> quic;
};

class Server {
 public:
  Server(std::shared_ptr<Engine> engine, ServerConfig cfg, RequestHandler handler);
  ~Server();

  // Bind a listener. Returns the bound TCP port through `bound`.
  // Binds every address of `spec`, or none if it fails. Of several, those the
  // machine doesn't have go to `skipped`; one must be left.
  Error listen(const ListenSpec& spec, uint16_t& bound, std::vector<std::string>* skipped = nullptr);
  void start();
  // Give new connections other TLS contexts: one entry per listener, in
  // listen() order, null where the listener has none. All or nothing. Open
  // connections and handshakes in progress keep their context. `adopted`:
  // the contexts of adopted listeners by their id, part of the same all or
  // nothing; one that was closed meanwhile is skipped. Thread-safe once every
  // listen() call returned.
  Error set_tls(const std::vector<ListenerTls>& contexts,
                const std::vector<std::pair<uint32_t, std::shared_ptr<TlsContext>>>& adopted = {});
  // Stop accepting, let in-flight exchanges finish for up to `grace`
  // seconds, then force-close: ServerCore::drain() of the whole server, which
  // says what it waits for. `done` runs once the listening sockets are
  // closed too, on an I/O thread or, if the engine is or gets stopped, on the
  // calling thread or the one that stops it. A second call joins the first:
  // its `done` runs when that drain is complete (at once if it is), and a
  // shorter `grace` ends it sooner.
  void stop(double grace, std::function<void()> done);

  // Listen on a Unix domain socket, also while the server runs: it accepts at
  // once then, otherwise from start() on. `id` (never 0, never used twice) is
  // PeerInfo::listener of its requests. Thread-safe. The file at `spec.path`
  // must not exist, unless it is a socket nobody listens on any more (left by
  // a process that crashed) that belongs to this user: that one is replaced.
  // Fails with ErrorKind::closed once stop() was called.
  Error listen_unix(const UnixListenSpec& spec, uint32_t& id);
  // Close one Unix listener and nothing else: stop accepting on it, remove
  // its socket file (if it is still the one this listener created), let its
  // connections finish for up to `grace` seconds, then force-close them.
  // `done` runs as for stop(). False if there is no such listener (any
  // more): `done` runs at once then, unless the listener still drains (an
  // earlier close, or the server's stop), which this call joins as a second
  // stop() joins the first. Thread-safe.
  bool close_unix(uint32_t id, double grace, std::function<void()> done);

  // Open an adopted listener, also while the server runs or before start().
  // `id` is as for listen_unix() and from the same numbers. Thread-safe.
  // Fails with ErrorKind::closed once stop() was called.
  Error open_adopted(const AdoptedListenSpec& spec, uint32_t& id);
  // Serve the connected stream socket `fd` (AF_UNIX, AF_INET or AF_INET6) as a
  // connection of the adopted listener `id` whose peer is `peer`: its address
  // (not the unspecified one, also not as an IPv4-mapped address) and port
  // are PeerInfo's, as they are given, and the address counts for the
  // per-client limit as a TCP peer's does (an IPv4-mapped one as IPv4). The
  // result says what became of it, and took_descriptor() whose the descriptor
  // is: the server closes it in every case that it took it, at once if it
  // refused the connection, as an accepted one would be. Thread-safe, never blocks.
  Adopted adopt(uint32_t id, int fd, const tcp::endpoint& peer) { return core_->adopt(id, fd, peer); }
  // adopt() for a connection without a socket: the application feeds `out`
  // what the peer sent and is handed its output through `app`, see
  // MemoryTransport. `io`: the thread that serves it, on which the
  // application then calls `out` (a manual loop of the engine, for a
  // connection that is served on the application's own thread); null: one of
  // the engine's. `out` is set with Adopted::taken only: with any other
  // result there is no connection, and nothing of `app` was called.
  Adopted adopt_memory(uint32_t id, const tcp::endpoint& peer, std::unique_ptr<MemoryTransport::Peer> app, IoThread* io,
                       std::shared_ptr<MemoryTransport>& out) {
    return core_->adopt_memory(id, peer, std::move(app), io, out);
  }
  // Close one adopted listener and nothing else: adopt() takes no more for
  // it, connections in the TLS handshake or the preface sniff are closed,
  // the others finish for up to `grace` seconds and are force-closed then.
  // `done` and the result as for close_unix(). Thread-safe.
  bool close_adopted(uint32_t id, double grace, std::function<void()> done);
  size_t connection_count() { return core_->connection_count(); }
  const std::shared_ptr<ServerCore>& core() const { return core_; }

 private:
  struct TcpListener;
  struct UnixListener;
  // `udp`: an entry of ListenSpec::udp_sockets.
  Error bind(const ListenSpec& spec, const asio::ip::address& addr, uint16_t port, int udp, IoThread& io, bool v6_only,
             std::shared_ptr<TcpListener>& out);
  std::shared_ptr<ServerCore> core_;
  std::vector<std::shared_ptr<TcpListener>> listeners_;
  size_t listen_calls_ = 0;  // successful ones; TcpListener::group counts them
  std::vector<std::shared_ptr<Http3Listener>> h3_listeners_;
  // Unix and adopted listeners come and go while the server runs. Guards all
  // that follows.
  std::mutex listeners_mu_;
  // stop() was called. Under the lock, so that a listener is opened either
  // before it, and closed by it, or not at all.
  bool stopped_ = false;
  size_t asked_ = 0;     // stop(): of listeners_, those whose threads were asked to close them
  size_t h3_asked_ = 0;  // and of h3_listeners_
  std::vector<std::shared_ptr<UnixListener>> unix_listeners_;
  uint32_t next_listener_id_ = 1;  // of both kinds
  bool started_ = false;
};

}  // namespace wh
