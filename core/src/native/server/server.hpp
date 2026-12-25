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

// A connection that a Unix listener accepted, or an adopted listener was
// given, and that is not registered yet: it waits for its I/O thread or is in
// the TLS handshake or the h2c preface sniff. The listener's
// close waits for these as well (ServerCore::hold). Gone with its last copy.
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
  // Unix and adopted listeners only: until the connection is registered or
  // closed, see ListenerHold. ServerCore::add() lets go of it.
  std::shared_ptr<ListenerHold> pending;
};

// Somebody that a Unix or adopted listener must wait for although it has no
// connection of it (yet): what feeds the listener, while it is idle. Both are
// called at most once, from any thread and without a lock of the server held,
// and possibly while or after the owner lets go: they hold nothing that this
// would make dangle, and neither blocks.
struct ListenerOwner {
  // The listener drains: finish, and let go by `deadline` at the latest. The
  // forced end may come before it (a later close or stop with less patience).
  std::function<void(Clock::time_point deadline)> drain;
  // The patience is over, or the server or its engine is gone: let go now.
  std::function<void()> force;
};

class ServerCore : public std::enable_shared_from_this<ServerCore> {
 public:
  ServerCore(std::shared_ptr<Engine> e, ServerConfig c, RequestHandler h)
      : config(std::move(c)), handler(std::move(h)), engine(std::move(e)),
        file_workers(std::make_shared<FileWorkers>(config.file_threads)),
        connections(std::make_shared<ConnectionLimiter>(config.limits.max_connections)),
        clients(std::make_shared<ClientLimiter>(config.limits)) {}
  ~ServerCore() { parked_.release(); }

  // Mutated only by Server::listen() before start(); read-only afterwards.
  ServerConfig config;
  const RequestHandler handler;
  const std::shared_ptr<Engine> engine;
  const std::shared_ptr<FileWorkers> file_workers;
  const std::shared_ptr<ConnectionLimiter> connections;
  const std::shared_ptr<ClientLimiter> clients;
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
  // own(), watch()) is refused like that of a draining one.
  void open_listener(uint32_t listener, ListenerKind kind);
  // Whether `listener` is an adopted listener whose close is not done yet.
  bool closing_adopted(uint32_t listener);
  // The one drain of `listener` (a Unix or adopted one), or with 0 of the
  // whole server, which is that of every such listener and of all connections.
  // The first call begins it: add(), hold(), own() and watch() take no more,
  // connections in the TLS handshake or the h2c preface sniff are closed (they
  // have no request yet that patience would be for), owners are told
  // (ListenerOwner::drain) and the registered connections shut down
  // gracefully. At `deadline` what is left is force-closed and the owners are
  // told so. The drain is complete when the last registered connection, hold
  // and owner has let go; `done` runs then, once, on the thread that sees it.
  // Thread-safe.
  //
  // Every later call joins: its `done` runs with the first one's, and a
  // `deadline` before the current one replaces it (never a later one: nobody
  // is told twice, and the first was a promise to its caller). The server's
  // drain joins every listener's that runs, and a listener's that begins is
  // part of the server's. `done` runs at once for a drain that is complete or
  // a listener that never was.
  //
  // The deadline bounds it for everything but an owner, whose code may still
  // run and which the drain always waits for. After the forced end these are
  // not waited for: a hold (its connection is queued for a thread that has not
  // come to it), what lives on a manual loop (its owner may not serve it any
  // more; the close waits in its queue), and after kForcedWait more a
  // registered connection whose I/O thread did not get to close it. A thread
  // that is not stuck closes its connections long before that, and the drain
  // is complete the moment the last one is gone. Once the engine's threads are
  // stopped, or in a fork() child, nothing makes progress: every drain is
  // complete then, on the stopping thread, and owners are told `force`.
  void drain(uint32_t listener, Clock::time_point deadline, std::function<void()> done);
  static constexpr std::chrono::milliseconds kForcedWait{50};
  // The Unix and adopted listeners that are open or drain.
  size_t listener_count();
  // For a connection that `listener` just accepted or was given. Null: the
  // listener is closed, close the socket.
  [[nodiscard]] std::shared_ptr<ListenerHold> hold(uint32_t listener);
  // For an owner of `listener` that has no connection: the drain waits until
  // the result is let go of. Null: the listener drains or is gone, or the
  // engine is stopped, and nothing of `owner` is called after that.
  [[nodiscard]] std::shared_ptr<ListenerHold> own(uint32_t listener, ListenerOwner owner);
  // The server object is destroyed without a stop: the owners are told `force`.
  void forsake_owners();
  // `t` is the transport of the held connection, to close with the listener.
  // False: the listener is closed, close `t`.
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
  void start_h1(std::shared_ptr<Transport> t, std::shared_ptr<const TlsInfo> info,
                std::string initial, ConnectionSlots slots);
  void start_h2(std::shared_ptr<Transport> t, std::shared_ptr<const TlsInfo> info,
                std::string initial, ConnectionSlots slots);

  std::mutex mu_;
  struct Entry {
    std::weak_ptr<ServerConnection> conn;
    ConnectionSlots slots;
    uint32_t listener = 0;
    bool manual = false;  // lives on a manual loop
  };
  struct Drain {
    Clock::time_point deadline;
    bool forced = false;     // the deadline came
    bool abandoned = false;  // and kForcedWait after it
    std::vector<std::function<void()>> waiters;
    std::shared_ptr<Timer> timer;  // used on the engine's first thread only
  };
  // What a completed drain leaves to do once the lock is released.
  struct Ended {
    std::vector<std::function<void()>> waiters;
    std::vector<std::shared_ptr<Timer>> timers;
  };
  struct Held {
    std::weak_ptr<Transport> transport;  // once watch() knows it
    std::shared_ptr<const ListenerOwner> owner;  // own()
    bool forced = false;  // the owner was told
  };
  // The connections of one Unix or adopted listener, from open_listener() until its drain is complete.
  struct Group {
    ListenerKind kind = ListenerKind::unix_socket;
    size_t count = 0;         // registered
    size_t manual_count = 0;  // of them, on a manual loop
    size_t owners = 0;        // of `pending`
    std::unique_ptr<Drain> drain;
    std::unordered_map<uint64_t, Held> pending;  // by ListenerHold::key
    bool complete() const {
      if (!drain) return false;
      if (!drain->forced) return count == 0 && pending.empty();
      return owners == 0 && (drain->abandoned || count == manual_count);
    }
  };
  using Owners = std::vector<std::shared_ptr<const ListenerOwner>>;
  friend struct ListenerHold;
  void release(const ListenerHold& hold);
  // With mu_ held.
  std::shared_ptr<ListenerHold> hold_for(uint32_t listener, std::shared_ptr<const ListenerOwner> owner);
  void end(std::unique_ptr<Drain>& drain, Ended& ended);
  void settle(std::unordered_map<uint32_t, Group>::iterator group, Ended& ended);
  void settle(Ended& ended);  // the server's
  static void force_owners(Group& group, Owners& owners);
  // Without it.
  void finish(Ended& ended);
  void park();            // once: give_up() when the engine stops
  void arm(uint32_t which);    // the deadline of that drain, on the engine's first thread
  void force(uint32_t which);  // its forced end
  void abandon(uint32_t which);  // kForcedWait later: no connection is waited for any more
  void give_up();         // nothing makes progress any more: every drain is complete
  std::unordered_map<uint64_t, Entry> conns_;
  size_t manual_conns_ = 0;  // of conns_, on a manual loop
  std::unordered_map<uint32_t, Group> groups_;
  std::atomic<uint64_t> next_id_{1};
  std::unique_ptr<Drain> stop_;  // the server's drain while it runs
  bool stop_done_ = false;
  std::once_flag park_once_;
  IoThread::Ticket parked_;
};

struct ListenSpec {
  std::vector<std::string> addresses = {"127.0.0.1"};  // IP literals, all bound to one port
  uint16_t port = 0;
  bool ipv6_only = false;  // an IPv6 wildcard address doesn't take IPv4 connections
  std::shared_ptr<TlsContext> tls;  // TCP listener TLS
  bool reuse_port = false;
  int backlog = 1024;
  bool http3 = false;               // also listen on UDP (QUIC)
  std::shared_ptr<TlsContext> quic_tls;
};

// A Unix domain socket to listen on, for plaintext HTTP/1.1 and (if
// Http2Settings::cleartext is set) HTTP/2 with prior knowledge.
struct UnixListenSpec {
  std::string path;       // absolute; the socket file is created there and removed when the listener closes
  unsigned mode = 0600;   // permission bits of the socket file
  int64_t group = -1;     // group id that gets the socket file; -1: the process's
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

// What became of a connection given to Server::adopt() or adopt_memory():
// served, or why not. The first reason that holds, in this order.
enum class Adopted {
  taken,             // it is served
  no_listener,       // no such adopted listener: there never was one, or its close is done
  draining,          // the listener is being closed and takes no more
  stopped,           // the server is stopped, or stops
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
  Adopted adopt(uint32_t id, int fd, const tcp::endpoint& peer);
  // adopt() for a connection without a socket: the application feeds `out`
  // what the peer sent and is handed its output through `app`, see
  // MemoryTransport. `io`: the thread that serves it, on which the
  // application then calls `out` (a manual loop of the engine, for a
  // connection that is served on the application's own thread); null: one of
  // the engine's. `out` is set with Adopted::taken only: with any other
  // result there is no connection, and nothing of `app` was called.
  Adopted adopt_memory(uint32_t id, const tcp::endpoint& peer, std::unique_ptr<MemoryTransport::Peer> app,
                       IoThread* io, std::shared_ptr<MemoryTransport>& out);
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
  struct AdoptedListener;
  struct Finish;
  // The admission of a connection for the adopted listener `id`, the same for
  // adopt() and adopt_memory(): `l` and what the connection holds from now on
  // (`slots`), or why it is refused.
  Adopted admit(uint32_t id, const asio::ip::address& peer, std::shared_ptr<AdoptedListener>& l,
                ConnectionSlots& slots);
  Error bind(const ListenSpec& spec, const asio::ip::address& addr, uint16_t port, IoThread& io, bool v6_only,
             std::shared_ptr<TcpListener>& out);
  std::shared_ptr<ServerCore> core_;
  std::vector<std::shared_ptr<TcpListener>> listeners_;
  size_t listen_calls_ = 0;  // successful ones; TcpListener::group counts them
  std::vector<std::shared_ptr<Http3Listener>> h3_listeners_;
  std::atomic<bool> stopped_{false};
  // Unix and adopted listeners come and go while the server runs. Guards all
  // that follows.
  std::mutex listeners_mu_;
  std::vector<std::shared_ptr<UnixListener>> unix_listeners_;
  std::vector<std::shared_ptr<AdoptedListener>> adopted_listeners_;
  uint32_t next_listener_id_ = 1;  // of both kinds
  bool started_ = false;
};

}  // namespace wh
