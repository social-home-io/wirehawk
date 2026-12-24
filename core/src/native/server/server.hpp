// wirehawk core: listeners, connection registry and graceful shutdown.
#pragma once

#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "base/io.hpp"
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

// A connection that a Unix listener accepted and that is not registered yet:
// it waits for its I/O thread or is in the h2c preface sniff. The listener's
// close waits for these as well (ServerCore::hold). Gone with its last copy.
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
  // Unix listeners only: until the connection is registered or closed, see
  // ListenerHold. ServerCore::add() lets go of it.
  std::shared_ptr<ListenerHold> pending;
};

class ServerCore : public std::enable_shared_from_this<ServerCore> {
 public:
  ServerCore(std::shared_ptr<Engine> e, ServerConfig c, RequestHandler h)
      : config(std::move(c)), handler(std::move(h)), engine(std::move(e)),
        file_workers(std::make_shared<FileWorkers>(config.file_threads)),
        connections(std::make_shared<ConnectionLimiter>(config.limits.max_connections)),
        clients(std::make_shared<ClientLimiter>(config.limits)) {}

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
  // are held until the connection is removed. A connection of a Unix listener
  // (`c->listener`) is refused as well once that listener drains or is gone.
  [[nodiscard]] bool add(const std::shared_ptr<ServerConnection>& c, ConnectionSlots slots, bool always = false);
  void remove(uint64_t id);
  // Let `c` answer for the registered connection `id` (an HTTP/1.1
  // connection that became a WebSocket). No-op if `id` is gone.
  void replace(uint64_t id, const std::shared_ptr<ServerConnection>& c);
  // Registered connections: not the accepted sockets that wait for a busy I/O
  // thread, nor those in a TLS handshake or h2c preface sniff. `connections`
  // counts all of them, too. With `listener`: those of that Unix listener only
  // (0 once its close is done, whatever is left of them).
  size_t connection_count(uint32_t listener = 0);
  // Shut the connections down; with `listener`, those of that Unix listener only.
  void broadcast(bool force, uint32_t listener = 0);

  // Called (on some I/O thread) whenever the registry becomes empty while the
  // server drains. With `listener`: whenever that Unix listener, once it
  // drains, has no connection left, registered or held (ListenerHold). No-op
  // for a listener that is not open (any more).
  void set_idle_callback(std::function<void()> cb, uint32_t listener = 0);

  // The life of a Unix listener here: open_listener() when it is bound,
  // drain_listener() when it is closed, forget_listener() when its close is
  // done. Nothing is kept of it afterwards: what it accepted and still comes
  // late (add(), hold(), watch()) is refused like that of a draining one.
  void open_listener(uint32_t listener);
  // add(), hold() and watch() take no more connections of it, and those in the
  // h2c preface sniff are closed (each on its own I/O thread): they have no
  // request yet that a grace period would be for.
  void drain_listener(uint32_t listener);
  void forget_listener(uint32_t listener);
  // The Unix listeners that are open or drain.
  size_t listener_count();
  // For a connection that `listener` just accepted. Null: the listener is
  // closed, close the socket.
  [[nodiscard]] std::shared_ptr<ListenerHold> hold(uint32_t listener);
  // `t` is the transport of the held connection, to close with the listener.
  // False: the listener is closed, close `t`.
  [[nodiscard]] bool watch(const ListenerHold& hold, const std::shared_ptr<Transport>& t);
  // Idle in the sense of set_idle_callback(); with 0: no registered connection.
  bool idle(uint32_t listener);

  // Start serving an accepted socket (runs on the socket's I/O thread).
  // `slots` were taken when it was accepted; no limit is checked here.
  void serve_tcp(IoThread& io, tcp::socket sock, const tcp::endpoint& peer, std::shared_ptr<TlsContext> tls,
                 ConnectionSlots slots);
  // The same for a connection that the Unix listener `listener` accepted;
  // `fd` is the connected socket, which this takes over. Closed at once if
  // the listener was closed since the accept (`slots.pending` tells).
  void serve_unix(IoThread& io, int fd, uint32_t listener, std::shared_ptr<const void> tag, ConnectionSlots slots);

 private:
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
  };
  // The connections of one Unix listener, from open_listener() to forget_listener().
  struct Group {
    size_t count = 0;  // registered
    bool draining = false;
    std::function<void()> on_idle;
    // By ListenerHold::key; the transport once watch() knows it.
    std::unordered_map<uint64_t, std::weak_ptr<Transport>> pending;
    bool idle() const { return draining && count == 0 && pending.empty(); }
  };
  friend struct ListenerHold;
  void release(const ListenerHold& hold);
  std::unordered_map<uint64_t, Entry> conns_;
  std::unordered_map<uint32_t, Group> groups_;
  std::atomic<uint64_t> next_id_{1};
  std::function<void()> on_idle_;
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
  // connections and handshakes in progress keep their context. Thread-safe
  // once every listen() call returned.
  Error set_tls(const std::vector<ListenerTls>& contexts);
  // Stop accepting, let in-flight exchanges finish for up to `grace`
  // seconds, then force-close. `done` runs once the listening sockets are
  // closed too, on an I/O thread or, if the engine is or gets stopped, on the
  // calling thread or the one that stops it.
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
  // `done` runs as for stop(). False (and `done` runs at once) if there is no
  // such listener (any more). Thread-safe.
  bool close_unix(uint32_t id, double grace, std::function<void()> done);
  size_t connection_count() { return core_->connection_count(); }
  const std::shared_ptr<ServerCore>& core() const { return core_; }

 private:
  struct TcpListener;
  struct UnixListener;
  struct Finish;
  // Let the connections (of the Unix listener `listener`, or all with 0)
  // finish for up to `grace` seconds, then force-close them; `finish` is
  // released once when that is done.
  void drain(uint32_t listener, double grace, std::shared_ptr<Finish> finish);
  Error bind(const ListenSpec& spec, const asio::ip::address& addr, uint16_t port, IoThread& io, bool v6_only,
             std::shared_ptr<TcpListener>& out);
  std::shared_ptr<ServerCore> core_;
  std::vector<std::shared_ptr<TcpListener>> listeners_;
  size_t listen_calls_ = 0;  // successful ones; TcpListener::group counts them
  std::vector<std::shared_ptr<Http3Listener>> h3_listeners_;
  std::atomic<bool> stopped_{false};
  // Unix listeners come and go while the server runs.
  std::mutex unix_mu_;
  std::vector<std::shared_ptr<UnixListener>> unix_listeners_;
  uint32_t next_unix_id_ = 1;
  bool started_ = false;  // under unix_mu_
};

}  // namespace wh
