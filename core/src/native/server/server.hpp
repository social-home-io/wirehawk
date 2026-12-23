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
};

// What a connection holds from its admission, before any handshake, until it is
// gone: handed from the listener to the handshake and from there to the
// registry (ServerCore::add), never taken a second time. Copies share the slots.
struct ConnectionSlots {
  ConnectionLimiter::SlotPtr total;  // null without a limit
  ClientLimiter::SlotPtr client;     // null without a limit for this client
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
  // are held until the connection is removed.
  [[nodiscard]] bool add(const std::shared_ptr<ServerConnection>& c, ConnectionSlots slots, bool always = false);
  void remove(uint64_t id);
  // Let `c` answer for the registered connection `id` (an HTTP/1.1
  // connection that became a WebSocket). No-op if `id` is gone.
  void replace(uint64_t id, const std::shared_ptr<ServerConnection>& c);
  // Registered connections: not the accepted sockets that wait for a busy I/O
  // thread, nor those in a TLS handshake or h2c preface sniff. `connections`
  // counts all of them, too.
  size_t connection_count();
  void broadcast(bool force);

  // Called (on some I/O thread) whenever the registry becomes empty.
  void set_idle_callback(std::function<void()> cb);

  // Start serving an accepted socket (runs on the socket's I/O thread).
  // `slots` were taken when it was accepted; no limit is checked here.
  void serve_tcp(IoThread& io, tcp::socket sock, const tcp::endpoint& peer, std::shared_ptr<TlsContext> tls,
                 ConnectionSlots slots);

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
  };
  std::unordered_map<uint64_t, Entry> conns_;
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
  size_t connection_count() { return core_->connection_count(); }
  const std::shared_ptr<ServerCore>& core() const { return core_; }

 private:
  struct TcpListener;
  Error bind(const ListenSpec& spec, const asio::ip::address& addr, uint16_t port, IoThread& io, bool v6_only,
             std::shared_ptr<TcpListener>& out);
  std::shared_ptr<ServerCore> core_;
  std::vector<std::shared_ptr<TcpListener>> listeners_;
  size_t listen_calls_ = 0;  // successful ones; TcpListener::group counts them
  std::vector<std::shared_ptr<Http3Listener>> h3_listeners_;
  std::atomic<bool> stopped_{false};
};

}  // namespace wh
