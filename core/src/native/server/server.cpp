#include "server/server.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <utility>

#include "base/unwind.hpp"
#include "http1/server_conn.hpp"
#include "http2/server_session.hpp"
#include "http3/server.hpp"
#include "net/v6_only.hpp"
#include "server/find_file.hpp"

#if !defined(_WIN32)
#include <sys/socket.h>
#include <unistd.h>
#endif
#if defined(ASIO_HAS_LOCAL_SOCKETS)
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#endif

namespace wh {

namespace {
constexpr std::string_view kH2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
}

// --------------------------------------------------------------- ServerCore
ListenerHold::~ListenerHold() { core->release(*this); }

bool ServerCore::add(const std::shared_ptr<ServerConnection>& c, ConnectionSlots slots, bool always) {
  // Let go of only after the lock, and after `c` counts for its listener: the
  // listener is never idle in between.
  const std::shared_ptr<ListenerHold> hold = std::move(slots.pending);
  std::lock_guard lk(mu_);
  // stop() sets `draining` before broadcast() takes this lock for its
  // snapshot: seeing it false here means the snapshot will include `c`.
  if (draining.load() && !always) return false;
  Group* group = nullptr;
  if (c->listener) {
    auto it = groups_.find(c->listener);
    if (it == groups_.end() || it->second.draining) return false;  // close_unix() ran since the accept
    group = &it->second;
  }
  c->id = next_id_.fetch_add(1, std::memory_order_relaxed);
  // The entry first: without memory for it nothing is counted, and nothing is left to undo.
  conns_.emplace(c->id, Entry{c, std::move(slots), c->listener});
  if (group) ++group->count;
  return true;
}

void ServerCore::replace(uint64_t id, const std::shared_ptr<ServerConnection>& c) {
  std::lock_guard lk(mu_);
  auto it = conns_.find(id);
  if (it == conns_.end()) return;
  c->id = id;
  c->listener = it->second.listener;
  it->second.conn = c;
}

void ServerCore::remove(uint64_t id) {
  std::function<void()> cb, listener_cb;
  {
    std::lock_guard lk(mu_);
    auto it = conns_.find(id);
    if (it == conns_.end()) return;
    const uint32_t listener = it->second.listener;
    conns_.erase(it);
    if (listener) {
      // Gone already if the listener's grace period ended before the connection did.
      auto g = groups_.find(listener);
      if (g != groups_.end() && --g->second.count == 0 && g->second.idle()) listener_cb = g->second.on_idle;
    }
    if (conns_.empty() && draining.load()) cb = on_idle_;
  }
  if (listener_cb) listener_cb();
  if (cb) cb();
}

void ServerCore::forsake(const IoThread& loop) {
  std::vector<std::pair<uint64_t, std::shared_ptr<ServerConnection>>> left;
  {
    std::lock_guard lk(mu_);
    for (auto& [id, entry] : conns_)
      if (auto conn = entry.conn.lock(); conn && conn->io == &loop) left.emplace_back(id, std::move(conn));
  }
  for (auto& [id, conn] : left) {
    conn->force_close();
    remove(id);  // whatever its close left to a later step
  }
}

size_t ServerCore::connection_count(uint32_t listener) {
  std::lock_guard lk(mu_);
  if (!listener) return conns_.size();
  auto it = groups_.find(listener);
  return it == groups_.end() ? 0 : it->second.count;
}

bool ServerCore::idle(uint32_t listener) {
  std::lock_guard lk(mu_);
  if (!listener) return conns_.empty();
  auto it = groups_.find(listener);
  return it == groups_.end() || it->second.idle();
}

void ServerCore::set_idle_callback(std::function<void()> cb, uint32_t listener) {
  std::lock_guard lk(mu_);
  if (!listener) {
    on_idle_.swap(cb);
  } else if (auto it = groups_.find(listener); it != groups_.end()) {
    it->second.on_idle.swap(cb);
  }
}

void ServerCore::open_listener(uint32_t listener) {
  std::lock_guard lk(mu_);
  groups_.try_emplace(listener);
}

void ServerCore::drain_listener(uint32_t listener) {
  std::vector<std::shared_ptr<Transport>> sniffing;
  {
    std::lock_guard lk(mu_);
    auto it = groups_.find(listener);
    if (it == groups_.end()) return;
    it->second.draining = true;
    for (auto& [key, weak] : it->second.pending)
      if (auto t = weak.lock()) sniffing.push_back(std::move(t));
  }
  // The pending read ends with an error, and with it the sniff and its hold.
  // A connection whose I/O thread has not come to it yet has no transport:
  // serve_fd() closes it.
  for (auto& t : sniffing) {
    IoThread& io = t->io();
    io.try_submit([t = std::move(t)] { t->close(); });
  }
}

void ServerCore::forget_listener(uint32_t listener) {
  decltype(groups_)::node_type gone;  // destroyed after the lock, with its callback
  std::lock_guard lk(mu_);
  gone = groups_.extract(listener);
}

size_t ServerCore::listener_count() {
  std::lock_guard lk(mu_);
  return groups_.size();
}

std::shared_ptr<ListenerHold> ServerCore::hold(uint32_t listener) {
  const uint64_t key = next_id_.fetch_add(1, std::memory_order_relaxed);
  auto h = std::make_shared<ListenerHold>(shared_from_this(), listener, key);
  {
    std::lock_guard lk(mu_);
    auto it = groups_.find(listener);
    if (it != groups_.end() && !it->second.draining) {
      it->second.pending.emplace(h->key, std::weak_ptr<Transport>());
      return h;
    }
  }
  return nullptr;  // `h` goes after the lock: release() takes it
}

bool ServerCore::watch(const ListenerHold& hold, const std::shared_ptr<Transport>& t) {
  std::lock_guard lk(mu_);
  auto it = groups_.find(hold.listener);
  if (it == groups_.end() || it->second.draining) return false;
  auto p = it->second.pending.find(hold.key);
  if (p == it->second.pending.end()) return false;
  p->second = t;
  return true;
}

void ServerCore::release(const ListenerHold& hold) {
  std::function<void()> cb;
  {
    std::lock_guard lk(mu_);
    auto it = groups_.find(hold.listener);
    if (it == groups_.end()) return;
    if (it->second.pending.erase(hold.key) && it->second.idle()) cb = it->second.on_idle;
  }
  if (cb) cb();
}

void ServerCore::broadcast(bool force, uint32_t listener) {
  std::vector<std::shared_ptr<ServerConnection>> live;
  {
    std::lock_guard lk(mu_);
    for (auto& [id, e] : conns_) {
      if (listener && e.listener != listener) continue;
      if (auto c = e.conn.lock()) live.push_back(std::move(c));
    }
  }
  for (auto& c : live) {
    c->io->try_submit([c, force] {
      if (force)
        c->force_close();
      else
        c->graceful_shutdown();
    });
  }
}

void ServerCore::serve_tcp(IoThread& io, tcp::socket sock, const tcp::endpoint& peer,
                           std::shared_ptr<TlsContext> tls, ConnectionSlots slots) {
  asio::error_code ec;
  if (draining.load()) {  // stop() ran since the accept
    sock.close(ec);
    return;
  }
  sock.set_option(tcp::no_delay(true), ec);
  if (!tls) {
    serve_plain(std::make_shared<TcpTransport>(io, std::move(sock), peer), std::move(slots));
    return;
  }
  serve_tls(std::make_shared<TlsTransport>(io, std::move(sock), std::move(tls), peer), std::move(slots));
}

template <class T>
void ServerCore::serve_tls(std::shared_ptr<T> t, ConnectionSlots slots) {
  auto timer = std::make_shared<Timer>(t->io());
  timer->expires_after(timer_duration(config.timeouts.tls_handshake));
  timer->async_wait([t](const asio::error_code& e) {
    if (!e) t->close();
  });
  auto self = shared_from_this();
  t->handshake(asio::ssl::stream_base::server, [self, t, timer, slots](const asio::error_code& e) {
    timer->cancel();
    // stop() may have run during the handshake: it never saw this socket.
    if (e || self->draining.load()) {
      t->close();
      return;
    }
    auto info = std::make_shared<TlsInfo>(TlsContext::info(t->ssl()));
    if (info->alpn == "h2" && self->config.http2.enabled)
      self->start_h2(t, info, {}, slots);
    else if (self->config.http1.enabled)
      self->start_h1(t, info, {}, slots);
    else
      t->close();
  });
}

void ServerCore::serve_fd(IoThread& io, int fd, ListenerRef listener, std::optional<tcp::endpoint> peer,
                          std::shared_ptr<TlsContext> tls, ConnectionSlots slots) {
  asio::error_code ec;
  // The transports are written for TCP sockets, and all they do with one works
  // on any stream socket: reading, writing, waiting, shutdown and close. Only
  // the socket's addresses would be read wrongly, and Transport answers for
  // those itself once it knows the listener (set_listener).
  tcp::socket sock(io.context());
  sock.assign(tcp::v6(), fd, ec);
  if (ec) {
    ::close(fd);
    return;
  }
  if (draining.load() || !slots.pending) {  // stop() ran since the accept
    sock.close(ec);
    return;
  }
  // An adopted socket is often a TCP one; any other refuses this, which is fine.
  if (listener.kind == ListenerKind::adopted) sock.set_option(tcp::no_delay(true), ec);
  std::shared_ptr<TlsTransport> secure;
  std::shared_ptr<Transport> t;
  if (tls)
    t = secure = std::make_shared<TlsTransport>(io, std::move(sock), std::move(tls), peer);
  else
    t = std::make_shared<TcpTransport>(io, std::move(sock), peer);
  t->set_listener(std::move(listener));
  // The listener closes the connection from here on, also in the handshake and
  // the sniff, which would wait for their timeouts otherwise. Refused if it
  // was closed while the socket waited for this thread.
  if (!watch(*slots.pending, t)) {
    t->close();
    return;
  }
  if (secure)
    serve_tls(std::move(secure), std::move(slots));
  else
    serve_plain(std::move(t), std::move(slots));
}

void ServerCore::serve_memory(std::shared_ptr<MemoryTransport> t, ConnectionSlots slots) {
  // As in serve_fd(): the listener closes the connection from here on.
  if (draining.load() || !slots.pending || !watch(*slots.pending, t)) {
    t->close();
    return;
  }
  if (t->secure())
    serve_tls(std::move(t), std::move(slots));
  else
    serve_plain(std::move(t), std::move(slots));
}

void ServerCore::serve_plain(std::shared_ptr<Transport> t, ConnectionSlots slots) {
  if (!config.http2.enabled || !config.http2.cleartext) {
    if (config.http1.enabled)
      start_h1(std::move(t), nullptr, {}, std::move(slots));
    else
      t->close();
    return;
  }
  // The sniff is bounded by the request-header timeout, like a partial
  // HTTP/1 head would be.
  auto timer = std::make_shared<Timer>(t->io());
  timer->expires_after(timer_duration(config.timeouts.request_header > 0 ? config.timeouts.request_header : 10.0));
  timer->async_wait([t](const asio::error_code& e) {
    if (!e) t->close();
  });
  // Sniff for the HTTP/2 connection preface (h2c prior knowledge). Only the
  // pending read handler owns the sniffer (no self-reference): if the
  // io_context stops with the read pending, everything is released.
  struct Sniff : std::enable_shared_from_this<Sniff> {
    std::shared_ptr<ServerCore> core;
    std::shared_ptr<Transport> t;
    std::shared_ptr<Timer> timer;
    ConnectionSlots slots;
    std::string buf;
    char tmp[4096];

    void read() {
      auto self = shared_from_this();
      t->read_some(asio::buffer(tmp), [self](const asio::error_code& ec, size_t n) { self->on_read(ec, n); });
    }
    void on_read(const asio::error_code& ec, size_t n) {
      // stop() may have run during the sniff: it never saw this socket.
      if (ec || core->draining.load()) {
        timer->cancel();
        t->close();
        return;
      }
      buf.append(tmp, n);
      size_t cmp = std::min(buf.size(), kH2Preface.size());
      bool prefix_match = std::memcmp(buf.data(), kH2Preface.data(), cmp) == 0;
      if (prefix_match && buf.size() < kH2Preface.size()) {
        read();
        return;
      }
      timer->cancel();
      if (prefix_match)
        core->start_h2(t, nullptr, std::move(buf), std::move(slots));
      else if (core->config.http1.enabled)
        core->start_h1(t, nullptr, std::move(buf), std::move(slots));
      else
        t->close();
    }
  };
  auto st = std::make_shared<Sniff>();
  st->core = shared_from_this();
  st->t = std::move(t);
  st->timer = std::move(timer);
  st->slots = std::move(slots);
  st->read();
}

// The first step of a connection that is registered. If it has no memory, the connection may be
// left with nothing that would ever call it again, and nothing that would close it: it gives up,
// and its entry goes with that.
template <class C>
void ServerCore::begin(C& c, std::string initial) {
  try {
    c.start(std::move(initial));
  }
  WH_RETHROW_FORCED_UNWIND
  catch (...) {
    c.give_up();
  }
}

void ServerCore::start_h1(std::shared_ptr<Transport> t, std::shared_ptr<const TlsInfo> info,
                          std::string initial, ConnectionSlots slots) {
  auto keep = t;
  const auto hold = slots.pending;  // its listener's close waits until `t` is closed, if it is refused below
  auto c = std::make_shared<H1ServerConn>(shared_from_this(), std::move(t), std::move(info));
  c->listener = keep->listener();
  if (!add(c, std::move(slots))) {  // stop() began after this socket was accepted
    keep->close();
    return;
  }
  begin(*c, std::move(initial));
}

void ServerCore::start_h2(std::shared_ptr<Transport> t, std::shared_ptr<const TlsInfo> info,
                          std::string initial, ConnectionSlots slots) {
  auto keep = t;
  const auto hold = slots.pending;  // its listener's close waits until `t` is closed, if it is refused below
  auto c = std::make_shared<H2ServerSession>(shared_from_this(), std::move(t), std::move(info));
  c->listener = keep->listener();
  if (!add(c, std::move(slots))) {  // stop() began after this socket was accepted
    keep->close();
    return;
  }
  begin(*c, std::move(initial));
}

// ---------------------------------------------------------------- listeners
struct Server::TcpListener : std::enable_shared_from_this<TcpListener> {
  TcpListener(IoThread& io, std::shared_ptr<ServerCore> core, std::shared_ptr<TlsContext> tls)
      : io(io), acceptor(io.context()), core(std::move(core)), tls(std::move(tls)) {}

  void accept() {
    if (!acceptor.is_open()) return;
    IoThread* target = &core->engine->next();
    // Weak capture: a pending accept must not keep the listener (and through
    // it the core and engine) alive; Server::listeners_ owns it. `target` is
    // only used once `self` is locked: self->core->engine owns that thread.
    std::weak_ptr<TcpListener> weak = shared_from_this();
    // Taken by accept() itself: the socket no longer tells once the peer has reset it.
    auto peer = std::make_shared<tcp::endpoint>();
    acceptor.async_accept(target->context(), *peer, [weak, target, peer](const asio::error_code& ec, tcp::socket s) {
      auto self = weak.lock();
      if (!self || ec == asio::error::operation_aborted || !self->acceptor.is_open()) return;
      if (!ec && !self->core->draining.load()) {
        try {
          self->admit(target, std::move(s), *peer);
        }
        WH_RETHROW_FORCED_UNWIND
        catch (...) {  // out of memory: this connection is lost, the listener goes on
        }
      }
      if (ec && ec != asio::error::connection_aborted) {
        // EMFILE/ENFILE/ENOBUFS/ENOMEM and anything unexpected: back off
        // briefly instead of spinning on a failing accept. A connection the
        // peer reset while queued (ECONNABORTED) is harmless: accept again.
        auto timer = std::make_shared<Timer>(self->io, std::chrono::milliseconds(50));
        timer->async_wait([weak, timer](const asio::error_code&) {
          if (auto l = weak.lock()) l->accept();
        });
        return;
      }
      self->accept();
    });
  }

  // The connection counts from here on, not only once `target` has time for
  // it: a busy thread must not queue more sockets than the limits allow.
  void admit(IoThread* target, tcp::socket s, const tcp::endpoint& peer) {
    ConnectionSlots slots;  // given back by whoever has it last, also if `target` never runs the task
    asio::error_code ec;
    // No address (some systems, for a connection reset while queued): the peer is gone already.
    if (peer.address().is_unspecified() ||
        (core->clients->enabled() && !core->clients->acquire(peer.address(), slots.client))) {
      s.close(ec);
      return;
    }
    if (!core->connections->acquire(slots.total)) {
      s.close(ec);
      return;
    }
    auto sock = std::make_shared<tcp::socket>(std::move(s));
    // Refused if `target` was told to stop: the socket closes and the slots are
    // free again, instead of waiting there with the listener (see start()).
    target->try_submit([self = shared_from_this(), target, sock, peer, slots = std::move(slots)]() mutable {
      self->core->serve_tcp(*target, std::move(*sock), peer, self->tls.get(), std::move(slots));
    });
  }

  IoThread& io;
  tcp::acceptor acceptor;
  std::shared_ptr<ServerCore> core;
  TlsSlot tls;  // null: plaintext
  std::shared_ptr<Http3Listener> h3;  // the QUIC listener on the same port, if any
  size_t group = 0;                   // the listen() call it belongs to
};

// One Unix domain socket: accepts like TcpListener, without TLS and without a
// per-client limit (its peers have no address).
struct Server::UnixListener : std::enable_shared_from_this<UnixListener> {
#if defined(ASIO_HAS_LOCAL_SOCKETS)
  using protocol = asio::local::stream_protocol;

  UnixListener(IoThread& io, std::shared_ptr<ServerCore> core) : io(io), acceptor(io.context()), core(std::move(core)) {}
  // Also when nothing closed it (the server was dropped while it ran).
  ~UnixListener() { remove_file(); }

  void accept() {
    if (!acceptor.is_open()) return;
    IoThread* target = &core->engine->next();
    std::weak_ptr<UnixListener> weak = shared_from_this();  // as in TcpListener::accept()
    // The socket is accepted into this thread's io_context, not `target`'s:
    // the accept that waits owns it, and may outlive `target` when the engine
    // goes (its threads are destroyed one after the other). Only the
    // descriptor moves on, see admit().
    acceptor.async_accept([weak, target](const asio::error_code& ec, protocol::socket s) {
      auto self = weak.lock();
      if (!self || ec == asio::error::operation_aborted || !self->acceptor.is_open()) return;
      if (!ec && !self->core->draining.load()) {
        try {
          self->admit(target, std::move(s));
        }
        WH_RETHROW_FORCED_UNWIND
        catch (...) {  // out of memory: this connection is lost, the listener goes on
        }
      }
      if (ec && ec != asio::error::connection_aborted) {
        auto timer = std::make_shared<Timer>(self->io, std::chrono::milliseconds(50));
        timer->async_wait([weak, timer](const asio::error_code&) {
          if (auto l = weak.lock()) l->accept();
        });
        return;
      }
      self->accept();
    });
  }

  void admit(IoThread* target, protocol::socket s) {
    ConnectionSlots slots;
    asio::error_code ec;
    // Null if close_unix() ran since the accept. Held until the connection is
    // registered or closed: the listener's close waits for it and closes it,
    // wherever it is on the way.
    slots.pending = core->hold(id);
    if (!slots.pending || !core->connections->acquire(slots.total)) {
      s.close(ec);
      return;
    }
    // The descriptor alone goes to `target`, which makes its own socket of it
    // (serve_fd). Closed here if `target` never runs the task, or is refused it.
    auto fd = std::make_shared<Fd>();
    const int released = s.release(ec);
    if (ec) {
      s.close(ec);
      return;
    }
    *fd = Fd(released);
    target->try_submit([self = shared_from_this(), target, fd, slots = std::move(slots)]() mutable {
      self->core->serve_fd(*target, fd->release(), {ListenerKind::unix_socket, self->id, self->tag}, {}, nullptr,
                           std::move(slots));
    });
  }

  // Bind, set the owner and the permissions, and listen: all of it or nothing.
  Error open(const UnixListenSpec& spec) {
    path = spec.path;
    if (Error e = clear_stale()) return e;
    asio::error_code ec;
    acceptor.open(protocol(), ec);
    if (ec) return Error::make_bind("socket", ec);
    acceptor.bind(protocol::endpoint(path), ec);
    if (ec) return Error::make_bind("bind " + path, ec);
    // The file is this listener's from here on: remove_file() tells by these.
    struct stat st {};
    if (::lstat(path.c_str(), &st) != 0) return fail("bind", errno);
    if (!S_ISSOCK(st.st_mode)) return fail("bind", EBUSY, "the path was replaced while the listener started");
    dev = st.st_dev;
    ino = st.st_ino;
    pid = ::getpid();
    owned = true;
    // Nobody can connect before listen(), whatever the umask left: the
    // permissions are in place when the first connection is possible.
    if (spec.group >= 0 && ::lchown(path.c_str(), static_cast<uid_t>(-1), static_cast<gid_t>(spec.group)) != 0)
      return fail("chown", errno);
    if (int err = set_mode(static_cast<mode_t>(spec.mode))) return fail("chmod", err);
    if (!is_own_file()) return fail("bind", EBUSY, "the path was replaced while the listener started");
    acceptor.listen(spec.backlog > 0 ? spec.backlog : asio::socket_base::max_listen_connections, ec);
    if (ec) return fail("listen", ec.value());
    return {};
  }

  int set_mode(mode_t mode) const {
    if (::fchmodat(AT_FDCWD, path.c_str(), mode, AT_SYMLINK_NOFOLLOW) == 0) return 0;
#ifdef __linux__
    // glibc before 2.32 rejects AT_SYMLINK_NOFOLLOW. Pin the socket instead:
    // chmod via procfs acts on this inode even if the path changes meanwhile.
    if (errno != ENOTSUP) return errno;
    const int fd = ::open(path.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return errno;
    struct stat st {};
    int err = 0;
    if (::fstat(fd, &st) != 0)
      err = errno;
    else if (!S_ISSOCK(st.st_mode) || st.st_dev != dev || st.st_ino != ino)
      err = EBUSY;
    else {
      char proc[48];
      std::snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
      if (::chmod(proc, mode) != 0) err = errno;
    }
    ::close(fd);
    return err;
#else
    return errno;
#endif
  }

  // A file is in the way. Only a socket that nobody listens on any more goes.
  Error clear_stale() {
    struct stat st {};
    if (::lstat(path.c_str(), &st) != 0)
      return errno == ENOENT ? Error{} : in_the_way(errno, std::strerror(errno));
    if (!S_ISSOCK(st.st_mode)) return in_the_way(EEXIST, "the path exists and is not a socket");
    const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return in_the_way(errno, std::strerror(errno));
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, path.data(), path.size());
    ::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL, 0) | O_NONBLOCK);  // a full queue must not block: it is in use
    const bool refused = ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 && errno == ECONNREFUSED;
    ::close(fd);
    // Connected, queued, or no way to tell (no permission): somebody may serve it.
    if (!refused) return in_the_way(EADDRINUSE, "another process listens on the socket");
    const uid_t me = ::geteuid();
    if (st.st_uid != me && me != 0)
      return in_the_way(EADDRINUSE, "a socket of another user is left there; remove it");
    // The probe may have taken long enough for another process to replace the file.
    struct stat current {};
    if (::lstat(path.c_str(), &current) != 0)
      return errno == ENOENT ? Error{} : in_the_way(errno, std::strerror(errno));
    if (current.st_dev != st.st_dev || current.st_ino != st.st_ino || !S_ISSOCK(current.st_mode))
      return in_the_way(EADDRINUSE, "the path changed while checking the stale socket");
    if (::unlink(path.c_str()) != 0 && errno != ENOENT) return in_the_way(errno, std::strerror(errno));
    return {};
  }

  Error in_the_way(int err, const std::string& why) const {
    return Error{ErrorKind::bind, "bind " + path + ": " + why, ErrorDetail::none, err};
  }
  // After bind(): the file goes again.
  Error fail(const char* step, int err, const char* why = nullptr) {
    remove_file();
    return Error{ErrorKind::bind, std::string(step) + " " + path + ": " + (why ? why : std::strerror(err)),
                 ErrorDetail::none, err};
  }

  bool is_own_file() const {
    struct stat st {};
    return ::lstat(path.c_str(), &st) == 0 && S_ISSOCK(st.st_mode) && st.st_dev == dev && st.st_ino == ino;
  }
  // Removes the socket file, once, and only the one bind() made: not what
  // somebody put there since, and not in a fork() child, whose parent still
  // listens on it. Any thread.
  void remove_file() {
    if (!owned || pid != ::getpid() || removed.exchange(true)) return;
    if (is_own_file()) ::unlink(path.c_str());
  }

  IoThread& io;
  protocol::acceptor acceptor;
  std::shared_ptr<ServerCore> core;
  uint32_t id = 0;
  std::shared_ptr<const void> tag;  // UnixListenSpec::tag; written before the first accept only
  std::string path;
  dev_t dev = 0;
  ino_t ino = 0;
  pid_t pid = 0;
  bool owned = false;  // bind() made the file
  std::atomic<bool> removed{false};
#endif
};

// No socket to accept on: Server::adopt() is given the connections.
struct Server::AdoptedListener {
  AdoptedListener(uint32_t id, const AdoptedListenSpec& spec) : id(id), tls(spec.tls), tag(spec.tag) {}
  const uint32_t id;
  TlsSlot tls;  // null: plaintext
  const std::shared_ptr<const void> tag;
};

// `done` runs when the last holder lets go of this: each listener's thread
// once it closed its socket (at once if the thread is stopped and refuses the
// task: ~Server closes the socket then), and Server::drain().
struct Server::Finish {
  explicit Finish(std::function<void()> f) : done(std::move(f)) {}
  void release() {
    if (left.fetch_sub(1) == 1 && done) std::exchange(done, {})();
  }
  // For a listener to hold until it is closed; null in a fork() child, which
  // has no thread to wait for.
  static std::shared_ptr<void> token(const std::shared_ptr<Finish>& finish, const Engine& engine) {
    if (engine.inherited()) return nullptr;
    finish->left.fetch_add(1);
    return {finish.get(), [finish](void*) { finish->release(); }};
  }
  std::function<void()> done;
  std::atomic<size_t> left{1};  // Server::drain()
};

Server::Server(std::shared_ptr<Engine> engine, ServerConfig cfg, RequestHandler handler)
    : core_(std::make_shared<ServerCore>(std::move(engine), std::move(cfg), std::move(handler))) {}

Server::~Server() {
  // If the I/O thread is stopped, the sockets close with listeners_ instead.
  for (auto& l : listeners_) {
    auto lp = l;
    l->io.try_submit([lp = std::move(lp)] {
      asio::error_code e;
      lp->acceptor.close(e);
    });
  }
#if defined(ASIO_HAS_LOCAL_SOCKETS)
  for (auto& l : unix_listeners_) {
    l->remove_file();
    auto lp = l;
    l->io.try_submit([lp = std::move(lp)] {
      asio::error_code e;
      lp->acceptor.close(e);
    });
  }
#endif
}

namespace {
// The machine doesn't have the address, or not its family.
bool no_such_address(int err) { return err == EADDRNOTAVAIL || err == EAFNOSUPPORT; }

// stop(), close_unix() and close_adopted() in a fork() child that was handed
// the parent's server: there is nothing of it in this process to stop or to
// close. No thread would run the tasks, and the locks of the listeners and
// the connections may have been held by a thread of the parent at the moment
// of the fork. `done` runs at once and nothing else is done; the listeners
// and what they serve stay the parent's. The same holds for ~Server, through
// IoThread::try_submit(): it takes the tasks that would close the listeners
// and leaks them, and the listeners with them.
bool inherited(const ServerCore& core, std::function<void()>& done) {
  if (!core.engine->inherited()) return false;
  if (auto f = std::exchange(done, {})) f();
  return true;
}
}  // namespace

// One address and port, for TCP and (HTTP/3) UDP.
Error Server::bind(const ListenSpec& spec, const asio::ip::address& addr, uint16_t port, IoThread& io, bool v6_only,
                   std::shared_ptr<TcpListener>& out) {
  asio::error_code ec, ignored;
  const std::string where = addr.to_string() + ":" + std::to_string(port);
  auto l = std::make_shared<TcpListener>(io, core_, spec.tls);
  l->group = listen_calls_;
  tcp::endpoint ep(addr, port);
  l->acceptor.open(ep.protocol(), ec);
  if (ec) return Error::make_bind("socket", ec);
  l->acceptor.set_option(tcp::acceptor::reuse_address(true), ignored);
#if defined(SO_REUSEPORT) && !defined(_WIN32)
  if (spec.reuse_port) {
    int one = 1;
    ::setsockopt(l->acceptor.native_handle(), SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
  }
#endif
  if (addr.is_v6())
    if (Error e = set_v6_only(l->acceptor, v6_only)) return e;
  l->acceptor.bind(ep, ec);
  if (ec) return Error::make_bind("bind " + where, ec);
  l->acceptor.listen(spec.backlog > 0 ? spec.backlog : asio::socket_base::max_listen_connections, ec);
  if (ec) return Error::make_bind("listen " + where, ec);
  if (spec.http3) {
    if (Error e = Http3Listener::create(core_, io, addr.to_string(), l->acceptor.local_endpoint().port(),
                                        spec.quic_tls, spec.reuse_port, v6_only, l->h3))
      return e;
  }
  out = std::move(l);
  return {};
}

Error Server::listen(const ListenSpec& spec, uint16_t& bound, std::vector<std::string>* skipped) {
  asio::error_code ec;
  std::vector<asio::ip::address> addrs;
  for (auto& a : spec.addresses) {
    auto addr = asio::ip::make_address(a, ec);
    if (ec) return Error::make(ErrorKind::invalid, "not an IP address to listen on: " + a);
    if (std::find(addrs.begin(), addrs.end(), addr) == addrs.end()) addrs.push_back(addr);
  }
  if (addrs.empty()) return Error::make(ErrorKind::invalid, "no address to listen on");
  // Next to other addresses, "::" must leave the IPv4 ones to them.
  const bool v6_only = spec.ipv6_only || addrs.size() > 1;
  // With port 0, the first socket gets a port from the kernel that the others
  // (more addresses, UDP for HTTP/3) must take, too; if one can't, try again.
  const int attempts = spec.port == 0 ? 16 : 1;
  std::vector<std::shared_ptr<TcpListener>> group;
  Error last;
  for (int attempt = 0; attempt < attempts; ++attempt) {
    group.clear();  // closes them: nothing else refers to them yet
    if (skipped) skipped->clear();
    uint16_t port = spec.port;
    bool busy = false;
    for (auto& addr : addrs) {
      std::shared_ptr<TcpListener> l;
      Error e = bind(spec, addr, port, core_->engine->at(listeners_.size() + group.size()), v6_only, l);
      if (!e) {
        port = l->acceptor.local_endpoint().port();
        group.push_back(std::move(l));
        continue;
      }
      last = std::move(e);
      if (last.fatal) return last;
      if (last.kind == ErrorKind::bind && no_such_address(last.os_errno)) {
        if (skipped) skipped->push_back(addr.to_string());
        continue;
      }
      if (last.kind != ErrorKind::bind || last.os_errno != EADDRINUSE) return last;
      busy = true;
      break;
    }
    if (busy) continue;
    if (group.empty()) return last;
    bound = port;
    ++listen_calls_;
    for (auto& l : group) {
      listeners_.push_back(l);
      if (l->h3) h3_listeners_.push_back(l->h3);
    }
    // Advertise the first QUIC endpoint on h1/h2 responses (RFC 7838)
    // unless the application configured its own Alt-Svc value.
    if (spec.http3 && core_->config.alt_svc.empty()) {
      const uint16_t alt = core_->config.http3.alt_svc_port;
      const uint16_t public_port = alt ? alt : bound;
      core_->config.alt_svc =
          "h3=\":" + std::to_string(public_port) + "\"; ma=" + std::to_string(core_->config.http3.alt_svc_max_age);
    }
    return {};
  }
  return last;
}

void Server::start() {
  // Weak: left in the queue of a halted I/O thread, the task must not keep the
  // listener (and through it the core and engine) alive.
  for (auto& l : listeners_)
    l->io.submit([weak = std::weak_ptr<TcpListener>(l)] {
      if (auto lp = weak.lock()) lp->accept();
    });
  for (auto& h : h3_listeners_) h->start();
#if defined(ASIO_HAS_LOCAL_SOCKETS)
  std::lock_guard lk(listeners_mu_);
  started_ = true;
  for (auto& l : unix_listeners_)
    l->io.submit([weak = std::weak_ptr<UnixListener>(l)] {
      if (auto lp = weak.lock()) lp->accept();
    });
#endif
}

#if defined(ASIO_HAS_LOCAL_SOCKETS)
Error Server::listen_unix(const UnixListenSpec& spec, uint32_t& id) {
  if (spec.path.empty() || spec.path.front() != '/' || spec.path.find('\0') != std::string::npos)
    return Error::make(ErrorKind::invalid, "a Unix socket needs an absolute path");
  if (spec.path.size() >= sizeof(sockaddr_un{}.sun_path))
    return Error::make(ErrorKind::invalid, "Unix socket path is longer than " +
                                               std::to_string(sizeof(sockaddr_un{}.sun_path) - 1) + " bytes: " + spec.path);
  if (spec.mode & ~0777u) return Error::make(ErrorKind::invalid, "Unix socket mode must be permission bits (0o777)");
  std::lock_guard lk(listeners_mu_);
  // stop() sets this before it takes the lock for the listeners: seeing it
  // false here means stop() will close this one, too.
  if (stopped_.load()) return Error::make(ErrorKind::closed, "the server is stopped");
  for (auto& l : unix_listeners_)
    if (l->path == spec.path)
      return Error{ErrorKind::bind, "bind " + spec.path + ": this server listens on the socket already",
                   ErrorDetail::none, EADDRINUSE};
  auto l = std::make_shared<UnixListener>(core_->engine->at(listeners_.size() + next_listener_id_), core_);
  if (Error e = l->open(spec)) return e;
  id = l->id = next_listener_id_++;
  l->tag = spec.tag;
  core_->open_listener(id);  // before the first accept
  unix_listeners_.push_back(l);
  if (started_)
    l->io.submit([weak = std::weak_ptr<UnixListener>(l)] {
      if (auto lp = weak.lock()) lp->accept();
    });
  return {};
}

bool Server::close_unix(uint32_t id, double grace, std::function<void()> done) {
  if (inherited(*core_, done)) return false;
  std::shared_ptr<UnixListener> l;
  {
    std::lock_guard lk(listeners_mu_);
    auto it = std::find_if(unix_listeners_.begin(), unix_listeners_.end(), [id](auto& u) { return u->id == id; });
    if (it != unix_listeners_.end()) {
      l = std::move(*it);
      unix_listeners_.erase(it);
    }
  }
  if (!l) {
    if (done) done();
    return false;
  }
  l->remove_file();  // nobody finds the socket any more; what waits in its queue is dropped below
  core_->drain_listener(id);
  auto finish = std::make_shared<Finish>(std::move(done));
  l->io.try_submit([lp = std::move(l), token = Finish::token(finish, *core_->engine)]() mutable {
    asio::error_code ec;
    lp->acceptor.close(ec);
    lp.reset();
    token.reset();  // last: what `done` wakes up may destroy the server
  });
  drain(id, grace, std::move(finish));
  return true;
}
#else
Error Server::listen_unix(const UnixListenSpec&, uint32_t&) {
  return Error::make(ErrorKind::invalid, "Unix domain sockets are not available on this platform");
}

bool Server::close_unix(uint32_t, double, std::function<void()> done) {
  if (done) done();
  return false;
}
#endif

Error Server::open_adopted(const AdoptedListenSpec& spec, uint32_t& id) {
  std::lock_guard lk(listeners_mu_);
  // As in listen_unix(): seeing it false means stop() will close this one, too.
  if (stopped_.load()) return Error::make(ErrorKind::closed, "the server is stopped");
  auto l = std::make_shared<AdoptedListener>(next_listener_id_, spec);
  core_->open_listener(l->id);  // before the first adopt()
  adopted_listeners_.push_back(std::move(l));
  id = next_listener_id_++;
  return {};
}

Adopted Server::adopt(uint32_t id, int fd, const asio::ip::address& peer) {
  std::shared_ptr<AdoptedListener> l;
  {
    std::lock_guard lk(listeners_mu_);
    auto it = std::find_if(adopted_listeners_.begin(), adopted_listeners_.end(), [id](auto& a) { return a->id == id; });
    if (it != adopted_listeners_.end()) l = *it;
  }
  if (!l) return Adopted::no_listener;
  ConnectionSlots slots;
  // Null if close_adopted() or stop() ran since the lookup. Held until the
  // connection is registered or closed, as for a Unix listener's.
  slots.pending = core_->hold(id);
  if (!slots.pending) return Adopted::no_listener;
  auto owned = std::make_shared<Fd>();  // out of memory: thrown on, and the descriptor is still the caller's
  // The descriptor is the server's from here on, wherever it ends: closed here
  // if a limit refuses it, or if the target thread never runs the task or is
  // refused it.
  *owned = Fd(fd);
  try {
    // The limits of an accepted connection, taken now for the same reason
    // (TcpListener::admit). No address: nothing to count the client by.
    if (peer.is_unspecified() ||
        (core_->clients->enabled() && !core_->clients->acquire(peer, slots.client)) ||
        !core_->connections->acquire(slots.total))
      return Adopted::taken;
    IoThread* target = &core_->engine->next();
    target->try_submit([core = core_, l, target, owned, peer, slots = std::move(slots)]() mutable {
      core->serve_fd(*target, owned->release(), {ListenerKind::adopted, l->id, l->tag}, tcp::endpoint(peer, 0),
                     l->tls.get(), std::move(slots));
    });
  }
  WH_RETHROW_FORCED_UNWIND
  catch (...) {  // out of memory: this connection is lost, as an accepted one would be
  }
  return Adopted::taken;
}

Adopted Server::adopt_memory(uint32_t id, const asio::ip::address& peer, std::unique_ptr<MemoryTransport::Peer> app,
                             IoThread* io, std::shared_ptr<MemoryTransport>& out) {
  out.reset();
  std::shared_ptr<AdoptedListener> l;
  {
    std::lock_guard lk(listeners_mu_);
    auto it = std::find_if(adopted_listeners_.begin(), adopted_listeners_.end(), [id](auto& a) { return a->id == id; });
    if (it != adopted_listeners_.end()) l = *it;
  }
  if (!l) return Adopted::no_listener;
  ConnectionSlots slots;
  slots.pending = core_->hold(id);
  if (!slots.pending) return Adopted::no_listener;
  if (peer.is_unspecified() || (core_->clients->enabled() && !core_->clients->acquire(peer, slots.client)) ||
      !core_->connections->acquire(slots.total))
    return Adopted::taken;
  IoThread& target = io ? *io : core_->engine->next();
  auto t = std::make_shared<MemoryTransport>(target, tcp::endpoint(peer, 0), l->tls.get(), std::move(app));
  t->set_listener({ListenerKind::adopted, l->id, l->tag});
  // Refused by a loop that stopped, or was told to: no connection, as for a limit.
  if (!t->watch_loop() || !target.try_submit([core = core_, t, slots = std::move(slots)]() mutable {
        core->serve_memory(std::move(t), std::move(slots));
      }))
    return Adopted::taken;
  out = std::move(t);
  return Adopted::taken;
}

bool Server::close_adopted(uint32_t id, double grace, std::function<void()> done) {
  if (inherited(*core_, done)) return false;
  std::shared_ptr<AdoptedListener> l;
  {
    std::lock_guard lk(listeners_mu_);
    auto it = std::find_if(adopted_listeners_.begin(), adopted_listeners_.end(), [id](auto& a) { return a->id == id; });
    if (it != adopted_listeners_.end()) {
      l = std::move(*it);
      adopted_listeners_.erase(it);
    }
  }
  if (!l) {
    if (done) done();
    return false;
  }
  core_->drain_listener(id);
  drain(id, grace, std::make_shared<Finish>(std::move(done)));
  return true;
}

Error Server::set_tls(const std::vector<ListenerTls>& contexts,
                      const std::vector<std::pair<uint32_t, std::shared_ptr<TlsContext>>>& adopted) {
  if (contexts.size() != listen_calls_)
    return Error::make(ErrorKind::invalid, "set_tls needs the TLS contexts of every listener");
  // Held to the end: no adopted listener comes or goes in between.
  std::lock_guard lk(listeners_mu_);
  std::vector<std::pair<AdoptedListener*, const std::shared_ptr<TlsContext>*>> swaps;
  for (auto& [id, ctx] : adopted) {
    auto it = std::find_if(adopted_listeners_.begin(), adopted_listeners_.end(), [&](auto& a) { return a->id == id; });
    if (it == adopted_listeners_.end()) continue;  // closed meanwhile
    if (!ctx != !(*it)->tls.get())
      return Error::make(ErrorKind::invalid, "TLS cannot be turned on or off on a running listener");
    if (ctx) swaps.emplace_back(it->get(), &ctx);
  }
  for (auto& l : listeners_) {
    auto& c = contexts[l->group];
    if (!c.tcp != !l->tls.get() || !c.quic != !l->h3)
      return Error::make(ErrorKind::invalid, "TLS cannot be turned on or off on a running listener");
    if (l->h3)
      if (Error e = Http3Listener::prepare_tls(c.quic)) return e;
  }
  // Nothing below can fail.
  for (auto& l : listeners_) {
    l->tls.set(contexts[l->group].tcp);
    if (l->h3) l->h3->set_tls(contexts[l->group].quic);
  }
  for (auto& [l, ctx] : swaps) l->tls.set(*ctx);
  return {};
}

void Server::stop(double grace, std::function<void()> done) {
  if (inherited(*core_, done)) return;
  if (stopped_.exchange(true)) {
    if (done) done();
    return;
  }
  core_->draining.store(true);
  auto finish = std::make_shared<Finish>(std::move(done));
  for (auto& l : listeners_) {
    l->io.try_submit([lp = l, token = Finish::token(finish, *core_->engine)]() mutable {
      asio::error_code ec;
      lp->acceptor.close(ec);
      lp.reset();
      token.reset();  // last: what `done` wakes up may destroy the server
    });
  }
  for (auto& h : h3_listeners_) h->stop(Finish::token(finish, *core_->engine));
#if defined(ASIO_HAS_LOCAL_SOCKETS)
  std::vector<std::shared_ptr<UnixListener>> closing;
  {
    std::lock_guard lk(listeners_mu_);  // listen_unix() refuses from here on
    closing.swap(unix_listeners_);
  }
  for (auto& l : closing) {
    l->remove_file();
    core_->drain_listener(l->id);  // its connections in the h2c sniff close now, not at their timeout
    l->io.try_submit([lp = std::move(l), token = Finish::token(finish, *core_->engine)]() mutable {
      asio::error_code ec;
      lp->acceptor.close(ec);
      lp.reset();
      token.reset();
    });
  }
#endif
  std::vector<std::shared_ptr<AdoptedListener>> adopted;
  {
    std::lock_guard lk(listeners_mu_);  // open_adopted() and adopt() refuse from here on
    adopted.swap(adopted_listeners_);
  }
  // Their connections in the handshake or the sniff close now, not at their timeout.
  for (auto& l : adopted) core_->drain_listener(l->id);
  drain(0, grace, std::move(finish));
}

void Server::drain(uint32_t listener, double grace, std::shared_ptr<Finish> finish) {
  struct StopState {
    std::mutex mu;
    bool fired = false;
    std::shared_ptr<Timer> timer;
  };
  auto st = std::make_shared<StopState>();
  auto& io = core_->engine->at(0);
  std::weak_ptr<ServerCore> weak_core = core_;
  std::weak_ptr<Engine> weak_engine = core_->engine;
  // Runs once: when the last connection leaves or the grace period ends.
  // Cancels the grace timer and clears the idle callback so nothing keeps
  // the ServerCore (and through it the Engine) alive afterwards. It may run
  // after the core is gone (grace timer), so it holds nothing by reference.
  auto fire = [st, finish, weak_core, weak_engine, listener] {
    std::shared_ptr<Timer> timer;
    {
      std::lock_guard lk(st->mu);
      if (st->fired) return;
      st->fired = true;
      timer = std::move(st->timer);
    }
    if (timer)
      if (auto engine = weak_engine.lock()) engine->at(0).submit([timer] { timer->cancel(); });
    if (auto core = weak_core.lock()) {
      // Nothing is kept of a closed Unix listener: its ids are never used again.
      if (listener)
        core->forget_listener(listener);
      else
        core->set_idle_callback(nullptr);
    }
    finish->release();
  };
  core_->set_idle_callback(fire, listener);
  core_->broadcast(false, listener);
  if (core_->idle(listener)) {
    fire();
    return;
  }
  auto timer = std::make_shared<Timer>(io);
  {
    std::lock_guard lk(st->mu);
    if (st->fired) return;  // went idle in the meantime
    st->timer = timer;
  }
  timer->expires_after(timer_duration(grace));
  const bool armed = io.try_submit([timer, weak_core, fire, listener] {
    timer->async_wait([weak_core, fire, listener](const asio::error_code& e) {
      if (e == asio::error::operation_aborted) return;
      auto core = weak_core.lock();
      if (!core) {
        fire();
        return;
      }
      core->broadcast(true, listener);
      // Give force-closed connections a moment to unregister, then report.
      auto t2 = std::make_shared<Timer>(core->engine->at(0), std::chrono::milliseconds(50));
      t2->async_wait([t2, fire](const asio::error_code&) { fire(); });
    });
  });
  if (!armed) fire();  // the threads are stopped: no connection makes progress any more
}

}  // namespace wh
