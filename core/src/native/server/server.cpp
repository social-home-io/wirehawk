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
  if (c->listener) {
    auto it = groups_.find(c->listener);
    if (it == groups_.end() || it->second.drain) return false;  // close_unix() ran since the accept
    ++it->second.count;
    if (c->io->manual()) ++it->second.manual_count;
  }
  c->id = next_id_.fetch_add(1, std::memory_order_relaxed);
  const bool manual = c->io->manual();
  if (manual) ++manual_conns_;
  conns_.emplace(c->id, Entry{c, std::move(slots), c->listener, manual});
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
  Ended ended;
  {
    std::lock_guard lk(mu_);
    auto it = conns_.find(id);
    if (it == conns_.end()) return;
    const uint32_t listener = it->second.listener;
    const bool manual = it->second.manual;
    conns_.erase(it);
    if (manual) --manual_conns_;
    if (listener) {
      // Gone already if the listener's drain was complete before the connection ended.
      if (auto g = groups_.find(listener); g != groups_.end()) {
        --g->second.count;
        if (manual) --g->second.manual_count;
        if (g->second.drain) settle(g, ended);
      }
    }
    if (stop_) settle(ended);
  }
  finish(ended);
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

void ServerCore::open_listener(uint32_t listener, ListenerKind kind) {
  std::lock_guard lk(mu_);
  groups_.try_emplace(listener).first->second.kind = kind;
}

bool ServerCore::closing_adopted(uint32_t listener) {
  std::lock_guard lk(mu_);
  auto it = groups_.find(listener);
  return it != groups_.end() && it->second.kind == ListenerKind::adopted && it->second.drain;
}

size_t ServerCore::listener_count() {
  std::lock_guard lk(mu_);
  return groups_.size();
}

std::shared_ptr<ListenerHold> ServerCore::hold_for(uint32_t listener, std::shared_ptr<const ListenerOwner> owner) {
  const uint64_t key = next_id_.fetch_add(1, std::memory_order_relaxed);
  auto h = std::make_shared<ListenerHold>(shared_from_this(), listener, key);
  {
    std::lock_guard lk(mu_);
    auto it = groups_.find(listener);
    if (it != groups_.end() && !it->second.drain) {
      if (owner) ++it->second.owners;
      it->second.pending.emplace(h->key, Held{{}, std::move(owner)});
      return h;
    }
  }
  return nullptr;  // `h` goes after the lock: release() takes it
}

std::shared_ptr<ListenerHold> ServerCore::hold(uint32_t listener) { return hold_for(listener, nullptr); }

std::shared_ptr<ListenerHold> ServerCore::own(uint32_t listener, ListenerOwner owner) {
  auto h = hold_for(listener, std::make_shared<const ListenerOwner>(std::move(owner)));
  park();  // an engine that stops tells the owner, drain or not
  if (engine->at(0).stopped()) return nullptr;  // one that is stopped tells nobody
  return h;
}

bool ServerCore::watch(const ListenerHold& hold, const std::shared_ptr<Transport>& t) {
  std::lock_guard lk(mu_);
  auto it = groups_.find(hold.listener);
  if (it == groups_.end() || it->second.drain) return false;
  auto p = it->second.pending.find(hold.key);
  if (p == it->second.pending.end()) return false;
  p->second.transport = t;
  return true;
}

void ServerCore::release(const ListenerHold& hold) {
  Ended ended;
  {
    std::lock_guard lk(mu_);
    auto it = groups_.find(hold.listener);
    if (it == groups_.end()) return;
    auto p = it->second.pending.find(hold.key);
    if (p == it->second.pending.end()) return;
    if (p->second.owner) --it->second.owners;
    it->second.pending.erase(p);
    if (it->second.drain) {
      settle(it, ended);
      if (stop_) settle(ended);
    }
  }
  finish(ended);
}

// ------------------------------------------------------------------- drains
void ServerCore::end(std::unique_ptr<Drain>& drain, Ended& ended) {
  for (auto& w : drain->waiters) ended.waiters.push_back(std::move(w));
  if (drain->timer) ended.timers.push_back(std::move(drain->timer));
  drain.reset();
}

void ServerCore::settle(std::unordered_map<uint32_t, Group>::iterator group, Ended& ended) {
  if (!group->second.complete()) return;
  end(group->second.drain, ended);
  groups_.erase(group);  // nothing is kept of a closed listener: its id is never used again
}

void ServerCore::settle(Ended& ended) {
  if (!groups_.empty()) return;
  if (!stop_->abandoned && (stop_->forced ? conns_.size() != manual_conns_ : !conns_.empty())) return;
  end(stop_, ended);
  stop_done_ = true;
}

void ServerCore::finish(Ended& ended) {
  // A timer is its thread's: cancelled there, or gone with a stopped one.
  for (auto& timer : ended.timers) engine->at(0).try_submit([timer] { timer->cancel(); });
  for (auto& done : ended.waiters) done();  // last: what it wakes up may destroy the server
}

void ServerCore::force_owners(Group& group, Owners& owners) {
  for (auto& [key, held] : group.pending)
    if (held.owner && !std::exchange(held.forced, true)) owners.push_back(held.owner);
}

void ServerCore::park() {
  std::call_once(park_once_, [this] {
    parked_ = engine->at(0).park([weak = weak_from_this()] {
      if (auto core = weak.lock()) core->give_up();
    });
  });
}

void ServerCore::drain(uint32_t listener, Clock::time_point deadline, std::function<void()> done) {
  park();
  std::vector<std::shared_ptr<Transport>> sniffing;
  Owners owners;
  Ended ended;
  bool begun = false, timed = false;
  Clock::time_point told{};
  {
    std::lock_guard lk(mu_);
    // The drain of `group` begins unless it runs: what waits without a request is closed, the owners hear.
    auto begin = [&](Group& group) {
      if (group.drain) return false;
      group.drain = std::make_unique<Drain>();
      group.drain->deadline = deadline;
      for (auto& [key, held] : group.pending) {
        if (auto t = held.transport.lock()) sniffing.push_back(std::move(t));
        if (held.owner && !held.forced) owners.push_back(held.owner);  // not one that heard it is over
      }
      return true;
    };
    if (listener) {
      auto it = groups_.find(listener);
      if (it == groups_.end()) {
        if (done) ended.waiters.push_back(std::move(done));
      } else {
        Drain* d = it->second.drain.get();
        if (begin(it->second)) {
          begun = timed = true;
          d = it->second.drain.get();
        } else if (deadline < d->deadline && !d->forced) {
          d->deadline = deadline;
          timed = true;
        }
        told = d->deadline;
        if (done) d->waiters.push_back(std::move(done));
        settle(it, ended);
        if (stop_) settle(ended);
      }
    } else if (stop_done_) {
      if (done) ended.waiters.push_back(std::move(done));
    } else {
      draining.store(true);
      if (!stop_) {
        stop_ = std::make_unique<Drain>();
        stop_->deadline = deadline;
        begun = timed = true;
      } else if (deadline < stop_->deadline && !stop_->forced) {
        stop_->deadline = deadline;
        timed = true;
      }
      told = stop_->deadline;
      if (done) stop_->waiters.push_back(std::move(done));
      // Those that drain already go on, and end with the server's deadline if theirs is later: force().
      for (auto it = groups_.begin(); it != groups_.end();) {
        auto next = std::next(it);
        begin(it->second);
        settle(it, ended);
        it = next;
      }
      settle(ended);
    }
  }
  // The pending read ends with an error, and with it the sniff and its hold.
  // A connection whose I/O thread has not come to it yet has no transport:
  // serve_fd() closes it.
  for (auto& t : sniffing) {
    IoThread& io = t->io();
    io.try_submit([t = std::move(t)] { t->close(); });
  }
  for (auto& owner : owners)
    if (owner->drain) owner->drain(told);
  if (begun) broadcast(false, listener);
  // Nothing makes progress without the threads, and a fork() child has none.
  if (timed && (engine->inherited() || !engine->at(0).try_submit([weak = weak_from_this(), listener] {
                 if (auto core = weak.lock()) core->arm(listener);
               })))
    give_up();
  finish(ended);  // last: `done` may destroy the server, and this with it
}

void ServerCore::arm(uint32_t which) {
  std::shared_ptr<Timer> timer;
  Clock::time_point deadline;
  {
    std::lock_guard lk(mu_);
    Drain* d = nullptr;
    if (!which)
      d = stop_.get();
    else if (auto it = groups_.find(which); it != groups_.end())
      d = it->second.drain.get();
    if (!d || d->forced) return;  // complete, or over, since it was asked for
    if (!d->timer) d->timer = std::make_shared<Timer>(engine->at(0));
    timer = d->timer;
    deadline = d->deadline;
  }
  timer->expires_at(deadline);
  timer->async_wait([weak = weak_from_this(), which](const asio::error_code& e) {
    if (e) return;  // cancelled: complete, or a sooner deadline waits in its place
    if (auto core = weak.lock()) core->force(which);
  });
}

void ServerCore::force(uint32_t which) {
  Owners owners;
  Ended ended;
  std::shared_ptr<Timer> timer;
  {
    std::lock_guard lk(mu_);
    if (which) {
      auto it = groups_.find(which);
      if (it == groups_.end() || !it->second.drain || it->second.drain->forced) return;
      it->second.drain->forced = true;
      force_owners(it->second, owners);
      settle(it, ended);
    } else {
      if (!stop_ || stop_->forced) return;
      stop_->forced = true;
      for (auto it = groups_.begin(); it != groups_.end();) {
        auto next = std::next(it);
        it->second.drain->forced = true;
        force_owners(it->second, owners);
        settle(it, ended);
        it = next;
      }
    }
    if (stop_) settle(ended);
    // What is left of it waits for connections that their threads have yet to close.
    if (!which) {
      if (stop_) timer = stop_->timer;
    } else if (auto it = groups_.find(which); it != groups_.end()) {
      timer = it->second.drain->timer;
    }
  }
  broadcast(true, which);
  // A thread that is stuck never closes its connections: the drain does not wait for them much longer.
  // This is the timer's own thread; it is cancelled like the deadline if the drain is complete before.
  if (timer) {
    timer->expires_after(kForcedWait);
    timer->async_wait([weak = weak_from_this(), which](const asio::error_code& e) {
      if (e) return;
      if (auto core = weak.lock()) core->abandon(which);
    });
  }
  for (auto& owner : owners)
    if (owner->force) owner->force();
  finish(ended);
}

void ServerCore::abandon(uint32_t which) {
  Ended ended;
  {
    std::lock_guard lk(mu_);
    if (which) {
      auto it = groups_.find(which);
      if (it == groups_.end() || !it->second.drain) return;
      it->second.drain->abandoned = true;
      settle(it, ended);
    } else {
      if (!stop_) return;
      stop_->abandoned = true;
      for (auto it = groups_.begin(); it != groups_.end();) {
        auto next = std::next(it);
        it->second.drain->abandoned = true;
        settle(it, ended);
        it = next;
      }
    }
    if (stop_) settle(ended);
  }
  finish(ended);
}

void ServerCore::give_up() {
  Owners owners;
  Ended ended;
  {
    std::lock_guard lk(mu_);
    for (auto it = groups_.begin(); it != groups_.end();) {
      force_owners(it->second, owners);
      if (it->second.drain) {
        end(it->second.drain, ended);
        it = groups_.erase(it);
      } else {
        ++it;
      }
    }
    if (stop_) {
      end(stop_, ended);
      stop_done_ = true;
    }
  }
  for (auto& owner : owners)
    if (owner->force) owner->force();
  ended.timers.clear();  // with their thread
  finish(ended);
}

void ServerCore::forsake_owners() {
  Owners owners;
  {
    std::lock_guard lk(mu_);
    for (auto& [id, group] : groups_) force_owners(group, owners);
  }
  for (auto& owner : owners)
    if (owner->force) owner->force();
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
  c->start(std::move(initial));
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
  c->start(std::move(initial));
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
  // The owners are the parent's in a fork() child: none of them is called
  // there, and the lock that guards them may have been held at the fork.
  if (!core_->engine->inherited()) core_->forsake_owners();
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
  core_->open_listener(id, ListenerKind::unix_socket);  // before the first accept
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
  const auto deadline = Clock::now() + timer_duration(grace);
  if (!l) {
    core_->drain(id, deadline, std::move(done));  // closed already: with that close, if it still runs
    return false;
  }
  l->remove_file();  // nobody finds the socket any more; what waits in its queue is dropped below
  auto finish = std::make_shared<Finish>(std::move(done));
  l->io.try_submit([lp = std::move(l), token = Finish::token(finish, *core_->engine)]() mutable {
    asio::error_code ec;
    lp->acceptor.close(ec);
    lp.reset();
    token.reset();  // last: what `done` wakes up may destroy the server
  });
  core_->drain(id, deadline, [finish] { finish->release(); });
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
  core_->open_listener(l->id, ListenerKind::adopted);  // before the first adopt()
  adopted_listeners_.push_back(std::move(l));
  id = next_listener_id_++;
  return {};
}

Adopted Server::admit(uint32_t id, const asio::ip::address& peer, std::shared_ptr<AdoptedListener>& l,
                      ConnectionSlots& slots) {
  {
    std::lock_guard lk(listeners_mu_);
    auto it = std::find_if(adopted_listeners_.begin(), adopted_listeners_.end(), [id](auto& a) { return a->id == id; });
    if (it != adopted_listeners_.end()) l = *it;
  }
  // Null if close_adopted() or stop() ran since the lookup. Held until the
  // connection is registered or closed, as for a Unix listener's.
  if (l) slots.pending = core_->hold(id);
  if (!slots.pending) {
    // stop() sets this before it takes the listeners away: it is the answer for all of them.
    if (stopped_.load()) return Adopted::stopped;
    return core_->closing_adopted(id) ? Adopted::draining : Adopted::no_listener;
  }
  // The limits of an accepted connection, taken now for the same reason
  // (TcpListener::admit). No address: nothing to count the client by.
  if (unmapped(peer).is_unspecified()) return Adopted::address;
  if (core_->clients->enabled() && !core_->clients->acquire(peer, slots.client)) return Adopted::client_limit;
  if (!core_->connections->acquire(slots.total)) return Adopted::connection_limit;
  return Adopted::taken;
}

Adopted Server::adopt(uint32_t id, int fd, const tcp::endpoint& peer) {
  std::shared_ptr<AdoptedListener> l;
  ConnectionSlots slots;
  const Adopted admitted = admit(id, peer.address(), l, slots);
  if (!took_descriptor(admitted)) return admitted;
  // The descriptor is the server's from here on, wherever it ends: closed here
  // if the connection is refused, or if the target thread never runs the task
  // or is refused it. (Out of memory for this: thrown on, and nothing was taken.)
  auto owned = std::make_shared<Fd>(fd);
  if (admitted != Adopted::taken) return admitted;
  try {
    IoThread* target = &core_->engine->next();
    if (!target->try_submit([core = core_, l, target, owned, peer, slots = std::move(slots)]() mutable {
          core->serve_fd(*target, owned->release(), {ListenerKind::adopted, l->id, l->tag}, peer, l->tls.get(),
                         std::move(slots));
        }))
      return Adopted::loop_stopped;
  }
  WH_RETHROW_FORCED_UNWIND
  catch (...) {  // out of memory: this connection is lost, as an accepted one would be
    return Adopted::loop_stopped;
  }
  return Adopted::taken;
}

Adopted Server::adopt_memory(uint32_t id, const tcp::endpoint& peer, std::unique_ptr<MemoryTransport::Peer> app,
                             IoThread* io, std::shared_ptr<MemoryTransport>& out) {
  out.reset();
  std::shared_ptr<AdoptedListener> l;
  ConnectionSlots slots;
  const Adopted admitted = admit(id, peer.address(), l, slots);
  if (admitted != Adopted::taken) return admitted;
  IoThread& target = io ? *io : core_->engine->next();
  auto t = std::make_shared<MemoryTransport>(target, peer, l->tls.get(), std::move(app));
  t->set_listener({ListenerKind::adopted, l->id, l->tag});
  // Refused by a loop that stopped, or was told to: no connection.
  if (!t->watch_loop() || !target.try_submit([core = core_, t, slots = std::move(slots)]() mutable {
        core->serve_memory(std::move(t), std::move(slots));
      }))
    return Adopted::loop_stopped;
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
  // Closed already: with that close, if it still runs.
  core_->drain(id, Clock::now() + timer_duration(grace), std::move(done));
  return l != nullptr;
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
  const auto deadline = Clock::now() + timer_duration(grace);
  if (stopped_.exchange(true)) {
    core_->drain(0, deadline, std::move(done));  // with the first one, if it still runs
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
  // The connections of Unix and adopted listeners in the handshake or the
  // sniff close now, not at their timeout: every listener drains with the server.
  core_->drain(0, deadline, [finish] { finish->release(); });
}

}  // namespace wh
