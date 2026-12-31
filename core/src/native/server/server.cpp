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

ServerCore::Group* ServerCore::find(uint32_t which) {
  if (!which) return &server_;
  auto it = groups_.find(which);
  return it == groups_.end() ? nullptr : &it->second;
}

ServerCore::Group* ServerCore::taking(uint32_t which) {
  // The server's own drain is gone once it is complete, and `draining` is not.
  Group* g = draining.load() ? nullptr : find(which);
  return g && !g->drain ? g : nullptr;
}

bool ServerCore::add(const std::shared_ptr<ServerConnection>& c, ConnectionSlots slots, bool always) {
  // Let go of only after the lock, and after `c` counts for its listener: the
  // listener is never idle in between.
  const std::shared_ptr<ListenerHold> hold = std::move(slots.pending);
  std::lock_guard lk(mu_);
  // stop() sets `draining` before broadcast() takes this lock for its
  // snapshot: seeing it false here means the snapshot will include `c`.
  if (draining.load() && !always) return false;
  const bool manual = c->io->manual();
  Group* group = nullptr;
  if (c->listener) {
    auto it = groups_.find(c->listener);
    if (it == groups_.end() || it->second.drain) return false;  // close_unix() ran since the accept
    group = &it->second;
  }
  c->id = next_id_.fetch_add(1, std::memory_order_relaxed);
  // The entry first: without memory for it nothing is counted, and nothing is left to undo.
  conns_.emplace(c->id, Entry{c, std::move(slots), c->listener, manual});
  // Registered: from here on a drain tells the connection itself (broadcast()), which knows whether
  // it has a request. Its transport is no longer one that waits for its first bytes, which a drain
  // closes at once: the hold may live on for a moment (the caller's copy, and this one until the
  // lock is released), and in that moment the first request may already be with the application
  // (start_h1() and start_h2() with the bytes of the sniff). Under the lock that drain() looks
  // under, so it sees the transport or the connection, never both.
  if (hold) {
    if (Group* g = find(hold->listener))
      if (auto p = g->pending.find(hold->key); p != g->pending.end()) p->second.transport.reset();
  }
  if (group) {
    ++group->count;
    if (manual) ++group->manual_count;
  }
  ++server_.count;
  if (manual) ++server_.manual_count;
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
    --server_.count;
    if (manual) --server_.manual_count;
    bool drains = server_.drain != nullptr;
    // Gone already if the listener's drain was complete before the connection ended.
    if (Group* g = listener ? find(listener) : nullptr) {
      --g->count;
      if (manual) --g->manual_count;
      drains = drains || g->drain != nullptr;
    }
    if (drains) settle(listener, ended);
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
  const Group* g = find(listener);
  return g ? g->count : 0;
}

bool ServerCore::open_listener(uint32_t listener, ListenerKind kind, std::shared_ptr<TlsContext> tls,
                               std::shared_ptr<const void> tag) {
  std::lock_guard lk(mu_);
  // A listener that came now would have no part in the server's drain.
  if (refuses()) return false;  // also once the server's drain has begun or is done: it began with this
  Group& g = groups_.try_emplace(listener).first->second;
  g.kind = kind;
  if (kind == ListenerKind::adopted) g.tls = std::make_shared<TlsSlot>(std::move(tls));
  g.tag = std::move(tag);
  return true;
}

std::optional<bool> ServerCore::ends_tls(uint32_t listener) {
  std::shared_ptr<TlsSlot> slot;
  {
    std::lock_guard lk(mu_);
    auto it = groups_.find(listener);
    if (it == groups_.end() || it->second.kind != ListenerKind::adopted || it->second.drain) return std::nullopt;
    slot = it->second.tls;
  }
  return slot->get() != nullptr;
}

void ServerCore::set_tls(uint32_t listener, std::shared_ptr<TlsContext> tls) {
  std::shared_ptr<TlsSlot> slot;
  {
    std::lock_guard lk(mu_);
    auto it = groups_.find(listener);
    if (it == groups_.end() || it->second.kind != ListenerKind::adopted || it->second.drain) return;
    slot = it->second.tls;
  }
  // Without the lock: the context that goes may be the application's last reference to it.
  if (!tls == !slot->get()) slot->set(std::move(tls));
}

size_t ServerCore::listener_count() {
  std::lock_guard lk(mu_);
  return groups_.size();
}

std::shared_ptr<ListenerHold> ServerCore::new_hold(uint32_t listener) {
  return std::make_shared<ListenerHold>(shared_from_this(), listener, next_id_.fetch_add(1, std::memory_order_relaxed));
}

void ServerCore::keep(Group& group, const ListenerHold& hold, std::shared_ptr<const ListenerOwner> owner) {
  const bool owned = owner != nullptr;
  group.pending.emplace(hold.key, Held{{}, std::move(owner)});
  if (owned) ++group.owners;  // after it: counted only if it is kept
}

// In these, a hold that is refused goes after the lock: release() takes it.
std::shared_ptr<ListenerHold> ServerCore::hold(uint32_t listener) {
  auto h = new_hold(listener);
  std::lock_guard lk(mu_);
  Group* g = taking(listener);
  if (!g) return nullptr;
  keep(*g, *h, nullptr);
  return h;
}

std::shared_ptr<ListenerHold> ServerCore::closing(uint32_t listener) {
  if (engine->inherited()) return nullptr;
  static const auto nobody = std::make_shared<const ListenerOwner>();  // waited for like an owner, and told nothing
  auto h = new_hold(listener);
  std::lock_guard lk(mu_);
  Group* g = find(listener);
  if (!g || over_) return nullptr;
  keep(*g, *h, nobody);
  return h;
}

// From the moment the halt begins: a drain that began while halt() still waited for a thread would
// wait for a thread to say that it stopped, and after a halt none does.
bool ServerCore::quiet() const { return engine->inherited() || engine->halting(); }

bool ServerCore::told_to_stop() const {
  for (size_t i = 0; i < engine->size(); ++i)
    if (!engine->at(i).stopped()) return false;
  return true;
}

Owned ServerCore::own(uint32_t listener, ListenerOwner owner, std::shared_ptr<ListenerHold>& out) {
  out.reset();
  const bool quiet = this->quiet();
  if (!quiet) park();  // an engine that stops tells the owner, drain or not
  auto shared = std::make_shared<const ListenerOwner>(std::move(owner));
  auto h = new_hold(listener);
  // Decided under the lock that the calls to owners are collected under: one that is refused is in no such list.
  std::lock_guard lk(mu_);
  if (refuses()) return Owned::stopped;
  if (quiet || over_ || told_to_stop()) return Owned::engine_stopped;  // nobody new while it stops
  auto it = groups_.find(listener);
  if (it == groups_.end() || it->second.drain) return Owned::closed;
  keep(it->second, *h, std::move(shared));
  out = std::move(h);
  return Owned::taken;
}

bool ServerCore::watch(const ListenerHold& hold, const std::shared_ptr<Transport>& t) {
  std::lock_guard lk(mu_);
  Group* g = taking(hold.listener);
  if (!g) return false;
  auto p = g->pending.find(hold.key);
  if (p == g->pending.end()) return false;
  p->second.transport = t;
  return true;
}

void ServerCore::release(const ListenerHold& hold) {
  Ended ended;
  Held gone;  // an owner's callbacks are destroyed after the lock
  {
    std::lock_guard lk(mu_);
    Group* g = find(hold.listener);
    if (!g) return;
    auto p = g->pending.find(hold.key);
    if (p == g->pending.end()) return;
    if (p->second.owner) --g->owners;
    gone = std::move(p->second);
    g->pending.erase(p);
    if (g->drain) settle(hold.listener, ended);
  }
  finish(ended);
}

// ---------------------------------------------------------------- admission
Adopted ServerCore::admit(uint32_t listener, const asio::ip::address& peer, Admission& admission) {
  auto h = new_hold(listener);
  {
    std::lock_guard lk(mu_);
    if (refuses()) return Adopted::stopped;  // the answer for all listeners
    auto it = groups_.find(listener);
    if (it == groups_.end() || it->second.kind != ListenerKind::adopted) return Adopted::no_listener;
    if (it->second.drain) return Adopted::draining;
    // Held until the connection is registered or closed, as for a Unix listener's.
    keep(it->second, *h, nullptr);
    admission.tls = it->second.tls->get();
    admission.tag = it->second.tag;
  }
  admission.slots.pending = std::move(h);
  // The limits of an accepted connection, taken now for the same reason
  // (TcpListener::admit). No address: nothing to count the client by.
  if (unmapped(peer).is_unspecified()) return Adopted::address;
  if (clients->enabled() && !clients->acquire(peer, admission.slots.client)) {
    refused(RefusalReason::client_connections, peer);
    return Adopted::client_limit;
  }
  if (!connections->acquire(admission.slots.total)) {
    refused(RefusalReason::connections, peer);
    return Adopted::connection_limit;
  }
  return Adopted::taken;
}

Adopted ServerCore::adopt(uint32_t listener, int fd, const tcp::endpoint& peer) {
  Admission a;
  const Adopted admitted = admit(listener, peer.address(), a);
  if (!took_descriptor(admitted)) return admitted;
  // The descriptor is the server's from here on, wherever it ends: closed here
  // if the connection is refused, or if the target thread never runs the task
  // or is refused it. (Out of memory for this: thrown on, and nothing was taken.)
  auto owned = std::make_shared<Fd>(fd);
  if (admitted != Adopted::taken) return admitted;
  try {
    IoThread* target = &engine->next();
    if (!target->try_submit([core = shared_from_this(), listener, target, owned, peer, a = std::move(a)]() mutable {
          core->serve_fd(*target, owned->release(), {ListenerKind::adopted, listener, std::move(a.tag)}, peer,
                         std::move(a.tls), std::move(a.slots));
        }))
      return Adopted::loop_stopped;
  }
  WH_RETHROW_FORCED_UNWIND
  catch (...) {  // out of memory: this connection is lost, as an accepted one would be
    return Adopted::loop_stopped;
  }
  return Adopted::taken;
}

Adopted ServerCore::adopt_memory(uint32_t listener, const tcp::endpoint& peer,
                                 std::unique_ptr<MemoryTransport::Peer> app, IoThread* io,
                                 std::shared_ptr<MemoryTransport>& out, CountedSlots* counted) {
  out.reset();
  Admission a;
  const Adopted admitted = admit(listener, peer.address(), a);
  if (admitted != Adopted::taken) return admitted;
  IoThread& target = io ? *io : engine->next();
  auto t = std::make_shared<MemoryTransport>(target, peer, std::move(a.tls), std::move(app));
  t->set_listener({ListenerKind::adopted, listener, std::move(a.tag)});
  const CountedSlots places{a.slots.total, a.slots.client};
  // Refused by a loop that stopped, or was told to: no connection.
  if (!t->watch_loop() || !target.try_submit([core = shared_from_this(), t, slots = std::move(a.slots)]() mutable {
        core->serve_memory(std::move(t), std::move(slots));
      }))
    return Adopted::loop_stopped;
  out = std::move(t);
  if (counted) *counted = places;
  return Adopted::taken;
}

// ------------------------------------------------------------------- drains
bool ServerCore::complete(const Group& group) const {
  const Drain* d = group.drain.get();
  if (!d) return false;
  if (over_) return true;
  if (&group == &server_ && !groups_.empty()) return false;  // each of them is part of it
  if (!d->forced) return group.count == 0 && group.pending.empty();
  return group.owners == 0 && (d->abandoned || group.count == group.manual_count);
}

void ServerCore::settle(uint32_t which, Ended& ended, bool every) {
  // Nothing is kept of a closed listener: its id is never used again. What the application gave
  // it goes with the drain, to be destroyed without the lock.
  auto one = [&](Groups::iterator it) {
    Group& group = it->second;
    if (!complete(group)) return;
    group.drain->tls.swap(group.tls);
    group.drain->tag.swap(group.tag);
    group.drain->pending.swap(group.pending);
    ended.add(std::move(group.drain));
    groups_.erase(it);
  };
  if (every) {
    for (auto it = groups_.begin(); it != groups_.end();) one(it++);
  } else if (which) {
    if (auto it = groups_.find(which); it != groups_.end()) one(it);
  }
  if (complete(server_)) {
    ended.add(std::move(server_.drain));
    stop_done_ = true;
  }
}

void ServerCore::finish(Ended& ended) noexcept {
  // The deadlines are cancelled with the drains, by destroying their timers, here and not on their
  // threads: that asks for no memory, and nobody else has them (arm() and force() hold their own
  // while they use one).
  // Last: what a waiter wakes up may destroy the server, and this with it.
  auto tell = [](std::function<void()>& done) noexcept {
    try {
      done();
    } catch (...) {
    }
  };
  if (ended.now) tell(ended.now);
  for (Drain* d = ended.first.get(); d; d = d->next.get())
    for (auto& done : d->waiters) tell(done);
}

void ServerCore::park() {
  bool stopped = false;
  {
    // Not std::call_once: parking allocates, and what was parked before an allocation failed must
    // not stay parked beside what the next call parks.
    std::lock_guard lk(park_mu_);
    if (!parked_.empty()) return;
    const size_t threads = engine->size();
    std::vector<IoThread::Ticket> made;
    running_.store(threads);
    try {
      made.reserve(threads);
      for (size_t i = 0; i < threads; ++i) {
        made.push_back(engine->at(i).park([weak = weak_from_this()] {
          if (auto core = weak.lock()) core->thread_stopped();
        }));
        // Stopped before: counted here, and told below, outside the lock.
        if (!made.back() && running_.fetch_sub(1) == 1) stopped = true;
      }
    } catch (...) {
      for (auto& ticket : made) ticket.release();
      throw;
    }
    parked_ = std::move(made);
  }
  if (stopped) engine_gone();
}

void ServerCore::thread_stopped() {
  // Only the last one: what the others serve may still be in use while one runs.
  if (running_.fetch_sub(1) == 1) engine_gone();
}

void ServerCore::engine_gone() {
  const auto why = stop_reason();
  give_up(why);
  if (!why) return;
  // After the owners and the drains, which are over: what closes now completes none of them.
  for (size_t i = 0; i < engine->size(); ++i) forsake(engine->at(i));
}

// A stop() of the engine that follows a halt drops what its threads kept, and is as silent as the halt.
std::optional<Forced> ServerCore::stop_reason() const {
  if (engine->halted()) return std::nullopt;
  return Forced::engine_stopped;
}

bool ServerCore::drain(uint32_t listener, Clock::time_point deadline, std::function<void()> done,
                       std::optional<ListenerKind> kind) {
  // Nobody keeps a deadline and no owner is called where no thread will ever say that it stopped: in
  // a fork() child, which has none of them and whose owners are the parent's, and from the moment
  // a halt begins, which is terminal and silent (a drain would wait for ever for what was left
  // pending there, also one that begins while halt() still waits for a thread).
  // Not so while Engine::stop() waits for its threads: an owner may still run on one, and the last
  // of them says so itself when it has stopped (thread_stopped()), also to a drain that began since.
  const bool quiet = this->quiet();
  if (!quiet) park();
  std::vector<std::shared_ptr<Transport>> sniffing;
  Owners owners;
  Ended ended;
  bool begun = false;
  {
    std::lock_guard lk(mu_);
    Group* g = find(listener);
    if (listener ? !g || (kind && g->kind != *kind) : stop_done_) {
      ended.now = std::move(done);
    } else {
      // First all that can fail, and nothing that the call would have to take back: the drains
      // that begin are made whole, there is room for whoever must be told, and each thread was
      // asked to keep the deadline. A call that throws has begun nothing and keeps no waiter.
      // The server's drain is that of every listener: those that drain already go on, and none of
      // them later than the server (force() ends them with it).
      std::vector<Group*> all;
      all.reserve(listener ? 1 : 1 + groups_.size());
      all.push_back(g);
      if (!listener)
        for (auto& [id, group] : groups_) all.push_back(&group);
      auto sooner = [&](const Group& group) {
        return !group.drain || (deadline < group.drain->deadline && !group.drain->forced);
      };
      std::vector<std::unique_ptr<Drain>> fresh(all.size());
      size_t told = 0;
      for (size_t i = 0; i < all.size(); ++i) {
        if (sooner(*all[i])) told += all[i]->pending.size();
        if (all[i]->drain) continue;
        fresh[i] = std::make_unique<Drain>();
        fresh[i]->deadline = deadline;
        fresh[i]->timers.resize(engine->size());
      }
      sniffing.reserve(told);
      owners.reserve(told);
      if (done) {
        auto& waiters = (g->drain ? g->drain : fresh[0])->waiters;
        waiters.reserve(waiters.size() + 1);
      }
      // On every thread: one that is stuck must not keep the deadline from the others. A thread that
      // has stopped refuses, and when the last one has, thread_stopped() ends it all. arm() waits
      // for this lock, and finds the drain as it is from here on.
      if (!quiet && sooner(*g))
        for (size_t i = 0; i < engine->size(); ++i)
          engine->at(i).try_submit([weak = weak_from_this(), listener, i] {
            if (auto core = weak.lock()) core->arm(listener, i);
          });
      // From here on nothing fails. What waits without a request is closed when a drain begins, and
      // the owners hear of it; both again with a deadline that is sooner (a close is asked for
      // twice then, which is nothing, or for the first time if there was no memory to ask).
      if (!listener) draining.store(true);
      for (size_t i = 0; i < all.size(); ++i) {
        Group& group = *all[i];
        if (!sooner(group)) continue;
        if (!group.drain) {
          group.drain = std::move(fresh[i]);
          if (!i) begun = true;
        } else {
          group.drain->deadline = deadline;
        }
        for (auto& [key, held] : group.pending) {
          if (auto t = held.transport.lock()) sniffing.push_back(std::move(t));
          if (held.owner && !held.forced) owners.push_back(held.owner);  // not one that heard it is over
        }
      }
      if (done) g->drain->waiters.push_back(std::move(done));
      settle(listener, ended, !listener);
    }
  }
  // The drain has begun, and the call says so: what follows only helps it along, and where there
  // is no memory for it, the deadline ends what would have ended sooner.
  // The pending read ends with an error, and with it the sniff and its hold.
  // A connection whose I/O thread has not come to it yet has no transport:
  // serve_tcp() or serve_fd() closes it.
  for (auto& t : sniffing) {
    try {
      IoThread& io = t->io();
      io.try_submit([t] { t->close(); });
    } catch (...) {
    }
  }
  if (!quiet)
    for (auto& owner : owners) {
      try {
        if (owner->drain) owner->drain(deadline);
      } catch (...) {  // as a waiter that throws: not heard, and the others are told
      }
    }
  try {
    if (begun) broadcast(false, listener);
  } catch (...) {
  }
  if (quiet) give_up(std::nullopt);  // nobody to tell: nothing in it asks for memory
  finish(ended);                     // last: `done` may destroy the server, and this with it
  return begun;
}

void ServerCore::arm(uint32_t which, size_t thread) {
  std::shared_ptr<Timer> timer;
  Clock::time_point deadline;
  {
    std::lock_guard lk(mu_);
    Group* g = find(which);
    if (!g || !g->drain || g->drain->forced) return;  // complete, or over, since it was asked for
    auto& slot = g->drain->timers[thread];
    if (!slot) slot = std::make_shared<Timer>(engine->at(thread));
    timer = slot;
    deadline = g->drain->deadline;
  }
  timer->expires_at(deadline);
  timer->async_wait([weak = weak_from_this(), which, thread](const asio::error_code& e) {
    if (e) return;  // cancelled: complete, or a sooner deadline waits in its place
    if (auto core = weak.lock()) core->force(which, thread);
  });
}

// The owners that were not told to let go yet hear `why`, one at a time and without a list of
// them: this runs where nothing can be reported (a deadline, a thread that stopped, ~Server()), so
// it asks for no memory, and what an owner throws is not heard. Those of `which` (0: of every
// listener), and those whose listener went with `ended`.
void ServerCore::tell_owners(Ended& ended, uint32_t which, Forced why) noexcept {
  const auto tell = [why](const ListenerOwner& owner) noexcept {
    try {
      if (owner.force) owner.force(why);
    } catch (...) {
    }
  };
  for (Drain* d = ended.first.get(); d; d = d->next.get())
    for (auto& [key, held] : d->pending)
      if (held.owner && !std::exchange(held.forced, true)) tell(*held.owner);
  for (;;) {
    std::shared_ptr<const ListenerOwner> owner;
    {
      std::lock_guard lk(mu_);
      const auto next = [&](Group& group) {
        for (auto& [key, held] : group.pending) {
          if (!held.owner || std::exchange(held.forced, true)) continue;
          owner = held.owner;
          return;
        }
      };
      if (which) {
        if (auto it = groups_.find(which); it != groups_.end()) next(it->second);
      } else {
        for (auto it = groups_.begin(); it != groups_.end() && !owner; ++it) next(it->second);
      }
    }
    if (!owner) return;
    tell(*owner);
  }
}

// The deadline. Everything that had no memory before was left to it, so nothing in it may fail.
// The one thing it needs memory for is to tell the connections: without it they are told once more
// after the wait that follows, and the drain does not wait for them longer than that either way.
void ServerCore::force(uint32_t which, size_t thread) {
  Ended ended;
  std::shared_ptr<Timer> timer;
  {
    std::lock_guard lk(mu_);
    Group* g = find(which);
    if (!g || !g->drain || g->drain->forced) return;  // another thread came to it first
    g->drain->forced = true;
    if (!which)
      for (auto& [id, group] : groups_)
        if (group.drain) group.drain->forced = true;
    timer = g->drain->timers[thread];
    settle(which, ended, !which);
  }
  bool told = false;
  try {
    broadcast(true, which);
    told = true;
  } catch (...) {
  }
  // A thread that is stuck never closes its connections: the drain does not wait for them much longer.
  // This is the timer's own thread; it is cancelled like the deadline if the drain is complete before.
  bool waits = false;
  try {
    if (timer) {
      timer->expires_after(kForcedWait);
      timer->async_wait([weak = weak_from_this(), which, told](const asio::error_code& e) {
        if (e) return;
        if (auto core = weak.lock()) core->abandon(which, told);
      });
      waits = true;
    }
  } catch (...) {
  }
  tell_owners(ended, which, Forced::deadline);
  if (!waits) abandon(which, ended);
  finish(ended);
}

void ServerCore::abandon(uint32_t which, bool told) {
  if (!told) {
    try {
      broadcast(true, which);
    } catch (...) {  // a connection that was never told ends with its request, or with its timeouts
    }
  }
  Ended ended;
  abandon(which, ended);
  finish(ended);
}

void ServerCore::abandon(uint32_t which, Ended& ended) {
  std::lock_guard lk(mu_);
  Group* g = find(which);
  if (!g || !g->drain) return;
  g->drain->abandoned = true;
  if (!which)
    for (auto& [id, group] : groups_)
      if (group.drain) group.drain->abandoned = true;
  settle(which, ended, !which);
}

void ServerCore::give_up(std::optional<Forced> why) {
  Ended ended;
  {
    std::lock_guard lk(mu_);
    over_ = true;
    settle(0, ended, true);
  }
  if (why) tell_owners(ended, 0, *why);
  finish(ended);
}

void ServerCore::forsake_owners() {
  {
    std::lock_guard lk(mu_);
    forsaken_ = true;
    if (over_ || engine->inherited()) return;
  }
  Ended none;
  tell_owners(none, 0, Forced::server_destroyed);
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

void ServerCore::serve_tcp(IoThread& io, tcp::socket sock, const tcp::endpoint& peer, std::shared_ptr<TlsContext> tls,
                           ConnectionSlots slots) {
  asio::error_code ec;
  if (draining.load() || !slots.pending) {  // stop() ran since the accept; admit() always sets a hold
    sock.close(ec);
    return;
  }
  sock.set_option(tcp::no_delay(true), ec);
  // stop() closes the connection from here on, also in the handshake and the
  // sniff, which would wait for their timeouts otherwise.
  if (!tls) {
    auto t = std::make_shared<TcpTransport>(io, std::move(sock), peer);
    if (watch(*slots.pending, t))
      serve_plain(std::move(t), std::move(slots));
    else
      t->close();
    return;
  }
  auto t = std::make_shared<TlsTransport>(io, std::move(sock), std::move(tls), peer);
  if (watch(*slots.pending, t))
    serve_tls(std::move(t), std::move(slots));
  else
    t->close();
}

template <class T>
void ServerCore::serve_tls(std::shared_ptr<T> t, ConnectionSlots slots) {
  // Without memory on the way to its HTTP connection nobody else would end this one.
  const auto lost = [t] {
    t->reset_on_close();
    t->close();
  };
  try {
    auto timer = std::make_shared<Timer>(t->io());
    timer->expires_after(timer_duration(config.timeouts.tls_handshake));
    timer->async_wait([t](const asio::error_code& e) {
      if (!e) t->close();
    });
    // The timer weakly: it must not outlive the loop, as a transport in memory may.
    t->set_on_lost([weak = std::weak_ptr<Transport>(t), deadline = std::weak_ptr<Timer>(timer)] {
      if (auto waits = deadline.lock()) waits->cancel();
      if (auto open = weak.lock()) {
        open->reset_on_close();
        open->abort();
      }
    });
    auto self = shared_from_this();
    t->handshake(asio::ssl::stream_base::server, [self, t, timer, slots, lost](const asio::error_code& e) {
      timer->cancel();
      // stop() may have run during the handshake: its close of `t` may still be on the way.
      if (e || self->draining.load()) {
        t->close();
        return;
      }
      try {
        auto info = std::make_shared<TlsInfo>(TlsContext::info(t->ssl()));
        if (info->alpn == "h2" && self->config.http2.enabled)
          self->start_h2(t, info, {}, slots);
        else if (self->config.http1.enabled)
          self->start_h1(t, info, {}, slots);
        else
          t->close();
      } catch (const std::bad_alloc&) {
        lost();
      }
    });
  } catch (const std::bad_alloc&) {
    lost();
  }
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
  if (draining.load() || !slots.pending) {  // stop() ran since the accept; the callers always set a hold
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
      // stop() may have run during the sniff: its close of `t` may still be on the way.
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

void ServerCore::start_h1(std::shared_ptr<Transport> t, std::shared_ptr<const TlsInfo> info, std::string initial,
                          ConnectionSlots slots) {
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

void ServerCore::start_h2(std::shared_ptr<Transport> t, std::shared_ptr<const TlsInfo> info, std::string initial,
                          ConnectionSlots slots) {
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
        self->core->accept_failed(ec);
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
    if (peer.address().is_unspecified()) {
      s.close(ec);
      return;
    }
    if (core->clients->enabled() && !core->clients->acquire(peer.address(), slots.client)) {
      core->refused(RefusalReason::client_connections, peer.address());
      s.close(ec);
      return;
    }
    if (!core->connections->acquire(slots.total)) {
      core->refused(RefusalReason::connections, peer.address());
      s.close(ec);
      return;
    }
    slots.pending = core->hold(0);
    if (!slots.pending) {  // stop() ran since the accept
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
  TlsSlot tls;                        // null: plaintext
  std::shared_ptr<Http3Listener> h3;  // the QUIC listener on the same port, if any
  size_t group = 0;                   // the listen() call it belongs to
};

// One Unix domain socket: accepts like TcpListener, without TLS and without a
// per-client limit (its peers have no address).
struct Server::UnixListener : std::enable_shared_from_this<UnixListener> {
#if defined(ASIO_HAS_LOCAL_SOCKETS)
  using protocol = asio::local::stream_protocol;

  UnixListener(IoThread& io, std::shared_ptr<ServerCore> core)
      : io(io), acceptor(io.context()), core(std::move(core)) {}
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
        self->core->accept_failed(ec);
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
    if (!slots.pending) {
      s.close(ec);
      return;
    }
    if (!core->connections->acquire(slots.total)) {
      core->refused(RefusalReason::connections, asio::ip::address());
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
    struct stat st{};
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
    struct stat st{};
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
    struct stat st{};
    if (::lstat(path.c_str(), &st) != 0) return errno == ENOENT ? Error{} : in_the_way(errno, std::strerror(errno));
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
    if (st.st_uid != me && me != 0) return in_the_way(EADDRINUSE, "a socket of another user is left there; remove it");
    // The probe may have taken long enough for another process to replace the file.
    struct stat current{};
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
    struct stat st{};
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

Server::Server(std::shared_ptr<Engine> engine, ServerConfig cfg, RequestHandler handler)
    : core_(std::make_shared<ServerCore>(std::move(engine), std::move(cfg), std::move(handler))) {
  core_->watch_engine();
}

Server::~Server() {
  // The owners are the parent's in a fork() child: none of them is called
  // there, and the lock that guards them may have been held at the fork.
  if (!core_->engine->inherited()) core_->forsake_owners();
  // Each listener goes with its task, which is all that has it: closed on its thread, or with the
  // task where that is destroyed unrun. If the thread is stopped that is here, where
  // IoThread::try_submit() refuses it, but for a stop of the engine that is at the loop right now:
  // closing a socket beside that is not safe, and the stop destroys the task, taken or refused.
  // (A listener that the server kept besides would close here in any case.)
  // Without memory to hand it over, a listener does close here: a destructor has nobody to tell.
  h3_listeners_.clear();  // each is its TCP listener's, and goes with that
  for (auto& l : std::exchange(listeners_, {})) {
    try {
      l->io.try_submit([lp = std::move(l)] {
        asio::error_code e;
        lp->acceptor.close(e);
      });
    } catch (...) {
    }
  }
#if defined(ASIO_HAS_LOCAL_SOCKETS)
  for (auto& l : std::exchange(unix_listeners_, {})) {
    l->remove_file();
    try {
      l->io.try_submit([lp = std::move(l)] {
        asio::error_code e;
        lp->acceptor.close(e);
      });
    } catch (...) {
    }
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
Error Server::bind(const ListenSpec& spec, const asio::ip::address& addr, uint16_t port, int udp, IoThread& io,
                   bool v6_only, std::shared_ptr<TcpListener>& out) {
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
    if (Error e = Http3Listener::create(core_, io, addr.to_string(), l->acceptor.local_endpoint().port(), spec.quic_tls,
                                        spec.reuse_port, v6_only, udp, l->h3))
      return e;
  }
  out = std::move(l);
  return {};
}

Error Server::listen(const ListenSpec& spec, uint16_t& bound, std::vector<std::string>* skipped) {
  asio::error_code ec;
  if (!spec.udp_sockets.empty() && spec.udp_sockets.size() != spec.addresses.size())
    return Error::make(ErrorKind::invalid, "udp_sockets needs one entry per address");
  std::vector<asio::ip::address> addrs;
  std::vector<int> udp;  // of each
  for (size_t i = 0; i < spec.addresses.size(); ++i) {
    auto addr = asio::ip::make_address(spec.addresses[i], ec);
    if (ec) return Error::make(ErrorKind::invalid, "not an IP address to listen on: " + spec.addresses[i]);
    if (std::find(addrs.begin(), addrs.end(), addr) != addrs.end()) continue;
    addrs.push_back(addr);
    udp.push_back(spec.udp_sockets.empty() ? -1 : spec.udp_sockets[i]);
  }
  if (addrs.empty()) return Error::make(ErrorKind::invalid, "no address to listen on");
  // Also for what IoThread::drop_waiting() asks: no socket is opened on a loop that was emptied.
  // Not a guard against a stop that begins after this line: the sockets are opened below, on this
  // thread, and nothing holds the stop off meanwhile. The caller keeps the two apart (see "Stopping
  // an engine that is in use" in docs/development.md).
  if (core_->engine_stopped()) return Error::make(ErrorKind::closed, "the engine is stopped");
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
    for (size_t i = 0; i < addrs.size(); ++i) {
      const auto& addr = addrs[i];
      std::shared_ptr<TcpListener> l;
      Error e = bind(spec, addr, port, udp[i], core_->engine->at(listeners_.size() + group.size()), v6_only, l);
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
                                               std::to_string(sizeof(sockaddr_un{}.sun_path) - 1) +
                                               " bytes: " + spec.path);
  if (spec.mode & ~0777u) return Error::make(ErrorKind::invalid, "Unix socket mode must be permission bits (0o777)");
  std::lock_guard lk(listeners_mu_);
  // stop() sets this under the lock: seeing it false here means stop() will
  // close this one, too.
  if (stopped_) return Error::make(ErrorKind::closed, "the server is stopped");
  if (core_->engine_stopped()) return Error::make(ErrorKind::closed, "the engine is stopped");  // as listen()
  for (auto& l : unix_listeners_)
    if (l->path == spec.path)
      return Error{ErrorKind::bind, "bind " + spec.path + ": this server listens on the socket already",
                   ErrorDetail::none, EADDRINUSE};
  auto l = std::make_shared<UnixListener>(core_->engine->at(listeners_.size() + next_listener_id_), core_);
  if (Error e = l->open(spec)) return e;
  // Before the first accept. Refused only by a server that stops, which the lock rules out.
  if (!core_->open_listener(next_listener_id_, ListenerKind::unix_socket)) {
    l->remove_file();
    return Error::make(ErrorKind::closed, "the server is stopped");
  }
  id = l->id = next_listener_id_++;
  l->tag = spec.tag;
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
  std::shared_ptr<ListenerHold> open;
  {
    std::lock_guard lk(listeners_mu_);
    auto it = std::find_if(unix_listeners_.begin(), unix_listeners_.end(), [id](auto& u) { return u->id == id; });
    if (it != unix_listeners_.end()) {
      l = std::move(*it);
      unix_listeners_.erase(it);
      // Under the lock: a close that finds the listener gone joins a drain that waits for the socket.
      open = core_->closing(id);
    }
  }
  if (l) {
    l->remove_file();  // nobody finds the socket any more; what waits in its queue is dropped below
    l->io.try_submit([lp = std::move(l), open = std::move(open)]() mutable {
      asio::error_code ec;
      lp->acceptor.close(ec);
      lp.reset();
      open.reset();  // last: what `done` wakes up may destroy the server
    });
  }
  // Closed already: with that close, if it still runs.
  return core_->drain(id, Clock::now() + timer_duration(grace), std::move(done), ListenerKind::unix_socket);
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
  // Under the lock that stop() tells the core under that it drains: the core refuses from then on,
  // and a listener that it takes here is one that stop() will close, too.
  if (!core_->open_listener(next_listener_id_, ListenerKind::adopted, spec.tls, spec.tag))
    return Error::make(ErrorKind::closed, "the server is stopped");
  id = next_listener_id_++;
  return {};
}

bool Server::close_adopted(uint32_t id, double grace, std::function<void()> done) {
  if (inherited(*core_, done)) return false;
  // Closed already: with that close, if it still runs.
  return core_->drain(id, Clock::now() + timer_duration(grace), std::move(done), ListenerKind::adopted);
}

Error Server::set_tls(const std::vector<ListenerTls>& contexts,
                      const std::vector<std::pair<uint32_t, std::shared_ptr<TlsContext>>>& adopted) {
  if (contexts.size() != listen_calls_)
    return Error::make(ErrorKind::invalid, "set_tls needs the TLS contexts of every listener");
  std::vector<const std::pair<uint32_t, std::shared_ptr<TlsContext>>*> swaps;
  for (auto& entry : adopted) {
    const std::optional<bool> ends = core_->ends_tls(entry.first);
    if (!ends) continue;  // closed meanwhile
    if (!entry.second != !*ends)
      return Error::make(ErrorKind::invalid, "TLS cannot be turned on or off on a running listener");
    if (entry.second) swaps.push_back(&entry);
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
  for (auto* swap : swaps) core_->set_tls(swap->first, swap->second);  // no-op for one that was closed since
  return {};
}

void Server::stop(double grace, std::function<void()> done) {
  if (inherited(*core_, done)) return;
  const auto deadline = Clock::now() + timer_duration(grace);
  // What the drain waits for besides the connections: each listening socket, until its thread
  // has closed it (at once if the thread is stopped and refuses the task: ~Server closes the
  // socket then). Under the lock and before any drain of the server, so a second stop() joins a
  // drain that waits for them, and reports no sooner than the first.
  // A call that fails for want of memory has asked some of the threads, or none, and has begun no
  // drain: the next call asks the rest.
  {
    std::lock_guard lk(listeners_mu_);  // listen_unix() and open_adopted() refuse from here on
    const size_t tcp = listeners_.size() - asked_;
    std::vector<std::shared_ptr<ListenerHold>> open;  // of the listeners that are still to be asked
    std::shared_ptr<ListenerHold> open_h3;
    std::vector<std::shared_ptr<UnixListener>> closing;
    open.reserve(tcp + unix_listeners_.size());
    for (size_t i = 0; i < tcp; ++i) open.push_back(core_->closing(0));
    for (auto& l : unix_listeners_) open.push_back(core_->closing(l->id));
    if (h3_asked_ < h3_listeners_.size()) open_h3 = core_->closing(0);
    closing.swap(unix_listeners_);  // closed with this call, by their threads or with `closing`
    stopped_ = true;
    core_->draining.store(true);
    for (; h3_asked_ < h3_listeners_.size(); ++h3_asked_) h3_listeners_[h3_asked_]->stop(open_h3);
    for (size_t next = 0; asked_ < listeners_.size(); ++next, ++asked_) {
      auto& l = listeners_[asked_];
      l->io.try_submit([lp = l, token = std::move(open[next])]() mutable {
        asio::error_code ec;
        lp->acceptor.close(ec);
        lp.reset();
        token.reset();  // last: what `done` wakes up may destroy the server
      });
    }
#if defined(ASIO_HAS_LOCAL_SOCKETS)
    for (size_t i = 0; i < closing.size(); ++i) {
      auto& l = closing[i];
      l->remove_file();
      l->io.try_submit([lp = std::move(l), token = std::move(open[tcp + i])]() mutable {
        asio::error_code ec;
        lp->acceptor.close(ec);
        lp.reset();
        token.reset();
      });
    }
#endif
  }
  // The connections in the handshake or the sniff close now, not at their timeout, also those of
  // Unix and adopted listeners: each of these drains with the server. A later call joins: with the first
  // one, if it still runs.
  core_->drain(0, deadline, std::move(done));
}

}  // namespace wh
