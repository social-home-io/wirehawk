// wirehawk core: the host side of connector plugins: the attachment, its
// executor and its timers. Section numbers refer to wirehawk/connector.h, which
// holds the rules; the comments here say how they are kept.
//
// Threads. An attachment is served on one I/O thread of the engine (`io`).
// What only that thread touches needs no lock; `mu` guards what other threads
// reach: the tasks of post(), the requests to end, and the references that
// keep the server and this object alive. `io` itself is touched on its own
// thread, or with `mu` held while the attachment is live: it holds the
// listener then (`hold`), and through it the server's core and the engine.
//
// The end has two steps. The first (stop_handles) ends every handle and makes
// every host function answer WH_E_STOPPED; detach() does it before it returns
// when it is called from inside a plugin function. The second (finish) calls
// the dropped tasks and on_end() and lets go of the listener. It runs from the
// loop, never from inside a plugin function, or on the thread that stops the
// engine once the I/O thread is joined.
#include "connector/host.hpp"

#if WH_CONNECTOR_HOST
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <utility>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "base/io.hpp"
#include "net/memory_transport.hpp"
#include "server/server.hpp"

namespace wh::connector {
namespace {

constexpr int kMinor = WH_CONNECTOR_MINOR;
constexpr uint64_t kMagic = 0x77682d636f6e6e31;  // "wh-conn1"
constexpr uint32_t kTcpReadMax = 64 * 1024;
constexpr uint32_t kIovMax = 64;
// No table and no struct of this major version is longer (section 1 (a)): a `size` beyond it is
// garbage, and nothing is read that far.
constexpr uint32_t kMaxSize = 4096;

std::atomic<long> g_live{0};

uint64_t to_ns(Clock::time_point t) noexcept {
  const auto n = std::chrono::duration_cast<std::chrono::nanoseconds>(t.time_since_epoch()).count();
  return n > 0 ? static_cast<uint64_t>(n) : 1;  // never 0
}

// Section 8, timers: further ahead than the clock can hold is the furthest it can hold. Half of the
// range, so that a difference to now never overflows.
Clock::time_point from_ns(uint64_t ns) noexcept {
  constexpr auto kFurthest = std::chrono::nanoseconds::max() / 2;
  const auto d = ns > static_cast<uint64_t>(kFurthest.count()) ? kFurthest
                                                                  : std::chrono::nanoseconds(static_cast<int64_t>(ns));
  return Clock::time_point(std::chrono::duration_cast<Clock::duration>(d));
}

// ---- section 1. This build knows one version, so one length of each.

// Rule (a) for anything that starts with `size`: read first, and nothing else if it is wrong.
int check_size(const void* theirs, uint32_t known, uint32_t& size) noexcept {
  if (!theirs) return WH_E_INVALID;
  std::memcpy(&size, theirs, sizeof(size));
  if (size < known || size % 8 || size > kMaxSize) return WH_E_INVALID;
  return WH_OK;
}

// Rules (b) and (c) for a struct of arguments that the plugin made: a byte beyond what this version
// has is a request that this host cannot serve.
int check_args(const void* theirs, uint32_t known) noexcept {
  uint32_t size;
  if (int e = check_size(theirs, known, size)) return e;
  const auto* bytes = static_cast<const unsigned char*>(theirs);
  for (uint32_t i = known; i < size; ++i)
    if (bytes[i]) return WH_E_UNSUPPORTED;
  return WH_OK;
}

bool valid_name(const wh_span& name) noexcept {
  if (!name.data || name.size < 1 || name.size > 64) return false;
  return std::all_of(name.data, name.data + name.size, [](char c) {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
  });
}

// The memory of the one task that brings the loop to an attachment (wh_att::kick): the attachment's
// own, so that asking for it never fails. Whoever was promised an end (detach() answered WH_OK, the
// listener closes) gets it also when no memory is left. Kept apart from the attachment, which may
// be gone before a loop that was stopped lets go of the task.
struct Wake {
  alignas(std::max_align_t) unsigned char room[256];
  std::atomic<bool> taken{false};
};
template <class T>
struct WakeAllocator {
  using value_type = T;
  std::shared_ptr<Wake> wake;
  explicit WakeAllocator(std::shared_ptr<Wake> w) noexcept : wake(std::move(w)) {}
  template <class U>
  WakeAllocator(const WakeAllocator<U>& other) noexcept : wake(other.wake) {}  // NOLINT: a converting copy, as an allocator has
  T* allocate(size_t n) {
    if (n * sizeof(T) <= sizeof(wake->room) && alignof(T) <= alignof(std::max_align_t) &&
        !wake->taken.exchange(true, std::memory_order_acq_rel))
      return reinterpret_cast<T*>(wake->room);
    return std::allocator<T>().allocate(n);  // a second task at once, which kick() never asks for
  }
  void deallocate(T* p, size_t n) noexcept {
    if (static_cast<void*>(p) == wake->room)
      wake->taken.store(false, std::memory_order_release);
    else
      std::allocator<T>().deallocate(p, n);
  }
  template <class U>
  bool operator==(const WakeAllocator<U>& other) const noexcept {
    return wake == other.wake;
  }
};

}  // namespace
}  // namespace wh::connector

using wh::Clock;
using wh::Engine;
using wh::IoThread;
namespace conn = wh::connector;

// The attachment. The plugin has a plain pointer to it, valid until release()
// and the end of on_end() (section 8): each of the two holds a reference.
struct wh_att final : std::enable_shared_from_this<wh_att> {
  using Ptr = std::shared_ptr<wh_att>;
  struct Task {
    void (*fn)(void* arg, int run) noexcept;
    void* arg;
  };
  enum class Life { arming, live, over };

  wh_att() { conn::g_live.fetch_add(1, std::memory_order_relaxed); }
  ~wh_att() { conn::g_live.fetch_sub(1, std::memory_order_relaxed); }
  wh_att(const wh_att&) = delete;
  wh_att& operator=(const wh_att&) = delete;

  // ---- fixed by attach()
  wh_connector_plugin plugin{};  // the host's copy: the members of the version that applies
  void* ctx = nullptr;
  int minor = 0;
  std::string name;
  IoThread* io = nullptr;
  Engine* engine = nullptr;  // as `io`
  unsigned fork_generation = 0;
  uint32_t listener_flags = 0;
  uint32_t write_timeout_ms = 0;

  // ---- any thread
  // The I/O thread's id, once known: who is on it may touch `io` without the lock.
  std::atomic<std::thread::id> thread{};
  std::atomic<int> reason{0};         // WH_END_*: the first that asked for the end
  std::atomic<bool> stopped{false};   // the handles have ended (the first step)
  std::atomic<bool> ended{false};     // the second step has begun
  std::mutex mu;
  // Under mu.
  Life life = Life::arming;
  int refused = 0;         // while arming: the result attach() must give instead
  bool closed = false;     // post() takes no more
  bool scheduled = false;  // serve() is in the loop's queue
  bool drain_wanted = false, drain_seen = false;
  Clock::time_point drain_at{};
  std::vector<Task> queue;
  Ptr plugin_ref, host_ref;
  std::shared_ptr<wh::ListenerHold> hold;  // the drain of the listener waits for it
  std::shared_ptr<conn::Wake> wake;        // fixed by attach()
  IoThread::Ticket parked;

  // ---- the I/O thread (the stopping thread once that is joined)
  bool started = false;
  bool draining = false;
  int depth = 0;  // plugin functions on the stack
  std::vector<Task> batch;  // the tasks serve() is running
  size_t batch_next = 0;
  // Timers: every one that is set, by deadline and by id, and one wait for the earliest.
  using Due = std::multimap<Clock::time_point, uint64_t>;
  Due due;
  std::unordered_map<uint64_t, Due::iterator> timers;
  std::optional<wh::Timer> timer;
  bool waiting = false;
  Clock::time_point waiting_for{};
  uint64_t wait_generation = 0;
  bool rearm = false;  // a wait could not be set up for want of memory: tried again at the next step
  bool firing = false;  // inside timers_due()
  Clock::time_point firing_at{};

  bool forked() const noexcept { return fork_generation != Engine::fork_generation(); }
  bool on_thread() const noexcept { return std::this_thread::get_id() == thread.load(std::memory_order_relaxed); }

  // For a function of the I/O thread: WH_OK there, otherwise why not (section 4: stopped before thread).
  int check_io() noexcept {
    if (forked()) return WH_E_STOPPED;
    if (on_thread()) return stopped.load(std::memory_order_relaxed) || io->stopped() ? WH_E_STOPPED : WH_OK;
    std::lock_guard lk(mu);
    return closed || life != Life::live || io->stopped() ? WH_E_STOPPED : WH_E_THREAD;
  }

  // With mu held, live: serve() runs soon. It takes no memory (Wake), so it cannot fail: one task
  // at a time is in the loop's queue (`scheduled`), and its room is free again before it runs. A
  // loop that was stopped never runs it: engine_stopped() ends the attachment then.
  void kick() noexcept {
    if (scheduled) return;
    try {
      asio::post(io->context(), asio::bind_allocator(conn::WakeAllocator<char>(wake), [weak = weak_from_this()] {
                   if (auto self = weak.lock()) self->serve();
                 }));
      scheduled = true;
    } catch (const std::bad_alloc&) {  // not with the room free
    }
  }

  // A plugin function, called from the loop.
  template <class F>
  void call(F&& f) noexcept {
    if (io->stopped()) return;  // engine_stopped() ends it
    run(std::forward<F>(f));
  }
  template <class F>
  void run(F&& f) noexcept {
    ++depth;
    f();
    if (--depth) return;
    if (reason.load(std::memory_order_acquire)) return end_on_loop();
    if (rearm) arm();
  }

  // The end, from the loop. Once the engine has stopped the loop, which may still be in the tasks
  // it had taken, the loop calls nothing of the plugin any more: the end is the stopping thread's
  // (engine_stopped), with the engine's reason (section 8).
  void end_on_loop() noexcept {
    if (!io->stopped()) finish();
  }

  void start() {
    { std::lock_guard lk(mu); }  // attach() has written `*out` and is done with this object
    thread.store(std::this_thread::get_id(), std::memory_order_relaxed);
    started = true;
    if (!reason.load(std::memory_order_acquire)) call([this] { plugin.on_start(ctx, this); });
    serve();
  }

  void serve() {
    bool drain_now = false;
    Clock::time_point deadline{};
    {
      std::lock_guard lk(mu);
      scheduled = false;
      if (!started) return;  // start() comes to it
      // The engine stops: nothing of the plugin is called from the loop any more, and what a
      // batch has left stays where it is for engine_stopped(), which drops it. (Taking the next
      // batch here would put tasks that have run back among those that are dropped.)
      if (io->stopped()) return;
      if (drain_wanted && !drain_seen) {
        drain_seen = drain_now = true;
        deadline = drain_at;
      }
    }
    if (ended.load(std::memory_order_relaxed)) return;
    if (reason.load(std::memory_order_acquire)) return end_on_loop();
    if (drain_now) {
      draining = true;
      if (plugin.on_drain) call([&] { plugin.on_drain(ctx, conn::to_ns(deadline)); });
      if (ended.load(std::memory_order_relaxed)) return;
      // No work of the listener is open: the attachment ends at once.
      int none = 0;
      reason.compare_exchange_strong(none, WH_END_LISTENER_CLOSED);
      return end_on_loop();
    }
    {
      std::lock_guard lk(mu);
      batch.swap(queue);
    }
    for (batch_next = 0; batch_next < batch.size();) {
      if (io->stopped()) return;  // this one and the rest are dropped at the end
      const Task task = batch[batch_next++];  // counted as called before it is: never run and dropped
      run([&] { task.fn(task.arg, WH_POST_RUN); });
      if (ended.load(std::memory_order_relaxed)) return;  // finish() dropped the rest
    }
    batch.clear();
    if (rearm) arm();
  }

  // The first step of the end. On the I/O thread, or on the thread that stopped it.
  void stop_handles() noexcept {
    if (stopped.exchange(true, std::memory_order_acq_rel)) return;
    {
      std::lock_guard lk(mu);
      closed = true;
    }
    due.clear();
    timers.clear();
    timer.reset();  // here, while the loop it belongs to exists
    waiting = rearm = false;
  }

  // The second step. The caller holds a reference to this object.
  void finish() noexcept {
    if (ended.exchange(true, std::memory_order_acq_rel)) return;
    stop_handles();
    std::vector<Task> late;
    {
      std::lock_guard lk(mu);
      late.swap(queue);
    }
    ++depth;
    for (; batch_next < batch.size(); ++batch_next) batch[batch_next].fn(batch[batch_next].arg, WH_POST_DROPPED);
    for (const Task& task : late) task.fn(task.arg, WH_POST_DROPPED);
    plugin.on_end(ctx, reason.load(std::memory_order_acquire));
    --depth;
    batch.clear();
    let_go();
  }

  // Nothing of this attachment is the listener's or the engine's any more.
  void let_go() noexcept {
    Ptr self;
    std::shared_ptr<wh::ListenerHold> listener;
    IoThread::Ticket ticket;
    {
      std::lock_guard lk(mu);
      life = Life::over;
      closed = true;
      self.swap(host_ref);
      listener.swap(hold);
      std::swap(ticket, parked);
    }
    ticket.release();
    listener.reset();  // the listener's drain may be complete with this
  }

  // The engine has stopped the loop: on the thread that did, with the I/O thread joined.
  void engine_stopped() noexcept {
    {
      std::lock_guard lk(mu);
      if (life == Life::arming) {
        refused = WH_E_STOPPED;
        return;
      }
      if (life == Life::over) return;
    }
    // A terminal halt, or a child of fork(): nothing is called (section 8).
    if (engine->halted() || forked()) {
      stopped.store(true, std::memory_order_release);
      ended.store(true, std::memory_order_release);
      timer.reset();
      return let_go();
    }
    if (!ended.load(std::memory_order_acquire)) reason.store(WH_END_ENGINE_STOPPED, std::memory_order_release);
    finish();
  }

  // ---- what the listener tells its owner (ServerCore::own): any thread.
  void listener_drains(Clock::time_point deadline) noexcept {
    std::lock_guard lk(mu);
    if (life == Life::over) return;
    // Again when the deadline moves earlier: on_drain() is called once, with the one that holds then.
    if (drain_wanted) {
      if (!drain_seen && deadline < drain_at) drain_at = deadline;
      return;
    }
    drain_wanted = true;
    drain_at = deadline;
    if (life == Life::live) kick();
  }
  void listener_forces(wh::Forced why) noexcept {
    // The engine: every one of its threads is joined, and the server takes its stop and the close of
    // its listeners for complete when this returns. on_end() has to have returned by then (section 8),
    // so the end is made here, on the thread that stops the engine, if the loop's own word
    // (engine_stopped(), from what the attachment parked there) has not come yet.
    if (why == wh::Forced::engine_stopped) return engine_stopped();
    std::lock_guard lk(mu);
    if (life == Life::arming) {
      refused = WH_E_LISTENER_CLOSED;
      return;
    }
    if (life != Life::live) return;
    int none = 0;
    reason.compare_exchange_strong(none, WH_END_FORCED);
    kick();
  }

  // ---- detach(), also for release().
  int detach() noexcept {
    if (forked()) return WH_E_STOPPED;
    int none = 0;
    if (on_thread()) {
      if (stopped.load(std::memory_order_relaxed) || io->stopped()) return WH_E_STOPPED;
      // Every handle ends before this returns, also when the end was asked for before (by another
      // thread, or by the listener): WH_E_STOPPED says that it has ended, to this caller as well.
      // call() does the rest when the plugin function that called this has returned.
      const bool first = reason.compare_exchange_strong(none, WH_END_DETACHED);
      stop_handles();
      if (!first) return WH_E_STOPPED;
      if (depth) return WH_OK;
      // Not from inside a plugin function (no plugin gets here; a test driver does): from the loop.
      std::lock_guard lk(mu);
      kick();
      return WH_OK;
    }
    std::lock_guard lk(mu);
    if (closed || life != Life::live || io->stopped()) return WH_E_STOPPED;
    if (!reason.compare_exchange_strong(none, WH_END_DETACHED)) return WH_E_STOPPED;
    kick();
    return WH_OK;
  }

  // ---- timers
  // One wait, for the earliest deadline. Throws nothing: out of memory sets `rearm`.
  void arm() noexcept {
    rearm = false;
    if (stopped.load(std::memory_order_relaxed)) return;
    if (due.empty()) {
      if (waiting) {
        ++wait_generation;
        timer->cancel();
        waiting = false;
      }
      return;
    }
    const auto at = due.begin()->first;
    if (waiting && waiting_for == at) return;
    try {
      if (!timer) timer.emplace(*io);
      ++wait_generation;
      waiting = false;
      timer->expires_at(at);
      timer->async_wait([weak = weak_from_this(), generation = wait_generation](const asio::error_code& ec) {
        if (ec) return;
        if (auto self = weak.lock()) self->timers_due(generation);
      });
      waiting = true;
      waiting_for = at;
    } catch (const std::bad_alloc&) {
      rearm = true;
    }
  }

  void timers_due(uint64_t generation) noexcept {
    if (generation != wait_generation || stopped.load(std::memory_order_relaxed)) return;
    waiting = false;
    // Those that are due now. One that on_timer() sets to the past is due at once, which is the
    // loop's next turn (timer_set): a plugin that does so every time must not keep the loop.
    firing = true;
    firing_at = Clock::now();
    while (!due.empty() && due.begin()->first <= firing_at) {
      const uint64_t id = due.begin()->second;
      timers.erase(id);
      due.erase(due.begin());
      call([&] { plugin.on_timer(ctx, id); });
      if (stopped.load(std::memory_order_relaxed)) break;
    }
    firing = false;
    arm();
  }

  int timer_set(uint64_t id, uint64_t deadline_ns) noexcept {
    auto at = conn::from_ns(deadline_ns);
    if (firing && at <= firing_at) at = firing_at + Clock::duration(1);  // after the timers that are due now
    auto old = timers.find(id);
    Due::iterator node;
    try {
      node = due.emplace(at, id);
      if (old == timers.end()) {
        try {
          timers.emplace(id, node);
        } catch (const std::bad_alloc&) {
          due.erase(node);
          return WH_E_NOMEM;
        }
      }
    } catch (const std::bad_alloc&) {
      return WH_E_NOMEM;
    }
    // The wait before the old deadline goes: if it cannot be set up, nothing has changed.
    Due::iterator gone = due.end();
    Clock::time_point was{};
    if (old != timers.end()) {
      gone = old->second;
      was = gone->first;
      due.erase(gone);
      old->second = node;
    }
    arm();
    if (!rearm) return WH_OK;
    if (old != timers.end()) {
      // Back to the deadline it had. The node of the new one is reused: no allocation.
      auto handle = due.extract(node);
      handle.key() = was;
      old->second = due.insert(std::move(handle));
    } else {
      timers.erase(id);
      due.erase(node);
    }
    arm();  // for what was set before; `rearm` if that fails as well
    return WH_E_NOMEM;
  }

  int timer_cancel(uint64_t id) noexcept {
    auto it = timers.find(id);
    if (it == timers.end()) return WH_OK;
    due.erase(it->second);
    timers.erase(it);
    arm();
    return WH_OK;
  }
};

namespace wh::connector {
namespace {

// ------------------------------------------------------------ the attachment
int host_attach(void* listener, const wh_attach* args, wh_att** out) noexcept {
  if (!listener || !out) return WH_E_INVALID;
  auto* l = static_cast<Listener*>(listener);
  if (l->magic != kMagic) return WH_E_INVALID;
  uint32_t size, psize;
  if (int e = check_size(args, WH_ATTACH_SIZE_1_0, size)) return e;
  const wh_connector_plugin* p = args->plugin;
  if (int e = check_size(p, WH_CONNECTOR_PLUGIN_SIZE_1_0, psize)) return e;
  if (p->major != WH_CONNECTOR_MAJOR) return WH_E_VERSION;
  // A table that says it is of a version this host knows has that version's length.
  if (p->minor <= kMinor && psize != WH_CONNECTOR_PLUGIN_SIZE_1_0) return WH_E_INVALID;
  if (args->min_host_minor > kMinor) return WH_E_VERSION;
  if (int e = check_args(args, WH_ATTACH_SIZE_1_0)) return e;
  if (args->zero || p->zero || p->zero2) return WH_E_UNSUPPORTED;
  if (!p->on_start || !p->on_end) return WH_E_INVALID;
  if (!valid_name(args->name)) return WH_E_INVALID;

  auto core = l->core.lock();
  if (!core) return WH_E_LISTENER_CLOSED;
  if (core->engine->inherited()) return WH_E_STOPPED;

  wh_att::Ptr a;
  wh_att* const before = *out;
  int result = WH_OK;
  try {
    a = std::make_shared<wh_att>();
    // The members of the version that applies, the lower of the two: all of this build's.
    std::memcpy(&a->plugin, p, WH_CONNECTOR_PLUGIN_SIZE_1_0);
    a->plugin.size = WH_CONNECTOR_PLUGIN_SIZE_1_0;
    a->ctx = args->ctx;
    a->minor = std::min<int>(p->minor, kMinor);
    a->name.assign(args->name.data, args->name.size);
    a->io = &core->engine->next();
    a->engine = core->engine.get();
    a->thread.store(a->io->thread_id(), std::memory_order_relaxed);
    a->fork_generation = Engine::fork_generation();
    const double write = core->config.timeouts.write;
    a->write_timeout_ms = write <= 0 ? 0 : write >= 4294967.0 ? UINT32_MAX : static_cast<uint32_t>(write * 1000.0);
    a->queue.reserve(16);
    a->batch.reserve(16);
    a->wake = std::make_shared<Wake>();
    a->plugin_ref = a->host_ref = a;
    std::weak_ptr<wh_att> weak = a;
    // Both may be called from here on, on any thread: until the attachment is live they only say
    // what attach() has to answer.
    std::shared_ptr<ListenerHold> hold;
    const Owned owned = core->own(l->id,
                                  ListenerOwner{[weak](Clock::time_point deadline) {
                                                  if (auto self = weak.lock()) self->listener_drains(deadline);
                                                },
                                                [weak](Forced why) {
                                                  if (auto self = weak.lock()) self->listener_forces(why);
                                                }},
                                  hold);
    const std::optional<bool> tls = hold ? core->ends_tls(l->id) : std::nullopt;
    auto ticket = tls ? a->io->park([weak] {
      if (auto self = weak.lock()) self->engine_stopped();
    }) : IoThread::Ticket();
    std::lock_guard lk(a->mu);
    a->hold = std::move(hold);
    a->parked = std::move(ticket);
    a->listener_flags = tls.value_or(false) ? WH_LISTENER_TLS : 0;
    if (owned == Owned::engine_stopped) {
      result = WH_E_STOPPED;
    } else if (owned != Owned::taken || !tls) {
      // Also a stopped server: its listeners are closed. Of the two, the engine's stop comes first (section 4).
      result = a->io->stopped() ? WH_E_STOPPED : WH_E_LISTENER_CLOSED;
    } else if (!a->parked) {
      result = WH_E_STOPPED;
    } else if (a->refused) {
      result = a->refused;
    } else {
      *out = a.get();  // before anything of the plugin is called
      if (a->io->try_submit([self = a]() mutable { std::exchange(self, {})->start(); }))
        a->life = wh_att::Life::live;
      else
        result = WH_E_STOPPED;
    }
  } catch (const std::bad_alloc&) {
    result = WH_E_NOMEM;
  }
  if (result == WH_OK) return WH_OK;
  // Nothing was begun, and nothing of the plugin is ever called.
  *out = before;
  if (a) {
    a->stopped.store(true, std::memory_order_release);
    a->ended.store(true, std::memory_order_release);
    a->let_go();
    std::lock_guard lk(a->mu);
    a->plugin_ref.reset();  // `a` is the last reference
  }
  return result;
}

int host_detach(wh_att* att) noexcept { return att ? att->detach() : WH_E_INVALID; }

void host_release(wh_att* att) noexcept {
  if (!att) return;
  // A child of fork(): the attachment is the parent's, and so is its lock, which a thread of the
  // parent may have held at the fork. Nothing of it is touched or freed here.
  if (att->forked()) return;
  att->detach();  // a live one; on_end() still comes
  wh_att::Ptr mine;
  std::lock_guard lk(att->mu);
  mine.swap(att->plugin_ref);
  // `mine` goes after the lock, and the attachment with it if on_end() has returned.
}

// Section 1 (d).
int host_info(wh_att* att, wh_info* out) noexcept {
  if (!att) return WH_E_INVALID;
  if (int e = att->check_io()) return e;
  uint32_t size;
  if (int e = check_size(out, WH_INFO_SIZE_1_0, size)) return e;
  out->size = WH_INFO_SIZE_1_0;
  out->listener_flags = att->listener_flags;
  out->conn_input_high = static_cast<uint32_t>(MemoryTransport::kInputHigh);
  out->conn_input_low = static_cast<uint32_t>(MemoryTransport::kInputLow);
  out->conn_output_max = static_cast<uint32_t>(MemoryTransport::kOutputChunk);
  out->tcp_read_max = kTcpReadMax;
  out->iov_max = kIovMax;
  out->write_timeout_ms = att->write_timeout_ms;
  return WH_OK;
}

// ------------------------------------------------------------------ executor
int host_post(wh_att* att, void (*fn)(void* arg, int run) noexcept, void* arg) noexcept {
  if (!att) return WH_E_INVALID;
  if (att->forked()) return WH_E_STOPPED;
  std::lock_guard lk(att->mu);
  if (att->closed || att->life != wh_att::Life::live || att->io->stopped()) return WH_E_STOPPED;
  if (!fn) return WH_E_INVALID;
  try {
    att->queue.push_back({fn, arg});
  } catch (const std::bad_alloc&) {
    return WH_E_NOMEM;
  }
  if (att->scheduled) return WH_OK;
  try {
    // Refused: the engine is stopping, and the task is dropped with the others when it has.
    if (att->io->try_submit([self = att->shared_from_this()]() mutable { std::exchange(self, {})->serve(); })) att->scheduled = true;
  } catch (const std::bad_alloc&) {
    att->queue.pop_back();
    return WH_E_NOMEM;
  }
  return WH_OK;
}

uint64_t host_now_ns() noexcept { return to_ns(Clock::now()); }

int host_timer_set(wh_att* att, uint64_t id, uint64_t deadline_ns) noexcept {
  if (!att) return WH_E_INVALID;
  if (int e = att->check_io()) return e;
  if (!att->plugin.on_timer) return WH_E_INVALID;
  return att->timer_set(id, deadline_ns);
}

int host_timer_cancel(wh_att* att, uint64_t id) noexcept {
  if (!att) return WH_E_INVALID;
  if (int e = att->check_io()) return e;
  return att->timer_cancel(id);
}

// ---------------------------------------------------------------- TCP client
int host_tcp_connect(wh_att* att, const wh_tcp_connect* args, wh_sock* out) noexcept {
  if (!att) return WH_E_INVALID;
  if (int e = att->check_io()) return e;
  if (!out) return WH_E_INVALID;
  if (int e = check_args(args, WH_TCP_CONNECT_SIZE_1_0)) return e;
  if (args->zero[0] || args->zero[1] || args->zero[2]) return WH_E_UNSUPPORTED;
  if (!args->timeout_ms || !args->host.data || !args->host.size) return WH_E_INVALID;
  const auto& p = att->plugin;
  if (!p.on_tcp_connected || !p.on_tcp_read || !p.on_tcp_written || !p.on_tcp_closed) return WH_E_INVALID;
  return WH_E_UNSUPPORTED;  // the TCP client is not part of this build yet
}

int host_tcp_writev(wh_att* att, wh_sock, const wh_iovec* iov, size_t count) noexcept {
  if (!att) return WH_E_INVALID;
  if (int e = att->check_io()) return e;
  if (!iov || !count || count > kIovMax) return WH_E_INVALID;
  return WH_E_STALE;
}

int host_tcp_pause_read(wh_att* att, wh_sock, int paused) noexcept {
  if (!att) return WH_E_INVALID;
  if (int e = att->check_io()) return e;
  if (paused != 0 && paused != 1) return WH_E_UNSUPPORTED;
  return WH_E_STALE;
}

int host_tcp_close(wh_att* att, wh_sock) noexcept {
  if (!att) return WH_E_INVALID;
  if (int e = att->check_io()) return e;
  return WH_E_STALE;
}

// -------------------------------------------------------------------- crypto
// A wh_cipher is the library's context, and nothing else.
int host_cipher_new(const wh_cipher_spec* spec, wh_cipher** out) noexcept {
  if (!out) return WH_E_INVALID;
  if (int e = check_args(spec, WH_CIPHER_SPEC_SIZE_1_0)) return e;
  if (spec->cipher != WH_CIPHER_AES_256_CBC || spec->encrypt > 1) return WH_E_UNSUPPORTED;
  if (!spec->key || spec->key_size != 32 || !spec->iv || spec->iv_size != 16) return WH_E_INVALID;
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (!ctx) return WH_E_NOMEM;
  // The library refuses the cipher (a build or a mode of it that has none): this host does not have it.
  if (EVP_CipherInit_ex(ctx, EVP_aes_256_cbc(), nullptr, spec->key, spec->iv, spec->encrypt) != 1 ||
      EVP_CIPHER_CTX_set_padding(ctx, 0) != 1) {
    EVP_CIPHER_CTX_free(ctx);
    return WH_E_UNSUPPORTED;
  }
  *out = reinterpret_cast<wh_cipher*>(ctx);
  return WH_OK;
}

int host_cipher_update(wh_cipher* cipher, uint8_t* data, size_t size) noexcept {
  if (!cipher || size % 16 || (size && !data)) return WH_E_INVALID;
  auto* ctx = reinterpret_cast<EVP_CIPHER_CTX*>(cipher);
  constexpr size_t kStep = size_t{1} << 30;  // the library counts in int
  while (size) {
    const size_t n = std::min(size, kStep);
    int written = 0;
    if (EVP_CipherUpdate(ctx, data, &written, data, static_cast<int>(n)) != 1 || static_cast<size_t>(written) != n)
      return WH_E_INVALID;
    data += n;
    size -= n;
  }
  return WH_OK;
}

void host_cipher_free(wh_cipher* cipher) noexcept {
  EVP_CIPHER_CTX_free(reinterpret_cast<EVP_CIPHER_CTX*>(cipher));  // wipes the key; null is allowed
}

int host_sha256(const uint8_t* data, size_t size, uint8_t out[32]) noexcept {
  if (!out || (size && !data)) return WH_E_INVALID;
  const uint8_t none = 0;
  SHA256(size ? data : &none, size, out);
  return WH_OK;
}

int host_random_bytes(uint8_t* out, size_t size) noexcept {
  if (size && !out) return WH_E_INVALID;
  return !size || RAND_bytes(out, size) == 1 ? WH_OK : WH_E_IO;
}

// ---------------------------------------------------------------- byte entry
int host_conn_open(wh_att* att, const wh_conn_open* args, wh_conn* out) noexcept {
  if (!att) return WH_E_INVALID;
  if (int e = att->check_io()) return e;
  if (!out) return WH_E_INVALID;
  if (int e = check_args(args, WH_CONN_OPEN_SIZE_1_0)) return e;
  if (args->flags || args->zero || args->remote.zero) return WH_E_UNSUPPORTED;
  if (args->remote.family != WH_IPV4 && args->remote.family != WH_IPV6) return WH_E_INVALID;
  const auto& p = att->plugin;
  if (!p.on_conn_output || !p.on_conn_input_wanted || !p.on_conn_closed) return WH_E_INVALID;
  return WH_E_UNSUPPORTED;  // the byte entry is not part of this build yet
}

int host_conn_feed(wh_att* att, wh_conn, const uint8_t* data, size_t size) noexcept {
  if (!att) return WH_E_INVALID;
  if (int e = att->check_io()) return e;
  if (size && !data) return WH_E_INVALID;
  return WH_E_STALE;
}

int host_conn_pause_output(wh_att* att, wh_conn, int paused) noexcept {
  if (!att) return WH_E_INVALID;
  if (int e = att->check_io()) return e;
  if (paused != 0 && paused != 1) return WH_E_UNSUPPORTED;
  return WH_E_STALE;
}

int host_conn_close(wh_att* att, wh_conn) noexcept {
  if (!att) return WH_E_INVALID;
  if (int e = att->check_io()) return e;
  return WH_E_STALE;
}

constexpr wh_connector_host kHost = {
    WH_CONNECTOR_HOST_SIZE_1_0,
    WH_CONNECTOR_MAJOR,
    WH_CONNECTOR_MINOR,
    0,
    0,
    host_attach,
    host_detach,
    host_release,
    host_info,
    host_post,
    host_now_ns,
    host_timer_set,
    host_timer_cancel,
    host_tcp_connect,
    host_tcp_writev,
    host_tcp_pause_read,
    host_tcp_close,
    host_cipher_new,
    host_cipher_update,
    host_cipher_free,
    host_sha256,
    host_random_bytes,
    host_conn_open,
    host_conn_feed,
    host_conn_pause_output,
    host_conn_close,
};

}  // namespace

const wh_connector_host* host() noexcept { return &kHost; }

std::unique_ptr<Listener> make_listener(const std::shared_ptr<ServerCore>& core, uint32_t id) {
  auto l = std::make_unique<Listener>();
  l->ref = {WH_CONNECTOR_REF_SIZE_1_0, 0, &kHost, l.get()};
  l->magic = kMagic;
  l->core = core;
  l->id = id;
  return l;
}

long live_attachments() noexcept { return g_live.load(std::memory_order_relaxed); }

int minor_of(const wh_att* att) noexcept { return att->minor; }

}  // namespace wh::connector
#endif  // WH_CONNECTOR_HOST
