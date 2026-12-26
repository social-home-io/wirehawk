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
//
// Handles. A socket (Sock) and a connection (Conn) are objects of their own,
// which the completions of their transport hold: a completion that arrives for
// a handle that has ended finds it marked so (`ended`) and does nothing. The
// plugin's numbers lead to them through two maps, one number space for both.
//
// The byte entry rests on MemoryTransport, which forbids its application to
// call it from inside the connection's own callbacks (it may only do so from
// inside output()), and on section 6, which forbids one on_conn_* function
// inside another. Both are kept by one rule: while an on_conn_* function runs
// (`conn_depth`), what the plugin asks of any connection is noted and done by
// the loop (serve(), do_work()); outside of one it is done at once.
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
#include "client/connect.hpp"
#include "net/memory_transport.hpp"
#include "net/transport.hpp"
#include "server/client_limit.hpp"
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
std::atomic<long> g_slot_misses{0};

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

// What tcp_connect() takes for a name or an IP literal: of the length a name can have, and without
// a 0, at which the lookup would stop reading and connect to what stands before it.
bool valid_host(const wh_span& host) noexcept {
  return host.data && host.size >= 1 && host.size <= 253 && !std::memchr(host.data, 0, host.size);
}

// The memory of the one task that brings the loop to an attachment (wh_att::kick): the attachment's
// own, so that asking for it never fails. Whoever was promised an end (detach() answered WH_OK, the
// listener closes) gets it also when no memory is left. Kept apart from the attachment, which may
// be gone before a loop that was stopped lets go of the task.
//
// A socket has one such slot for its read and one for its write, for the same reason and one more:
// asio completes a read or write that needs no waiting from inside the call that begins it, and an
// allocation that fails there leaves its operation destroyed twice. With the slot, and with an
// executor of the loop's own type for that case (bound(): asio allocates for the type-erased one),
// nothing is allocated in that place.
//
// `watched`: the slot is meant to serve every request (a socket's: one read and one write at a time,
// each of a size that the build fixes). One that it does not serve is counted, for the tests: the
// heap serves it, and the protection is gone without anything else to show it.
struct Slot {
  explicit Slot(unsigned char* room, size_t size, bool watched) noexcept : room(room), size(size), watched(watched) {}
  unsigned char* const room;
  const size_t size;
  const bool watched;
  std::atomic<bool> taken{false};
};
template <size_t N>
struct SlotOf final : Slot {
  explicit SlotOf(bool watched = false) noexcept : Slot(bytes, N, watched) {}
  alignas(std::max_align_t) unsigned char bytes[N];
};
using Wake = SlotOf<256>;
template <class T>
struct SlotAllocator {
  using value_type = T;
  std::shared_ptr<Slot> slot;
  explicit SlotAllocator(std::shared_ptr<Slot> s) noexcept : slot(std::move(s)) {}
  // Copies only: asio asks a handler it has moved from for its allocator.
  SlotAllocator(const SlotAllocator& other) noexcept : slot(other.slot) {}
  SlotAllocator& operator=(const SlotAllocator& other) noexcept {
    slot = other.slot;
    return *this;
  }
  template <class U>
  SlotAllocator(const SlotAllocator<U>& other) noexcept : slot(other.slot) {}  // NOLINT: a converting copy, as an allocator has
  T* allocate(size_t n) {
    if (n * sizeof(T) <= slot->size && alignof(T) <= alignof(std::max_align_t) &&
        !slot->taken.exchange(true, std::memory_order_acq_rel))
      return reinterpret_cast<T*>(slot->room);
    if (slot->watched) g_slot_misses.fetch_add(1, std::memory_order_relaxed);
    return std::allocator<T>().allocate(n);  // a second one at once, or one that is larger than the slot
  }
  void deallocate(T* p, size_t n) noexcept {
    if (static_cast<void*>(p) == slot->room)
      slot->taken.store(false, std::memory_order_release);
    else
      std::allocator<T>().deallocate(p, n);
  }
  template <class U>
  bool operator==(const SlotAllocator<U>& other) const noexcept {
    return slot == other.slot;
  }
};
// The pieces of a write as asio takes them: two pointers, so that a copy of it allocates nothing.
struct Pieces {
  using value_type = asio::const_buffer;
  using const_iterator = const asio::const_buffer*;
  const_iterator first = nullptr, last = nullptr;
  const_iterator begin() const noexcept { return first; }
  const_iterator end() const noexcept { return last; }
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
  std::weak_ptr<wh::ServerCore> core;  // for conn_open()
  uint32_t listener_id = 0;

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

  // A socket of tcp_connect(). `ended`: the handle has (tcp_close(), on_tcp_closed(), a failed
  // connect, the end of the attachment); whatever still completes for it is ignored.
  struct Sock {
    std::weak_ptr<wh_att> att;
    uint64_t id = 0, user = 0;
    bool open = false;        // on_tcp_connected(WH_OK) was called, or is being
    bool ended = false;
    bool reading = false;     // a read is in flight
    bool delivering = false;  // inside on_tcp_read(): the buffer is the plugin's
    bool paused = false;
    bool writing = false;     // on_tcp_written() is owed
    bool failed = false;      // the transport is closed; on_tcp_closed() follows
    bool listed = false;      // in `work`
    int pending_error = 0;    // seen while paused (WH_E_EOF), or no memory to read on (WH_E_IO)
    size_t held = 0;          // bytes in `buf` that were read while paused
    std::weak_ptr<wh::ConnectAttempt> attempt;
    std::shared_ptr<wh::Transport> t;
    std::unique_ptr<uint8_t[]> buf;
    std::vector<asio::const_buffer> wbufs;
    conn::SlotOf<512> read_slot{true};
    conn::SlotOf<2048> write_slot{true};
  };
  // The handler of a read or write of `s`: its memory is the slot, which is part of the socket and
  // lives as long, and one that is complete at once comes from the loop like every other.
  template <class F>
  auto bound(const std::shared_ptr<Sock>& s, conn::Slot& slot, F&& f) {
    return asio::bind_allocator(
        conn::SlotAllocator<char>(std::shared_ptr<conn::Slot>(s, &slot)),
        asio::bind_immediate_executor(asio::require(io->context().get_executor(), asio::execution::blocking.never),
                                      std::forward<F>(f)));
  }
  // A connection of conn_open(). `ended`: conn_close() was called and done, or the attachment ended.
  struct Conn {
    std::weak_ptr<wh_att> att;
    uint64_t id = 0, user = 0;
    std::shared_ptr<wh::MemoryTransport> t;
    // Its places in the server's limits, held until conn_close() or the end of the attachment: a
    // connection that the server has closed counts while the plugin passes its output on (section 7).
    wh::CountedSlots counted;
    bool ended = false;
    bool server_closed = false;  // on_conn_closed() was called
    bool listed = false;         // in `work`
    // What the loop still has to do for it (do_work):
    bool resume = false;  // conn_pause_output(0)
    bool lose = false;    // conn_close(): the handle has ended for the plugin
    bool broken = false;  // no memory for its input: on_conn_closed(reset = 1)
    std::string pending;  // conn_feed()
  };
  // The server's end of a connection in memory. It does not keep the Conn, which keeps the transport.
  struct Peer final : wh::MemoryTransport::Peer {
    std::weak_ptr<Conn> conn;
    explicit Peer(std::weak_ptr<Conn> c) noexcept : conn(std::move(c)) {}
    void output(std::string_view data) override {
      if (auto c = conn.lock())
        if (auto a = c->att.lock()) a->conn_output(*c, data);
    }
    void input_wanted(bool wanted) override {
      if (auto c = conn.lock())
        if (auto a = c->att.lock()) a->conn_input_wanted(*c, wanted);
    }
    void closed(bool reset) override {
      if (auto c = conn.lock())
        if (auto a = c->att.lock()) a->conn_closed(*c, reset);
    }
    void abandoned() override {}  // the loop stopped: engine_stopped() ends the attachment
  };
  uint64_t next_handle = 0;  // section 4: never 0, never twice
  std::unordered_map<uint64_t, std::shared_ptr<Sock>> socks;
  std::unordered_map<uint64_t, std::shared_ptr<Conn>> conns, buried;
  size_t open_conns = 0;  // those the plugin has not closed: the drain waits for them
  int conn_depth = 0;     // on_conn_* functions on the stack (0 or 1)
  // Handles the loop has something to do for, and the same while do_work() goes through them.
  // `work_all`: the list could not grow, every handle is looked at.
  std::vector<uint64_t> work, working;
  bool work_all = false;

  bool forked() const noexcept { return fork_generation != Engine::fork_generation(); }
  bool on_thread() const noexcept { return std::this_thread::get_id() == thread.load(std::memory_order_relaxed); }

  // For a function of the I/O thread: WH_OK there, otherwise why not (section 4: stopped before thread).
  int check_io() noexcept {
    if (forked()) return WH_E_STOPPED;
    if (on_thread()) return stopped.load(std::memory_order_relaxed) || io->stopped() ? WH_E_STOPPED : WH_OK;
    std::lock_guard lk(mu);
    return closed || life != Life::live || io->stopped() ? WH_E_STOPPED : WH_E_THREAD;
  }

  // With mu held, live: serve() runs soon. The task's memory is the attachment's own (Wake): one
  // task at a time is in the loop's queue (`scheduled`), and its room is free again before it runs.
  // Only start() clears `scheduled` while a task may still be in the queue; the next one then takes
  // memory like any other and may not get it, which loses nothing: the one in the queue reaches
  // serve(). A loop that was stopped never runs it: engine_stopped() ends the attachment then.
  void kick() noexcept {
    if (scheduled) return;
    try {
      asio::post(io->context(), asio::bind_allocator(conn::SlotAllocator<char>(wake), [weak = weak_from_this()] {
                   if (auto self = weak.lock()) self->serve();
                 }));
      scheduled = true;
    } catch (const std::bad_alloc&) {  // not with the room free; otherwise a task is in the queue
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
    if (reason.load(std::memory_order_acquire)) {
      if (!conn_depth) return end_on_loop();
      // Inside a callback of a connection's transport: the end loses the connections, which is
      // not done from in there. The loop comes to it.
      std::lock_guard lk(mu);
      return kick();
    }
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
      if (reason.load(std::memory_order_acquire)) return end_on_loop();
    }
    do_work();
    if (ended.load(std::memory_order_relaxed)) return;
    if (reason.load(std::memory_order_acquire)) return end_on_loop();
    // Section 8: on_drain() was called and no work of the listener is open (any more). With
    // connections open the attachment waits for conn_close(), until the deadline forces the end.
    if (draining && !open_conns) {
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
    // Sockets are closed now, before on_end() is called (section 8). Also on the thread that stopped
    // the engine: the I/O thread is joined, and a read that waits in the loop it left holds the
    // socket for as long as the engine exists, which the peer must not have to wait for.
    for (auto& [id, s] : socks) {
      s->ended = true;
      sock_close(*s);
    }
    socks.clear();
    // Connections are lost as by conn_close(), which is not done from inside a callback of
    // their transport, where this may be: finish() does it (bury), never from in there.
    for (auto& [id, c] : conns) {
      c->ended = true;
      c->counted = {};
    }
    buried.swap(conns);
    open_conns = 0;
    work.clear();
    work_all = false;
  }

  void bury() noexcept {
    const bool loop = on_thread() && !io->stopped();
    for (auto& [id, c] : buried)
      if (loop && c->t) conn_gone(*c);  // a stopped loop has abandoned them itself
    buried.clear();
  }

  // The second step. The caller holds a reference to this object.
  void finish() noexcept {
    if (ended.exchange(true, std::memory_order_acq_rel)) return;
    stop_handles();
    bury();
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

  // ---- what the loop does for a handle later
  // `listed` is the handle's. Without memory for the list every handle is looked at instead.
  void wants_loop(uint64_t id, bool& listed) noexcept {
    if (!listed) {
      listed = true;
      try {
        work.push_back(id);
      } catch (const std::bad_alloc&) {
        work_all = true;
      }
    }
    std::lock_guard lk(mu);
    kick();
  }

  void do_work() noexcept {
    if (work.empty() && !work_all) return;
    working.swap(work);
    const bool all = std::exchange(work_all, false);
    for (size_t i = 0; i < working.size() && !stopped.load(std::memory_order_relaxed); ++i) work_for(working[i]);
    working.clear();
    // One at a time, from the start each time: what is called may open and close handles.
    while (all && !stopped.load(std::memory_order_relaxed)) {
      uint64_t id = 0;
      for (auto& [key, s] : socks)
        if (s->listed) id = key;
      for (auto& [key, c] : conns)
        if (c->listed) id = key;
      if (!id) break;
      work_for(id);
    }
  }

  void work_for(uint64_t id) noexcept {
    if (auto it = socks.find(id); it != socks.end()) return sock_work(it->second);
    if (auto it = conns.find(id); it != conns.end()) return conn_work(it->second);
  }

  // ---- TCP client. The completions hold the Sock and find the attachment through it.
  int tcp_connect(const wh_tcp_connect* args, wh_sock* out) noexcept {
    std::shared_ptr<Sock> s;
    try {
      s = std::make_shared<Sock>();
      s->att = weak_from_this();
      s->id = next_handle + 1;
      s->user = args->user;
      s->buf.reset(new uint8_t[conn::kTcpReadMax]);
      s->wbufs.reserve(conn::kIovMax);
      wh::ConnectSpec spec;
      spec.origin.scheme = "http";  // plain TCP: no proxy, no TLS
      spec.origin.host.assign(args->host.data, args->host.size);
      spec.origin.port = args->port;
      spec.timeout = args->timeout_ms / 1000.0;
      socks.emplace(s->id, s);
      // The callback comes from a later task, never from inside this call.
      s->attempt = wh::connect_transport(*io, std::move(spec),
                                         [s](std::shared_ptr<wh::Transport> t, std::shared_ptr<const wh::TlsInfo>, wh::Error e) {
                                           if (auto a = s->att.lock())
                                             a->sock_connected(s, std::move(t), e);
                                           else if (t)
                                             t->close();
                                         });
    } catch (const std::bad_alloc&) {
      if (s) {
        s->ended = true;
        socks.erase(s->id);
      }
      return WH_E_NOMEM;
    }
    ++next_handle;
    *out = s->id;
    return WH_OK;
  }

  void sock_connected(const std::shared_ptr<Sock>& s, std::shared_ptr<wh::Transport> t, const wh::Error& e) noexcept {
    if (s->ended || stopped.load(std::memory_order_relaxed)) {
      if (t) t->close();
      return;
    }
    const uint64_t id = s->id, user = s->user;
    if (e || !t) {
      int error = WH_E_CONNECT, detail = e.os_errno;
      if (e.kind == wh::ErrorKind::timeout) {
        error = WH_E_TIMEOUT;
        detail = 0;
      } else if (e.detail == wh::ErrorDetail::resolve) {
        error = WH_E_RESOLVE;
        detail = 0;
      }
      s->ended = true;
      socks.erase(id);
      return call([&] { plugin.on_tcp_connected(ctx, id, user, error, detail); });
    }
    s->t = std::move(t);
    s->open = true;
    call([&] { plugin.on_tcp_connected(ctx, id, user, WH_OK, 0); });
    if (s->ended || s->paused || s->reading) return;
    sock_read(s);
  }

  // Without memory to read on, the socket fails (from the loop, as every on_tcp_closed()).
  void sock_read(const std::shared_ptr<Sock>& s) noexcept {
    s->reading = true;
    try {
      s->t->socket().async_read_some(asio::buffer(s->buf.get(), conn::kTcpReadMax),
                                     bound(s, s->read_slot, [s](const asio::error_code& ec, size_t n) {
                                       if (auto a = s->att.lock()) a->sock_read_done(s, ec, n);
                                     }));
    } catch (const std::bad_alloc&) {
      s->reading = false;
      s->pending_error = WH_E_IO;
      wants_loop(s->id, s->listed);
    }
  }

  void sock_read_done(const std::shared_ptr<Sock>& s, const asio::error_code& ec, size_t n) noexcept {
    if (s->ended || stopped.load(std::memory_order_relaxed)) return;
    s->reading = false;
    if (ec) {
      const bool eof = ec == asio::error::eof;
      // While paused the plugin hears of the peer's close after paused 0 (and after the bytes
      // before it, of which there are none here). A failure may come at any time.
      if (eof && s->paused) {
        s->pending_error = WH_E_EOF;
        return;
      }
      return sock_fail(s, eof ? WH_E_EOF : WH_E_IO, eof ? 0 : ec.value());
    }
    if (s->paused) {  // paused while this read was in flight: held until paused 0
      s->held = n;
      return;
    }
    sock_deliver(s, n);
  }

  void sock_deliver(const std::shared_ptr<Sock>& s, size_t n) noexcept {
    s->delivering = true;
    call([&] { plugin.on_tcp_read(ctx, s->id, s->user, s->buf.get(), n); });
    s->delivering = false;
    if (s->ended || s->paused || io->stopped()) return;
    if (s->pending_error) return sock_fail(s, s->pending_error, 0);
    sock_read(s);
  }

  void sock_written(const std::shared_ptr<Sock>& s, const asio::error_code& ec) noexcept {
    if (s->ended || !s->writing || stopped.load(std::memory_order_relaxed)) return;
    if (ec) return sock_fail(s, WH_E_IO, ec.value());
    s->writing = false;
    call([&] { plugin.on_tcp_written(ctx, s->id, s->user, WH_OK); });
  }

  // The socket failed or the peer closed it. A write in flight hears of it first, and so does
  // every write the plugin begins in answer to that; then on_tcp_closed(), unless the plugin
  // closed the socket in between or the attachment ended.
  void sock_fail(const std::shared_ptr<Sock>& s, int error, int detail) noexcept {
    s->failed = true;
    s->t->close();
    while (s->writing) {
      s->writing = false;
      call([&] { plugin.on_tcp_written(ctx, s->id, s->user, WH_E_IO); });
      if (s->ended || io->stopped()) return;
    }
    s->ended = true;
    socks.erase(s->id);
    call([&] { plugin.on_tcp_closed(ctx, s->id, s->user, error, detail); });
  }

  // From the loop: what tcp_pause_read(0) left to do, or a read that could not be begun.
  void sock_work(std::shared_ptr<Sock> s) noexcept {
    s->listed = false;
    if (s->ended || s->failed) return;
    if (s->pending_error == WH_E_IO) return sock_fail(s, WH_E_IO, ENOMEM);
    if (s->paused) return;  // paused again since: still held
    if (s->held) return sock_deliver(s, std::exchange(s->held, 0));
    if (s->pending_error) return sock_fail(s, s->pending_error, 0);
    if (!s->reading && !s->delivering) sock_read(s);
  }

  int tcp_writev(wh_sock sock, const wh_iovec* iov, size_t count) noexcept {
    auto it = socks.find(sock);
    if (it == socks.end()) return WH_E_STALE;
    const std::shared_ptr<Sock>& s = it->second;
    if (!s->open || s->writing) return WH_E_STATE;
    if (s->failed) {  // from inside on_tcp_written(WH_E_IO): this one fails as that one did
      s->writing = true;
      return WH_OK;
    }
    s->wbufs.clear();  // room for iov_max: no allocation
    for (size_t i = 0; i < count; ++i)
      if (iov[i].size) s->wbufs.emplace_back(iov[i].data, iov[i].size);
    try {
      asio::async_write(s->t->socket(), conn::Pieces{s->wbufs.data(), s->wbufs.data() + s->wbufs.size()},
                        bound(s, s->write_slot, [s = s](const asio::error_code& ec, size_t) {
                          if (auto a = s->att.lock()) a->sock_written(s, ec);
                        }));
    } catch (const std::bad_alloc&) {
      return WH_E_NOMEM;  // nothing was written
    }
    s->writing = true;
    return WH_OK;
  }

  int tcp_pause_read(wh_sock sock, bool paused) noexcept {
    auto it = socks.find(sock);
    if (it == socks.end()) return WH_E_STALE;
    const std::shared_ptr<Sock> s = it->second;
    if (!s->open) return WH_E_STATE;
    if (s->paused == paused) return WH_OK;
    s->paused = paused;
    if (paused || s->failed) return WH_OK;
    // What waits is the plugin's from the loop: no on_tcp_* function is called from in here.
    if (s->held || s->pending_error)
      wants_loop(s->id, s->listed);
    else if (!s->reading && !s->delivering)
      sock_read(s);
    return WH_OK;
  }

  int tcp_close(wh_sock sock) noexcept {
    auto it = socks.find(sock);
    if (it == socks.end()) return WH_E_STALE;
    const std::shared_ptr<Sock> s = std::move(it->second);
    socks.erase(it);
    s->ended = true;
    sock_close(*s);  // what the kernel has taken is still sent
    return WH_OK;
  }

  // The handle has ended: the attempt to connect is given up, the socket closed. Never fails. An
  // attempt is over once cancel() has closed what it had; what it does after that is to tell its
  // callback from a later task, for which there may be no memory, and which the handle that has
  // ended would not listen to.
  void sock_close(Sock& s) noexcept {
    if (auto attempt = s.attempt.lock()) {
      try {
        attempt->cancel();
      } catch (const std::exception&) {
      }
    }
    if (s.t) s.t->close();
  }

  // ---- byte entry
  int conn_open(const wh_conn_open* args, wh_conn* out) noexcept {
    if (draining) return WH_E_LISTENER_CLOSED;
    auto server = core.lock();
    if (!server) return WH_E_LISTENER_CLOSED;
    // Section 9. An IPv4-mapped address is the IPv4 address, to the checks and to the server.
    asio::ip::address address;
    if (args->remote.family == WH_IPV4) {
      asio::ip::address_v4::bytes_type bytes;
      std::memcpy(bytes.data(), args->remote.bytes, bytes.size());
      address = asio::ip::address_v4(bytes);
    } else {
      asio::ip::address_v6::bytes_type bytes;
      std::memcpy(bytes.data(), args->remote.bytes, bytes.size());
      address = wh::unmapped(asio::ip::address_v6(bytes));
    }
    // No address of a client, or one that the server trusts by its address alone (a proxy
    // whose headers it believes, a client its limits do not count): a plugin must not be able
    // to give a connection such an address by declaring it. Loopback is refused whatever the
    // configuration says: what decides by the address above the server (a ban list, the rules of
    // an application) takes the machine itself for trusted, and no client of a tunnel is that.
    if (address.is_unspecified() || address.is_loopback() || (server->clients && server->clients->exempt(address)))
      return WH_E_ADDRESS;
    const uint64_t id = next_handle + 1;
    std::shared_ptr<Conn> c;
    wh::Adopted adopted;
    try {
      c = std::make_shared<Conn>();
      c->att = weak_from_this();
      c->id = id;
      c->user = args->user;
      conns.emplace(id, c);
      adopted = server->adopt_memory(listener_id, wh::tcp::endpoint(address, args->remote.port),
                                     std::make_unique<Peer>(c), io, c->t, &c->counted);
    } catch (const std::exception&) {  // out of memory, also for the TLS state of the connection
      conns.erase(id);
      return WH_E_NOMEM;
    }
    if (adopted != wh::Adopted::taken) {
      conns.erase(id);
      switch (adopted) {
        case wh::Adopted::address:
          return WH_E_ADDRESS;
        case wh::Adopted::client_limit:
        case wh::Adopted::connection_limit:
          return WH_E_LIMIT;
        case wh::Adopted::loop_stopped:
          return WH_E_STOPPED;
        default:  // the listener is gone or closing, or the server stopped
          return WH_E_LISTENER_CLOSED;
      }
    }
    ++next_handle;
    ++open_conns;
    *out = id;
    return WH_OK;
  }

  // An on_conn_* function, for a connection whose handle the plugin still has.
  template <class F>
  void conn_call(Conn& c, F&& f) noexcept {
    if (c.ended || c.lose || stopped.load(std::memory_order_relaxed)) return;
    ++conn_depth;
    call(std::forward<F>(f));
    --conn_depth;
  }
  void conn_output(Conn& c, std::string_view data) noexcept {
    if (c.server_closed) return;
    conn_call(c, [&] { plugin.on_conn_output(ctx, c.id, c.user, reinterpret_cast<const uint8_t*>(data.data()), data.size()); });
  }
  void conn_input_wanted(Conn& c, bool wanted) noexcept {
    if (c.server_closed) return;
    conn_call(c, [&] { plugin.on_conn_input_wanted(ctx, c.id, c.user, wanted ? 1 : 0); });
  }
  void conn_closed(Conn& c, bool reset) noexcept {
    if (c.server_closed) return;
    c.server_closed = true;
    c.pending.clear();
    conn_call(c, [&] { plugin.on_conn_closed(ctx, c.id, c.user, reset ? 1 : 0); });
  }

  // Outside of every on_conn_* function. The server may answer inside (on_conn_output()).
  void conn_feed_now(const std::shared_ptr<Conn>& c, std::string_view data) noexcept {
    try {
      c->t->feed(data);
    } catch (const std::exception&) {  // no memory for it: the stream has a hole, the connection is over
      conn_break(c);
    }
  }

  // Something had no memory in the middle of this connection's work, and bytes of the client may be
  // missing from what the server reads: the loop tells the server that the client is gone, and the
  // plugin of a reset. (A server whose own step failed has given the connection up by then.)
  void conn_break(const std::shared_ptr<Conn>& c) noexcept {
    if (c->server_closed || c->ended) return;
    c->broken = true;
    wants_loop(c->id, c->listed);
  }

  // The server's side hears that the client is gone: it still reads what was fed, and sends nothing
  // more. Never fails, and not after the server's own close. Without memory for that the connection
  // ends hard: what the server has pending is called with an error either way. abort() itself has
  // nothing left that could fail: what waits is posted, or else dropped, and a handshake that waited
  // was completed by lost().
  void conn_gone(Conn& c) noexcept {
    try {
      c.t->lost();  // also keeps the transport from telling the plugin of the close that follows
      return;
    } catch (const std::exception&) {
    }
    c.t->abort();
  }

  // The client is gone, and what was fed and is not read is dropped now. Never fails:
  // without memory to tell the server in its own time, the connection ends hard.
  void conn_reset(Conn& c) noexcept {
    try {
      c.t->peer_reset();
      return;
    } catch (const std::exception&) {
    }
    c.t->abort();  // as in conn_gone()
  }

  int conn_feed(wh_conn conn, const uint8_t* data, size_t size) noexcept {
    auto it = conns.find(conn);
    if (it == conns.end() || it->second->lose) return WH_E_STALE;
    const std::shared_ptr<Conn> c = it->second;
    if (c->server_closed || c->broken || !size) return WH_OK;
    if (!conn_depth && c->pending.empty()) {
      conn_feed_now(c, {reinterpret_cast<const char*>(data), size});
      return WH_OK;
    }
    // Inside an on_conn_* function, or behind bytes that wait from one: kept for the loop.
    try {
      c->pending.append(reinterpret_cast<const char*>(data), size);
    } catch (const std::exception&) {
      c->pending.clear();
      c->broken = true;
    }
    wants_loop(c->id, c->listed);
    return WH_OK;
  }

  int conn_pause_output(wh_conn conn, bool paused) noexcept {
    auto it = conns.find(conn);
    if (it == conns.end() || it->second->lose) return WH_E_STALE;
    const std::shared_ptr<Conn> c = it->second;
    if (c->server_closed || c->broken) return WH_OK;
    c->resume = false;
    if (paused) {
      c->t->pause_output(true);  // takes note, and calls nothing
    } else if (conn_depth) {
      c->resume = true;
      wants_loop(c->id, c->listed);
    } else {
      conn_resume(c);  // what waited may come from inside
    }
    return WH_OK;
  }

  void conn_resume(const std::shared_ptr<Conn>& c) noexcept {
    try {
      c->t->pause_output(false);
    } catch (const std::exception&) {  // no memory in what the server did with the room
      conn_break(c);
    }
  }

  int conn_close(wh_conn conn, bool reset) noexcept {
    auto it = conns.find(conn);
    if (it == conns.end() || it->second->lose) return WH_E_STALE;
    const std::shared_ptr<Conn> c = it->second;
    --open_conns;
    c->counted = {};
    if (reset && !c->server_closed) {
      // Nothing that waits is read any more, and its memory is free when this returns, also
      // inside an on_conn_* function. The transport only takes note here; what it completes for
      // the server runs in tasks of the loop. The rest is what reset 0 does.
      std::string().swap(c->pending);
      if (!io->stopped()) conn_reset(*c);
    }
    if (conn_depth || !c->pending.empty()) {
      // The handle has ended for the plugin; the loop feeds what waits and loses the connection.
      c->lose = true;
      wants_loop(c->id, c->listed);
    } else {
      conn_lose(c);
    }
    if (draining && !open_conns) {  // the last one: the drain is through
      std::lock_guard lk(mu);
      kick();
    }
    return WH_OK;
  }

  // The client is gone: the server reads what was fed (after conn_reset(): nothing) and sends nothing
  // more. Not after its own close.
  void conn_lose(const std::shared_ptr<Conn>& c) noexcept {
    c->ended = true;
    conns.erase(c->id);
    if (!io->stopped()) conn_gone(*c);
  }

  void conn_work(std::shared_ptr<Conn> c) noexcept {
    c->listed = false;
    if (c->ended) return;
    if (!c->pending.empty() && !c->server_closed && !c->broken) {
      std::string data;
      data.swap(c->pending);
      conn_feed_now(c, data);
      if (c->ended || stopped.load(std::memory_order_relaxed)) return;
    }
    if (c->broken && !c->server_closed) {
      conn_gone(*c);
      c->server_closed = true;
      c->pending.clear();
      conn_call(*c, [&] { plugin.on_conn_closed(ctx, c->id, c->user, 1); });
      if (c->ended || stopped.load(std::memory_order_relaxed)) return;
    }
    if (c->lose) return conn_lose(c);
    if (std::exchange(c->resume, false) && !c->server_closed) conn_resume(c);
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
    a->core = core;
    a->listener_id = l->id;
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
  if (!args->timeout_ms || !args->port || !valid_host(args->host)) return WH_E_INVALID;
  const auto& p = att->plugin;
  if (!p.on_tcp_connected || !p.on_tcp_read || !p.on_tcp_written || !p.on_tcp_closed) return WH_E_INVALID;
  return att->tcp_connect(args, out);
}

int host_tcp_writev(wh_att* att, wh_sock sock, const wh_iovec* iov, size_t count) noexcept {
  if (!att) return WH_E_INVALID;
  if (int e = att->check_io()) return e;
  if (!iov || !count || count > kIovMax) return WH_E_INVALID;
  size_t bytes = 0;
  for (size_t i = 0; i < count; ++i) {
    if (iov[i].size && !iov[i].data) return WH_E_INVALID;
    bytes |= iov[i].size;
  }
  if (!bytes) return WH_E_INVALID;
  return att->tcp_writev(sock, iov, count);
}

int host_tcp_pause_read(wh_att* att, wh_sock sock, int paused) noexcept {
  if (!att) return WH_E_INVALID;
  if (int e = att->check_io()) return e;
  if (paused != 0 && paused != 1) return WH_E_UNSUPPORTED;
  return att->tcp_pause_read(sock, paused == 1);
}

int host_tcp_close(wh_att* att, wh_sock sock) noexcept {
  if (!att) return WH_E_INVALID;
  if (int e = att->check_io()) return e;
  return att->tcp_close(sock);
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
  if (args->remote.family == WH_IPV4)
    for (size_t i = 4; i < sizeof(args->remote.bytes); ++i)
      if (args->remote.bytes[i]) return WH_E_INVALID;  // "the others are 0"
  const auto& p = att->plugin;
  if (!p.on_conn_output || !p.on_conn_input_wanted || !p.on_conn_closed) return WH_E_INVALID;
  return att->conn_open(args, out);
}

int host_conn_feed(wh_att* att, wh_conn conn, const uint8_t* data, size_t size) noexcept {
  if (!att) return WH_E_INVALID;
  if (int e = att->check_io()) return e;
  if (size && !data) return WH_E_INVALID;
  return att->conn_feed(conn, data, size);
}

int host_conn_pause_output(wh_att* att, wh_conn conn, int paused) noexcept {
  if (!att) return WH_E_INVALID;
  if (int e = att->check_io()) return e;
  if (paused != 0 && paused != 1) return WH_E_UNSUPPORTED;
  return att->conn_pause_output(conn, paused == 1);
}

int host_conn_close(wh_att* att, wh_conn conn, int reset) noexcept {
  if (!att) return WH_E_INVALID;
  if (int e = att->check_io()) return e;
  return att->conn_close(conn, reset != 0);  // a value this version does not know still ends the handle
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

long slot_misses() noexcept { return g_slot_misses.load(std::memory_order_relaxed); }

int minor_of(const wh_att* att) noexcept { return att->minor; }

}  // namespace wh::connector
#endif  // WH_CONNECTOR_HOST
