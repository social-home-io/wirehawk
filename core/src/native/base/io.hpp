// wirehawk core: I/O threads and the completion queue that hands work back
// to the language runtime (Python) thread.
#pragma once

#include <asio.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <thread>
#include <unordered_map>
#include <vector>

#include "base/common.hpp"

namespace wh {

// An IPv4-mapped IPv6 address (what a dual-stack socket reports for an IPv4
// peer) as the IPv4 address it stands for; any other as it is. What decides
// about a peer by its address, or shows it, asks for this one.
inline asio::ip::address unmapped(const asio::ip::address& a) {
  if (a.is_v6() && a.to_v6().is_v4_mapped()) return asio::ip::make_address_v4(asio::ip::v4_mapped, a.to_v6());
  return a;
}

// One event loop running on one OS thread. Every connection lives on exactly
// one IoThread, so protocol state needs no locking.
class Timer;

// Counts the fork() children this process descends from since the first
// IoThread was made: what was set up under another value belongs to a parent,
// whose threads do not exist here and whose locks one of them may have held
// at the moment of the fork. Written only inside fork(), in the child, by a
// pthread_atfork handler: every fork() of the C library counts, whoever calls
// it, and a pid that is used again deceives nobody. A child that is made
// without fork() (a raw clone) is not counted.
namespace detail {
extern std::atomic<unsigned> fork_generation;
// The generation, after making sure that forks are counted from now on.
unsigned watched_fork_generation() noexcept;
}  // namespace detail
inline unsigned fork_generation() noexcept { return detail::fork_generation.load(std::memory_order_relaxed); }

class Carrier;

class IoThread {
 public:
  IoThread();
  // A manual loop: one without a thread of its own, for an application that
  // runs its own event loop and wants connections served on that thread.
  // Nothing of it runs but between enter() and leave(), on the thread that
  // entered. `wake` asks for an enter(), pump(), leave() soon: tasks, ready
  // handlers or an earlier next_timer() wait. It is called from any thread,
  // also once the loop is stopped, and never with a lock of this class held.
  using Wake = std::function<void()>;
  explicit IoThread(Wake wake);
  ~IoThread();
  IoThread(const IoThread&) = delete;
  IoThread& operator=(const IoThread&) = delete;

  asio::io_context& context() noexcept { return ctx_; }
  asio::any_io_executor executor() { return ctx_.get_executor(); }

  // Thread-safe: run `fn` on this I/O thread. Submissions made while the
  // thread is busy are coalesced into a single wakeup. If it throws (out of
  // memory), `fn` is gone and never runs; later submissions are not affected.
  // A loop that was stopped and emptied destroys `fn` here, unrun: a manual
  // loop from its stop() on, a thread's from drop_waiting() on. Nothing will
  // ever run it, and in the queue it would keep what it holds for as long as
  // the engine lives (the engine itself, if it holds that).
  // In a fork() child of the process that made the loop, both this and
  // try_submit() take `fn` and leak it, before any lock: nothing runs it
  // here, and what it holds (a listener, a socket) is the parent's to end.
  // It counts as accepted: a refusal would make the caller end it here.
  void submit(std::function<void()> fn);
  // submit(), for a task that must not be lost: without memory this throws
  // and `fn` stays with the caller. Taken, `fn` is empty afterwards.
  void submit_kept(std::function<void()>& fn);
  // submit(), unless the loop was told to stop: then `fn` is destroyed here,
  // unrun, and the result is false. For a task that owns the engine (in the
  // queue of a stopped loop it would keep it alive) or that somebody waits for.
  // Throws like submit().
  // While Engine::stop() is at this loop, from the moment it refuses until
  // drop_waiting() has emptied it, a refused `fn` is destroyed by that stop
  // instead, behind the emptying and on the stopping thread, like a task that
  // was queued before the stop: what `fn` owns may be a socket or a timer of
  // the loop, which must not end beside drop_waiting(). So whoever lets go of
  // such a thing on another thread hands it to the loop in a task, and
  // through this if it must not stay in the queue of a loop that was halted.
  bool try_submit(std::function<void()> fn);
  // submit() for a thread that may wait, never an I/O thread: without memory it tries again
  // until there is some, for a task that nothing would replace, and to ask for a manual loop's enter().
  template <class F>
  void submit_patiently(F task) {
    std::function<void()> fn;
    for (;;) {
      try {
        if (!fn) fn = std::move(task);  // allocates before it moves
        submit_kept(fn);
        break;
      } catch (const std::bad_alloc&) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
      }
    }
    while (!wake_again()) std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  // In a fork() child of the process that made the loop: see submit().
  bool inherited() const noexcept { return fork_ != fork_generation(); }
  // Relaxed is enough: only the I/O thread itself can observe its own id
  // (any other thread sees the default id or the I/O thread's, never its own).
  // A manual loop: between enter() and leave(), on the thread that entered.
  bool in_thread() const noexcept { return std::this_thread::get_id() == thread_id_.load(std::memory_order_relaxed); }
  // The thread of the loop; the default id until that has begun to run (a manual loop: while nobody serves it).
  std::thread::id thread_id() const noexcept { return thread_id_.load(std::memory_order_relaxed); }

  void start();
  // The loop whose handler runs on this thread, or null: only to compare, it may be gone. (A manual loop: null.)
  static const IoThread* current() noexcept;

  // ---- A loop that carriers serve, instead of start(): see Carrier.
  Carrier* carrier() const noexcept { return carrier_.load(std::memory_order_acquire); }
  // On its way to another carrier.
  bool moving() const noexcept { return moving_.load(std::memory_order_acquire); }
  // How long handlers of the loop have run so far.
  std::chrono::nanoseconds busy() const noexcept {
    return std::chrono::nanoseconds(busy_.load(std::memory_order_relaxed));
  }

  // ---- A manual loop only.
  bool manual() const noexcept { return manual_; }
  // The calling thread serves the loop until leave(). false, and nothing was
  // entered: the loop is stopped, another thread serves it right now, or
  // this one does already. Never waits.
  bool enter();
  // enter() that waits for the thread which serves the loop to leave: for
  // whoever ends the loop from another thread. The caller holds no lock that
  // the serving thread may wait for.
  bool enter_wait();
  // Between enter() and leave(): run the submitted tasks until none is left,
  // and the timers that are due. Not the io_context: nothing may start an
  // operation on it. Bounded: what then still waits gets a wake() from leave().
  void pump();
  // Submitted tasks wait for pump(). Thread-safe.
  bool has_tasks();
  void leave();
  // When the earliest timer (wh::Timer) of the loop is due; time_point::max()
  // if there is none. Whoever attached the loop serves it then. Thread-safe.
  Clock::time_point next_timer() const noexcept {
    return Clock::time_point(Clock::duration(next_timer_.load(std::memory_order_acquire)));
  }

  // What a Timer of a manual loop waits with: the loop owns the handler.
  struct Wait {
    Timer* timer;
    std::function<void(const asio::error_code&)> handler;
  };
  using Waits = std::multimap<Clock::time_point, Wait>;

  // The parked of a loop. Shared with their tickets: a ticket is given back
  // without the loop, which may be gone by then.
  struct Parked {
    std::mutex mu;
    std::unordered_map<uint64_t, std::function<void()>> drops;
    uint64_t next = 1;
    bool dropped = false;  // stop() ran them
  };
  class Ticket {
   public:
    Ticket() = default;
    explicit operator bool() const noexcept { return id_ != 0; }
    // The `drop` it stands for is not called any more. From any thread; idempotent.
    void release() noexcept;

   private:
    friend class IoThread;
    std::shared_ptr<Parked> list_;
    uint64_t id_ = 0;
  };
  // For an object that keeps callbacks of its own which a stopped loop will
  // never run (as the io_context keeps those of a socket): `drop` is called
  // once when stop() has ended the loop, on the stopping thread, unless the
  // ticket was released first. Thread-safe. An empty ticket: the loop is
  // stopped, `drop` was not kept.
  Ticket park(std::function<void()> drop);

  bool stopped() const noexcept { return stopped_.load(std::memory_order_acquire); }

  // A manual loop: waits for the thread that serves it to leave. From that
  // thread itself, its leave() does what is left to do.
  // `emptied_after`: the caller follows up with drop_waiting(), see try_submit().
  void stop(bool emptied_after = false);
  // Stop the loop and join the thread (unless this is that thread) without
  // dropping queued tasks (they may own objects that must be released
  // elsewhere, see Engine teardown).
  void halt();
  // Stop the loop and detach the thread (process exit: never wait).
  void abandon();
  // After stop(), for the loop of a thread: destroys, uncalled, every handler
  // that waits in its io_context (for a socket, a timer, its turn), with what
  // it holds, and the tasks that were submitted since stop(). The io_context
  // would keep them until it is destroyed, and with them the connections of a
  // loop that is long gone, each of which holds its server and so the engine.
  // Destructors of what the handlers hold run here, on the calling thread.
  // Nothing for a loop whose stop() has not dropped its tasks, as one that
  // was stopped from its own thread (a handler of the loop is on the stack
  // there), and where it would wait for the sockets (Windows).
  //
  // While it runs, no other thread opens, closes or uses a socket or timer of
  // this loop by itself (asio empties its lists without their locks, as it
  // does when an io_context is destroyed); what comes through submit() or
  // try_submit() waits for it. And no socket is opened on the loop afterwards while an older
  // one is alive: asio gives its place in the reactor away a second time.
  void drop_waiting();

 private:
  friend class Timer;
  friend class Carrier;
  // The first step of every end: from here on it stays with its carrier. True: that, or the loop's own thread,
  // is the calling thread, which must not wait for itself.
  bool settle();
  static void set_current(const IoThread* loop) noexcept;
  // Until no thread is in the loop any more. Not after a settle() that said true.
  void wait_free();
  void drain();
  void refuse_tasks(bool emptied_after = false);
  // With mu_ held; takes `fn` unless it throws. True: a manual loop needs its wake().
  bool enqueue(std::function<void()>& fn);
  // Asks for the thread that serves a manual loop. Without memory for that nothing is thrown: the
  // tasks stay queued until the loop is served for another reason (a stream, a timer) or asked for again.
  // The result is false then.
  bool wake();
  // Asks if tasks wait and nobody was asked. False: there is no memory for it.
  bool wake_again();
  void drop_all();             // the end of stop(): queued tasks and the parked
  void drop_tasks(bool last);  // the queued tasks; `last`: and every later one where it is submitted
  bool entered();              // enter(), with serve_mu_ held
  // wh::Timer of a manual loop.
  void timer_wait(Timer& timer, std::function<void(const asio::error_code&)> handler);
  size_t timer_cancel(Timer& timer);
  void run_timers();   // inside pump(): those that are due
  void drop_timers();  // destroys every handler that waits, uncalled
  bool timers_due() const noexcept;
  static void leak(std::function<void()>& fn);

  const unsigned fork_ = detail::watched_fork_generation();  // first: before anything a child must not touch
  // asio::io_context, whose shutdown() is for its destructor only.
  struct Context : asio::io_context {
    using asio::io_context::io_context;
    void drop_waiting() { shutdown(); }
  };
  Context ctx_;
  asio::executor_work_guard<asio::io_context::executor_type> guard_;
  std::thread thread_;
  // Of a loop that a Carrier serves. Written under carrier_mu_.
  std::mutex carrier_mu_;
  std::condition_variable carrier_cv_;
  std::atomic<Carrier*> carrier_{nullptr};  // null: none, or it has let go of the stopped loop
  std::atomic<bool> moving_{false};
  bool settled_ = false;  // under carrier_mu_
  std::atomic<std::chrono::nanoseconds::rep> busy_{0};
  // Written by the I/O thread when it starts, read from any thread.
  std::atomic<std::thread::id> thread_id_{};
  std::mutex mu_;
  std::vector<std::function<void()>> pending_;
  std::vector<std::function<void()>> running_;
  bool scheduled_ = false;
  bool refusing_ = false;                       // the loop was told to stop, see try_submit()
  bool emptying_ = false;                       // under mu_: by a stop() that drop_waiting() follows
  std::vector<std::function<void()>> refused_;  // under mu_: what try_submit() refused since, for drop_waiting()
  const std::shared_ptr<Parked> parked_ = std::make_shared<Parked>();
  bool dropped_ = false;        // under mu_: stop() dropped the queued tasks
  bool emptied_ = false;        // under mu_: a task that comes now is destroyed, see submit()
  bool drop_at_leave_ = false;  // stop() came from the thread that serves the loop
  std::atomic<bool> stopped_{false};
  // A manual loop.
  const bool manual_ = false;
  const Wake wake_;
  std::mutex serve_mu_;   // held from enter() to leave()
  bool pumping_ = false;  // the serving thread's
  // Its timers that wait, with their handlers: see Timer.
  std::mutex timers_mu_;
  Waits waits_;
  bool timers_dropped_ = false;  // stop() destroyed the handlers: none is kept any more
  std::atomic<Clock::rep> next_timer_{Clock::time_point::max().time_since_epoch().count()};
};

// asio::steady_timer for everything that may live on a manual loop (all of
// the server side), with its interface. On an I/O thread it is one, and
// costs a branch. A manual loop keeps the waiting handlers itself: its pump()
// runs those that are due, and its stop() destroys the rest, with what they
// hold, as it does with queued tasks (an io_context would keep them until it
// is destroyed, and with them the connections of a loop that is long gone).
// As with asio, one timer is not used from two threads at once, and a
// cancelled handler runs later with operation_aborted. One wait at a time: a
// second async_wait() cancels the first.
class Timer {
 public:
  using Handler = std::function<void(const asio::error_code&)>;

  explicit Timer(IoThread& io) : io_(io) {
    if (!io.manual()) timer_.emplace(io.context());
  }
  template <class Rep, class Per>
  Timer(IoThread& io, std::chrono::duration<Rep, Per> after) : Timer(io) {
    expires_after(after);
  }
  ~Timer() {
    if (!timer_) io_.timer_cancel(*this);
  }
  Timer(const Timer&) = delete;
  Timer& operator=(const Timer&) = delete;

  template <class Rep, class Per>
  size_t expires_after(std::chrono::duration<Rep, Per> d) {
    if (timer_) return timer_->expires_after(d);
    return expires_at(Clock::now() + std::chrono::duration_cast<Clock::duration>(d));
  }
  size_t expires_at(Clock::time_point at) {
    if (timer_) return timer_->expires_at(at);
    const size_t n = io_.timer_cancel(*this);
    at_ = at;
    return n;
  }
  size_t cancel() { return timer_ ? timer_->cancel() : io_.timer_cancel(*this); }
  Clock::time_point expiry() const { return timer_ ? timer_->expiry() : at_; }
  template <class H>
  void async_wait(H&& h) {
    if (timer_) return timer_->async_wait(std::forward<H>(h));
    if constexpr (std::is_copy_constructible_v<std::decay_t<H>>) {
      io_.timer_wait(*this, Handler(std::forward<H>(h)));
    } else {
      io_.timer_wait(
          *this, [p = std::make_shared<std::decay_t<H>>(std::forward<H>(h))](const asio::error_code& ec) { (*p)(ec); });
    }
  }

 private:
  friend class IoThread;
  IoThread& io_;
  std::optional<asio::steady_timer> timer_;  // on an I/O thread
  // On a manual loop.
  Clock::time_point at_{};
  IoThread::Waits::iterator wait_;  // under the loop's timers_mu_, as waiting_
  bool waiting_ = false;
};

class Adaptive;
class CpuClock;
struct PythonThreads;

// How many threads serve the loops of an engine: between these two, by the load (IoScaling).
struct IoRange {
  unsigned least = 0;
  unsigned most = 0;
};

class Engine : public std::enable_shared_from_this<Engine> {
 public:
  // `threads` loops. Each has a thread of its own, unless `range` says how many serve them all.
  explicit Engine(unsigned threads, std::optional<IoRange> range = {});
  ~Engine();

  // Preferred factory. The returned pointer's deleter never destroys the
  // engine on one of its own I/O threads (which would free the io_context
  // the thread is still running): if the last reference is dropped there,
  // destruction is handed to a short-lived helper thread.
  static std::shared_ptr<Engine> create(unsigned threads, std::optional<IoRange> range = {});
  // A `range` is possible here.
  static bool can_scale() noexcept;
  // How many threads serve the loops, and how often that has changed.
  struct Threads {
    size_t active = 0, grown = 0, shrunk = 0;
  };
  Threads serving() const noexcept;
  // The threads that run Python code for what this engine serves: when they are the limit, more I/O threads
  // cost more than they give. Replaces those of the last call; nothing for an engine without a `range`.
  void count_python(std::vector<PythonThreads> threads);
  // One more, which started later: it joins the last group of that call.
  void add_python(const CpuClock& thread);
  // How many of them there are.
  size_t python_threads() const;
  bool on_engine_thread() const noexcept;

  IoThread& next() noexcept;
  IoThread& at(size_t i) noexcept { return *threads_[i % threads_.size()]; }
  // A manual loop (IoThread(Wake)) that the engine owns like its threads and
  // stops with them, unless the caller has stopped it before: never among
  // next() and at(). It lives as long as the engine, because what was served
  // on it refers to it for as long as anything holds on to that.
  IoThread& add_manual(IoThread::Wake wake);
  // wh::fork_generation().
  static unsigned fork_generation() noexcept { return wh::fork_generation(); }
  // Of its loops.
  size_t size() const noexcept { return threads_.size(); }
  // Stop the loops, join the threads and drop queued tasks, and then what
  // waits in the loops (IoThread::drop_waiting(), with what it asks of other
  // threads meanwhile): nothing of a stopped engine keeps it alive but the
  // references that somebody holds. Idempotent, also from a callback that
  // it runs itself (an owner that is told, a destructor of what it drops).
  // Such a callback may let go of the last reference to the engine: it is
  // destroyed when stop() returns. After a stop from one of the engine's own
  // threads its destruction waits for the handler that called stop(): on a
  // helper thread if the last reference went on a thread of the engine, or
  // else on the thread that let go of it. A handler without a reference of
  // its own does not touch the engine again after its stop(), not even for
  // another stop().
  // Returns when all of that is done. It waits for a handler that runs on a
  // loop, and for a name lookup of the system resolver that is in flight
  // (asio joins the thread that runs getaddrinfo when the loop is emptied,
  // as it does when the engine is destroyed).
  // Nothing keeps another thread from the loops meanwhile: see "Stopping an
  // engine that is in use" in docs/development.md for what must not run
  // next to it (whatever opens or destroys a socket or timer of the engine
  // by itself, as Server::listen() does, and a Pool with its timers).
  // From one of the engine's own threads, that thread's queued tasks, what
  // is parked on it (IoThread::park) and what waits in its loop are dropped
  // only when the engine is destroyed. Whatever keeps the engine alive until
  // it is told of the stop waits for ever then: an attachment of a connector
  // plugin on that thread gets no on_end(), and a server with a connection
  // on it keeps the engine. Nothing in wirehawk stops an engine from its own
  // thread.
  void stop();
  // Stop the loops and join the threads, keeping queued tasks (they are
  // dropped by stop() or the destructor). Not from an engine thread. Terminal:
  // what is pending is neither run nor reported as failed (see "Terminal halt"
  // in docs/development.md).
  void halt();
  // halt() has returned: every thread is joined, and what a later stop()
  // drops is told nothing any more.
  bool halted() const noexcept { return halted_.load(std::memory_order_acquire); }
  // halt() was called, and may still wait for a thread. From then on nothing
  // new is begun that would wait for a thread to say that it stopped: none
  // ever does.
  bool halting() const noexcept { return halting_.load(std::memory_order_acquire); }
  // Wait until engines handed to a helper thread for destruction (last
  // reference dropped on their own I/O thread) are gone.
  static bool wait_deferred_deletes(std::chrono::milliseconds timeout);

  // Hooks installed by language bindings so tearing an engine down never
  // deadlocks on a runtime lock (the Python GIL) its I/O threads may need.
  struct TeardownHooks {
    // True when the host runtime is exiting: threads are detached and the
    // engine is leaked instead of joined.
    bool (*abandon)() = nullptr;
    // Run fn(arg) with the runtime lock released (joining the I/O threads).
    void (*blocking)(void (*fn)(void*), void* arg) = nullptr;
  };
  static void set_teardown_hooks(TeardownHooks hooks) noexcept;

  // True in a child of fork() when the engine was created by the parent:
  // its I/O threads do not exist here. Such an engine is never stopped,
  // joined or destroyed (stop()/halt() are no-ops, the last reference
  // leaks it): its locks may have been held by a parent thread.
  bool inherited() const noexcept { return fork_ != wh::fork_generation(); }

 private:
  friend struct EngineTest;  // tests/native: moves the loops itself
  std::vector<IoThread*> manual_loops() const;
  void join();  // halt() for the last owner, which destroys the engine next: not terminal
  std::vector<std::unique_ptr<IoThread>> threads_;
  std::unique_ptr<Adaptive> adaptive_;  // behind threads_: goes first, as its threads are in them
  mutable std::mutex manual_mu_;
  std::vector<std::unique_ptr<IoThread>> manual_;  // under manual_mu_
  const unsigned fork_ = detail::watched_fork_generation();
  std::atomic<size_t> rr_{0};
  std::atomic<bool> stopped_{false};
  std::atomic<bool> halted_{false};
  std::atomic<bool> halting_{false};
  std::mutex teardown_mu_;  // serializes stop() / halt(); on an I/O thread only if a handler calls them
  std::atomic<std::thread::id> tearing_down_{};  // who holds teardown_mu_
};

// Multi-producer queue of callbacks that must run on the runtime thread.
// Producers (I/O threads) push; the runtime is woken through a file
// descriptor (POSIX) or a user-supplied signal function (Windows proactor).
//
// The descriptor is written and read only under the lock, together with the
// flags: it holds a wakeup exactly while `fd_written_` is set, and it is
// written when the queue becomes signalled, not later. So the descriptor is
// readable only while callbacks wait, a push into a queue that is signalled
// already costs no system call, and neither does a take() that has no
// wakeup to read (the last take() of most drains).
class CompletionQueue {
 public:
  using Fn = std::function<void()>;
  // PIPE is what every POSIX system but Linux has; Linux uses an eventfd
  // unless asked (the native tests cover the pipe there, too).
  enum class WakeFd { platform, pipe };
  explicit CompletionQueue(WakeFd kind = WakeFd::platform);
  ~CompletionQueue();

  void push(Fn fn);
  // Swap out all pending callbacks. Clears the wakeup signal.
  void take(std::vector<Fn>& out);
  // Readable fd for the event loop, or -1 when using a signal function.
  int fd() const noexcept { return read_fd_; }
  void set_signal(std::function<void()> fn);
  // Destroys what nobody took, without running it, on the calling thread and
  // without the lock. What is pushed later wakes nobody and is kept until
  // the next take() or close(), or the end of the queue: the thread that
  // pushes may be unable to destroy it (that can need the GIL).
  void close();
  bool closed() const noexcept { return closed_.load(std::memory_order_relaxed); }
  // The consumer promises a take() soon, whatever happens: until then a
  // push() need not wake it, and costs no system call.
  void expect_take();

 private:
  void write_fd() noexcept;  // mu_ held
  void read_fd() noexcept;   // mu_ held
  std::mutex mu_;
  std::vector<Fn> q_;
  bool signaled_ = false;
  std::atomic<bool> closed_{false};  // written with mu_ held
  bool fd_written_ = false;          // the descriptor holds a wakeup that take() has to read
  bool eventfd_ = false;
  int read_fd_ = -1;
  int write_fd_ = -1;
  std::function<void()> signal_;
};

// A one-shot synchronous waiter used by blocking (sync) APIs.
template <class T>
class SyncSlot {
 public:
  void set(T v) {
    {
      std::lock_guard lk(mu_);
      if (done_) return;
      value_ = std::move(v);
      done_ = true;
    }
    cv_.notify_all();
  }
  T wait() {
    std::unique_lock lk(mu_);
    cv_.wait(lk, [&] { return done_; });
    return std::move(value_);
  }
  template <class Rep, class Per>
  bool wait_for(std::chrono::duration<Rep, Per> d) {
    std::unique_lock lk(mu_);
    return cv_.wait_for(lk, d, [&] { return done_; });
  }
  T take() {
    std::lock_guard lk(mu_);
    return std::move(value_);
  }

 private:
  std::mutex mu_;
  std::condition_variable cv_;
  bool done_ = false;
  T value_{};
};

}  // namespace wh
