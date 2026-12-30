#include "base/io.hpp"

#include "base/adaptive.hpp"
#include "base/carrier.hpp"
#include "base/common.hpp"
#include "base/unwind.hpp"

#if defined(__linux__)
#include <sys/eventfd.h>
#include <unistd.h>
#elif !defined(_WIN32)
#include <fcntl.h>
#include <unistd.h>
#endif
#if !defined(_WIN32)
#include <pthread.h>
#endif

#include <algorithm>
#include <cerrno>
#include <new>
#include <utility>

namespace wh {

// ---------------------------------------------------------------- IoThread
IoThread::IoThread() : ctx_(1), guard_(asio::make_work_guard(ctx_)) {}

IoThread::IoThread(Wake wake) : ctx_(1), guard_(asio::make_work_guard(ctx_)), manual_(true), wake_(std::move(wake)) {}

IoThread::~IoThread() {
  stop();
  // Destroyed on its own thread, which Engine::create() rules out: nobody can wait for that.
  if (thread_.joinable()) thread_.detach();
  if (manual_) drop_timers();  // halt() kept them: their handlers end here, while the loop is whole
}

bool IoThread::enter() {
  if (!manual_ || stopped_.load(std::memory_order_relaxed) || in_thread()) return false;
  if (!serve_mu_.try_lock()) return false;
  return entered();
}

bool IoThread::enter_wait() {
  if (!manual_ || in_thread()) return false;
  serve_mu_.lock();
  return entered();
}

bool IoThread::entered() {
  if (stopped_.load(std::memory_order_relaxed)) {
    serve_mu_.unlock();
    return false;
  }
  thread_id_.store(std::this_thread::get_id(), std::memory_order_relaxed);
  return true;
}

void IoThread::leave() {
  if (!manual_ || !in_thread()) return;
  bool drop, more;
  {
    std::lock_guard lk(mu_);
    drop = std::exchange(drop_at_leave_, false);
    more = !pending_.empty();
    scheduled_ = more;  // the wake() below is on its way
  }
  more = (more || timers_due()) && !stopped_.load(std::memory_order_relaxed);
  thread_id_.store(std::thread::id(), std::memory_order_relaxed);
  serve_mu_.unlock();
  if (drop)
    drop_all();  // stop() from inside
  else if (more && wake_)
    wake();
}

// The tasks are in the queue already, and the caller must not take them for lost.
bool IoThread::wake() {
  try {
    wake_();
    return true;
  } catch (const std::bad_alloc&) {
    std::lock_guard lk(mu_);
    scheduled_ = false;  // the next submission asks again
    return false;
  }
}

bool IoThread::wake_again() {
  if (!manual_ || !wake_ || inherited()) return true;  // a fork() child: no lock, see submit()
  {
    std::lock_guard lk(mu_);
    if (scheduled_ || pending_.empty()) return true;
    scheduled_ = true;
  }
  return wake();
}

bool IoThread::timers_due() const noexcept {
  const Clock::rep next = next_timer_.load(std::memory_order_relaxed);
  return next != Clock::time_point::max().time_since_epoch().count() && next <= Clock::now().time_since_epoch().count();
}

void IoThread::pump() {
  if (!manual_ || pumping_ || !in_thread()) return;
  pumping_ = true;
  // Bounded: tasks that submit tasks for ever must not keep the thread from its own loop.
  bool more = true;
  for (int round = 0; more && round < 32 && !stopped_.load(std::memory_order_relaxed); ++round) {
    try {
      drain();
      if (timers_due()) run_timers();
    }
    WH_RETHROW_FORCED_UNWIND
    catch (...) {
      // As on a thread of its own: a handler that threw does not end the loop.
    }
    std::lock_guard lk(mu_);
    more = !pending_.empty();
  }
  pumping_ = false;
}

bool IoThread::has_tasks() {
  std::lock_guard lk(mu_);
  return !pending_.empty();
}

void IoThread::timer_wait(Timer& timer, std::function<void(const asio::error_code&)> handler) {
  timer_cancel(timer);
  bool earliest;
  {
    std::lock_guard lk(timers_mu_);
    if (timers_dropped_) return;  // `handler` goes unlocked, by the caller's frame
    earliest = waits_.empty() || timer.at_ < waits_.begin()->first;
    timer.wait_ = waits_.emplace(timer.at_, Wait{&timer, std::move(handler)});
    timer.waiting_ = true;
    if (earliest) next_timer_.store(timer.at_.time_since_epoch().count(), std::memory_order_release);
  }
  // Armed from elsewhere: the thread that serves the loop has to learn of it.
  if (earliest && !in_thread() && wake_ && !stopped_.load(std::memory_order_relaxed)) wake_();
}

size_t IoThread::timer_cancel(Timer& timer) {
  std::function<void(const asio::error_code&)> handler;
  {
    std::lock_guard lk(timers_mu_);
    if (!timer.waiting_) return 0;
    timer.waiting_ = false;
    handler = std::move(timer.wait_->second.handler);
    waits_.erase(timer.wait_);
    next_timer_.store((waits_.empty() ? Clock::time_point::max() : waits_.begin()->first).time_since_epoch().count(),
                      std::memory_order_release);
  }
  // Told later, as asio does; a loop that has stopped destroys it instead.
  // Also without memory for that: a cancelled wait does nothing, and this may be a destructor.
  try {
    submit([handler = std::move(handler)] { handler(asio::error::operation_aborted); });
  } catch (const std::bad_alloc&) {
  }
  return 1;
}

void IoThread::run_timers() {
  // All that are due now, and then the tasks again: a handler that arms its
  // timer for at once gets its turn in the next round.
  std::vector<std::function<void(const asio::error_code&)>> due;
  {
    std::lock_guard lk(timers_mu_);
    const auto end = waits_.upper_bound(Clock::now());
    for (auto it = waits_.begin(); it != end; ++it) {
      it->second.timer->waiting_ = false;
      due.push_back(std::move(it->second.handler));
    }
    waits_.erase(waits_.begin(), end);
    next_timer_.store((waits_.empty() ? Clock::time_point::max() : waits_.begin()->first).time_since_epoch().count(),
                      std::memory_order_release);
  }
  for (auto& handler : due) {
    try {
      handler(asio::error_code{});
    }
    WH_RETHROW_FORCED_UNWIND
    catch (...) {
      // As on a thread of its own: a handler that threw does not end the loop.
    }
    handler = nullptr;  // what it holds goes before the next one runs
  }
}

void IoThread::drop_timers() {
  Waits gone;  // destroyed unlocked: a handler may hold the last reference to its own timer
  std::lock_guard lk(timers_mu_);
  for (auto& [at, wait] : waits_) wait.timer->waiting_ = false;
  gone.swap(waits_);
  timers_dropped_ = true;
  next_timer_.store(Clock::time_point::max().time_since_epoch().count(), std::memory_order_release);
}

namespace {
thread_local const IoThread* t_current = nullptr;
}  // namespace

const IoThread* IoThread::current() noexcept { return t_current; }
void IoThread::set_current(const IoThread* loop) noexcept { t_current = loop; }

bool IoThread::settle() {
  std::lock_guard lk(carrier_mu_);
  settled_ = true;
  if (thread_.joinable()) return std::this_thread::get_id() == thread_.get_id();
  auto* carrier = carrier_.load(std::memory_order_relaxed);
  return carrier && carrier == Carrier::current();
}

void IoThread::wait_free() {
  if (thread_.joinable()) thread_.join();
  std::unique_lock lk(carrier_mu_);
  carrier_cv_.wait(lk, [this] { return !carrier_.load(std::memory_order_relaxed); });
}

void IoThread::start() {
  thread_ = std::thread([this] {
    thread_id_.store(std::this_thread::get_id(), std::memory_order_relaxed);
    t_current = this;
    for (;;) {
      try {
        ctx_.run();
        break;
      }
      // The thread is being cancelled/exited (pthread_exit): let it unwind.
      WH_RETHROW_FORCED_UNWIND
      catch (...) {
        // A handler threw; keep the loop alive. Handlers are expected to
        // catch their own errors, this is a last line of defence.
      }
    }
  });
}

void IoThread::halt() {
  const bool own = settle();
  refuse_tasks();
  stopped_.store(true);
  guard_.reset();
  ctx_.stop();
  // From its own thread: whoever destroys the loop joins it, as after stop().
  if (!own) wait_free();
  // A manual loop: the thread that serves it leaves first, as a thread of its own is joined.
  if (manual_ && !in_thread()) std::lock_guard sl(serve_mu_);
}

void IoThread::abandon() {
  settle();
  refuse_tasks();
  stopped_.store(true);
  guard_.reset();
  ctx_.stop();
  if (thread_.joinable()) thread_.detach();
}

void IoThread::stop(bool emptied_after) {
#if defined(_WIN32)
  emptied_after = false;  // drop_waiting() does nothing there
#endif
  // From its own thread, and for a manual loop, no drop_waiting() follows.
  const bool own = settle();
  refuse_tasks(emptied_after && !own && !manual_);
  stopped_.store(true);
  guard_.reset();
  ctx_.stop();
  if (own) return;  // the handler that called this goes on in the loop: the destructor waits for it
  wait_free();
  if (manual_) {
    if (in_thread()) {  // from the thread that serves it: pump() ends at its next step, leave() drops
      std::lock_guard lk(mu_);
      drop_at_leave_ = true;
      return;
    }
    std::lock_guard sl(serve_mu_);  // another thread serves it: it leaves first
  }
  // Tasks submitted after the loop stopped will never run; drop them now so
  // objects they capture (which may own this Engine) are released.
  drop_all();
}

void IoThread::drop_waiting() {
#if !defined(_WIN32)
  {
    // Not stopped, or stopped from its own thread, which may still be in the loop.
    std::lock_guard lk(mu_);
    if (!dropped_) return;
  }
  ctx_.drop_waiting();
  drop_tasks(true);
#endif
}

// What a destructor of a task submits comes behind it, and goes in the next round.
void IoThread::drop_tasks(bool last) {
  for (;;) {
    std::vector<std::function<void()>> dropped, refused;
    std::lock_guard lk(mu_);
    dropped.swap(pending_);
    if (last) refused.swap(refused_);
    if (!dropped.empty() || !refused.empty()) continue;  // destroyed unlocked, at the end of the round
    if (last) emptied_ = true;
    return;
  }
}

void IoThread::drop_all() {
  if (manual_) drop_timers();
  std::vector<std::function<void()>> dropped;
  std::unordered_map<uint64_t, std::function<void()>> parked;
  {
    std::lock_guard lk(mu_);
    dropped.swap(pending_);
    dropped_ = true;
    emptied_ = manual_;
  }
  {
    std::lock_guard lk(parked_->mu);
    parked.swap(parked_->drops);
    parked_->dropped = true;
  }
  for (auto& [id, drop] : parked) {
    try {
      drop();
    }
    WH_RETHROW_FORCED_UNWIND
    catch (...) {
    }
  }
}

IoThread::Ticket IoThread::park(std::function<void()> drop) {
  Ticket ticket;
  std::lock_guard lk(parked_->mu);
  if (parked_->dropped) return ticket;
  ticket.list_ = parked_;
  ticket.id_ = parked_->next++;
  parked_->drops.emplace(ticket.id_, std::move(drop));
  return ticket;
}

void IoThread::Ticket::release() noexcept {
  if (!id_) return;
  std::function<void()> gone;  // destroyed unlocked
  {
    std::lock_guard lk(list_->mu);
    if (auto it = list_->drops.find(id_); it != list_->drops.end()) {
      gone.swap(it->second);
      list_->drops.erase(it);
    }
  }
  id_ = 0;
  list_.reset();
}

// A fork() child: see submit() in the header.
void IoThread::leak(std::function<void()>& fn) { new std::function<void()>(std::move(fn)); }

// In both, `fn` outlives the lock: if it is refused or enqueue() throws, its
// captures are released unlocked. Their cleanup may submit again.
void IoThread::submit(std::function<void()> fn) { submit_kept(fn); }

void IoThread::submit_kept(std::function<void()>& fn) {
  if (inherited()) return leak(fn);
  std::function<void()> dropped;  // destroyed after the lock
  bool wake_manual;
  {
    std::lock_guard lk(mu_);
    if (emptied_) {
      dropped.swap(fn);
      return;
    }
    wake_manual = enqueue(fn);
  }
  if (wake_manual) wake();
}

bool IoThread::try_submit(std::function<void()> fn) {
  if (inherited()) return leak(fn), true;
  bool wake_manual;
  {
    std::lock_guard lk(mu_);
    if (refusing_) {
      // Destroyed with the caller's `fn`, here, but not beside drop_waiting(): what it owns may be a
      // socket of the loop. Not among the tasks either, which a loop that still runs would run.
      if (emptying_ && !emptied_) refused_.push_back(std::move(fn));
      return false;
    }
    wake_manual = enqueue(fn);
  }
  if (wake_manual) wake();
  return true;
}

bool IoThread::enqueue(std::function<void()>& fn) {
  // Without memory, either step throws and leaves `fn` with the caller.
  bool wake_manual = false;
  if (!scheduled_) {
    if (manual_)
      wake_manual = wake_ && !in_thread();    // the thread that serves it looks again before it leaves
    else if (!dropped_)                       // nothing runs it any more, and drop_waiting() may be at the queue
      asio::post(ctx_, [this] { drain(); });  // drain() waits for the lock
    scheduled_ = true;                        // only now: a wakeup is on its way
  }
  pending_.emplace_back();  // if this throws, the wakeup finds nothing, or later tasks
  pending_.back().swap(fn);
  return wake_manual;
}

void IoThread::refuse_tasks(bool emptied_after) {
  std::lock_guard lk(mu_);
  refusing_ = true;
  if (emptied_after) emptying_ = true;
}

void IoThread::drain() {
  {
    std::lock_guard lk(mu_);
    running_.swap(pending_);
    scheduled_ = false;
  }
  for (auto& fn : running_) {
    // A manual loop that a task stopped ends at once, as run() of an
    // io_context does: the rest of the batch is dropped below.
    if (manual_ && stopped_.load(std::memory_order_relaxed)) break;
    try {
      fn();
    }
    WH_RETHROW_FORCED_UNWIND
    catch (...) {
    }
  }
  running_.clear();
}

// ------------------------------------------------------------------ Engine
Engine::Engine(unsigned threads, std::optional<IoRange> range) {
  if (threads == 0) threads = 1;
  if (!can_scale()) range.reset();
  threads_.reserve(threads);
  for (unsigned i = 0; i < threads; ++i) {
    threads_.push_back(std::make_unique<IoThread>());
    if (!range) threads_.back()->start();
  }
  if (!range) return;
  const unsigned most = std::clamp(range->most, 1U, threads);
  adaptive_ = std::make_unique<Adaptive>(this, threads_, std::clamp(range->least, 1U, most), most);
}

Engine::~Engine() { stop(); }

bool Engine::can_scale() noexcept { return Carrier::supported(); }

Engine::Threads Engine::serving() const noexcept {
  if (!adaptive_) return {.active = threads_.size()};
  const auto s = adaptive_->stats();
  return {.active = s.active, .grown = s.grown, .shrunk = s.shrunk};
}

void Engine::count_python(std::vector<PythonThreads> threads) {
  if (adaptive_ && !inherited()) adaptive_->count_python(std::move(threads));
}

void Engine::add_python(const CpuClock& thread) {
  if (adaptive_ && !inherited()) adaptive_->add_python(thread);
}

size_t Engine::python_threads() const { return adaptive_ && !inherited() ? adaptive_->python_threads() : 0; }

namespace {
std::atomic<bool (*)()> g_abandon{nullptr};
std::atomic<void (*)(void (*)(void*), void*)> g_blocking{nullptr};

// Engines whose last reference was dropped on one of their own I/O threads
// are destroyed on a detached helper thread; this counts those in flight so
// process teardown can wait for them. Heap-allocated and never freed: a
// helper may still run while static destructors do.
struct DeferredDeletes {
  std::mutex mu;
  std::condition_variable cv;
  size_t pending = 0;
};
// Replaced, not written to, in a fork() child: a thread of the parent may have held the lock.
std::atomic<DeferredDeletes*>& deferred_now() {
  static std::atomic<DeferredDeletes*> d{new DeferredDeletes};
  return d;
}
DeferredDeletes& deferred() { return *deferred_now().load(); }
}  // namespace

bool Engine::wait_deferred_deletes(std::chrono::milliseconds timeout) {
  auto& d = deferred();
  std::unique_lock lk(d.mu);
  return d.cv.wait_for(lk, timeout, [&] { return d.pending == 0; });
}

void Engine::set_teardown_hooks(TeardownHooks hooks) noexcept {
  g_abandon.store(hooks.abandon);
  g_blocking.store(hooks.blocking);
}

namespace detail {
std::atomic<unsigned> fork_generation{0};

namespace {
// In the child, inside fork(): only this thread exists.
void after_fork_child() noexcept {
  fork_generation.fetch_add(1, std::memory_order_relaxed);
  // A parent thread may have held these at fork(): start over (leaking the
  // old ones; destroying a locked mutex is undefined).
  deferred_now().store(new DeferredDeletes);
  reset_date_cache_after_fork();
}
}  // namespace

unsigned watched_fork_generation() noexcept {
#if !defined(_WIN32)
  static const int watched = ::pthread_atfork(nullptr, nullptr, &after_fork_child);
  (void)watched;
#endif
  return fork_generation.load(std::memory_order_relaxed);
}
}  // namespace detail

std::shared_ptr<Engine> Engine::create(unsigned threads, std::optional<IoRange> range) {
  return std::shared_ptr<Engine>(new Engine(threads, range), [](Engine* e) {
    if (e->inherited()) return;  // fork() child: leaked, see inherited()
    if (e->on_engine_thread()) {
      auto& d = deferred();
      {
        std::lock_guard lk(d.mu);
        ++d.pending;
      }
      std::thread([e, &d] {
        delete e;
        {
          std::lock_guard lk(d.mu);
          --d.pending;
        }
        d.cv.notify_all();
      }).detach();
      return;
    }
    if (auto abandon = g_abandon.load(); abandon && abandon()) {
      // The host runtime is exiting: an I/O thread may be blocked forever
      // waiting for its lock, so never join. The engine is leaked.
      e->stopped_.store(true);
      for (auto& t : e->threads_) t->abandon();
      for (auto& t : e->manual_) t->abandon();
      if (e->adaptive_) e->adaptive_->abandon();
      return;
    }
    if (auto blocking = g_blocking.load()) {
      // Join with the runtime lock released; queued tasks are dropped by
      // the delete below, with the lock held again.
      blocking([](void* p) { static_cast<Engine*>(p)->join(); }, e);
    }
    delete e;
  });
}

bool Engine::on_engine_thread() const noexcept {
  if (adaptive_ && adaptive_->mine()) return true;
  for (auto& t : threads_)
    if (t->in_thread()) return true;
  // The thread of a manual loop is the application's: it is an engine thread while it serves the loop.
  std::lock_guard lk(manual_mu_);
  for (auto& t : manual_)
    if (t->in_thread()) return true;
  return false;
}

IoThread& Engine::add_manual(IoThread::Wake wake) {
  auto t = std::make_unique<IoThread>(std::move(wake));
  std::lock_guard lk(manual_mu_);
  manual_.push_back(std::move(t));
  IoThread& loop = *manual_.back();
  // Under the lock: a stop() that began before sees the loop, or the flag is set already.
  if (stopped_.load()) loop.stop();
  return loop;
}

// stop() waits for the thread that serves a manual loop, which may ask
// on_engine_thread() meanwhile: never with manual_mu_ held. The loops stay
// where they are until the engine is destroyed.
std::vector<IoThread*> Engine::manual_loops() const {
  std::vector<IoThread*> loops;
  std::lock_guard lk(manual_mu_);
  loops.reserve(manual_.size());
  for (auto& t : manual_) loops.push_back(t.get());
  return loops;
}

namespace {
// Who holds the lock of a teardown, for the callbacks that it runs.
struct TearingDown {
  explicit TearingDown(std::atomic<std::thread::id>& who) : who_(who) {
    who_.store(std::this_thread::get_id(), std::memory_order_relaxed);
  }
  ~TearingDown() { who_.store(std::thread::id(), std::memory_order_relaxed); }
  std::atomic<std::thread::id>& who_;
};
}  // namespace

void Engine::stop() {
  if (inherited()) return;
  // From what this very call runs: it is at it already, and the lock is its own.
  if (tearing_down_.load(std::memory_order_relaxed) == std::this_thread::get_id()) return;
  // What is dropped below may hold the last reference to the engine: it goes when this call is
  // over and has let go of the lock. (None to take in the destructor, and none is needed.)
  const std::shared_ptr<Engine> alive = weak_from_this().lock();
  std::lock_guard lk(teardown_mu_);
  if (stopped_.exchange(true)) return;
  TearingDown mine(tearing_down_);
  for (auto& t : threads_) t->stop(true);
  if (adaptive_) adaptive_->end();
  for (auto* t : manual_loops()) t->stop();
  // Only now: every thread is joined, and whoever was parked has been told and has ended what it
  // had on the loops. What that left waiting goes with the rest.
  for (auto& t : threads_) t->drop_waiting();
}

void Engine::halt() {
  if (inherited()) return;
  halting_.store(true, std::memory_order_release);
  join();
  // Only now: until the last thread is joined, something may still run on one.
  halted_.store(true, std::memory_order_release);
}

void Engine::join() {
  if (tearing_down_.load(std::memory_order_relaxed) == std::this_thread::get_id()) return;  // as in stop()
  std::lock_guard lk(teardown_mu_);
  TearingDown mine(tearing_down_);
  for (auto& t : threads_) t->halt();
  if (adaptive_) adaptive_->end();
  for (auto* t : manual_loops()) t->halt();
}

IoThread& Engine::next() noexcept { return *threads_[rr_.fetch_add(1, std::memory_order_relaxed) % threads_.size()]; }

// --------------------------------------------------------- CompletionQueue
CompletionQueue::CompletionQueue(WakeFd kind) {
#if defined(__linux__)
  if (kind == WakeFd::platform) {
    read_fd_ = write_fd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    eventfd_ = true;
    return;
  }
#endif
#if !defined(_WIN32)
  (void)kind;
  int fds[2];
  if (::pipe(fds) == 0) {
    for (int f : fds) {
      ::fcntl(f, F_SETFL, ::fcntl(f, F_GETFL) | O_NONBLOCK);
      ::fcntl(f, F_SETFD, FD_CLOEXEC);
    }
    read_fd_ = fds[0];
    write_fd_ = fds[1];
  }
#else
  (void)kind;
#endif
}

CompletionQueue::~CompletionQueue() { close(); }

void CompletionQueue::close() {
  // The signal may own whatever owns this queue: release it, after the lock
  // (destroying it can run arbitrary code). The same goes for the callbacks.
  std::function<void()> signal;
  std::vector<Fn> dropped;
  std::lock_guard lk(mu_);
  signal.swap(signal_);
  dropped.swap(q_);
  if (closed()) return;
  closed_.store(true, std::memory_order_relaxed);
#if !defined(_WIN32)
  if (read_fd_ >= 0) ::close(read_fd_);
  if (write_fd_ >= 0 && write_fd_ != read_fd_) ::close(write_fd_);
#endif
  read_fd_ = write_fd_ = -1;
  fd_written_ = false;
}

void CompletionQueue::set_signal(std::function<void()> fn) {
  std::lock_guard lk(mu_);
  if (!closed()) signal_.swap(fn);  // the old one is destroyed after the lock
}

void CompletionQueue::push(Fn fn) {
  std::function<void()> sig;
  {
    std::lock_guard lk(mu_);
    if (!signaled_ && signal_) sig = signal_;  // first: this may throw
    q_.push_back(std::move(fn));
    if (signaled_) return;
    signaled_ = true;
    if (!sig) {
      // Under the lock, with the flags: close() cannot close (and the
      // process reuse) the descriptor in between, and take() never finds
      // the queue signalled before the descriptor is written, which would
      // leave it readable with nobody left to read it.
      write_fd();
      return;
    }
  }
  sig();  // outside the lock: it may call back into the queue
}

// The descriptor is non-blocking: neither of the two ever waits.
void CompletionQueue::write_fd() noexcept {
#if !defined(_WIN32)
  if (write_fd_ < 0) return;
  if (eventfd_) {
    uint64_t one = 1;
    while (::write(write_fd_, &one, sizeof(one)) < 0 && errno == EINTR) {
    }
  } else {
    char b = 1;
    while (::write(write_fd_, &b, 1) < 0 && errno == EINTR) {
    }
  }
  // Set after a write that failed as well: reading an empty descriptor is harmless.
  fd_written_ = true;
#endif
}

void CompletionQueue::read_fd() noexcept {
#if !defined(_WIN32)
  fd_written_ = false;
  if (read_fd_ < 0) return;
  // An eventfd is reset by one read. A pipe holds one byte per write and at
  // most one write is unread, so one read empties it as well; go on only
  // while a read fills the buffer.
  char buf[64];
  for (;;) {
    // NOLINTNEXTLINE(clang-analyzer-unix.BlockInCriticalSection): the descriptor does not block
    ssize_t n = ::read(read_fd_, buf, sizeof(buf));
    if (n < 0 && errno == EINTR) continue;
    if (eventfd_ || n < static_cast<ssize_t>(sizeof(buf))) return;
  }
#endif
}

void CompletionQueue::take(std::vector<Fn>& out) {
  std::lock_guard lk(mu_);
  out.swap(q_);
  signaled_ = false;
  if (fd_written_) read_fd();
}

void CompletionQueue::expect_take() {
  std::lock_guard lk(mu_);
  signaled_ = true;
}

}  // namespace wh
