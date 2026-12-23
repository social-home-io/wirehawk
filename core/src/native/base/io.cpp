#include "base/io.hpp"

#include "base/common.hpp"
#include "base/unwind.hpp"

#if defined(__linux__)
#include <sys/eventfd.h>
#include <unistd.h>
#elif !defined(_WIN32)
#include <fcntl.h>
#include <unistd.h>
#endif

#include <cerrno>
#include <new>

namespace wh {

// ---------------------------------------------------------------- IoThread
IoThread::IoThread() : ctx_(1), guard_(asio::make_work_guard(ctx_)) {}

IoThread::~IoThread() { stop(); }

void IoThread::start() {
  thread_ = std::thread([this] {
    thread_id_.store(std::this_thread::get_id(), std::memory_order_relaxed);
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
  refuse_tasks();
  guard_.reset();
  ctx_.stop();
  if (thread_.joinable()) {
    if (std::this_thread::get_id() == thread_.get_id())
      thread_.detach();
    else
      thread_.join();
  }
}

void IoThread::abandon() {
  refuse_tasks();
  guard_.reset();
  ctx_.stop();
  if (thread_.joinable()) thread_.detach();
}

void IoThread::stop() {
  refuse_tasks();
  guard_.reset();
  ctx_.stop();
  if (thread_.joinable()) {
    if (std::this_thread::get_id() == thread_.get_id()) {
      thread_.detach();
      return;
    }
    thread_.join();
  }
  // Tasks submitted after the loop stopped will never run; drop them now so
  // objects they capture (which may own this Engine) are released.
  std::vector<std::function<void()>> dropped;
  {
    std::lock_guard lk(mu_);
    dropped.swap(pending_);
  }
}

// In both, `fn` outlives the lock: if it is refused or enqueue() throws, its
// captures are released unlocked. Their cleanup may submit again.
void IoThread::submit(std::function<void()> fn) {
  std::lock_guard lk(mu_);
  enqueue(fn);
}

bool IoThread::try_submit(std::function<void()> fn) {
  std::lock_guard lk(mu_);
  if (refusing_) return false;
  enqueue(fn);
  return true;
}

void IoThread::enqueue(std::function<void()>& fn) {
  // Without memory, either step throws and leaves `fn` with the caller.
  if (!scheduled_) {
    asio::post(ctx_, [this] { drain(); });  // drain() waits for the lock
    scheduled_ = true;                      // only now: a wakeup is on its way
  }
  pending_.emplace_back();  // if this throws, the wakeup finds nothing, or later tasks
  pending_.back().swap(fn);
}

void IoThread::refuse_tasks() {
  std::lock_guard lk(mu_);
  refusing_ = true;
}

void IoThread::drain() {
  {
    std::lock_guard lk(mu_);
    running_.swap(pending_);
    scheduled_ = false;
  }
  for (auto& fn : running_) {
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
Engine::Engine(unsigned threads) : pid_(static_cast<long>(::getpid())) {
  if (threads == 0) threads = 1;
  threads_.reserve(threads);
  for (unsigned i = 0; i < threads; ++i) {
    threads_.push_back(std::make_unique<IoThread>());
    threads_.back()->start();
  }
}

Engine::~Engine() { stop(); }

bool Engine::inherited() const noexcept { return static_cast<long>(::getpid()) != pid_; }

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
DeferredDeletes& deferred() {
  static auto* d = new DeferredDeletes;
  return *d;
}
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

void Engine::after_fork_child() noexcept {
  // A parent thread may have held these at fork(): start over (leaking the
  // old ones; destroying a locked mutex is undefined).
  auto& d = deferred();
  new (&d.mu) std::mutex;
  new (&d.cv) std::condition_variable;
  d.pending = 0;
  reset_date_cache_after_fork();
}

std::shared_ptr<Engine> Engine::create(unsigned threads) {
  return std::shared_ptr<Engine>(new Engine(threads), [](Engine* e) {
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
      return;
    }
    if (auto blocking = g_blocking.load()) {
      // Join with the runtime lock released; queued tasks are dropped by
      // the delete below, with the lock held again.
      blocking([](void* p) { static_cast<Engine*>(p)->halt(); }, e);
    }
    delete e;
  });
}

bool Engine::on_engine_thread() const noexcept {
  for (auto& t : threads_)
    if (t->in_thread()) return true;
  return false;
}

void Engine::stop() {
  if (inherited()) return;
  std::lock_guard lk(teardown_mu_);
  if (stopped_.exchange(true)) return;
  for (auto& t : threads_) t->stop();
}

void Engine::halt() {
  if (inherited()) return;
  std::lock_guard lk(teardown_mu_);
  for (auto& t : threads_) t->halt();
}

IoThread& Engine::next() noexcept {
  return *threads_[rr_.fetch_add(1, std::memory_order_relaxed) % threads_.size()];
}

// --------------------------------------------------------- CompletionQueue
CompletionQueue::CompletionQueue() {
#if defined(__linux__)
  read_fd_ = write_fd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
#elif !defined(_WIN32)
  int fds[2];
  if (::pipe(fds) == 0) {
    for (int f : fds) {
      ::fcntl(f, F_SETFL, ::fcntl(f, F_GETFL) | O_NONBLOCK);
      ::fcntl(f, F_SETFD, FD_CLOEXEC);
    }
    read_fd_ = fds[0];
    write_fd_ = fds[1];
  }
#endif
}

CompletionQueue::~CompletionQueue() { close(); }

void CompletionQueue::close() {
  // The signal may own whatever owns this queue: release it, after the lock
  // (destroying it can run arbitrary code).
  std::function<void()> signal;
  std::lock_guard lk(mu_);
  signal.swap(signal_);
  if (closed_) return;
  closed_ = true;
#if !defined(_WIN32)
  if (read_fd_ >= 0) ::close(read_fd_);
  if (write_fd_ >= 0 && write_fd_ != read_fd_) ::close(write_fd_);
#endif
  read_fd_ = write_fd_ = -1;
}

void CompletionQueue::set_signal(std::function<void()> fn) {
  std::lock_guard lk(mu_);
  if (!closed_) signal_.swap(fn);  // the old one is destroyed after the lock
}

void CompletionQueue::push(Fn fn) {
  bool do_wake = false;
  {
    std::lock_guard lk(mu_);
    q_.push_back(std::move(fn));
    if (!signaled_) {
      signaled_ = true;
      do_wake = true;
    }
  }
  if (do_wake) wake();
}

void CompletionQueue::wake() {
  std::function<void()> sig;
  {
    std::lock_guard lk(mu_);
    if (signal_) {
      sig = signal_;
    } else {
      // Write under the lock so close() cannot close (and the process reuse)
      // the descriptor in between. The fd is non-blocking: this never waits.
      if (closed_ || write_fd_ < 0) return;
#if defined(__linux__)
      uint64_t one = 1;
      while (::write(write_fd_, &one, sizeof(one)) < 0 && errno == EINTR) {
      }
#elif !defined(_WIN32)
      char b = 1;
      while (::write(write_fd_, &b, 1) < 0 && errno == EINTR) {
      }
#endif
      return;
    }
  }
  sig();  // outside the lock: it may call back into the queue
}

void CompletionQueue::take(std::vector<Fn>& out) {
  std::lock_guard lk(mu_);
  out.swap(q_);
  signaled_ = false;
#if defined(__linux__)
  uint64_t v;
  if (read_fd_ >= 0) (void)!::read(read_fd_, &v, sizeof(v));
#elif !defined(_WIN32)
  char buf[64];
  if (read_fd_ >= 0)
    while (::read(read_fd_, buf, sizeof(buf)) > 0) {
    }
#endif
}

}  // namespace wh
