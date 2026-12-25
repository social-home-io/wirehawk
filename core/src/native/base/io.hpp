// wirehawk core: I/O threads and the completion queue that hands work back
// to the language runtime (Python) thread.
#pragma once

#include <asio.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace wh {

// One event loop running on one OS thread. Every connection lives on exactly
// one IoThread, so protocol state needs no locking.
class IoThread {
 public:
  IoThread();
  ~IoThread();
  IoThread(const IoThread&) = delete;
  IoThread& operator=(const IoThread&) = delete;

  asio::io_context& context() noexcept { return ctx_; }
  asio::any_io_executor executor() { return ctx_.get_executor(); }

  // Thread-safe: run `fn` on this I/O thread. Submissions made while the
  // thread is busy are coalesced into a single wakeup. If it throws (out of
  // memory), `fn` is gone and never runs; later submissions are not affected.
  void submit(std::function<void()> fn);
  // submit(), unless the loop was told to stop: then `fn` is destroyed here,
  // unrun, and the result is false. For a task that owns the engine (in the
  // queue of a stopped loop it would keep it alive) or that somebody waits for.
  // Throws like submit().
  bool try_submit(std::function<void()> fn);
  // Relaxed is enough: only the I/O thread itself can observe its own id
  // (any other thread sees the default id or the I/O thread's, never its own).
  bool in_thread() const noexcept { return std::this_thread::get_id() == thread_id_.load(std::memory_order_relaxed); }

  void start();
  void stop();
  // Stop the loop and join the thread without dropping queued tasks (they
  // may own objects that must be released elsewhere, see Engine teardown).
  void halt();
  // Stop the loop and detach the thread (process exit: never wait).
  void abandon();

 private:
  void drain();
  void refuse_tasks();
  void enqueue(std::function<void()>& fn);  // with mu_ held; takes `fn` unless it throws

  asio::io_context ctx_;
  asio::executor_work_guard<asio::io_context::executor_type> guard_;
  std::thread thread_;
  // Written by the I/O thread when it starts, read from any thread.
  std::atomic<std::thread::id> thread_id_{};
  std::mutex mu_;
  std::vector<std::function<void()>> pending_;
  std::vector<std::function<void()>> running_;
  bool scheduled_ = false;
  bool refusing_ = false;  // the loop was told to stop, see try_submit()
};

class Engine : public std::enable_shared_from_this<Engine> {
 public:
  explicit Engine(unsigned threads);
  ~Engine();

  // Preferred factory. The returned pointer's deleter never destroys the
  // engine on one of its own I/O threads (which would free the io_context
  // the thread is still running): if the last reference is dropped there,
  // destruction is handed to a short-lived helper thread.
  static std::shared_ptr<Engine> create(unsigned threads);
  bool on_engine_thread() const noexcept;

  IoThread& next() noexcept;
  IoThread& at(size_t i) noexcept { return *threads_[i % threads_.size()]; }
  size_t size() const noexcept { return threads_.size(); }
  // Stop the loops, join the threads and drop queued tasks. Idempotent.
  void stop();
  // Stop the loops and join the threads, keeping queued tasks (they are
  // dropped by stop() or the destructor). Not from an engine thread. Terminal:
  // what is pending is neither run nor reported as failed (see "Terminal halt"
  // in docs/development.md).
  void halt();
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
  bool inherited() const noexcept;
  // Call in the child right after fork(): re-initialises process-wide
  // native state whose locks a parent thread may have held.
  static void after_fork_child() noexcept;

 private:
  std::vector<std::unique_ptr<IoThread>> threads_;
  const long pid_;
  std::atomic<size_t> rr_{0};
  std::atomic<bool> stopped_{false};
  std::mutex teardown_mu_;  // serializes stop() / halt() (never taken on I/O threads)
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
// wakeup to read (the second take() of every drain).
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
  void close();

 private:
  void write_fd() noexcept;  // mu_ held
  void read_fd() noexcept;   // mu_ held
  std::mutex mu_;
  std::vector<Fn> q_;
  bool signaled_ = false;
  bool closed_ = false;
  bool fd_written_ = false;  // the descriptor holds a wakeup that take() has to read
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
