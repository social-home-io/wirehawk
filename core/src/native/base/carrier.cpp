#include "base/carrier.hpp"

#include <algorithm>
#include <cerrno>
#include <system_error>

#include "base/unwind.hpp"

#if defined(ASIO_HAS_EPOLL) && defined(ASIO_HAS_TIMERFD)
#define WH_CARRIERS 1
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <unistd.h>
#endif

namespace wh {

namespace {
thread_local Carrier* t_carrier = nullptr;
}  // namespace

Carrier* Carrier::current() noexcept { return t_carrier; }

#if defined(WH_CARRIERS)

// ---- asio's private parts. tests/native/test_carrier.cpp fails if an update of asio changes what they do.
namespace {
// An explicit instantiation may name private members: the only way to them without a patch of asio.
template <class Tag, typename Tag::type M>
struct Reveal {
  friend typename Tag::type reveal(Tag) { return M; }
};
using Scheduler = asio::detail::scheduler;
using Reactor = asio::detail::epoll_reactor;
using SchedulerMutex = asio::detail::conditionally_enabled_mutex<asio::detail::mutex>;
struct EpollFd {
  using type = int Reactor::*;
  friend type reveal(EpollFd);
};
template struct Reveal<EpollFd, &Reactor::epoll_fd_>;
struct Mutex {
  using type = SchedulerMutex Scheduler::*;
  friend type reveal(Mutex);
};
template struct Reveal<Mutex, &Scheduler::mutex_>;
struct Interrupted {
  using type = bool Scheduler::*;
  friend type reveal(Interrupted);
};
template struct Reveal<Interrupted, &Scheduler::task_interrupted_>;
struct Queue {
  using type = asio::detail::op_queue<asio::detail::scheduler_operation> Scheduler::*;
  friend type reveal(Queue);
};
template struct Reveal<Queue, &Scheduler::op_queue_>;

int epoll_of(asio::io_context& ctx) { return asio::use_service<Reactor>(ctx).*reveal(EpollFd()); }

// post() makes the reactor readable only while asio believes a thread to wait in it (`task_interrupted_` is
// false). Before the carrier sleeps that has to be so, or a post() from another thread goes unnoticed.
// False: more than the reactor's own entry is in the queue, handlers wait already.
bool arm(asio::io_context& ctx) {
  auto& s = asio::use_service<Scheduler>(ctx);
  SchedulerMutex::scoped_lock lock(s.*reveal(Mutex()));
  auto* front = (s.*reveal(Queue())).front();
  if (!front || asio::detail::op_queue_access::next(front)) return false;
  s.*reveal(Interrupted()) = false;
  return true;
}

// The carrier is awake, and arms every loop before it sleeps: until then a post() needs no system call.
void disarm(asio::io_context& ctx) {
  auto& s = asio::use_service<Scheduler>(ctx);
  SchedulerMutex::scoped_lock lock(s.*reveal(Mutex()));
  s.*reveal(Interrupted()) = true;
}

constexpr int kEvents = 16;
constexpr int kBatch = 128;  // handlers of one loop at a time
}  // namespace

bool Carrier::supported() noexcept { return true; }

Carrier::Carrier(const Engine* engine, size_t loops) : engine_(engine) {
  // So that nothing that moves a loop needs memory.
  leaving_.reserve(loops);
  coming_.reserve(loops);
  loops_.reserve(loops);
  ready_.reserve(std::max<size_t>(loops, kEvents));
  unwatched_.reserve(loops);
  epoll_ = ::epoll_create1(EPOLL_CLOEXEC);
  event_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  epoll_event ev{};
  ev.events = EPOLLIN;
  ev.data.ptr = nullptr;
  if (epoll_ < 0 || event_ < 0 || ::epoll_ctl(epoll_, EPOLL_CTL_ADD, event_, &ev) != 0) {
    const std::error_code ec(errno, std::generic_category());
    if (epoll_ >= 0) ::close(epoll_);
    if (event_ >= 0) ::close(event_);
    throw std::system_error(ec, "an I/O thread");
  }
}

Carrier::~Carrier() {
  quit();
  join();
  if (thread_.joinable()) thread_.detach();  // destroyed on itself, which Engine::create() rules out
  // It never ran (no memory for the threads): nobody else says that they are free.
  for (auto* loop : coming_) free(*loop);
  ::close(epoll_);
  ::close(event_);
}

void Carrier::take_first(IoThread& loop) {
  // The reactor from the start: without its entry in the queue the loop looks busy, and nobody ever sleeps.
  asio::use_service<Reactor>(loop.ctx_).init_task();
  loop.moving_.store(true, std::memory_order_relaxed);  // until its thread has it, nobody moves it on
  loop.carrier_.store(this, std::memory_order_release);
  coming_.push_back(&loop);
  told_.store(true, std::memory_order_relaxed);
}

void Carrier::start() {
  std::lock_guard lk(mu_);  // the thread, and cpu() on another carrier, may be quicker
  thread_ = std::thread([this] { run(); });
  clock_ = CpuClock(thread_.native_handle());
}

void Carrier::hand_over(IoThread& loop, Carrier& to) {
  loop.moving_.store(true, std::memory_order_release);
  {
    std::lock_guard lk(mu_);
    leaving_.emplace_back(&loop, &to);
  }
  tell();
}

void Carrier::adopt(IoThread& loop) {
  {
    std::lock_guard lk(mu_);
    coming_.push_back(&loop);
  }
  tell();
}

void Carrier::quit() {
  {
    std::lock_guard lk(mu_);
    quit_ = true;
  }
  tell();
}

void Carrier::join() {
  if (thread_.joinable() && thread_.get_id() != std::this_thread::get_id()) thread_.join();
}

void Carrier::abandon() {
  if (thread_.joinable()) thread_.detach();
}

void Carrier::tell() {
  told_.store(true, std::memory_order_release);
  const uint64_t one = 1;
  while (::write(event_, &one, sizeof(one)) < 0 && errno == EINTR) {
  }
}

bool Carrier::add(IoThread& loop) {
  epoll_event ev{};
  ev.events = EPOLLIN;
  ev.data.ptr = &loop;
  return ::epoll_ctl(epoll_, EPOLL_CTL_ADD, epoll_of(loop.ctx_), &ev) == 0;
}

void Carrier::watch(IoThread& loop) {
  // Without memory for it: the loop is looked at every millisecond, and this is tried again.
  if (!add(loop)) unwatched_.push_back(&loop);
}

void Carrier::unwatch(IoThread& loop) {
  if (std::erase(unwatched_, &loop) == 0) ::epoll_ctl(epoll_, EPOLL_CTL_DEL, epoll_of(loop.ctx_), nullptr);
}

// At the top of a round: no handler is on the stack. True: the thread ends.
bool Carrier::commands() {
  // Before the lists are read: who adds to them later tells again.
  uint64_t n;
  while (::read(event_, &n, sizeof(n)) < 0 && errno == EINTR) {
  }
  told_.store(false, std::memory_order_relaxed);
  std::unique_lock lk(mu_);
  while (!leaving_.empty()) {
    auto [loop, to] = leaving_.back();
    leaving_.pop_back();
    {
      std::lock_guard ll(loop->carrier_mu_);
      if (loop->settled_) {  // it ends here: whoever ends it counts on that
        loop->moving_.store(false, std::memory_order_release);
        continue;
      }
      loop->carrier_.store(to, std::memory_order_release);
    }
    std::erase(loops_, loop);
    unwatch(*loop);
    lk.unlock();  // two carriers may hand over to each other
    to->adopt(*loop);
    lk.lock();
  }
  for (auto* loop : coming_) {
    loops_.push_back(loop);
    watch(*loop);
    loop->moving_.store(false, std::memory_order_release);
  }
  coming_.clear();
  return quit_;
}

// The last word about a loop: it may be destroyed right after.
void Carrier::let_go(IoThread& loop) {
  std::erase(loops_, &loop);
  unwatch(loop);
  free(loop);
}

void Carrier::free(IoThread& loop) {
  std::lock_guard lk(loop.carrier_mu_);
  loop.carrier_.store(nullptr, std::memory_order_release);
  loop.carrier_cv_.notify_all();
}

bool Carrier::serve(IoThread& loop) {
  loop.thread_id_.store(std::this_thread::get_id(), std::memory_order_relaxed);
  IoThread::set_current(&loop);
  int n = 0;
  for (; n < kBatch; ++n) {
    try {
      if (!loop.ctx_.poll_one()) break;
    }
    // The thread is being cancelled/exited (pthread_exit): let it unwind.
    WH_RETHROW_FORCED_UNWIND
    catch (...) {
      // As on a thread of its own: a handler that threw does not end the loop.
    }
  }
  IoThread::set_current(nullptr);
  loop.thread_id_.store(std::thread::id(), std::memory_order_relaxed);
  return n > 0;
}

void Carrier::run() {
  t_carrier = this;
  // Also if the thread is made to exit in the middle: whoever stops a loop waits for this.
  struct End {
    Carrier& carrier;
    ~End() {
      while (!carrier.loops_.empty()) carrier.let_go(*carrier.loops_.back());
    }
  } end{*this};
  epoll_event events[kEvents];
  auto time = Clock::now();
  for (unsigned busy = 0;;) {
    if (told_.load(std::memory_order_acquire)) {
      if (commands()) return;
      ready_ = loops_;
    }
    bool ran = false;
    for (auto* loop : ready_) {
      if (!serve(*loop)) continue;
      ran = true;
      const auto now = Clock::now();
      loop->busy_.fetch_add(std::chrono::nanoseconds(now - std::exchange(time, now)).count(),
                            std::memory_order_relaxed);
    }
    for (size_t i = loops_.size(); i--;)
      if (loops_[i]->ctx_.stopped()) {
        std::erase(ready_, loops_[i]);
        let_go(*loops_[i]);
      }
    if (ran) {
      // What was ready probably is again. The others wait for one more round at most.
      if (++busy % 2 == 0) ready_ = loops_;
      continue;
    }
    ready_.clear();
    for (auto* loop : loops_)
      // A stop() before the arming woke nobody.
      if (!arm(loop->ctx_) || loop->ctx_.stopped()) ready_.push_back(loop);
    if (ready_.empty()) {
      const int n = ::epoll_wait(epoll_, events, kEvents, unwatched_.empty() ? -1 : 1);
      for (int i = 0; i < n; ++i)
        if (auto* loop = static_cast<IoThread*>(events[i].data.ptr))
          ready_.push_back(loop);
        else  // even if `told_` was cleared since: until somebody reads it, the eventfd wakes this thread
          told_.store(true, std::memory_order_relaxed);
      if (!unwatched_.empty()) {
        std::erase_if(unwatched_, [this](IoThread* loop) { return add(*loop); });  // keeps its memory
        ready_ = loops_;
      }
    }
    for (auto* loop : loops_) disarm(loop->ctx_);
    time = Clock::now();
  }
}

#else

bool Carrier::supported() noexcept { return false; }
Carrier::Carrier(const Engine* engine, size_t) : engine_(engine) {}
Carrier::~Carrier() = default;
void Carrier::take_first(IoThread&) {}
void Carrier::start() {}
void Carrier::hand_over(IoThread&, Carrier&) {}
void Carrier::quit() {}
void Carrier::join() {}
void Carrier::abandon() {}

#endif

}  // namespace wh
