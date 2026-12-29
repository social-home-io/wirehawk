#include "server/file_send.hpp"

#include <signal.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/sendfile.h>
#endif

#include <algorithm>
#include <cerrno>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <system_error>
#include <thread>

namespace wh {

// ------------------------------------------------------------- FileWorkers
struct FileWorkers::State {
  explicit State(unsigned n) : limit(std::max(1u, n)), pid(::getpid()) {}
  std::mutex mu;
  std::condition_variable cv;
  std::deque<std::function<void()>> queue;
  const unsigned limit;
  unsigned threads = 0;
  unsigned idle = 0;
  bool stopped = false;
  const pid_t pid;
};

FileWorkers::FileWorkers(unsigned threads) : st_(std::make_shared<State>(threads)) {}

FileWorkers::~FileWorkers() {
  if (st_->pid != ::getpid()) {
    // fork() child: a parent thread may have held the lock, and destroying a
    // condition variable with phantom waiters can hang. Leak the state.
    new std::shared_ptr<State>(st_);
    return;
  }
  {
    std::lock_guard lk(st_->mu);
    st_->stopped = true;
  }
  st_->cv.notify_all();
}

bool FileWorkers::post(std::function<void()> job) {
  const auto st = st_;  // the job may own the pool and destroy it at once
  if (st->pid != ::getpid()) return false;
  {
    std::lock_guard lk(st->mu);
    st->queue.push_back(std::move(job));
    if (st->queue.size() > st->idle && st->threads < st->limit) {
      // New threads inherit the mask: process signals go to the runtime's
      // threads, and SIGPIPE (sendfile() has no MSG_NOSIGNAL) to nobody.
      sigset_t block, old;
      sigfillset(&block);
      for (int sig : {SIGSEGV, SIGBUS, SIGFPE, SIGILL, SIGABRT, SIGTRAP}) sigdelset(&block, sig);
      pthread_sigmask(SIG_SETMASK, &block, &old);
      try {
        std::thread([st] { run(st); }).detach();
        ++st->threads;
      } catch (const std::system_error&) {  // out of threads: the running ones do the work
      } catch (const std::bad_alloc&) {     // the same
      }
      pthread_sigmask(SIG_SETMASK, &old, nullptr);
      if (!st->threads) {
        job = std::move(st->queue.back());  // destroyed by the caller, outside the lock
        st->queue.pop_back();
        return false;
      }
    }
  }
  st->cv.notify_one();
  return true;
}

void FileWorkers::run(const std::shared_ptr<State>& st) {
  std::unique_lock lk(st->mu);
  for (;;) {
    ++st->idle;
    st->cv.wait(lk, [&] { return st->stopped || !st->queue.empty(); });
    --st->idle;
    if (st->queue.empty()) return;  // stopped and drained
    {
      auto job = std::move(st->queue.front());
      st->queue.pop_front();
      lk.unlock();
      job();
    }  // destroyed without the lock: it may own the pool, or post again
    lk.lock();
  }
}

// ---------------------------------------------------------------- FileBody
FileBody::~FileBody() {
  if (sock >= 0) ::close(sock);
  try {
    if (workers && workers->post([fd = fd] { ::close(fd); })) return;
  } catch (const std::bad_alloc&) {
  }
  ::close(fd);
}

namespace {
using St = FileProgress::State;

// One system call (or read + send); bytes sent, or -1 with `out` set.
ssize_t send_some(FileBody& f, size_t n, FileProgress& out) noexcept {
  const auto socket_error = [&out] {
    out = errno == EAGAIN || errno == EWOULDBLOCK ? FileProgress{St::blocked} : FileProgress{St::write_failed, errno};
    return ssize_t{-1};
  };
  if (!f.copy) {
#if defined(__linux__)
    off_t off = static_cast<off_t>(f.offset);
    ssize_t sent;
    do {
      sent = ::sendfile(f.sock, f.fd, &off, n);
    } while (sent < 0 && errno == EINTR);
    if (sent >= 0) return sent;
#elif defined(__APPLE__)
    off_t len;
    int rc;
    do {
      len = static_cast<off_t>(n);
      rc = ::sendfile(f.fd, f.sock, static_cast<off_t>(f.offset), &len, nullptr, 0);
    } while (rc < 0 && errno == EINTR && len == 0);
    // EAGAIN and EINTR report a partial transfer in `len`.
    if (rc == 0 || ((errno == EAGAIN || errno == EINTR) && len > 0)) return static_cast<ssize_t>(len);
#else
    errno = ENOSYS;
#endif
    if (errno == EIO) {
      out = {St::read_failed, errno};
      return -1;
    }
    if (errno != EINVAL && errno != ENOSYS && errno != EOPNOTSUPP && errno != ENOTSUP) return socket_error();
    f.copy = true;
  }
  char buf[64 * 1024];
  ssize_t got;
  do {
    got = ::pread(f.fd, buf, std::min(n, sizeof(buf)), static_cast<off_t>(f.offset));
  } while (got < 0 && errno == EINTR);
  if (got < 0) out = {St::read_failed, errno};
  if (got <= 0) return got;
  ssize_t sent;
  do {
#ifdef MSG_NOSIGNAL
    sent = ::send(f.sock, buf, static_cast<size_t>(got), MSG_NOSIGNAL);
#else
    sent = ::send(f.sock, buf, static_cast<size_t>(got), 0);
#endif
  } while (sent < 0 && errno == EINTR);
  return sent < 0 ? socket_error() : sent;
}
}  // namespace

FileProgress send_file_part(FileBody& f, uint64_t budget) noexcept {
  FileProgress out;
  while (f.remaining) {
    if (!budget) return {St::more};
    ssize_t sent = send_some(f, static_cast<size_t>(std::min<uint64_t>({f.remaining, budget, f.chunk})), out);
    if (sent < 0) return out;
    if (sent == 0) return {St::truncated};
    f.offset += sent;
    f.remaining -= static_cast<uint64_t>(sent);
    budget -= static_cast<uint64_t>(sent);
  }
  return {St::done};
}

}  // namespace wh
