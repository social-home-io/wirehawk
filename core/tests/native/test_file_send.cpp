// FileWorkers and send_file_part without a server.
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <csignal>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <memory>
#include <string>
#include <thread>

#include "server/file_send.hpp"

using namespace wh;
using State = FileProgress::State;

#define CHECK(x)                                                     \
  do {                                                               \
    if (!(x)) {                                                      \
      std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x);   \
      std::exit(1);                                                  \
    }                                                                \
  } while (0)

static bool wait_for(const std::function<bool()>& f) {
  for (int i = 0; i < 500 && !f(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
  return f();
}

static int temp_file(const std::string& data) {
  char name[] = "/tmp/wh_file_sendXXXXXX";
  int fd = ::mkstemp(name);
  CHECK(fd >= 0);
  ::unlink(name);
  CHECK(::write(fd, data.data(), data.size()) == static_cast<ssize_t>(data.size()));
  return fd;
}

struct Pair {
  int fd[2];
  Pair() {
    CHECK(::socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    CHECK(::fcntl(fd[0], F_SETFL, O_NONBLOCK) == 0);
    int size = 64 * 1024;  // macOS defaults to 8 KiB, less than the budget below
    for (int end : fd)
      for (int option : {SO_SNDBUF, SO_RCVBUF})
        CHECK(::setsockopt(end, SOL_SOCKET, option, &size, sizeof(size)) == 0);
  }
  std::string take(size_t n) {
    std::string out(n, '\0');
    size_t got = 0;
    while (got < n) {
      ssize_t r = ::read(fd[1], out.data() + got, n - got);
      CHECK(r > 0);
      got += static_cast<size_t>(r);
    }
    return out;
  }
};

static void transfer(bool copy) {
  std::string data(4000000, 'x');
  for (size_t i = 0; i < data.size(); ++i) data[i] = static_cast<char>(i * 31 >> 3);
  Pair p;
  FileBody f(temp_file(data), 1000, 250000, 4096);
  f.sock = p.fd[0];
  f.copy = copy;
  std::string got;
  bool more = false;
  for (;;) {
    int64_t before = f.offset;
    auto r = send_file_part(f, 20000);
    got += p.take(static_cast<size_t>(f.offset - before));
    more |= r.state == State::more;
    if (r.state == State::done) break;
    CHECK(r.state == State::more || r.state == State::blocked);
  }
  CHECK(more);
  CHECK(got == data.substr(1000, 250000));
  // Nobody reads: the socket fills up long before the file ends. Then the peer vanishes.
  f.remaining = 1 << 30;
  f.offset = 0;
  auto r = send_file_part(f, 1 << 30);
  while (r.state == State::more) r = send_file_part(f, 1 << 30);
  CHECK(r.state == State::blocked);
  ::close(p.fd[1]);
  f.offset = 0;
  r = send_file_part(f, 1000);
  CHECK(r.state == State::write_failed && (r.error == EPIPE || r.error == ECONNRESET || r.error == ENOTCONN));
}

int main() {
  ::signal(SIGPIPE, SIG_IGN);  // send_file_part() runs on this thread, not on a worker
  transfer(false);
  transfer(true);
  {
    Pair p;
    FileBody f(temp_file("abc"), 0, 10, 4096);
    f.sock = p.fd[0];
    CHECK(send_file_part(f, 100).state == State::truncated);
    CHECK(p.take(3) == "abc");
    ::close(p.fd[1]);
  }
#if defined(__linux__)
  {  // procfs files have no splice support: pread() and send()
    Pair p;
    FileBody f(::open("/proc/self/maps", O_RDONLY), 0, 64, 4096);
    f.sock = p.fd[0];
    CHECK(send_file_part(f, 100).state == State::done);
    CHECK(p.take(64).size() == 64);
    ::close(p.fd[1]);
  }
#endif
  {
    Pair p;
    FileBody f(::open("/", O_RDONLY), 0, 10, 4096);  // a directory cannot be read
    f.sock = p.fd[0];
    auto r = send_file_part(f, 100);
    CHECK(r.state == State::read_failed && r.error == EISDIR);
    ::close(p.fd[1]);
  }
  {  // no more than `threads` jobs at once; queued jobs still run after the pool is gone
    std::atomic<int> running{0}, most{0}, ran{0};
    {
      FileWorkers w(2);
      for (int i = 0; i < 20; ++i)
        CHECK(w.post([&] {
          int now = ++running;
          int seen = most.load();
          while (now > seen && !most.compare_exchange_weak(seen, now)) {
          }
          std::this_thread::sleep_for(std::chrono::milliseconds(2));
          --running;
          ++ran;
        }));
    }
    CHECK(wait_for([&] { return ran == 20; }));
    CHECK(most == 2);
  }
  {  // a job may own the last reference to its pool
    auto w = std::make_shared<FileWorkers>(1);
    std::atomic<bool> ran{false};
    auto* raw = w.get();
    CHECK(raw->post([w = std::move(w), &ran] { ran = true; }));
    CHECK(wait_for([&] { return ran.load(); }));
  }
  std::puts("ok");
}
