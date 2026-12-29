// The TLS key log ends with stop_keylog(): its file is closed at once, and a
// line written meanwhile never goes to a file that got the same descriptor.
// A file whose file system reports access for others is refused, new or not.
#include <dlfcn.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include "tls/tls.hpp"

using namespace wh;

static int g_failures = 0;
#define CHECK(c)                                                        \
  do {                                                                  \
    if (!(c)) {                                                         \
      ++g_failures;                                                     \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
    }                                                                   \
  } while (0)

// Stands in for the C library's fstat(). While set, it adds these bits, like a
// file system without Unix permissions, which ignores the mode given to open().
static std::atomic<mode_t> g_reported_bits{0};
extern "C" int fstat(int fd, struct stat* st) {
  static const auto real = reinterpret_cast<int (*)(int, struct stat*)>(::dlsym(RTLD_NEXT, "fstat"));
  if (!real) ::abort();
  const int rc = real(fd, st);
  if (rc == 0) st->st_mode |= g_reported_bits;
  return rc;
}

static const std::string kLine = "DUMMY 00 11";  // no real secret

static std::shared_ptr<TlsContext> context(const std::string& keylog) {
  TlsOptions o;
  o.verify = false;
  o.keylog_file = keylog;
  Error err;
  auto tc = TlsContext::create(o, err);
  if (!tc) std::fprintf(stderr, "%s\n", err.message.c_str());
  return tc;
}

// How many descriptors of this process are open on `path`.
static int descriptors(const std::string& path) {
  struct stat want{}, st{};
  if (::stat(path.c_str(), &want) != 0) return -1;
  int n = 0;
  for (int fd = 0; fd < 1024; ++fd)
    if (::fstat(fd, &st) == 0 && st.st_dev == want.st_dev && st.st_ino == want.st_ino) ++n;
  return n;
}

static std::string read_all(const std::string& path) {
  std::string out;
  char buf[4096];
  size_t n;
  FILE* f = std::fopen(path.c_str(), "rb");
  while (f && (n = std::fread(buf, 1, sizeof(buf), f)) > 0) out.append(buf, n);
  if (f) std::fclose(f);
  return out;
}

static bool only_whole_lines(const std::string& text) {
  const std::string line = kLine + "\n";
  if (text.size() % line.size() != 0) return false;
  for (size_t i = 0; i < text.size(); i += line.size())
    if (text.compare(i, line.size(), line) != 0) return false;
  return true;
}

static void test_stop(const std::string& dir) {
  const std::string path = dir + "/stop.log";
  auto tc = context(path);
  if (!tc) {
    CHECK(tc);
    return;
  }
  tc->write_keylog(kLine.c_str());
  CHECK(descriptors(path) == 1);
  tc->stop_keylog();
  CHECK(descriptors(path) == 0);
  // The number is free again: neither a write nor a second stop may touch its new owner.
  const std::string canary = dir + "/stop.canary";
  const int fd = ::open(canary.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
  tc->write_keylog(kLine.c_str());
  tc->stop_keylog();
  CHECK(::fcntl(fd, F_GETFD) >= 0);
  tc.reset();  // nor may the destructor
  CHECK(::fcntl(fd, F_GETFD) >= 0);
  CHECK(read_all(canary).empty());
  CHECK(read_all(path) == kLine + "\n");
  ::close(fd);
}

static void test_without_stop(const std::string& dir) {
  const std::string path = dir + "/plain.log";
  auto tc = context(path);
  if (!tc) {
    CHECK(tc);
    return;
  }
  tc->write_keylog(kLine.c_str());
  tc.reset();
  CHECK(descriptors(path) == 0);
  CHECK(read_all(path) == kLine + "\n");
  auto none = context("");  // no key log at all
  if (!none) {
    CHECK(none);
    return;
  }
  none->write_keylog(kLine.c_str());
  none->stop_keylog();
  none->stop_keylog();
}

static void test_reported_access_for_others(const std::string& dir) {
  const std::string fresh = dir + "/bits.new", existing = dir + "/bits.old";
  const int fd = ::open(existing.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
  CHECK(fd >= 0 && ::write(fd, "# earlier\n", 10) == 10);
  ::close(fd);
  for (const mode_t bits : {S_IRGRP, S_IROTH, S_IWGRP | S_IWOTH, S_IRWXG | S_IRWXO})
    for (const std::string& path : {fresh, existing}) {  // from the second round on, `fresh` is the refused file
      TlsOptions o;
      o.verify = false;
      o.keylog_file = path;
      Error err;
      g_reported_bits = bits;
      const auto tc = TlsContext::create(o, err);
      g_reported_bits = 0;
      CHECK(!tc && err.message.find("group or others have access") != std::string::npos);
      CHECK(descriptors(path) == 0);
      struct stat st{};
      CHECK(::stat(path.c_str(), &st) == 0 && (st.st_mode & 07777) == 0600);  // it stays as it is ...
      CHECK(read_all(path) == (path == fresh ? "" : "# earlier\n"));          // ... and a new one stays empty
    }
}

// A line on a page that cannot be read until release(): write_keylog() stops in
// the middle, after its check and before the write, for as long as the test wants.
struct HeldLine {
  static inline void* page = nullptr;
  static inline size_t size = 0;
  static inline std::atomic<bool> reached{false}, released{false};

  static void on_fault(int) {  // async-signal-safe: a system call and lock-free atomics
    reached = true;
    while (!released) ::usleep(100);
    if (::mprotect(page, size, PROT_READ) != 0) ::_exit(3);  // then the read is repeated
  }
  HeldLine() {
    size = static_cast<size_t>(::sysconf(_SC_PAGESIZE));
    page = ::mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (page == MAP_FAILED) ::abort();
    std::memcpy(page, kLine.c_str(), kLine.size() + 1);
    reached = released = false;
    struct sigaction sa{};
    sa.sa_handler = on_fault;
    ::sigaction(SIGSEGV, &sa, &old_segv);
    ::sigaction(SIGBUS, &sa, &old_bus);  // macOS
    if (::mprotect(page, size, PROT_NONE) != 0) ::abort();
  }
  ~HeldLine() {
    ::sigaction(SIGSEGV, &old_segv, nullptr);
    ::sigaction(SIGBUS, &old_bus, nullptr);
    ::munmap(page, size);
  }
  const char* c_str() const { return static_cast<const char*>(page); }
  struct sigaction old_segv{}, old_bus{};
};

static void test_stop_during_a_write(const std::string& dir) {
  const std::string path = dir + "/held.log", canary = dir + "/held.canary";
  auto tc = context(path);
  if (!tc) {
    CHECK(tc);
    return;
  }
  HeldLine line;
  std::thread writer([&] { tc->write_keylog(line.c_str()); });
  while (!line.reached) std::this_thread::yield();

  // A child has the descriptor, but not the writer. Nothing in it may wait for one.
  const pid_t pid = ::fork();
  if (pid == 0) {
    ::alarm(10);
    tc->stop_keylog();
    tc->write_keylog(kLine.c_str());
    tc.reset();
    ::_exit(descriptors(path) == 0 ? 0 : 1);  // closed with the context
  }
  int status = -1;
  CHECK(pid > 0 && ::waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);

  tc->stop_keylog();  // does not wait for the writer
  int fds[8];
  for (int& fd : fds) fd = ::open(canary.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
  tc->write_keylog("LATE 00 11");  // another writer in the meantime does not close it either
  line.released = true;
  writer.join();
  CHECK(descriptors(path) == 0);  // by the writer
  CHECK(read_all(canary).empty());
  CHECK(read_all(path) == kLine + "\n");
  for (int fd : fds) {
    CHECK(::fcntl(fd, F_GETFD) >= 0);
    ::close(fd);
  }
}

static void test_concurrent(const std::string& dir, int rounds) {
  constexpr int kWriters = 4, kStoppers = 2, kCanaries = 4;
  for (int round = 0; round < rounds && g_failures == 0; ++round) {
    const std::string path = dir + "/race.log";
    auto tc = context(path);
    if (!tc) {
      CHECK(tc);
      return;
    }
    std::atomic<int> writing{0};
    std::atomic<bool> stop{false}, done{false};
    std::vector<std::thread> writers, stoppers;
    for (int i = 0; i < kWriters; ++i)
      writers.emplace_back([&] {
        tc->write_keylog(kLine.c_str());
        ++writing;
        while (!done) tc->write_keylog(kLine.c_str());
      });
    for (int i = 0; i < kStoppers; ++i)
      stoppers.emplace_back([&] {
        while (!stop) {
        }
        tc->stop_keylog();
      });
    while (writing < kWriters) std::this_thread::yield();
    stop = true;
    // Unrelated files, opened while the stop runs and after it: they take the number that gets free.
    int fds[kCanaries];
    std::string names[kCanaries];
    for (int i = 0; i < kCanaries; ++i) {
      if (i == kCanaries / 2)
        for (auto& t : stoppers) t.join();
      names[i] = dir + "/canary" + std::to_string(i);
      fds[i] = ::open(names[i].c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
      CHECK(fds[i] >= 0);
    }
    for (int i = 0; i < 20; ++i) std::this_thread::yield();
    done = true;
    for (auto& t : writers) t.join();
    CHECK(descriptors(path) == 0);  // though the context is alive
    const std::string text = read_all(path);
    CHECK(text.size() >= kWriters * (kLine.size() + 1) && only_whole_lines(text));
    tc.reset();
    for (int i = 0; i < kCanaries; ++i) {
      CHECK(::fcntl(fds[i], F_GETFD) >= 0);  // nobody else closed it
      ::close(fds[i]);
      CHECK(read_all(names[i]).empty());
      ::unlink(names[i].c_str());
    }
    ::unlink(path.c_str());
  }
}

int main() {
  char tmpl[] = "/tmp/wh_keylog_XXXXXX";
  if (!::mkdtemp(tmpl)) return 1;
  const std::string dir = tmpl;
  test_stop(dir);
  test_without_stop(dir);
  test_reported_access_for_others(dir);
  test_stop_during_a_write(dir);
  test_concurrent(dir, 500);
  for (const char* name :
       {"/stop.log", "/stop.canary", "/plain.log", "/bits.new", "/bits.old", "/held.log", "/held.canary"})
    ::unlink((dir + name).c_str());
  ::rmdir(dir.c_str());
  std::fprintf(stderr, "keylog: %d failure(s)\n", g_failures);
  return g_failures ? 1 : 0;
}
