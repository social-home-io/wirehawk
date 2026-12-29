// Unix domain socket listeners: they come and go on a running server, their
// requests carry the listener's id, their connections count against
// max_connections, and the socket file is removed by its owner only.
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <csignal>
#include <mutex>
#include <vector>

#include "test_h2_common.hpp"

using namespace wh;
using namespace wh::test;

#if defined(__SANITIZE_THREAD__)
#define WH_TEST_TSAN 1
#elif defined(__has_feature)
#define WH_TEST_TSAN __has_feature(thread_sanitizer)
#else
#define WH_TEST_TSAN 0
#endif

#ifdef __linux__
// Older glibc rejects AT_SYMLINK_NOFOLLOW even on a socket.
static thread_local bool emulate_old_glibc = false;
extern "C" int __real_fchmodat(int, const char*, mode_t, int);
extern "C" int __wrap_fchmodat(int dir, const char* path, mode_t mode, int flags) {
  if (emulate_old_glibc && (flags & AT_SYMLINK_NOFOLLOW)) {
    errno = ENOTSUP;
    return -1;
  }
  return __real_fchmodat(dir, path, mode, flags);
}
#endif

namespace {

template <class Pred>
bool wait_for(Pred pred, int timeout_ms = 5000) {
  auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (!pred()) {
    if (std::chrono::steady_clock::now() >= deadline) return false;
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  return true;
}

struct TempDir {
  std::string path;
  TempDir() {
    char tmpl[] = "/tmp/wh-unix-XXXXXX";
    CHECK(::mkdtemp(tmpl) != nullptr);
    path = tmpl;
  }
  ~TempDir() { run_cmd("rm -rf " + path); }
  std::string file(const char* name) const { return path + "/" + name; }
};

bool exists(const std::string& path) {
  struct stat st{};
  return ::lstat(path.c_str(), &st) == 0;
}

unsigned mode_of(const std::string& path) {
  struct stat st{};
  CHECK(::lstat(path.c_str(), &st) == 0);
  return st.st_mode & 0777;
}

struct Client {
  int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  bool connected = false;
  explicit Client(const std::string& path) {
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    std::memcpy(a.sun_path, path.data(), path.size());
    connected = ::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0;
  }
  // The same over TCP, to compare.
  explicit Client(uint16_t port) {
    ::close(fd);
    fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    connected = ::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0;
  }
  ~Client() { close(); }
  uint16_t local_port() const {
    sockaddr_in a{};
    socklen_t n = sizeof(a);
    CHECK(::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &n) == 0);
    return ntohs(a.sin_port);
  }
  Client(const Client&) = delete;
  Client& operator=(const Client&) = delete;
  void close() {
    if (fd >= 0) ::close(std::exchange(fd, -1));
  }
  // The server closed the connection, after whatever it still had to send.
  bool closed(int timeout_ms = 5000) const {
    for (;;) {
      pollfd p{fd, POLLIN, 0};
      char buf[4096];
      if (::poll(&p, 1, timeout_ms) <= 0) return false;
      if (::recv(fd, buf, sizeof(buf), 0) <= 0) return true;
    }
  }
  void send(std::string_view data) const {
    CHECK(::send(fd, data.data(), data.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(data.size()));
  }
  // The body of the answer to one request.
  std::string get(const char* target = "/") const {
    send(std::string("GET ") + target + " HTTP/1.1\r\nHost: x\r\n\r\n");
    std::string got;
    size_t head = std::string::npos;
    for (;;) {
      head = got.find("\r\n\r\n");
      if (head != std::string::npos) {
        auto cl = got.find("Content-Length: ");
        size_t n = cl == std::string::npos ? 0 : std::stoul(got.substr(cl + 16));
        if (got.size() >= head + 4 + n) return got.substr(head + 4, n);
      }
      pollfd p{fd, POLLIN, 0};
      char buf[4096];
      if (::poll(&p, 1, 5000) <= 0) return "<timeout>";
      ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
      if (n <= 0) return "<closed>";
      got.append(buf, static_cast<size_t>(n));
    }
  }
};

// Answers with what the exchange says about its connection.
void who(std::shared_ptr<Exchange> ex) {
  ex->respond(200, {},
              Payload::from_string(std::to_string(ex->peer.listener) + " " + ex->peer.address + " " +
                                   std::to_string(ex->peer.port)),
              nullptr);
}

struct Held {
  std::mutex mu;
  std::vector<std::shared_ptr<Exchange>> exchanges;
  void take(std::shared_ptr<Exchange> ex) {
    std::lock_guard lk(mu);
    exchanges.push_back(std::move(ex));
  }
  size_t size() {
    std::lock_guard lk(mu);
    return exchanges.size();
  }
  void answer() {
    std::lock_guard lk(mu);
    for (auto& ex : exchanges) ex->respond(200, {}, Payload::from_string("late"), nullptr);
    exchanges.clear();
  }
};

std::string tcp_get(uint16_t port) {
  return run_cmd("curl -s --max-time 5 http://127.0.0.1:" + std::to_string(port) + "/");
}

UnixListenSpec spec_for(const std::string& path, unsigned mode = 0600) {
  UnixListenSpec spec;
  spec.path = path;
  spec.mode = mode;
  return spec;
}

void close_and_wait(Server& server, uint32_t id, double grace, bool expect = true) {
  std::promise<void> p;
  CHECK(server.close_unix(id, grace, [&p] { p.set_value(); }) == expect);
  CHECK(p.get_future().wait_for(std::chrono::seconds(10)) == std::future_status::ready);
}

#ifdef __linux__
void test_mode_on_older_glibc() {
  TempDir dir;
  auto engine = Engine::create(1);
  TestServer srv(engine, {}, who);
  const auto path = dir.file("old-libc.sock");
  uint32_t id = 0;
  emulate_old_glibc = true;
  auto error = srv.server->listen_unix(spec_for(path, 0660), id);
  emulate_old_glibc = false;
  CHECK(!error);
  if (!error) {
    CHECK_EQ(mode_of(path), 0660u);
    close_and_wait(*srv.server, id, 0);
  }
}
#endif

void test_listener_on_a_running_server() {
  TempDir dir;
  auto engine = Engine::create(2);
  TestServer srv(engine, {}, who);
  const std::string a = dir.file("a.sock"), b = dir.file("b.sock");
  uint32_t first = 0, second = 0;
  ::umask(0);  // the mode is set, not left to the umask
  CHECK(!srv.server->listen_unix(spec_for(a), first));
  CHECK(!srv.server->listen_unix(spec_for(b, 0660), second));
  ::umask(022);
  CHECK(first != 0 && second != 0 && first != second);
  CHECK_EQ(mode_of(a), 0600u);
  CHECK_EQ(mode_of(b), 0660u);

  Client ca(a), cb(b);
  CHECK(ca.connected && cb.connected);
  CHECK_EQ(ca.get(), std::to_string(first) + " :: 0");
  CHECK_EQ(cb.get(), std::to_string(second) + " :: 0");
  CHECK_EQ(ca.get(), std::to_string(first) + " :: 0");  // keep-alive
  CHECK(wait_for([&] { return srv.server->core()->connection_count(first) == 1; }));
  CHECK_EQ(srv.server->core()->connection_count(second), size_t{1});
  CHECK_EQ(srv.server->core()->connection_count(), size_t{2});

  // Closing one: its file and its (idle) connection go, the other and the server stay.
  close_and_wait(*srv.server, first, 5.0);
  CHECK(!exists(a));
  CHECK(exists(b));
  CHECK(ca.closed());
  CHECK(!Client(a).connected);
  CHECK_EQ(srv.server->core()->connection_count(first), size_t{0});
  CHECK_EQ(cb.get(), std::to_string(second) + " :: 0");
  close_and_wait(*srv.server, first, 5.0, /*expect=*/false);  // closed already

  // The path is free again, and the new listener has an id of its own.
  uint32_t third = 0;
  CHECK(!srv.server->listen_unix(spec_for(a), third));
  CHECK(third != first && third != second && third != 0);
  CHECK_EQ(Client(a).get(), std::to_string(third) + " :: 0");

  srv.stop();
  CHECK(!exists(a));
  CHECK(!exists(b));
  uint32_t late = 0;
  Error e = srv.server->listen_unix(spec_for(a), late);
  CHECK(e.kind == ErrorKind::closed);
  CHECK(!exists(a));
}

// The tag is the listener's identity for the application: every exchange has its own listener's, also one
// that is asked after the listener closed and another one got its path, and nothing keeps it afterwards.
void test_tag_lives_as_long_as_its_exchanges() {
  TempDir dir;
  auto engine = Engine::create(2);
  auto held = std::make_shared<Held>();
  TestServer srv(engine, {}, [held](std::shared_ptr<Exchange> ex) { held->take(std::move(ex)); });
  const std::string path = dir.file("a.sock");

  auto first_tag = std::make_shared<const int>(1);
  auto second_tag = std::make_shared<const int>(2);
  std::weak_ptr<const int> first_weak = first_tag, second_weak = second_tag;
  UnixListenSpec spec = spec_for(path);
  spec.tag = first_tag;
  uint32_t first = 0, second = 0;
  CHECK(!srv.server->listen_unix(spec, first));
  spec = {};
  Client a(path);
  CHECK(a.connected);
  a.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
  CHECK(wait_for([&] { return held->size() == 1; }));
  close_and_wait(*srv.server, first, 0.0);

  spec = spec_for(path);
  spec.tag = second_tag;
  CHECK(!srv.server->listen_unix(spec, second));
  spec = {};
  Client b(path);
  CHECK(b.connected);
  b.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
  CHECK(wait_for([&] { return held->size() == 2; }));
  {
    std::lock_guard lk(held->mu);
    CHECK(held->exchanges[0]->peer.listener_tag == first_tag);
    CHECK(held->exchanges[1]->peer.listener_tag == second_tag);
    CHECK(held->exchanges[0]->peer.listener != 0 && held->exchanges[1]->peer.listener != 0);
  }
  first_tag.reset();
  second_tag.reset();
  CHECK(!first_weak.expired());  // its exchange has it, though listener and connection are gone
  CHECK(!second_weak.expired());
  srv.stop();
  CHECK(!first_weak.expired());
  CHECK(!second_weak.expired());
  {
    std::lock_guard lk(held->mu);
    held->exchanges.clear();
  }
  CHECK(wait_for([&] { return first_weak.expired() && second_weak.expired(); }));
}

void test_listener_before_start() {
  TempDir dir;
  auto engine = Engine::create(1);
  Server server(engine, {}, who);
  const std::string path = dir.file("a.sock");
  uint32_t id = 0;
  CHECK(!server.listen_unix(spec_for(path), id));
  Client early(path);  // queued by the kernel until the server starts
  CHECK(early.connected);
  server.start();
  CHECK_EQ(early.get(), std::to_string(id) + " :: 0");
  std::promise<void> p;
  server.stop(1.0, [&p] { p.set_value(); });
  p.get_future().wait();
  CHECK(!exists(path));
}

void test_tcp_is_listener_zero() {
  TempDir dir;
  auto engine = Engine::create(1);
  TestServer srv(engine, {}, who);
  uint32_t id = 0;
  CHECK(!srv.server->listen_unix(spec_for(dir.file("a.sock")), id));
  const std::string got = tcp_get(srv.port);
  if (!got.empty()) CHECK(got.rfind("0 127.0.0.1 ", 0) == 0);  // without curl: nothing to compare
  // Closing the Unix listener leaves the TCP one alone.
  close_and_wait(*srv.server, id, 1.0);
  if (!got.empty()) CHECK(tcp_get(srv.port).rfind("0 127.0.0.1 ", 0) == 0);
  srv.stop();
}

void test_grace_and_force_close() {
  TempDir dir;
  auto engine = Engine::create(2);
  auto held = std::make_shared<Held>();
  TestServer srv(engine, {}, [held](std::shared_ptr<Exchange> ex) { held->take(std::move(ex)); });
  const std::string path = dir.file("a.sock");
  uint32_t id = 0;
  CHECK(!srv.server->listen_unix(spec_for(path), id));

  // Answered within the grace period: the close waits for it.
  {
    Client c(path);
    c.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK(wait_for([&] { return held->size() == 1; }));
    std::promise<void> done;
    auto finished = done.get_future();
    CHECK(srv.server->close_unix(id, 5.0, [&done] { done.set_value(); }));
    CHECK(!exists(path));
    CHECK(finished.wait_for(std::chrono::milliseconds(200)) == std::future_status::timeout);
    held->answer();
    CHECK(finished.wait_for(std::chrono::seconds(5)) == std::future_status::ready);
    CHECK(c.closed());
  }

  // Not answered: force-closed when the grace period is over.
  CHECK(!srv.server->listen_unix(spec_for(path), id));
  {
    Client c(path);
    c.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK(wait_for([&] { return held->size() == 1; }));
    auto started = std::chrono::steady_clock::now();
    close_and_wait(*srv.server, id, 0.2);
    auto took = std::chrono::steady_clock::now() - started;
    CHECK(took >= std::chrono::milliseconds(200) && took < std::chrono::seconds(5));
    CHECK(c.closed());
    held->answer();  // too late: goes nowhere
  }
  srv.stop();
}

void test_connection_limit_counts_unix_connections() {
  TempDir dir;
  auto engine = Engine::create(1);
  ServerConfig cfg;
  cfg.limits.max_connections = 2;
  cfg.limits.max_connections_per_client = 1;  // not for peers without an address
  TestServer srv(engine, cfg, who);
  const std::string path = dir.file("a.sock");
  uint32_t id = 0;
  CHECK(!srv.server->listen_unix(spec_for(path), id));
  Client one(path), two(path), three(path);
  CHECK_EQ(one.get(), std::to_string(id) + " :: 0");
  CHECK_EQ(two.get(), std::to_string(id) + " :: 0");
  CHECK(three.closed());
  CHECK(srv.server->core()->connections->full());
  one.close();
  CHECK(wait_for([&] { return !srv.server->core()->connections->full(); }));
  CHECK_EQ(Client(path).get(), std::to_string(id) + " :: 0");
  srv.stop();
  CHECK(wait_for([&] { return !srv.server->core()->connections->full(); }));
}

void test_paths_in_the_way() {
  TempDir dir;
  auto engine = Engine::create(1);
  TestServer srv(engine, {}, who);
  uint32_t id = 0;

  // An ordinary file is never replaced.
  const std::string file = dir.file("file");
  run_cmd("echo precious > " + file);
  Error e = srv.server->listen_unix(spec_for(file), id);
  CHECK(e.kind == ErrorKind::bind);
  CHECK_EQ(e.os_errno, EEXIST);
  CHECK_EQ(run_cmd("cat " + file), std::string("precious\n"));

  // Neither is a socket that somebody listens on.
  const std::string live = dir.file("live.sock");
  uint32_t live_id = 0;
  CHECK(!srv.server->listen_unix(spec_for(live), live_id));
  auto other_engine = Engine::create(1);
  TestServer other(other_engine, {}, who);
  e = other.server->listen_unix(spec_for(live), id);
  CHECK(e.kind == ErrorKind::bind);
  CHECK_EQ(e.os_errno, EADDRINUSE);
  CHECK_EQ(Client(live).get(), std::to_string(live_id) + " :: 0");
  // Nor the same path a second time on the same server.
  e = srv.server->listen_unix(spec_for(live), id);
  CHECK_EQ(e.os_errno, EADDRINUSE);
  other.stop();
  CHECK(exists(live));  // the other server never owned it

  // A socket nobody listens on any more is replaced.
  const std::string stale = dir.file("stale.sock");
  {
    int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    std::memcpy(a.sun_path, stale.data(), stale.size());
    CHECK(::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0);
    ::close(fd);
  }
  CHECK(exists(stale));
  CHECK(!srv.server->listen_unix(spec_for(stale), id));
  CHECK_EQ(Client(stale).get(), std::to_string(id) + " :: 0");

  // Paths that cannot be a socket's.
  CHECK(srv.server->listen_unix(spec_for("relative.sock"), id).kind == ErrorKind::invalid);
  CHECK(srv.server->listen_unix(spec_for(""), id).kind == ErrorKind::invalid);
  CHECK(srv.server->listen_unix(spec_for(dir.file(std::string(200, 'x').c_str())), id).kind == ErrorKind::invalid);
  CHECK(srv.server->listen_unix(spec_for(dir.file("m.sock"), 01777), id).kind == ErrorKind::invalid);
  e = srv.server->listen_unix(spec_for(dir.file("missing/a.sock")), id);
  CHECK(e.kind == ErrorKind::bind);
  CHECK_EQ(e.os_errno, ENOENT);
  srv.stop();
}

void test_only_the_own_file_is_removed() {
  TempDir dir;
  auto engine = Engine::create(1);
  TestServer srv(engine, {}, who);
  const std::string path = dir.file("a.sock");
  uint32_t id = 0;
  CHECK(!srv.server->listen_unix(spec_for(path), id));
  // Somebody put another file there since.
  CHECK(::unlink(path.c_str()) == 0);
  run_cmd("echo theirs > " + path);
  close_and_wait(*srv.server, id, 1.0);
  CHECK_EQ(run_cmd("cat " + path), std::string("theirs\n"));

  // A fork() child that lets go of the server leaves the parent's socket alone.
  const std::string kept = dir.file("kept.sock");
  CHECK(!srv.server->listen_unix(spec_for(kept), id));
  pid_t pid = ::fork();
  if (pid == 0) {
    ::alarm(10);  // a child that hangs fails the test, it does not stop it
    srv.server.reset();
    ::_exit(0);
  }
  int status = 0;
  CHECK(::waitpid(pid, &status, 0) == pid);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  CHECK(exists(kept));
  CHECK_EQ(Client(kept).get(), std::to_string(id) + " :: 0");

  // Dropped without stop(): the file goes with the server.
  srv.server.reset();
  CHECK(!exists(kept));
}

// The I/O threads of the parent do not exist in a fork() child, and one of
// them may have held the lock of its task queue, of its io_context or of the
// connections at the moment of the fork. Whatever a child does with what it
// was handed (let go of the server, stop it, close a listener, answer or drop
// a request) must not take them: it would wait for ever. The threads are kept
// busy with their queues, so that a fork catches them inside often (letting
// go hung about one child in twenty-five, stop() and close_unix() one in five).
void spin(IoThread& io, const std::shared_ptr<std::atomic<bool>>& stop) {
  io.submit([&io, stop] {
    if (!stop->load()) spin(io, stop);
  });
}

struct Forked {
  int forks = 0, hung = 0, failed = 0;
};

// Up to `forks` children, one after the other, each with three seconds for
// `child`, which says by returning that all was as it should be. Ends with
// the first that hangs, and after twenty seconds.
template <class F>
Forked fork_children(int forks, F child) {
  Forked r;
  const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(20);
  while (r.forks < forks && !r.hung && std::chrono::steady_clock::now() < end) {
    pid_t pid = ::fork();
    if (pid == 0) {
      ::alarm(3);
      ::_exit(child() ? 0 : 1);
    }
    ++r.forks;
    int status = 0;
    if (pid < 0 || ::waitpid(pid, &status, 0) != pid)
      ++r.failed;
    else if (WIFSIGNALED(status) && WTERMSIG(status) == SIGALRM)
      ++r.hung;
    else if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
      ++r.failed;
  }
  return r;
}

void check(const char* what, const Forked& r) {
  if (r.hung || r.failed || !r.forks)
    std::fprintf(stderr, "%s: %d forks, %d hung, %d failed\n", what, r.forks, r.hung, r.failed);
  CHECK(r.forks > 0);
  CHECK_EQ(r.hung, 0);
  CHECK_EQ(r.failed, 0);
}

size_t open_descriptors() {
  size_t n = 0;
  for (int fd = 0; fd < 1024; ++fd) n += ::fcntl(fd, F_GETFD) != -1;
  return n;
}

void test_a_fork_child_and_the_parents_server_while_the_threads_are_busy() {
  TempDir dir;
  auto engine = Engine::create(2);
  auto held = std::make_shared<Held>();
  TestServer srv(engine, {}, [held](std::shared_ptr<Exchange> ex) {
    if (ex->head.target == "/hold") return held->take(std::move(ex));
    who(std::move(ex));
  });
  const std::string path = dir.file("a.sock");
  uint32_t id = 0, adopted = 0;
  CHECK(!srv.server->listen_unix(spec_for(path), id));
  CHECK(!srv.server->open_adopted({}, adopted));
  // A request that waits for its answer: a connection that a stop() has to wait for.
  Client waiting(path);
  waiting.send("GET /hold HTTP/1.1\r\nHost: x\r\n\r\n");
  CHECK(wait_for([&] { return held->size() == 1; }));
  auto stop = std::make_shared<std::atomic<bool>>(false);
  for (size_t i = 0; i < engine->size(); ++i) spin(engine->at(i), stop);
  CHECK(!engine->inherited() && !engine->at(0).inherited());

  check("let go", fork_children(200, [&] {
          srv.server.reset();
          return true;
        }));
  // Told at once, with nothing closed: no thread here would run the tasks.
  check("stop", fork_children(200, [&] {
          bool done = false;
          srv.server->stop(5.0, [&done] { done = true; });
          srv.server.reset();
          return done && exists(path);
        }));
  check("close_unix", fork_children(200, [&] {
          bool done = false;
          const bool found = srv.server->close_unix(id, 5.0, [&done] { done = true; });
          return done && !found && exists(path);
        }));
  check("close_adopted", fork_children(200, [&] {
          bool done = false;
          const bool found = srv.server->close_adopted(adopted, 5.0, [&done] { done = true; });
          return done && !found;
        }));
  // A task for a thread of the parent is taken, never run and never refused.
  check("submit", fork_children(200, [&] {
          bool ran = false;
          engine->at(0).submit([&ran] { ran = true; });
          const bool taken = engine->at(1).try_submit([&ran] { ran = true; });
          return taken && !ran && engine->inherited() && engine->at(0).inherited();
        }));
  // The same for one that must not be lost, on a loop that somebody has to be woken for.
  IoThread& manual = engine->add_manual([] {});
  std::thread busy([&] {
    while (!stop->load()) {
      manual.submit([] {});
      if (!manual.enter()) continue;
      manual.pump();
      manual.leave();
    }
  });
  check("submit_patiently", fork_children(200, [&] {
          manual.submit_patiently([] {});
          return manual.inherited();
        }));
  // A request that the child was handed with the rest: answered and dropped there, it is the parent's still.
  check("exchange", fork_children(200, [&] {
          held->answer();
          return true;
        }));

  stop->store(true);
  busy.join();
  CHECK(exists(path));
  CHECK_EQ(Client(path).get(), std::to_string(id) + " :: 0");  // the parent still serves it
  held->answer();
  CHECK_EQ(waiting.get("/"), std::string("late"));  // and answers what a child "answered"
  srv.stop();
}

// A child keeps the descriptors of the parent's listeners until it ends, also
// those of an engine that was stopped before the fork: ending them here would
// need the locks of threads that are not here.
void test_a_fork_child_closes_nothing_of_a_stopped_engine() {
  TempDir dir;
  auto engine = Engine::create(1);
  TestServer srv(engine, {}, who);
  uint32_t id = 0;
  CHECK(!srv.server->listen_unix(spec_for(dir.file("a.sock")), id));
  engine->stop();
  check("stopped engine", fork_children(1, [&] {
          const size_t before = open_descriptors();
          srv.server.reset();
          return open_descriptors() == before;
        }));
  CHECK(exists(dir.file("a.sock")));
  srv.server.reset();  // the owner's: the file goes
  CHECK(!exists(dir.file("a.sock")));
}

// What a child makes itself is its own, and its child's a parent's again: by
// the count of the forks, not by the process id, which a grandchild may get
// again once the first process is gone.
void test_fork_generations() {
  auto engine = Engine::create(1);
  const unsigned before = fork_generation();
  check("generations", fork_children(1, [&] {
          if (fork_generation() != before + 1 || !engine->inherited()) return false;
#if !WH_TEST_TSAN  // TSan starts no thread in the child of a process with threads
          TempDir dir;
          auto own = Engine::create(1);
          if (own->inherited() || own->at(0).inherited()) return false;
          TestServer srv(own, {}, who);
          uint32_t id = 0;
          if (srv.server->listen_unix(spec_for(dir.file("own.sock")), id)) return false;
          if (Client(dir.file("own.sock")).get() != std::to_string(id) + " :: 0") return false;
          const Forked grandchild = fork_children(1, [&] {
            bool done = false;
            srv.server->stop(5.0, [&done] { done = true; });
            srv.server.reset();
            return done && own->inherited() && engine->inherited() && exists(dir.file("own.sock"));
          });
          if (grandchild.forks != 1 || grandchild.hung || grandchild.failed) return false;
          if (Client(dir.file("own.sock")).get() != std::to_string(id) + " :: 0") return false;
          srv.stop();
          srv.server.reset();
          if (exists(dir.file("own.sock"))) return false;
          ::alarm(0);
          own.reset();  // joins its thread
#endif
          return true;
        }));
  CHECK(!engine->inherited());
  CHECK_EQ(fork_generation(), before);
}

// With h2c prior knowledge (the default), a plaintext connection is read for
// the HTTP/2 preface before it is an HTTP/1.1 or HTTP/2 connection. A peer
// that sends nothing, or half a preface, is not in the registry then, and must
// still go with its listener, not at the request-header timeout.
ServerConfig slow_header_config() {
  ServerConfig cfg;
  CHECK(cfg.http2.enabled && cfg.http2.cleartext);
  cfg.timeouts.request_header = 30.0;  // far beyond what a test waits
  return cfg;
}

void test_close_ends_the_sniffing_connections() {
  TempDir dir;
  auto engine = Engine::create(2);
  TestServer srv(engine, slow_header_config(), who);
  const std::string a = dir.file("a.sock"), b = dir.file("b.sock");
  uint32_t first = 0, second = 0;
  CHECK(!srv.server->listen_unix(spec_for(a), first));
  CHECK(!srv.server->listen_unix(spec_for(b), second));

  Client silent(a), half(a), other(b), tcp(srv.port);
  CHECK(silent.connected && half.connected && other.connected && tcp.connected);
  half.send("PRI * HTTP/2.0\r\n");
  half.send("\r\nSM");  // still not all of it
  // One that is registered, so the sniffing ones have surely been served too.
  Client used(a);
  CHECK_EQ(used.get(), std::to_string(first) + " :: 0");
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  CHECK_EQ(srv.server->core()->connection_count(first), size_t{1});  // the sniffing ones don't count

  auto started = std::chrono::steady_clock::now();
  close_and_wait(*srv.server, first, 5.0);
  CHECK(std::chrono::steady_clock::now() - started < std::chrono::seconds(2));  // nothing of it waits for the grace
  CHECK(silent.closed(2000));
  CHECK(half.closed(2000));
  CHECK(used.closed(2000));

  // The other listeners' sniffing connections are not its business.
  CHECK(!other.closed(300));
  CHECK(!tcp.closed(100));
  CHECK_EQ(other.get(), std::to_string(second) + " :: 0");
  CHECK(tcp.get().rfind("0 127.0.0.1 ", 0) == 0);

  // A new listener on the path is not affected by the old one's close.
  uint32_t third = 0;
  CHECK(!srv.server->listen_unix(spec_for(a), third));
  Client late(a);
  CHECK(!late.closed(200));
  CHECK_EQ(late.get(), std::to_string(third) + " :: 0");
  srv.stop();
}

// Accepted, but its I/O thread has not come to it when the listener closes:
// the close waits for it (up to the grace period), and it is closed instead of
// served.
void test_close_ends_a_connection_that_waits_for_its_thread() {
  for (bool cleartext : {true, false}) {
    TempDir dir;
    auto engine = Engine::create(2);
    ServerConfig cfg = slow_header_config();
    cfg.http2.cleartext = cleartext;
    TestServer srv(engine, cfg, who);
    const std::string path = dir.file("a.sock");
    uint32_t id = 0;
    CHECK(!srv.server->listen_unix(spec_for(path), id));
    // The listener accepts on thread 0 (see Server::listen_unix); thread 1 is busy.
    std::promise<void> release, blocked;
    auto released = release.get_future().share();
    engine->at(1).submit([released, &blocked] {
      blocked.set_value();
      released.wait();
    });
    blocked.get_future().wait();
    Client one(path), two(path);  // the threads take turns: one of them goes to thread 1
    CHECK(one.connected && two.connected);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));  // both accepted

    std::promise<void> done;
    auto finished = done.get_future();
    CHECK(srv.server->close_unix(id, 5.0, [&done] { done.set_value(); }));
    CHECK(finished.wait_for(std::chrono::milliseconds(300)) == std::future_status::timeout);
    release.set_value();
    CHECK(finished.wait_for(std::chrono::seconds(2)) == std::future_status::ready);
    CHECK(one.closed(2000));
    CHECK(two.closed(2000));
    CHECK_EQ(srv.server->core()->connection_count(), size_t{0});
    srv.stop();
  }

  // The grace period is the limit for it, too.
  TempDir dir;
  auto engine = Engine::create(2);
  TestServer srv(engine, slow_header_config(), who);
  const std::string path = dir.file("a.sock");
  uint32_t id = 0;
  CHECK(!srv.server->listen_unix(spec_for(path), id));
  std::promise<void> release, blocked;
  auto released = release.get_future().share();
  engine->at(1).submit([released, &blocked] {
    blocked.set_value();
    released.wait();
  });
  blocked.get_future().wait();
  Client one(path), two(path);
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  auto started = std::chrono::steady_clock::now();
  close_and_wait(*srv.server, id, 0.3);
  auto took = std::chrono::steady_clock::now() - started;
  CHECK(took >= std::chrono::milliseconds(300) && took < std::chrono::seconds(3));
  release.set_value();
  CHECK(one.closed(2000));
  CHECK(two.closed(2000));
  srv.stop();
}

void test_server_stop_ends_the_sniffing_unix_connections() {
  TempDir dir;
  auto engine = Engine::create(2);
  TestServer srv(engine, slow_header_config(), who);
  const std::string path = dir.file("a.sock");
  uint32_t id = 0;
  CHECK(!srv.server->listen_unix(spec_for(path), id));
  Client silent(path), half(path);
  half.send("PRI * HTTP/2.0\r\n");
  CHECK_EQ(Client(path).get(), std::to_string(id) + " :: 0");
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  srv.stop();
  CHECK(silent.closed(2000));
  CHECK(half.closed(2000));
}

// The same for TCP, also for a connection that its I/O thread has not come to yet.
void test_server_stop_ends_the_sniffing_tcp_connections() {
  auto engine = Engine::create(2);
  auto cfg = slow_header_config();
  cfg.limits.max_connections = 5;
  TestServer srv(engine, cfg, who);
  auto& core = *srv.server->core();
  Client silent(srv.port), half(srv.port), used(srv.port);
  half.send("PRI * HTTP/2.0\r\n");
  CHECK_EQ(used.get(), std::string("0 127.0.0.1 ") + std::to_string(used.local_port()));
  CHECK_EQ(core.connection_count(), size_t{1});
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  CHECK(core.hold(0) != nullptr);  // let go of at once

  std::promise<void> release, blocked, done;
  auto released = release.get_future().share();
  engine->at(1).submit([released, &blocked] {
    blocked.set_value();
    released.wait();
  });
  blocked.get_future().wait();
  Client one(srv.port), two(srv.port);  // one of them for the thread that is busy
  CHECK(wait_for([&] { return core.connections->full(); }));
  auto finished = done.get_future();
  srv.server->stop(5.0, [&done] { done.set_value(); });
  CHECK(finished.wait_for(std::chrono::milliseconds(300)) == std::future_status::timeout);
  release.set_value();
  CHECK(finished.wait_for(std::chrono::seconds(2)) == std::future_status::ready);
  // Closed when the stop says so, not some time later.
  for (const Client* c : {&silent, &half, &used, &one, &two}) CHECK(c->closed(0));
  CHECK_EQ(core.connection_count(), size_t{0});
  // Every one of them has given its place back.
  std::vector<ConnectionLimiter::SlotPtr> places(5);
  for (auto& place : places) CHECK(wait_for([&] { return core.connections->acquire(place); }));
  // The server's drain is over, and nothing is taken any more.
  CHECK(core.hold(0) == nullptr);
  srv.stop();
}

// The deadline ends the stop also while a connection waits for a thread that is stuck. That one is
// closed, and gives its place back, once its thread comes to it.
void test_server_stop_does_not_wait_for_a_stuck_thread_beyond_the_grace() {
  auto engine = Engine::create(2);
  auto cfg = slow_header_config();
  cfg.limits.max_connections = 2;
  TestServer srv(engine, cfg, who);
  auto& core = *srv.server->core();
  std::promise<void> release, blocked;
  auto released = release.get_future().share();
  engine->at(1).submit([released, &blocked] {
    blocked.set_value();
    released.wait();
  });
  blocked.get_future().wait();
  Client one(srv.port), two(srv.port);  // one of them for the thread that is busy
  CHECK(wait_for([&] { return core.connections->full(); }));
  std::promise<void> done;
  auto finished = done.get_future();
  const auto started = std::chrono::steady_clock::now();
  srv.server->stop(0.3, [&done] { done.set_value(); });
  const bool ended = finished.wait_for(std::chrono::seconds(5)) == std::future_status::ready;
  CHECK(ended);
  CHECK(std::chrono::steady_clock::now() - started >= std::chrono::milliseconds(250));
  CHECK(core.hold(0) == nullptr);
  release.set_value();
  if (!ended) finished.wait();
  CHECK(one.closed(2000));
  CHECK(two.closed(2000));
  std::vector<ConnectionLimiter::SlotPtr> places(2);
  for (auto& place : places) CHECK(wait_for([&] { return core.connections->acquire(place); }));
}

// The sockets of this process that a listener on `port` accepted.
size_t accepted_on(uint16_t port) {
  size_t n = 0;
  for (int fd = 0; fd < 4096; ++fd) {
    sockaddr_in here{}, there{};
    socklen_t h = sizeof(here), p = sizeof(there);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&here), &h) != 0 || here.sin_family != AF_INET) continue;
    if (ntohs(here.sin_port) == port && ::getpeername(fd, reinterpret_cast<sockaddr*>(&there), &p) == 0) ++n;
  }
  return n;
}

// Clients come while the server stops: it keeps none of them, wherever the stop meets them. Asked
// on the server's side, because a client may believe that it is connected when nobody accepted it:
// Linux may drop a handshake that ends while the listening socket closes without telling the peer.
void test_tcp_connections_that_race_with_the_stop() {
  for (int round = 0; round < 40; ++round) {
    auto engine = Engine::create(3);
    TestServer srv(engine, slow_header_config(), who);
    std::atomic<int> connected{0};
    std::vector<std::vector<std::unique_ptr<Client>>> clients(4);
    std::vector<std::thread> threads;
    for (auto& mine : clients)
      threads.emplace_back([&] {
        while (mine.size() < 50) {
          mine.push_back(std::make_unique<Client>(srv.port));
          if (!mine.back()->connected) break;
          connected.fetch_add(1);
        }
      });
    // Only varies when the stop comes, so not a check: on a busy machine the kernel may lose a SYN,
    // and that client waits for seconds.
    (void)wait_for([&] { return connected.load() >= 5 * (round % 5); }, 500);
    srv.stop(20.0);
    for (auto& t : threads) t.join();
    CHECK(wait_for([&] { return accepted_on(srv.port) == 0; }, 1000));
  }
}

// Listeners come and go for as long as the server runs: nothing may be left
// of one that is closed, however its connections ended.
void test_nothing_is_kept_of_a_closed_listener() {
  TempDir dir;
  auto engine = Engine::create(2);
  auto held = std::make_shared<Held>();
  TestServer srv(engine, slow_header_config(), [held](std::shared_ptr<Exchange> ex) {
    if (ex->head.target == "/hold")
      held->take(std::move(ex));
    else
      who(std::move(ex));
  });
  auto& core = *srv.server->core();
  const std::string path = dir.file("a.sock"), kept_path = dir.file("kept.sock");
  uint32_t kept = 0;
  CHECK(!srv.server->listen_unix(spec_for(kept_path), kept));
  CHECK_EQ(core.listener_count(), size_t{1});

  uint32_t last = 0;
  for (int i = 0; i < 20; ++i) {
    uint32_t id = 0;
    CHECK(!srv.server->listen_unix(spec_for(path), id));
    CHECK(id > last);
    last = id;
    CHECK_EQ(core.listener_count(), size_t{2});
    Client used(path), silent(path);
    CHECK_EQ(used.get(), std::to_string(id) + " :: 0");
    close_and_wait(*srv.server, id, 5.0);
    CHECK_EQ(core.listener_count(), size_t{1});
    CHECK(used.closed(2000));
    CHECK(silent.closed(2000));
  }

  // Also when the grace period ended first: the connection is still
  // registered then, and leaves later without bringing the listener back.
  uint32_t id = 0;
  CHECK(!srv.server->listen_unix(spec_for(path), id));
  Client busy(path);
  busy.send("GET /hold HTTP/1.1\r\nHost: x\r\n\r\n");
  CHECK(wait_for([&] { return held->size() == 1; }));
  close_and_wait(*srv.server, id, 0.1);
  CHECK_EQ(core.listener_count(), size_t{1});
  CHECK_EQ(core.connection_count(id), size_t{0});
  CHECK(busy.closed(2000));
  held->answer();
  CHECK(wait_for([&] { return core.connection_count() == 0; }));
  CHECK_EQ(core.listener_count(), size_t{1});
  // Never open, or closed long ago: nothing is created by asking.
  CHECK(core.hold(id) == nullptr);
  CHECK(core.hold(9999) == nullptr);
  CHECK_EQ(core.connection_count(9999), size_t{0});
  CHECK_EQ(core.listener_count(), size_t{1});

  CHECK_EQ(Client(kept_path).get(), std::to_string(kept) + " :: 0");
  srv.stop();
}

// The server is dropped while it runs, and its engine with it: whatever I/O
// thread the next connection was meant for, and in whatever order the threads
// go, the accept that still waits must not touch one that is gone already.
void test_dropped_with_an_accept_that_waits() {
  for (int requests = 0; requests < 4; ++requests) {
    TempDir dir;
    auto engine = Engine::create(4);
    TestServer srv(engine, {}, who);
    const std::string path = dir.file("a.sock");
    uint32_t id = 0;
    CHECK(!srv.server->listen_unix(spec_for(path), id));
    // Each one moves the waiting accept on to the next thread.
    for (int i = 0; i < requests; ++i) CHECK_EQ(Client(path).get(), std::to_string(id) + " :: 0");
    // The clients are gone: only the accept is left.
    CHECK(wait_for([&] { return srv.server->connection_count() == 0; }));
    engine->stop();  // nothing runs any more: the listener cannot close its socket on its thread
    srv.server.reset();
    CHECK(!exists(path));
    srv.engine.reset();
    engine.reset();
  }
}

}  // namespace

int main() {
#ifdef __linux__
  test_mode_on_older_glibc();
#endif
  std::fprintf(stderr, "[listener on a running server]\n");
  test_listener_on_a_running_server();
  std::fprintf(stderr, "[tag lives as long as its exchanges]\n");
  test_tag_lives_as_long_as_its_exchanges();
  std::fprintf(stderr, "[listener before start]\n");
  test_listener_before_start();
  std::fprintf(stderr, "[tcp is listener zero]\n");
  test_tcp_is_listener_zero();
  std::fprintf(stderr, "[grace and force close]\n");
  test_grace_and_force_close();
  std::fprintf(stderr, "[connection limit]\n");
  test_connection_limit_counts_unix_connections();
  std::fprintf(stderr, "[paths in the way]\n");
  test_paths_in_the_way();
  std::fprintf(stderr, "[only the own file is removed]\n");
  test_only_the_own_file_is_removed();
  std::fprintf(stderr, "[a fork child and the parent's server while the threads are busy]\n");
  test_a_fork_child_and_the_parents_server_while_the_threads_are_busy();
  std::fprintf(stderr, "[a fork child closes nothing of a stopped engine]\n");
  test_a_fork_child_closes_nothing_of_a_stopped_engine();
  std::fprintf(stderr, "[fork generations]\n");
  test_fork_generations();
  std::fprintf(stderr, "[close ends the sniffing connections]\n");
  test_close_ends_the_sniffing_connections();
  std::fprintf(stderr, "[close ends a connection that waits for its thread]\n");
  test_close_ends_a_connection_that_waits_for_its_thread();
  std::fprintf(stderr, "[server stop ends the sniffing unix connections]\n");
  test_server_stop_ends_the_sniffing_unix_connections();
  std::fprintf(stderr, "[server stop ends the sniffing tcp connections]\n");
  test_server_stop_ends_the_sniffing_tcp_connections();
  std::fprintf(stderr, "[server stop does not wait for a stuck thread beyond the grace]\n");
  test_server_stop_does_not_wait_for_a_stuck_thread_beyond_the_grace();
  std::fprintf(stderr, "[tcp connections that race with the stop]\n");
  test_tcp_connections_that_race_with_the_stop();
  std::fprintf(stderr, "[nothing is kept of a closed listener]\n");
  test_nothing_is_kept_of_a_closed_listener();
  std::fprintf(stderr, "[dropped with an accept that waits]\n");
  test_dropped_with_an_accept_that_waits();
  return finish_tests("test_unix_listener");
}
