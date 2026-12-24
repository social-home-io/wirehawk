// Unix domain socket listeners: they come and go on a running server, their
// requests carry the listener's id, their connections count against
// max_connections, and the socket file is removed by its owner only.
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <mutex>
#include <vector>

#include "test_h2_common.hpp"

using namespace wh;
using namespace wh::test;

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
  struct stat st {};
  return ::lstat(path.c_str(), &st) == 0;
}

unsigned mode_of(const std::string& path) {
  struct stat st {};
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
  ~Client() { close(); }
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

}  // namespace

int main() {
  std::fprintf(stderr, "[listener on a running server]\n");
  test_listener_on_a_running_server();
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
  return finish_tests("test_unix_listener");
}
