// The client's connect to a Unix domain socket (ConnectSpec::unix_path,
// PoolOptions::unix_path): what the transport reports, the errors that name
// the path, a server whose backlog is full, and the lifetime paths (timeout,
// engine stopped while a connect waits) that the sanitizer build must see free
// of use-after-free, leaks and open sockets.
#include <dirent.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <future>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "client/pool.hpp"

using namespace wh;

namespace {

int g_failures = 0;
#define CHECK(c)                                                        \
  do {                                                                  \
    if (!(c)) {                                                         \
      ++g_failures;                                                     \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
    }                                                                   \
  } while (0)

bool contains(const std::string& s, const std::string& part) { return s.find(part) != std::string::npos; }

template <class F>
auto on_io(IoThread& io, F f) -> decltype(f()) {
  std::promise<decltype(f())> p;
  io.submit([&] {
    if constexpr (std::is_void_v<decltype(f())>) {
      f();
      p.set_value();
    } else {
      p.set_value(f());
    }
  });
  return p.get_future().get();
}

size_t open_fds(bool show = false) {
#ifdef __linux__
  const char* dir = "/proc/self/fd";
#else
  const char* dir = "/dev/fd";
#endif
  size_t n = 0;
  if (DIR* d = ::opendir(dir)) {
    while (dirent* e = ::readdir(d)) {
      ++n;
      if (show) {
        char target[256] = {};
        const std::string link = std::string(dir) + "/" + e->d_name;
        if (::readlink(link.c_str(), target, sizeof(target) - 1) > 0) std::fprintf(stderr, "  fd %s -> %s\n", e->d_name, target);
      }
    }
    ::closedir(d);
  }
  return n;
}

struct TempDir {
  std::string path;
  TempDir() {
    char name[] = "/tmp/wh-XXXXXX";
    path = ::mkdtemp(name);
  }
  ~TempDir() {
    if (DIR* d = ::opendir(path.c_str())) {
      while (dirent* e = ::readdir(d)) ::unlink((path + "/" + e->d_name).c_str());
      ::closedir(d);
    }
    ::rmdir(path.c_str());
  }
  std::string operator/(const char* name) const { return path + "/" + name; }
};

// A bound socket; listens with `backlog` if that is not negative.
struct Listener {
  int fd = -1;
  explicit Listener(const std::string& path, int backlog = 16) {
    fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    std::memcpy(a.sun_path, path.data(), path.size());
    const auto len = path[0] == '\0' ? static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + path.size())
                                      : static_cast<socklen_t>(sizeof(a));
    CHECK(::bind(fd, reinterpret_cast<sockaddr*>(&a), len) == 0);
    if (backlog >= 0) CHECK(::listen(fd, backlog) == 0);
  }
  ~Listener() { ::close(fd); }
  int accept() const { return ::accept(fd, nullptr, nullptr); }
};

struct Connected {
  std::shared_ptr<Transport> transport;
  std::shared_ptr<const TlsInfo> tls;
  Error error;
};

struct Dial {
  std::shared_ptr<std::promise<Connected>> p = std::make_shared<std::promise<Connected>>();
  std::future<Connected> f = p->get_future();
  // Whether the callback ran before connect_transport() returned (it must not).
  bool inside = false;

  void start(IoThread& io, const std::string& path, double timeout = 5, std::shared_ptr<int> sentinel = nullptr) {
    on_io(io, [&] {
      ConnectSpec spec;
      spec.origin.scheme = "http";
      spec.origin.host = "service.internal";
      spec.origin.port = 80;
      spec.timeout = timeout;
      spec.unix_path = path;
      auto returned = std::make_shared<bool>(false);
      connect_transport(io, std::move(spec),
                        [pp = p, returned, sentinel, this](std::shared_ptr<Transport> t, std::shared_ptr<const TlsInfo> i,
                                                           Error e) {
                          if (!*returned) inside = true;
                          pp->set_value(Connected{std::move(t), std::move(i), std::move(e)});
                        });
      *returned = true;
    });
  }
  bool ready(int ms = 3000) { return f.wait_for(std::chrono::milliseconds(ms)) == std::future_status::ready; }
};

Connected dial(IoThread& io, const std::string& path, double timeout = 5) {
  Dial d;
  d.start(io, path, timeout);
  CHECK(d.ready(static_cast<int>(timeout * 1000) + 3000));
  CHECK(!d.inside);
  return d.f.get();
}

// The descriptors an I/O thread keeps once it has had a socket and a timer
// (Asio opens its reactor then), with the engine's own: what a dial must leave.
size_t settled_fds(IoThread& io) {
  CHECK(dial(io, "/nonexistent-wirehawk/x.sock").error.kind == ErrorKind::connect);
  return open_fds();
}

#ifdef __linux__
// As many connections as the backlog of `path` takes, none of them accepted.
std::vector<int> fill_backlog(const std::string& path) {
  std::vector<int> waiting;
  sockaddr_un a{};
  a.sun_family = AF_UNIX;
  std::memcpy(a.sun_path, path.data(), path.size());
  for (;;) {
    const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    ::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) {
      ::close(fd);
      return waiting;
    }
    waiting.push_back(fd);
    if (waiting.size() > 64) return waiting;
  }
}

#endif

void test_connects_and_reports_a_unix_peer() {
  TempDir dir;
  const std::string path = dir / "api.sock";
  Listener listener(path);
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  const size_t before = settled_fds(io);
  {
    Connected c = dial(io, path);
    CHECK(!c.error);
    CHECK(c.transport && !c.tls);
    if (!c.transport) return;
    const int peer = listener.accept();
    CHECK(peer >= 0);
    on_io(io, [&] {
      CHECK(c.transport->is_unix());
      CHECK(c.transport->remote_address() == kUnixPeerAddress);
      CHECK(c.transport->remote_port() == 0);
      CHECK(c.transport->local_address().empty());
      CHECK(c.transport->listener() == 0);
      CHECK(c.transport->is_open());
    });
    // Bytes go both ways.
    std::promise<size_t> wrote;
    const std::string out = "ping";
    on_io(io, [&] {
      c.transport->write({asio::buffer(out)}, [&](const asio::error_code& ec, size_t n) { wrote.set_value(ec ? 0 : n); });
    });
    CHECK(wrote.get_future().get() == 4);
    char buf[8] = {};
    CHECK(::read(peer, buf, sizeof(buf)) == 4 && std::string(buf, 4) == "ping");
    CHECK(::write(peer, "pong!", 5) == 5);
    std::promise<std::string> got;
    char in[8] = {};
    on_io(io, [&] {
      c.transport->read_some(asio::buffer(in), [&](const asio::error_code& ec, size_t n) {
        got.set_value(ec ? std::string() : std::string(in, n));
      });
    });
    CHECK(got.get_future().get() == "pong!");
    on_io(io, [&] { c.transport->close(); });
    CHECK(::read(peer, buf, sizeof(buf)) == 0);  // the server sees the end
    ::close(peer);
    on_io(io, [&] { c.transport.reset(); });
  }
  if (open_fds() != before) open_fds(true);
  CHECK(open_fds() == before);
}

void test_errors_name_the_path() {
  TempDir dir;
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  const size_t before = settled_fds(io);

  const std::string missing = dir / "missing.sock";
  Connected c = dial(io, missing);
  CHECK(!c.transport);
  CHECK(c.error.kind == ErrorKind::connect && c.error.detail == ErrorDetail::none);
  CHECK(contains(c.error.message, missing) && contains(c.error.message, std::strerror(ENOENT)));

  const std::string dead = dir / "dead.sock";
  {
    Listener bound(dead, -1);  // bound, and nobody listens
    c = dial(io, dead);
    CHECK(c.error.kind == ErrorKind::connect);
    CHECK(contains(c.error.message, dead) && contains(c.error.message, std::strerror(ECONNREFUSED)));
  }
  c = dial(io, dead);  // the file its owner left behind
  CHECK(c.error.kind == ErrorKind::connect && contains(c.error.message, std::strerror(ECONNREFUSED)));

  if (::geteuid() != 0) {
    const std::string locked = dir / "locked.sock";
    Listener listener(locked);
    CHECK(::chmod(locked.c_str(), 0) == 0);
    c = dial(io, locked);
    CHECK(c.error.kind == ErrorKind::connect);
    CHECK(contains(c.error.message, locked) && contains(c.error.message, std::strerror(EACCES)));
  }

  // What could never be an address is refused, not cut to size.
  c = dial(io, "/" + std::string(kUnixPathMax, 'x'));
  CHECK(c.error.kind == ErrorKind::invalid && contains(c.error.message, "longer than"));
  c = dial(io, dir / "a" + std::string(1, '\0') + "b");
  CHECK(c.error.kind == ErrorKind::invalid);
  // The longest one that fits is used whole.
  {
    std::string longest = dir / "s";
    longest.resize(kUnixPathMax, 'x');
    Listener listener(longest);
    c = dial(io, longest);
    CHECK(!c.error && c.transport);
    on_io(io, [&] {
      if (c.transport) c.transport->close();
      c.transport.reset();
    });
  }
  CHECK(open_fds() == before);
}

#ifdef __linux__
// Linux refuses a connect to a full backlog with EAGAIN, and tells nobody when there is room again.
void test_full_backlog() {
  TempDir dir;
  const std::string path = dir / "full.sock";
  Listener listener(path, 0);
  std::vector<int> waiting = fill_backlog(path);
  CHECK(!waiting.empty());
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  const size_t before = settled_fds(io);

  // Nothing is accepted: the connect timeout ends the wait, and the socket.
  const auto t0 = Clock::now();
  Connected c = dial(io, path, 0.3);
  const double took = std::chrono::duration<double>(Clock::now() - t0).count();
  CHECK(!c.transport);
  CHECK(c.error.kind == ErrorKind::timeout && c.error.detail == ErrorDetail::connect_timeout);
  CHECK(took > 0.25 && took < 3);
  on_io(io, [] {});
  CHECK(open_fds() == before);

  // Room is made while a connect waits: it gets in.
  Dial d;
  d.start(io, path, 5);
  CHECK(!d.ready(200));
  const size_t left = waiting.size();
  for (int fd : waiting) ::close(fd);
  waiting.clear();
  int peer = -1;
  for (;;) {  // those that left come first
    peer = listener.accept();
    char byte;
    ::fcntl(peer, F_SETFL, ::fcntl(peer, F_GETFL, 0) | O_NONBLOCK);
    const ssize_t n = ::read(peer, &byte, 1);
    if (n < 0 && errno == EAGAIN) break;  // still open: the client's
    ::close(peer);
  }
  CHECK(d.ready());
  c = d.f.get();
  CHECK(!c.error && c.transport);
  CHECK(!d.inside);
  on_io(io, [&] {
    if (c.transport) c.transport->close();
    c.transport.reset();
  });
  ::close(peer);
  CHECK(open_fds() == before - left);
}

// A connect that waits for room holds a timer and its socket. Stopping the
// engine, or dropping it, frees both and never runs the callback late.
void test_engine_stopped_while_a_connect_waits() {
  TempDir dir;
  const std::string path = dir / "full.sock";
  Listener listener(path, 0);
  std::vector<int> waiting = fill_backlog(path);
  const size_t before = open_fds();
  for (bool stop_first : {false, true}) {
    auto engine = Engine::create(1);
    auto sentinel = std::make_shared<int>(0);
    std::weak_ptr<int> weak = sentinel;
    Dial d;
    d.start(engine->at(0), path, 30, std::move(sentinel));
    CHECK(!d.ready(100));
    if (stop_first) engine->stop();
    engine.reset();
    CHECK(weak.expired());  // the connector and its callback are gone
    CHECK(!d.ready(0));
    CHECK(open_fds() == before);
  }
  for (int fd : waiting) ::close(fd);
}

void test_abstract_name() {
  const std::string name = std::string(1, '\0') + "wirehawk-test-" + std::to_string(::getpid());
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  {
    Listener listener(name);
    Connected c = dial(io, name);
    CHECK(!c.error && c.transport);
    on_io(io, [&] {
      if (c.transport) {
        CHECK(c.transport->remote_address() == kUnixPeerAddress);
        c.transport->close();
      }
      c.transport.reset();
    });
  }
  Connected c = dial(io, name);  // the name went with its listener
  CHECK(c.error.kind == ErrorKind::connect);
  CHECK(contains(c.error.message, "@wirehawk-test-") && c.error.message.find('\0') == std::string::npos);
  // One byte more than a path, as no NUL ends it; and no NUL inside.
  CHECK(dial(io, std::string(1, '\0') + std::string(kUnixPathMax, 'n')).error.kind == ErrorKind::connect);
  CHECK(dial(io, std::string(1, '\0') + std::string(kUnixPathMax + 1, 'n')).error.kind == ErrorKind::invalid);
  CHECK(dial(io, std::string(1, '\0') + "a" + std::string(1, '\0') + "b").error.kind == ErrorKind::invalid);
}
#endif

struct Answer {
  std::shared_ptr<ClientResponse> response;
  Error error;
};

Answer ask(const std::shared_ptr<Pool>& pool, const char* scheme, const char* host, int version = 0) {
  ClientRequest req;
  req.origin.scheme = scheme;
  req.origin.host = host;
  req.origin.port = std::strcmp(scheme, "https") == 0 ? 443 : 80;
  req.version = version;
  auto p = std::make_shared<std::promise<Answer>>();
  auto f = p->get_future();
  pool->request(std::move(req), [p](std::shared_ptr<ClientResponse> r, Error e) {
    p->set_value(Answer{std::move(r), std::move(e)});
  });
  if (f.wait_for(std::chrono::seconds(5)) != std::future_status::ready) {
    ++g_failures;
    std::fprintf(stderr, "FAIL %s:%d: the request did not end\n", __FILE__, __LINE__);
    return {};
  }
  return f.get();
}

// A pool with a socket sends every origin there, and nothing else is on:
// HTTP/3, the proxy, the resolver and the local address.
void test_pool_goes_to_the_socket() {
  TempDir dir;
  const std::string path = dir / "api.sock";
  Listener listener(path);
  std::atomic<int> accepted{0};
  std::vector<std::string> hosts;
  std::mutex mu;  // hosts
  auto serve = [&](int fd) {
    std::string in;
    char buf[2048];
    for (;;) {
      while (in.find("\r\n\r\n") == std::string::npos) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n <= 0) break;
        in.append(buf, static_cast<size_t>(n));
      }
      const size_t end = in.find("\r\n\r\n");
      if (end == std::string::npos) break;
      const size_t at = in.find("Host: ");
      {
        std::lock_guard<std::mutex> lock(mu);
        hosts.push_back(in.substr(at + 6, in.find("\r\n", at) - at - 6));
      }
      in.erase(0, end + 4);
      const char* out = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nAlt-Svc: h3=\":443\"\r\n\r\nok";
      if (::write(fd, out, std::strlen(out)) < 0) break;
    }
    ::close(fd);
  };
  std::thread server([&] {
    std::vector<std::thread> connections;
    for (;;) {
      const int fd = listener.accept();
      char first = 0;
      if (fd < 0 || ::recv(fd, &first, 1, MSG_PEEK) != 1 || first == 'q') {  // "quit"
        if (fd >= 0) ::close(fd);
        break;
      }
      ++accepted;
      connections.emplace_back(serve, fd);
    }
    for (auto& c : connections) c.join();
  });
  const size_t before = open_fds();
  {
    auto engine = Engine::create(1);
    PoolOptions opts;
    opts.unix_path = path;
    opts.http3 = true;
    opts.local_address = "192.0.2.1";  // would fail a TCP dial
    opts.proxy.scheme = "http";
    opts.proxy.host = "192.0.2.1";
    opts.proxy.port = 3128;
    opts.dns.enabled = true;
    auto pool = Pool::create(engine, opts);
    CHECK(!pool->options().http3 && !pool->options().quic_tls);
    CHECK(pool->options().proxy.scheme.empty() && pool->options().local_address.empty());
    CHECK(!pool->options().dns.enabled);

    for (int i = 0; i < 3; ++i) {
      Answer a = ask(pool, "http", "service.internal");
      CHECK(!a.error && a.response);
      if (!a.response) continue;
      CHECK(a.response->status == 200 && a.response->body == "ok");
      CHECK(a.response->remote_address == kUnixPeerAddress && a.response->remote_port == 0);
    }
    CHECK(accepted.load() == 1);       // kept alive
    CHECK(pool->connection_count() == 1);
    Answer other = ask(pool, "http", "other.internal");  // another origin: its own connection, the same socket
    CHECK(!other.error && accepted.load() == 2);
    CHECK(pool->origin_count() == 2);
    CHECK(ask(pool, "http", "service.internal", 3).error.kind == ErrorKind::invalid);
    CHECK(ask(pool, "https", "service.internal").error.kind == ErrorKind::invalid);  // no TLS context here

    std::promise<void> closed;
    pool->close([&] { closed.set_value(); });
    closed.get_future().get();
    pool.reset();
  }
  CHECK(hosts.size() == 4 && hosts[0] == "service.internal" && hosts[3] == "other.internal");
  {  // ends the server
    const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    std::memcpy(a.sun_path, path.data(), path.size());
    CHECK(::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0);
    CHECK(::write(fd, "quit", 4) == 4);
    server.join();
    ::close(fd);
  }
  // The engine is deleted by a helper thread if an I/O thread of its own let go of it last.
  for (int i = 0; i < 400 && open_fds() != before; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
  CHECK(open_fds() == before);
}

}  // namespace

int main() {
  CHECK(kUnixPathMax == sizeof(sockaddr_un{}.sun_path) - 1);
  CHECK(unix_path_shown("/run/api.sock") == "/run/api.sock");
  CHECK(unix_path_shown(std::string(1, '\0') + "name") == "@name");
  std::fprintf(stderr, "[connect]\n");
  test_connects_and_reports_a_unix_peer();
  std::fprintf(stderr, "[errors]\n");
  test_errors_name_the_path();
#ifdef __linux__
  std::fprintf(stderr, "[full backlog]\n");
  test_full_backlog();
  std::fprintf(stderr, "[engine stopped while a connect waits]\n");
  test_engine_stopped_while_a_connect_waits();
  std::fprintf(stderr, "[abstract name]\n");
  test_abstract_name();
#endif
  std::fprintf(stderr, "[pool]\n");
  test_pool_goes_to_the_socket();
  if (g_failures) {
    std::fprintf(stderr, "%d failure(s)\n", g_failures);
    return 1;
  }
  std::printf("ok\n");
  return 0;
}
