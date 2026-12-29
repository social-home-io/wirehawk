// HTTP/1.1 connections that send files with kernel TLS: how they end. Without
// it (Linux with the module `tls`) there is nothing to test.
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>

#include <csignal>
#include <vector>

#include "net/kernel_tls.hpp"
#include "server/file_send.hpp"
#include "test_h2_common.hpp"

using namespace wh;
using namespace wh::test;

#ifndef TCP_ULP
#define TCP_ULP 31
#endif

namespace {

constexpr size_t kFile = 4 << 20;

const std::string& content() {
  static const std::string data = [] {
    std::string s(kFile, '\0');
    for (size_t i = 0; i < s.size(); ++i) s[i] = static_cast<char>((i * 2654435761u) >> 13);
    return s;
  }();
  return data;
}

template <class Pred>
bool wait_for(Pred pred, int timeout_ms = 15000) {
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (!pred()) {
    if (std::chrono::steady_clock::now() >= deadline) return false;
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  return true;
}

void pause(int ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }

// Answers GET /<n> with the first n bytes of the file.
struct Files {
  int fd;
  Files() {
    char name[] = "/tmp/wh_h1_ktlsXXXXXX";
    fd = ::mkstemp(name);
    ::unlink(name);
    CHECK(::write(fd, content().data(), kFile) == static_cast<ssize_t>(kFile));
  }
  ~Files() { ::close(fd); }
  void operator()(const std::shared_ptr<Exchange>& ex) const {
    const size_t n = std::stoul(ex->head.target.substr(1));
    ex->respond_file(200, {{"Content-Length", std::to_string(n)}},
                     std::make_shared<FileBody>(::dup(fd), 0, n, size_t{256} << 10), [](Error) {});
  }
};

struct Setup {
  TempCert cert;
  Files files;
  std::shared_ptr<TlsContext> theirs = client_tls({"http/1.1"});
  TestServer server;
  Setup()
      : server(Engine::create(2), config(), [this](std::shared_ptr<Exchange> ex) { files(ex); }, server_tls(cert)) {}
  static ServerConfig config() {
    ServerConfig cfg;
    cfg.kernel_tls_min_file = 1 << 20;
    return cfg;
  }
  size_t connections() const { return server.server->connection_count(); }
};

// A blocking client with a small receive buffer. No test hangs on it.
struct Client {
  int fd;
  SSL* ssl;
  explicit Client(const Setup& s) : fd(::socket(AF_INET, SOCK_STREAM, 0)), ssl(SSL_new(s.theirs->native())) {
    const int small = 32 * 1024;
    const timeval tv{20, 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &small, sizeof(small));
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(s.server.port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0);
    SSL_set_fd(ssl, fd);
    CHECK_EQ(SSL_connect(ssl), 1);
  }
  ~Client() {
    SSL_free(ssl);
    if (fd >= 0) ::close(fd);
  }
  Client(const Client&) = delete;
  Client& operator=(const Client&) = delete;
  void ask(size_t n, const char* more = "") const {
    const std::string r = "GET /" + std::to_string(n) + " HTTP/1.1\r\nHost: x\r\n" + more + "\r\n";
    CHECK_EQ(SSL_write(ssl, r.data(), static_cast<int>(r.size())), static_cast<int>(r.size()));
  }
  bool whole(size_t n) const {
    std::string got;
    size_t head = std::string::npos;
    std::vector<char> buf(1 << 16);
    while (head == std::string::npos || got.size() < head + 4 + n) {
      const int r = SSL_read(ssl, buf.data(), static_cast<int>(buf.size()));
      if (r <= 0) return false;
      got.append(buf.data(), static_cast<size_t>(r));
      if (head == std::string::npos) head = got.find("\r\n\r\n");
    }
    return got.compare(head + 4, std::string::npos, content(), 0, n) == 0;
  }
  // The server ended the connection in order, with a close_notify.
  bool closed() const {
    char c;
    const int r = SSL_read(ssl, &c, 1);
    return r <= 0 && SSL_get_error(ssl, r) == SSL_ERROR_ZERO_RETURN;
  }
  // The connection changes to kernel TLS.
  void change() const {
    CHECK(!in_kernel());
    ask(kFile);
    CHECK(whole(kFile));
    CHECK(in_kernel());
  }
  // Asks the server's end of the connection, which is in this process.
  bool in_kernel() const {
    sockaddr_in ours{};
    socklen_t len = sizeof(ours);
    CHECK(::getsockname(fd, reinterpret_cast<sockaddr*>(&ours), &len) == 0);
    for (int other = 0; other < 1024; ++other) {
      sockaddr_in peer{};
      len = sizeof(peer);
      if (::getpeername(other, reinterpret_cast<sockaddr*>(&peer), &len) != 0 || peer.sin_family != AF_INET ||
          peer.sin_port != ours.sin_port)
        continue;
      char name[16] = {};
      len = sizeof(name);
      if (::getsockopt(other, IPPROTO_TCP, TCP_ULP, name, &len) != 0 || std::string_view(name) != "tls") return false;
      uint16_t info[2] = {};  // struct tls_crypto_info. An error if the kernel has no keys for sending.
      len = sizeof(info);
      return ::getsockopt(other, 282 /* SOL_TLS */, 1 /* TLS_TX */, info, &len) == 0;
    }
    return false;
  }
};

// Whatever the end of the response has to wait for, the client gets it, also one that has ended its own
// output. And the server forgets the connection.
void test_the_end_of_a_slow_response(const Setup& s, bool half_closed) {
  std::vector<std::thread> clients;
  std::atomic<int> cut{0};
  for (size_t n = 20'000; n < 2'000'000; n += n / 8)
    clients.emplace_back([&, n] {
      Client c(s);
      c.change();
      c.ask(n, "Connection: close\r\n");
      if (half_closed) ::shutdown(c.fd, SHUT_WR);
      pause(700);
      if (!c.whole(n) || !c.closed()) ++cut;
    });
  for (auto& t : clients) t.join();
  CHECK_EQ(cut.load(), 0);
  CHECK(wait_for([&] { return s.connections() == 0; }));
}

void test_clients_that_leave(const Setup& s) {
  for (const bool reset : {false, true})
    for (const bool sending : {false, true}) {
      Client c(s);
      c.change();
      if (sending) {
        c.ask(kFile);
        pause(50);
      }
      const linger now{1, 0};
      if (reset) ::setsockopt(c.fd, SOL_SOCKET, SO_LINGER, &now, sizeof(now));
      ::close(std::exchange(c.fd, -1));
      CHECK(wait_for([&] { return s.connections() == 0; }));
    }
}

// Clients that close in order don't keep their place for long, and one that waits for the server's FIN gets it.
void test_orderly_ends(const Setup& s) {
  for (const bool fin : {false, true})
    for (const bool ours : {false, true}) {  // who closes
      Client c(s);
      c.change();
      const auto started = std::chrono::steady_clock::now();
      if (ours) {
        CHECK_EQ(SSL_shutdown(c.ssl), 0);
        CHECK_EQ(SSL_shutdown(c.ssl), 1);
      } else {
        c.ask(1000, "Connection: close\r\n");
        CHECK(c.whole(1000));
        CHECK(c.closed());
      }
      if (fin) {
        char byte;
        CHECK_EQ(::recv(c.fd, &byte, 1, 0), 0);
      }
      ::close(std::exchange(c.fd, -1));
      CHECK(wait_for([&] { return s.connections() == 0; }));
      CHECK(std::chrono::steady_clock::now() - started < std::chrono::milliseconds(1500));
    }
}

// One is idle, one gets a file that it doesn't read, and one ended its output before the answer.
void test_the_server_stops() {
  Setup s;
  Client idle(s), stalled(s), half(s);
  for (const Client* c : {&idle, &stalled, &half}) c->change();
  stalled.ask(kFile);
  half.ask(300'000, "Connection: close\r\n");
  ::shutdown(half.fd, SHUT_WR);
  pause(100);
  bool half_got_it = false;
  std::thread reader([&] { half_got_it = half.whole(300'000) && half.closed(); });
  const auto started = std::chrono::steady_clock::now();
  s.server.stop(1);
  CHECK(std::chrono::steady_clock::now() - started < std::chrono::seconds(5));
  CHECK_EQ(s.connections(), 0u);
  reader.join();
  CHECK(half_got_it);
  CHECK(idle.closed());
  CHECK(!stalled.whole(kFile));
}

}  // namespace

int main() {
  std::signal(SIGPIPE, SIG_IGN);
  if (!kernel_tls_available()) {
    CHECK(!std::getenv("WIREHAWK_REQUIRE_KERNEL_TLS"));
    std::fprintf(stderr, "(skipped: no kernel TLS)\n");
    return finish_tests("test_h1_kernel_tls");
  }
  {
    Setup s;
    test_the_end_of_a_slow_response(s, false);
    test_the_end_of_a_slow_response(s, true);
    test_clients_that_leave(s);
    test_orderly_ends(s);
  }
  test_the_server_stops();
  return finish_tests("test_h1_kernel_tls");
}
