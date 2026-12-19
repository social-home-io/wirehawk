// HTTP/1.1 server: pipelining limit (Http1Settings.max_pipelined) and the
// shared request-body queue, over raw sockets.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>

#include "test_h2_common.hpp"

using namespace wh;
using namespace wh::test;

namespace {

int connect_to(uint16_t port) {
  int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_port = htons(port);
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) {
    ::close(fd);
    return -1;
  }
  int small = 16 * 1024;  // let the server's writes stall quickly
  ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &small, sizeof(small));
  return fd;
}

void send_all(int fd, std::string_view s) {
  while (!s.empty()) {
    ssize_t n = ::send(fd, s.data(), s.size(), MSG_NOSIGNAL);
    if (n <= 0) return;
    s.remove_prefix(static_cast<size_t>(n));
  }
}

// Reads until `n` responses with Content-Length bodies were parsed (or EOF /
// timeout); returns their bodies.
std::vector<std::string> read_responses(int fd, size_t n, int timeout_ms = 5000) {
  std::vector<std::string> bodies;
  std::string buf;
  char tmp[65536];
  auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (bodies.size() < n && std::chrono::steady_clock::now() < deadline) {
    for (;;) {  // parse what we have
      size_t end = buf.find("\r\n\r\n");
      if (end == std::string::npos) break;
      std::string head = buf.substr(0, end);
      size_t cl = 0;
      for (size_t p = 0; (p = head.find("\r\n", p)) != std::string::npos;) {
        p += 2;
        if (head.compare(p, 16, "Content-Length: ") == 0) cl = std::stoul(head.substr(p + 16));
      }
      if (buf.size() < end + 4 + cl) break;
      bodies.push_back(head.substr(9, 3) + ":" + buf.substr(end + 4, std::min<size_t>(cl, 32)));
      buf.erase(0, end + 4 + cl);
    }
    if (bodies.size() >= n) break;
    pollfd p{fd, POLLIN, 0};
    if (::poll(&p, 1, 100) <= 0) continue;
    ssize_t r = ::recv(fd, tmp, sizeof(tmp), 0);
    if (r <= 0) break;
    buf.append(tmp, static_cast<size_t>(r));
  }
  return bodies;
}

void test_pipelining_limit(size_t limit, size_t expect_dispatched) {
  auto engine = Engine::create(1);
  ServerConfig cfg;
  cfg.http1.max_pipelined = limit;
  std::atomic<int> dispatched{0};
  const std::string big(16 << 20, 'x');  // stalls the socket: the client does not read yet
  TestServer srv(engine, cfg, [&](std::shared_ptr<Exchange> ex) {
    int i = dispatched++;
    ex->respond(200, {}, Payload::from_string(std::to_string(i) + big), nullptr);
  });
  int fd = connect_to(srv.port);
  CHECK(fd >= 0);
  std::string reqs;
  for (int i = 0; i < 10; ++i) reqs += "GET /" + std::to_string(i) + " HTTP/1.1\r\nHost: x\r\n\r\n";
  send_all(fd, reqs);
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  std::fprintf(stderr, "  max_pipelined=%zu: %d dispatched while the client is not reading\n", limit,
               dispatched.load());
  CHECK_EQ(static_cast<size_t>(dispatched.load()), expect_dispatched);
  auto bodies = read_responses(fd, 10, 20000);
  CHECK_EQ(bodies.size(), size_t(10));
  for (size_t i = 0; i < bodies.size(); ++i)  // in request order
    CHECK(bodies[i].rfind("200:" + std::to_string(i) + "x", 0) == 0);
  ::close(fd);
  srv.stop();
}

void test_pipelined_order() {
  auto engine = Engine::create(1);
  ServerConfig cfg;
  std::atomic<int> n{0};
  TestServer srv(engine, cfg, [&](std::shared_ptr<Exchange> ex) {
    // Answer later from another thread, the later requests first.
    int i = n++;
    std::thread([ex, i] {
      std::this_thread::sleep_for(std::chrono::milliseconds(20 - i));
      ex->respond(200, {}, Payload::from_string(ex->head.target), nullptr);
    }).detach();
  });
  int fd = connect_to(srv.port);
  std::string reqs;
  for (int i = 0; i < 16; ++i) reqs += "GET /r" + std::to_string(i) + " HTTP/1.1\r\nHost: x\r\n\r\n";
  send_all(fd, reqs);
  auto bodies = read_responses(fd, 16);
  CHECK_EQ(bodies.size(), size_t(16));
  for (size_t i = 0; i < bodies.size(); ++i) CHECK_EQ(bodies[i], "200:/r" + std::to_string(i));
  ::close(fd);
  srv.stop();
}

void test_streamed_body_limits() {
  auto engine = Engine::create(1);
  ServerConfig cfg;
  cfg.limits.max_body_size = 1000;
  cfg.limits.inline_body_limit = 100;
  cfg.timeouts.body_read = 0.3;
  std::mutex mu;
  std::vector<Error> errors;
  TestServer srv(engine, cfg, [&](std::shared_ptr<Exchange> ex) {
    read_all(ex, [&, ex](std::string body, Error e) {
      {
        std::lock_guard lk(mu);
        errors.push_back(e);
      }
      if (!e) ex->respond(200, {}, Payload::from_string(std::to_string(body.size())), nullptr);
    });
  });
  // Too large (chunked): the reader sees too_large, the client a 413.
  int fd = connect_to(srv.port);
  std::string req = "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n";
  for (int i = 0; i < 4; ++i) req += "1f4\r\n" + std::string(500, 'a') + "\r\n";
  req += "0\r\n\r\n";
  send_all(fd, req);
  auto r = read_responses(fd, 1);
  CHECK(r.size() == 1 && r[0].rfind("413:", 0) == 0);
  ::close(fd);
  // A stalled upload: the waiting reader times out.
  fd = connect_to(srv.port);
  send_all(fd, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 500\r\n\r\nabc");
  std::this_thread::sleep_for(std::chrono::milliseconds(700));
  ::close(fd);
  // Within the limits: EOF after the whole body.
  fd = connect_to(srv.port);
  send_all(fd, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 800\r\n\r\n" + std::string(800, 'b'));
  r = read_responses(fd, 1);
  CHECK(r.size() == 1 && r[0] == "200:800");
  ::close(fd);
  srv.stop();
  std::lock_guard lk(mu);
  CHECK_EQ(errors.size(), size_t(3));
  if (errors.size() == 3) {
    CHECK(errors[0].kind == ErrorKind::too_large);
    CHECK(errors[1].kind == ErrorKind::timeout);
    CHECK(!errors[2]);
  }
}

}  // namespace

int main() {
  std::fprintf(stderr, "[pipelining limit]\n");
  test_pipelining_limit(1, 1);
  test_pipelining_limit(3, 3);
  std::fprintf(stderr, "[pipelined order]\n");
  test_pipelined_order();
  std::fprintf(stderr, "[streamed body limits]\n");
  test_streamed_body_limits();
  return finish_tests("test_h1_server");
}
