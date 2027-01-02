// Server connection end to end: raw bytes -> serve_tcp (h2c sniff, HTTP/1.1
// or HTTP/2) -> handler that echoes the request body. Runs over a socketpair.
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <future>
#include <memory>
#include <string>
#include <string_view>

#include "server/server.hpp"

namespace {

void read_body(const std::shared_ptr<wh::Exchange>& ex, std::shared_ptr<std::string> acc) {
  ex->read_body([ex, acc](wh::Payload p, bool eof, wh::Error e) {
    if (e) {
      ex->abort();
      return;
    }
    if (p.size) acc->append(p.data, p.size);
    if (eof)
      ex->respond(200, {{"content-type", "application/octet-stream"}}, wh::Payload::from_string(*acc), nullptr);
    else
      read_body(ex, acc);
  });
}

struct Fixture {
  std::shared_ptr<wh::Engine> engine = wh::Engine::create(1);
  std::shared_ptr<wh::ServerCore> core;
  Fixture() {
    wh::ServerConfig cfg;
    cfg.limits.max_body_size = 64 * 1024;
    cfg.limits.inline_body_limit = 512;  // exercise both inline and streamed bodies
    cfg.limits.max_header_size = 4096;
    cfg.timeouts.keepalive = 1;
    cfg.timeouts.request_header = 1;
    cfg.timeouts.body_read = 1;
    cfg.timeouts.write = 1;
    core = std::make_shared<wh::ServerCore>(engine, cfg, [](std::shared_ptr<wh::Exchange> ex) {
      if (ex->body_complete) {
        ex->respond(200, {}, wh::Payload::from_string(ex->body), nullptr);
      } else {
        read_body(ex, std::make_shared<std::string>());
      }
    });
  }
};

// What the server answers to these bytes. It is over when nothing comes for `wait_ms`.
std::string exchange(const uint8_t* data, size_t size, int wait_ms = 100) {
  static Fixture fx;
  int sv[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return {};
  auto& io = fx.engine->at(0);
  std::promise<void> started;
  io.submit([&, fd = sv[1]] {
    asio::ip::tcp::socket sock(io.context());
    asio::error_code ec;
    sock.assign(asio::ip::tcp::v4(), fd, ec);
    wh::ConnectionSlots slots;
    slots.pending = fx.core->hold(0);  // as from a listener: a connection without it is closed at once
    if (!ec) fx.core->serve_tcp(io, std::move(sock), {asio::ip::address_v4::loopback(), 1}, nullptr, std::move(slots));
    started.set_value();
  });
  started.get_future().wait();

  size_t off = 0;
  while (off < size) {
    ssize_t n = ::write(sv[0], data + off, size - off);
    if (n <= 0) break;
    off += static_cast<size_t>(n);
  }
  ::shutdown(sv[0], SHUT_WR);
  std::string answer;
  char buf[16384];
  for (int rounds = 0; rounds < 50; ++rounds) {  // drain responses until EOF (bounded)
    pollfd p{sv[0], POLLIN, 0};
    if (::poll(&p, 1, wait_ms) <= 0) break;
    ssize_t n = ::read(sv[0], buf, sizeof buf);
    if (n <= 0) break;
    answer.append(buf, static_cast<size_t>(n));
  }
  ::close(sv[0]);
  return answer;
}

}  // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  ::signal(SIGPIPE, SIG_IGN);  // the server may close first
  // Without an answer to this the harness tests nothing, and would not show it.
  constexpr std::string_view kRequest = "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
  // The server ends the connection, so only a slow machine waits that long.
  const std::string answer = exchange(reinterpret_cast<const uint8_t*>(kRequest.data()), kRequest.size(), 10'000);
  if (!answer.starts_with("HTTP/1.1 200 ")) {
    std::fprintf(stderr, "fuzz_server_conn: the server does not answer: \"%s\"\n", answer.c_str());
    std::abort();
  }
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  exchange(data, size);
  return 0;
}
