// Server connection end to end: raw bytes -> serve_tcp (h2c sniff, HTTP/1.1
// or HTTP/2) -> handler that echoes the request body. Runs over a socketpair.
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdint>
#include <future>
#include <memory>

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

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static Fixture fx;
  int sv[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 0;
  auto& io = fx.engine->at(0);
  std::promise<void> started;
  io.submit([&, fd = sv[1]] {
    asio::ip::tcp::socket sock(io.context());
    asio::error_code ec;
    sock.assign(asio::ip::tcp::v4(), fd, ec);
    if (!ec) fx.core->serve_tcp(io, std::move(sock), {asio::ip::address_v4::loopback(), 1}, nullptr, {});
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
  char buf[16384];
  for (int rounds = 0; rounds < 50; ++rounds) {  // drain responses until EOF (bounded)
    pollfd p{sv[0], POLLIN, 0};
    if (::poll(&p, 1, 100) <= 0) break;
    if (::read(sv[0], buf, sizeof buf) <= 0) break;
  }
  ::close(sv[0]);
  return 0;
}
