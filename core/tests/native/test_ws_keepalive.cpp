// WebSocket keepalive: a pong that arrives after the ping timer expired, but
// before its callback runs (the I/O thread was busy).
#include <future>

#include "test_h2_common.hpp"
#include "websocket/websocket.hpp"

using namespace wh;
using namespace wh::test;

namespace {

// The peer of a server-side session, on the session's I/O thread.
class FakeStream final : public ByteStream {
 public:
  explicit FakeStream(IoThread& io) : io_(io) {}
  std::function<void()> on_ping;  // the next one
  int pings = 0;

  void feed(std::string_view data) {
    std::memcpy(buf_.data(), data.data(), data.size());
    std::exchange(read_, {})({}, data.size());
  }
  void read_some(asio::mutable_buffer buf, IoCallback cb) override {
    buf_ = asio::buffer(buf);
    read_ = std::move(cb);
  }
  void write(const std::vector<asio::const_buffer>& bufs, IoCallback cb) override {
    if (static_cast<const uint8_t*>(bufs[0].data())[0] == 0x89) {
      ++pings;
      if (on_ping) std::exchange(on_ping, {})();
    }
    asio::post(io_.context(), [cb = std::move(cb), n = asio::buffer_size(bufs)] { cb({}, n); });
  }
  void close() override {
    if (read_) asio::post(io_.context(), [cb = std::exchange(read_, {})] { cb(asio::error::operation_aborted, 0); });
  }
  void shutdown(std::function<void()> done) override { done(); }
  bool is_open() override { return true; }
  IoThread& io() noexcept override { return io_; }

 private:
  IoThread& io_;
  asio::mutable_buffer buf_;
  IoCallback read_;
};

constexpr std::chrono::seconds kGuard{20};  // for what takes milliseconds

// Ends the session on its I/O thread and waits, while the engine runs, until
// nothing owns it any more: the engine's end drops queued callbacks, and the
// session would stay in a cycle with the read its stream still holds.
bool released(IoThread& io, std::shared_ptr<WebSocket> ws, std::shared_ptr<FakeStream> stream) {
  std::weak_ptr<WebSocket> session = ws;
  std::weak_ptr<FakeStream> peer = stream;
  asio::post(io.context(), [ws = std::move(ws), stream = std::move(stream)] {
    stream->on_ping = nullptr;
    ws->abort();
  });
  for (const auto end = Clock::now() + kGuard; !session.expired() || !peer.expired();) {
    if (Clock::now() > end) return false;
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  return true;
}

void test_pong_overtakes_the_expired_timer() {
  constexpr std::string_view kPong("\x8a\x80\0\0\0\0", 6);
  auto engine = Engine::create(1);
  auto& io = engine->at(0);
  auto stream = std::make_shared<FakeStream>(io);
  WsOptions opts;
  opts.ping_interval = 1.0;
  opts.ping_timeout = 0.05;
  auto ws = WebSocket::create(stream, opts, "");
  // Shared with the callbacks: they may run after a wait that gave up.
  struct Seen {
    std::promise<void> done;
    int pings = 0;
    bool closed = true;
  };
  auto seen = std::make_shared<Seen>();
  auto done = seen->done.get_future();
  stream->on_ping = [&io, seen, peer = std::weak_ptr(stream), session = std::weak_ptr(ws)] {
    asio::post(io.context(), [&io, seen, stream = peer.lock(), ws = session.lock()] {
      // Busy past the ping timeout. The loop then queues, in this order, the
      // pong, the callback of the expired timer and the check.
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
      asio::post(io.context(), [&io, seen, stream, ws] {
        stream->feed(kPong);
        asio::post(io.context(), [seen, stream, ws] {
          seen->pings = stream->pings;
          seen->closed = ws->closed();
          ws->abort();
          seen->done.set_value();
        });
      });
    });
  };
  ws->start();
  const bool finished = done.wait_for(kGuard) == std::future_status::ready;
  CHECK(finished);
  if (finished) {
    CHECK_EQ(seen->pings, 1);  // the next one is due a whole interval after the pong
    CHECK(!seen->closed);
  }
  CHECK(released(io, std::move(ws), std::move(stream)));
}

}  // namespace

int main() {
  test_pong_overtakes_the_expired_timer();
  return finish_tests("test_ws_keepalive");
}
