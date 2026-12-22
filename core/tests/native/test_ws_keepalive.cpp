// WebSocket keepalive: a pong that arrives after the ping timer expired, but
// before its callback runs (the I/O thread was busy).
#include <latch>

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

void test_pong_overtakes_the_expired_timer() {
  constexpr std::string_view kPong("\x8a\x80\0\0\0\0", 6);
  auto engine = Engine::create(1);
  auto& io = engine->at(0);
  auto stream = std::make_shared<FakeStream>(io);
  WsOptions opts;
  opts.ping_interval = 1.0;
  opts.ping_timeout = 0.05;
  auto ws = WebSocket::create(stream, opts, "");
  std::latch done(1);
  int pings = 0;
  bool closed = true;
  stream->on_ping = [&] {
    asio::post(io.context(), [&] {
      // Busy past the ping timeout. The loop then queues, in this order, the
      // pong, the callback of the expired timer and the check.
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
      asio::post(io.context(), [&] {
        stream->feed(kPong);
        asio::post(io.context(), [&] {
          pings = stream->pings;
          closed = ws->closed();
          done.count_down();
        });
      });
    });
  };
  ws->start();
  done.wait();
  CHECK_EQ(pings, 1);  // the next one is due a whole interval after the pong
  CHECK(!closed);
  ws->abort();
}

}  // namespace

int main() {
  test_pong_overtakes_the_expired_timer();
  return finish_tests("test_ws_keepalive");
}
