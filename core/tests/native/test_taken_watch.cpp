// TakenWatch: progress that only the peer's kernel tells of. It looks while
// somebody waits for that, once more on request, and never on its own account.
#include "test_h2_common.hpp"

using namespace wh;
using namespace wh::test;

namespace {

// A connection whose loop the test runs itself, to a peer that reads on request.
struct Connection {
  IoThread io;  // never started
  asio::io_context peer_ctx;
  tcp::socket peer{peer_ctx};
  std::shared_ptr<TcpTransport> t;
  std::string data = std::string(32 << 20, 'x');  // more than the buffers hold

  Connection() {
    tcp::acceptor acceptor(peer_ctx, tcp::endpoint(asio::ip::address_v4::loopback(), 0));
    acceptor.set_option(asio::socket_base::receive_buffer_size(64 * 1024));
    tcp::socket s(io.context());
    s.connect(acceptor.local_endpoint());
    acceptor.accept(peer);
    t = std::make_shared<TcpTransport>(io, std::move(s));
    t->set_write_progress([] {});
    t->write({asio::buffer(data)}, [](const asio::error_code&, size_t) {});
    fill();
  }
  ~Connection() {
    t->close();
    turn(1);
  }
  void turn(int ms) {
    const auto end = Clock::now() + std::chrono::milliseconds(ms);
    do {
      io.context().poll();
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    } while (Clock::now() < end);
  }
  // Until the peer's kernel takes nothing more. Window probes get a little through.
  void fill() {
    for (uint64_t before = UINT64_MAX; before != t->taken();) {
      before = t->taken();
      turn(600);
    }
  }
  void take(size_t n) {
    std::vector<char> buf(n);
    asio::read(peer, asio::buffer(buf));
    std::this_thread::sleep_for(std::chrono::milliseconds(50));  // the acknowledgement
  }
};

void test_it_looks_while_somebody_waits() {
  Connection c;
  int asked = 0, moved = 0;
  double timeout = 0.08;
  TakenWatch watch(*c.t, [&](uint64_t) { ++moved; }, [&](uint64_t) { return ++asked, timeout; });
  watch.start(timeout);
  c.turn(200);
  CHECK(asked >= 3);
  CHECK_EQ(moved, 0);
  c.take(1 << 20);
  c.turn(60);
  CHECK(moved >= 1);

  timeout = 0;  // nobody does any more, although the peer has not taken everything
  c.turn(60);
  asked = moved = 0;
  c.take(1 << 20);
  c.turn(200);
  CHECK_EQ(asked, 0);
  CHECK_EQ(moved, 0);

  timeout = 0.08;  // the next write
  watch.start(timeout);
  c.take(1 << 20);
  c.turn(60);
  CHECK(moved >= 1);
}

// Progress since the last look is there for whoever is about to give up.
void test_one_more_look() {
  Connection c;
  int moved = 0;
  TakenWatch watch(*c.t, [&](uint64_t) { ++moved; }, [](uint64_t) { return 3600.0; });
  watch.start(3600);
  watch.look();
  CHECK_EQ(moved, 0);
  c.take(1 << 20);
  c.turn(1);
  CHECK_EQ(moved, 0);
  watch.look();
  CHECK_EQ(moved, 1);
}

// The shortest timeout sets the pace only as long as it is among them.
void test_the_pace_goes_back() {
  Connection c;
  int asked = 0;
  TakenWatch watch(*c.t, [](uint64_t) {}, [&](uint64_t) { return ++asked, 3600.0; });
  watch.start(0.04);
  c.turn(200);
  CHECK_EQ(asked, 1);
}

// What the peer took before somebody with a shorter timeout came doesn't count for them.
void test_a_shorter_timeout_joins() {
  Connection c;
  std::string events;
  double timeout = 3600;
  TakenWatch watch(*c.t, [&](uint64_t) { events += 'm'; }, [&](uint64_t) { return timeout; });
  watch.start(timeout);
  c.take(1 << 20);
  c.turn(1);
  CHECK_EQ(events, "");
  watch.start(timeout = 0.08);
  events += 'j';
  CHECK_EQ(events, "mj");  // more may follow: window probes get a little through
}

}  // namespace

int main() {
  test_it_looks_while_somebody_waits();
  test_one_more_look();
  test_the_pace_goes_back();
  test_a_shorter_timeout_joins();
  return finish_tests("test_taken_watch");
}
