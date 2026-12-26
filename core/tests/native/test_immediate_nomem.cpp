// A read or write of a socket that needs no waiting, begun while no memory is left. asio queues
// the completion of such an operation inside the call that begins it, and an allocation that fails
// there must leave the transport as it was: the call throws and nothing was begun, or it returns and the
// callback comes once. Run under ASan, this also shows that nothing is destroyed twice.
#include <array>
#include <future>
#include <memory>
#include <string>
#include <vector>

#include "base/io.hpp"
#include "net/transport.hpp"
#include "test_alloc_fail.hpp"
#include "test_h2_common.hpp"

using namespace wh;
using namespace wh::test;

namespace {

// Runs `fn` on the I/O thread and waits for it.
template <class F>
void on_io(IoThread& io, F fn) {
  std::promise<void> done;
  io.submit([&] {
    fn();
    done.set_value();
  });
  done.get_future().wait();
}

// Lets every task that is queued on the I/O thread run.
void turn(IoThread& io) {
  for (int i = 0; i < 3; ++i) on_io(io, [] {});
}

struct Pair {
  std::shared_ptr<TcpTransport> ours;
  tcp::socket peer;
  explicit Pair(IoThread& io) : peer(io.context()) {
    on_io(io, [&] {
      tcp::acceptor acceptor(io.context(), tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0));
      tcp::socket sock(io.context());
      sock.connect(acceptor.local_endpoint());
      acceptor.accept(peer);
      ours = std::make_shared<TcpTransport>(io, std::move(sock));
    });
  }
};

// What a caller of the transport passes: a callback that owns something, so that it does not fit
// into a std::function without an allocation.
struct Seen {
  int calls = 0;
  size_t bytes = 0;
  asio::error_code ec;
};
IoCallback callback(std::shared_ptr<Seen> seen, std::shared_ptr<TcpTransport> keep) {
  return [seen = std::move(seen), keep = std::move(keep)](const asio::error_code& ec, size_t n) {
    ++seen->calls;
    seen->bytes = n;
    seen->ec = ec;
  };
}

// Each allocation of one call fails in turn, until a call needs none that fails.
template <class Prepare, class Begin>
void every_allocation(IoThread& io, const char* what, Prepare prepare, Begin begin) {
  int thrown = 0, begun = 0;
  for (size_t n = 1; n < 64; ++n) {
    auto seen = std::make_shared<Seen>();
    bool threw = false, hit = false;
    prepare();
    on_io(io, [&] {
      IoCallback cb = callback(seen, nullptr);
      t_fail_in = n;
      try {
        begin(std::move(cb));
      } catch (const std::bad_alloc&) {
        threw = true;
      }
      hit = t_fail_in == 0;
      t_fail_in = 0;
    });
    turn(io);
    int calls = 0;
    on_io(io, [&] { calls = seen->calls; });
    if (threw) {
      ++thrown;
      CHECK_EQ(calls, 0);  // nothing was begun
    } else {
      ++begun;
      CHECK_EQ(calls, 1);
      CHECK(!seen->ec);
    }
    if (!hit) break;  // the call made fewer allocations than n
  }
  std::fprintf(stderr, "%s: %d calls threw, %d began\n", what, thrown, begun);
  CHECK(begun >= 1);
}

void test_read_that_is_ready() {
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  Pair pair(io);
  std::array<char, 16> buf{};
  every_allocation(
      io, "read_some",
      [&] {
        // One byte waits in the socket: the read needs no waiting. What an earlier round began took one.
        on_io(io, [&] { asio::write(pair.peer, asio::buffer("x", 1)); });
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
      },
      [&](IoCallback cb) { pair.ours->read_some(asio::buffer(buf.data(), 1), std::move(cb)); });
  on_io(io, [&] {
    pair.ours->close();
    pair.ours.reset();
    pair.peer.close();
  });
  engine->stop();
}

void test_write_that_fits() {
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  Pair pair(io);
  const std::string piece = "hello";
  const std::vector<asio::const_buffer> bufs{asio::buffer(piece)};
  every_allocation(
      io, "write", [] {}, [&](IoCallback cb) { pair.ours->write(bufs, std::move(cb)); });
  on_io(io, [&] {
    pair.ours->close();
    pair.ours.reset();
    pair.peer.close();
  });
  engine->stop();
}

}  // namespace

int main() {
  test_read_that_is_ready();
  test_write_that_fits();
  return finish_tests("test_immediate_nomem");
}
