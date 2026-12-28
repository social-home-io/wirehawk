// A streamed response that the application keeps after it has let go of the client, whose engine
// nobody else has: its body can still be read or cancelled, never touches an I/O thread that is
// gone, and lets go of the engine once it is over.
#include <chrono>
#include <future>

#include "client/pool.hpp"
#include "test_h2_common.hpp"

using namespace wh;
using namespace wh::test;

namespace {

using asio::ip::tcp;

template <class F>
bool soon(F condition) {
  for (int i = 0; i < 5000 && !condition(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(1));
  return condition();
}

// A response of which `sent` has arrived, on an engine that only its client and its body have.
struct Kept {
  asio::io_context ctx;
  tcp::acceptor listener{ctx, {asio::ip::address_v4::loopback(), 0}};
  tcp::socket peer{ctx};
  std::shared_ptr<Engine> engine = Engine::create(1);
  std::weak_ptr<Engine> alive = engine;
  std::shared_ptr<Pool> pool = Pool::create(engine, {});
  std::shared_ptr<ResponseBody> body;

  Kept(size_t length, const std::string& sent) {
    ClientRequest req;
    req.origin = {"http", "127.0.0.1", listener.local_endpoint().port(), {}, {}};
    req.method = "GET";
    req.target = "/";
    req.stream = true;
    std::promise<std::shared_ptr<ClientResponse>> result;
    pool->request(std::move(req), [&](std::shared_ptr<ClientResponse> r, Error e) {
      CHECK(!e);
      result.set_value(std::move(r));
    });
    listener.accept(peer);
    std::string head;
    asio::read_until(peer, asio::dynamic_buffer(head), "\r\n\r\n");
    // Together: the body is there when the loop has been through the head.
    asio::write(peer, asio::buffer("HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(length) + "\r\n\r\n" + sent));
    if (auto r = result.get_future().get()) body = r->stream;
    CHECK(body != nullptr);
    turn();
  }

  void turn() {
    std::promise<void> done;
    engine->at(0).submit([&] { done.set_value(); });
    done.get_future().wait();
  }

  void drop_client() {
    std::promise<void> closed;
    pool->close([&] { closed.set_value(); });
    closed.get_future().wait();
    std::weak_ptr<Pool> gone = pool;
    pool.reset();
    engine.reset();
    CHECK(soon([&] { return gone.expired(); }));
  }

  // What a read() gives: the data, "" at the end, or "!" and the kind of error.
  std::string read() {
    auto p = std::make_shared<std::promise<std::string>>();
    auto got = p->get_future();
    body->read([p](Payload d, bool eof, Error e) {
      p->set_value(e ? "!" + std::to_string(static_cast<int>(e.kind)) : eof ? "" : std::string(d.view()));
    });
    const bool ready = got.wait_for(std::chrono::seconds(5)) == std::future_status::ready;
    CHECK(ready);
    return ready ? got.get() : "?";
  }

  bool engine_goes() {
    return soon([&] { return alive.expired(); });
  }
};

std::string failed(ErrorKind kind) { return "!" + std::to_string(static_cast<int>(kind)); }

void test_an_unread_body(bool complete) {
  Kept k(complete ? 3 : 100, "abc");
  k.drop_client();
  CHECK(!k.alive.expired());  // something is left to read
  CHECK_EQ(k.read(), std::string("abc"));
  CHECK(k.engine_goes());  // although the body is still here
  const std::string end = k.read();
  CHECK(complete ? end.empty() : end[0] == '!');
  CHECK_EQ(k.read(), end);
  k.body->cancel();  // nothing is left to cancel
  CHECK_EQ(k.read(), end);
  CHECK(!complete || k.body->over());
  bool here = false;
  k.body->post([&] { here = true; });
  CHECK(here);
}

void test_a_body_that_is_cancelled_late() {
  Kept k(100, "abc");
  k.drop_client();
  k.body->cancel();
  CHECK(k.engine_goes());
  CHECK_EQ(k.read(), failed(ErrorKind::cancelled));
  k.body->cancel();
}

void test_a_body_that_is_dropped() {
  Kept k(100, "abc");
  k.drop_client();
  k.body.reset();
  CHECK(k.engine_goes());
}

// The close of the client ends a body of which nothing is left to read.
void test_a_body_that_waits() {
  Kept k(100, "abc");
  CHECK_EQ(k.read(), std::string("abc"));
  k.drop_client();
  CHECK(k.engine_goes());
  const std::string end = k.read();
  CHECK_EQ(end[0], '!');
  k.body->cancel();
  CHECK_EQ(k.read(), end);
}

// Reads and cancels of several threads while the engine goes: each read gets an answer.
void test_a_race_with_the_release() {
  for (int round = 0; round < 100; ++round) {
    Kept k(100, "abc");
    k.drop_client();
    std::atomic<int> answers{0};
    constexpr int kThreads = 4, kReads = 25;
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t)
      threads.emplace_back([&, t] {
        for (int i = 0; i < kReads; ++i) {
          if (t == 0 && i == kReads / 2) k.body->cancel();
          k.body->read([&](Payload, bool, Error) { ++answers; });
        }
      });
    for (auto& t : threads) t.join();
    CHECK(soon([&] { return answers == kThreads * kReads; }));
    CHECK(k.engine_goes());
  }
}

}  // namespace

int main() {
  for (bool complete : {true, false}) test_an_unread_body(complete);
  test_a_body_that_is_cancelled_late();
  test_a_body_that_is_dropped();
  test_a_body_that_waits();
  test_a_race_with_the_release();
  return finish_tests("test_stream_after_client");
}
