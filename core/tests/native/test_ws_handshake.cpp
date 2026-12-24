// Pool::websocket() against a server that never answers: whatever ends the
// handshake, nothing of it stays, also if the I/O thread no longer runs.
#include <chrono>
#include <future>

#include "client/pool.hpp"
#include "test_h2_common.hpp"

using namespace wh;
using namespace wh::test;

namespace {

enum class End { close, cancel, drop, stop, halt };

// Whether the other side of `peer` is closed, or will be soon.
bool is_closed(asio::ip::tcp::socket& peer) {
  peer.non_blocking(true);
  asio::error_code ec = asio::error::would_block;
  char c;
  for (int i = 0; i < 5000 && ec == asio::error::would_block; ++i) {
    peer.read_some(asio::buffer(&c, 1), ec);
    if (ec == asio::error::would_block) std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  return ec == asio::error::eof || ec == asio::error::connection_reset;
}

void test_a_handshake_that_ends_leaves_nothing(End how, bool then_close) {
  using asio::ip::tcp;
  asio::io_context ctx;
  tcp::acceptor listener(ctx, {asio::ip::address_v4::loopback(), 0});
  tcp::socket peer(ctx);
  auto engine = Engine::create(1);
  std::weak_ptr<Engine> engine_alive = engine;
  auto pool = Pool::create(engine, {});
  std::weak_ptr<Pool> pool_alive = pool;
  auto token = std::make_shared<int>();
  std::weak_ptr<int> callback_alive = token;
  auto result = std::make_shared<std::promise<Error>>();
  auto ended = result->get_future();

  ClientRequest req;
  req.origin.scheme = "ws";
  req.origin.host = "127.0.0.1";
  req.origin.port = listener.local_endpoint().port();
  req.target = "/";
  auto handle = pool->websocket(std::move(req), {}, [token = std::move(token), result](WsConnectResult r, Error e) {
    CHECK(!r.ws);
    result->set_value(std::move(e));
  });
  listener.accept(peer);
  std::string head;
  asio::read_until(peer, asio::dynamic_buffer(head), "\r\n\r\n");
  CHECK(head.starts_with("GET / HTTP/1.1\r\n"));
  std::promise<void> reads;  // the answer: the loop has been through the end of the write
  engine->at(0).submit([&] { asio::post(engine->at(0).context(), [&] { reads.set_value(); }); });
  reads.get_future().wait();

  if (how == End::stop) engine->stop();
  if (how == End::halt) engine->halt();
  if (how == End::close || then_close) pool->close();
  if (how == End::cancel || then_close) handle->cancel();
  if (how == End::close || how == End::cancel) {
    const bool ready = ended.wait_for(std::chrono::seconds(5)) == std::future_status::ready;
    CHECK(ready);
    if (ready) CHECK(ended.get().kind == (how == End::close ? ErrorKind::closed : ErrorKind::cancelled));
    CHECK(is_closed(peer));
  }
  handle.reset();
  pool.reset();
  engine.reset();
  // An engine whose last owner goes on its own thread ends on another one.
  for (int i = 0; i < 5000 && !engine_alive.expired(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(1));
  CHECK(engine_alive.expired());
  CHECK(pool_alive.expired());
  CHECK(callback_alive.expired());
  CHECK(is_closed(peer));  // the transport is gone too
}

}  // namespace

int main() {
  for (End how : {End::close, End::cancel, End::drop}) test_a_handshake_that_ends_leaves_nothing(how, false);
  for (End how : {End::stop, End::halt})
    for (bool then_close : {false, true}) test_a_handshake_that_ends_leaves_nothing(how, then_close);
  return finish_tests("test_ws_handshake");
}
