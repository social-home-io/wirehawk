// HTTP/2 client: what a connection tells its owner when the server changes how
// many requests it takes, that a server can't make it do so without end, and
// what the pool then counts on for its other connections.
#include <thread>

#include "client/pool.hpp"
#include "test_h2_common.hpp"

using namespace wh;
using namespace wh::test;

namespace {
struct Counting final : Owner {
  std::atomic<int> more{0}, fewer{0};
  void conn_changed(ClientConn*, bool less) override { ++(less ? fewer : more); }
};

std::string frame(uint8_t type, uint8_t flags, const std::string& payload) {
  std::string f;
  for (int shift : {16, 8, 0}) f += static_cast<char>(payload.size() >> shift);
  f += static_cast<char>(type);
  f += static_cast<char>(flags);
  return f + std::string(4, '\0') + payload;
}
std::string number(uint32_t n) {
  std::string s;
  for (int shift : {24, 16, 8, 0}) s += static_cast<char>(n >> shift);
  return s;
}
std::string streams(uint32_t n) { return frame(4, 0, std::string("\0\3", 2) + number(n)); }
std::string goaway() { return frame(7, 0, number(1) + number(0)); }  // the first stream goes on

// A server that says what the test tells it.
struct Peer {
  asio::io_context ctx;
  tcp::acceptor acceptor{ctx, tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0)};
  tcp::socket sock{ctx};
  void say(const std::string& bytes) { asio::write(sock, asio::buffer(bytes)); }
};

bool soon(const std::function<bool()>& ok) {
  for (int i = 0; i < 500 && !ok(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
  return ok();
}

void test_what_a_connection_tells() {
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  auto owner = std::make_shared<Counting>();
  Peer peer;
  auto conn = connect_h2(io, peer.acceptor.local_endpoint().port(), owner);
  peer.acceptor.accept(peer.sock);
  ClientRequest req;
  req.method = "GET";
  req.origin = conn->origin;
  req.stream = true;
  auto pr = std::make_shared<PendingRequest>(io, std::move(req), [](std::shared_ptr<ClientResponse>, Error) {});
  conn->submit(pr);
  auto capacity = [&] { return on_io(io, [&] { return conn->capacity(); }); };

  peer.say(streams(10));
  CHECK(soon([&] { return owner->available == 1; }) && capacity() == 10);
  peer.say(streams(5));
  CHECK(soon([&] { return owner->fewer == 1; }) && capacity() == 5);
  peer.say(streams(5) + streams(20));
  CHECK(soon([&] { return owner->more == 1; }) && capacity() == 20);

  std::string many;
  for (uint32_t i = 0; i < 500; ++i) many += streams(i % 2 ? 1 : 3);
  peer.say(many);
  CHECK(soon([&] { return capacity() == 1; }));
  CHECK(owner->fewer + owner->more < 30);  // once for each read

  const int before = owner->more;
  many.clear();
  for (int i = 0; i < 1000; ++i) many += goaway();
  for (int i = 0; i < 3; ++i) peer.say(many);
  CHECK(soon([&] { return !on_io(io, [&] { return conn->usable(); }); }));
  CHECK(on_io(io, [&] { return conn->active(); }) == 1);
  peer.say(frame(6, 0, std::string(8, 'p')));  // PING: the answer says that all was read
  std::string got;
  asio::error_code ec;
  while (got.find(frame(6, 1, std::string(8, 'p'))) == std::string::npos && !ec) {
    char buf[4096];
    got.append(buf, peer.sock.read_some(asio::buffer(buf), ec));
  }
  CHECK(!ec && owner->more == before + 1);

  conn->close();
  CHECK(soon([&] { return owner->closed == 1; }));
}

// The limit that one connection states is also what the pool expects of those that have not stated theirs, and what it
// tells the threads that look for room. A higher one and a lower one alike, the latter also from a connection whose
// own room is as before: that one has nothing else to report.
void test_what_the_pool_counts_on() {
  auto engine = Engine::create(1);
  PoolOptions options;
  options.max_connections = 3;
  auto pool = Pool::create(engine, options);
  asio::io_context ctx;
  tcp::acceptor acceptor{ctx, tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0)};
  const Origin to{"http", "127.0.0.1", acceptor.local_endpoint().port(), {}, {}};
  const auto connection_of_a_request = [&](bool own) {
    ClientRequest req;
    req.origin = to;
    req.version = 2;
    req.fresh_connection = own;
    pool->request(std::move(req), [](std::shared_ptr<ClientResponse>, Error) {});
    return acceptor.accept();
  };
  const auto becomes = [&](Shortage s) { return soon([&] { return pool->slots().shortage(to) == s; }); };

  tcp::socket stated = connection_of_a_request(false);
  asio::write(stated, asio::buffer(streams(1)));
  CHECK(becomes(Shortage::opens));
  tcp::socket silent = connection_of_a_request(false);
  tcp::socket own = connection_of_a_request(true);
  CHECK(becomes(Shortage::waits));  // each of the three has its request
  asio::write(own, asio::buffer(streams(50)));
  CHECK(becomes(Shortage::none));  // on the silent one
  asio::write(stated, asio::buffer(streams(1)));
  CHECK(becomes(Shortage::waits));
  pool->close();
}
}  // namespace

int main() {
  test_what_a_connection_tells();
  test_what_the_pool_counts_on();
  return finish_tests("test_h2_client_changes");
}
