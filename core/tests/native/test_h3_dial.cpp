// connect_h3() to a server that never answers: however the dial ends, nothing of it stays.
#include "test_h3_common.hpp"

using namespace wh;
using namespace wh::h3test;

namespace {

constexpr auto kNever = std::future_status::timeout;

enum class End { give_up, own_timeout, hurry, hurry_later, late_hurry };

void test_a_dial_without_an_answer(IoThread& io, const std::shared_ptr<TlsContext>& tls, End how, int addresses) {
  asio::io_context ctx;
  asio::ip::udp::socket silent(ctx, {asio::ip::address_v4::loopback(), 0});
  auto token = std::make_shared<int>();
  std::weak_ptr<int> callback_alive = token;
  auto result = std::make_shared<std::promise<Error>>();
  auto ended = result->get_future();

  Origin o;
  o.scheme = "https";
  o.host = "127.0.0.1";
  o.port = silent.local_endpoint().port();
  for (int i = 0; i < addresses; ++i) o.pin.push_back("127.0.0.1");
  const double timeout = how == End::own_timeout || how == End::late_hurry ? 0.3 : 60;
  const auto start = Clock::now();
  H3Dial dial = on_io(io, [&] {
    return connect_h3(io, o, o.port, tls, {}, timeout, {}, DnsUse{},
                      [token = std::move(token), result = std::move(result)](std::shared_ptr<ClientConn> c, Error e) {
                        H3CHECK(!c);
                        result->set_value(std::move(e));
                      });
  });
  H3CHECK(dial.give_up && dial.hurry);
  char packet[2048];
  asio::ip::udp::endpoint client;
  if (how != End::hurry) silent.receive_from(asio::buffer(packet), client);  // it is on its way
  io.submit([&] {
    if (how == End::give_up) dial.give_up();
    if (how == End::hurry || how == End::hurry_later) dial.hurry(0.3);
    if (how == End::late_hurry) dial.hurry(60);  // it has less time already
  });
  if (how != End::give_up) {
    const bool ready = ended.wait_for(std::chrono::seconds(10)) != kNever;
    H3CHECK(ready);
    if (ready) H3CHECK(ended.get().detail == ErrorDetail::connect_timeout);
    H3CHECK(Clock::now() - start >= std::chrono::milliseconds(290));
  }
  for (int i = 0; i < 1000 && !callback_alive.expired(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(1));
  H3CHECK(callback_alive.expired());
  // The socket too: no closing period. Then the system refuses what is sent to it.
  if (how == End::hurry) silent.receive_from(asio::buffer(packet), client);
  silent.connect(client);
  bool refused = false;
  for (int i = 0; i < 100 && !refused; ++i) {
    asio::error_code ec;
    silent.send(asio::buffer("?", 1), 0, ec);
    refused = ec == asio::error::connection_refused;
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  H3CHECK(refused);
  if (how == End::give_up) {
    bool called = true;
    try {
      ended.get();
    } catch (const std::future_error&) {
      called = false;  // the promise went with the callback
    }
    H3CHECK(!called);
  }
  on_io(io, [&] {  // whatever comes too late does nothing
    dial.hurry(1);
    dial.give_up();
    return 0;
  });
}

}  // namespace

int main() {
  TempCert cert;
  auto engine = Engine::create(1);
  auto tls = client_quic_tls();
  for (End how : {End::give_up, End::own_timeout, End::hurry, End::hurry_later, End::late_hurry})
    for (int addresses : {1, 3}) test_a_dial_without_an_answer(engine->at(0), tls, how, addresses);
  engine->stop();
  return finish("test_h3_dial");
}
