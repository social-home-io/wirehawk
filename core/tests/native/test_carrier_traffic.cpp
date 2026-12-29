// Requests on loops that change their threads all the time (base/carrier.hpp): over
// HTTP/1.1, TLS, HTTP/2 and HTTP/3, nothing is lost, mixed up or late. Client and server alike.
#include <atomic>
#include <cstdio>
#include <future>
#include <mutex>
#include <random>
#include <thread>

#include "base/adaptive.hpp"
#include "client/pool.hpp"
#include "test_h2_common.hpp"
#include "test_h3_common.hpp"

using namespace wh;
using namespace wh::test;
using namespace std::chrono_literals;

namespace wh {
// Moves a loop at random every few microseconds, on the first loop, as Adaptive::look() does.
struct EngineTest {
  std::shared_ptr<Engine> engine;
  std::minstd_rand rnd{1};  // NOLINT(bugprone-random-generator-seed): the same every time
  std::unique_ptr<asio::steady_timer> timer;
  std::atomic<int> moves{0};
  std::atomic<bool> ending{false};
  std::promise<void> ended;

  explicit EngineTest(std::shared_ptr<Engine> e) : engine(std::move(e)) {
    engine->at(0).submit([this] {
      timer = std::make_unique<asio::steady_timer>(engine->at(0).context());
      again();
    });
  }
  void again() {
    timer->expires_after(20us);
    timer->async_wait([this](const asio::error_code&) {
      if (ending) {
        timer.reset();
        ended.set_value();
        return;
      }
      auto& a = *engine->adaptive_;
      auto& loop = *a.loops_[rnd() % a.loops_.size()];
      auto& to = *a.carriers_[rnd() % a.carriers_.size()];
      if (!loop.moving() && loop.carrier() != &to) {
        loop.carrier()->hand_over(loop, to);
        ++moves;
      }
      again();
    });
  }
  // The last tick says so itself: one that is due already can't be cancelled any more.
  void end() {
    ending = true;
    ended.get_future().wait();
  }
};
}  // namespace wh

namespace {

std::string body(int i) {
  std::string s(static_cast<size_t>(i % 7) * 20000 + 10, 'a');
  for (size_t at = 0; at < s.size(); at += 97) s[at] = static_cast<char>('a' + (at + static_cast<size_t>(i)) % 26);
  return s;
}

void requests(const std::shared_ptr<Pool>& pool, uint16_t port, bool tls, int version, const char* name) {
  constexpr int kAtOnce = 24, kAll = 1500;
  std::atomic<int> next{0}, good{0};
  std::mutex mu;
  std::vector<RequestHandlePtr> handles;
  std::promise<void> done;
  std::atomic<int> left{kAtOnce};
  std::function<void()> send = [&] {
    const int i = next++;
    if (i >= kAll) {
      if (--left == 0) done.set_value();
      return;
    }
    ClientRequest r = make_req(port, "POST", "/echo", tls);
    r.version = version;
    r.body = Payload::from_string(body(i));
    r.has_body = true;
    auto h = pool->request(std::move(r), [&, i](std::shared_ptr<ClientResponse> resp, Error e) {
      if (!e && resp && resp->status == 200 && resp->body == body(i))
        ++good;
      else
        std::fprintf(stderr, "%s, request %d: %s\n", name, i, e.message.c_str());
      send();
    });
    std::lock_guard lk(mu);
    handles.push_back(std::move(h));
  };
  for (int i = 0; i < kAtOnce; ++i) send();
  CHECK(done.get_future().wait_for(60s) == std::future_status::ready);
  CHECK_EQ(good.load(), kAll);
}

}  // namespace

int main() {
  if (!Engine::can_scale()) return 0;
  // As many threads at least as at most: only the test moves the loops.
  auto serving = Engine::create(4, IoRange{.least = 3, .most = 3});
  auto asking = Engine::create(4, IoRange{.least = 3, .most = 3});
  TempCert cert;
  const h3test::TempCert quic_cert;
  RequestHandler echo = [](std::shared_ptr<Exchange> ex) {
    read_all(ex, [ex](std::string got, Error err) {
      if (!err) ex->respond(200, {}, Payload::from_string(std::move(got)), nullptr);
    });
  };
  TestServer plain(serving, ServerConfig{}, echo);
  TestServer tls(serving, ServerConfig{}, echo, server_tls(cert));
  h3test::TestServer quic(serving, ServerConfig{}, echo, h3test::server_quic_tls(quic_cert));
  PoolOptions opts;
  opts.tls = client_tls({"h2", "http/1.1"});
  opts.tls_h1 = client_tls({"http/1.1"});
  opts.quic_tls = h3test::client_quic_tls();
  auto pool = Pool::create(asking, opts);
  {
    EngineTest one(serving), two(asking);
    requests(pool, plain.port, false, 1, "HTTP/1.1");
    requests(pool, tls.port, true, 1, "HTTP/1.1 with TLS");
    requests(pool, tls.port, true, 2, "HTTP/2");
    requests(pool, quic.port, true, 3, "HTTP/3");
    one.end();
    two.end();
    std::printf("%d and %d moves\n", one.moves.load(), two.moves.load());
    CHECK(one.moves > 100 && two.moves > 100);
  }
  pool->close();
  pool.reset();
  plain.stop();
  tls.stop();
  quic.stop();
  CHECK_EQ(h3test::g_failures.load(), 0);
  return finish_tests("carrier traffic");
}
