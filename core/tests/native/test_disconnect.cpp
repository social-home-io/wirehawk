// Exchange::disconnected() and on_disconnect(): the application learns that
// its client went away before it handed the response over, and of nothing
// that happens afterwards. Next to watch_peer(), which stays the proxy's.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>

#include "test_h2_common.hpp"
#include "websocket/websocket.hpp"

using namespace wh;
using namespace wh::test;

namespace {

int connect_to(uint16_t port) {
  int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_port = htons(port);
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) {
    ::close(fd);
    return -1;
  }
  return fd;
}

void send_all(int fd, std::string_view s) {
  while (!s.empty()) {
    ssize_t n = ::send(fd, s.data(), s.size(), MSG_NOSIGNAL);
    if (n <= 0) return;
    s.remove_prefix(static_cast<size_t>(n));
  }
}

// What the peer sent until `needle` came, it closed, or the time ran out.
std::string read_until(int fd, std::string_view needle, int timeout_ms = 5000) {
  std::string buf;
  char tmp[4096];
  auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
  while (buf.find(needle) == std::string::npos && Clock::now() < deadline) {
    pollfd p{fd, POLLIN, 0};
    if (::poll(&p, 1, 50) <= 0) continue;
    ssize_t r = ::recv(fd, tmp, sizeof(tmp), 0);
    if (r <= 0) break;
    buf.append(tmp, static_cast<size_t>(r));
  }
  return buf;
}

template <class F>
bool eventually(F cond, int timeout_ms = 5000) {
  auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
  while (!cond() && Clock::now() < deadline) std::this_thread::sleep_for(std::chrono::milliseconds(2));
  return cond();
}

// The exchanges a server dispatched, kept by the test as an application would.
struct Parked {
  std::mutex mu;
  std::vector<std::shared_ptr<Exchange>> all;
  std::atomic<int> gone{0};
  RequestHandler handler(bool with_callback) {
    return [this, with_callback](std::shared_ptr<Exchange> ex) {
      if (with_callback) ex->on_disconnect([this](const std::shared_ptr<Exchange>&) { ++gone; });
      std::lock_guard lk(mu);
      all.push_back(std::move(ex));
    };
  }
  std::shared_ptr<Exchange> wait(size_t i = 0) {
    eventually([&] {
      std::lock_guard lk(mu);
      return all.size() > i;
    });
    std::lock_guard lk(mu);
    return all.size() > i ? all[i] : nullptr;
  }
};

const char* kGet = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";

// HTTP/1.1: a close is seen once the request is watched, by the flag and by the callback.
void test_h1_close(bool with_callback, bool half_close) {
  auto engine = Engine::create(1);
  Parked parked;
  TestServer srv(engine, ServerConfig{}, parked.handler(with_callback));
  int fd = connect_to(srv.port);
  send_all(fd, kGet);
  auto ex = parked.wait();
  CHECK(ex != nullptr);
  if (!ex) return;
  CHECK(!ex->disconnected());  // the first question starts the watch (if no callback did)
  CHECK(ex->loss() == Loss::none);
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  CHECK(!ex->disconnected());  // the client is still there
  CHECK_EQ(parked.gone.load(), 0);
  if (half_close)
    ::shutdown(fd, SHUT_WR);  // as aiohttp: who stops sending counts as gone
  else
    ::close(fd);
  CHECK(eventually([&] { return ex->disconnected(); }));
  CHECK(ex->loss() == Loss::client);  // known as soon as the loss is
  CHECK(eventually([&] { return parked.gone.load() == (with_callback ? 1 : 0); }));
  if (half_close) {
    // The answer still reaches a client that only closed its sending side.
    ex->respond(200, {}, Payload::from_string("late"), nullptr);
    CHECK(read_until(fd, "late").find("late") != std::string::npos);
    ::close(fd);
  }
  CHECK(ex->disconnected());  // and it stays
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  CHECK_EQ(parked.gone.load(), with_callback ? 1 : 0);  // once
  srv.stop(0.05);
}

// when_settled() and its slot: every waiter is told once, whichever way it ends.
void test_settled(bool gone, bool with_callback) {
  auto engine = Engine::create(1);
  Parked parked;
  TestServer srv(engine, ServerConfig{}, parked.handler(with_callback));
  int fd = connect_to(srv.port);
  send_all(fd, kGet);
  auto ex = parked.wait();
  CHECK(ex != nullptr);
  if (!ex) return;
  std::atomic<int> yes{0}, no{0};
  auto count = [&](bool g) { ++(g ? yes : no); };
  ex->when_settled(count);
  ex->when_settled(count);
  auto slot = ex->settled_slot();
  CHECK(slot == ex->settled_slot());
  CHECK(!slot->wait_for(std::chrono::milliseconds(50)));
  CHECK_EQ(yes.load() + no.load(), 0);
  if (gone) {
    ::close(fd);
  } else {
    ex->respond(200, {}, Payload::from_string("ok"), nullptr);
    CHECK(read_until(fd, "ok").find("ok") != std::string::npos);
  }
  CHECK(slot->wait_for(std::chrono::seconds(5)));
  CHECK_EQ(slot->take(), gone);
  CHECK(eventually([&] { return yes.load() + no.load() == 2; }));
  ex->when_settled(count);  // known already: at once
  CHECK(eventually([&] { return yes.load() + no.load() == 3; }));
  CHECK_EQ(yes.load(), gone ? 3 : 0);
  CHECK(eventually([&] { return parked.gone.load() == (gone && with_callback ? 1 : 0); }));
  if (!gone) ::close(fd);
  srv.stop(0.05);
  CHECK_EQ(yes.load() + no.load(), 3);
}

// A watch asked for after the client left answers at the next question, and a callback at once.
void test_h1_gone_before_the_watch() {
  auto engine = Engine::create(1);
  Parked parked;
  TestServer srv(engine, ServerConfig{}, parked.handler(false));
  int fd = connect_to(srv.port);
  send_all(fd, kGet);
  auto ex = parked.wait();
  ::close(fd);
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  if (!ex) return;
  CHECK(!ex->disconnected());  // nobody looked until now
  CHECK(eventually([&] { return ex->disconnected(); }));
  std::atomic<int> late{0};
  ex->on_disconnect([&](const std::shared_ptr<Exchange>& e) {
    CHECK(e != nullptr);
    ++late;
  });
  CHECK(eventually([&] { return late.load() == 1; }));
  srv.stop(0.05);
}

// Once the response is handed over, accepted as a WebSocket or aborted, nothing is reported.
enum class Over { respond, finish, abort, websocket };
void test_h1_nothing_after_the_response(Over how, bool watch_first) {
  auto engine = Engine::create(1);
  Parked parked;
  TestServer srv(engine, ServerConfig{}, parked.handler(false));
  int fd = connect_to(srv.port);
  if (how == Over::websocket)
    send_all(fd,
             "GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
             "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n");
  else
    send_all(fd, kGet);
  auto ex = parked.wait();
  CHECK(ex != nullptr);
  if (!ex) return;
  std::atomic<int> gone{0};
  auto watch = [&] { ex->on_disconnect([&](const std::shared_ptr<Exchange>&) { ++gone; }); };
  if (watch_first) {
    watch();
    std::this_thread::sleep_for(std::chrono::milliseconds(30));  // the read that watches is pending
  }
  std::shared_ptr<WebSocket> ws;
  std::promise<void> done;
  switch (how) {
    case Over::respond: ex->respond(200, {}, Payload::from_string("done"), [&](Error) { done.set_value(); }); break;
    case Over::finish:
      ex->start_response(200, {}, nullptr);
      ex->write(Payload::from_string("part"), nullptr);
      ex->finish({}, [&](Error) { done.set_value(); });
      break;
    case Over::abort:
      ex->abort();
      done.set_value();
      break;
    case Over::websocket:
      ex->accept_websocket({}, WsOptions{}, [&](std::shared_ptr<WebSocket> w, Error e) {
        CHECK(!e);
        ws = std::move(w);
        done.set_value();
      });
      break;
  }
  done.get_future().wait();
  if (how == Over::websocket) CHECK(read_until(fd, "\r\n\r\n").find(" 101 ") != std::string::npos);
  if (!watch_first) watch();
  ::close(fd);
  std::this_thread::sleep_for(std::chrono::milliseconds(150));
  CHECK(!ex->disconnected());
  CHECK_EQ(gone.load(), 0);
  if (ws) ws->abort();
  srv.stop(0.05);
  CHECK(!ex->disconnected());  // nor does the end of the server change it
  CHECK(ex->loss() == Loss::none);
  CHECK_EQ(gone.load(), 0);
}

// A response that is only begun leaves the client to be lost.
void test_h1_close_during_a_streamed_response() {
  auto engine = Engine::create(1);
  Parked parked;
  TestServer srv(engine, ServerConfig{}, parked.handler(true));
  int fd = connect_to(srv.port);
  send_all(fd, kGet);
  auto ex = parked.wait();
  if (!ex) return;
  ex->start_response(200, {}, nullptr);
  ex->write(Payload::from_string("part"), nullptr);
  CHECK(read_until(fd, "part").find("part") != std::string::npos);
  CHECK_EQ(parked.gone.load(), 0);
  ::close(fd);
  CHECK(eventually([&] { return parked.gone.load() == 1; }));
  CHECK(ex->disconnected());
  CHECK(ex->loss() == Loss::client);
  srv.stop(0.05);
}

// The response's write timeout closes the connection: that is the cause, for the write that waited
// and for who asks why the client is gone.
void test_h1_write_timeout() {
  auto engine = Engine::create(1);
  ServerConfig cfg;
  cfg.timeouts.write = 0.2;
  Parked parked;
  Loss at_callback = Loss::none;
  TestServer srv(engine, cfg, [&](std::shared_ptr<Exchange> ex) {
    ex->on_disconnect([&](const std::shared_ptr<Exchange>& lost) {
      at_callback = lost->loss();
      ++parked.gone;
    });
    std::lock_guard lk(parked.mu);
    parked.all.push_back(std::move(ex));
  });
  int fd = connect_to(srv.port);
  send_all(fd, kGet);
  auto ex = parked.wait();
  CHECK(ex != nullptr);
  if (!ex) return;
  std::promise<Error> written;
  ex->start_response(200, {}, nullptr);
  // More than the socket buffers hold, and the client reads none of it.
  ex->write(Payload::from_string(std::string(64 * 1024 * 1024, 'x')),
            [&](Error e) { written.set_value(std::move(e)); });
  auto f = written.get_future();
  CHECK(f.wait_for(std::chrono::seconds(5)) == std::future_status::ready);
  if (f.wait_for(std::chrono::seconds(0)) == std::future_status::ready) {
    Error e = f.get();
    CHECK(e.kind == ErrorKind::closed);
    CHECK_EQ(e.message, std::string("response write timeout"));
  }
  CHECK(eventually([&] { return parked.gone.load() == 1; }));
  CHECK(at_callback == Loss::write_timeout);
  CHECK(ex->loss() == Loss::write_timeout);
  CHECK_EQ(std::string(loss_text(ex->loss())), std::string("response write timeout"));
  ::close(fd);
  srv.stop(0.05);
}

// The proxy's watcher and the application's are told both, whichever came first.
void test_both_watchers(bool proxy_first) {
  auto engine = Engine::create(1);
  Parked parked;
  TestServer srv(engine, ServerConfig{}, parked.handler(false));
  int fd = connect_to(srv.port);
  send_all(fd, kGet);
  auto ex = parked.wait();
  if (!ex) return;
  std::atomic<int> lost{0}, gone{0};
  // As a relay does: it drops the exchange when the peer is lost. That is no answer of the application's.
  auto proxy = [&] {
    ex->watch_peer([&, weak = std::weak_ptr<Exchange>(ex)] {
      ++lost;
      if (auto e = weak.lock()) e->abort();
    });
  };
  auto app = [&] { ex->on_disconnect([&](const std::shared_ptr<Exchange>&) { ++gone; }); };
  if (proxy_first) {
    proxy();
    app();
  } else {
    app();
    proxy();
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(30));
  ::close(fd);
  CHECK(eventually([&] { return lost.load() == 1 && gone.load() == 1; }));
  CHECK(ex->disconnected());
  srv.stop(0.05);
}

// The server force-closes the connection of an unanswered request: nobody is left to answer.
void test_server_stop_counts() {
  auto engine = Engine::create(1);
  Parked parked;
  TestServer srv(engine, ServerConfig{}, parked.handler(true));
  int fd = connect_to(srv.port);
  send_all(fd, kGet);
  auto ex = parked.wait();
  if (!ex) return;
  srv.stop(0.05);
  CHECK(eventually([&] { return parked.gone.load() == 1; }));
  CHECK(ex->disconnected());
  CHECK(ex->loss() == Loss::stopped);  // the client is still there
  ::close(fd);
}

// The exchange outlives its server and the engine: the question is answered on the caller's thread.
void test_after_the_engine_is_gone() {
  std::shared_ptr<Exchange> ex, answered;
  {
    auto engine = Engine::create(1);
    Parked parked;
    TestServer srv(engine, ServerConfig{}, parked.handler(false));
    int fd = connect_to(srv.port);
    send_all(fd, kGet);
    ex = parked.wait(0);
    send_all(fd, kGet);  // pipelined after the first answer
    if (ex) ex->respond(200, {}, Payload::from_string("done"), nullptr);
    answered = ex;
    ex = parked.wait(1);
    ::close(fd);
    srv.stop(0.05);
    srv.server.reset();
    engine->stop();
  }
  CHECK(ex != nullptr && answered != nullptr);
  if (!ex || !answered) return;
  int gone = 0;
  ex->on_disconnect([&](const std::shared_ptr<Exchange>&) { ++gone; });
  CHECK_EQ(gone, 1);
  CHECK(ex->disconnected());
  CHECK(ex->loss() != Loss::none);
  answered->on_disconnect([&](const std::shared_ptr<Exchange>&) { ++gone; });
  CHECK_EQ(gone, 1);  // its response was handed over
  CHECK(!answered->disconnected());
  CHECK(answered->loss() == Loss::none);
}

// Bytes after the request are the next request's: they are kept, parsed in their turn, and nothing is
// read behind them, so a watched connection takes in at most one buffer of them.
void test_h1_pipelined_bytes_are_kept() {
  auto engine = Engine::create(1);
  Parked parked;
  TestServer srv(engine, ServerConfig{}, parked.handler(true));
  int fd = connect_to(srv.port);
  send_all(fd, kGet);
  auto first = parked.wait(0);
  if (!first) return;
  std::this_thread::sleep_for(std::chrono::milliseconds(30));  // watched: a read is pending
  send_all(fd, "GET /second HTTP/1.1\r\nHost: x\r\n\r\n");
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  CHECK_EQ(parked.gone.load(), 0);
  {
    std::lock_guard lk(parked.mu);
    CHECK_EQ(parked.all.size(), size_t(1));  // not dispatched before the first is answered
  }
  first->respond(200, {}, Payload::from_string("one"), nullptr);
  auto second = parked.wait(1);
  CHECK(second != nullptr);
  if (second) {
    CHECK_EQ(second->head.target, std::string("/second"));
    second->respond(200, {}, Payload::from_string("two"), nullptr);
    CHECK(read_until(fd, "two").find("two") != std::string::npos);
  }
  ::close(fd);
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  CHECK_EQ(parked.gone.load(), 0);  // both were answered
  srv.stop(0.05);
}

// HTTP/2: a reset stream is gone, the others on the connection are not; a complete response is no loss.
void test_h2(std::shared_ptr<TlsContext> server_ctx, std::shared_ptr<TlsContext> client_ctx) {
  auto engine = Engine::create(1);
  auto cengine = std::make_shared<Engine>(1);
  IoThread& cio = cengine->at(0);
  std::mutex mu;
  std::map<std::string, std::shared_ptr<Exchange>> by_target;
  std::map<std::string, int> gone;
  TestServer srv(
      engine, ServerConfig{},
      [&](std::shared_ptr<Exchange> ex) {
        std::string target = ex->head.target;
        ex->on_disconnect([&, target](const std::shared_ptr<Exchange>&) {
          std::lock_guard lk(mu);
          ++gone[target];
        });
        std::lock_guard lk(mu);
        by_target[target] = std::move(ex);
      },
      server_ctx);
  auto find = [&](const std::string& target) {
    eventually([&] {
      std::lock_guard lk(mu);
      return by_target.count(target) != 0;
    });
    std::lock_guard lk(mu);
    return by_target[target];
  };
  auto count = [&](const std::string& target) {
    std::lock_guard lk(mu);
    return gone[target];
  };
  auto owner = std::make_shared<Owner>();
  auto conn = connect_h2(cio, srv.port, owner, client_ctx);
  CHECK(conn != nullptr);
  if (!conn) return;
  const bool tls = client_ctx != nullptr;
  auto reset = make_req(srv.port, "GET", "/reset", tls);
  reset.read_timeout = 0.2;  // the client gives up: RST_STREAM
  auto f_reset = request_async(cio, conn, reset);
  auto f_stay = request_async(cio, conn, make_req(srv.port, "GET", "/stay", tls));
  auto f_done = request_async(cio, conn, make_req(srv.port, "GET", "/done", tls));
  auto ex_reset = find("/reset"), ex_stay = find("/stay"), ex_done = find("/done");
  CHECK(ex_reset && ex_stay && ex_done);
  if (!(ex_reset && ex_stay && ex_done)) return;
  ex_done->respond(200, {}, Payload::from_string("done"), nullptr);
  auto r = f_done.get();
  CHECK(!r.err && r.resp && r.resp->status == 200);
  CHECK(f_reset.get().err.kind == ErrorKind::timeout);
  CHECK(eventually([&] { return count("/reset") == 1; }));
  CHECK(ex_reset->disconnected());
  CHECK(ex_reset->loss() == Loss::client);  // RST_STREAM
  CHECK(!ex_stay->disconnected());
  CHECK_EQ(count("/stay"), 0);
  // The connection goes: the request that waited is gone, the answered one is not.
  cio.submit([conn] { conn->close(); });
  CHECK(eventually([&] { return count("/stay") == 1; }));
  CHECK(ex_stay->disconnected());
  CHECK(ex_stay->loss() == Loss::client);  // the connection's end
  CHECK(f_stay.get().err);
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  CHECK(!ex_done->disconnected());
  CHECK(ex_done->loss() == Loss::none);
  CHECK_EQ(count("/done"), 0);
  CHECK_EQ(count("/reset"), 1);
  srv.stop(0.05);
  cengine->stop();
}

// Questions from many threads while the exchange ends: one watch, one answer, no race (TSan/ASan).
void test_many_askers() {
  auto engine = Engine::create(2);
  for (int round = 0; round < 30; ++round) {
    Parked parked;
    TestServer srv(engine, ServerConfig{}, parked.handler(round % 2 == 0));
    int fd = connect_to(srv.port);
    send_all(fd, kGet);
    auto ex = parked.wait();
    if (!ex) return;
    std::atomic<bool> stop{false};
    std::vector<std::thread> askers;
    std::atomic<int> seen{0};
    for (int i = 0; i < 4; ++i)
      askers.emplace_back([&] {
        while (!stop.load()) {
          if (ex->disconnected()) ++seen;
          std::this_thread::yield();
        }
      });
    const bool answer = round % 3 == 0;
    if (answer) {
      std::promise<void> p;
      ex->respond(200, {}, Payload::from_string("done"), [&](Error) { p.set_value(); });
      p.get_future().wait();
    }
    ::close(fd);
    if (!answer) CHECK(eventually([&] { return ex->disconnected(); }));
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
    stop = true;
    for (auto& t : askers) t.join();
    if (answer) {
      CHECK(!ex->disconnected());
      CHECK_EQ(seen.load(), 0);
      CHECK_EQ(parked.gone.load(), 0);
    } else if (round % 2 == 0) {
      CHECK(eventually([&] { return parked.gone.load() == 1; }));
    }
    srv.stop(0.05);
  }
  engine->stop();
}

}  // namespace

int main(int argc, char** argv) {
  bool skip_tls = argc > 1 && std::string(argv[1]) == "notls";
  std::fprintf(stderr, "[h1 close]\n");
  for (bool with_callback : {false, true})
    for (bool half_close : {false, true}) test_h1_close(with_callback, half_close);
  std::fprintf(stderr, "[settled]\n");
  for (bool gone : {false, true})
    for (bool with_callback : {false, true}) test_settled(gone, with_callback);
  std::fprintf(stderr, "[h1 gone before the watch]\n");
  test_h1_gone_before_the_watch();
  std::fprintf(stderr, "[h1 nothing after the response]\n");
  for (Over how : {Over::respond, Over::finish, Over::abort, Over::websocket})
    for (bool watch_first : {false, true}) test_h1_nothing_after_the_response(how, watch_first);
  std::fprintf(stderr, "[h1 streamed response]\n");
  test_h1_close_during_a_streamed_response();
  std::fprintf(stderr, "[h1 write timeout]\n");
  test_h1_write_timeout();
  std::fprintf(stderr, "[both watchers]\n");
  test_both_watchers(true);
  test_both_watchers(false);
  std::fprintf(stderr, "[server stop]\n");
  test_server_stop_counts();
  std::fprintf(stderr, "[engine gone]\n");
  test_after_the_engine_is_gone();
  std::fprintf(stderr, "[h1 pipelined]\n");
  test_h1_pipelined_bytes_are_kept();
  std::fprintf(stderr, "[h2c]\n");
  test_h2(nullptr, nullptr);
  if (!skip_tls) {
    std::fprintf(stderr, "[h2 tls]\n");
    TempCert cert;
    test_h2(server_tls(cert), client_tls());
  }
  std::fprintf(stderr, "[many askers]\n");
  test_many_askers();
  return finish_tests("test_disconnect");
}
