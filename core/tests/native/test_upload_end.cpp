// Upload::ended(): once per request, however it ends, and not for a retry by
// the pool. What the body of a forwarded request does then.
#include <cstdio>
#include <functional>
#include <future>
#include <memory>

#include "client/request.hpp"
#include "proxy/forward.hpp"

using namespace wh;

static int g_failures = 0;
static void check(int line, int got, int want) {
  if (got == want) return;
  ++g_failures;
  std::fprintf(stderr, "FAIL %s:%d: %d, not %d\n", __FILE__, line, got, want);
}

namespace {
struct Counting final : Upload {
  int ends = 0;
  void pull(IoThread&, std::function<void(Payload)>) override {}
  bool detach_for_retry() override { return true; }
  void ended() override { ++ends; }
};

// An exchange whose body the test delivers.
struct FakeExchange final : Exchange {
  using Exchange::Exchange;
  const char* http_version() const noexcept override { return "1.1"; }
  bool attached() const noexcept override { return true; }
  void do_respond(int, Headers, Payload, DoneCb, bool) override {}
  void do_start_response(int, Headers, DoneCb) override {}
  void do_write(Payload, DoneCb) override {}
  void do_finish(Headers, DoneCb) override {}
  void do_abort(bool) override {}
  std::shared_ptr<FileWorkers> file_workers() const override { return nullptr; }
  void do_accept_websocket(Headers, WsOptions, WsCb) override {}
  const std::shared_ptr<WebSocketLimit>& websocket_limit() const override { return websockets; }
  std::shared_ptr<WebSocketLimit> websockets;
};

// Runs `f` on the I/O thread, and what it queued there.
void run(IoThread& io, std::function<void()> f) {
  std::promise<void> done;
  io.submit([&] {
    f();
    io.submit([&] { done.set_value(); });
  });
  done.get_future().wait();
}

// A request that failed to connect leaves nothing behind, and the next one
// gets the whole body, also what arrived in between.
void test_a_forwarded_body_after_the_end(bool between) {
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  auto ex = std::make_shared<FakeExchange>(io, engine);
  auto body = std::make_shared<ForwardBody>(ex);
  ClientRequest first, second;
  if (body->attach(first) || !first.upload) check(__LINE__, 0, 1);
  const auto connection = std::make_shared<int>(0);
  std::string got;
  std::function<void(Payload)> take = [&](Payload chunk) {
    got += chunk.empty() ? "." : std::string(chunk.view());
    if (!chunk.empty()) second.upload->pull(io, take);
  };
  const auto arrive = [&] {
    ex->body_append("ab", 2);
    ex->pump();
  };
  run(io, [&] {
    first.upload->pull(io, [connection](Payload) { ++*connection; });
    first.upload->ended();
  });
  check(__LINE__, static_cast<int>(connection.use_count()), 1);
  if (between) run(io, arrive);
  if (body->attach(second) || !second.upload) check(__LINE__, 0, 1);
  run(io, [&] { second.upload->pull(io, take); });
  if (!between) run(io, arrive);
  run(io, [&] {
    ex->body_end();
    ex->pump();
  });
  run(io, [] {});
  check(__LINE__, *connection, 0);
  check(__LINE__, got == "ab.", 1);
  ClientRequest third;  // it would get a part as the whole
  check(__LINE__, static_cast<bool>(body->attach(third)), 1);
  run(io, [&] {
    ex->release_body(Error::make(ErrorKind::closed, "over"));
    second.upload->ended();
  });
}

// A request that the pool refuses, or that its I/O thread never gets to: one callback, too.
void test_a_request_that_is_not_sent() {
  enum class Why { invalid, closed, stopped };
  for (Why why : {Why::invalid, Why::closed, Why::stopped}) {
    auto engine = Engine::create(1);
    auto pool = Pool::create(engine, {});
    if (why == Why::closed) pool->close();
    if (why == Why::stopped) engine->stop();
    auto upload = std::make_shared<Counting>();
    ClientRequest req;
    req.origin = {"http", "127.0.0.1", 9, {}, {}};
    if (why == Why::invalid) req.method = "NOT VALID";
    req.upload = upload;
    req.has_body = true;
    std::promise<Error> ended;
    int calls = 0;
    pool->request(std::move(req), [&](std::shared_ptr<ClientResponse>, Error e) {
      check(__LINE__, upload->ends, 1);
      if (++calls == 1) ended.set_value(std::move(e));
    });
    const Error e = ended.get_future().get();
    const ErrorKind want = why == Why::invalid  ? ErrorKind::invalid
                           : why == Why::closed ? ErrorKind::closed
                                                : ErrorKind::cancelled;
    check(__LINE__, static_cast<int>(e.kind), static_cast<int>(want));
    engine->stop();
    pool.reset();
    check(__LINE__, calls, 1);
    check(__LINE__, upload->ends, 1);
  }
}
}  // namespace

int main() {
  IoThread io;  // never started: nothing here waits
  using Step = std::function<void(PendingRequest&)>;
  const Step head = [](PendingRequest& p) { p.deliver_head(200, {}, "1.1", nullptr, "", 0); };
  const Step nothing = [](PendingRequest&) {};
  struct Case {
    int line;
    bool stream;
    Step first, end;
  };
  const Case cases[] = {
      {__LINE__, false, head, [](PendingRequest& p) { p.deliver_end({}); }},
      {__LINE__, true, head, [](PendingRequest& p) { p.deliver_end({}); }},
      {__LINE__, true, head, [](PendingRequest& p) { p.deliver_end(Error::make(ErrorKind::closed, "x")); }},
      {__LINE__, false, nothing, [](PendingRequest& p) { p.fail(Error::make(ErrorKind::closed, "x")); }},
      {__LINE__, false, nothing, [](PendingRequest& p) { p.cancel(); }},
      {__LINE__, false, nothing, [](PendingRequest& p) { p.expire_total(); }},
      {__LINE__, false, [](PendingRequest& p) { p.restart_upload(); }, nothing},  // dropped
  };
  for (const Case& c : cases) {
    auto upload = std::make_shared<Counting>();
    ClientRequest req;
    req.upload = upload;
    req.has_body = true;
    req.stream = c.stream;
    {
      auto pr = std::make_shared<PendingRequest>(io, std::move(req), [](std::shared_ptr<ClientResponse>, Error) {});
      c.first(*pr);
      check(c.line, upload->ends, 0);
      c.end(*pr);
      if (pr->done()) pr->fail(Error::make(ErrorKind::closed, "again"));
    }
    check(c.line, upload->ends, 1);
  }
  test_a_request_that_is_not_sent();
  for (bool between : {false, true}) test_a_forwarded_body_after_the_end(between);
  std::fprintf(stderr, "upload end: %d failure(s)\n", g_failures);
  return g_failures ? 1 : 0;
}
