// WaitQueue: requests that no pool of a group has a connection for. Which one goes first and where, and that each
// ends once, however cancelling, timeouts and closing race with a connection that becomes free.
#include <array>
#include <barrier>
#include <condition_variable>
#include <deque>
#include <random>

#include "client/shards.hpp"
#include "test_alloc_fail.hpp"
#include "test_h2_common.hpp"

using namespace wh;
using namespace wh::test;
using asio::ip::tcp;
using std::chrono::milliseconds;
using std::chrono::seconds;

// A test that hangs has a name.
#define RUN(test) std::fprintf(stderr, "%s\n", #test), test

namespace {

template <class F>
bool eventually(F f) {
  for (int i = 0; i < 20000; ++i) {
    if (f()) return true;
    std::this_thread::sleep_for(milliseconds(1));
  }
  return false;
}

// An HTTP/1.1 server that keeps its connections, and answers at once or when the test says so.
class Server {
 public:
  explicit Server(bool holds) : holds_(holds) {
    accept();
    thread_ = std::thread([this] { ctx_.run(); });
  }
  ~Server() {
    ctx_.stop();
    thread_.join();
  }
  Origin origin() const { return {"http", "127.0.0.1", listener_.local_endpoint().port(), {}, {}}; }
  // The requests so far, in the order they arrived.
  std::vector<std::string> seen() {
    std::lock_guard lk(mu_);
    return seen_;
  }
  bool holds(const std::string& target) {
    std::lock_guard lk(mu_);
    return held_.count(target);
  }
  void answer(const std::string& target) {
    CHECK(eventually([&] { return holds(target); }));
    asio::post(ctx_, [this, target] {
      std::shared_ptr<Conn> c;
      {
        std::lock_guard lk(mu_);
        c = std::exchange(held_[target], {});
        held_.erase(target);
      }
      if (c) respond(c);
    });
  }
  int peak() const { return peak_; }

 private:
  struct Conn {
    tcp::socket socket;
    std::string in;
  };
  void accept() {
    auto c = std::make_shared<Conn>(Conn{tcp::socket(ctx_), {}});
    listener_.async_accept(c->socket, [this, c](asio::error_code ec) {
      if (ec) return;
      peak_ = std::max(peak_.load(), ++live_);
      read(c);
      accept();
    });
  }
  void read(std::shared_ptr<Conn> c) {
    asio::async_read_until(
        c->socket, asio::dynamic_buffer(c->in), "\r\n\r\n", [this, c](asio::error_code ec, size_t n) {
          if (ec) return ended(c);
          const std::string head = c->in.substr(0, n);
          c->in.erase(0, n);
          const std::string target = head.substr(head.find(' ') + 1, head.find(" HTTP/") - head.find(' ') - 1);
          if (head.find("chunked") == std::string::npos) return request(c, target);
          asio::async_read_until(c->socket, asio::dynamic_buffer(c->in), "0\r\n\r\n",
                                 [this, c, target](asio::error_code ec, size_t n) {
                                   if (ec) return ended(c);
                                   c->in.erase(0, n);
                                   request(c, target);
                                 });
        });
  }
  void request(std::shared_ptr<Conn> c, const std::string& target) {
    {
      std::lock_guard lk(mu_);
      seen_.push_back(target);
      if (holds_) {
        held_[target] = c;
        return;
      }
    }
    respond(c);
  }
  void respond(std::shared_ptr<Conn> c) {
    static const std::string answer = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    asio::async_write(c->socket, asio::buffer(answer),
                      [this, c](asio::error_code ec, size_t) { ec ? ended(c) : read(c); });
  }
  void ended(const std::shared_ptr<Conn>&) { --live_; }

  asio::io_context ctx_;
  tcp::acceptor listener_{ctx_, {asio::ip::address_v4::loopback(), 0}};
  const bool holds_;
  int live_ = 0;
  std::atomic<int> peak_{0};
  std::mutex mu_;
  std::vector<std::string> seen_;
  std::map<std::string, std::shared_ptr<Conn>> held_;
  std::thread thread_;
};

// One request, with an upload, and how it ends.
struct Call final : Upload, std::enable_shared_from_this<Call> {
  std::atomic<int> results{0}, ends{0};
  std::promise<Error> promise;
  std::shared_future<Error> result = promise.get_future().share();
  RequestHandlePtr handle;

  void pull(IoThread& io, std::function<void(Payload)> consume) override {
    io.submit([consume = std::move(consume)] { consume({}); });
  }
  bool detach_for_retry() override { return true; }
  void ended() override { ++ends; }

  bool done() const { return result.wait_for(seconds(0)) == std::future_status::ready; }
  Error wait() {
    const bool ready = result.wait_for(seconds(20)) == std::future_status::ready;
    CHECK(ready);
    return ready ? result.get() : Error::make(ErrorKind::internal, "no result");
  }
};
using CallPtr = std::shared_ptr<Call>;

// Everything about it is over: one result, one end of the upload, nobody holds on to it.
void check_ended(CallPtr& last) {
  CallPtr call = std::exchange(last, {});
  CHECK_EQ(call->results.load(), 1);
  CHECK_EQ(call->ends.load(), 1);
  call->handle.reset();
  std::weak_ptr<Call> alive = call;
  call.reset();
  CHECK(eventually([&] { return alive.expired(); }));
}

struct Options {
  double pool = 0, total = 0;
  bool alone = false;
};

struct Group {
  std::shared_ptr<Engine> engine;
  std::vector<std::shared_ptr<Pool>> pools;
  std::unique_ptr<PoolShards> shards;

  Group(size_t n, size_t total, size_t per_host) : engine(Engine::create(static_cast<unsigned>(n))) {
    for (size_t i = 0; i < n; ++i) {
      PoolOptions o;
      const auto share = [&](size_t limit) { return limit / n + (i < limit % n); };
      o.max_connections = share(total);
      o.max_connections_per_host = share(per_host);
      pools.push_back(Pool::create(engine, o));
    }
    shards = std::make_unique<PoolShards>(pools);
  }
  ~Group() {
    for (auto& p : pools) p->close();
  }
  CallPtr send(size_t shard, const Origin& o, const std::string& target, Options options = {}) {
    auto call = std::make_shared<Call>();
    ClientRequest r;
    r.origin = o;
    r.target = target;
    r.upload = call;
    r.has_body = true;
    r.pool_timeout = options.pool;
    r.total_timeout = options.total;
    r.version = options.alone ? 1 : 0;
    call->handle = pools[shard]->request(std::move(r), [call](std::shared_ptr<ClientResponse> resp, Error e) {
      CHECK(!resp == static_cast<bool>(e));
      if (++call->results == 1) call->promise.set_value(std::move(e));
    });
    return call;
  }
  size_t waiting() const { return shards->waiting(); }
  // Nothing is counted against the limits any more.
  bool unused(const Origin& o) const {
    for (auto& p : pools)
      if (p->slots().shortage(o) >= Shortage::waits || p->inflight()) return false;
    return waiting() == 0;
  }
};

// Two connections, one for each of two pools, both in use.
struct Full {
  Server server{true};
  Group group{2, 2, 0};
  const Origin origin = server.origin();
  CallPtr held[2];
  Full() {
    for (size_t i = 0; i < 2; ++i) {
      held[i] = group.send(i, origin, "/held" + std::to_string(i));
      CHECK(eventually([&] { return server.holds("/held" + std::to_string(i)); }));
    }
    CHECK_EQ(group.waiting(), 0u);
  }
  void end(size_t i) {
    server.answer("/held" + std::to_string(i));
    CHECK(!held[i]->wait());
  }
};

void test_the_first_connection_that_is_free() {
  for (size_t home : {0, 1})
    for (size_t free : {0, 1}) {
      Full f;
      auto call = f.group.send(home, f.origin, "/");
      CHECK_EQ(f.group.waiting(), 1u);
      CHECK_EQ(f.group.pools[home]->inflight(), 1u);  // only the one that has the connection
      f.end(free);
      f.server.answer("/");
      CHECK(!call->wait());
      CHECK_EQ(f.group.waiting(), 0u);
      CHECK_EQ(f.group.pools[0]->connection_count() + f.group.pools[1]->connection_count(), 2u);
      check_ended(call);
      f.end(1 - free);
      CHECK(eventually([&] { return f.group.unused(f.origin); }));
    }
}

void test_the_oldest_goes_first() {
  Full f;
  Server other(true);
  std::vector<CallPtr> calls;
  // Both hosts, and both kinds of request, on both pools.
  const auto send = [&](size_t home, const Server& s, const char* target, bool alone) {
    calls.push_back(f.group.send(home, s.origin(), target, {.alone = alone}));
  };
  send(0, other, "/1", false);
  send(1, f.server, "/2", true);
  send(0, f.server, "/3", false);
  send(0, f.server, "/4", true);
  send(1, other, "/5", true);
  CHECK_EQ(f.group.waiting(), 5u);
  f.end(1);
  Server* const servers[] = {&other, &f.server, &f.server, &f.server, &other};
  for (size_t i = 0; i < calls.size(); ++i) {
    const std::string target = "/" + std::to_string(i + 1);
    CHECK(eventually([&] { return servers[i]->holds(target); }));
    CHECK_EQ(f.group.waiting(), calls.size() - i - 1);  // the others wait for this one
    servers[i]->answer(target);
    CHECK(!calls[i]->wait());
  }
  for (auto& c : calls) check_ended(c);
  f.end(0);
}

// A host at its limit holds up nobody else, also not where another request waits longer.
void test_a_host_at_its_limit() {
  Server a(true), b(true);
  Group g(2, 4, 2);
  std::vector<CallPtr> calls;
  for (size_t i : {0, 1}) calls.push_back(g.send(i, a.origin(), "/held" + std::to_string(i)));
  calls.push_back(g.send(0, a.origin(), "/next"));
  CHECK_EQ(g.waiting(), 1u);
  calls.push_back(g.send(0, b.origin(), "/b"));
  CHECK(eventually([&] { return b.holds("/b"); }));
  CHECK_EQ(g.waiting(), 1u);
  b.answer("/b");
  CHECK(!calls[3]->wait());
  CHECK_EQ(g.waiting(), 1u);  // room, but not for its host
  a.answer("/held1");
  a.answer("/next");
  CHECK(!calls[2]->wait());
  a.answer("/held0");
  for (auto& c : calls) {
    c->result.wait();
    check_ended(c);
  }
}

// Each thread has a share of both limits. A request needs room under both on one of them (docs/client.md).
void test_both_limits_on_one_thread() {
  Server x(true), y(true), z(true);
  Group g(2, 4, 2);
  g.send(0, x.origin(), "/x");
  g.send(0, y.origin(), "/y");
  g.send(1, z.origin(), "/z");
  CHECK(eventually([&] { return x.holds("/x") && y.holds("/y") && z.holds("/z"); }));
  auto call = g.send(0, z.origin(), "/more");  // three of four connections, one of two to its host
  CHECK_EQ(g.waiting(), 1u);
  x.answer("/x");
  z.answer("/more");
  CHECK(!call->wait());
}

enum class End { cancel, pool_timeout, total_timeout, close, drop, stop, none };

// It leaves the queue, and the next one takes its turn.
void test_every_end_in_the_queue() {
  for (End how : {End::cancel, End::pool_timeout, End::total_timeout, End::close, End::drop, End::stop}) {
    Full f;
    Options options;
    if (how == End::pool_timeout) options = {.pool = 0.05, .total = 30};
    if (how == End::total_timeout) options = {.pool = 30, .total = 0.05};
    auto call = f.group.send(1, f.origin, "/", options);
    auto next = f.group.send(1, f.origin, "/next");
    const bool all = how == End::close || how == End::drop || how == End::stop;
    if (how == End::cancel) {
      call->handle->cancel();
      call->handle->cancel();
    }
    if (how == End::close) f.group.pools[0]->close();
    if (how == End::stop) {
      f.group.engine->stop();
      for (auto& p : f.group.pools) CHECK(p->load() < 100);  // still there
    }
    if (how == End::drop || how == End::stop) {
      f.group.shards.reset();
      f.group.pools.clear();
    }
    const Error e = call->wait();
    const bool timeout = how == End::pool_timeout || how == End::total_timeout;
    CHECK(e.kind == (how == End::close ? ErrorKind::closed : timeout ? ErrorKind::timeout : ErrorKind::cancelled));
    if (how == End::pool_timeout) CHECK(e.detail == ErrorDetail::pool_timeout);
    if (how == End::total_timeout) CHECK(e.detail == ErrorDetail::total_timeout);
    check_ended(call);
    if (!all) {
      CHECK_EQ(f.group.waiting(), 1u);
      f.end(0);
      f.server.answer("/next");
    }
    CHECK(static_cast<bool>(next->wait()) == all);
    check_ended(next);
    const auto seen = f.server.seen();
    CHECK(std::count(seen.begin(), seen.end(), "/") == 0);
    if (how == End::close) {  // later ones are told by the pool they are given to
      auto late = f.group.send(0, f.origin, "/late");
      CHECK(late->wait().kind == ErrorKind::closed);
      check_ended(late);
    }
  }
}

// A request without a timeout, one with a late one and one with an early one: each has its own.
void test_deadlines_in_any_order() {
  Full f;
  auto never = f.group.send(0, f.origin, "/never");
  auto late = f.group.send(1, f.origin, "/late", {.pool = 0.2});
  auto early = f.group.send(0, f.origin, "/early", {.pool = 0.05});
  CHECK(early->wait().detail == ErrorDetail::pool_timeout);
  CHECK(late->wait().detail == ErrorDetail::pool_timeout);
  CHECK(!never->done());
  auto again = f.group.send(1, f.origin, "/again", {.total = 0.05});
  CHECK(again->wait().detail == ErrorDetail::total_timeout);
  f.end(1);
  f.server.answer("/never");
  CHECK(!never->wait());
}

// The time in the queue counts for the pool that gets the request, and no timeout turns into none.
void test_what_is_left_of_the_timeouts() {
  const auto now = Clock::now();
  const auto max = Clock::time_point::max();
  const auto after = [&](Clock::time_point pool, Clock::time_point total, uint64_t ticket = 1) {
    ClientRequest r;
    r.pool_timeout = r.total_timeout = 0;
    Submission s(std::move(r), {}, nullptr);
    s.ticket = ticket;
    s.pool_until = pool;
    s.total_until = total;
    const Error e = s.resume();
    if (!e) {
      CHECK((s.req.pool_timeout > 0) == (pool != max && ticket));
      CHECK((s.req.total_timeout > 0) == (total != max && ticket));
      CHECK(s.req.pool_timeout <= 60 && s.req.total_timeout <= 60);
    }
    return e.detail;
  };
  const auto soon = now + seconds(60), past = now - seconds(1), long_past = now - seconds(2);
  CHECK(after(max, max) == ErrorDetail::none);
  CHECK(after(soon, soon) == ErrorDetail::none);
  CHECK(after(soon, max) == ErrorDetail::none);
  CHECK(after(max, soon) == ErrorDetail::none);
  CHECK(after(past, soon) == ErrorDetail::pool_timeout);
  CHECK(after(now, max) == ErrorDetail::pool_timeout);
  CHECK(after(soon, past) == ErrorDetail::total_timeout);
  CHECK(after(long_past, past) == ErrorDetail::pool_timeout);
  CHECK(after(past, long_past) == ErrorDetail::total_timeout);
  CHECK(after(past, past) == ErrorDetail::total_timeout);
  CHECK(after(past, past, 0) == ErrorDetail::none);  // it didn't wait
}

// What has nothing to wait for says so at once.
void test_a_request_that_cannot_be_sent() {
  Full f;
  auto call = f.group.send(0, f.origin, "/not valid");
  CHECK(call->wait().kind == ErrorKind::invalid);
  CHECK_EQ(f.group.waiting(), 0u);
  check_ended(call);
}

void test_groups_without_a_queue() {
  Server server(false);
  for (auto [n, total] : {std::pair<size_t, size_t>{1, 1}, {2, 0}}) {
    Group g(n, total, 0);
    std::vector<CallPtr> calls;
    for (int i = 0; i < 20; ++i) calls.push_back(g.send(0, server.origin(), "/"));
    for (auto& c : calls) CHECK(!c->wait());
    CHECK_EQ(g.shards->queue_locks(), 0u);
  }
}

// An uncongested group never takes the lock of its queue.
void test_no_lock_below_the_limit() {
  Server server(false);
  Group g(2, 4, 0);
  for (int i = 0; i < 200; ++i) CHECK(!g.send(static_cast<size_t>(i % 2), server.origin(), "/")->wait());
  CHECK_EQ(g.shards->queue_locks(), 0u);
}

// A connection becomes free at the same moment as the request that needs it
// arrives (End::none), or as something else ends its wait.
void test_races(End how, int rounds) {
  Server server(true);
  auto g = std::make_unique<Group>(2, 2, 0);
  std::minstd_rand random(7);
  int went = 0, left = 0;
  for (int round = 0; round < rounds; ++round) {
    if (how == End::close || how == End::drop) g = std::make_unique<Group>(2, 2, 0);
    const std::string id = std::to_string(round);
    const Origin o = server.origin();
    CallPtr held[2] = {g->send(0, o, "/a" + id), g->send(1, o, "/b" + id)};
    CHECK(eventually([&] { return server.holds("/a" + id) && server.holds("/b" + id); }));
    CallPtr call;
    Options options;
    if (how == End::pool_timeout) options.pool = 0.002;
    if (how == End::total_timeout) options.total = 0.002;
    if (how != End::none) call = g->send(round % 2, o, "/c" + id, options);
    std::barrier start(2);
    // The connection is free some time after the server has answered; a timeout comes by itself.
    const bool timeout = how == End::pool_timeout || how == End::total_timeout;
    const auto pause = std::chrono::microseconds(random() % (timeout ? 3000 : 400));
    std::thread other([&] {
      start.arrive_and_wait();
      if (!timeout) std::this_thread::sleep_for(pause);
      if (how == End::none) call = g->send(round % 2, o, "/c" + id, options);
      if (how == End::cancel) call->handle->cancel();
      if (how == End::close) g->pools[round % 2]->close();
      if (how == End::drop) {
        g->shards.reset();
        g->pools.clear();
      }
    });
    start.arrive_and_wait();
    if (timeout) std::this_thread::sleep_for(pause);
    server.answer((round % 2 ? "/a" : "/b") + id);
    other.join();
    // Either the request has ended, or it has the connection.
    CHECK(eventually([&] { return call->done() || server.holds("/c" + id); }));
    if (!call->done()) server.answer("/c" + id);
    const Error e = call->wait();
    const auto seen = server.seen();
    ++(std::count(seen.begin(), seen.end(), "/c" + id) ? went : left);
    if (how == End::none) CHECK(!e);
    server.answer((round % 2 ? "/b" : "/a") + id);
    for (auto& h : held) {
      h->wait();
      check_ended(h);
    }
    check_ended(call);
    if (how != End::close && how != End::drop) CHECK(eventually([&] { return g->unused(o); }));
  }
  if (how == End::none) CHECK_EQ(left, 0);
  std::fprintf(stderr, "races %d: %d got a connection, %d ended in the queue\n", static_cast<int>(how), went, left);
}

// The last slot is given back while a request looks for one. Nothing else happens after that: were it
// to miss the slot, it would wait for ever.
void test_a_slot_given_back_unseen(int rounds) {
  Server server(false);
  Group g(2, 2, 0);
  const Origin o = server.origin();
  for (int round = 0; round < rounds; ++round) {
    const size_t home = round % 2;
    Refusal why{};
    std::shared_ptr<void> slots[2];
    for (size_t i = 0; i < 2; ++i) {
      // The answer to the last request is there a moment before its slot is free.
      auto& pool = const_cast<PoolSlots&>(g.pools[i]->slots());
      CHECK(eventually([&] { return !!(slots[i] = pool.try_take(o.key(), false, Sharing::never, false, why)); }));
    }
    std::atomic<int> ready{0};
    std::thread other([&] {
      ++ready;
      while (ready < 2) {
      }
      for (const auto until = Clock::now() + std::chrono::nanoseconds(round % 500 * 20); Clock::now() < until;) {
      }
      slots[round / 2 % 2].reset();
    });
    ++ready;
    while (ready < 2) {
    }
    auto call = g.send(home, o, "/");
    const Error e = call->wait();
    CHECK(!e);
    other.join();
    if (e) return;
  }
}

// The I/O threads stop while requests move from one to the next.
void test_the_engine_stops_under_load() {
  Server server(false);
  for (int round = 0; round < 20; ++round) {
    std::vector<CallPtr> calls;
    {
      Group g(4, 4, 0);
      for (size_t i = 0; i < 500; ++i) calls.push_back(g.send(i % 4, server.origin(), "/"));
      calls[static_cast<size_t>(round)]->wait();
      g.engine->stop();
    }
    for (auto& c : calls) {
      c->wait();
      check_ended(c);
    }
  }
}

struct Load {
  size_t total, per_host, origins;
  bool leave;  // some requests are cancelled, which may close a connection
};

// Many threads, uneven shares. The server counts its connections: never more than the limit.
void test_stress(Load load, int waves) {
  std::deque<Server> servers;
  for (size_t i = 0; i < load.origins; ++i) servers.emplace_back(false);
  constexpr size_t kShards = 4, kThreads = 6;
  Group g(kShards, load.total, load.per_host);
  std::atomic<int> ok{0}, timeouts{0}, cancelled{0};
  std::atomic<size_t> most{0};
  for (int wave = 0; wave < waves; ++wave) {
    std::vector<std::thread> threads;
    for (size_t t = 0; t < kThreads; ++t)
      threads.emplace_back([&, t] {
        std::minstd_rand random(static_cast<unsigned>(wave * 100 + static_cast<int>(t) + 1));
        std::vector<CallPtr> calls;
        for (int i = 0; i < 150; ++i) {
          Options options;
          options.alone = random() % 3 == 0;
          if (random() % 8 == 0) options.pool = 0.0001 * (1 + random() % 50);
          calls.push_back(g.send(random() % kShards, servers[random() % load.origins].origin(), "/", options));
          if (load.leave && random() % 6 == 0) calls[random() % calls.size()]->handle->cancel();
          size_t now = 0;
          for (auto& p : g.pools) now += p->connection_count();
          for (size_t seen = most; now > seen && !most.compare_exchange_weak(seen, now);) {
          }
          if (i % 50 == 49) calls.back()->result.wait();
        }
        for (auto& c : calls) {
          c->result.wait();
          const Error e = c->result.get();
          ++(!e ? ok : e.kind == ErrorKind::cancelled ? cancelled : timeouts);
          if (e) CHECK(e.kind == ErrorKind::cancelled || e.detail == ErrorDetail::pool_timeout);
          check_ended(c);
        }
      });
    for (auto& t : threads) t.join();
  }
  for (auto& s : servers) {
    CHECK(eventually([&] { return g.unused(s.origin()); }));
    if (!load.leave && load.per_host) CHECK(s.peak() <= static_cast<int>(load.per_host));
    if (!load.leave && load.origins == 1 && load.total) CHECK(s.peak() <= static_cast<int>(load.total));
  }
  if (load.total) CHECK(most <= load.total);
  CHECK(ok > 0);
  if (!load.leave) CHECK_EQ(cancelled.load(), 0);
  std::fprintf(stderr, "stress %zu/%zu: %d answers, %d pool timeouts, %d cancelled, most connections %zu\n", load.total,
               load.per_host, ok.load(), timeouts.load(), cancelled.load(), most.load());
}

// Both slots of a group, taken as if by requests: giving one back tells the queue, on this thread.
struct Taken {
  Group group;
  std::shared_ptr<void> slots[2];
  Taken(const Origin& o, bool per_host) : group(2, per_host ? 0 : 2, per_host ? 2 : 0) {
    for (size_t i = 0; i < 2; ++i) {
      slots[i] = const_cast<PoolSlots&>(group.pools[i]->slots()).take(o, false, Sharing::never);
      CHECK(slots[i]);
    }
  }
};

// Runs `f` with its k-th allocation failing, and all after it if it `stays` so. false: it makes fewer.
template <class F>
bool fails_at(size_t k, F f, bool stays = false) {
  const size_t failed = t_failed;
  t_fail_in = k;
  t_fail_stays = stays;
  f();
  t_fail_in = 0;
  t_fail_stays = false;
  return t_failed != failed;
}

bool out_of_memory(const Error& e) { return e.kind == ErrorKind::internal && e.message == "out of memory"; }

// Memory runs out while a connection is handed out: no request may be left waiting beside it.
void test_no_memory_when_there_is_room(bool per_host, bool stays) {
  Server server(false);
  int failed = 0;
  for (size_t k = 1;; ++k) {
    Taken t(server.origin(), per_host);
    auto first = t.group.send(0, server.origin(), "/");
    auto second = t.group.send(1, server.origin(), "/");
    CHECK_EQ(t.group.waiting(), 2u);
    const bool more = fails_at(k, [&] { t.slots[1].reset(); }, stays);
    for (auto* call : {&first, &second}) {
      const Error e = (*call)->wait();
      CHECK(!e || out_of_memory(e));
      failed += static_cast<bool>(e);
      check_ended(*call);
    }
    CHECK_EQ(t.group.waiting(), 0u);
    if (!more) break;
  }
  std::fprintf(stderr, "%d requests failed\n", failed);
}

// The same where a request finds out that only a slot of the pool is missing now, not one for its host any more:
// the next one with the same needs takes its place.
void test_no_memory_for_the_first_of_two() {
  Server k(false), other(false);
  for (size_t at = 1;; ++at) {
    Group g(2, 4, 2);  // two for each pool, one of them for any host
    const auto take = [&](size_t i, const Origin& o) {
      return const_cast<PoolSlots&>(g.pools[i]->slots()).take(o, false, Sharing::never);
    };
    std::shared_ptr<void> used[] = {take(0, k.origin()), take(1, k.origin())};
    auto first = g.send(0, k.origin(), "/"), second = g.send(0, k.origin(), "/");
    // Submitted from outside of the queue, these have what is left of the pool, and one more than that.
    std::shared_ptr<void> others[] = {take(0, other.origin()), take(0, {"http", "third.test", 80, {}, {}})};
    CHECK_EQ(g.waiting(), 2u);
    const bool more = fails_at(at, [&] { used[0].reset(); });
    others[0].reset();
    const Error e = first->wait();
    CHECK(!e || out_of_memory(e));
    CHECK(!second->wait());
    check_ended(first);
    check_ended(second);
    CHECK_EQ(g.waiting(), 0u);
    if (!more) break;
  }
}

// Memory runs out on the I/O thread: where a request arrives, or where the timer for the timeouts is set.
void test_no_memory_on_the_io_thread(bool queued) {
  Server server(false);
  int failed = 0;
  for (size_t k = 1; k <= (queued ? 6 : 3); ++k) {
    Taken t(server.origin(), false);
    if (!queued) t.slots[0].reset();
    IoThread& io = t.group.engine->next();  // the one of the first pool
    std::promise<void> held, go;
    io.submit([&, until = go.get_future().share()] {
      held.set_value();
      until.wait();
      t_fail_in = k;
    });
    held.get_future().wait();
    auto call = t.group.send(0, server.origin(), "/", {.pool = 0.05});
    auto later = t.group.send(0, server.origin(), "/", {.pool = 0.1});
    go.set_value();
    for (auto* c : {&call, &later}) {
      const Error e = (*c)->wait();
      CHECK(!e || out_of_memory(e) || e.detail == ErrorDetail::pool_timeout);
      failed += out_of_memory(e);
      check_ended(*c);
    }
    CHECK_EQ(t.group.waiting(), 0u);
    std::promise<void> done;
    io.submit([&] {
      t_fail_in = 0;
      done.set_value();
    });
    done.get_future().wait();
  }
  CHECK(failed > 0);
  std::fprintf(stderr, "%d requests failed\n", failed);
}

// Memory runs out on the I/O thread while the request before ends there: those that wait for its connection in the
// queue get it, or end. None waits beside it for the one of the other pool.
void test_no_memory_where_a_request_ends(bool stays) {
  int failed = 0;
  size_t k = 1;
  for (bool more = true; more; ++k) {
    Full f;
    CallPtr calls[] = {f.group.send(0, f.origin, "/0"), f.group.send(1, f.origin, "/1")};
    CHECK_EQ(f.group.waiting(), 2u);
    IoThread& io = f.group.engine->next();  // the one of the first pool
    size_t before = 0;
    const auto there = [&](auto what) {
      std::promise<void> done;
      io.submit([&] {
        what();
        done.set_value();
      });
      done.get_future().wait();
    };
    there([&] { before = t_failed; });
    there([&] {
      t_fail_stays = stays;
      t_fail_in = k;
    });
    f.server.answer("/held0");
    const Error e = f.held[0]->wait();
    CHECK(!e || out_of_memory(e));
    // Until the first of the two is on its way, or has failed.
    CHECK(eventually([&] { return calls[0]->done() || f.server.holds("/0"); }));
    there([&] {
      t_fail_in = 0;
      t_fail_stays = false;
      more = t_failed != before;
    });
    for (size_t i = 0; i < 2; ++i) {
      const std::string target = "/" + std::to_string(i);
      CHECK(eventually([&] { return calls[i]->done() || f.server.holds(target); }));
      if (f.server.holds(target)) f.server.answer(target);
      const Error e = calls[i]->wait();
      CHECK(!e || out_of_memory(e));
      failed += static_cast<bool>(e);
      check_ended(calls[i]);
    }
    CHECK_EQ(f.group.waiting(), 0u);
    f.end(1);
    CHECK(eventually([&] { return f.group.unused(f.origin); }));
  }
  CHECK(failed > 0);
  std::fprintf(stderr, "%zu allocations, %d requests failed\n", k - 2, failed);
}

// Memory runs out while a request is sent: it goes on, or ends, or the caller has the exception and no callback.
void test_no_memory_to_send(bool queued, bool stays) {
  Server server(false);
  int thrown = 0, failed = 0, done = 0;
  for (size_t k = 1;; ++k) {
    Taken t(server.origin(), false);
    if (!queued) t.slots[0].reset();
    auto call = std::make_shared<Call>();
    ClientRequest r;
    r.origin = server.origin();
    r.target = "/";
    r.upload = call;
    r.has_body = true;
    r.pool_timeout = 0.05;
    ResponseCb cb = [call](std::shared_ptr<ClientResponse>, Error e) {
      if (++call->results == 1) call->promise.set_value(std::move(e));
    };
    bool threw = false;
    const bool more = fails_at(
        k,
        [&] {
          try {
            call->handle = t.group.pools[0]->request(std::move(r), std::move(cb));
          } catch (const std::bad_alloc&) {
            threw = true;
          }
        },
        stays);
    r = {};
    cb = nullptr;
    if (threw) {
      ++thrown;
      CHECK_EQ(call->results.load(), 0);
      CHECK_EQ(call->ends.load(), 0);
    } else {
      const Error e = call->wait();  // the timeout ends the wait whatever failed
      CHECK(!e || out_of_memory(e) || e.detail == ErrorDetail::pool_timeout);
      ++(out_of_memory(e) ? failed : done);
      check_ended(call);
    }
    CHECK_EQ(t.group.waiting(), 0u);
    if (!more) break;
  }
  std::fprintf(stderr, "%d thrown, %d failed, %d as usual\n", thrown, failed, done);
}

// Neither the queue nor the pools keep each other.
void test_nothing_is_left() {
  Server server(false);
  std::weak_ptr<Pool> pools[2];
  std::weak_ptr<Engine> engine;
  {
    Group g(2, 2, 0);
    std::vector<CallPtr> calls;
    for (size_t i = 0; i < 50; ++i) calls.push_back(g.send(i % 2, server.origin(), "/", {.pool = 30}));
    for (auto& c : calls) CHECK(!c->wait());
    for (size_t i = 0; i < 2; ++i) pools[i] = g.pools[i];
    engine = g.engine;
  }
  CHECK(eventually([&] { return pools[0].expired() && pools[1].expired() && engine.expired(); }));
}

}  // namespace

int main(int argc, char** argv) {
  const int times = argc > 1 ? std::atoi(argv[1]) : 1;  // more of what depends on luck
  RUN(test_the_first_connection_that_is_free());
  RUN(test_the_oldest_goes_first());
  RUN(test_a_host_at_its_limit());
  RUN(test_both_limits_on_one_thread());
  RUN(test_every_end_in_the_queue());
  RUN(test_deadlines_in_any_order());
  RUN(test_what_is_left_of_the_timeouts());
  RUN(test_a_request_that_cannot_be_sent());
  RUN(test_groups_without_a_queue());
  RUN(test_no_lock_below_the_limit());
  for (End how : {End::none, End::cancel, End::pool_timeout, End::total_timeout, End::close, End::drop})
    RUN(test_races(how, 60 * times));
  RUN(test_a_slot_given_back_unseen(2000 * times));
  RUN(test_the_engine_stops_under_load());
  RUN(test_stress({7, 0, 1, false}, 3 * times));
  RUN(test_stress({0, 5, 3, false}, 3 * times));
  RUN(test_stress({9, 5, 3, true}, 3 * times));
  for (bool stays : {false, true})
    for (bool per_host : {false, true}) RUN(test_no_memory_when_there_is_room(per_host, stays));
  RUN(test_no_memory_for_the_first_of_two());
  for (bool stays : {false, true})
    for (bool queued : {false, true}) RUN(test_no_memory_to_send(queued, stays));
  for (bool queued : {false, true}) RUN(test_no_memory_on_the_io_thread(queued));
  for (bool stays : {false, true}) RUN(test_no_memory_where_a_request_ends(stays));
  RUN(test_nothing_is_left());
  return finish_tests("test_pool_shards");
}
