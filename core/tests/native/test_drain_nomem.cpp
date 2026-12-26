// The end of a drain when memory runs out. The last hold of a draining listener, or of a stopping
// server, is let go of in a destructor, on whatever thread: nothing in it may fail. Each allocation
// in turn fails there, and then all of them: every waiter is told exactly once, the listener is
// gone, and the process lives. A waiter that throws keeps no other from being told.
#include <atomic>
#include <csignal>
#include <future>
#include <stdexcept>
#include <thread>
#include <vector>

#include "test_alloc_fail.hpp"
#include "test_h2_common.hpp"

using namespace wh;
using namespace wh::test;

namespace {

void who(std::shared_ptr<Exchange> ex) { ex->respond(200, {}, Payload::from_string("ok"), nullptr); }

uint32_t open_adopted(Server& server) {
  AdoptedListenSpec spec;
  uint32_t id = 0;
  CHECK(!server.open_adopted(spec, id));
  CHECK(id != 0);
  return id;
}

// Every thread of the engine has done what was asked of it so far (the deadlines are armed).
void settle(Engine& engine) {
  for (int round = 0; round < 2; ++round)
    for (size_t i = 0; i < engine.size(); ++i) {
      std::promise<void> p;
      engine.at(i).submit([&p] { p.set_value(); });
      p.get_future().wait();
    }
}

struct Waiters {
  std::atomic<int> calls[3] = {};
  bool throws = false;
  std::function<void()> done(int i) {
    return [this, i] {
      ++calls[i];
      if (throws) throw std::runtime_error("a waiter that throws");
    };
  }
  bool none() const { return calls[0] + calls[1] + calls[2] == 0; }
  bool each_once() const { return calls[0] == 1 && calls[1] == 1 && calls[2] == 1; }
};

enum class Fail { nth, all_from_nth };

// The last hold of a listener that drains, with three waiters and a deadline on each thread.
// True: an allocation failed inside the release.
bool listener_round(size_t n, Fail how, bool throws) {
  auto engine = Engine::create(2);
  TestServer srv(engine, {}, who);
  ServerCore& core = *srv.server->core();
  const uint32_t id = open_adopted(*srv.server);
  std::shared_ptr<ListenerHold> hold;
  CHECK(core.own(id, ListenerOwner{}, hold) == Owned::taken);
  Waiters w;
  w.throws = throws;
  CHECK(srv.server->close_adopted(id, 30.0, w.done(0)));
  CHECK(!srv.server->close_adopted(id, 30.0, w.done(1)));
  CHECK(!srv.server->close_adopted(id, 30.0, w.done(2)));
  settle(*engine);
  CHECK(w.none());
  CHECK_EQ(core.listener_count(), size_t{1});
  t_fail_stays = how == Fail::all_from_nth;
  t_fail_in = n;
  hold.reset();
  const bool hit = t_failed != 0;
  t_fail_in = 0;
  t_fail_stays = false;
  t_failed = 0;
  CHECK(w.each_once());  // on this thread, and never twice
  CHECK_EQ(core.listener_count(), size_t{0});
  srv.stop();
  CHECK(w.each_once());
  return hit;
}

// The last hold of a server that stops, with a listener that drains with it.
bool server_round(size_t n, Fail how, bool throws) {
  auto engine = Engine::create(2);
  TestServer srv(engine, {}, who);
  ServerCore& core = *srv.server->core();
  const uint32_t id = open_adopted(*srv.server);
  std::shared_ptr<ListenerHold> hold;
  CHECK(core.own(id, ListenerOwner{}, hold) == Owned::taken);
  Waiters w;
  w.throws = throws;
  srv.server->stop(30.0, w.done(0));
  srv.server->stop(30.0, w.done(1));
  CHECK(!srv.server->close_adopted(id, 30.0, w.done(2)));  // joins the drain that the stop began
  settle(*engine);
  std::this_thread::sleep_for(std::chrono::milliseconds(50));  // the server's own sockets are closed
  settle(*engine);
  CHECK(w.none());
  t_fail_stays = how == Fail::all_from_nth;
  t_fail_in = n;
  hold.reset();
  const bool hit = t_failed != 0;
  t_fail_in = 0;
  t_fail_stays = false;
  t_failed = 0;
  CHECK(w.each_once());  // this was the last hold: all of it on this thread
  CHECK_EQ(core.listener_count(), size_t{0});
  engine->stop();
  CHECK(w.each_once());
  return hit;
}

template <class Round>
void sweep(Round round) {
  for (const Fail how : {Fail::nth, Fail::all_from_nth}) {
    int failed = 0;
    for (size_t n = 1; n < 100; ++n) {
      if (!round(n, how, false)) break;
      ++failed;
    }
    CHECK(failed >= 1);  // the release still asks for memory somewhere: the sweep says something
    CHECK(failed < 99);
  }
  CHECK(!round(0, Fail::nth, true));  // waiters that throw, with all the memory there is
  CHECK(round(1, Fail::all_from_nth, true));
}

void test_the_last_hold_of_a_draining_listener() { sweep(listener_round); }
void test_the_last_hold_of_a_stopping_server() { sweep(server_round); }

}  // namespace

int main() {
  ::signal(SIGPIPE, SIG_IGN);
  std::fprintf(stderr, "[the last hold of a draining listener]\n");
  test_the_last_hold_of_a_draining_listener();
  std::fprintf(stderr, "[the last hold of a stopping server]\n");
  test_the_last_hold_of_a_stopping_server();
  return finish_tests("test_drain_nomem");
}
