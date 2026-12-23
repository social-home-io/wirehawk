// ServerLimits::max_connections and max_connections_per_client count a TCP
// connection from its accept on, also while the I/O thread that is to serve it
// is busy.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>

#include <latch>
#include <new>
#include <vector>

#include "test_h2_common.hpp"

using namespace wh;
using namespace wh::test;

// ------------------------------------------------ allocations that can fail
namespace {
thread_local size_t t_last_size = 0;  // of the last allocation on this thread
thread_local size_t t_fail_size = 0;  // the next one of this size on this thread throws
std::atomic<bool> g_thrown{false};
}  // namespace

// Not inlined: GCC would take malloc() and free() for a mismatched pair (-Wmismatched-new-delete).
[[gnu::noinline]] void* operator new(size_t n) {
  t_last_size = n;
  if (n == t_fail_size) {
    t_fail_size = 0;
    g_thrown = true;
    throw std::bad_alloc();
  }
  if (void* p = std::malloc(n ? n : 1)) return p;
  throw std::bad_alloc();
}
[[gnu::noinline]] void operator delete(void* p) noexcept { std::free(p); }
[[gnu::noinline]] void operator delete(void* p, size_t) noexcept { std::free(p); }

namespace {

template <class Pred>
bool wait_for(Pred pred, int timeout_ms = 5000) {
  auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (!pred()) {
    if (std::chrono::steady_clock::now() >= deadline) return false;
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  return true;
}

// A client connection on loopback.
struct Client {
  int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  explicit Client(uint16_t port) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0);
  }
  ~Client() { close(); }
  Client(const Client&) = delete;
  Client& operator=(const Client&) = delete;
  void close() {
    if (fd >= 0) ::close(std::exchange(fd, -1));
  }
  // The server closed the connection.
  bool refused() const {
    pollfd p{fd, POLLIN, 0};
    char c;
    return ::poll(&p, 1, 0) > 0 && ::recv(fd, &c, 1, MSG_PEEK) <= 0;
  }
  // The server answers a request on it.
  bool served() const {
    constexpr std::string_view req = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    if (::send(fd, req.data(), req.size(), MSG_NOSIGNAL) != static_cast<ssize_t>(req.size())) return false;
    std::string got;
    while (got.find("\r\n\r\n") == std::string::npos) {
      pollfd p{fd, POLLIN, 0};
      char buf[4096];
      if (::poll(&p, 1, 5000) <= 0) return false;
      ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
      if (n <= 0) return false;
      got.append(buf, static_cast<size_t>(n));
    }
    return got.rfind("HTTP/1.1 200", 0) == 0;
  }
};

// Keeps an I/O thread busy until released.
class Busy {
 public:
  explicit Busy(IoThread& io) : state_(std::make_shared<State>()) {
    io.submit([s = state_] {
      s->entered.count_down();
      s->release.wait();
    });
    state_->entered.wait();
  }
  ~Busy() { release(); }
  Busy(const Busy&) = delete;
  Busy& operator=(const Busy&) = delete;
  void release() {
    if (!std::exchange(released_, true)) state_->release.count_down();
  }

 private:
  struct State {
    std::latch entered{1}, release{1};
  };
  std::shared_ptr<State> state_;
  bool released_ = false;
};

void ok(std::shared_ptr<Exchange> ex) { ex->respond(200, {}, {}, nullptr); }

ServerConfig limited(size_t n, size_t per_client = 0) {
  ServerConfig cfg;
  cfg.limits.max_connections = n;
  cfg.limits.max_connections_per_client = per_client;
  return cfg;
}

// Whether the clients here, all on 127.0.0.1, have a per-client slot left.
bool client_slot_free(ClientLimiter& clients) {
  ClientLimiter::SlotPtr slot;
  return clients.acquire(asio::ip::address_v4::loopback(), slot);
}

// The listener runs on thread 0 and gives the connections to the threads 0
// and 1 in turn.
void test_limit_with_a_busy_thread() {
  auto engine = Engine::create(2);
  TestServer srv(engine, limited(2), ok);
  auto& connections = *srv.server->core()->connections;
  Busy busy(engine->at(1));
  std::vector<std::unique_ptr<Client>> clients;
  for (int i = 0; i < 6; ++i) clients.push_back(std::make_unique<Client>(srv.port));
  auto refused = [&] {
    size_t n = 0;
    for (auto& c : clients) n += c->refused();
    return n;
  };
  CHECK(wait_for([&] { return refused() == 4; }));  // not only once the thread has time for them
  CHECK(!clients[0]->refused() && !clients[1]->refused());
  CHECK(connections.full());
  CHECK_EQ(srv.server->connection_count(), size_t(0));  // open connections only
  CHECK(clients[0]->served());
  busy.release();
  CHECK(clients[1]->served());
  CHECK_EQ(refused(), size_t(4));
  CHECK_EQ(srv.server->connection_count(), size_t(2));
  Client late(srv.port);
  CHECK(wait_for([&] { return late.refused(); }));
  clients[0]->close();
  CHECK(wait_for([&] { return !connections.full(); }));
  Client next(srv.port);
  CHECK(next.served());
  CHECK(connections.full());
  CHECK_EQ(srv.server->connection_count(), size_t(2));
  srv.stop(0);
  CHECK(wait_for([&] { return !connections.full(); }));
}

// One client's excess connections are refused at their accept, whether their
// own thread is the busy one or the one of the connection that has the slot.
void test_client_limit_with_a_busy_thread() {
  auto engine = Engine::create(2);
  engine->next();  // the first connection goes to thread 1
  TestServer srv(engine, limited(2, 1), ok);
  auto& connections = *srv.server->core()->connections;
  auto& clients = *srv.server->core()->clients;
  {
    Busy busy(engine->at(1));
    Client queued(srv.port);
    Client second(srv.port), third(srv.port);  // for thread 0 and thread 1
    CHECK(wait_for([&] { return second.refused(); }));
    CHECK(wait_for([&] { return third.refused(); }));  // its thread is still blocked
    CHECK(!connections.full());                        // it was not the global limit
    CHECK(!queued.refused());
    CHECK_EQ(srv.server->connection_count(), size_t(0));
    busy.release();
    CHECK(queued.served());
    CHECK_EQ(srv.server->connection_count(), size_t(1));
  }
  CHECK(wait_for([&] { return client_slot_free(clients); }));
  // The same with a connection that is being served.
  Client served(srv.port);  // for thread 0
  CHECK(served.served());
  Busy busy(engine->at(1));
  Client excess(srv.port);  // for thread 1
  CHECK(wait_for([&] { return excess.refused(); }));
  CHECK(!connections.full());
  CHECK(served.served());
  busy.release();
  srv.stop(0);
  CHECK(wait_for([&] { return client_slot_free(clients); }));
}

// Without a global limit, or for an exempt client.
void test_client_limit_alone_and_exempt() {
  for (bool exempt : {false, true}) {
    auto engine = Engine::create(2);
    engine->next();  // the first connection goes to thread 1
    ServerConfig cfg = limited(exempt ? 2 : 0, 1);
    if (exempt) cfg.limits.exempt_clients = {"127.0.0.0/8"};
    TestServer srv(engine, cfg, ok);
    auto& connections = *srv.server->core()->connections;
    Busy busy(engine->at(1));
    Client first(srv.port), second(srv.port), third(srv.port);
    CHECK(wait_for([&] { return third.refused(); }));
    CHECK_EQ(second.refused(), !exempt);
    CHECK_EQ(connections.full(), exempt);
    if (exempt) CHECK(second.served());
    busy.release();
    CHECK(first.served());
    srv.stop(0);
  }
}

// A connection refused by one limit gives back what it took of the other.
void test_refused_connection_takes_no_slot() {
  auto engine = Engine::create(2);
  TestServer srv(engine, limited(1, 2), ok);
  auto& clients = *srv.server->core()->clients;
  Client first(srv.port);
  CHECK(first.served());
  for (int i = 0; i < 4; ++i) {
    Client excess(srv.port);
    CHECK(wait_for([&] { return excess.refused(); }));
  }
  // The listener closes the socket before it gives back the slot.
  CHECK(wait_for([&] { return client_slot_free(clients); }));
  srv.stop(0);
}

// A connection that still waits for its thread when the server stops.
void test_queued_connection_at_stop() {
  auto engine = Engine::create(2);
  engine->next();  // the first connection goes to thread 1
  TestServer srv(engine, limited(1, 1), ok);
  auto& connections = *srv.server->core()->connections;
  auto& clients = *srv.server->core()->clients;
  Busy busy(engine->at(1));
  Client c(srv.port);
  CHECK(wait_for([&] { return connections.full(); }));
  srv.stop(0);
  CHECK(connections.full() && !client_slot_free(clients) && !c.refused());  // still queued
  busy.release();
  CHECK(wait_for([&] { return !connections.full() && client_slot_free(clients); }));
  CHECK(wait_for([&] { return c.refused(); }));
}

// One whose thread ends without getting to it.
void test_queued_connection_is_dropped() {
  auto engine = Engine::create(2);
  engine->next();  // the first connection goes to thread 1
  auto srv = std::make_unique<TestServer>(engine, limited(1, 1), ok);
  auto connections = srv->server->core()->connections;
  auto clients = srv->server->core()->clients;
  Busy busy(engine->at(1));
  Client c(srv->port);
  CHECK(wait_for([&] { return connections->full(); }));
  CHECK(!client_slot_free(*clients));
  srv.reset();
  std::thread stop([&] { engine->stop(); });
  CHECK(wait_for([&] { return engine->at(1).context().stopped(); }));
  busy.release();  // its loop ends here
  stop.join();
  CHECK(!connections->full() && client_slot_free(*clients));
  CHECK(wait_for([&] { return c.refused(); }));
}

// One whose thread was stopped before the accept: it is refused and gives back
// its slots at once, and nothing in that thread's queue keeps the server alive.
void test_connection_for_a_stopped_thread(bool halt) {
  auto engine = Engine::create(2);
  engine->next();  // the first connection goes to thread 1
  std::weak_ptr<ServerCore> core;
  {
    TestServer srv(engine, limited(1, 1), ok);
    core = srv.server->core();
    auto& connections = *srv.server->core()->connections;
    auto& clients = *srv.server->core()->clients;
    if (halt)
      engine->at(1).halt();
    else
      engine->at(1).stop();
    Client lost(srv.port);  // for thread 1
    CHECK(wait_for([&] { return lost.refused(); }));
    CHECK(wait_for([&] { return !connections.full() && client_slot_free(clients); }));
    Client next(srv.port);  // for thread 0
    CHECK(next.served());
    srv.stop(0);
  }
  CHECK(wait_for([&] { return core.expired(); }));
}

// Without memory for the slot, the connection is lost, but not the listener.
void test_out_of_memory() {
  auto engine = Engine::create(2);
  TestServer srv(engine, limited(1), ok);
  auto& connections = *srv.server->core()->connections;
  size_t slot_size = 0;
  {
    ConnectionLimiter::SlotPtr slot;
    CHECK(connections.acquire(slot));
    slot_size = t_last_size;
  }
  std::latch armed(1);
  engine->at(0).submit([&] {
    t_fail_size = slot_size;
    armed.count_down();
  });
  armed.wait();
  Client lost(srv.port);
  CHECK(wait_for([&] { return lost.refused(); }));
  CHECK(g_thrown.load());
  CHECK(!connections.full());
  Client next(srv.port);
  CHECK(next.served());
  srv.stop(0);
}

}  // namespace

int main() {
  std::fprintf(stderr, "[limit with a busy thread]\n");
  test_limit_with_a_busy_thread();
  std::fprintf(stderr, "[client limit with a busy thread]\n");
  test_client_limit_with_a_busy_thread();
  std::fprintf(stderr, "[client limit alone, exempt client]\n");
  test_client_limit_alone_and_exempt();
  std::fprintf(stderr, "[refused connection takes no slot]\n");
  test_refused_connection_takes_no_slot();
  std::fprintf(stderr, "[queued connection at stop]\n");
  test_queued_connection_at_stop();
  std::fprintf(stderr, "[queued connection is dropped]\n");
  test_queued_connection_is_dropped();
  std::fprintf(stderr, "[connection for a stopped thread]\n");
  test_connection_for_a_stopped_thread(false);
  test_connection_for_a_stopped_thread(true);
  std::fprintf(stderr, "[out of memory]\n");
  test_out_of_memory();
  return finish_tests("test_accept_limit");
}
