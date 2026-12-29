// Exchange::write_ahead(): chunks of a streamed body that nobody waits for,
// on HTTP/1.1. The window, the first failure, and what an abort does to the
// chunks that are still under way.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>

#include "test_h2_common.hpp"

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
  std::string_view get = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
  CHECK_EQ(::send(fd, get.data(), get.size(), MSG_NOSIGNAL), static_cast<ssize_t>(get.size()));
  return fd;
}

// Everything until the peer closes, or the time runs out (`closed` tells).
std::string read_all(int fd, bool& closed, int timeout_ms = 10000) {
  std::string buf;
  std::vector<char> tmp(1 << 20);
  auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
  closed = false;
  while (Clock::now() < deadline) {
    pollfd p{fd, POLLIN, 0};
    if (::poll(&p, 1, 50) <= 0) continue;
    ssize_t r = ::recv(fd, tmp.data(), tmp.size(), 0);
    if (r <= 0) {
      closed = true;
      break;
    }
    buf.append(tmp.data(), static_cast<size_t>(r));
  }
  return buf;
}

struct Result {
  // Shared: a write may report only when the fixture closes the connection.
  std::shared_ptr<std::promise<Error>> p = std::make_shared<std::promise<Error>>();
  std::future<Error> f = p->get_future();
  Exchange::DoneCb cb() {
    return [p = p](Error e) { p->set_value(std::move(e)); };
  }
  bool ready(int ms = 0) { return f.wait_for(std::chrono::milliseconds(ms)) == std::future_status::ready; }
  Error get() {
    if (ready(10000)) return f.get();
    return Error::make(ErrorKind::internal, "no result");
  }
};

Payload fill(char c, size_t n) { return Payload::from_string(std::string(n, c)); }

// A request whose response has begun.
struct Fixture {
  std::shared_ptr<Engine> engine = Engine::create(1);
  std::promise<std::shared_ptr<Exchange>> arrived;
  TestServer srv;
  int fd;
  std::shared_ptr<Exchange> ex;
  explicit Fixture(Headers headers = {})
      : srv(engine, ServerConfig{}, [this](std::shared_ptr<Exchange> e) { arrived.set_value(std::move(e)); }),
        fd(connect_to(srv.port)),
        ex(arrived.get_future().get()) {
    Result head;
    ex->start_response(200, std::move(headers), head.cb());
    CHECK(!head.get());
  }
  // The client reads nothing: a chunk beyond every socket buffer holds back what follows it.
  void stall(Result& big) {
    ex->write(fill('B', kBig), big.cb());
    CHECK(!big.ready(50));
  }
  static constexpr size_t kBig = 64 * 1024 * 1024;
  ~Fixture() {
    ex.reset();
    ::close(fd);
    srv.stop(0.05);
  }
};

void test_window() {
  {  // chunks
    Fixture f;
    Result big, waited;
    f.stall(big);
    for (uint32_t i = 0; i < Exchange::kAheadChunks; ++i) CHECK(f.ex->write_ahead(fill('a', 10)));
    CHECK(!f.ex->write_ahead(fill('a', 10)));
    f.ex->write(fill('b', 10), waited.cb());
    CHECK(!waited.ready(50));  // nothing of it was written
    bool closed = false;
    std::string body;
    std::thread reader([&] { body = read_all(f.fd, closed); });
    CHECK(!waited.get());
    CHECK(f.ex->write_ahead(fill('z', 10)));  // there is room again
    f.ex->abort();
    reader.join();
    CHECK(closed);
    CHECK_EQ(std::count(body.begin(), body.end(), 'a') >= 160, true);
    CHECK(body.find("zzzzzzzzzz") != std::string::npos);
  }
  {  // bytes, and a chunk that is larger than the window
    Fixture f;
    Result big;
    CHECK(!f.ex->write_ahead(fill('a', Exchange::kAheadBytes + 1)));
    f.stall(big);
    CHECK(f.ex->write_ahead(fill('a', Exchange::kAheadBytes - 1)));
    CHECK(!f.ex->write_ahead(fill('a', 2)));
    CHECK(f.ex->write_ahead(fill('a', 1)));
    CHECK(!f.ex->write_ahead(fill('a', 1)));
  }
}

void check_six(const std::string& body) {
  size_t at = 0;
  for (int i = 0; i < 6; ++i) {
    const size_t next = body.find(std::string(10000, static_cast<char>('0' + i)), at);
    CHECK(next != std::string::npos);
    at = next == std::string::npos ? at : next;
  }
}

// What the application handed over before the abort still reaches a client that reads.
void test_abort_after_chunks() {
  Fixture f;
  Result big, late;
  f.stall(big);
  for (int i = 0; i < 6; ++i) CHECK(f.ex->write_ahead(fill(static_cast<char>('0' + i), 10000)));
  f.ex->abort();
  CHECK(!f.ex->write_ahead(fill('x', 1)));
  f.ex->write(fill('x', 1), late.cb());
  CHECK(late.get().kind == ErrorKind::closed);
  bool closed = false;
  const std::string body = read_all(f.fd, closed);
  CHECK(closed);
  check_six(body);
  CHECK(body.find("\r\nx\r\n") == std::string::npos);
}

// The sender waited for a chunk that was refused at once: it doesn't wait any
// more when the abort comes, so what was taken before that is still written.
void test_abort_after_a_refused_write() {
  Fixture f({{"content-length", std::to_string(Fixture::kBig + 100000)}});
  Result big, refused;
  f.stall(big);
  for (int i = 0; i < 6; ++i) CHECK(f.ex->write_ahead(fill(static_cast<char>('0' + i), 10000)));
  f.ex->write(fill('x', 80000), refused.cb());  // 40000 are left
  CHECK(refused.get().kind == ErrorKind::invalid);
  f.ex->abort();
  bool closed = false;
  const std::string body = read_all(f.fd, closed);
  CHECK(closed);
  check_six(body);
}

// A client that reads nothing keeps an aborted connection for kAbortGrace at
// most, and not at all if the sender itself was waiting for it.
void test_abort_of_a_stalled_client() {
  for (bool waiting : {false, true}) {
    Fixture f;
    Result big, waited;
    f.stall(big);
    CHECK(f.ex->write_ahead(fill('a', 10)));
    if (waiting) f.ex->write(fill('b', 10), waited.cb());
    const auto start = Clock::now();
    f.ex->abort();
    const Error e = big.get();
    const double took = std::chrono::duration<double>(Clock::now() - start).count();
    CHECK(e.kind == ErrorKind::closed);
    if (waiting) {
      CHECK(took < Exchange::kAbortGrace / 2);
      CHECK(waited.get().kind == ErrorKind::closed);
    } else {
      CHECK(took > Exchange::kAbortGrace / 2);
    }
  }
}

// The first failure is what later calls report, and no later chunk is sent, even one that would fit.
void test_first_failure() {
  Fixture f({{"content-length", "10"}});
  Result write, finish;
  CHECK(f.ex->write_ahead(fill('a', 4)));
  CHECK(f.ex->write_ahead(fill('b', 20)));
  f.ex->write_ahead(fill('c', 6));  // (refused if the failure is known already)
  f.ex->write(fill('d', 6), write.cb());
  f.ex->finish({}, finish.cb());
  for (Result* r : {&write, &finish}) {
    const Error e = r->get();
    CHECK(e.kind == ErrorKind::invalid);
    CHECK_EQ(e.message, std::string("write exceeds the declared Content-Length"));
  }
  CHECK(!f.ex->write_ahead(fill('e', 1)));
  f.ex->abort();
  bool closed = false;
  const std::string got = read_all(f.fd, closed);
  CHECK(closed);
  CHECK_EQ(got.substr(got.find("\r\n\r\n") + 4), std::string("aaaa"));
}

// The connection, then the whole server ends while chunks and an abort are pending.
void test_server_stops() {
  std::shared_ptr<Exchange> ex;
  {
    Fixture f;
    Result big;
    f.stall(big);
    CHECK(f.ex->write_ahead(fill('a', 10)));
    f.ex->abort();
    ex = f.ex;
    f.srv.stop(0.05);
    CHECK(big.get().kind == ErrorKind::closed);
  }
  CHECK(!ex->write_ahead(fill('a', 10)));
  Result late;
  ex->write(fill('a', 10), late.cb());
  CHECK(late.get().kind == ErrorKind::closed);
}

}  // namespace

int main() {
  test_window();
  test_abort_after_chunks();
  test_abort_after_a_refused_write();
  test_abort_of_a_stalled_client();
  test_first_failure();
  test_server_stops();
  return finish_tests("test_write_ahead");
}
