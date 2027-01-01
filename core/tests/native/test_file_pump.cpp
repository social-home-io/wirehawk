// pump_file() and send_file_parts(): what an exchange gets from them, with a client that stalls, writes and reads that
// fail, and dropped transfers.
#include "server/file_pump.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <functional>
#include <future>
#include <set>
#include <string>
#include <thread>
#include <utility>

using namespace wh;

#define CHECK(x)                                                   \
  do {                                                             \
    if (!(x)) {                                                    \
      std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); \
      std::exit(1);                                                \
    }                                                              \
  } while (0)

namespace {

const std::string& content() {
  static const std::string data = [] {
    std::string s(100000, 'x');
    for (size_t i = 0; i < s.size(); ++i) s[i] = static_cast<char>(i * 31 >> 3);
    return s;
  }();
  return data;
}

int temp_file() {
  char name[] = "/tmp/wh_file_pumpXXXXXX";
  const int fd = ::mkstemp(name);
  CHECK(fd >= 0);
  ::unlink(name);
  CHECK(::write(fd, content().data(), content().size()) == static_cast<ssize_t>(content().size()));
  return fd;
}

// Keeps the writes until the test completes them. I/O thread only.
class FakeExchange final : public Exchange {
 public:
  FakeExchange(const std::shared_ptr<Engine>& e, std::shared_ptr<FileWorkers> w)
      : Exchange(e->at(0), e), workers(std::move(w)) {
    head.method = "GET";
  }
  const char* http_version() const noexcept override { return "2"; }
  bool attached() const noexcept override { return !aborts; }

  std::shared_ptr<FileWorkers> workers;
  std::string body;
  std::deque<std::pair<Payload, DoneCb>> writes;
  int responds = 0, starts = 0, finishes = 0, aborts = 0;
  size_t most = 0;
  std::set<const char*> buffers;
  Error refuse_head;

 protected:
  void do_respond(int, Headers, Payload p, DoneCb done, bool) override {
    ++responds;
    body += p.view();
    done(refuse_head);
  }
  void do_start_response(int, Headers, DoneCb done) override {
    ++starts;
    done(refuse_head);
  }
  void do_write(Payload p, DoneCb done) override {
    buffers.insert(p.data);
    writes.emplace_back(std::move(p), std::move(done));
    most = std::max(most, writes.size());
  }
  void do_finish(Headers, DoneCb done) override {
    ++finishes;
    while (!writes.empty()) complete({});
    done({});
  }
  void do_abort(bool) override {
    ++aborts;
    while (!writes.empty()) complete(Error::make(ErrorKind::closed, "aborted"));
  }
  std::shared_ptr<FileWorkers> file_workers() const override { return workers; }
  void do_accept_websocket(Headers, WsOptions, WsCb) override {}
  const std::shared_ptr<WebSocketLimit>& websocket_limit() const override { return websockets; }
  std::shared_ptr<WebSocketLimit> websockets;

 public:
  void complete(Error e) {
    auto [p, done] = std::move(writes.front());
    writes.pop_front();
    if (!e) body += p.view();  // the pump must not have reused the buffer
    p = {};
    done(std::move(e));
  }
};

struct Transfer {
  std::shared_ptr<Engine> engine = Engine::create(1);
  std::shared_ptr<FileWorkers> workers = std::make_shared<FileWorkers>(2);
  std::shared_ptr<FakeExchange> ex = std::make_shared<FakeExchange>(engine, workers);
  std::weak_ptr<FileBody> file;
  int calls = 0;
  Error result;

  void start(int fd, int64_t offset, uint64_t length, size_t chunk) {
    auto f = std::make_shared<FileBody>(fd, offset, length, chunk);
    file = f;
    ex->respond_file(200, {}, std::move(f), [this](Error e) {
      ++calls;
      result = std::move(e);
      CHECK(file.expired() || result);  // closed first (a worker may still read for a transfer that failed)
    });
  }
  void start(int fd, FileParts parts, size_t chunk) {
    auto f = std::make_shared<FileBody>(fd, parts.parts[0].offset, parts.parts[0].length, chunk);
    file = f;
    ex->respond_file_parts(200, {}, std::move(f), std::move(parts), [this](Error e) {
      ++calls;
      result = std::move(e);
      CHECK(file.expired() || result);
    });
  }
  // f() on the I/O thread
  template <class F>
  auto on_io(F f) {
    std::packaged_task<decltype(f())()> task(std::move(f));
    auto out = task.get_future();
    asio::post(ex->io().context(), [&] { task(); });
    return out.get();
  }
  bool wait(const std::function<bool()>& f) {
    for (int i = 0; i < 1000; ++i) {
      if (on_io(f)) return true;
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return false;
  }
  void settle() { std::this_thread::sleep_for(std::chrono::milliseconds(50)); }
  void check_failed(ErrorKind kind, const char* message) {
    CHECK(wait([&] { return calls == 1 && file.expired(); }));
    settle();
    CHECK(on_io([&] {
      return calls == 1 && result.kind == kind && result.message.find(message) != std::string::npos &&
             ex->finishes == 0 && ex->writes.empty();
    }));
  }
};

void whole_file_with_the_head() {
  Transfer t;
  t.start(temp_file(), 10, 5000, 5000);
  CHECK(t.wait([&] { return t.calls == 1; }));
  CHECK(!t.result && t.ex->responds == 1 && t.ex->starts == 0 && t.ex->aborts == 0);
  CHECK(t.ex->body == content().substr(10, 5000));
}

void no_body() {
  for (const bool head : {true, false}) {
    Transfer t;
    if (head) t.ex->head.method = "HEAD";
    t.start(temp_file(), 0, head ? 5000 : 0, 1000);
    CHECK(t.wait([&] { return t.calls == 1; }));
    CHECK(!t.result && t.ex->responds == 1 && t.ex->body.empty());
  }
}

void a_stalled_client_holds_one_chunk() {
  Transfer t;
  t.start(temp_file(), 7, 90001, 4001);
  CHECK(t.wait([&] { return t.ex->writes.size() == 2; }));
  t.settle();
  t.on_io([&] {
    CHECK(t.ex->most == 2 && t.ex->starts == 1 && t.calls == 0);
    CHECK(t.file.lock()->offset == 7 + 2 * 2001);  // nothing more was read
    CHECK(t.ex->writes[0].first.size + t.ex->writes[1].first.size <= 4002);
  });
  CHECK(t.wait([&] {
    if (!t.ex->writes.empty()) t.ex->complete({});
    return t.calls == 1;
  }));
  CHECK(!t.result && t.ex->finishes == 1 && t.ex->aborts == 0 && t.ex->most == 2 && t.ex->buffers.size() == 2);
  CHECK(t.ex->body == content().substr(7, 90001));
}

void a_write_fails() {
  Transfer t;
  t.start(temp_file(), 0, 90000, 4000);
  CHECK(t.wait([&] { return t.ex->writes.size() == 2; }));
  t.on_io([&] { t.ex->complete(Error::make(ErrorKind::timeout, "too slow")); });
  t.check_failed(ErrorKind::timeout, "too slow");
  CHECK(t.ex->aborts == 1);
}

void the_head_is_refused() {
  Transfer t;
  t.ex->refuse_head = Error::make(ErrorKind::invalid, "bad header");
  t.start(temp_file(), 0, 90000, 4000);
  t.check_failed(ErrorKind::invalid, "bad header");
  CHECK(t.ex->aborts == 0);  // the application may still answer
}

void the_file_is_too_short() {
  for (const size_t chunk : {size_t{4000}, size_t{1} << 20}) {
    Transfer t;
    t.start(temp_file(), 99000, 5000, chunk);
    t.check_failed(ErrorKind::invalid, "before the declared Content-Length");
    CHECK(t.ex->aborts == 1 && t.ex->responds == 0);
  }
}

void the_file_cannot_be_read() {
  Transfer t;
  t.start(::open("/", O_RDONLY), 0, 5000, 4000);
  t.check_failed(ErrorKind::internal, "file read failed: ");
  CHECK(t.ex->aborts == 1);
}

void dropped_with_the_engine() {
  int calls = 0;
  std::weak_ptr<FileBody> file;
  auto workers = std::make_shared<FileWorkers>(1);
  std::promise<void> go;
  {
    auto engine = Engine::create(1);
    auto ex = std::make_shared<FakeExchange>(engine, workers);
    workers->post([f = go.get_future().share()] { f.wait(); });  // the read starts after the I/O thread is gone
    auto f = std::make_shared<FileBody>(temp_file(), 0, 90000, 4000);
    file = f;
    ex->respond_file(200, {}, std::move(f), [&](Error e) {
      CHECK(e.kind == ErrorKind::closed);
      ++calls;
    });
    std::promise<void> started;
    asio::post(ex->io().context(), [&] { started.set_value(); });
    started.get_future().wait();
    engine->stop();
    go.set_value();
    // The exchange (and its reference to the I/O thread) goes last: a queued read still has it.
    for (int i = 0; i < 1000 && !file.expired(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  CHECK(file.expired());
  CHECK(calls == 1);
}

FileParts three_parts() { return {{{"<a>", 90000, 9000}, {"<b>", 5, 1}, {"<c>", 0, 20000}}, "<end>"}; }

std::string three_bodies() {
  return "<a>" + content().substr(90000, 9000) + "<b>" + content().substr(5, 1) + "<c>" + content().substr(0, 20000) +
         "<end>";
}

void parts_come_in_order() {
  for (const size_t chunk : {size_t{1000}, size_t{4001}, size_t{1} << 20}) {
    Transfer t;
    t.start(temp_file(), three_parts(), chunk);
    CHECK(t.wait([&] {
      if (!t.ex->writes.empty()) t.ex->complete({});
      return t.calls == 1;
    }));
    CHECK(!t.result && t.ex->starts == 1 && t.ex->finishes == 1 && t.ex->responds == 0 && t.ex->aborts == 0);
    CHECK(t.ex->body == three_bodies());
  }
}

void parts_without_a_body() {
  Transfer t;
  t.ex->head.method = "HEAD";
  t.start(temp_file(), three_parts(), 1000);
  CHECK(t.wait([&] { return t.calls == 1; }));
  CHECK(!t.result && t.ex->responds == 1 && t.ex->starts == 0 && t.ex->body.empty());
}

// The next part is not read before the last write of the one before it is done.
void a_stalled_client_holds_one_chunk_of_parts() {
  Transfer t;
  t.start(temp_file(), three_parts(), 4000);
  CHECK(t.wait([&] { return t.ex->writes.size() == 3; }));  // "<a>" and two halves of a chunk
  t.settle();
  t.on_io([&] {
    CHECK(t.ex->writes.size() == 3 && t.calls == 0);
    CHECK(t.file.lock()->offset == 94000);
  });
  t.on_io([&] { t.ex->abort(); });
  t.check_failed(ErrorKind::closed, "aborted");
}

// Whichever write fails: the head of a part, the file, or the end.
void a_write_of_parts_fails() {
  int failed = 0;
  for (int good = 0;; ++good, ++failed) {
    Transfer t;
    t.start(temp_file(), three_parts(), 8000);
    int n = 0;
    CHECK(t.wait([&] {
      if (!t.ex->writes.empty()) t.ex->complete(n++ == good ? Error::make(ErrorKind::timeout, "too slow") : Error{});
      return t.calls == 1;
    }));
    if (!t.result) break;  // there are no more writes
    t.check_failed(ErrorKind::timeout, "too slow");
    CHECK(t.ex->aborts >= 1);
  }
  CHECK(failed > 6);
}

void the_head_of_parts_is_refused() {
  Transfer t;
  t.ex->refuse_head = Error::make(ErrorKind::invalid, "bad header");
  t.start(temp_file(), three_parts(), 4000);
  t.check_failed(ErrorKind::invalid, "bad header");
  CHECK(t.ex->aborts == 0 && t.ex->writes.empty());
}

// close() may block, as on a network file system: not on the I/O thread.
void a_file_thread_closes_what_was_refused() {
  for (const bool parts : {false, true}) {
    Transfer t;
    t.workers = t.ex->workers = std::make_shared<FileWorkers>(1);
    std::promise<void> go;
    t.workers->post([f = go.get_future().share()] { f.wait(); });
    t.ex->refuse_head = Error::make(ErrorKind::invalid, "bad header");
    const int fd = temp_file();
    if (parts)
      t.start(fd, three_parts(), 4000);
    else
      t.start(fd, 0, 90000, 4000);
    t.check_failed(ErrorKind::invalid, "bad header");
    CHECK(::fcntl(fd, F_GETFD) != -1);  // the only file thread is busy
    go.set_value();
    CHECK(t.wait([&] { return ::fcntl(fd, F_GETFD) == -1; }));
  }
}

void a_part_is_too_short() {
  Transfer t;
  t.start(temp_file(), FileParts{{{"<a>", 0, 10}, {"<b>", 99990, 20}, {"<c>", 0, 10}}, "<end>"}, 4000);
  CHECK(t.wait([&] {
    if (!t.ex->writes.empty()) t.ex->complete({});
    return t.calls == 1;
  }));
  t.check_failed(ErrorKind::invalid, "before the declared Content-Length");
  CHECK(t.ex->aborts >= 1 && t.ex->finishes == 0);
  const std::string sent = "<a>" + content().substr(0, 10);
  CHECK(t.ex->body == sent || t.ex->body == sent + "<b>");  // and no later part
}

}  // namespace

int main() {
  whole_file_with_the_head();
  no_body();
  a_stalled_client_holds_one_chunk();
  a_write_fails();
  the_head_is_refused();
  the_file_is_too_short();
  the_file_cannot_be_read();
  dropped_with_the_engine();
  parts_come_in_order();
  parts_without_a_body();
  a_stalled_client_holds_one_chunk_of_parts();
  a_write_of_parts_fails();
  the_head_of_parts_is_refused();
  a_file_thread_closes_what_was_refused();
  a_part_is_too_short();
  std::puts("ok");
}
