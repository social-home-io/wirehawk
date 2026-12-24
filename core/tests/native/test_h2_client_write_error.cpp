// HTTP/2 client: a write that fails while a body goes out. The rest never goes
// out, so `read` bounds the wait from then on, and what the server sent can
// still be read. The pool learns that the connection takes no more requests.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <future>
#include <string>

#include "http2/client_conn.hpp"

using namespace wh;

static int g_failures = 0;
#define CHECK(c)                                                        \
  do {                                                                  \
    if (!(c)) {                                                         \
      ++g_failures;                                                     \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
    }                                                                   \
  } while (0)

namespace {
// The peer is the test: it says what the client reads. Writes succeed until
// one is larger than the preface and the heads, that is one with a body.
class FakeTransport final : public Transport {
 public:
  explicit FakeTransport(IoThread& io) : Transport(io), sock_(io.context()) {}

  void read_some(asio::mutable_buffer buf, IoCallback cb) override {
    buf_ = buf;
    reader_ = std::move(cb);
    feed();
  }
  void write(const std::vector<asio::const_buffer>& bufs, IoCallback cb) override {
    const size_t n = asio::buffer_size(bufs);
    asio::error_code ec;
    if (n > 8192) {
      ec = asio::error::broken_pipe;
      ++failed;
    }
    asio::post(io().context(), [this, self = shared_from_this(), cb = std::move(cb), ec, n] {
      cb(ec, ec ? 0 : n);
      if (ec && !answer.empty()) say(answer);
    });
  }
  void close() override {
    open_ = false;
    if (reader_) asio::post(io().context(), [cb = std::exchange(reader_, {})] { cb(asio::error::operation_aborted, 0); });
  }
  void shutdown(std::function<void()> done) override {
    close();
    if (done) done();
  }
  tcp::socket& socket() override { return sock_; }
  bool is_open() override { return open_; }

  void say(const std::string& bytes) {
    in_ += bytes;
    feed();
  }

  std::string answer;  // what the server says after the failed write
  int failed = 0;

 private:
  void feed() {
    if (!reader_ || in_.empty()) return;
    const size_t n = std::min(in_.size(), buf_.size());
    std::memcpy(buf_.data(), in_.data(), n);
    in_.erase(0, n);
    asio::post(io().context(), [cb = std::exchange(reader_, {}), n] { cb({}, n); });
  }

  tcp::socket sock_;
  asio::mutable_buffer buf_;
  IoCallback reader_;
  std::string in_;
  bool open_ = true;
};

std::string frame(uint8_t type, uint8_t flags, uint32_t stream, const std::string& payload) {
  std::string f;
  for (int shift : {16, 8, 0}) f += static_cast<char>(payload.size() >> shift);
  f += static_cast<char>(type);
  f += static_cast<char>(flags);
  for (int shift : {24, 16, 8, 0}) f += static_cast<char>(stream >> shift);
  return f + payload;
}

// Gives its first chunk, and the next one never: what is left of an upload
// whose rest nobody wants.
struct OneChunk final : Upload {
  int pulls = 0;
  void pull(IoThread&, std::function<void(Payload)> consume) override {
    if (++pulls == 1) consume(Payload::from_string(std::string(32768, 'x')));
  }
  bool detach_for_retry() override { return false; }
};

struct Counting final : ConnOwner {
  int changed = 0;
  bool usable = true;
  void conn_available(ClientConn*) override {}
  void conn_closed(ClientConn*) override {}
  void alt_svc(const Origin&, const std::string&) override {}
  void conn_changed(ClientConn* c, bool) override {
    ++changed;
    usable = c->usable();
  }
};

struct Outcome {
  std::shared_ptr<ClientResponse> response;
  Error error;
  double seconds = 0;
  int failed_writes = 0;
  int changed = 0;  // what the pool was told
  bool usable = true;
};

Outcome post(IoThread& io, bool chunks, const std::string& answer) {
  auto t = std::make_shared<FakeTransport>(io);
  t->answer = answer;
  std::promise<void> done;
  Outcome out;
  std::shared_ptr<ClientConn> conn;
  auto owner = std::make_shared<Counting>();
  const auto start = Clock::now();
  io.submit([&] {
    ClientRequest req;
    req.method = "POST";
    req.origin = {.scheme = "http", .host = "localhost", .port = 80, .pin = {}, .pin_id = {}};
    req.has_body = true;
    if (chunks)
      req.upload = std::make_shared<OneChunk>();
    else
      req.body = Payload::from_string(std::string(32768, 'x'));
    req.read_timeout = 0.3;
    req.write_timeout = 5;
    conn = make_h2_client_conn(t, nullptr, req.origin, {}, owner);
    t->say(frame(4, 0, 0, ""));  // SETTINGS
    conn->submit(std::make_shared<PendingRequest>(io, std::move(req), [&](std::shared_ptr<ClientResponse> r, Error e) {
      out.response = std::move(r);
      out.error = std::move(e);
      out.seconds = std::chrono::duration<double>(Clock::now() - start).count();
      done.set_value();
    }));
  });
  const bool ended = done.get_future().wait_for(std::chrono::seconds(20)) == std::future_status::ready;
  CHECK(ended);
  if (!ended) std::_Exit(1);  // the callback refers to this frame
  std::promise<void> closed;
  io.submit([&] {
    out.failed_writes = t->failed;
    out.changed = owner->changed;
    out.usable = owner->usable;
    conn->close();
    io.submit([&] { closed.set_value(); });
  });
  closed.get_future().wait();
  return out;
}
}  // namespace

int main() {
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  // HEADERS with ":status: 200" (END_HEADERS), DATA (END_STREAM)
  const std::string answer = frame(1, 4, 1, "\x88") + frame(0, 1, 1, "read me");
  for (bool chunks : {false, true}) {
    const Outcome silent = post(io, chunks, "");
    CHECK(silent.failed_writes == 1);
    CHECK(silent.changed == 1 && !silent.usable);
    CHECK(silent.error && silent.error.detail == ErrorDetail::read_timeout);
    CHECK(silent.seconds > 0.25 && silent.seconds < 3);

    const Outcome answered = post(io, chunks, answer);
    CHECK(answered.failed_writes == 1);
    CHECK(!answered.error);
    CHECK(answered.response && answered.response->status == 200 && answered.response->body == "read me");
  }
  std::fprintf(stderr, "h2 client write error: %d failure(s)\n", g_failures);
  return g_failures ? 1 : 0;
}
