// WebSocket keepalive: a pong that arrives after the ping timer expired, but
// before its callback runs (the I/O thread was busy), and pings that wait
// behind a write the peer does not take. The write timeout of such a write.
// The end of a relay whose peer takes our close frame late. What a session
// that ended lets go of, and its use after that.
#include <future>

#include "proxy/ws_relay.hpp"
#include "test_alloc_fail.hpp"
#include "test_h2_common.hpp"
#include "websocket/websocket.hpp"

using namespace wh;
using namespace wh::test;

namespace {

// The peer of a server-side session, on the session's I/O thread.
class FakeStream final : public ByteStream {
 public:
  explicit FakeStream(IoThread& io) : io_(io) {}
  std::function<void()> on_ping;  // the next one
  int pings = 0;
  bool hold = false;       // writes complete with complete(), whatever happens to the stream
  bool no_memory = false;  // for the next write
  int closes = 0, aborts = 0;
  std::vector<std::string> writes;  // the bytes of each

  void complete(asio::error_code ec = {}) {
    CHECK_EQ(joined(held_), writes.back());  // the session kept the buffers
    held_.clear();
    std::exchange(write_, {})(ec, ec ? 0 : writes.back().size());
  }
  bool writing() const { return static_cast<bool>(write_); }
  bool reading() const { return static_cast<bool>(read_); }

  void feed(std::string_view data) {
    std::memcpy(buf_.data(), data.data(), data.size());
    std::exchange(read_, {})({}, data.size());
  }
  void forget_read() { read_ = {}; }
  void lose_read() { std::exchange(read_, {})(asio::error::connection_reset, 0); }
  void read_some(asio::mutable_buffer buf, IoCallback cb) override {
    buf_ = asio::buffer(buf);
    read_ = std::move(cb);
  }
  void write(const std::vector<asio::const_buffer>& bufs, IoCallback cb) override {
    if (std::exchange(no_memory, false)) throw std::bad_alloc();
    if (static_cast<const uint8_t*>(bufs[0].data())[0] == 0x89) {
      ++pings;
      if (on_ping) std::exchange(on_ping, {})();
    }
    writes.push_back(joined(bufs));
    if (hold) {
      CHECK(!write_);  // one at a time
      held_ = bufs;
      write_ = std::move(cb);
      return;
    }
    asio::post(io_.context(), [cb = std::move(cb), n = asio::buffer_size(bufs)] { cb({}, n); });
  }
  void abort() override {
    ++aborts;
    close();
  }
  void close() override {
    ++closes;
    if (read_) asio::post(io_.context(), [cb = std::exchange(read_, {})] { cb(asio::error::operation_aborted, 0); });
  }
  void shutdown(std::function<void()> done) override { done(); }
  bool is_open() override { return true; }
  IoThread& io() noexcept override { return io_; }

 private:
  static std::string joined(const std::vector<asio::const_buffer>& bufs) {
    std::string s;
    for (auto& b : bufs) s.append(static_cast<const char*>(b.data()), b.size());
    return s;
  }

  IoThread& io_;
  asio::mutable_buffer buf_;
  IoCallback read_, write_;
  std::vector<asio::const_buffer> held_;
};

constexpr std::string_view kPong("\x8a\x80\0\0\0\0", 6);
constexpr std::string_view kAutoPing("\x89\x02wh", 4), kAppPing(
                                                           "\x89\x03"
                                                           "app",
                                                           5);

size_t count(std::string_view data, std::string_view frame) {
  size_t n = 0;
  for (size_t at = 0; (at = data.find(frame, at)) != data.npos; at += frame.size()) ++n;
  return n;
}

// A session whose I/O loop the test runs itself, on its own thread: a timer
// fires in the first turn() after it expired, never in between.
// What callbacks refer to is declared before the session.
struct Session {
  IoThread io;  // never started
  std::shared_ptr<FakeStream> stream = std::make_shared<FakeStream>(io);
  std::shared_ptr<WebSocket> ws;

  Session(double ping_interval, double ping_timeout, uint32_t max_queue = 16, double write_timeout = 0,
          double close_timeout = 5) {
    WsOptions opts;
    opts.ping_interval = ping_interval;
    opts.ping_timeout = ping_timeout;
    opts.max_queue = max_queue;
    opts.write_timeout = write_timeout;
    opts.close_timeout = close_timeout;
    ws = WebSocket::create(stream, opts, "");
    ws->start();
    turn();
  }
  ~Session() {
    ws->abort();
    turn();
    if (stream->writing()) stream->complete(asio::error::operation_aborted);
    std::weak_ptr<WebSocket> session = ws;
    ws.reset();
    turn();
    CHECK(session.expired());
  }
  void turn(std::chrono::milliseconds pause = {}) {
    std::this_thread::sleep_for(pause);
    for (int i = 0; i < 4; ++i) io.context().poll();
  }
};

constexpr double kSoon = 0.02, kNever = 3600;
constexpr std::chrono::milliseconds kPast{50};  // kSoon is over

constexpr std::chrono::seconds kGuard{20};  // for what takes milliseconds

// Ends the session on its I/O thread and waits, while the engine runs, until
// nothing owns it any more: the engine's end drops queued callbacks, and the
// session would stay in a cycle with the read its stream still holds.
bool released(IoThread& io, std::shared_ptr<WebSocket> ws, std::shared_ptr<FakeStream> stream) {
  std::weak_ptr<WebSocket> session = ws;
  std::weak_ptr<FakeStream> peer = stream;
  asio::post(io.context(), [ws = std::move(ws), stream = std::move(stream)] {
    stream->on_ping = nullptr;
    ws->abort();
  });
  for (const auto end = Clock::now() + kGuard; !session.expired() || !peer.expired();) {
    if (Clock::now() > end) return false;
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  return true;
}

void test_pong_overtakes_the_expired_timer() {
  auto engine = Engine::create(1);
  auto& io = engine->at(0);
  auto stream = std::make_shared<FakeStream>(io);
  WsOptions opts;
  opts.ping_interval = 1.0;
  opts.ping_timeout = 0.05;
  auto ws = WebSocket::create(stream, opts, "");
  // Shared with the callbacks: they may run after a wait that gave up.
  struct Seen {
    std::promise<void> done;
    int pings = 0;
    bool closed = true;
  };
  auto seen = std::make_shared<Seen>();
  auto done = seen->done.get_future();
  stream->on_ping = [&io, seen, peer = std::weak_ptr(stream), session = std::weak_ptr(ws)] {
    asio::post(io.context(), [&io, seen, stream = peer.lock(), ws = session.lock()] {
      // Busy past the ping timeout. The loop then queues, in this order, the
      // pong, the callback of the expired timer and the check.
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
      asio::post(io.context(), [&io, seen, stream, ws] {
        stream->feed(kPong);
        asio::post(io.context(), [seen, stream, ws] {
          seen->pings = stream->pings;
          seen->closed = ws->closed();
          ws->abort();
          seen->done.set_value();
        });
      });
    });
  };
  ws->start();
  const bool finished = done.wait_for(kGuard) == std::future_status::ready;
  CHECK(finished);
  if (finished) {
    CHECK_EQ(seen->pings, 1);  // the next one is due a whole interval after the pong
    CHECK(!seen->closed);
  }
  CHECK(released(io, std::move(ws), std::move(stream)));
}

// Pongs that come while the ping still waits behind another write answer
// something else: they must not schedule one more ping each.
void test_one_ping_waits_behind_a_stalled_write() {
  int app_pings = 0;
  Session s(kSoon, kNever);
  s.stream->hold = true;
  s.ws->send(WsMessage::text, Payload::from_string("stalled"), nullptr);
  s.turn(kPast);  // the ping is due, and queued
  for (int i = 0; i < 5; ++i) {
    s.ws->send(WsMessage::ping, Payload::from_string("app"), [&](Error e) { app_pings += !e; });
    s.turn();
    s.stream->feed(kPong);
    s.turn(kPast);
  }
  CHECK_EQ(s.stream->writes.size(), 1u);
  s.stream->complete();
  s.turn();
  CHECK_EQ(s.stream->writes.size(), 2u);
  CHECK_EQ(count(s.stream->writes.back(), kAutoPing), 1u);
  CHECK_EQ(count(s.stream->writes.back(), kAppPing), 5u);  // the application's go out as they are
  CHECK_EQ(app_pings, 0);

  // Handed to the stream: the peer may answer before the write is reported complete.
  s.stream->feed(kPong);
  s.turn(kPast);  // the next one is due
  s.stream->complete();
  s.turn();
  CHECK_EQ(app_pings, 5);
  CHECK_EQ(s.stream->writes.size(), 3u);
  CHECK_EQ(count(s.stream->writes.back(), kAutoPing), 1u);
  CHECK(!s.ws->closed());
}

// The timeout runs from the moment the ping is due, also while it waits.
void test_missed_pong_closes(bool stalled) {
  WsMessage last;
  Session s(kSoon, kSoon);
  s.ws->receive([&](WsMessage m) { last = std::move(m); });
  if (stalled) {
    s.stream->hold = true;
    s.ws->send(WsMessage::text, Payload::from_string("stalled"), nullptr);
  }
  s.turn(kPast);                                              // the ping is due
  if (stalled && s.stream->reading()) s.stream->feed(kPong);  // not its answer
  s.turn(kPast);
  s.turn(kPast);
  CHECK_EQ(int(last.type), int(WsMessage::close));
  CHECK_EQ(last.close_code, 1011);
  CHECK_EQ(s.ws->failure().value_or(""), "keepalive ping timeout");
  if (!stalled) CHECK_EQ(count(s.stream->writes.front(), kAutoPing), 1u);
}

// While the application is behind, nothing is read: the pong may be waiting.
void test_backpressure_suspends_the_ping_timeout() {
  std::string got;
  Session s(kSoon, kSoon, /*max_queue=*/1);
  s.stream->feed(std::string_view("\x81\x81\0\0\0\0x", 7));  // a text message: the inbox is full
  CHECK(!s.stream->reading());
  for (int i = 0; i < 5; ++i) s.turn(kPast);
  CHECK_EQ(s.stream->pings, 1);
  CHECK(!s.ws->failure());
  s.ws->receive([&](WsMessage m) { got = m.data; });
  asio::post(s.io.context(), [&] { s.stream->feed(kPong); });  // right after the read went on
  s.io.context().poll();
  CHECK_EQ(got, "x");
  s.turn(kPast);
  CHECK_EQ(s.stream->pings, 2);  // the keepalive goes on
}

// The write timeout fails every send at once and once, although the stream
// still has the write and completes it later, well or not.
void test_write_timeout_does_not_wait_for_the_stream(asio::error_code late) {
  WsMessage last;
  std::vector<ErrorKind> failed;
  Session s(/*ping_interval=*/0, kNever, 16, /*write_timeout=*/kSoon);
  s.stream->hold = true;
  s.ws->receive([&](WsMessage m) { last = std::move(m); });
  for (int i = 0; i < 3; ++i)  // one in flight, two queued
    s.ws->send(WsMessage::text, Payload::from_string(std::string(1000, 'x')), [&](Error e) {
      failed.push_back(e.kind);
      CHECK(s.ws->closed());
    });
  s.turn();
  s.turn(kPast);
  CHECK(failed == std::vector<ErrorKind>(3, ErrorKind::closed));
  CHECK_EQ(s.ws->close_code(), 1006);
  CHECK_EQ(s.ws->failure().value_or(""), "write timeout");
  CHECK_EQ(int(last.type), int(WsMessage::close));
  CHECK_EQ(last.reason, "write timeout");
  CHECK_EQ(s.stream->aborts, 1);
  CHECK(s.stream->writing());
  s.stream->complete(late);  // checks the buffers
  s.turn();
  CHECK_EQ(failed.size(), 3u);
  CHECK_EQ(s.stream->writes.size(), 1u);
  CHECK_EQ(s.ws->failure().value_or(""), "write timeout");
}

// Any other end closes the stream: what it was given still goes out.
void test_only_the_write_timeout_aborts_the_stream() {
  Session s(/*ping_interval=*/0, kNever, 16, /*write_timeout=*/kNever);
  s.stream->hold = true;
  s.ws->send(WsMessage::text, Payload::from_string("last words"), nullptr);
  s.turn();
  s.ws->abort();
  s.turn();
  CHECK_EQ(s.stream->closes, 1);
  CHECK_EQ(s.stream->aborts, 0);
}

// Runs `first`, then the callback of the write timeout that expired for the
// write in flight. The loop collects both in one pass, in the order of their
// expiry: whatever `first` does, it can no longer cancel the second one. No
// later timer is collected, however slow the test runs.
void overtake_expired_write(Session& s, std::function<void()> first) {
  asio::steady_timer before(s.io.context(), Clock::time_point{});
  before.async_wait([&](const asio::error_code& ec) {
    CHECK(!ec);
    first();
  });
  std::this_thread::sleep_for(kPast);
  CHECK_EQ(s.io.context().poll_one(), 1u);
  CHECK_EQ(s.io.context().poll_one(), 1u);
}

// A write completes when its timeout has expired, but before the callback
// runs: the next write, started in between, has its own whole timeout.
void test_expired_write_timeout_spares_the_next_write() {
  std::vector<ErrorKind> first, second;
  Session s(/*ping_interval=*/0, kNever, 16, /*write_timeout=*/kSoon);
  s.stream->hold = true;
  s.ws->send(WsMessage::text, Payload::from_string("first"), [&](Error e) { first.push_back(e.kind); });
  s.ws->send(WsMessage::text, Payload::from_string("second"), [&](Error e) { second.push_back(e.kind); });
  CHECK_EQ(s.io.context().poll_one(), 1u);  // both sends, no timer
  CHECK_EQ(s.stream->writes.size(), 1u);
  overtake_expired_write(s, [&] {
    s.stream->complete();
    CHECK_EQ(s.stream->writes.size(), 2u);
  });
  CHECK(first == std::vector<ErrorKind>{ErrorKind::none});
  CHECK(second.empty());
  CHECK(!s.ws->closed());
  CHECK(!s.ws->failure());
  CHECK_EQ(s.stream->aborts, 0);

  s.turn(kPast);  // the second one's own timeout
  CHECK(second == std::vector<ErrorKind>{ErrorKind::closed});
  CHECK_EQ(s.ws->failure().value_or(""), "write timeout");
  CHECK_EQ(s.stream->aborts, 1);
  s.stream->complete();  // checks the buffers
  s.turn();
  CHECK_EQ(first.size(), 1u);
  CHECK_EQ(second.size(), 1u);
}

// The session ends when the timeout of the write in flight has expired, but
// before the callback runs: the stream still tells how that write ended.
void test_expired_write_timeout_spares_a_closed_session() {
  std::vector<ErrorKind> sent;
  Session s(/*ping_interval=*/0, kNever, 16, /*write_timeout=*/kSoon);
  s.stream->hold = true;
  s.ws->send(WsMessage::text, Payload::from_string("last words"), [&](Error e) { sent.push_back(e.kind); });
  CHECK_EQ(s.io.context().poll_one(), 1u);
  overtake_expired_write(s, [&] { s.stream->lose_read(); });
  CHECK(s.ws->closed());
  CHECK(sent.empty());
  CHECK_EQ(s.stream->closes, 1);
  CHECK_EQ(s.stream->aborts, 0);
  s.stream->complete();
  s.turn();
  CHECK(sent == std::vector<ErrorKind>{ErrorKind::none});
  CHECK_EQ(s.ws->failure().value_or(""), "connection lost");
}

// Several may ask for the end: the connection, and whoever passes messages on.
void test_every_end_callback_runs_once() {
  std::string ran;
  Session s(/*ping_interval=*/0, kNever);
  s.ws->add_on_close([&] { ran += 'a'; });
  s.ws->add_on_close([&] { ran += 'b'; });
  s.stream->lose_read();
  s.turn();
  CHECK_EQ(ran, "ab");
  s.ws->abort();
  s.turn();
  CHECK_EQ(ran, "ab");
}

// Whoever takes a message throws: the session goes on, the next message included.
void test_messages_after_a_callback_that_throws() {
  std::string got;
  Session s(/*ping_interval=*/0, kNever);
  s.ws->receive([](WsMessage) { throw std::bad_alloc(); });
  s.turn();
  bool thrown = false;
  try {
    s.stream->feed(std::string_view("\x81\x81\0\0\0\0x\x81\x81\0\0\0\0y", 14));
  } catch (const std::bad_alloc&) {
    thrown = true;
  }
  CHECK(thrown);
  // It reads on before anybody asks for the next message: only a read tells it that the peer is gone.
  CHECK(s.stream->reading());
  s.ws->receive([&](WsMessage m) { got = m.data; });
  s.turn();
  CHECK(s.stream->reading());
  if (s.stream->reading()) s.stream->feed(std::string_view("\x81\x81\0\0\0\0z", 7));
  CHECK_EQ(got, "y");
}

// What the application gets, in order; a close as "<close>". Taking a message needs no memory: a
// receiver that had none would lose the message by itself.
struct Got {
  std::vector<std::string> all;
  Got() { all.reserve(16); }
  void add(WsMessage&& m) { all.push_back(m.type == WsMessage::close ? std::string("<close>") : std::move(m.data)); }
};
void take_all(const std::shared_ptr<WebSocket>& ws, const std::shared_ptr<Got>& got) {
  ws->receive([ws = std::weak_ptr<WebSocket>(ws), got](WsMessage m) {
    const bool last = m.type == WsMessage::close;
    got->add(std::move(m));
    if (last) return;
    if (auto s = ws.lock()) take_all(s, got);
  });
}
std::string masked_frame(int first_byte, const std::string& payload) {
  std::string f;
  f.push_back(static_cast<char>(first_byte));
  f.push_back(static_cast<char>(0x80 | payload.size()));
  f.append(4, '\0');
  return f + payload;
}

// A step of a read has no memory, each allocation in turn: the session ends, or the application
// gets every message whole. It never goes on with a stream that has a hole in it, whether the
// bytes of a read, a frame or a fragment of a message were lost. `fragments`: the message comes in
// three of them and the second one's read fails; otherwise a first message's read fails and a
// second one follows.
void test_no_message_has_a_hole(bool fragments) {
  const std::string a(40, 'A'), b(40, 'B'), c(40, 'C');  // more than a string keeps without an allocation
  const std::string first = fragments ? a + b + c : a;
  int failed = 0, ended = 0;
  for (size_t nth = 1; nth < 20; ++nth) {
    auto got = std::make_shared<Got>();
    Session s(/*ping_interval=*/0, kNever);
    take_all(s.ws, got);
    s.turn();
    if (fragments) {
      s.stream->feed(masked_frame(0x01, a));
      s.turn();
    }
    const std::string failing = fragments ? masked_frame(0x00, b) : masked_frame(0x81, a);
    const std::string next = fragments ? masked_frame(0x80, c) : masked_frame(0x81, b);
    t_fail_in = nth;
    try {
      s.stream->feed(failing);
    } catch (const std::bad_alloc&) {
    }
    const bool hit = std::exchange(t_fail_in, 0) == 0;
    s.turn();
    const bool ended_at_once = s.ws->closed();
    if (s.stream->reading()) s.stream->feed(next);
    s.turn();
    while (auto m = s.ws->take()) got->add(std::move(*m));  // what waits, if the step that failed used the receiver up
    const bool whole =
        !got->all.empty() && got->all[0] == first && (fragments || (got->all.size() >= 2 && got->all[1] == b));
    if (!hit) {
      CHECK(whole);
      break;
    }
    ++failed;
    ended += ended_at_once;
    CHECK(ended_at_once || whole);
    for (auto& m : got->all) CHECK(m == first || m == b || m == "<close>");  // nothing with a hole
  }
  CHECK(failed >= 2);
  CHECK(ended >= 1);
}

// A receiver that throws when it is told of the end keeps nobody else from hearing of it: the
// connection's place in the server's books is given back by one of these callbacks.
void test_the_end_is_told_when_the_receiver_throws(bool lost) {
  std::string ran;
  Session s(/*ping_interval=*/0, kNever);
  s.ws->add_on_close([&] { ran += 'a'; });
  s.ws->add_on_close([&] { ran += 'b'; });
  s.ws->receive([](WsMessage) { throw std::bad_alloc(); });
  s.turn();
  bool thrown = false;
  try {
    if (lost) {
      s.stream->lose_read();
      s.turn();
    } else {
      s.ws->abort();
      s.turn();
    }
  } catch (const std::bad_alloc&) {
    thrown = true;
  }
  CHECK_EQ(thrown, lost);  // out of the read; a task of the loop that throws is the loop's affair
  s.turn();
  CHECK(s.ws->closed());
  CHECK_EQ(ran, "ab");
}

// The session ends while a message waits to be written, and the callback of that send throws, as
// one does that has no memory to pass the result on: the stream is closed and whoever waits for
// the end hears of it all the same.
void test_the_end_is_told_when_a_send_callback_throws(bool lost) {
  std::string ran;
  Session s(/*ping_interval=*/0, kNever);
  s.stream->hold = true;
  s.ws->add_on_close([&] { ran += 'a'; });
  s.ws->send(WsMessage::text, Payload::from_string(std::string("first")), nullptr);  // in flight, held
  s.ws->send(WsMessage::text, Payload::from_string(std::string("second")), [&](Error) {
    ran += '2';
    throw std::bad_alloc();
  });
  s.ws->send(WsMessage::text, Payload::from_string(std::string("third")), [&](Error) { ran += '3'; });
  s.turn();
  const int closes = s.stream->closes;
  bool thrown = false;
  try {
    if (lost)
      s.stream->lose_read();
    else
      s.ws->abort();
    s.turn();
  } catch (const std::bad_alloc&) {
    thrown = true;
  }
  CHECK_EQ(thrown, lost);  // as with a receiver that throws
  s.turn();
  CHECK(s.ws->closed());
  CHECK(s.stream->closes - closes >= 1);
  CHECK_EQ(ran, "23a");
}

// Three messages and one that isn't waited for go out in one write, and the callback of the first
// throws: the others hear that theirs was written, and its bytes no longer count. An exception of the
// application's leaves the session open, and what was queued meanwhile is written. Without memory the
// session ends: no other write is begun only to be dropped.
template <class E>
void test_a_send_callback_that_throws_keeps_nothing_from_the_others(bool ends) {
  std::string ran, later = "not told";
  Session s(/*ping_interval=*/0, kNever);
  auto keepalive = std::make_shared<int>();
  std::weak_ptr<int> held = keepalive;
  s.ws->set_keepalive(std::move(keepalive));
  s.stream->hold = true;
  auto told = [&](char c) { return [&ran, c](Error e) { ran += e ? '!' : c; }; };
  s.ws->send(WsMessage::text, Payload::from_string("0"), told('0'));  // in flight: the next ones go together
  s.ws->send(WsMessage::text, Payload::from_string("1"), [&](Error) {
    ran += '1';
    throw E();
  });
  s.ws->send(WsMessage::text, Payload::from_string("2"), told('2'));
  auto p = Payload::from_string(std::string(WebSocket::kMaxUnsent / 2, 'x'));
  CHECK(s.ws->try_send(WsMessage::binary, p));
  s.ws->send(WsMessage::text, Payload::from_string("3"), told('3'));
  s.turn();
  s.stream->complete({});
  s.turn();
  CHECK(s.stream->writing());
  s.ws->send(WsMessage::text, Payload::from_string("later"), [&](Error e) { later = e.message; });
  s.turn();
  const size_t writes = s.stream->writes.size();
  bool thrown = false;
  try {
    s.stream->complete({});
  } catch (const E&) {
    thrown = true;
  }
  CHECK_EQ(ran, "0123");
  CHECK_EQ(thrown, !ends);  // without memory the session has nobody to throw to
  CHECK_EQ(s.ws->closed(), ends);
  CHECK_EQ(s.stream->writing(), !ends);
  CHECK_EQ(s.stream->writes.size(), writes + (ends ? 0 : 1));
  if (s.stream->writing()) {
    CHECK_EQ(s.stream->writes.back(), std::string("\x81\x05later", 7));
    s.stream->complete({});
  }
  s.turn();
  CHECK_EQ(later, ends ? "websocket closed" : "");
  CHECK(s.ws->has_room(WebSocket::kMaxAlone));  // nothing counts as waiting any more
  CHECK_EQ(held.expired(), ends);
}

// There is no memory to begin a write: the session ends, every sender hears it once, and the session keeps
// nothing for a write that never was. Also if that is the write after one whose callback threw.
void test_a_write_that_cannot_begin(bool after_a_throw) {
  std::string told;
  Session s(/*ping_interval=*/0, kNever);
  auto keepalive = std::make_shared<int>();
  std::weak_ptr<int> held = keepalive;
  s.ws->set_keepalive(std::move(keepalive));
  auto on = [&](char c) { return [&told, c](Error e) { told += e ? c : '!'; }; };
  if (after_a_throw) {
    s.stream->hold = true;
    s.ws->send(WsMessage::text, Payload::from_string("0"), [](Error) { throw std::runtime_error("its own"); });
    s.turn();
    s.ws->send(WsMessage::text, Payload::from_string("1"), on('1'));
    s.ws->send(WsMessage::text, Payload::from_string("2"), on('2'));
    s.turn();
    s.stream->no_memory = true;
    s.stream->complete({});
  } else {
    s.stream->no_memory = true;
    s.ws->send(WsMessage::text, Payload::from_string("1"), on('1'));
    s.ws->send(WsMessage::text, Payload::from_string("2"), on('2'));
  }
  s.turn();
  CHECK_EQ(told, "12");
  CHECK(s.ws->closed());
  CHECK(!s.stream->writing());
  CHECK(held.expired());
}

// The peer breaks the protocol and there is no memory for the close frame: the session ends at once and keeps
// nothing. It doesn't wait, without a timeout, for the peer to go.
void test_no_memory_to_refuse_a_frame(std::string_view frame, uint16_t code) {
  auto refuse = [&](bool no_write, int nth) {  // returns whether there was no memory
    WsMessage last;
    int told = 0, ends = 0;
    Session s(/*ping_interval=*/0, kNever);
    s.ws->add_on_close([&] { ++ends; });
    auto keepalive = std::make_shared<int>();
    std::weak_ptr<int> held = keepalive;
    s.ws->set_keepalive(std::move(keepalive));
    s.ws->receive([&](WsMessage m) {
      last = std::move(m);
      ++told;
    });
    s.turn();
    s.stream->no_memory = no_write;
    t_fail_in = nth;
    try {
      s.stream->feed(frame);
    } catch (const std::bad_alloc&) {  // the stream's: it drops the read
    }
    const bool hit = std::exchange(t_fail_in, 0) == 0 && nth > 0;
    if (no_write || hit) {
      CHECK(s.ws->closed());
      CHECK(!s.stream->writing());
    }
    s.turn();
    CHECK(s.ws->closed());  // with memory, after the close frame was written
    CHECK_EQ(told, 1);
    CHECK_EQ(int(last.type), int(WsMessage::close));
    if (no_write || !hit) CHECK_EQ(last.close_code, code);
    CHECK_EQ(ends, 1);
    CHECK(held.expired());
    return hit;
  };
  CHECK(!refuse(false, 0));
  refuse(true, 0);
  int nth = 1;
  while (nth < 100 && refuse(false, nth)) ++nth;
  CHECK(nth > 1 && nth < 100);
}

// The write fails or takes too long: every sender hears why, once, also if a callback throws.
void test_every_sender_hears_of_a_failed_write(bool timeout) {
  std::vector<std::string> ran;
  Session s(/*ping_interval=*/0, kNever, 16, /*write_timeout=*/timeout ? kSoon : 0);
  s.stream->hold = true;
  auto told = [&](std::string_view name, bool throws) {
    return [&ran, name = std::string(name), throws](Error e) {
      ran.push_back(name + ": " + e.message);
      if (throws) throw std::runtime_error("the application's");
    };
  };
  s.ws->send(WsMessage::text, Payload::from_string("0"), nullptr);
  s.ws->send(WsMessage::text, Payload::from_string("1"), told("1", true));
  auto p = Payload::from_string("x");
  CHECK(s.ws->try_send(WsMessage::text, p));
  s.ws->send(WsMessage::text, Payload::from_string("2"), told("2", false));
  s.turn();
  s.stream->complete({});
  s.turn();
  s.ws->send(WsMessage::text, Payload::from_string("3"), told("3", true));  // still queued
  s.ws->send(WsMessage::text, Payload::from_string("4"), told("4", false));
  s.turn();
  bool thrown = false;
  for (int i = 0; i < 40 && !thrown; ++i) {
    try {
      if (timeout)
        s.turn(std::chrono::milliseconds(15));
      else
        s.stream->complete(asio::error::connection_reset);
    } catch (const std::runtime_error&) {
      thrown = true;
    }
  }
  CHECK(thrown);
  CHECK(s.ws->closed());
  CHECK_EQ(ran.size(), size_t{4});
  CHECK(ran == (std::vector<std::string>{"3: websocket closed", "4: websocket closed", "1: websocket write failed",
                                         "2: websocket write failed"}));
  CHECK(s.ws->has_room(WebSocket::kMaxAlone));
}

// The receiver throws on the close message of a keep-alive timeout, which comes from a timer and
// not with a frame. The session is closing, its close frame waits for the peer, and it still
// reads: a fragment whose read then has no memory is not taken for the receiver's exception, and
// no message with a hole in it is handed out.
void test_an_old_exception_of_the_receiver_excuses_nothing() {
  const std::string a(40, 'A'), b(40, 'B'), c(40, 'C');
  int failed = 0;
  for (size_t nth = 1; nth < 20; ++nth) {
    auto got = std::make_shared<Got>();
    Session s(kSoon, kSoon);
    s.stream->hold = true;
    s.ws->receive([](WsMessage) { throw std::runtime_error("the receiver's own"); });
    bool receiver_threw = false;
    for (int i = 0; i < 40 && !receiver_threw; ++i) {
      try {
        s.turn(std::chrono::milliseconds(15));
      } catch (const std::runtime_error&) {
        receiver_threw = true;
      }
    }
    CHECK(receiver_threw);
    CHECK(s.stream->reading());
    CHECK(!s.ws->closed());
    if (!receiver_threw || !s.stream->reading()) break;
    const std::string fa = masked_frame(0x01, a), fb = masked_frame(0x00, b), fc = masked_frame(0x80, c);
    s.stream->feed(fa);
    s.turn();
    t_fail_in = nth;
    try {
      s.stream->feed(fb);
    } catch (const std::bad_alloc&) {
    }
    const bool hit = std::exchange(t_fail_in, 0) == 0;
    s.turn();
    if (!hit) break;
    ++failed;
    if (s.stream->reading()) {
      try {
        s.stream->feed(fc);
      } catch (const std::exception&) {
      }
    }
    s.turn();
    while (auto m = s.ws->take()) got->add(std::move(*m));
    for (auto& m : got->all) CHECK(m == a + b + c || m == "<close>");
  }
  CHECK(failed >= 1);
}

// A session that keeps its engine alive lets go of it when it has ended, also when the receiver
// threw at the news of the end.
void test_a_receiver_that_throws_at_the_end_keeps_no_engine() {
  auto engine = Engine::create(1);
  std::weak_ptr<Engine> alive = engine;
  auto stream = std::make_shared<FakeStream>(engine->at(0));
  WsOptions opts;
  opts.ping_interval = 0;
  auto ws = WebSocket::create(stream, opts, "");
  ws->set_keepalive(engine);
  ws->start();
  auto on_loop = [&](std::function<void()> f) {
    std::promise<void> done;
    asio::post(engine->at(0).context(), [&] {
      f();
      done.set_value();
    });
    done.get_future().wait();
  };
  for (int i = 0; i < 3; ++i) on_loop([] {});
  bool thrown = false;
  ws->receive([](WsMessage) { throw std::runtime_error("the receiver's own"); });
  on_loop([&] {
    try {
      stream->lose_read();
    } catch (const std::runtime_error&) {
      thrown = true;
    }
  });
  for (int i = 0; i < 5; ++i) on_loop([] {});
  CHECK(thrown);
  CHECK(ws->closed());
  stream.reset();
  engine.reset();
  for (const auto end = Clock::now() + std::chrono::seconds(3); !alive.expired() && Clock::now() < end;)
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  CHECK(alive.expired());
}

// The I/O loop applies a new cap to the whole message, including a fragment it already read.
void test_change_limit_between_fragments() {
  Session s(0, kNever);
  s.ws->set_max_message_size(8);
  s.turn();
  s.stream->feed(std::string_view("\x01\x82\0\0\0\0ab", 8));
  s.ws->set_max_message_size(2);
  s.turn();
  s.stream->feed(std::string_view("\x80\x81\0\0\0\0c", 7));
  s.turn();
  CHECK_EQ(s.ws->close_code(), 1009);
}

// Two sessions joined: `a` a server's, `b` a client's.
struct Relayed {
  int done = 0;
  Session a;
  std::shared_ptr<FakeStream> peer = std::make_shared<FakeStream>(a.io);  // of b
  std::shared_ptr<WebSocket> b;

  explicit Relayed(double close_timeout) : a(/*ping_interval=*/0, kNever, 16, 0, close_timeout) {
    WsOptions opts;
    opts.is_client = true;
    opts.ping_interval = opts.write_timeout = 0;
    opts.close_timeout = close_timeout;
    b = WebSocket::create(peer, opts, "");
    b->start();
    relay_websockets(a.ws, b, [this] { ++done; });
    a.turn();
  }
  ~Relayed() {
    a.ws->abort();
    b->abort();
    a.turn();
    if (peer->writing()) peer->complete(asio::error::operation_aborted);
    std::weak_ptr<WebSocket> session = b;
    b.reset();
    a.turn();
    if (!a.stream->writing()) CHECK(session.expired());
  }
};

constexpr std::string_view kBye("\x88\x02\x0f\xa1", 4), kMaskedBye("\x88\x82\0\0\0\0\x0f\xa1", 8);  // 4001
constexpr std::string_view kText("\x81\x01x", 3), kMaskedText("\x81\x81\0\0\0\0x", 7);

// One side closes while a message to it is still being written. The other one
// has answered long before our answer goes out: the relay waits for it.
void test_a_relay_ends_after_the_answer_was_written(bool server_side, bool taken) {
  Relayed r(taken ? kNever : 2 * kSoon);
  auto& closing = server_side ? r.a.stream : r.peer;
  auto& other = server_side ? r.peer : r.a.stream;
  closing->hold = true;
  other->feed(server_side ? kText : kMaskedText);
  r.a.turn();
  CHECK_EQ(closing->writes.size(), 1u);
  closing->feed(server_side ? kMaskedBye : kBye);
  r.a.turn();
  CHECK_EQ(other->writes.size(), 1u);  // told at once
  other->feed(server_side ? kBye : kMaskedBye);
  r.a.turn();
  CHECK_EQ(r.done, 0);
  if (taken) {
    closing->complete();
    r.a.turn();
    CHECK_EQ(closing->writes.size(), 2u);
    CHECK_EQ(int(static_cast<uint8_t>(closing->writes.back()[0])), 0x88);
    CHECK_EQ(r.done, 0);
    closing->complete();
    r.a.turn();
  } else {  // within the close timeout
    r.a.turn(kPast);
  }
  CHECK_EQ(r.done, 1);
  CHECK_EQ(r.a.ws->close_code(), 4001);
  CHECK_EQ(r.b->close_code(), 4001);
}

// The messages `from` up to `to` (one character each) of a client.
std::string burst(int from, int to) {
  std::string s;
  for (int i = from; i < to; ++i) (s += kMaskedText.substr(0, 6)) += static_cast<char>('0' + i);
  return s;
}

// `peer` was sent the messages of burst(0, n) and then a close frame with `code`.
void check_burst_and_close(const FakeStream& peer, int n, int code = 4001) {
  std::string got;
  for (auto& w : peer.writes) got += w;
  size_t at = 0;
  for (int i = 0; i < n; ++i, at += 7) {  // masked: 2 bytes, the key, the payload
    CHECK(at + 7 <= got.size());
    if (at + 7 > got.size()) return;
    CHECK_EQ(int(static_cast<uint8_t>(got[at])), 0x81);
    CHECK_EQ(int(static_cast<char>(got[at + 6] ^ got[at + 2])), '0' + i);
  }
  CHECK_EQ(got.size(), at + 8);
  if (got.size() != at + 8) return;
  CHECK_EQ(int(static_cast<uint8_t>(got[at])), 0x88);
  CHECK_EQ((static_cast<uint8_t>(got[at + 6] ^ got[at + 2]) << 8) + static_cast<uint8_t>(got[at + 7] ^ got[at + 3]),
           code);
}

// One side sends more than the other takes, then closes and lets go of its I/O
// thread. What it left follows in order, one write at a time.
void test_a_relay_of_a_backlog_after_the_end(bool lets_go) {
  Relayed r(kNever);
  if (lets_go) r.a.ws->set_keepalive(std::make_shared<int>());
  r.peer->hold = true;
  auto turns = [&] {  // no call is inline on a loop that the test runs: each message takes a turn
    for (int i = 0; i < 50; ++i) r.a.turn();
  };
  r.a.stream->feed(burst(0, 32));  // the relay pauses
  turns();
  CHECK(r.a.stream->reading());
  r.a.stream->feed(burst(32, 40) + std::string(kMaskedBye));
  turns();
  CHECK(r.a.ws->closed());
  std::weak_ptr<FakeStream> stream = r.a.stream;
  CHECK_EQ(stream.use_count(), lets_go ? 1 : 2);
  for (int i = 0; i < 10 && r.peer->writing(); ++i) {
    r.peer->complete();
    turns();
  }
  check_burst_and_close(*r.peer, 40);
}

// A server's session `a` joined to a client's `b`, each with an I/O thread. Writes to b's peer wait for take().
struct TwoThreads {
  std::shared_ptr<Engine> engine = Engine::create(2);
  std::shared_ptr<FakeStream> stream = std::make_shared<FakeStream>(engine->at(0));
  std::shared_ptr<FakeStream> peer = std::make_shared<FakeStream>(engine->at(1));
  std::shared_ptr<WebSocket> a, b;
  std::weak_ptr<int> held;  // by a, until it lets go of its thread
  std::atomic<int> done{0};

  explicit TwoThreads(double close_timeout = kNever) {
    WsOptions opts;
    opts.ping_interval = opts.write_timeout = 0;
    opts.close_timeout = close_timeout;
    a = WebSocket::create(stream, opts, "");
    opts.is_client = true;
    b = WebSocket::create(peer, opts, "");
    auto keepalive = std::make_shared<int>();
    held = keepalive;
    a->set_keepalive(std::move(keepalive));
    peer->hold = true;
    a->start();
    b->start();
    relay_websockets(a, b, [this] { ++done; });
    settle();
  }
  ~TwoThreads() {
    b->abort();
    settle();
    take();
    CHECK_EQ(done.load(), 1);
  }
  void on_loop(int thread, std::function<void()> f) {
    std::promise<void> ran;
    asio::post(engine->at(thread).context(), [&] {
      f();
      ran.set_value();
    });
    ran.get_future().wait();
  }
  void settle() {
    for (int i = 0; i < 20; ++i) on_loop(i % 2, [] {});
  }
  void feed(std::string data) {
    on_loop(0, [&] { stream->feed(data); });
  }
  void take() {
    on_loop(1, [&] {
      if (peer->writing()) peer->complete();
    });
    settle();
  }
  void wait_for_release() {
    for (const auto end = Clock::now() + kGuard; !held.expired() && Clock::now() < end;)
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    CHECK(held.expired());
  }
};

// The first I/O thread is gone while messages from it still wait for the second
// one. What that one then sends itself comes after them.
void test_a_relay_between_two_threads_keeps_the_order() {
  TwoThreads r;
  r.feed(burst(0, 1));
  r.settle();
  std::promise<void> go;
  asio::post(r.engine->at(1).context(), [&] {  // busy meanwhile, then its write is over
    go.get_future().wait();
    CHECK(r.peer->writing());
    r.peer->complete();
  });
  r.feed(burst(1, 32));  // the relay pauses
  r.feed(burst(32, 40) + std::string(kMaskedBye));
  r.wait_for_release();
  go.set_value();
  r.settle();
  for (int i = 0; i < 20; ++i) r.take();
  r.on_loop(1, [&] { check_burst_and_close(*r.peer, 40); });
}

// Our side stops while messages from it still wait, with the relay paused or not. The other
// peer gets them and is told, before the connection to it is cut. It has the close timeout for that.
// `behind`: its I/O thread has not seen them yet, and its write is over just then.
void test_a_relay_that_stops_says_so_first(int messages, bool behind, bool taken = true) {
  TwoThreads r(taken ? kNever : 2 * kSoon);
  r.feed(burst(0, 1));
  r.settle();
  std::promise<void> go;
  if (behind)
    asio::post(r.engine->at(1).context(), [&] {
      go.get_future().wait();
      r.peer->complete();
    });
  if (messages > 1) r.feed(burst(1, messages));
  if (!behind) r.settle();
  r.a->interrupt_receive();
  r.a->abort();
  r.wait_for_release();
  if (!taken) {
    std::this_thread::sleep_for(kPast);
    r.settle();
    CHECK(r.b->closed());
    return;
  }
  if (behind) go.set_value();
  r.settle();
  CHECK(!r.b->closed());
  for (int i = 0; i < 20 && !r.b->closed(); ++i) r.take();
  r.on_loop(1, [&] { check_burst_and_close(*r.peer, messages, 1001); });
  CHECK(r.b->closed());
}

// What follows a close frame is ignored: a second one, or bytes that are no frame.
void test_nothing_counts_after_a_close_frame() {
  Session s(0, kNever);
  s.stream->hold = true;
  s.ws->send(WsMessage::text, Payload::from_string("stalled"), nullptr);
  s.turn();
  s.stream->feed(std::string(kMaskedBye) + std::string("\x88\x82\0\0\0\0\x03\xe8\xff\xff", 10));
  s.turn();
  CHECK_EQ(s.ws->close_code(), 4001);
  CHECK(!s.ws->closed());  // our answer waits
  CHECK(s.stream->reading());
  if (s.stream->reading()) s.stream->feed(kMaskedBye);
  s.stream->complete();
  s.turn();
  CHECK_EQ(s.stream->writes.size(), 2u);
  if (s.stream->writing()) s.stream->complete();
  s.turn();
  CHECK(s.ws->closed());
  CHECK_EQ(s.ws->close_code(), 4001);
  CHECK(!s.ws->failure());
}

// The application keeps a session: when it has ended, the engine goes, and
// with it the stream. But not before what the stream still has to report.
void test_an_ended_session_releases_its_engine() {
  auto engine = Engine::create(1);
  std::weak_ptr<Engine> alive = engine;
  auto stream = std::make_shared<FakeStream>(engine->at(0));
  std::weak_ptr<FakeStream> peer = stream;
  stream->hold = true;
  WsOptions opts;
  opts.ping_interval = 0;
  auto ws = WebSocket::create(stream, opts, "");
  ws->set_keepalive(engine);
  ws->start();
  auto on_loop = [&](std::function<void()> f) {
    std::promise<void> done;
    asio::post(engine->at(0).context(), [&] {
      f();
      done.set_value();
    });
    done.get_future().wait();
  };
  ws->send(WsMessage::text, Payload::from_string("x"), nullptr);
  on_loop([&] { stream->feed(kMaskedText); });
  on_loop([&] { stream->feed(kMaskedText); });
  ws->abort();
  for (int i = 0; i < 5; ++i) on_loop([] {});
  CHECK(ws->closed());
  CHECK_EQ(peer.use_count(), 2);  // the write is not over: the session still needs all of it
  on_loop([&] { stream->complete(asio::error::operation_aborted); });
  for (int i = 0; i < 5; ++i) on_loop([] {});
  CHECK_EQ(peer.use_count(), 1);
  stream.reset();

  // Calls while the engine goes, from several threads: each gets its answer.
  constexpr int kThreads = 4, kCalls = 2000;
  std::atomic<int> refused{0}, messages{0}, ends{0};
  std::vector<std::thread> threads;
  for (int t = 0; t < kThreads; ++t)
    threads.emplace_back([&] {
      for (int i = 0; i < kCalls; ++i) {
        ws->send(WsMessage::text, Payload::from_string("x"), [&](Error e) { refused += bool(e); });
        ws->receive([&](WsMessage m) { ++(m.type == WsMessage::text ? messages : ends); });
      }
    });
  engine.reset();
  for (auto& t : threads) t.join();
  for (const auto end = Clock::now() + kGuard; !alive.expired() && Clock::now() < end;)
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  CHECK(alive.expired());
  CHECK_EQ(refused.load(), kThreads * kCalls);
  CHECK_EQ(messages.load(), 2);
  CHECK_EQ(messages.load() + ends.load(), kThreads * kCalls);

  // As before: a message put back comes first, then the end again.
  std::vector<int> got;
  auto take = [&] { ws->receive([&](WsMessage m) { got.push_back(m.type); }); };
  WsMessage back;
  back.type = WsMessage::binary;
  ws->unreceive(std::move(back));
  take();
  take();
  bool closed_ok = false;
  ws->close(1000, "", [&](Error e) { closed_ok = !e; });
  CHECK(closed_ok);
  ws->interrupt_receive();
  take();
  CHECK((got == std::vector<int>{WsMessage::binary, WsMessage::close, WsMessage::closing}));
  // A relay of it is over at once.
  int done = 0;
  relay_websockets(ws, ws, [&] { ++done; });
  CHECK_EQ(done, 1);
}

// Sessions end while other threads use them: no call is lost between the I/O
// thread and the time after it.
void test_calls_race_with_the_release() {
  for (int round = 0; round < 200; ++round) {
    auto engine = Engine::create(1);
    WsOptions opts;
    opts.ping_interval = 0;
    auto ws = WebSocket::create(std::make_shared<FakeStream>(engine->at(0)), opts, "");
    ws->set_keepalive(std::move(engine));
    ws->start();
    constexpr int kThreads = 3, kCalls = 50;
    std::atomic<int> answered{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t)
      threads.emplace_back([&, t] {
        for (int i = 0; i < kCalls; ++i) {
          if (t == 0 && i == kCalls / 2) ws->abort();
          ws->send(WsMessage::text, Payload::from_string("x"), [&](Error) { ++answered; });
        }
      });
    for (auto& t : threads) t.join();
    for (const auto end = Clock::now() + kGuard; answered < kThreads * kCalls && Clock::now() < end;)
      std::this_thread::sleep_for(std::chrono::microseconds(50));
    CHECK_EQ(answered.load(), kThreads * kCalls);
  }
  CHECK(Engine::wait_deferred_deletes(kGuard));
}

// A message over 64 KiB is queued if nothing waits, and then nothing else until it is written.
void test_one_large_message_is_queued_alone() {
  Session s(/*ping_interval=*/0, kNever);
  s.stream->hold = true;
  auto queue = [&](size_t size) {
    auto p = Payload::from_string(std::string(size, 'x'));
    const bool queued = s.ws->try_send(WsMessage::binary, p);
    if (!queued) CHECK_EQ(p.size, size);  // still the caller's
    return queued;
  };
  auto write_all = [&] {
    s.turn();
    while (s.stream->writing()) {
      s.stream->complete();
      s.turn();
    }
  };
  for (int round = 0; round < 3; ++round) {  // the count returns to zero
    CHECK(!queue(WebSocket::kMaxAlone + 1));
    CHECK(s.ws->has_room(WebSocket::kMaxAlone));
    CHECK(queue(WebSocket::kMaxAlone));
    CHECK(!s.ws->has_room(0));
    CHECK(!queue(WebSocket::kMaxAlone));
    CHECK(!queue(1));
    write_all();
    // Behind a small one only what makes 64 KiB with it.
    CHECK(queue(1));
    CHECK(!queue(WebSocket::kMaxUnsent));
    CHECK(queue(1000));
    write_all();
  }
  CHECK(queue(WebSocket::kMaxAlone));
  s.ws->abort();
  s.turn();
  CHECK(!queue(1));
}

// What is queued behind abort(), close() or end() would be dropped without a word: send() says so.
void test_nothing_is_queued_behind_the_end() {
  const std::vector<std::function<void(WebSocket&)>> ends = {
      [](WebSocket& ws) { ws.abort(); },
      [](WebSocket& ws) { ws.close(1000, "", nullptr); },
      [](WebSocket& ws) { ws.end(1001, ""); },
  };
  for (const auto& end : ends) {
    Session s(/*ping_interval=*/0, kNever);
    end(*s.ws);  // the I/O thread hasn't got to it yet
    auto p = Payload::from_string("x");
    CHECK(!s.ws->try_send(WsMessage::text, p));
    CHECK_EQ(p.size, size_t{1});
    bool failed = false;
    s.ws->send(WsMessage::text, std::move(p), [&](Error e) { failed = static_cast<bool>(e); });
    s.turn();
    CHECK(failed);
  }
  Session s(/*ping_interval=*/0, kNever);
  bool refused = false;
  s.ws->close(1, "", [&](Error e) { refused = static_cast<bool>(e); });  // no valid code: the session goes on
  auto p = Payload::from_string("x");
  CHECK(s.ws->try_send(WsMessage::text, p));
  s.turn();
  CHECK(refused);
}

// Of several threads that find nothing waiting, one queues its large message.
void test_one_of_several_senders_queues_a_large_message() {
  for (int round = 0; round < 200; ++round) {
    Session s(/*ping_interval=*/0, kNever);
    s.stream->hold = true;
    std::atomic<int> queued{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t)
      threads.emplace_back([&] {
        auto p = Payload::from_string(std::string(WebSocket::kMaxUnsent + 1, 'x'));
        queued += s.ws->try_send(WsMessage::binary, p);
      });
    for (auto& t : threads) t.join();
    CHECK_EQ(queued.load(), 1);
  }
}

// A sender that doesn't wait may queue 64 KiB, and more once that is written.
void test_a_bounded_amount_waits_to_be_written() {
  Session s(/*ping_interval=*/0, kNever);
  s.stream->hold = true;
  auto fill = [&] {
    int n = 0;
    for (;; ++n) {
      auto p = Payload::from_string(std::string(1000, 'x'));
      if (s.ws->try_send(WsMessage::text, p)) continue;
      CHECK_EQ(p.size, size_t{1000});  // still the caller's
      break;
    }
    s.turn();
    return n;
  };
  const int all = fill();
  CHECK(all > 50 && all < 66);
  CHECK_EQ(fill(), 0);
  auto big = Payload::from_string(std::string(WebSocket::kMaxAlone + 1, 'x'));
  CHECK(!s.ws->try_send(WsMessage::text, big));
  for (int opcode : {int(WsMessage::ping), int(WsMessage::pong)}) {  // these are always waited for
    Session other(/*ping_interval=*/0, kNever);
    auto p = Payload::from_string("x");
    CHECK(!other.ws->try_send(opcode, p));
  }
  int answered = 0;
  while (s.stream->writing()) {
    s.stream->complete();
    s.turn();
  }
  CHECK_EQ(fill(), all);  // it counts back to zero
  while (s.stream->writing()) {
    s.stream->complete();
    s.turn();
  }
  // A message that is waited for counts as well.
  s.ws->send(WsMessage::text, std::move(big), [&](Error e) { answered += !e; });
  s.turn();
  CHECK_EQ(fill(), 0);
  s.stream->complete();
  s.turn();
  CHECK_EQ(answered, 1);
  CHECK_EQ(fill(), all);
  while (s.stream->writing()) {
    s.stream->complete();
    s.turn();
  }
  // What can't be queued for want of memory doesn't count.
  int thrown = 0;
  for (int i = 0; i < 100; ++i) {
    auto p = Payload::from_string(std::string(1000, 'x'));
    t_fail_in = 1;
    try {
      if (i % 2)
        s.ws->try_send(WsMessage::text, p);
      else
        s.ws->send(WsMessage::text, std::move(p), [](Error) {});
    } catch (const std::bad_alloc&) {
      ++thrown;
    }
    t_fail_in = 0;
  }
  CHECK_EQ(thrown, 100);
  CHECK_EQ(fill(), all);
  s.ws->abort();
  s.turn();
  CHECK_EQ(fill(), 0);  // ended: send() tells why
}

// A sender that knows of a lost connection can't queue another message: it would never be told that
// this one is lost as well.
void test_nothing_is_queued_after_a_failed_write() {
  bool queued = true, told = false;
  Session s(/*ping_interval=*/0, kNever);
  s.stream->hold = true;
  s.ws->send(WsMessage::binary, Payload::from_string("x"), [&](Error e) {
    told = static_cast<bool>(e);
    auto next = Payload::from_string("next");
    queued = s.ws->try_send(WsMessage::binary, next);
  });
  s.turn();
  s.stream->complete(asio::error::connection_reset);
  s.turn();
  CHECK(told);
  CHECK(!queued);
  CHECK_EQ(s.ws->close_code(), 1006);
}

// The same for a receiver that a failed read tells of the end. It is told once.
void test_nothing_is_queued_after_a_failed_read() {
  bool queued = true;
  int told = 0;
  Session s(/*ping_interval=*/0, kNever);
  s.ws->receive([&](WsMessage m) {
    ++told;
    CHECK(m.type == WsMessage::close);
    CHECK_EQ(m.close_code, 1006);
    CHECK_EQ(m.reason, "connection lost");
    auto next = Payload::from_string("next");
    queued = s.ws->try_send(WsMessage::binary, next);
  });
  s.turn();
  s.stream->lose_read();
  s.turn();
  CHECK_EQ(told, 1);
  CHECK(!queued);
  CHECK_EQ(s.stream->writes.size(), 0u);
}

// Each thread's calls keep their order while the session lets go.
void test_calls_keep_their_order_during_the_release() {
  for (int round = 0; round < 1000; ++round) {
    auto engine = Engine::create(1);
    WsOptions opts;
    opts.ping_interval = 0;
    opts.max_queue = 1 << 20;
    auto ws = WebSocket::create(std::make_shared<FakeStream>(engine->at(0)), opts, "");
    ws->set_keepalive(std::move(engine));
    ws->start();
    constexpr int kCalls = 300;
    std::vector<std::string> got(kCalls);
    std::atomic<int> answered{0};
    ws->abort();
    for (int i = 0; i < kCalls; ++i) {
      WsMessage m;
      m.type = WsMessage::binary;
      m.data = std::to_string(i);
      ws->unreceive(std::move(m));
      ws->receive([&, i](WsMessage r) {
        got[i] = std::move(r.data);
        ++answered;
      });
    }
    for (const auto end = Clock::now() + kGuard; answered < kCalls && Clock::now() < end;)
      std::this_thread::sleep_for(std::chrono::microseconds(50));
    CHECK_EQ(answered.load(), kCalls);
    int wrong = 0;
    for (int i = 0; i < kCalls; ++i) wrong += got[i] != std::to_string(i);
    CHECK_EQ(wrong, 0);
  }
  CHECK(Engine::wait_deferred_deletes(kGuard));
}

// Runs the loop of `io` until the session has let go of the stream: what is left of the release waits in the loop.
void run_until_released(IoThread& io, const std::weak_ptr<FakeStream>& stream) {
  for (int i = 0; i < 50 && !stream.expired(); ++i) io.context().poll_one();
  CHECK(stream.expired());
}

// The loop is stopped in the middle of the release: calls are answered all the same.
void test_a_stop_during_the_release() {
  IoThread io;  // never started
  auto keepalive = std::make_shared<int>();
  std::weak_ptr<int> held = keepalive;
  WsOptions opts;
  opts.ping_interval = 0;
  auto stream = std::make_shared<FakeStream>(io);
  std::weak_ptr<FakeStream> peer = stream;
  auto ws = WebSocket::create(std::move(stream), opts, "");
  ws->set_keepalive(std::move(keepalive));
  ws->start();
  ws->abort();
  run_until_released(io, peer);
  int answers = 0;
  ws->receive([&](WsMessage) { ++answers; });
  CHECK_EQ(answers, 0);
  CHECK(!held.expired());
  io.stop();  // drops what waits in it
  CHECK_EQ(answers, 1);
  CHECK(held.expired());
  ws->receive([&](WsMessage) { ++answers; });
  CHECK_EQ(answers, 2);
}

// No memory in the middle of the release: calls are answered, whether it went on or not.
void test_no_memory_during_the_release() {
  for (size_t nth = 1; nth <= 6; ++nth) {
    IoThread io;  // never started
    auto step = [&] {
      try {
        return io.context().poll_one() > 0;
      } catch (const std::bad_alloc&) {  // as on an I/O thread
        return true;
      }
    };
    auto keepalive = std::make_shared<int>();
    std::weak_ptr<int> held = keepalive;
    WsOptions opts;
    opts.ping_interval = 0;
    auto stream = std::make_shared<FakeStream>(io);
    auto ws = WebSocket::create(stream, opts, "");
    ws->set_keepalive(std::move(keepalive));
    ws->start();
    ws->abort();
    while (stream->closes == 0) step();
    t_fail_in = nth;  // of what is left: the end of the read, and the release
    while (step()) {
    }
    t_fail_in = 0;
    io.context().restart();
    int answers = 0;
    ws->receive([&](WsMessage) { ++answers; });
    ws->send(WsMessage::text, Payload::from_string("x"), [&](Error) { ++answers; });
    while (step()) {
    }
    CHECK_EQ(answers, 2);
  }
}

// The stream reports a write, and its callback sends more: still one write at a time.
void test_a_callback_that_sends_starts_one_write() {
  auto engine = Engine::create(1);
  auto stream = std::make_shared<FakeStream>(engine->at(0));
  stream->hold = true;  // checks it
  WsOptions opts;
  opts.ping_interval = 0;
  auto ws = WebSocket::create(stream, opts, "");
  ws->start();
  auto on_loop = [&](std::function<void()> f) {
    std::promise<void> done;
    asio::post(engine->at(0).context(), [&] {
      f();
      done.set_value();
    });
    done.get_future().wait();
  };
  auto text = [](const char* s) { return Payload::from_string(s); };
  ws->send(WsMessage::text, text("a"), [&](Error) {
    ws->send(WsMessage::text, text("b"), nullptr);
    ws->send(WsMessage::text, text("c"), nullptr);
  });
  on_loop([] {});
  for (int i = 0; i < 3; ++i) on_loop([&] { stream->complete(); });
  on_loop([&] {
    CHECK((stream->writes == std::vector<std::string>{"\x81\x01"
                                                      "a",
                                                      "\x81\x01"
                                                      "b",
                                                      "\x81\x01"
                                                      "c"}));
    CHECK(!stream->writing());
  });
  ws->abort();
  on_loop([] {});
}

// The callback of a message that send() refuses at once runs inside of it. If it throws, so does send(), and the
// message counts as sent off once, not twice: the count would be far beyond the bound for ever.
void test_a_refused_message_counts_once_if_its_callback_throws() {
  auto engine = Engine::create(1);
  WsOptions opts;
  opts.ping_interval = 0;
  auto ws = WebSocket::create(std::make_shared<FakeStream>(engine->at(0)), opts, "");
  bool threw = false, accepted = false;
  std::promise<void> ran;
  engine->at(0).submit([&] {
    ws->start();
    try {
      ws->send(3, Payload::from_string("refused"), [](Error) { throw std::bad_alloc(); });
    } catch (const std::bad_alloc&) {
      threw = true;
    }
    auto p = Payload::from_string("y");
    accepted = ws->try_send(WsMessage::text, p);
    ws->abort();
    ran.set_value();
  });
  ran.get_future().wait();
  CHECK(threw);
  CHECK(accepted);
  engine->stop();
}

}  // namespace

int main() {
  test_change_limit_between_fragments();
  for (bool lets_go : {false, true}) test_a_relay_of_a_backlog_after_the_end(lets_go);
  test_a_relay_between_two_threads_keeps_the_order();
  for (int messages : {1, 5, 32})
    for (bool behind : {false, true}) test_a_relay_that_stops_says_so_first(messages, behind);
  test_a_relay_that_stops_says_so_first(1, false, /*taken=*/false);
  test_one_large_message_is_queued_alone();
  test_one_of_several_senders_queues_a_large_message();
  test_nothing_is_queued_behind_the_end();
  test_a_bounded_amount_waits_to_be_written();
  test_a_refused_message_counts_once_if_its_callback_throws();
  test_nothing_is_queued_after_a_failed_write();
  test_nothing_is_queued_after_a_failed_read();
  test_calls_keep_their_order_during_the_release();
  test_a_stop_during_the_release();
  test_a_callback_that_sends_starts_one_write();
  test_no_memory_during_the_release();
  test_nothing_counts_after_a_close_frame();
  test_an_ended_session_releases_its_engine();
  test_calls_race_with_the_release();
  for (bool server_side : {false, true})
    for (bool taken : {false, true}) test_a_relay_ends_after_the_answer_was_written(server_side, taken);
  test_pong_overtakes_the_expired_timer();
  test_one_ping_waits_behind_a_stalled_write();
  test_missed_pong_closes(/*stalled=*/false);
  test_missed_pong_closes(/*stalled=*/true);
  test_backpressure_suspends_the_ping_timeout();
  test_write_timeout_does_not_wait_for_the_stream({});
  test_write_timeout_does_not_wait_for_the_stream(asio::error::operation_aborted);
  test_only_the_write_timeout_aborts_the_stream();
  test_expired_write_timeout_spares_the_next_write();
  test_expired_write_timeout_spares_a_closed_session();
  test_every_end_callback_runs_once();
  test_messages_after_a_callback_that_throws();
  test_no_message_has_a_hole(/*fragments=*/false);
  test_no_message_has_a_hole(/*fragments=*/true);
  test_the_end_is_told_when_the_receiver_throws(/*lost=*/true);
  test_the_end_is_told_when_the_receiver_throws(/*lost=*/false);
  test_the_end_is_told_when_a_send_callback_throws(/*lost=*/true);
  test_the_end_is_told_when_a_send_callback_throws(/*lost=*/false);
  test_a_send_callback_that_throws_keeps_nothing_from_the_others<std::bad_function_call>(/*ends=*/false);
  test_a_send_callback_that_throws_keeps_nothing_from_the_others<std::bad_alloc>(/*ends=*/true);
  for (bool after_a_throw : {false, true}) test_a_write_that_cannot_begin(after_a_throw);
  using namespace std::string_view_literals;
  for (auto frame : {"\x83\x80\0\0\0\0"sv, "\x8b\x80\0\0\0\0"sv,  // unknown opcodes
                     "\xa1\x80\0\0\0\0"sv, "\x81\x00"sv,          // a reserved bit, not masked
                     "\x09\x80\0\0\0\0"sv,                        // a ping in fragments
                     "\x81\xfe\0\x01"sv,                          // lengths that are longer than they need to be
                     "\x81\xff\0\0\0\0\0\0\0\x01"sv, "\x80\x80\0\0\0\0"sv})  // a continuation of nothing: a whole frame
    test_no_memory_to_refuse_a_frame(frame, 1002);
  test_no_memory_to_refuse_a_frame("\x81\xff\0\0\0\x01\0\0\0\0"sv, 1009);  // 4 GiB
  for (bool timeout : {false, true}) test_every_sender_hears_of_a_failed_write(timeout);
  test_an_old_exception_of_the_receiver_excuses_nothing();
  test_a_receiver_that_throws_at_the_end_keeps_no_engine();
  return finish_tests("test_ws_keepalive");
}
