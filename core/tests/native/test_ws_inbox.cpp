// Messages taken from a session's inbox without the I/O thread, while that
// thread fills it, pauses on a full one and goes on.
#include "test_alloc_fail.hpp"
#include "test_h2_common.hpp"
#include "websocket/websocket.hpp"

#include <future>

using namespace wh;
using namespace wh::test;

namespace {

// The peer of a server-side session: each read gets the next bytes of `data_`, at most `step_`.
class Source final : public ByteStream {
 public:
  Source(IoThread& io, std::string data, size_t step) : io_(io), data_(std::move(data)), step_(step) {}
  int reads = 0;

  void feed(std::string_view more) {  // on the I/O thread
    data_ = more;
    at_ = 0;
    if (read_) read_some(buf_, std::exchange(read_, {}));
  }

  void read_some(asio::mutable_buffer buf, IoCallback cb) override {
    ++reads;
    buf_ = buf;
    const size_t n = std::min({step_, buf.size(), data_.size() - at_});
    if (!n) {
      read_ = std::move(cb);  // nothing more, but still open
      return;
    }
    std::memcpy(buf.data(), data_.data() + at_, n);
    at_ += n;
    asio::post(io_.context(), [cb = std::move(cb), n] { cb({}, n); });
  }
  void write(const std::vector<asio::const_buffer>& bufs, IoCallback cb) override {
    asio::post(io_.context(), [cb = std::move(cb), n = asio::buffer_size(bufs)] { cb({}, n); });
  }
  void close() override {
    if (read_) asio::post(io_.context(), [cb = std::exchange(read_, {})] { cb(asio::error::operation_aborted, 0); });
  }
  void shutdown(std::function<void()> done) override { done(); }
  bool is_open() override { return true; }
  IoThread& io() noexcept override { return io_; }

 private:
  IoThread& io_;
  std::string data_;
  const size_t step_;
  size_t at_ = 0;
  asio::mutable_buffer buf_;
  IoCallback read_;
};

std::string frame(std::string_view text) {
  std::string f("\x81");
  f.push_back(static_cast<char>(0x80 | text.size()));
  f.append(4, '\0');
  return f.append(text);
}

std::string numbers(int n) {
  std::string all;
  for (int i = 0; i < n; ++i) all += frame(std::to_string(i));
  return all;
}

WsOptions options(uint32_t max_queue, uint64_t max_bytes = 0) {
  WsOptions opts;
  opts.ping_interval = 0;
  opts.max_queue = max_queue;
  opts.max_queue_bytes = max_bytes;
  return opts;
}

// A session whose I/O loop the test runs itself.
struct Session {
  IoThread io;  // never started
  std::shared_ptr<Source> stream;
  std::shared_ptr<WebSocket> ws;

  Session(std::string data, size_t step, WsOptions opts)
      : stream(std::make_shared<Source>(io, std::move(data), step)), ws(WebSocket::create(stream, opts, "")) {
    ws->start();
    turn();
  }
  ~Session() {
    ws->abort();
    turn();
  }
  void turn() {
    while (io.context().poll()) {  // what a handler posts may wait for the next poll()
    }
  }
  std::string next() {
    auto m = ws->take();
    return m ? m->data : "none";
  }
};

void test_reading_goes_on_at_half() {
  const std::string one = frame("0");
  Session s(numbers(9), one.size(), options(/*max_queue=*/4));  // a frame with each read
  CHECK_EQ(s.stream->reads, 4);
  CHECK_EQ(s.next(), "0");
  s.turn();
  CHECK_EQ(s.stream->reads, 4);
  CHECK_EQ(s.next(), "1");       // half of it is free
  CHECK_EQ(s.stream->reads, 4);  // by the I/O thread, not here
  s.turn();
  CHECK_EQ(s.stream->reads, 6);  // and never more than four wait
  for (int i = 2; i < 6; ++i) CHECK_EQ(s.next(), std::to_string(i));
  CHECK_EQ(s.next(), "none");
}

void test_the_bytes_count_as_well() {
  const std::string big(100, 'x');
  Session s(frame(big) + frame(big) + frame(big), 106, options(16, /*max_bytes=*/150));
  CHECK_EQ(s.stream->reads, 2);
  CHECK_EQ(s.next(), big);
  s.turn();
  CHECK_EQ(s.stream->reads, 2);  // 100 of 150 bytes still wait
  CHECK_EQ(s.next(), big);
  s.turn();
  CHECK_EQ(s.stream->reads, 4);
  CHECK_EQ(s.next(), big);
}

void test_a_queue_of_one() {
  Session s(numbers(3), 1024, options(1));
  for (int i = 0; i < 3; ++i) {
    CHECK_EQ(s.next(), std::to_string(i));
    CHECK_EQ(s.next(), "none");
    s.turn();
  }
}

void test_what_is_put_back_comes_next() {
  Session s(numbers(3), 1024, options(16));
  auto first = s.ws->take();
  CHECK(first.has_value());
  s.ws->unreceive(std::move(*first));
  CHECK_EQ(s.next(), "none");  // the I/O thread hasn't put it back: not "1"
  s.turn();
  for (int i = 0; i < 3; ++i) CHECK_EQ(s.next(), std::to_string(i));
}

// A receive() whose caller has given up puts its message back: until then, take() must not give
// that caller the one after it.
void test_a_receive_that_gave_up_comes_first() {
  Session s(numbers(3), 1024, options(16));
  bool overtaken = false;
  s.ws->receive([&](WsMessage m) {
    overtaken = s.ws->take().has_value();
    s.ws->unreceive(std::move(m));
  });
  s.turn();
  CHECK(!overtaken);
  for (int i = 0; i < 3; ++i) CHECK_EQ(s.next(), std::to_string(i));
}

// take() can't ask the I/O thread to go on for want of memory: the message isn't lost, and the
// next call asks again.
void test_a_take_without_memory() {
  const std::string one = frame("0");
  Session s(numbers(9), one.size(), options(/*max_queue=*/4));
  CHECK_EQ(s.next(), "0");
  const size_t failed = t_failed;
  t_fail_in = 1;
  auto m = s.ws->take();
  t_fail_in = 0;
  CHECK_EQ(t_failed, failed + 1);
  CHECK(m && m->data == "1");
  s.turn();
  CHECK_EQ(s.stream->reads, 4);
  CHECK_EQ(s.next(), "2");
  s.turn();
  CHECK_EQ(s.stream->reads, 7);
  for (int i = 3; i < 7; ++i) CHECK_EQ(s.next(), std::to_string(i));
}

void test_a_message_that_cannot_be_put_back() {
  Session s(numbers(3), 1024, options(16));
  auto first = s.ws->take();
  bool thrown = false;
  t_fail_in = 1;
  try {
    s.ws->unreceive(std::move(*first));
  } catch (const std::bad_alloc&) {
    thrown = true;
  }
  t_fail_in = 0;
  CHECK(thrown);
  CHECK_EQ(s.next(), "1");
}

// The same on the I/O thread, where a receive() that gave up puts its message back at once. Each
// allocation of it fails once, also that of the queue, which it makes only now and then.
void test_a_message_that_cannot_be_put_back_at_once() {
  constexpr int kMessages = 40;
  int lost = 0;
  for (int before = 0; before < 20; ++before)
    for (size_t nth = 1; nth <= 4; ++nth) {
      auto engine = Engine::create(1);
      auto& io = engine->at(0);
      auto stream = std::make_shared<Source>(io, "", 64 * 1024);
      auto ws = WebSocket::create(stream, options(kMessages * 2), "");
      ws->start();
      std::promise<bool> put_back;
      std::vector<std::string> got;
      io.submit([&] {
        stream->feed(numbers(kMessages));
        asio::post(io.context(), [&] {  // after what the read has posted
          for (int i = 0; i < before; ++i) got.push_back(ws->take().value().data);
          ws->receive([&](WsMessage m) {
            const size_t failed = t_failed;
            t_fail_in = nth;
            try {
              ws->unreceive(std::move(m));
            } catch (const std::bad_alloc&) {
            }
            t_fail_in = 0;
            put_back.set_value(t_failed == failed);
          });
        });
      });
      const bool kept = put_back.get_future().get();
      lost += !kept;
      std::promise<void> ready;
      std::promise<void> go;
      io.submit([&] {
        ready.set_value();
        go.get_future().wait();
      });
      ready.get_future().wait();
      // take() goes on with the next one, and not while a message is on its way back.
      auto next = ws->take();
      CHECK(next && next->data == std::to_string(before + !kept));
      if (next) ws->unreceive(std::move(*next));
      CHECK(!ws->take());
      go.set_value();
      std::promise<void> done;
      io.submit([&] { done.set_value(); });
      done.get_future().wait();
      for (int i = before + !kept; i < kMessages; ++i) {
        auto m = ws->take();
        CHECK(m && m->data == std::to_string(i));
      }
      ws->abort();
      std::weak_ptr<WebSocket> session = ws;
      ws.reset();
      stream.reset();
      for (int i = 0; i < 10'000 && !session.expired(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(1));
      CHECK(session.expired());
    }
#if defined(__GLIBCXX__)  // its deque makes room at the front only when a message comes back
  CHECK(lost > 0);
#endif
}

// The same if the message goes to a receive() that waits, and its callback throws.
void test_a_message_that_goes_to_a_callback_that_throws() {
  auto engine = Engine::create(1);
  auto& io = engine->at(0);
  auto stream = std::make_shared<Source>(io, "", 64 * 1024);
  auto ws = WebSocket::create(stream, options(16), "");
  ws->start();
  std::promise<void> done;
  io.submit([&] {
    ws->receive([](WsMessage) { throw std::runtime_error("callback"); });
    WsMessage m;
    m.type = WsMessage::text;
    m.data = "back";
    try {
      ws->unreceive(std::move(m));
    } catch (const std::runtime_error&) {
    }
    stream->feed(numbers(1));
    asio::post(io.context(), [&] { done.set_value(); });  // after what the read has posted
  });
  done.get_future().wait();
  auto next = ws->take();
  CHECK(next && next->data == "0");  // none is on its way back
  ws->abort();
  std::weak_ptr<WebSocket> session = ws;
  ws.reset();
  stream.reset();
  for (int i = 0; i < 10'000 && !session.expired(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(1));
  CHECK(session.expired());
}

void test_a_local_close_takes_the_rest() {
  Session s(numbers(3), 1024, options(16));
  CHECK_EQ(s.next(), "0");
  s.ws->interrupt_receive();
  s.turn();
  CHECK_EQ(s.next(), "none");  // for the drain
  std::string got;
  s.ws->receive([&](WsMessage m) { got = m.data; }, /*drain=*/true);
  s.turn();
  CHECK_EQ(got, "1");
}

void test_messages_outlast_the_session() {
  Session s(numbers(3) + std::string("\x88\x80\0\0\0\0", 6), 1024, options(16));
  s.turn();
  CHECK(s.ws->closed());
  for (int i = 0; i < 3; ++i) CHECK_EQ(s.next(), std::to_string(i));
  auto last = s.ws->take();
  CHECK(last && last->type == WsMessage::close && last->close_code == 1005);
  CHECK_EQ(s.next(), "none");
}

// The reader makes room at any moment: also between the parser's stop at a full inbox and the next
// read. A burst comes with one read and nothing after it, so nothing else brings up what is left.
void test_no_message_is_left_behind(uint32_t max_queue) {
  constexpr int kBursts = 20'000, kMessages = 6;
  auto engine = Engine::create(1);
  auto& io = engine->at(0);
  auto stream = std::make_shared<Source>(io, "", 64 * 1024);
  auto ws = WebSocket::create(stream, options(max_queue), "");
  ws->start();
  const std::string burst = numbers(kMessages);
  int wrong = 0;
  for (int i = 0; i < kBursts && !wrong; ++i) {
    io.submit([stream, &burst] { stream->feed(burst); });
    const auto end = Clock::now() + std::chrono::seconds(20);
    for (int n = 0; n < kMessages && !wrong;) {
      if (auto m = ws->take())
        wrong += m->data != std::to_string(n++);
      else if (Clock::now() > end)
        ++wrong;
    }
  }
  CHECK_EQ(wrong, 0);
  ws->abort();
  std::weak_ptr<WebSocket> session = ws;
  ws.reset();
  stream.reset();
  for (int i = 0; i < 10'000 && !session.expired(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(1));
  CHECK(session.expired());
}

}  // namespace

int main() {
  test_reading_goes_on_at_half();
  test_the_bytes_count_as_well();
  test_a_queue_of_one();
  test_what_is_put_back_comes_next();
  test_a_receive_that_gave_up_comes_first();
  test_a_take_without_memory();
  test_a_message_that_cannot_be_put_back();
  test_a_message_that_cannot_be_put_back_at_once();
  test_a_message_that_goes_to_a_callback_that_throws();
  test_a_local_close_takes_the_rest();
  test_messages_outlast_the_session();
  for (uint32_t max_queue : {1u, 2u, 3u, 5u}) test_no_message_is_left_behind(max_queue);
  return finish_tests("test_ws_inbox");
}
