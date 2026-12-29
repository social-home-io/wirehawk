// TlsTransport against a peer that the test drives by hand: what the records
// look like, the engine's own output between the application's, and the ends
// of a connection.
#include <asio/ssl/error.hpp>

#if defined(__linux__)
#include <sys/sendfile.h>
#endif
#include <unistd.h>

#include <cstdlib>
#include <thread>

#include "net/kernel_tls.hpp"
#include "test_alloc_fail.hpp"
#include "test_h2_common.hpp"

using namespace wh;
using namespace wh::test;

namespace {

const TempCert& cert() {
  static const TempCert c;
  return c;
}

std::string pattern(size_t n) {
  std::string s(n, '\0');
  for (size_t i = 0; i < n; ++i) s[i] = static_cast<char>((i * 31 + i / 251) & 0xff);
  return s;
}

// Shared with the callback, which may still wait when a check has failed.
struct Result {
  struct State {
    int calls = 0;
    asio::error_code ec;
    size_t n = 0;
    std::vector<char> buf = std::vector<char>(65536);
  };
  std::shared_ptr<State> state = std::make_shared<State>();
  int& calls = state->calls;
  asio::error_code& ec = state->ec;
  size_t& n = state->n;
  IoCallback cb() {
    return [s = state](const asio::error_code& e, size_t got) {
      ++s->calls;
      s->ec = e;
      s->n = got;
    };
  }
  // A read into the buffer that lives as long.
  void read(TlsTransport& t, size_t most = 1000) { t.read_some(asio::buffer(state->buf.data(), most), cb()); }
  std::string got() const { return std::string(state->buf.data(), state->n); }
};

struct Pair {
  asio::io_context peer_ctx;
  std::unique_ptr<IoThread> io = std::make_unique<IoThread>();  // never started: turn() runs it
  tcp::socket peer{peer_ctx};
  std::shared_ptr<TlsTransport> t;
  std::shared_ptr<TlsContext> ours, theirs;
  SSL* ssl = nullptr;
  BIO *in = nullptr, *out = nullptr;
  std::string raw;              // from the socket, not a whole record yet
  std::vector<size_t> records;  // of application data (TLS 1.3: and what looks like it)
  std::string plain;            // what the peer read
  bool reading = true;          // the peer takes what arrives
  bool peer_eof = false;
  Result shaken;
  // The loop's work without memory: its `fail_in`-th allocation from here on fails, and not the
  // test's own. `escaped`: a handler let the exception out, to the loop.
  size_t fail_in = 0;
  bool failed = false, escaped = false;
  size_t loop_allocations = 0;  // made by the loop's work so far

  explicit Pair(bool server = true, int version = TLS1_3_VERSION, const char* suite = nullptr, bool written = true) {
    tcp::acceptor acceptor(peer_ctx, tcp::endpoint(asio::ip::address_v4::loopback(), 0));
    acceptor.set_option(asio::socket_base::receive_buffer_size(64 * 1024));
    tcp::socket s(io->context());
    s.connect(acceptor.local_endpoint());
    acceptor.accept(peer);
    peer.non_blocking(true);
    s.set_option(tcp::no_delay(true));
    ours = context(server, version);
    theirs = context(!server, version);
    t = std::make_shared<TlsTransport>(*io, std::move(s), ours);
    ssl = SSL_new(theirs->native());
    if (suite)
      CHECK_EQ(version == TLS1_3_VERSION ? SSL_set_ciphersuites(ssl, suite) : SSL_set_strict_cipher_list(ssl, suite),
               1);
    in = BIO_new(BIO_s_mem());
    out = BIO_new(BIO_s_mem());
    BIO_set_mem_eof_return(in, -1);
    SSL_set_bio(ssl, in, out);
    if (server)
      SSL_set_connect_state(ssl);
    else
      SSL_set_accept_state(ssl);
    t->handshake(server ? asio::ssl::stream_base::server : asio::ssl::stream_base::client,
                 [this](const asio::error_code& ec) { shaken.cb()(ec, 0); });
    CHECK_EQ(shaken.calls, 0);  // never from inside the call
    CHECK(wait([&] { return shaken.calls == 1 && SSL_do_handshake(ssl) == 1; }));
    CHECK(!shaken.ec);
    if (!written) return;
    Result first;  // takes the session tickets of a TLS 1.3 server along
    t->write({asio::buffer("first", 5)}, first.cb());
    CHECK(wait([&] { return first.calls && plain == "first"; }));
    plain.clear();
    records.clear();
  }
  ~Pair() {
    if (t) t->close();
    turn();
    SSL_free(ssl);
  }
  static std::shared_ptr<TlsContext> context(bool server, int version) {
    TlsOptions o;
    o.server = server;
    o.verify = o.check_hostname = o.use_system_store = false;
    o.min_version = o.max_version = version;
    if (server) {
      o.cert_file = cert().cert;
      o.key_file = cert().key;
    }
    Error err;
    auto c = TlsContext::create(o, err);
    CHECK(!err);
    return c;
  }
  // The peer's output to the socket.
  void flush() {
    char* p = nullptr;
    const long n = BIO_get_mem_data(out, &p);
    if (n <= 0) return;
    asio::error_code ec;
    peer.non_blocking(false);
    asio::write(peer, asio::buffer(p, static_cast<size_t>(n)), ec);
    peer.non_blocking(true);
    (void)BIO_reset(out);
  }
  void turn() {
    t_fail_in = fail_in;
    const size_t before = t_allocations;
    try {
      io->context().poll();
    } catch (const std::bad_alloc&) {
      escaped = true;
    }
    loop_allocations += t_allocations - before;
    if (fail_in && !(fail_in = std::exchange(t_fail_in, 0))) failed = true;
    io->context().restart();
    if (reading) {
      char buf[32768];
      asio::error_code ec;
      for (;;) {
        const size_t n = peer.read_some(asio::buffer(buf), ec);
        if (ec == asio::error::eof) peer_eof = true;
        if (ec) break;
        raw.append(buf, n);
      }
      while (raw.size() >= 5) {
        const size_t len = 5 + (static_cast<uint8_t>(raw[3]) << 8 | static_cast<uint8_t>(raw[4]));
        if (raw.size() < len) break;
        if (raw[0] == SSL3_RT_APPLICATION_DATA) records.push_back(len);
        BIO_write(in, raw.data(), static_cast<int>(len));
        raw.erase(0, len);
      }
      if (!SSL_is_init_finished(ssl)) {
        SSL_do_handshake(ssl);
      } else {
        for (int n; (n = SSL_read(ssl, buf, sizeof(buf))) > 0;) plain.append(buf, static_cast<size_t>(n));
      }
      ERR_clear_error();
    }
    flush();
  }
  template <class Pred>
  bool wait(Pred pred, int ms = 10000) {
    const auto end = Clock::now() + std::chrono::milliseconds(ms);
    while (!pred()) {
      if (Clock::now() > end) return false;
      turn();
    }
    return true;
  }
  void settle(int ms = 60) {
    wait([] { return false; }, ms);
  }
  void send(std::string_view data) {
    CHECK_EQ(SSL_write(ssl, data.data(), static_cast<int>(data.size())), static_cast<int>(data.size()));
  }
};

// Buffers are joined: only the last record of a write is not full, wherever its parts begin and end.
void test_records_are_full(bool server, int version) {
  Pair c(server, version);
  const std::string body = pattern(1 << 20), head(9, 'h');
  std::vector<asio::const_buffer> bufs{asio::buffer(head, 0)};
  std::string want;
  for (size_t at = 0; at < body.size(); at += 16384) {  // HTTP/2 frames
    bufs.push_back(asio::buffer(head));
    bufs.push_back(asio::buffer(body.data() + at, 16384));
    bufs.push_back(asio::buffer(body.data() + at, 0));
    want.append(head).append(body, at, 16384);
  }
  Result w;
  int steps = 0;
  c.t->set_write_progress([&] { ++steps; });
  c.t->write(bufs, w.cb());
  CHECK_EQ(w.calls, 0);
  CHECK(c.wait([&] { return w.calls && c.plain.size() >= want.size(); }));
  CHECK(!w.ec);
  CHECK_EQ(w.n, want.size());
  CHECK(c.plain == want);
  CHECK_EQ(c.t->written(), want.size());
  CHECK_EQ(c.records.size(), (want.size() + 16383) / 16384);
  CHECK(steps > 0);

  // Small ones and none at all.
  c.plain.clear();
  c.records.clear();
  Result small, none;
  c.t->write({asio::buffer(head), asio::buffer(body.data(), 100)}, small.cb());
  CHECK(c.wait([&] { return small.calls && c.plain.size() >= 109; }));
  CHECK(c.plain == head + body.substr(0, 100));
  CHECK_EQ(c.records.size(), 1u);
  c.t->write({asio::buffer(head, 0)}, none.cb());
  CHECK_EQ(none.calls, 0);
  CHECK(c.wait([&] { return none.calls == 1; }));
  CHECK(!none.ec);
  CHECK_EQ(none.n, 0u);
}

// One read gives what several records brought, and never more than fits.
void test_reads_join_records() {
  Pair c;
  const std::string data = pattern(300000);
  std::string got;
  for (size_t at = 0; at < 4000; at += 1000) c.send(std::string_view(data).substr(at, 1000));
  c.flush();
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  Result r;
  r.read(*c.t, 65536);
  CHECK_EQ(r.calls, 0);
  CHECK(c.wait([&] { return r.calls == 1; }));
  CHECK_EQ(r.n, 4000u);
  c.send(data);
  size_t left = data.size();
  while (left) {
    Result part;
    part.read(*c.t, 777);
    if (!c.wait([&] { return part.calls == 1; }) || part.ec || part.n > 777) break;
    got += part.got();
    left -= part.n;
  }
  CHECK(got == data);
}

// The peer asks for new keys while a write waits for the socket.
void test_key_updates_during_a_blocked_write() {
  Pair c;
  const std::string data = pattern(24 << 20);
  Result w, r;
  c.reading = false;
  c.t->write({asio::buffer(data)}, w.cb());
  r.read(*c.t);
  c.settle();
  CHECK_EQ(w.calls, 0);
  for (int i = 0; i < 5; ++i) {
    CHECK_EQ(SSL_key_update(c.ssl, SSL_KEY_UPDATE_REQUESTED), 1);
    c.send("x");
    CHECK(c.wait([&] { return r.calls == i + 1; }));
    CHECK(!r.ec);
    CHECK_EQ(r.n, 1u);
    r.read(*c.t);
  }
  CHECK_EQ(w.calls, 0);
  c.reading = true;
  CHECK(c.wait([&] { return w.calls && c.plain.size() >= data.size(); }));
  CHECK(!w.ec);
  CHECK(c.plain == data);
  // Without one the engine keeps the answer for the next write: a record before its own.
  const int reads = r.calls;
  CHECK_EQ(SSL_key_update(c.ssl, SSL_KEY_UPDATE_REQUESTED), 1);
  c.send("x");
  CHECK(c.wait([&] { return r.calls == reads + 1; }));
  c.settle(20);
  c.plain.clear();
  c.records.clear();
  Result again;
  c.t->write({asio::buffer(data, 50)}, again.cb());
  CHECK(c.wait([&] { return c.plain.size() == 50; }));
  CHECK(c.plain == data.substr(0, 50));
  CHECK_EQ(c.records.size(), 2u);
}

// Progress counts what the socket takes, also of the records on their way.
void test_progress_while_the_peer_is_slow() {
  Pair c;
  const std::string data = pattern(24 << 20);
  uint64_t steps = 0, last = 0;
  bool ordered = true;
  c.t->set_write_progress([&] {
    ++steps;
    ordered = ordered && c.t->written() >= last;
    last = c.t->written();
  });
  Result w;
  c.reading = false;
  c.t->write({asio::buffer(data)}, w.cb());
  c.settle();
  const uint64_t before = c.t->written(), seen = steps;
  CHECK(before > 0);
  CHECK(before < data.size());
  c.reading = true;
  CHECK(c.wait([&] { return w.calls == 1; }));
  CHECK(steps > seen);
  CHECK(ordered);
  CHECK_EQ(c.t->written(), data.size());
}

void test_the_ends_of_the_input(bool notify) {
  Pair c;
  Result r, end, again;
  c.send("last");
  if (notify) SSL_shutdown(c.ssl);
  c.flush();
  asio::error_code ec;
  c.peer.shutdown(tcp::socket::shutdown_send, ec);
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  r.read(*c.t);
  CHECK(c.wait([&] { return r.calls == 1; }));
  CHECK(!r.ec);
  CHECK_EQ(r.n, 4u);
  const asio::error_code want =
      notify ? asio::error_code(asio::error::eof) : asio::error_code(asio::ssl::error::stream_truncated);
  end.read(*c.t);
  CHECK(c.wait([&] { return end.calls == 1; }));
  CHECK(end.ec == want);
  again.read(*c.t);
  CHECK(c.wait([&] { return again.calls == 1; }));
  CHECK(again.ec == want);
  // The other direction still works.
  Result w;
  c.t->write({asio::buffer("answer", 6)}, w.cb());
  CHECK(c.wait([&] { return c.plain == "answer"; }));
}

void test_garbage_is_an_error_and_told() {
  Pair c;
  Result r;
  r.read(*c.t);
  asio::write(c.peer, asio::buffer(std::string("\x17\x03\x03\x00\x20", 5) + std::string(32, 'x')));
  c.reading = false;
  CHECK(c.wait([&] { return r.calls == 1; }));
  CHECK(r.ec.category() == asio::error::get_ssl_category());
  // The alert left before the caller could close.
  asio::error_code ec;
  CHECK(c.wait([&] { return c.peer.available(ec) > 0; }));
}

// The receive buffer grows with a peer that sends much, and a connection that waits doesn't keep it.
void test_the_receive_buffer_follows_the_peer() {
  Pair c;
  const std::string data = pattern(1 << 20);
  std::thread sender([&] {
    std::string sealed;
    for (size_t at = 0; at < data.size(); at += 16384) SSL_write(c.ssl, data.data() + at, 16384);
    char* p = nullptr;
    const long n = BIO_get_mem_data(c.out, &p);
    sealed.assign(p, static_cast<size_t>(n));
    (void)BIO_reset(c.out);
    c.peer.non_blocking(false);
    asio::write(c.peer, asio::buffer(sealed));
    c.peer.non_blocking(true);
  });
  std::string got;
  size_t largest = 0;
  const auto end = Clock::now() + std::chrono::seconds(10);
  while (got.size() < data.size() && Clock::now() < end) {  // not turn(): the peer is the thread's
    Result r;
    r.read(*c.t, 65536);
    while (!r.calls && Clock::now() < end) {
      std::this_thread::sleep_for(std::chrono::milliseconds(2));  // more arrives than one record
      c.io->context().poll();
      c.io->context().restart();
    }
    if (r.ec) break;
    got += r.got();
    largest = std::max(largest, r.n);
  }
  sender.join();
  CHECK(got == data);
  CHECK(largest > 2 * 16384);
  Result r;  // waits: with the small buffer again
  r.read(*c.t, 65536);
  c.settle(20);
  CHECK_EQ(r.calls, 0);
  for (int i = 0; i < 3; ++i) c.send(std::string_view(data).substr(0, 16384));
  c.flush();
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  CHECK(c.wait([&] { return r.calls == 1; }));
  CHECK_EQ(r.n, 16384u);
}

// The engine has something to say after a write failed: nobody gets it, and no callback runs inside a call.
void test_garbage_after_a_cancelled_write() {
  Pair c;
  const std::string data = pattern(24 << 20);
  Result w, r, closing;
  c.reading = false;
  c.t->write({asio::buffer(data)}, w.cb());
  c.settle();
  c.t->socket().cancel();
  CHECK(c.wait([&] { return w.calls == 1; }));
  c.send("abc");
  c.flush();
  asio::write(c.peer, asio::buffer(std::string("\x17\x03\x03\x00\x20", 5) + std::string(32, 'x')));
  r.read(*c.t);
  CHECK(c.wait([&] { return r.calls == 1; }));
  CHECK_EQ(r.got(), "abc");
  for (int i = 0; i < 3; ++i) {
    Result bad;
    bad.read(*c.t);
    CHECK_EQ(bad.calls, 0);
    CHECK(c.wait([&] { return bad.calls == 1; }));
    CHECK(bad.ec.category() == asio::error::get_ssl_category());
  }
  int done = 0;
  c.t->send_close_notify([&] { ++done; });
  CHECK_EQ(done, 0);
  CHECK(c.wait([&] { return done == 1; }));
}

// What the connections do to end over TLS: cancel the read, then close_notify.
void test_close_notify_after_a_cancelled_read() {
  Pair c;
  Result r;
  r.read(*c.t);
  c.settle(20);
  CHECK_EQ(r.calls, 0);
  c.t->socket().cancel();
  CHECK(c.wait([&] { return r.calls == 1; }));
  CHECK(r.ec == asio::error::operation_aborted);
  int done = 0;
  c.t->send_close_notify([&] { ++done; });
  CHECK(c.wait([&] { return done && (SSL_get_shutdown(c.ssl) & SSL_RECEIVED_SHUTDOWN); }));
  CHECK_EQ(done, 1);
  CHECK(c.t->is_open());
}

void test_shutdown_waits_for_the_peer(bool answers) {
  Pair c;
  int done = 0;
  Result r;  // a read that waits doesn't keep it from the answer
  r.read(*c.t);
  const auto start = Clock::now();
  c.t->shutdown([&] { ++done; });
  CHECK(c.wait([&] { return (SSL_get_shutdown(c.ssl) & SSL_RECEIVED_SHUTDOWN) != 0; }));
  c.settle(30);
  CHECK_EQ(done, 0);
  if (answers) SSL_shutdown(c.ssl);
  CHECK(c.wait([&] { return done == 1; }));
  CHECK((Clock::now() - start < std::chrono::milliseconds(1900)) == answers);  // two seconds at most
  CHECK(!c.t->is_open());
  CHECK(c.wait([&] { return r.calls == 1; }));
  CHECK(r.ec);
}

// Every callback runs once, with an error, and nothing follows a broken record.
void test_an_end_in_the_middle_of_a_write(bool by_peer) {
  Pair c;
  const std::string data = pattern(24 << 20);
  Result w, r, later;
  c.reading = false;
  c.t->write({asio::buffer(data)}, w.cb());
  r.read(*c.t);
  c.settle();
  CHECK_EQ(w.calls + r.calls, 0);
  if (by_peer) {
    c.peer.set_option(asio::socket_base::linger(true, 0));
    c.peer.close();
  } else {
    c.t->close();
  }
  CHECK(c.wait([&] { return w.calls && r.calls; }));
  CHECK(w.ec);
  CHECK(r.ec);
  c.t->write({asio::buffer(data, 10)}, later.cb());
  CHECK_EQ(later.calls, 0);
  CHECK(c.wait([&] { return later.calls == 1; }));
  CHECK(later.ec);
  c.settle(20);
  CHECK_EQ(w.calls, 1);
  CHECK_EQ(r.calls, 1);
}

void test_a_cancelled_write_is_the_last(bool kernel) {
  Pair c;
  if (kernel) CHECK(c.t->start_kernel_tls());
  const std::string data = pattern(24 << 20);
  Result w, later;
  c.reading = false;
  c.t->write({asio::buffer(data)}, w.cb());
  c.settle();
  c.t->socket().cancel();
  CHECK(c.wait([&] { return w.calls == 1; }));
  CHECK(w.ec == asio::error::operation_aborted);
  c.t->write({asio::buffer(data, 10)}, later.cb());
  CHECK(c.wait([&] { return later.calls == 1; }));
  CHECK(later.ec == asio::error::operation_aborted);
}

// A callback may close the connection and let go of it.
void test_callbacks_that_end_the_connection(bool reading) {
  Pair c;
  const std::string data = pattern(24 << 20);
  std::weak_ptr<TlsTransport> transport = c.t;
  Result w;
  int calls = 0;
  auto last = [&](const asio::error_code&, size_t) {
    ++calls;
    c.t->close();
    c.t.reset();
  };
  char buf[1000];
  if (reading) {
    c.reading = false;
    c.t->write({asio::buffer(data)}, w.cb());
    c.t->read_some(asio::buffer(buf), last);
    c.settle();
    c.send("x");
  } else {
    c.t->read_some(asio::buffer(buf), w.cb());
    c.t->write({asio::buffer(data, 200000)}, last);
  }
  CHECK(c.wait([&] { return calls && w.calls; }));
  CHECK(w.ec);
  CHECK(c.wait([&] { return transport.expired(); }));
  CHECK_EQ(calls, 1);
}

// A loop that ends without closing the connection lets go of it and its callbacks.
void test_the_loop_ends_with_operations_waiting() {
  Pair c;
  const std::string data = pattern(24 << 20);
  auto held = std::make_shared<int>(0);
  std::weak_ptr<int> gone = held;
  std::weak_ptr<TlsTransport> transport = c.t;
  c.reading = false;
  auto cb = [held, t = c.t](const asio::error_code&, size_t) { ++*held; };
  held.reset();
  c.t->write({asio::buffer(data)}, cb);
  char buf[1000];
  c.t->read_some(asio::buffer(buf), std::move(cb));
  c.settle(20);
  c.t.reset();
  CHECK(!gone.expired());
  c.io.reset();
  CHECK(gone.expired());
  CHECK(transport.expired());
  c.io = std::make_unique<IoThread>();
}

// A write of several sends goes on from the callback of each of them, on the loop. Without memory
// there the write ends, with an error and in its callback: whoever waits for it has nothing else.
void test_a_write_goes_on_without_memory(bool server, bool kernel = false) {
  const std::string data = pattern(1 << 20);
  {  // What going on costs: two allocations for each send but the first, which write() makes.
    Pair c(server);
    if (kernel) CHECK(c.t->start_kernel_tls());
    Result w;
    c.t->write({asio::buffer(data)}, w.cb());
    const size_t before = c.loop_allocations;
    CHECK(c.wait([&] { return w.calls == 1; }));
    const size_t sends = (data.size() + 65535) / 65536;
    std::fprintf(stderr, "a write of 1 MiB, %s: %zu allocations on the loop for %zu sends\n",
                 server ? "server" : "client", c.loop_allocations - before, sends);
    if (!kernel) CHECK(c.loop_allocations - before <= 2 * (sends - 1));
  }
  int told = 0, whole = 0;
  size_t n = 1;
  for (; n < 200; ++n) {
    Pair c(server);
    if (kernel) CHECK(c.t->start_kernel_tls());
    Result w;
    if (kernel)  // take the memory that asio keeps for its next operation
      for (int i = 0; i < 2; ++i) asio::post(c.io->context(), [] {});
    c.t->write({asio::buffer(data)}, w.cb());
    c.fail_in = n;
    CHECK(c.wait([&] { return w.calls != 0; }, 3000));
    CHECK(!c.escaped);
    CHECK_EQ(w.calls, 1);
    if (w.ec) {
      ++told;
      CHECK(c.failed);
      // Nothing follows what was lost: the next write fails as well, and says so.
      c.fail_in = 0;
      Result next;
      c.t->write({asio::buffer(data, 10)}, next.cb());
      CHECK(c.wait([&] { return next.calls == 1; }, 3000));
      CHECK(next.ec);
    } else {
      ++whole;
      CHECK_EQ(w.n, data.size());
      CHECK(c.wait([&] { return c.plain.size() >= data.size(); }, 3000));
      CHECK(c.plain == data);
    }
    if (!c.failed || w.calls != 1) break;  // the whole write made fewer allocations than n
  }
  // write() itself has its caller to tell: it throws, and its callback is dropped. Only the buffer
  // of the records is asked for without an exception (which the harness reaches in a build without
  // a sanitizer): the write then ends in its callback with an error. Either way, but one of them,
  // and once; and nothing follows.
  int threw = 0, broke = 0;
  for (size_t k = 1; k < 50; ++k) {
    Pair c(server);
    if (kernel) CHECK(c.t->start_kernel_tls());
    Result w, next;
    bool thrown = false;
    t_fail_in = k;
    try {
      c.t->write({asio::buffer(data)}, w.cb());
    } catch (const std::bad_alloc&) {
      thrown = true;
    }
    const bool hit = std::exchange(t_fail_in, 0) == 0;
    CHECK(hit || !thrown);
    if (!hit) break;
    ++threw;
    if (!thrown) CHECK(c.wait([&] { return w.calls != 0; }, 3000));
    c.settle(20);
    CHECK_EQ(w.calls, thrown ? 0 : 1);
    CHECK(thrown || w.ec);
    c.t->write({asio::buffer(data, 10)}, next.cb());
    CHECK(c.wait([&] { return next.calls == 1; }, 3000));
    // Records that were made are lost with it, and no write may follow them. Before the first
    // record nothing is: the next write is whole then, and nothing of the failed one is in it.
    if (next.ec) {
      ++broke;
    } else {
      CHECK(c.wait([&] { return c.plain.size() >= 10; }, 3000));
      CHECK(c.plain == data.substr(0, 10));
    }
  }
  CHECK(threw >= (kernel ? 1 : 3));
  CHECK(broke >= 1);
  std::fprintf(stderr,
               "a write of 1 MiB, %s: %d allocations failed in turn; %d writes ended with an error, %d were whole\n",
               kernel   ? "kernel"
               : server ? "server"
                        : "client",
               static_cast<int>(n) - 1, told, whole - 1);
  CHECK(n < 200);
  CHECK(told >= (kernel ? 1 : 3));
}

// ---- Kernel TLS: only where the system has it. CI has a job that insists on it.

bool kernel_tls_here() {
  if (kernel_tls_available()) return true;
  CHECK(!std::getenv("WIREHAWK_REQUIRE_KERNEL_TLS"));
  std::fprintf(stderr, "(skipped: no kernel TLS)\n");
  return false;
}

// Without support, for a client and with a cipher that the kernel lacks nothing changes.
void test_kernel_tls_refused(bool server, int version, const char* suite) {
  Pair c(server, version, suite);
  const std::string data = pattern(100000);
  for (int i = 0; i < 2; ++i) {
    CHECK(!c.t->start_kernel_tls());
    CHECK(!c.t->kernel_tls());
    c.plain.clear();
    Result w;
    c.t->write({asio::buffer(data)}, w.cb());
    CHECK(c.wait([&] { return w.calls && c.plain.size() >= data.size(); }));
    CHECK(c.plain == data);
  }
}

#if defined(__linux__)
// Both ways, before and after the change, and a file from the page cache.
void test_kernel_tls_carries_on(int version, const char* suite, bool written) {
  Pair c(true, version, suite, written);
  CHECK_EQ(std::string(SSL_CIPHER_standard_name(SSL_get_current_cipher(c.ssl))).find("TLS_"), 0u);
  const std::string data = pattern(3 << 20), head(300, 'h');
  if (written) {
    Result before;
    c.t->write({asio::buffer(data, 40000)}, before.cb());
    CHECK(c.wait([&] { return before.calls && c.plain.size() == 40000; }));
  }  // else the session tickets still wait in the engine
  CHECK(c.t->start_kernel_tls());
  CHECK(c.t->kernel_tls());
  CHECK(c.t->start_kernel_tls());
  c.plain.clear();
  c.records.clear();
  Result w;
  int steps = 0;
  c.t->set_write_progress([&] { ++steps; });
  c.t->write({asio::buffer(head), asio::buffer(data)}, w.cb());
  CHECK_EQ(w.calls, 0);
  CHECK(c.wait([&] { return w.calls && c.plain.size() >= head.size() + data.size(); }));
  CHECK(!w.ec);
  CHECK_EQ(w.n, head.size() + data.size());
  CHECK_EQ(c.t->written(), head.size() + data.size());
  CHECK(steps > 0);
  CHECK(c.plain == head + data);

  char name[] = "/tmp/wh_kernel_tlsXXXXXX";
  const int fd = ::mkstemp(name);
  CHECK(fd >= 0);
  ::unlink(name);
  CHECK_EQ(::write(fd, data.data(), data.size()), static_cast<ssize_t>(data.size()));
  c.plain.clear();
  c.t->socket().native_non_blocking(true);
  off_t at = 0;
  CHECK(c.wait([&] {
    if (at < static_cast<off_t>(data.size()))
      (void)!::sendfile(c.t->socket().native_handle(), fd, &at, data.size() - static_cast<size_t>(at));
    return c.plain.size() >= data.size();
  }));
  ::close(fd);
  CHECK(c.plain == data);

  // The engine still reads, also with new keys of the peer.
  for (int i = 0; i < 3; ++i) {
    if (version == TLS1_3_VERSION) CHECK_EQ(SSL_key_update(c.ssl, SSL_KEY_UPDATE_NOT_REQUESTED), 1);
    c.send("question");
    Result r;
    r.read(*c.t);
    CHECK(c.wait([&] { return r.calls == 1; }));
    CHECK_EQ(r.got(), "question");
    c.plain.clear();
    Result answer;
    c.t->write({asio::buffer("answer", 6)}, answer.cb());
    CHECK(c.wait([&] { return c.plain == "answer"; }));
  }
  int done = 0;
  c.t->shutdown([&] { ++done; });
  CHECK_EQ(done, 0);
  CHECK(c.wait([&] { return (SSL_get_shutdown(c.ssl) & SSL_RECEIVED_SHUTDOWN) != 0; }));
  c.settle(20);
  CHECK_EQ(done, 0);  // waits for the peer's
  SSL_shutdown(c.ssl);
  CHECK(c.wait([&] { return done == 1; }));
}

// Not while records are on their way. An answer to a KeyUpdate that still waits goes out first.
void test_kernel_tls_waits_for_the_engine() {
  Pair c;
  const std::string data = pattern(24 << 20);
  Result w, r;
  c.reading = false;
  c.t->write({asio::buffer(data)}, w.cb());
  CHECK(!c.t->start_kernel_tls());
  c.settle();
  CHECK(!c.t->start_kernel_tls());
  c.reading = true;
  CHECK(c.wait([&] { return w.calls && c.plain.size() >= data.size(); }));
  CHECK(c.plain == data);
  CHECK_EQ(SSL_key_update(c.ssl, SSL_KEY_UPDATE_REQUESTED), 1);
  c.send("x");
  r.read(*c.t);
  CHECK(c.wait([&] { return r.calls == 1; }));
  CHECK(!r.ec);
  CHECK(c.t->start_kernel_tls());
  c.plain.clear();
  Result again;
  c.t->write({asio::buffer(data, 50000)}, again.cb());
  CHECK(c.wait([&] { return again.calls && c.plain.size() >= 50000; }));
  CHECK(c.plain == data.substr(0, 50000));
}

// The kernel keeps its keys: a peer that wants others gets an error, not records it must not accept.
void test_kernel_tls_ends_with_a_key_update_request() {
  Pair c;
  CHECK(c.t->start_kernel_tls());
  static int alert;
  alert = 0;
  SSL_set_info_callback(c.ssl, [](const SSL*, int type, int value) {
    if (type == SSL_CB_READ_ALERT) alert = value;
  });
  CHECK_EQ(SSL_key_update(c.ssl, SSL_KEY_UPDATE_REQUESTED), 1);
  c.send("x");
  for (int i = 0; i < 2; ++i) {
    Result r;
    r.read(*c.t);
    CHECK_EQ(r.calls, 0);
    CHECK(c.wait([&] { return r.calls == 1; }));
    CHECK(r.ec == asio::error::operation_not_supported);
    CHECK_EQ(r.n, 0u);
  }
  // Nor does anybody send more, whoever has the socket. The peer must not take it for an orderly end.
  CHECK(c.wait([&] { return c.peer_eof && alert != 0; }));
  CHECK_EQ(alert, SSL3_AL_FATAL << 8 | SSL_AD_INTERNAL_ERROR);
  // (The kernel may take it, but it goes nowhere.)
  (void)::send(c.t->socket().native_handle(), "x", 1, MSG_NOSIGNAL);
  CHECK(c.t->kernel_tls_error() == asio::error::operation_not_supported);
  c.settle(20);
  CHECK_EQ(c.plain, "");
  Result w;
  c.t->write({asio::buffer("x", 1)}, w.cb());
  CHECK(c.wait([&] { return w.calls == 1; }));
  CHECK(w.ec);
}

// The peer is told of its mistake.
void test_kernel_tls_sends_alerts() {
  Pair c;
  CHECK(c.t->start_kernel_tls());
  static int fatal;
  fatal = 0;
  SSL_set_info_callback(c.ssl, [](const SSL*, int type, int value) {
    if (type == SSL_CB_READ_ALERT) fatal = value;
  });
  Result r;
  r.read(*c.t);
  asio::write(c.peer, asio::buffer(std::string("\x17\x03\x03\x00\x20", 5) + std::string(32, 'x')));
  CHECK(c.wait([&] { return r.calls == 1; }));
  CHECK(r.ec.category() == asio::error::get_ssl_category());
  CHECK(c.wait([&] { return fatal != 0; }));
  CHECK_EQ(fatal, SSL3_AL_FATAL << 8 | SSL_AD_BAD_RECORD_MAC);
}

// Sends until the peer's kernel and ours take no more. How much that was.
size_t fill(Pair& c) {
  const std::string data = pattern(1 << 20);
  c.reading = false;
  c.t->socket().native_non_blocking(true);
  size_t sent = 0;
  for (int quiet = 0; quiet < 5;) {
    const ssize_t n = ::send(c.t->socket().native_handle(), data.data(), data.size(), MSG_NOSIGNAL);
    if (n > 0) {
      sent += static_cast<size_t>(n);
      quiet = 0;
    } else {
      ++quiet;
      c.settle(20);
    }
  }
  return sent;
}

// What the peer's end looks like from here: only a closed connection is lost, not one that ended its own output.
void test_kernel_tls_lost() {
  Pair c;
  CHECK(!c.t->kernel_tls_error());
  CHECK(c.t->start_kernel_tls());
  CHECK(!c.t->kernel_tls_error());
  asio::error_code ec;
  c.peer.shutdown(tcp::socket::shutdown_send, ec);
  c.settle(20);
  CHECK(!c.t->kernel_tls_error());
  fill(c);
  CHECK(!c.t->kernel_tls_error());
  c.peer.set_option(asio::socket_base::linger(true, 0));
  c.peer.close();
  CHECK(c.wait([&] { return c.t->kernel_tls_error() == asio::error::connection_reset; }));
  Result w;
  c.t->write({asio::buffer("x", 1)}, w.cb());
  CHECK_EQ(w.calls, 0);
  CHECK(c.wait([&] { return w.calls == 1; }));
  CHECK(w.ec == asio::error::connection_reset);
}

// close_notify waits for a full socket, and comes after all the rest.
void test_kernel_tls_close_notify_waits(bool closed) {
  Pair c;
  CHECK(c.t->start_kernel_tls());
  const size_t sent = fill(c);
  int done = 0;
  c.t->send_close_notify([&] { ++done; });
  c.settle();
  CHECK_EQ(done, 0);
  if (closed) {
    c.t->close();
    CHECK(c.wait([&] { return done == 1; }));
    return;
  }
  c.reading = true;
  CHECK(c.wait([&] { return done && (SSL_get_shutdown(c.ssl) & SSL_RECEIVED_SHUTDOWN); }));
  CHECK_EQ(done, 1);
  CHECK_EQ(c.plain.size(), sent);
}

// The close_notify waits, and then there is no memory to go on. Who waits for it may be the only owner of the
// connection: it is told, or it is still there when the loss is.
void test_kernel_tls_close_notify_without_memory() {
  int lost = 0, done = 0;
  for (size_t n = 1; n < 20; ++n) {
    Pair c;
    CHECK(c.t->start_kernel_tls());
    fill(c);
    auto owner = std::make_shared<int>(0);
    std::weak_ptr<int> weak = owner;
    int calls = 0;
    c.t->set_on_lost([&] {
      ++lost;
      ++calls;
      CHECK(!weak.expired());
    });
    c.t->send_close_notify([&, owner] {
      ++done;
      ++calls;
    });
    owner.reset();
    c.settle(20);
    CHECK_EQ(calls, 0);
    c.fail_in = n;
    c.reading = true;
    CHECK(c.wait([&] {
      for (int i = 0; i < 2; ++i) asio::post(c.io->context(), [] {});  // take the memory that asio keeps
      return calls != 0;
    }));
    CHECK(!c.escaped);
    c.fail_in = 0;
    c.settle(20);
    CHECK_EQ(calls, 1);
    CHECK(weak.expired());
  }
  std::fprintf(stderr, "a close_notify that waited: written %d times, lost %d times\n", done, lost);
  CHECK(done > 0);
}

void test_kernel_tls_loop_ends_with_an_alert_waiting() {
  Pair c;
  CHECK(c.t->start_kernel_tls());
  std::weak_ptr<TlsTransport> transport = c.t;
  fill(c);
  c.t->send_close_notify([] {});
  c.settle(20);
  c.t.reset();
  c.io.reset();
  CHECK(transport.expired());
  c.io = std::make_unique<IoThread>();
}
#endif

}  // namespace

int main() {
  test_a_write_goes_on_without_memory(true);
  test_a_write_goes_on_without_memory(false);
  for (bool server : {true, false})
    for (int version : {TLS1_2_VERSION, TLS1_3_VERSION}) test_records_are_full(server, version);
  test_reads_join_records();
  test_key_updates_during_a_blocked_write();
  test_progress_while_the_peer_is_slow();
  test_the_ends_of_the_input(true);
  test_the_ends_of_the_input(false);
  test_garbage_is_an_error_and_told();
  test_the_receive_buffer_follows_the_peer();
  test_garbage_after_a_cancelled_write();
  test_close_notify_after_a_cancelled_read();
  test_shutdown_waits_for_the_peer(true);
  test_shutdown_waits_for_the_peer(false);
  test_an_end_in_the_middle_of_a_write(true);
  test_an_end_in_the_middle_of_a_write(false);
  test_a_cancelled_write_is_the_last(false);
  test_callbacks_that_end_the_connection(true);
  test_callbacks_that_end_the_connection(false);
  test_the_loop_ends_with_operations_waiting();
  std::fprintf(stderr, "[kernel TLS]\n");
  test_kernel_tls_refused(false, TLS1_3_VERSION, nullptr);
  test_kernel_tls_refused(false, TLS1_2_VERSION, nullptr);
  test_kernel_tls_refused(true, TLS1_2_VERSION, "ECDHE-ECDSA-AES128-SHA");
#if defined(__linux__)
  if (kernel_tls_here()) {
    for (const char* suite : {"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"})
      for (bool written : {true, false}) test_kernel_tls_carries_on(TLS1_3_VERSION, suite, written);
    for (const char* suite :
         {"ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-ECDSA-CHACHA20-POLY1305"})
      for (bool written : {true, false}) test_kernel_tls_carries_on(TLS1_2_VERSION, suite, written);
    test_kernel_tls_waits_for_the_engine();
    test_a_cancelled_write_is_the_last(true);
    test_a_write_goes_on_without_memory(true, true);
    test_kernel_tls_close_notify_without_memory();
    test_kernel_tls_ends_with_a_key_update_request();
    test_kernel_tls_sends_alerts();
    test_kernel_tls_lost();
    test_kernel_tls_close_notify_waits(false);
    test_kernel_tls_close_notify_waits(true);
    test_kernel_tls_loop_ends_with_an_alert_waiting();
  }
#endif
  return finish_tests("test_tls_transport");
}
