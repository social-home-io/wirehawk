// TlsTransport against a peer that the test drives by hand: what the records
// look like, the engine's own output between the application's, and the ends
// of a connection.
#include <asio/ssl/error.hpp>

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

struct Result {
  int calls = 0;
  asio::error_code ec;
  size_t n = 0;
  IoCallback cb() {
    return [this](const asio::error_code& e, size_t got) {
      ++calls;
      ec = e;
      n = got;
    };
  }
};

struct Pair {
  asio::io_context peer_ctx;
  std::unique_ptr<IoThread> io = std::make_unique<IoThread>();  // never started: turn() runs it
  tcp::socket peer{peer_ctx};
  std::shared_ptr<TlsTransport> t;
  std::shared_ptr<TlsContext> ours, theirs;
  SSL* ssl = nullptr;
  BIO *in = nullptr, *out = nullptr;
  std::string raw;               // from the socket, not a whole record yet
  std::vector<size_t> records;   // of application data (TLS 1.3: and what looks like it)
  std::string plain;             // what the peer read
  bool reading = true;           // the peer takes what arrives
  bool peer_eof = false;
  Result shaken;

  explicit Pair(bool server = true, int version = TLS1_3_VERSION) {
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
    io->context().poll();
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
  void send(std::string_view data) { CHECK_EQ(SSL_write(ssl, data.data(), static_cast<int>(data.size())), static_cast<int>(data.size())); }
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
  std::vector<char> buf(65536);
  for (size_t at = 0; at < 4000; at += 1000) c.send(std::string_view(data).substr(at, 1000));
  c.flush();
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  Result r;
  c.t->read_some(asio::buffer(buf), r.cb());
  CHECK_EQ(r.calls, 0);
  CHECK(c.wait([&] { return r.calls == 1; }));
  CHECK_EQ(r.n, 4000u);
  c.send(data);
  size_t left = data.size();
  while (left) {
    Result part;
    c.t->read_some(asio::buffer(buf.data(), 777), part.cb());
    if (!c.wait([&] { return part.calls == 1; }) || part.ec || part.n > 777) break;
    got.append(buf.data(), part.n);
    left -= part.n;
  }
  CHECK(got == data);
}

// The peer asks for new keys while a write waits for the socket.
void test_key_updates_during_a_blocked_write() {
  Pair c;
  const std::string data = pattern(24 << 20);
  std::vector<char> buf(1000);
  Result w, r;
  c.reading = false;
  c.t->write({asio::buffer(data)}, w.cb());
  c.t->read_some(asio::buffer(buf), r.cb());
  c.settle();
  CHECK_EQ(w.calls, 0);
  for (int i = 0; i < 5; ++i) {
    CHECK_EQ(SSL_key_update(c.ssl, SSL_KEY_UPDATE_REQUESTED), 1);
    c.send("x");
    CHECK(c.wait([&] { return r.calls == i + 1; }));
    CHECK(!r.ec);
    CHECK_EQ(r.n, 1u);
    c.t->read_some(asio::buffer(buf), r.cb());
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
  std::vector<char> buf(1000);
  Result r, end, again;
  c.send("last");
  if (notify) SSL_shutdown(c.ssl);
  c.flush();
  asio::error_code ec;
  c.peer.shutdown(tcp::socket::shutdown_send, ec);
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  c.t->read_some(asio::buffer(buf), r.cb());
  CHECK(c.wait([&] { return r.calls == 1; }));
  CHECK(!r.ec);
  CHECK_EQ(r.n, 4u);
  const asio::error_code want =
      notify ? asio::error_code(asio::error::eof) : asio::error_code(asio::ssl::error::stream_truncated);
  c.t->read_some(asio::buffer(buf), end.cb());
  CHECK(c.wait([&] { return end.calls == 1; }));
  CHECK(end.ec == want);
  c.t->read_some(asio::buffer(buf), again.cb());
  CHECK(c.wait([&] { return again.calls == 1; }));
  CHECK(again.ec == want);
  // The other direction still works.
  Result w;
  c.t->write({asio::buffer("answer", 6)}, w.cb());
  CHECK(c.wait([&] { return c.plain == "answer"; }));
}

void test_garbage_is_an_error_and_told() {
  Pair c;
  std::vector<char> buf(1000);
  Result r;
  c.t->read_some(asio::buffer(buf), r.cb());
  asio::write(c.peer, asio::buffer(std::string("\x17\x03\x03\x00\x20", 5) + std::string(32, 'x')));
  c.reading = false;
  CHECK(c.wait([&] { return r.calls == 1; }));
  CHECK(r.ec.category() == asio::error::get_ssl_category());
  // The alert left before the caller could close.
  asio::error_code ec;
  CHECK(c.peer.available(ec) > 0);
}

// What the connections do to end over TLS: cancel the read, then close_notify.
void test_close_notify_after_a_cancelled_read() {
  Pair c;
  std::vector<char> buf(1000);
  Result r;
  c.t->read_some(asio::buffer(buf), r.cb());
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
  const auto start = Clock::now();
  c.t->shutdown([&] { ++done; });
  CHECK(c.wait([&] { return (SSL_get_shutdown(c.ssl) & SSL_RECEIVED_SHUTDOWN) != 0; }));
  c.settle(30);
  CHECK_EQ(done, 0);
  if (answers) SSL_shutdown(c.ssl);
  CHECK(c.wait([&] { return done == 1; }));
  CHECK((Clock::now() - start < std::chrono::seconds(1)) == answers);  // two seconds at most
  CHECK(!c.t->is_open());
}

// Every callback runs once, with an error, and nothing follows a broken record.
void test_an_end_in_the_middle_of_a_write(bool by_peer) {
  Pair c;
  const std::string data = pattern(24 << 20);
  std::vector<char> buf(1000);
  Result w, r, later;
  c.reading = false;
  c.t->write({asio::buffer(data)}, w.cb());
  c.t->read_some(asio::buffer(buf), r.cb());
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

void test_a_cancelled_write_is_the_last() {
  Pair c;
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

// A loop that ends without closing the connection lets go of it and its callbacks.
void test_the_loop_ends_with_operations_waiting() {
  Pair c;
  const std::string data = pattern(24 << 20);
  std::vector<char> buf(1000);
  auto held = std::make_shared<int>(0);
  std::weak_ptr<int> gone = held;
  std::weak_ptr<TlsTransport> transport = c.t;
  c.reading = false;
  auto cb = [held, t = c.t](const asio::error_code&, size_t) { ++*held; };
  held.reset();
  c.t->write({asio::buffer(data)}, cb);
  c.t->read_some(asio::buffer(buf), std::move(cb));
  c.settle(20);
  c.t.reset();
  CHECK(!gone.expired());
  c.io.reset();
  CHECK(gone.expired());
  CHECK(transport.expired());
  c.io = std::make_unique<IoThread>();
}

}  // namespace

int main() {
  for (bool server : {true, false})
    for (int version : {TLS1_2_VERSION, TLS1_3_VERSION}) test_records_are_full(server, version);
  test_reads_join_records();
  test_key_updates_during_a_blocked_write();
  test_progress_while_the_peer_is_slow();
  test_the_ends_of_the_input(true);
  test_the_ends_of_the_input(false);
  test_garbage_is_an_error_and_told();
  test_close_notify_after_a_cancelled_read();
  test_shutdown_waits_for_the_peer(true);
  test_shutdown_waits_for_the_peer(false);
  test_an_end_in_the_middle_of_a_write(true);
  test_an_end_in_the_middle_of_a_write(false);
  test_a_cancelled_write_is_the_last();
  test_the_loop_ends_with_operations_waiting();
  return finish_tests("test_tls_transport");
}
