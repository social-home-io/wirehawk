// An HTTP/3 connection of a server whose work on the I/O thread runs out of memory, at each allocation in turn, alone
// and with all that follow: in a handshake, a request, a large answer, a streamed one, an upload, a reset, a refused
// request, a timer of QUIC or of a stream, a close and a stop. Whatever fails, only this connection may end. Whoever
// waits in a handler is told, once. The books are right. The listener goes on: a connection that was there before
// still gets its answers, and so does a new one. A place in the stream limit that could not be given back is not lost.
#include <algorithm>
#include <array>
#include <functional>

#include "test_h3_common.hpp"
#include "test_quic_alloc_fail.hpp"

using namespace wh;
using namespace wh::h3test;
using std::chrono::milliseconds;
using wh::test::Mine;
using wh::test::t_fail_in;
using wh::test::t_fail_stays;
using wh::test::t_failed;
using wh::test::Trouble;

namespace {

const std::string kLarge(1024 * 1024, 'b');
const std::string kChunk(64 * 1024, 'c');
constexpr int kChunks = 4;  // of an upload
const Payload kLargeBody = Payload::from_string(std::string(kLarge));
const Payload kUnreadBody = Payload::from_string(std::string(8 * 1024 * 1024, 'u'));

enum class Kind {
  handshake,
  small,
  large,
  streamed,
  upload,
  reset,
  refused,
  quic_timer,
  write_timeout,
  idle,
  close,
  stop
};
const char* name(Kind k) {
  static constexpr const char* names[] = {"a handshake",       "a small answer",
                                          "a large answer",    "a streamed answer",
                                          "an upload",         "a request that the client gives up",
                                          "a refused request", "the timers of QUIC",
                                          "a write timeout",   "an idle connection",
                                          "a close",           "a stop"};
  return names[static_cast<size_t>(k)];
}

template <class Pred>
bool wait_for(Pred pred, int timeout_ms = 5000) {
  const auto deadline = std::chrono::steady_clock::now() + milliseconds(timeout_ms);
  while (!pred()) {
    if (std::chrono::steady_clock::now() >= deadline) return false;
    std::this_thread::sleep_for(milliseconds(1));
  }
  return true;
}

// The calls of a handler, each with a callback that somebody waits for.
struct Calls {
  struct Call {
    std::atomic<int> told{0};
    std::atomic<bool> threw{false};
  };
  std::array<Call, 256> calls;
  std::atomic<size_t> made{0};
  std::atomic<int> requests{0};
  std::shared_ptr<Exchange> held;  // the loop's

  // Each call was answered or threw (`exactly`: and only one of them, once).
  bool settled(bool exactly) const {
    return std::all_of(calls.begin(), calls.begin() + static_cast<ptrdiff_t>(made.load()), [&](const Call& c) {
      const int n = c.told + c.threw;
      return exactly ? n == 1 : n > 0;
    });
  }

  template <class Op>
  bool call(Op op) {
    Call& c = calls[made++];
    Exchange::DoneCb done;
    {
      Mine mine;
      done = [&c, pad = std::array<char, 32>{}](Error) { ++c.told; };
    }
    try {
      op(std::move(done));
    } catch (const std::bad_alloc&) {
      c.threw = true;
    }
    return !c.threw;
  }

  static void drop(const std::shared_ptr<Exchange>& ex) {
    try {
      ex->abort();
    } catch (const std::bad_alloc&) {
    }
  }

  void read_on(const std::shared_ptr<Exchange>& ex, size_t got) {
    Call& c = calls[made++];
    Exchange::ChunkCb cb;
    {
      Mine mine;
      cb = [this, &c, ex, got](Payload p, bool eof, Error e) {
        ++c.told;
        if (e) return drop(ex);
        if (!eof) return read_on(ex, got + p.size);
        H3CHECK(got == kChunks * kChunk.size());
        if (!call([&](Exchange::DoneCb done) { ex->respond(200, {}, {}, std::move(done)); })) drop(ex);
      };
    }
    try {
      ex->read_body(std::move(cb));
    } catch (const std::bad_alloc&) {
      c.threw = true;
      drop(ex);
    }
  }

  void handle(const std::shared_ptr<Exchange>& ex) {
    ++requests;
    const std::string& path = ex->head.target;
    if (path == "/held") {
      held = ex;
    } else if (path == "/close") {
      try {
        ex->abort(true);
      } catch (const std::bad_alloc&) {
      }
    } else if (path == "/upload") {
      read_on(ex, 0);
    } else if (path == "/streamed") {
      bool ok = call([&](Exchange::DoneCb done) { ex->start_response(200, {}, std::move(done)); });
      for (int i = 0; ok && i < 3; ++i)
        ok = call([&](Exchange::DoneCb done) { ex->write(kLargeBody, std::move(done)); });
      ok = ok && call([&](Exchange::DoneCb done) { ex->finish({}, std::move(done)); });
      if (!ok) drop(ex);
    } else {
      const Payload body = path == "/large" ? kLargeBody : path == "/unread" ? kUnreadBody : Payload{};
      if (!call([&](Exchange::DoneCb done) { ex->respond(200, {}, body, std::move(done)); })) drop(ex);
    }
  }
};

struct ChunkedUpload final : Upload {
  int left = kChunks;
  void pull(IoThread& io, std::function<void(Payload)> consume) override {
    io.submit([consume = std::move(consume), chunk = left-- > 0 ? Payload::from_string(kChunk) : Payload{}] {
      consume(chunk);
    });
  }
  bool detach_for_retry() override { return false; }
};

// `may_end`: the connection may have come to its end meanwhile, but then the client learns of it.
bool served(IoThread& io, const std::shared_ptr<ClientConn>& conn, uint16_t port, bool may_end = false) {
  if (!conn) return false;
  auto answer = request_async(io, conn, make_req(port, "GET", "/large"));
  if (answer.wait_for(std::chrono::seconds(12)) != std::future_status::ready) return false;
  auto r = answer.get();
  return (r.err && may_end) || (!r.err && r.resp && r.resp->status == 200 && r.resp->body == kLarge);
}

// True: an allocation failed.
bool run_one(const TempCert& cert, Kind kind, size_t nth, bool stays, Trouble& trouble) {
  auto engine = Engine::create(1);
  auto client_engine = Engine::create(2);
  IoThread& io = engine->at(0);
  IoThread& mine = client_engine->at(0);
  IoThread& others = client_engine->at(1);
  Calls calls, other_calls;
  ServerConfig cfg;
  cfg.limits.max_connections = 3;
  cfg.limits.max_connections_per_client = 6;  // half of them for clients without a token
  cfg.limits.max_headers = 20;
  // Of one that the client has given up. Longer than its dial below may take: a connection that is dropped for this
  // after the client's half of the handshake looks fine to the client.
  cfg.timeouts.tls_handshake = 3;
  if (kind == Kind::idle) cfg.timeouts.keepalive = 0.05;
  if (kind == Kind::write_timeout) cfg.timeouts.write = 0.2;
  std::atomic<bool> own{false};  // the requests are those of the connection under test
  TestServer srv(
      engine, cfg, [&](std::shared_ptr<Exchange> ex) { (own ? calls : other_calls).handle(ex); },
      server_quic_tls(cert));
  const auto tls = client_quic_tls(cert.cert_pem());
  auto& connections = *srv.server->core()->connections;
  auto& clients = *srv.server->core()->clients;

  const bool alone = kind == Kind::idle || kind == Kind::stop;
  ConnResult older;
  ClientConnLimits older_limits;
  older_limits.h3_idle_timeout = 8;  // how it finds out that it was the one without memory
  if (!alone) {
    older = connect(others, srv.port, tls, std::make_shared<Owner>(), "127.0.0.1", 5.0, older_limits);
    H3CHECK(served(others, older.conn, srv.port));
  }
  ClientConnLimits limits;
  limits.h3_idle_timeout = 2;                     // how it finds out if there is no memory to tell it
  auto began = std::chrono::steady_clock::now();  // before a packet that starts the idle time again
  ConnResult conn;
  const auto dial = [&] { conn = connect(mine, srv.port, tls, std::make_shared<Owner>(), "127.0.0.1", 2.0, limits); };
  // Until the last acknowledgments are through: nothing happened on the loop for a while.
  const auto settle = [&] {
    for (size_t before = 0, now = 1; now != before;) {
      before = on_io(io, [] { return wh::test::t_allocations; });
      std::this_thread::sleep_for(milliseconds(40));
      now = on_io(io, [] { return wh::test::t_allocations; });
    }
  };
  if (kind == Kind::handshake) {
    settle();
  } else if (kind == Kind::idle) {
    dial();
    H3CHECK(conn.conn != nullptr);
  } else {
    // On a machine that stalls the connection may be gone before anything fails: that says nothing, so another one.
    bool ready = false;
    for (int tries = 0; !ready && tries < 5; ++tries) {
      if (conn.conn) conn.conn->close();
      dial();
      if (!conn.conn) continue;
      began = std::chrono::steady_clock::now();
      ready = !request_async(mine, conn.conn, make_req(srv.port, "GET", "/")).get().err;
      settle();
      ready = ready && on_io(mine, [&] { return conn.conn->usable(); });
    }
    H3CHECK(ready);
    if (!ready) std::_Exit(finish("test_h3_server_nomem"));  // other cases still run
  }
  own = true;
  const auto arm = [&] {
    on_io(io, [&] {
      t_failed = 0;
      t_fail_stays = stays;
      t_fail_in = nth;
      return true;
    });
  };
  const auto disarm = [&] {
    return on_io(io, [] {
      t_fail_in = 0;
      t_fail_stays = false;
      return t_failed != 0;
    });
  };
  const auto failed = [&] { return on_io(io, [] { return t_failed != 0; }); };

  std::future<Result> answer;
  const auto ask = [&](const char* path, bool upload = false) {
    auto req = make_req(srv.port, upload ? "POST" : "GET", path);
    if (upload) {
      req.upload = std::make_shared<ChunkedUpload>();
      req.has_body = true;
    }
    if (kind == Kind::refused) req.headers.assign(25, {"x-too-many", "1"});
    if (kind == Kind::write_timeout) req.stream = true;
    answer = request_async(mine, conn.conn, std::move(req));
  };
  std::promise<void> stopped;
  bool hit = false;
  std::shared_ptr<PendingRequest> given_up;
  switch (kind) {
    case Kind::handshake:
      arm();
      dial();
      if (conn.conn) ask("/large");
      break;
    case Kind::small: arm(), ask("/"); break;
    case Kind::refused: arm(), ask("/"); break;
    case Kind::large: arm(), ask("/large"); break;
    case Kind::streamed: arm(), ask("/streamed"); break;
    case Kind::upload: arm(), ask("/upload", true); break;
    case Kind::close: arm(), ask("/close"); break;
    case Kind::reset: {
      auto result = std::make_shared<std::promise<Result>>();
      answer = result->get_future();
      on_io(mine, [&] {
        given_up = std::make_shared<PendingRequest>(
            mine, make_req(srv.port, "GET", "/held"),
            [result](std::shared_ptr<ClientResponse> r, Error e) { result->set_value({std::move(r), std::move(e)}); });
        conn.conn->submit(given_up);
        return true;
      });
      H3CHECK(wait_for([&] { return on_io(io, [&] { return calls.held != nullptr; }); }));
      on_io(io, [&] {
        calls.call([&](Exchange::DoneCb done) { calls.held->start_response(200, {}, std::move(done)); });
        calls.call([&](Exchange::DoneCb done) { calls.held->write(kUnreadBody, std::move(done)); });
        return true;
      });
      arm();
      on_io(mine, [&] {
        given_up->cancel();
        return true;
      });
      break;
    }
    case Kind::quic_timer:
      ask("/large");
      mine.submit([] { std::this_thread::sleep_for(milliseconds(5)); });
      wait_for([&] { return calls.requests > 0; });
      mine.submit([] { std::this_thread::sleep_for(milliseconds(250)); });  // acknowledges nothing
      std::this_thread::sleep_for(milliseconds(10));
      arm();
      std::this_thread::sleep_for(milliseconds(230));
      break;
    case Kind::write_timeout:
      ask("/unread");
      std::this_thread::sleep_for(milliseconds(500));
      arm();
      std::this_thread::sleep_for(milliseconds(700));
      break;
    case Kind::idle:
      arm();
      std::this_thread::sleep_for(milliseconds(250));
      break;
    case Kind::stop:
      ask("/held");
      H3CHECK(wait_for([&] { return on_io(io, [&] { return calls.held != nullptr; }); }));
      arm();
      try {
        srv.server->stop(0.2, [&] { stopped.set_value(); });
      } catch (const std::bad_alloc&) {
        H3CHECK(false);  // (its thread has memory)
      }
      std::this_thread::sleep_for(milliseconds(100));
      break;
  }
  if (kind == Kind::stop) {
    hit = disarm();
    on_io(io, [&] {
      calls.drop(calls.held);
      calls.held.reset();
      return true;
    });
    if (stopped.get_future().wait_for(std::chrono::seconds(5)) != std::future_status::ready) {
      std::fprintf(stderr, "%s: %zu: the server doesn't stop\n", name(kind), nth);
      std::exit(1);  // nothing of it may be destroyed
    }
  } else {
    // Until it is over, or for a while after the failure if memory stays out.
    if (answer.valid())
      wait_for([&] { return answer.wait_for(milliseconds(1)) == std::future_status::ready || failed(); });
    if (stays || kind == Kind::reset) std::this_thread::sleep_for(milliseconds(30));
    if (!stays && answer.valid()) answer.wait_for(std::chrono::seconds(5));
    hit = disarm();
  }
  bool unharmed = false;  // the connection under test: what failed was not its allocation, or it got over it
  if (answer.valid() && kind != Kind::write_timeout) {
    if (answer.wait_for(std::chrono::seconds(5)) != std::future_status::ready) {
      trouble.emplace_back("the client hears nothing", nth);
    } else {
      auto r = answer.get();
      // The server names the reason for a close unless it had no memory for it.
      unharmed = kind == Kind::close ? r.err && r.err.message.ends_with(": aborted") : !r.err;
      if (!r.err && kind == Kind::large && r.resp->body != kLarge)
        trouble.emplace_back("a part of the answer is missing", nth);
      if (!r.err && kind == Kind::streamed && r.resp->body.size() != 3 * kLarge.size())
        trouble.emplace_back("a part of the answer is missing", nth);
      if (!hit && kind != Kind::reset && kind != Kind::close && kind != Kind::stop && r.err) {
        // On a machine that stalls the idle time may run out. Nothing else ends the connection.
        const double took = std::chrono::duration<double>(std::chrono::steady_clock::now() - began).count();
        if (took < limits.h3_idle_timeout)
          trouble.emplace_back(
              "an error though no allocation failed: " + r.err.message + " after " + std::to_string(took) + " s", nth);
      }
    }
  }
  if (hit && !stays && (kind == Kind::reset || kind == Kind::write_timeout)) {
    // The answer says nothing about the connection here: does it serve another request?
    auto next = request_async(mine, conn.conn, make_req(srv.port, "GET", "/"));
    unharmed = next.wait_for(std::chrono::seconds(5)) == std::future_status::ready && !next.get().err;
  }
  if (!alone) {
    own = false;
    // A late timer of this one may need memory, too. If that was the allocation that failed, the other goes on.
    if (!served(others, older.conn, srv.port, stays || (hit && unharmed)))
      trouble.emplace_back("the older connection is not served", nth);
    auto newer = connect(others, srv.port, tls, std::make_shared<Owner>());
    if (!served(others, newer.conn, srv.port)) trouble.emplace_back("a new connection is not served", nth);
    if (newer.conn) newer.conn->close();
    if (older.conn) older.conn->close();
    // Handlers that hold a request let go of it.
    on_io(io, [&] {
      if (calls.held) calls.drop(calls.held);
      calls.held.reset();
      return true;
    });
  }
  if (conn.conn && kind != Kind::idle) conn.conn->close();
  if (!wait_for([&] { return srv.server->connection_count() == 0; }, 7000))
    trouble.emplace_back("the connection stays in the books", nth);
  if (!wait_for([&] { return calls.settled(false); }, 1000))
    trouble.emplace_back("a call of the handler was not answered", nth);
  else if (!calls.settled(true))
    trouble.emplace_back("a call was answered twice", nth);
  std::vector<ClientLimiter::SlotPtr> slots(6);
  if (!wait_for(
          [&] {
            return !connections.full() && std::all_of(slots.begin(), slots.end(), [&](auto& s) {
              return s || clients.acquire(asio::ip::address_v4::loopback(), s);
            });
          },
          1000))
    trouble.emplace_back("a slot stays taken", nth);
  slots.clear();
  given_up.reset();
  if (kind != Kind::stop) srv.stop(0);
  client_engine->stop();
  engine->stop();
  return hit;
}

// An exchange that ends on a thread without memory cannot hand its place in the peer's stream limit to the loop. The
// next packet returns it.
void test_a_place_is_returned_later(const TempCert& cert) {
  auto engine = Engine::create(1);
  auto client_engine = Engine::create(1);
  IoThread& mine = client_engine->at(0);
  std::mutex mu;
  std::vector<std::shared_ptr<Exchange>> held;
  ServerConfig cfg;
  cfg.http3.max_streams_bidi = 2;
  TestServer srv(
      engine, cfg,
      [&](std::shared_ptr<Exchange> ex) {
        ex->respond(200, {}, {}, nullptr);
        std::lock_guard lk(mu);
        held.push_back(std::move(ex));
      },
      server_quic_tls(cert));
  auto conn = connect(mine, srv.port, client_quic_tls(cert.cert_pem()), std::make_shared<Owner>());
  H3CHECK(conn.conn != nullptr);
  if (!conn.conn) return;
  const auto get = [&] { return request_async(mine, conn.conn, make_req(srv.port, "GET", "/")); };
  H3CHECK(!get().get().err);
  std::shared_ptr<Exchange> last;
  const std::weak_ptr<Exchange> gone = [&] {
    std::lock_guard lk(mu);
    last = std::move(held.at(0));
    return last;
  }();
  H3CHECK(wait_for([&] { return last.use_count() == 1; }));  // the connection has let go of its stream
  t_failed = 0;
  t_fail_stays = true;
  t_fail_in = 1;
  last.reset();
  t_fail_in = 0;
  t_fail_stays = false;
  H3CHECK(gone.expired());
  H3CHECK(t_failed != 0);
  // The second and last place, whose exchange is kept: only the first one's can serve the third request.
  H3CHECK(!get().get().err);
  auto third = get();
  const bool served = third.wait_for(std::chrono::seconds(3)) == std::future_status::ready;
  H3CHECK(served);
  if (served) H3CHECK(!third.get().err);
  conn.conn->close();
  held.clear();
  srv.stop(0);
  client_engine->stop();
  engine->stop();
}

}  // namespace

int main(int argc, char** argv) {
  TempCert cert;
  if (argc == 1) test_a_place_is_returned_later(cert);
  std::vector<std::unique_ptr<wh::test::NomemCase>> cases;
  for (int k = 0; k <= static_cast<int>(Kind::stop); ++k)
    for (const bool stays : {false, true}) {
      const Kind kind = static_cast<Kind>(k);
      cases.push_back(std::make_unique<wh::test::NomemCase>(
          name(kind), stays,
          [&cert, kind, stays](size_t nth, Trouble& t) { return run_one(cert, kind, nth, stays, t); }));
    }
  H3CHECK(wh::test::run_nomem_cases(cases, argc, argv));
  return finish("test_h3_server_nomem");
}
