// A request of the client whose work on the I/O thread runs out of memory, at each allocation in turn: from its
// arrival at the pool to the end of the response, on a new connection and on one that is there, with HTTP/1.1,
// HTTP/2, TLS, an upload and a WebSocket, and if another origin has the only connection. Whatever fails, the request
// ends, once and soon, and says that it was the memory. The pool goes on: with a single connection allowed, the next
// request gets one.
#include <condition_variable>
#include <future>
#include <mutex>
#include <optional>
#include <thread>

#include "client/pool.hpp"
#include "test_alloc_fail.hpp"
#include "test_h2_common.hpp"

using namespace wh;
using namespace wh::test;
using std::chrono::milliseconds;
using std::chrono::seconds;

namespace {

size_t first = 1;  // the allocation to begin with
const std::string kAnswer(3000, 'a');
const std::string kLarge(200'000, 'b');  // more than a TlsTransport sends at once

enum class Kind { http1, tls, http2, websocket, wss };
const char* name(Kind k) {
  switch (k) {
    case Kind::http1: return "HTTP/1.1";
    case Kind::tls: return "HTTP/1.1 with TLS";
    case Kind::http2: return "HTTP/2";
    case Kind::websocket: return "WebSocket";
    default: return "WebSocket with TLS";
  }
}

bool is_secure(Kind k) { return k == Kind::tls || k == Kind::http2 || k == Kind::wss; }
bool is_websocket(Kind k) { return k == Kind::websocket || k == Kind::wss; }

struct Case {
  Kind kind = Kind::http1;
  bool kept = false;    // on a connection that carried a request before
  bool stream = false;  // the caller reads the body in parts
  bool stays = false;   // memory stays out
  double total = 0;
  bool upload = false;
  // The only connection goes to another origin: idle, or with a request that ends while this one waits.
  // Or it is still being set up, to a server that says nothing, for a request that was cancelled before this one or
  // while this one waits.
  enum class Other { none, idle, busy, cancelled, cancels } other = Other::none;
  size_t more = 0;           // requests that are sent together with this one
  bool one_request = false;  // PoolOptions::force_close
  bool per_host = false;     // the limit is the one per origin
  bool large = false;        // a body of kLarge, or such chunks
  bool closes = false;       // the first request that fails closes the pool from its callback
};

// The request at /hold, until it is let go.
struct Held {
  std::mutex mu;
  std::condition_variable cv;
  std::shared_ptr<Exchange> ex;

  void put(std::shared_ptr<Exchange> e) {
    {
      std::lock_guard lk(mu);
      ex = std::move(e);
    }
    cv.notify_all();
  }
  void wait() {
    std::unique_lock lk(mu);
    CHECK(cv.wait_for(lk, seconds(5), [&] { return ex != nullptr; }));
  }
  void answer() {
    std::unique_lock lk(mu);
    auto e = std::exchange(ex, nullptr);
    lk.unlock();
    if (e) e->respond(200, {}, Payload::from_string(kAnswer), nullptr);
  }
} g_held;

struct Call {
  std::promise<void> ended;
  std::future<void> end = ended.get_future();
  std::atomic<int> results{0};
  Error error;  // before `ended`
  std::string body;
  RequestHandlePtr handle;
  Pool* closes = nullptr;

  void finish(Error e) {
    if (++results > 1) return;
    if (closes && e) closes->close();
    error = std::move(e);
    ended.set_value();
  }
  bool ends() { return end.wait_for(seconds(2)) == std::future_status::ready; }
  bool succeeds() { return ends() && !error; }
};
using CallPtr = std::shared_ptr<Call>;

// What the test does itself on the I/O thread never fails.
struct Mine {
  const size_t fail_in = std::exchange(t_fail_in, 0);
  ~Mine() { t_fail_in = fail_in; }
};

// Three chunks, each from a later task.
struct Chunks final : Upload {
  explicit Chunks(bool l) : large(l) {}
  const bool large;
  int left = 3;
  void pull(IoThread& io, std::function<void(Payload)> consume) override {
    Mine mine;
    io.submit([consume = std::move(consume),
               chunk = left-- > 0 ? Payload::from_string(large ? kLarge : "chunk") : Payload{}] { consume(chunk); });
  }
  bool detach_for_retry() override { return false; }
};

void read_on(const CallPtr& call, const std::shared_ptr<ResponseBody>& body) {
  body->read([call, body](Payload p, bool eof, Error e) {
    Mine mine;
    if (e || eof) return call->finish(std::move(e));
    call->body.append(p.data, p.size);
    read_on(call, body);
  });
}

CallPtr send(Pool& pool, uint16_t port, const Case& c, const char* target = "/", const char* host = nullptr) {
  auto call = std::make_shared<Call>();
  if (c.closes) call->closes = &pool;
  ClientRequest r = make_req(port, c.upload || c.large ? "POST" : "GET", target, is_secure(c.kind));
  if (host) r.origin.host = host;
  r.stream = c.stream;
  r.total_timeout = c.total;
  if (c.upload) {
    r.upload = std::make_shared<Chunks>(c.large);
    r.has_body = true;
  } else if (c.large) {
    r.body = Payload::from_string(kLarge);
    r.has_body = true;
  }
  if (c.kind == Kind::tls) r.version = 1;
  if (is_websocket(c.kind)) {
    r.origin.scheme = c.kind == Kind::wss ? "wss" : "ws";
    r.target = "/ws";
    call->handle = pool.websocket(std::move(r), {}, [call](WsConnectResult ws, Error e) {
      Mine mine;
      if (ws.ws) ws.ws->abort();
      call->finish(std::move(e));
    });
    return call;
  }
  call->handle = pool.request(std::move(r), [call](std::shared_ptr<ClientResponse> resp, Error e) {
    Mine mine;
    if (!e && resp->stream) return read_on(call, resp->stream);
    if (!e) call->body = resp->body;
    call->finish(std::move(e));
  });
  return call;
}

bool tells_of_memory(const Error& e) { return e.kind == ErrorKind::internal && e.message == "out of memory"; }

void test_each_allocation(uint16_t port, uint16_t tls_port, Case c) {
  const bool secure = is_secure(c.kind);
  const uint16_t to = secure ? tls_port : port;
  const std::string what = std::string(name(c.kind)) + (c.upload ? ", upload" : "") + (c.large ? ", large body" : "") +
                           (c.other == Case::Other::idle        ? ", instead of another origin"
                            : c.other == Case::Other::busy      ? ", after another origin"
                            : c.other == Case::Other::cancelled ? ", instead of a dial for nobody"
                            : c.other == Case::Other::cancels   ? ", instead of a dial once that is for nobody"
                                                                : "") +
                           (c.kept ? ", kept" : "") + (c.stream ? ", streamed" : "") + (c.more ? ", with others" : "") +
                           (c.one_request ? ", one per connection" : "") + (c.per_host ? ", limit per origin" : "") +
                           (c.closes ? ", closes the pool" : "") + (c.stays ? ", memory stays out" : "") +
                           (c.total ? ", total timeout" : "");
  static const auto h2 = client_tls(), h1 = client_tls({"http/1.1"});
  std::map<std::string, int> seen;
  std::string lost, stuck, twice, open, taken;
  size_t k = first;
  for (;; ++k) {
    PoolOptions o;
    (c.per_host ? o.max_connections_per_host : o.max_connections) = 1;
    o.force_close = c.one_request;
    o.websocket_limit = std::make_shared<WebSocketLimit>(1);
    const bool dialling = c.other == Case::Other::cancelled || c.other == Case::Other::cancels;
    if (secure || dialling) o.tls = h2, o.tls_h1 = h1;
    if (c.kind == Kind::tls) o.http2 = false;
    auto engine = Engine::create(1);
    IoThread& io = engine->at(0);
    auto pool = Pool::create(engine, o);
    if (c.kept) CHECK(send(*pool, to, c)->succeeds());
    CallPtr other;
    asio::io_context silent_ctx;
    std::optional<asio::ip::tcp::acceptor> silent;  // the system takes the connection, and nobody the handshake
    if (dialling) {
      silent.emplace(silent_ctx, asio::ip::tcp::endpoint(asio::ip::address_v4::loopback(), 0));
      Case first;
      first.kind = Kind::tls;
      other = send(*pool, silent->local_endpoint().port(), first);
      const auto until = std::chrono::steady_clock::now() + seconds(5);
      while (!pool->connection_count() && std::chrono::steady_clock::now() < until)
        std::this_thread::sleep_for(milliseconds(1));
      CHECK(pool->connection_count() == 1);
      if (c.other == Case::Other::cancelled) {
        other->handle->cancel();
        CHECK(other->ends() && pool->connection_count() == 1);  // it goes on
      }
    } else if (c.other != Case::Other::none) {
      Case first = c;
      first.other = Case::Other::none;
      other = send(*pool, to, first, c.other == Case::Other::busy ? "/hold" : "/", "localhost");
      if (c.other == Case::Other::busy)
        g_held.wait();
      else
        CHECK(other->succeeds());
    }
    std::promise<void> held, go;
    size_t before = 0;
    io.submit([&, until = go.get_future().share()] {
      held.set_value();
      until.wait();
      before = t_failed;
      t_fail_in = k;
      t_fail_stays = c.stays;
    });
    held.get_future().wait();
    auto call = send(*pool, to, c);
    std::vector<CallPtr> others;
    for (size_t i = 0; i < c.more; ++i) others.push_back(send(*pool, to, c));
    go.set_value();
    if (c.other == Case::Other::busy || c.other == Case::Other::cancels) {
      std::promise<void> waits;
      io.submit([&] { waits.set_value(); });
      waits.get_future().wait();
      if (c.other == Case::Other::cancels)
        other->handle->cancel();
      else
        g_held.answer();
      if (!other->ends()) lost += " (other)" + std::to_string(k);
    }
    const bool ended = call->ends();
    for (auto& o : others)
      if (!o->ends()) lost += " (one of the others)" + std::to_string(k);
    std::promise<bool> failed;
    io.submit([&] {
      t_fail_in = 0;
      t_fail_stays = false;
      failed.set_value(t_failed != before);
    });
    const bool more = failed.get_future().get();
    if (ended) {
      ++seen[call->error ? call->error.message : "as usual"];
      if (call->error && !c.closes) CHECK(tells_of_memory(call->error));
      if (!call->error && !is_websocket(c.kind)) CHECK(call->body == kAnswer);
    } else {
      lost += " " + std::to_string(k);
    }
    if (c.one_request) {
      const auto until = std::chrono::steady_clock::now() + seconds(2);
      while (pool->connection_count() && std::chrono::steady_clock::now() < until)
        std::this_thread::sleep_for(milliseconds(1));
      if (pool->connection_count()) open += " " + std::to_string(k);
    }
    if (!c.closes && !send(*pool, to, c)->succeeds()) stuck += " " + std::to_string(k);
    if (o.websocket_limit->open()) taken += " " + std::to_string(k);
    pool.reset();
    engine.reset();  // nothing calls back any more
    others.push_back(call);
    for (auto& o : others)
      if (o->results > 1) twice += " " + std::to_string(k);
    if (!more) break;
  }
  std::fprintf(stderr, "%s: %zu allocations\n", what.c_str(), k - 1);
  for (auto& [message, n] : seen) std::fprintf(stderr, "    %4d  %s\n", n, message.c_str());
  if (!lost.empty()) std::fprintf(stderr, "    no end:%s\n", lost.c_str());
  if (!stuck.empty()) std::fprintf(stderr, "    nothing after it:%s\n", stuck.c_str());
  if (!twice.empty()) std::fprintf(stderr, "    ended twice:%s\n", twice.c_str());
  if (!open.empty()) std::fprintf(stderr, "    connection left open:%s\n", open.c_str());
  if (!taken.empty()) std::fprintf(stderr, "    place of a WebSocket not given back:%s\n", taken.c_str());
  CHECK(taken.empty());
  CHECK(open.empty());
  CHECK(lost.empty());
  CHECK(stuck.empty());
  CHECK(twice.empty());
}

// cancel() gives the place of a WebSocket back on the calling thread, and the I/O thread learns of it later: here
// never, for lack of memory. A handshake that succeeds meanwhile gives nobody a session that has no place.
// Without a limit there is no place that tells: then it is discard() that ends the session.
void test_a_cancel_that_success_overtakes(bool limited) {
  using asio::ip::tcp;
  asio::io_context ctx;
  tcp::acceptor listener(ctx, {asio::ip::address_v4::loopback(), 0});
  tcp::socket peer(ctx);
  auto engine = Engine::create(1);
  PoolOptions o;
  if (limited) o.websocket_limit = std::make_shared<WebSocketLimit>(1);
  auto pool = Pool::create(engine, o);
  ClientRequest req;
  req.origin = {"ws", "127.0.0.1", listener.local_endpoint().port(), {}, {}};
  std::promise<std::pair<bool, Error>> result;
  auto ended = result.get_future();
  auto handle = pool->websocket(std::move(req), {},
                                [&](WsConnectResult r, Error e) { result.set_value({r.ws != nullptr, std::move(e)}); });
  listener.accept(peer);
  std::string head;
  asio::read_until(peer, asio::dynamic_buffer(head), "\r\n\r\n");
  t_fail_in = 1;
  bool lost = false;
  try {
    limited ? handle->cancel() : handle->discard();
  } catch (const std::bad_alloc&) {
    lost = true;
  }
  t_fail_in = 0;
  CHECK(lost);
  if (limited) CHECK_EQ(o.websocket_limit->open(), size_t{0});
  const std::string field = "Sec-WebSocket-Key: ";
  const std::string key = head.substr(head.find(field) + field.size(), 24);
  asio::write(peer, asio::buffer("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                                 "Sec-WebSocket-Accept: " +
                                 ws::accept_key(key) + "\r\n\r\n"));
  const bool ready = ended.wait_for(seconds(5)) == std::future_status::ready;
  CHECK(ready);
  if (ready) {
    auto [opened, error] = ended.get();
    CHECK(!opened);
    CHECK(error.kind == ErrorKind::cancelled);
  }
  asio::error_code ec = asio::error::would_block;
  char c;
  peer.async_read_some(asio::buffer(&c, 1), [&](asio::error_code e, size_t) { ec = e; });
  ctx.run_for(seconds(5));  // closed
  CHECK(ec == asio::error::eof || ec == asio::error::connection_reset);
  if (limited) CHECK_EQ(o.websocket_limit->open(), size_t{0});
}

}  // namespace

int main(int argc, char** argv) {
  TempCert cert;
  auto tls = server_tls(cert);
  auto engine = Engine::create(1);
  const RequestHandler handler = [](std::shared_ptr<Exchange> ex) {
    if (ex->head.target == "/hold") return g_held.put(ex);
    if (ex->head.target == "/ws")
      return ex->accept_websocket(
          {{"Sec-WebSocket-Accept", ws::accept_key(header(ex->head.headers, "sec-websocket-key"))}}, {},
          [](std::shared_ptr<WebSocket>, Error) {});
    ex->respond(200, {}, Payload::from_string(kAnswer), nullptr);
  };
  TestServer plain(engine, {}, handler), secure(engine, {}, handler, tls);
  // One case, from one of its allocations on: for the debugger.
  const int only = argc > 1 ? std::atoi(argv[1]) : -1;
  if (argc > 2) first = std::strtoul(argv[2], nullptr, 10);
  int i = 0;
  for (bool limited : {true, false}) test_a_cancel_that_success_overtakes(limited);
  for (Kind kind : {Kind::http1, Kind::tls, Kind::http2, Kind::websocket, Kind::wss})
    for (bool stays : {false, true})
      for (bool kept : {false, true})
        for (bool stream : {false, true}) {
          if (is_websocket(kind) && (kept || stream)) continue;
          if (only < 0 || only == i) test_each_allocation(plain.port, secure.port, {kind, kept, stream, stays});
          ++i;
        }
  std::vector<Case> more;
  for (bool stays : {false, true}) {
    more.push_back({.stays = stays, .total = 1});
    for (Kind kind : {Kind::tls, Kind::http2})
      for (bool kept : {false, true})
        for (bool upload : {false, true})
          more.push_back({.kind = kind, .kept = kept, .stays = stays, .upload = upload, .large = true});
    for (Kind kind : {Kind::http1, Kind::http2}) {
      more.push_back({.kind = kind, .stays = stays, .upload = true});
      more.push_back({.kind = kind, .kept = true, .stays = stays, .upload = true});
      more.push_back({.kind = kind, .stays = stays, .other = Case::Other::idle});
      more.push_back({.kind = kind, .stays = stays, .other = Case::Other::busy});
      more.push_back({.kind = kind, .stays = stays, .other = Case::Other::cancelled});
      more.push_back({.kind = kind, .stays = stays, .other = Case::Other::cancels});
      more.push_back({.kind = kind, .stays = stays, .more = 3});
      more.push_back({.kind = kind, .stays = stays, .more = 3, .per_host = true});
      more.push_back({.kind = kind, .stays = stays, .one_request = true});
      more.push_back({.kind = kind, .stays = stays, .more = 3, .closes = true});
    }
  }
  for (const Case& c : more) {
    if (only < 0 || only == i) test_each_allocation(plain.port, secure.port, c);
    ++i;
  }
  plain.stop();
  secure.stop();
  return finish_tests("test_client_nomem");
}
