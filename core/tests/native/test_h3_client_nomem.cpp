// A request of the client over HTTP/3 whose work on the I/O thread runs out of memory, at each allocation in turn,
// alone and with all that follow: from its arrival at the pool to the end of the response, on a new connection and on
// one that is there, with a body, an upload, a slow reader and a compressed answer that is cut off, with others that wait for their stream, given up,
// timed out, resent by the timers of QUIC, and at a GOAWAY. Whatever fails, every request ends, once and soon, and an
// error says that it was the memory. The pool goes on: with a single connection allowed, the next request gets one.
#include <functional>

#include "client/pool.hpp"
#include "test_h3_common.hpp"
#include "test_quic_alloc_fail.hpp"

using namespace wh;
using namespace wh::h3test;
using wh::test::Mine;
using wh::test::t_fail_in;
using wh::test::t_fail_stays;
using wh::test::t_failed;
using wh::test::Trouble;
using std::chrono::milliseconds;
using std::chrono::seconds;

namespace {

enum class Kind { fresh, pinned, kept, streamed, large, upload, others, given_up, timeout, quic_timer, goaway, close, cut };
const char* name(Kind k) {
  static constexpr const char* names[] = {"a new connection", "a pinned address", "a kept connection",
                                          "a slow reader", "a large body", "an upload", "others that wait",
                                          "a request that is given up", "a read timeout", "the timers of QUIC",
                                          "a GOAWAY", "a pool that is closed", "an answer that is cut off"};
  return names[static_cast<size_t>(k)];
}

const std::string kSmall(3000, 'a');
const std::string kLarge(200'000, 'b');
const std::string kStream(1280 * 1024, 's');  // more than the pool lets wait for a reader
const Payload kSmallBody = Payload::from_string(std::string(kSmall)), kStreamBody = Payload::from_string(std::string(kStream));

struct Call {
  std::promise<void> ended;
  std::future<void> end = ended.get_future();
  std::atomic<int> results{0};
  Error error;  // before `ended`
  std::string body;
  RequestHandlePtr handle;

  void finish(Error e) {
    if (++results > 1) return;
    error = std::move(e);
    ended.set_value();
  }
  bool ends() { return end.wait_for(seconds(4)) == std::future_status::ready; }
};
using CallPtr = std::shared_ptr<Call>;

struct Chunks final : Upload {
  int left = 3;
  void pull(IoThread& io, std::function<void(Payload)> consume) override {
    Mine mine;
    io.submit([consume = std::move(consume), chunk = left-- > 0 ? Payload::from_string("chunk") : Payload{}] {
      consume(chunk);
    });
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

CallPtr send(Pool& pool, uint16_t port, Kind kind, const char* target = "/") {
  auto call = std::make_shared<Call>();
  ClientRequest r = make_req(port, "GET", target, "localhost");
  if (kind == Kind::pinned) r.origin.pin = {"127.0.0.1"};
  if (kind == Kind::streamed) r.stream = true;
  if (kind == Kind::timeout) r.read_timeout = 0.1;
  if (kind == Kind::cut) r.decompress = true;
  if (kind == Kind::upload || kind == Kind::large) {
    r.method = "POST";
    r.has_body = true;
    if (kind == Kind::upload)
      r.upload = std::make_shared<Chunks>();
    else
      r.body = Payload::from_string(std::string(kLarge));
  }
  call->handle = pool.request(std::move(r), [call](std::shared_ptr<ClientResponse> resp, Error e) {
    Mine mine;
    if (e) return call->finish(std::move(e));
    if (!resp->stream) {
      call->body = resp->body;
      return call->finish({});
    }
    // From a thread that lets the body pile up first.
    std::thread([call, body = resp->stream] {
      std::this_thread::sleep_for(milliseconds(20));
      read_on(call, body);
    }).detach();
  });
  return call;
}

struct Site {
  std::mutex mu;
  std::vector<std::shared_ptr<Exchange>> held;
  void handle(const std::shared_ptr<Exchange>& ex) {
    if (ex->head.target == "/hold") {
      std::lock_guard lk(mu);
      held.push_back(ex);
    } else if (ex->head.target == "/stream") {
      ex->respond(200, {}, kStreamBody, nullptr);
    } else if (ex->head.target == "/cut") {
      // The start of a gzip body. What is wrong with it shows only when the stream ends.
      static constexpr char start[] = "\x1f\x8b\x08\0\0\0\0\0\0\x03\0\x05\0\xfa\xffhello";
      ex->respond(200, {{"content-encoding", "gzip"}}, Payload::from_string(std::string(start, sizeof(start) - 1)), nullptr);
    } else if (ex->body_complete) {
      ex->respond(200, {}, kSmallBody, nullptr);
    } else {
      drain(ex);
    }
  }
  static void drain(const std::shared_ptr<Exchange>& ex) {
    ex->read_body([ex](Payload, bool eof, Error e) {
      if (eof) return ex->respond(200, {}, kSmallBody, nullptr);
      if (!e) drain(ex);
    });
  }
  size_t holds() {
    std::lock_guard lk(mu);
    return held.size();
  }
  void release() {
    std::vector<std::shared_ptr<Exchange>> gone;
    std::lock_guard lk(mu);
    gone.swap(held);
  }
};

bool tells_of_memory(const Error& e) { return e.kind == ErrorKind::internal && e.message == "out of memory"; }

struct Shared {
  TempCert cert;
  std::shared_ptr<TlsContext> server_tls = server_quic_tls(cert), client_tls = client_quic_tls();
  std::shared_ptr<Engine> engine = Engine::create(2);
  Site site;
  TestServer server{engine, {}, [this](std::shared_ptr<Exchange> ex) { site.handle(ex); }, server_tls};
};

// True: an allocation failed.
bool run_one(Shared& shared, Kind kind, size_t nth, bool stays, Trouble& trouble) {
  PoolOptions o;
  o.tls = o.quic_tls = shared.client_tls;
  o.http3 = true;
  o.max_connections = 1;
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  auto pool = Pool::create(engine, o);

  // A server of its own where that is what happens to it, or how many streams it allows.
  std::shared_ptr<Engine> own_engine;
  auto site = std::make_shared<Site>();
  std::unique_ptr<TestServer> own;
  if (kind == Kind::goaway || kind == Kind::others || kind == Kind::quic_timer) {
    own_engine = Engine::create(1);
    ServerConfig cfg;
    if (kind == Kind::others) cfg.http3.max_streams_bidi = 1;
    own = std::make_unique<TestServer>(own_engine, cfg, [site](std::shared_ptr<Exchange> ex) { site->handle(ex); },
                                       shared.server_tls);
  }
  const uint16_t port = own ? own->port : shared.server.port;
  if (kind != Kind::fresh && kind != Kind::pinned) {
    auto before = send(*pool, port, Kind::kept);
    H3CHECK(before->ends() && !before->error);
  }

  std::vector<CallPtr> calls;
  if (kind == Kind::goaway || kind == Kind::given_up || kind == Kind::close) {
    calls.push_back(send(*pool, port, kind, "/hold"));
    std::this_thread::sleep_for(milliseconds(20));
  }
  on_io(io, [&] {
    t_failed = 0;
    t_fail_stays = stays;
    t_fail_in = nth;
    return true;
  });
  std::promise<void> stopped;
  switch (kind) {
    case Kind::given_up:
      calls[0]->handle->cancel();
      break;
    case Kind::close:
      pool->close();
      break;
    case Kind::goaway:
      own->server->stop(0.1, [&] { stopped.set_value(); });
      break;
    case Kind::timeout:
      calls.push_back(send(*pool, port, kind, "/hold"));
      break;
    case Kind::quic_timer:
      own_engine->at(0).submit([] { std::this_thread::sleep_for(milliseconds(150)); });
      calls.push_back(send(*pool, port, Kind::large));
      break;
    case Kind::others:
      for (int i = 0; i < 4; ++i) calls.push_back(send(*pool, port, kind));
      break;
    default:
      calls.push_back(send(*pool, port, kind, kind == Kind::streamed ? "/stream" : kind == Kind::cut ? "/cut" : "/"));
  }
  for (auto& call : calls)
    if (!call->ends()) trouble.emplace_back("a request doesn't end", nth);
  if (kind == Kind::goaway || kind == Kind::given_up || kind == Kind::close || kind == Kind::timeout)
    std::this_thread::sleep_for(milliseconds(30));  // for what comes after the end of the request
  const bool hit = on_io(io, [] {
    t_fail_in = 0;
    t_fail_stays = false;
    return t_failed != 0;
  });
  if (kind == Kind::goaway && stopped.get_future().wait_for(seconds(4)) != std::future_status::ready)
    H3CHECK(false);
  for (auto& call : calls) {
    if (call->results == 0) continue;
    if (call->results > 1) trouble.emplace_back("a request ended twice", nth);
    const Error& e = call->error;
    if (e && tells_of_memory(e) && hit) continue;
    bool right;
    switch (kind) {
      case Kind::given_up: right = e.kind == ErrorKind::cancelled; break;
      case Kind::timeout: right = e.kind == ErrorKind::timeout; break;
      case Kind::goaway:
      case Kind::close: right = bool(e); break;
      case Kind::cut:  // without memory for its text the error keeps its kind
        right = e.kind == ErrorKind::protocol &&
                (e.message == "truncated compressed response body" || (hit && e.message == Error::kNoMemory));
        break;
      default: right = !e && call->body == (kind == Kind::streamed ? kStream : kSmall);
    }
    if (!right) {
      std::fprintf(stderr, "%s, %zu: %s\n", name(kind), nth, e.message.c_str());
      trouble.emplace_back("wrong end of a request", nth);
    }
  }
  if (kind != Kind::close) {
    auto next = send(*pool, shared.server.port, Kind::kept);
    if (!next->ends() || next->error || next->body != kSmall) {
      std::fprintf(stderr, "%s, %zu: next: %s\n", name(kind), nth, next->results ? next->error.message.c_str() : "waits");
      trouble.emplace_back("the next request fails", nth);
    }
  }
  pool->close();
  site->release();
  if (own && kind != Kind::goaway) own->stop(0);
  pool.reset();
  engine->stop();
  if (own_engine) own_engine->stop();
  return hit;
}

}  // namespace

int main(int argc, char** argv) {
  Shared shared;
  std::vector<std::unique_ptr<wh::test::NomemCase>> cases;
  for (int k = 0; k <= static_cast<int>(Kind::cut); ++k)
    for (const bool stays : {false, true}) {
      const Kind kind = static_cast<Kind>(k);
      cases.push_back(std::make_unique<wh::test::NomemCase>(name(kind), stays, [&shared, kind, stays](size_t nth, Trouble& t) {
        return run_one(shared, kind, nth, stays, t);
      }));
    }
  H3CHECK(wh::test::run_nomem_cases(cases, argc, argv));
  shared.site.release();
  shared.server.stop(0);
  shared.engine->stop();
  return finish("test_h3_client_nomem");
}
