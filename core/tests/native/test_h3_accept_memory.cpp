// A QUIC connection for whose slots (ServerLimits::max_connections and
// max_connections_per_client) there is no memory: its datagram is lost, but
// neither a slot nor the listener. And a connection that is closed by force
// (the deadline of a stop) without memory for what the close tells: it leaves
// the books all the same. And the calls of a handler without memory: whoever
// waits for one is told how it ended.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>

#include "test_alloc_fail.hpp"
#include "test_h3_common.hpp"

using namespace wh;
using namespace wh::h3test;
using wh::test::t_allocations;
using wh::test::t_fail_in;
using wh::test::t_failed;
using wh::test::t_on_allocation;

namespace {

template <class Pred>
bool wait_for(Pred pred, int timeout_ms = 5000) {
  auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (!pred()) {
    if (std::chrono::steady_clock::now() >= deadline) return false;
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  return true;
}

// A client that sends QUIC packets by hand. The server looks for a slot before
// it decrypts anything, so what is in them doesn't matter.
struct RawClient {
  int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  explicit RawClient(uint16_t port) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    H3CHECK(::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0);
  }
  ~RawClient() { ::close(fd); }
  RawClient(const RawClient&) = delete;
  RawClient& operator=(const RawClient&) = delete;

  void send_initial(const std::string& dcid, const std::string& token) {
    auto varint2 = [](size_t n) {
      return std::string{static_cast<char>(0x40 | (n >> 8)), static_cast<char>(n & 0xff)};
    };
    std::string p("\xc0\x00\x00\x00\x01", 5);  // Initial, QUIC v1
    p += static_cast<char>(dcid.size());
    p += dcid;
    p += '\x08';
    p += "clientid";
    p += varint2(token.size());
    p += token;
    p += varint2(1200 - p.size() - 2);
    p.resize(1200, '\x55');
    H3CHECK(::send(fd, p.data(), p.size(), 0) == static_cast<ssize_t>(p.size()));
  }

  // The connection id and the token of the server's Retry.
  bool receive_retry(std::string& scid, std::string& token) {
    pollfd pf{fd, POLLIN, 0};
    char buf[2048];
    if (::poll(&pf, 1, 5000) <= 0) return false;
    ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
    if (n < 7 || (static_cast<uint8_t>(buf[0]) & 0xf0) != 0xf0) return false;
    std::string_view p(buf, static_cast<size_t>(n));
    p.remove_prefix(5);
    p.remove_prefix(1 + static_cast<uint8_t>(p[0]));
    const size_t len = static_cast<uint8_t>(p[0]);
    if (p.size() < 1 + len + 16) return false;
    scid = p.substr(1, len);
    token = p.substr(1 + len, p.size() - 1 - len - 16);  // the integrity tag is last
    return true;
  }
};

// ---- allocations of the server's I/O thread
std::atomic<ConnectionLimiter*> g_connections{nullptr};
thread_local size_t t_global_slot = 0;  // the first allocation after the last global slot was counted

void note_global_slot() {
  if (!t_global_slot && g_connections.load()->full()) t_global_slot = t_allocations;
}

struct Case {
  bool client_limit;  // max_connections_per_client is on
  bool token;         // the client has verified its address
};

// Sends a new connection's Initial to a new server with max_connections=1 and
// lets the `fail`th allocation from then on fail (0: none). Every server does
// the same up to there, so the numbers are the same each time. Returns the
// number of the allocation for the global slot, or 0 if it doesn't get there.
size_t accept_one(const TempCert& cert, const Case& c, size_t fail) {
  auto engine = Engine::create(1);
  auto client_engine = Engine::create(1);
  IoThread& io = engine->at(0);
  ServerConfig cfg;
  cfg.limits.max_connections = 1;
  // Clients without a token get half of the slots: with one, that is none.
  const size_t per_client = !c.client_limit ? 0 : c.token ? 1 : 2;
  cfg.limits.max_connections_per_client = per_client;
  if (c.token && !c.client_limit) h3::set_retry_threshold(0);
  TestServer srv(
      engine, cfg, [](std::shared_ptr<Exchange> ex) { ex->respond(200, {}, {}, nullptr); }, server_quic_tls(cert));
  auto& connections = *srv.server->core()->connections;
  auto& clients = *srv.server->core()->clients;
  RawClient raw(srv.port);
  std::string dcid = "serverid", token;
  if (c.token) {
    raw.send_initial(dcid, token);
    H3CHECK(raw.receive_retry(dcid, token));
    H3CHECK(!connections.full());
  }
  g_connections = &connections;
  on_io(io, [&] {
    t_allocations = t_failed = t_global_slot = 0;
    t_on_allocation = note_global_slot;
    t_fail_in = fail;
    return true;
  });
  raw.send_initial(dcid, token);
  H3CHECK(wait_for([&] { return on_io(io, [&] { return fail ? t_failed == 1 : t_global_slot != 0; }); }));
  const size_t global_slot = on_io(io, [] {
    t_on_allocation = nullptr;
    t_fail_in = 0;
    return t_global_slot;
  });
  if (fail) {
    // Every slot is free again ...
    H3CHECK(!connections.full());
    H3CHECK(srv.server->connection_count() == 0);
    if (per_client) {
      std::vector<ClientLimiter::SlotPtr> slots(per_client);
      for (auto& s : slots) H3CHECK(clients.acquire(asio::ip::address_v4::loopback(), s));
    }
    // ... and the listener goes on: the only slot is there for the next one.
    auto r = connect(client_engine->at(0), srv.port, client_quic_tls(cert.cert_pem()), std::make_shared<Owner>());
    if (r.err) std::fprintf(stderr, "connect: %s\n", r.err.message.c_str());
    H3CHECK(!r.err && r.conn);
    if (r.conn) {
      auto got = request_async(client_engine->at(0), r.conn, make_req(srv.port, "GET", "/")).get();
      H3CHECK(!got.err && got.resp && got.resp->status == 200);
      H3CHECK(connections.full());
      r.conn->close();
      H3CHECK(wait_for([&] { return !connections.full(); }));
    }
  }
  h3::set_retry_threshold(128);
  srv.stop(0);
  return global_slot;
}

// How many allocations the per-client slot of a new client takes.
size_t client_slot_allocations() {
  ServerLimits l;
  l.max_connections_per_client = 1;
  auto clients = std::make_shared<ClientLimiter>(l);
  ClientLimiter::SlotPtr slot;
  const auto a = asio::ip::address_v4::loopback();
  const size_t before = t_allocations;
  H3CHECK(clients->acquire(a, slot));
  return t_allocations - before;
}

// A request is open on an HTTP/3 connection when the server's stop comes to its deadline; the
// `fail`th allocation of the forced close fails. True: one did.
// `stays`: and every one after it, until the connection is gone.
bool force_one(const TempCert& cert, size_t fail, bool stays) {
  auto engine = Engine::create(1);
  auto client_engine = Engine::create(1);
  IoThread& io = engine->at(0);
  static std::shared_ptr<Exchange> held;  // the loop's
  ServerConfig cfg;
  cfg.limits.max_connections = 1;
  cfg.limits.max_connections_per_client = 1;
  h3::set_retry_threshold(128);
  TestServer srv(engine, cfg, [](std::shared_ptr<Exchange> ex) { held = std::move(ex); }, server_quic_tls(cert));
  auto& connections = *srv.server->core()->connections;
  auto& clients = *srv.server->core()->clients;
  // An owner is told of the deadline after the connections were asked to close, on the thread
  // that closes them: the allocations that fail from there on are those of the close.
  AdoptedListenSpec spec;
  uint32_t id = 0;
  H3CHECK(!srv.server->open_adopted(spec, id));
  ListenerOwner owner;
  owner.force = [fail, stays](Forced) {
    wh::test::t_fail_stays = stays;
    t_fail_in = fail;
  };
  std::shared_ptr<ListenerHold> hold;
  H3CHECK(srv.server->core()->own(id, owner, hold) == Owned::taken);
  auto r = connect(client_engine->at(0), srv.port, client_quic_tls(cert.cert_pem()), std::make_shared<Owner>());
  H3CHECK(!r.err && r.conn);
  if (!r.conn) return false;
  auto answer = request_async(client_engine->at(0), r.conn, make_req(srv.port, "GET", "/"));
  H3CHECK(wait_for([&] { return on_io(io, [] { return held != nullptr; }); }));
  H3CHECK(srv.server->connection_count() == 1);
  std::promise<void> stopped;
  auto done = stopped.get_future();
  srv.server->stop(0.05, [&] { stopped.set_value(); });
  const bool gone = wait_for([&] { return srv.server->connection_count() == 0; }, 3000);
  H3CHECK(gone);
  bool hit = false;
  {
    std::promise<void> p;
    std::function<void()> again = [&] {
      hit = t_failed != 0;
      t_failed = 0;
      t_fail_in = 0;
      wh::test::t_fail_stays = false;
      held.reset();
      p.set_value();
    };
    for (;;) {
      try {
        io.submit_kept(again);
        break;
      } catch (const std::bad_alloc&) {
      }
    }
    p.get_future().wait();
  }
  H3CHECK(wait_for([&] { return !connections.full(); }, 3000));
  ClientLimiter::SlotPtr slot;
  H3CHECK(wait_for([&] { return clients.acquire(asio::ip::address_v4::loopback(), slot); }, 3000));
  slot.reset();
  hold.reset();
  H3CHECK(done.wait_for(std::chrono::seconds(3)) == std::future_status::ready);
  r.conn->close();
  (void)answer.wait_for(std::chrono::seconds(3));
  client_engine->stop();
  engine->stop();
  return hit && gone;
}

// What a handler does with an HTTP/3 request, each call with a callback that somebody waits for.
enum class Calls { whole, streamed, file, read };

// The calls of a handler run on the loop, and the `fail`th allocation in them fails (`stays`: and every
// one after it). Each call throws or is answered, once. True: one failed.
bool tell_one(const TempCert& cert, Calls calls, size_t fail, bool stays) {
  auto engine = Engine::create(1);
  auto client_engine = Engine::create(1);
  IoThread& io = engine->at(0);
  static std::shared_ptr<Exchange> held;  // the loop's
  TestServer srv(
      engine, ServerConfig{}, [](std::shared_ptr<Exchange> ex) { held = std::move(ex); }, server_quic_tls(cert));
  auto r = connect(client_engine->at(0), srv.port, client_quic_tls(cert.cert_pem()), std::make_shared<Owner>());
  H3CHECK(!r.err && r.conn);
  if (!r.conn) return false;
  auto req = make_req(srv.port, calls == Calls::read ? "POST" : "GET", "/");
  if (calls == Calls::read) req.body = Payload::from_string(std::string(100'000, 'u'));
  auto answer = request_async(client_engine->at(0), r.conn, std::move(req));
  H3CHECK(wait_for([&] { return on_io(io, [] { return held != nullptr; }); }));
  std::string path = "/tmp/wh-h3-nomem-XXXXXX";
  std::shared_ptr<FileBody> file;
  if (calls == Calls::file) {
    const int fd = ::mkstemp(path.data());
    H3CHECK(fd >= 0 && ::ftruncate(fd, 200'000) == 0);
    ::unlink(path.c_str());
    file = std::make_shared<FileBody>(fd, 0, 200'000, size_t{65536});
  }
  // The loop's: how often each call was answered, and whether it threw.
  struct Asked {
    int times = 0;
    bool threw = false;
  };
  Asked asked[3];
  const auto told = [&asked](int i) { return [&asked, i](Error) { ++asked[i].times; }; };
  const bool hit = on_io(io, [&] {
    const auto call = [&](int i, auto op) {
      try {
        op();
      } catch (const std::bad_alloc&) {
        asked[i].threw = true;
      }
    };
    // Made before: they are the caller's.
    Exchange::DoneCb done[3] = {told(0), told(1), told(2)};
    std::function<void(Payload, bool, Error)> got = [&asked](Payload, bool, Error) { ++asked[0].times; };
    Payload body[2] = {Payload::from_string(std::string(300'000, 'b')),
                       Payload::from_string(std::string(300'000, 'b'))};
    const Headers head{{"Content-Length", "200000"}};
    t_failed = 0;
    wh::test::t_fail_stays = stays;
    t_fail_in = fail;
    switch (calls) {
      case Calls::whole: call(0, [&] { held->respond(200, {}, std::move(body[0]), std::move(done[0])); }); break;
      case Calls::streamed:
        call(0, [&] { held->start_response(200, {}, std::move(done[0])); });
        call(1, [&] { held->write(std::move(body[0]), std::move(done[1])); });
        call(2, [&] { held->write(std::move(body[1]), std::move(done[2])); });
        break;
      case Calls::file: call(0, [&] { held->respond_file(200, head, std::move(file), std::move(done[0])); }); break;
      case Calls::read: call(0, [&] { held->read_body(std::move(got)); }); break;
    }
    t_fail_in = 0;
    wh::test::t_fail_stays = false;
    return t_failed != 0;
  });
  const int n = calls == Calls::streamed ? 3 : 1;
  const auto settled = [&] {
    return on_io(io, [&] { return std::all_of(asked, asked + n, [](const Asked& a) { return a.times || a.threw; }); });
  };
  if (hit) H3CHECK(wait_for(settled));  // (without a failure, a client that does not read may keep a write waiting)
  // What failed may have reset the stream already. Once that is over, an abort doesn't reach the connection.
  const bool attached = on_io(io, [] {
    const bool was = held && held->attached();
    if (held) held->abort(true);
    held.reset();
    return was;
  });
  H3CHECK(wait_for(settled));
  if (!attached) r.conn->close();
  H3CHECK(wait_for([&] { return srv.server->connection_count() == 0; }));
  // With memory for it the client is told as well. Without, it finds out by its own idle timeout.
  if (!stays) H3CHECK(answer.wait_for(std::chrono::seconds(5)) == std::future_status::ready);
  on_io(io, [&] {
    for (int i = 0; i < n; ++i) H3CHECK(asked[i].times + asked[i].threw == 1);
    return true;
  });
  r.conn->close();
  srv.stop(0);
  client_engine->stop();
  engine->stop();
  return hit;
}

}  // namespace

int main() {
  TempCert cert;
  const size_t client_slot = client_slot_allocations();
  H3CHECK(client_slot >= 2);  // an entry for the client, and the slot
  for (bool token : {false, true}) {
    std::fprintf(stderr, "[%s]\n", token ? "address verified by a Retry" : "address not verified");
    const size_t alone = accept_one(cert, {false, token}, 0);
    const size_t global = accept_one(cert, {true, token}, 0);
    H3CHECK(alone > 0);
    // So those of the client's slot come right before the one of the global slot.
    H3CHECK(global == alone + client_slot);
    if (global != alone + client_slot) break;
    H3CHECK(accept_one(cert, {false, token}, alone) == alone);
    for (size_t nth = alone; nth < global; ++nth) H3CHECK(accept_one(cert, {true, token}, nth) == 0);
    H3CHECK(accept_one(cert, {true, token}, global) == global);
  }
  std::fprintf(stderr, "[a forced close]\n");
  size_t forced = 0;
  for (const bool stays : {false, true}) {
    forced = 0;
    for (size_t nth = 1; nth < 100 && force_one(cert, nth, stays); ++nth) ++forced;
    std::fprintf(stderr, "%zu allocations of a forced close failed %s\n", forced,
                 stays ? "with all that followed" : "in turn");
    H3CHECK(forced >= 1 && forced < 99);
  }
  std::fprintf(stderr, "[whoever waits is told]\n");
  const std::pair<Calls, const char*> all[] = {{Calls::whole, "an answer"},
                                               {Calls::streamed, "a streamed answer"},
                                               {Calls::file, "a file"},
                                               {Calls::read, "a read"}};
  for (const auto& [calls, name] : all)
    for (const bool stays : {false, true}) {
      size_t failed = 0;
      for (size_t nth = 1; nth < 200 && tell_one(cert, calls, nth, stays); ++nth) ++failed;
      std::fprintf(stderr, "%zu allocations of %s failed %s\n", failed, name,
                   stays ? "with all that followed" : "in turn");
      H3CHECK(failed >= 1 && failed < 199);
    }
  return finish("test_h3_accept_memory");
}
