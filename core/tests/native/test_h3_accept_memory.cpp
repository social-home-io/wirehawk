// A QUIC connection for whose slots (ServerLimits::max_connections and
// max_connections_per_client) there is no memory: its datagram is lost, but
// neither a slot nor the listener.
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
  TestServer srv(engine, cfg, [](std::shared_ptr<Exchange> ex) { ex->respond(200, {}, {}, nullptr); },
                 server_quic_tls(cert));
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
  return finish("test_h3_accept_memory");
}
