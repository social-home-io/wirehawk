// SPDX-License-Identifier: MPL-2.0
// The connector (src/tunnel.cpp) against a host in memory (test_host.hpp), for the sanitizers: every
// path of the connector's own code with each step in the test's hand. What it does on a real server
// and against a real SniTun server is in tests/test_snitun_connector.py.
#include <poll.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string>
#include <thread>
#include <vector>

#include "test_host.hpp"
#include "tunnel.hpp"

#include "snitun/error.hpp"

// The allocations of the whole program, so that a test can let the plugin's fail (test_host.hpp).
// Not with clang's ThreadSanitizer, whose runtime has these operators itself: there the test that
// needs them says that it did not run.
#if defined(__clang__) && defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define WH_NO_ALLOCATION_TEST 1
#endif
#endif
#ifndef WH_NO_ALLOCATION_TEST
void* operator new(std::size_t size) {
  if (testhost::allocation_fails()) throw std::bad_alloc();
  if (void* memory = std::malloc(size != 0 ? size : 1)) return memory;
  throw std::bad_alloc();
}
void* operator new(std::size_t size, const std::nothrow_t&) noexcept {
  return testhost::allocation_fails() ? nullptr : std::malloc(size != 0 ? size : 1);
}
void* operator new[](std::size_t size) { return operator new(size); }
void* operator new[](std::size_t size, const std::nothrow_t& tag) noexcept { return operator new(size, tag); }
void operator delete(void* memory) noexcept { std::free(memory); }
void operator delete(void* memory, std::size_t) noexcept { std::free(memory); }
void operator delete(void* memory, const std::nothrow_t&) noexcept { std::free(memory); }
void operator delete[](void* memory) noexcept { std::free(memory); }
void operator delete[](void* memory, std::size_t) noexcept { std::free(memory); }
void operator delete[](void* memory, const std::nothrow_t&) noexcept { std::free(memory); }
#endif

namespace {

using testhost::Peer;
using testhost::World;
using whsnitun::Counters;
using whsnitun::Phase;
using whsnitun::State;
using Ms = std::chrono::milliseconds;

int failures = 0;

#define CHECK(cond)                                                            \
  do {                                                                         \
    if (!(cond)) {                                                             \
      ++failures;                                                              \
      std::fprintf(stderr, "  FAILED %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    }                                                                          \
  } while (0)
#define CHECK_EQ(a, b)                                                                                       \
  do {                                                                                                       \
    const long long va_ = static_cast<long long>(a), vb_ = static_cast<long long>(b);                        \
    if (va_ != vb_) {                                                                                        \
      ++failures;                                                                                            \
      std::fprintf(stderr, "  FAILED %s:%d: %s == %s (%lld, %lld)\n", __FILE__, __LINE__, #a, #b, va_, vb_); \
    }                                                                                                        \
  } while (0)

constexpr int e_connect_timeout = static_cast<int>(snitun::errc::connect_timeout);
constexpr int e_connection_lost = static_cast<int>(snitun::errc::connection_lost);
constexpr int e_ping_timeout = static_cast<int>(snitun::errc::ping_timeout);
constexpr int e_stopped = static_cast<int>(snitun::errc::stopped);
constexpr std::size_t MiB = 1024 * 1024;

snitun::Secret secret(const std::string& bytes) {
  return snitun::Secret({reinterpret_cast<const std::byte*>(bytes.data()), bytes.size()});
}

whsnitun::ConnectArgs args(unsigned version, const std::string& token = "gAAAAA-token") {
  whsnitun::ConnectArgs out;
  out.host = "tunnel.test";
  out.port = 443;
  out.timeout_ms = 30000;
  out.credentials.token = secret(token);
  out.credentials.aes_key = secret(std::string(32, 'k'));
  out.credentials.aes_iv = secret(std::string(16, 'i'));
  out.credentials.protocol_version = version;
  return out;
}

std::string id_of(unsigned n) {
  std::string id(16, '\0');
  std::snprintf(id.data(), id.size(), "chan-%08u", n);
  return id;
}

const std::string v4 = std::string("\xc0\x00\x02\x07", 4);  // 192.0.2.7

struct Rig {
  World world;
  wh_connector_ref ref{WH_CONNECTOR_REF_SIZE_1_0, 0, &testhost::table, &world};
  whsnitun::Handle* handle = nullptr;

  explicit Rig(bool wake = false, std::uint32_t listener_flags = WH_LISTENER_TLS,
               std::uint32_t write_timeout_ms = 30000) {
    world.listener_flags = listener_flags;
    world.write_timeout_ms = write_timeout_ms;
    const int rc = whsnitun::attach(&ref, wake, &handle);
    if (rc != WH_OK) {
      std::fprintf(stderr, "attach: %d\n", rc);
      std::abort();
    }
  }
  ~Rig() {
    if (handle != nullptr) whsnitun::destroy(handle);
    // The end of the attachment is on its way to the I/O thread: the plugin's context is freed there.
    world.until([&] { return world.ends.load() == 1; });
    CHECK_EQ(world.ends.load(), 1);
    CHECK(world.att != nullptr && world.att->released.load());  // release(), not detach(): the handle is given up
    CHECK_EQ(world.wrong_thread.load(), 0);
    CHECK_EQ(world.broken_rule.load(), 0);
  }

  /// Waits until the state fits, for at most 5 seconds.
  template <class Pred>
  State wait(Pred pred) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    for (;;) {
      const State state = whsnitun::state(handle);
      if (pred(state) || std::chrono::steady_clock::now() >= deadline) return state;
      whsnitun::wait(handle, state.serial, 100);
    }
  }
  State wait_phase(Phase phase) {
    return wait([&](const State& state) { return state.phase == phase; });
  }
  std::uint64_t connect(unsigned version) {
    std::uint64_t attempt = 0;
    CHECK_EQ(whsnitun::connect(handle, args(version), &attempt), WH_OK);
    return attempt;
  }
  bool up(unsigned version) {
    connect(version);
    return wait_phase(Phase::connected).phase == Phase::connected;
  }
  std::uint64_t counter(unsigned which) { return whsnitun::counters(handle).value[which]; }
  /// Ends the attempt or the tunnel there is.
  int stop() { return whsnitun::disconnect(handle, whsnitun::state(handle).attempt); }
  /// Waits until on_start() has run: tasks of post() run from then on.
  void started() {
    world.until([&] { return world.att != nullptr && world.att->started; });
  }

  /// The peer opens a channel; returns the connection the connector made for it (0: none).
  std::uint64_t open(const std::string& id, unsigned version, const std::string& address = v4) {
    std::size_t before = 0, asked = 0;
    world.run([&] {
      before = world.next_handle;
      asked = world.conn_open_results.size();
      world.peer_send(Peer::open(id, address, version));
    });
    // Either a connection, or a refusal on the wire.
    world.until([&] { return world.next_handle != before || world.peer.count(testhost::type_close, id) != 0; });
    std::uint64_t conn = 0;
    world.run([&] {
      if (world.next_handle != before && world.conns.count(world.next_handle) != 0) conn = world.next_handle;
    });
    (void)asked;
    return conn;
  }
};

// ---- the tests

void requests_on_every_version() {
  for (unsigned version = 0; version <= 2; ++version) {
    Rig rig;
    rig.world.run([&] { rig.world.echo = true; });
    CHECK(rig.up(version));
    rig.world.run([&] {
      CHECK(rig.world.peer.answer_ok);
      CHECK(rig.world.peer.token == "gAAAAA-token");
    });
    const std::string id = id_of(1);
    const std::uint64_t conn = rig.open(id, version);
    CHECK(conn != 0);
    rig.world.run([&] {
      const testhost::Conn& c = rig.world.conns.at(conn);
      CHECK_EQ(c.remote.family, WH_IPV4);
      CHECK(std::memcmp(c.remote.bytes, v4.data(), 4) == 0);
      CHECK_EQ(c.remote.port, 0);
      // In pieces that split every header.
      rig.world.peer_send(Peer::payload(id, "hello ") + Peer::payload(id, "tunnel"), 7);
    });
    CHECK(rig.world.until([&] { return rig.world.peer.data[id] == "hello tunnel"; }));
    rig.world.run([&] { rig.world.peer_send(Peer::header(id, testhost::type_close, 0)); });
    CHECK(rig.world.until([&] { return rig.world.conns.empty(); }));
    CHECK_EQ(rig.world.conns_closed, 1);
    CHECK(rig.world.until([&] { return rig.counter(Counters::channels_open) == 0; }));
    CHECK_EQ(rig.counter(Counters::channels_opened), 1);
    CHECK_EQ(rig.counter(Counters::bytes_received), 12);
    CHECK_EQ(rig.counter(Counters::bytes_sent), 12);
  }
}

void an_ipv6_caller() {
  Rig rig;
  CHECK(rig.up(2));
  std::string v6(16, '\0');
  v6[0] = 0x20, v6[1] = 0x01, v6[2] = 0x0d, v6[3] = static_cast<char>(0xb8), v6[15] = 9;
  const std::uint64_t conn = rig.open(id_of(1), 2, v6);
  CHECK(conn != 0);
  rig.world.run([&] {
    const testhost::Conn& c = rig.world.conns.at(conn);
    CHECK_EQ(c.remote.family, WH_IPV6);
    CHECK(std::memcmp(c.remote.bytes, v6.data(), 16) == 0);
  });
}

void many_channels_reuse_their_slots() {
  Rig rig;
  rig.world.run([&] { rig.world.echo = true; });
  CHECK(rig.up(1));
  for (unsigned round = 0; round < 50; ++round) {
    std::vector<std::string> ids;
    rig.world.run([&] {
      std::string wire;
      for (unsigned i = 0; i < 8; ++i) {
        ids.push_back(id_of(round * 8 + i + 1));
        wire += Peer::open(ids.back(), v4, 1) + Peer::payload(ids.back(), ids.back());
      }
      rig.world.peer_send(wire, 100);
    });
    CHECK(rig.world.until([&] {
      for (const std::string& id : ids) {
        if (rig.world.peer.data[id] != id) return false;
      }
      return true;
    }));
    rig.world.run([&] {
      // Half are closed by the caller, half by the handler.
      std::string wire;
      unsigned n = 0;
      std::vector<std::uint64_t> server_side;
      for (const auto& [conn, c] : rig.world.conns) {
        if (n++ % 2 == 0) server_side.push_back(conn);
      }
      for (const std::uint64_t conn : server_side) rig.world.conn_closed(conn, 0);
      for (const std::string& id : ids) wire += Peer::header(id, testhost::type_close, 0);
      rig.world.peer_send(wire);
    });
    CHECK(rig.world.until([&] { return rig.world.conns.empty(); }));
  }
  CHECK_EQ(rig.world.conns_closed, 400);
  CHECK(rig.world.until([&] { return rig.counter(Counters::channels_opened) == 400; }));
  CHECK_EQ(rig.counter(Counters::channels_open), 0);
}

void a_response_is_one_write() {
  Rig rig;
  CHECK(rig.up(1));
  const std::string id = id_of(1);
  const std::string other = id_of(2);
  const std::uint64_t conn = rig.open(id, 1);
  const std::uint64_t second = rig.open(other, 1);
  std::size_t before = 0;
  rig.world.run([&] {
    before = rig.world.writes;
    // As the server hands a response over: its head, then its body; and another caller's response in
    // the same turn of the loop.
    rig.world.conn_send(conn, "HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\n");
    rig.world.conn_send(conn, "body");
    rig.world.conn_send(second, "more");
    CHECK_EQ(rig.world.writes, before);  // not from inside the calls
  });
  CHECK(rig.world.until([&] { return rig.world.peer.data[other] == "more"; }));
  rig.world.run([] {});
  rig.world.run([&] {
    CHECK_EQ(rig.world.writes, before + 1);
    CHECK(rig.world.peer.data[id] == "HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nbody");
    // The end of a connection and what was written just before it leave together as well; the
    // session sends the channel's Close when that data is on the wire, in a write of its own.
    before = rig.world.writes;
    rig.world.conn_send(second, "last");
    rig.world.conn_closed(second, 0);
    CHECK_EQ(rig.world.writes, before);
  });
  CHECK(rig.world.until([&] { return rig.world.conns.count(second) == 0; }));
  rig.world.run([&] {
    CHECK_EQ(rig.world.writes, before + 2);
    CHECK(rig.world.peer.data[other] == "morelast");
    CHECK_EQ(rig.world.peer.count(testhost::type_close, other), 1);
  });
}

void a_handler_that_finishes_has_its_output_sent_first() {
  Rig rig;
  CHECK(rig.up(1));
  const std::string id = id_of(1);
  const std::uint64_t conn = rig.open(id, 1);
  const std::string body(100 * 1024, 'r');
  rig.world.run([&] {
    rig.world.hold_writes = true;
    rig.world.conn_send(conn, body);
    rig.world.conn_closed(conn, 0);
  });
  rig.world.run([] {});
  rig.world.run([&] {
    // Not closed while its bytes are not on the wire: until then it keeps its place in the limits.
    CHECK_EQ(rig.world.conns.count(conn), 1);
    CHECK_EQ(rig.world.peer.count(testhost::type_close, id), 0);
  });
  CHECK(rig.world.until([&] {
    rig.world.release_write();
    return rig.world.conns.empty();
  }));
  rig.world.run([&] {
    CHECK(rig.world.peer.data[id] == body);
    CHECK_EQ(rig.world.peer.count(testhost::type_close, id), 1);
    CHECK(rig.world.peer.frames.back().type == testhost::type_close);
  });
}

void a_reset_connection_is_closed_at_once() {
  Rig rig;
  CHECK(rig.up(1));
  const std::string id = id_of(1);
  const std::uint64_t conn = rig.open(id, 1);
  rig.world.run([&] {
    rig.world.hold_writes = true;
    rig.world.conn_send(conn, std::string(100 * 1024, 'r'));
    rig.world.conn_closed(conn, 1);
    CHECK(rig.world.conns.empty());  // inside the call
  });
  CHECK(rig.world.until([&] {
    rig.world.release_write();
    return rig.world.peer.count(testhost::type_close, id) == 1;
  }));
  rig.world.run([&] { CHECK(rig.world.peer.data[id].size() < 100 * 1024); });
}

void a_slow_tunnel_pauses_the_handler() {
  Rig rig;
  CHECK(rig.up(1));
  const std::string id = id_of(1);
  const std::string other = id_of(2);
  const std::uint64_t conn = rig.open(id, 1);
  const std::uint64_t quiet = rig.open(other, 1);
  std::string body(4 * 1024 * 1024, '\0');
  for (std::size_t i = 0; i < body.size(); ++i) body[i] = static_cast<char>(i * 31 + (i >> 12));
  rig.world.run([&] {
    rig.world.hold_writes = true;
    rig.world.conn_send(conn, body);
  });
  rig.world.run([] {});
  rig.world.run([&] {
    const testhost::Conn& c = rig.world.conns.at(conn);
    CHECK(c.paused);
    // The pause comes with the call that crosses the session's high-water mark (256 KiB): one piece
    // of the server (64 KiB) above it, and what the write in flight took with it.
    CHECK(c.delivered >= 256 * 1024);
    CHECK(c.delivered <= 256 * 1024 + 2 * 64 * 1024);
    CHECK(!rig.world.conns.at(quiet).paused);  // only the one that is ahead
    CHECK_EQ(rig.world.pauses, 1);
  });
  CHECK(rig.world.until([&] {
    rig.world.release_write();
    return rig.world.peer.data[id].size() == body.size();
  }));
  rig.world.run([&] {
    CHECK(rig.world.peer.data[id] == body);
    CHECK(rig.world.resumes >= 1);
    CHECK_EQ(rig.world.pauses, rig.world.resumes);
    CHECK(!rig.world.conns.at(conn).paused);
    CHECK_EQ(rig.world.conns.size(), 2);  // never closed for being ahead
  });
}

void a_slow_handler_pauses_the_server() {
  for (unsigned version = 0; version <= 2; ++version) {
    Rig rig;
    CHECK(rig.up(version));
    const std::string id = id_of(1);
    const std::uint64_t conn = rig.open(id, version);
    rig.world.run([&] { rig.world.conn_input_wanted(conn, 0); });
    // Version 0 has no way to say it: nothing goes on the wire, and the bytes are taken as they come.
    const std::size_t expected = version == 0 ? 0 : 1;
    CHECK(rig.world.until([&] { return rig.world.peer.count(testhost::type_pause, id) == expected; }));
    rig.world.run([&] { rig.world.peer_send(Peer::payload(id, "still taken")); });
    CHECK(rig.world.until([&] { return rig.world.conns.at(conn).fed == "still taken"; }));
    rig.world.run([&] { rig.world.conn_input_wanted(conn, 1); });
    CHECK(rig.world.until([&] { return rig.world.peer.count(testhost::type_resume, id) == expected; }));
    rig.world.run([] {});
    rig.world.run([&] {
      CHECK_EQ(rig.world.peer.count(testhost::type_pause, id), expected);
      CHECK_EQ(rig.world.sock_closes, 0);
    });
  }
}

void refused_callers_are_told_and_counted() {
  Rig rig;
  CHECK(rig.up(1));
  rig.world.run([&] { rig.world.conn_open_result = WH_E_LIMIT; });
  CHECK_EQ(rig.open(id_of(1), 1), 0);
  rig.world.run([&] { rig.world.conn_open_result = WH_E_ADDRESS; });
  CHECK_EQ(rig.open(id_of(2), 1), 0);
  rig.world.run([&] { rig.world.conn_open_result = WH_E_NOMEM; });
  CHECK_EQ(rig.open(id_of(3), 1), 0);
  rig.world.run([&] { rig.world.conn_open_result = WH_OK; });

  snitun::AccessList list;
  list.action = snitun::AccessList::Action::block;
  snitun::Address ten;
  ten.bytes[0] = 10;
  list.networks.push_back(*snitun::Network::make(ten, 8));
  CHECK_EQ(whsnitun::set_access_list(rig.handle, list), WH_OK);
  rig.world.run([] {});
  CHECK_EQ(rig.open(id_of(4), 1, std::string("\x0a\x01\x02\x03", 4)), 0);
  CHECK(rig.open(id_of(5), 1) != 0);
  // Data for a caller that was refused goes nowhere.
  rig.world.run([&] { rig.world.peer_send(Peer::payload(id_of(4), "nobody")); });
  CHECK_EQ(whsnitun::set_access_list(rig.handle, std::nullopt), WH_OK);
  rig.world.run([] {});
  CHECK(rig.open(id_of(6), 1, std::string("\x0a\x01\x02\x03", 4)) != 0);

  rig.world.run([&] {
    for (unsigned n = 1; n <= 4; ++n) CHECK_EQ(rig.world.peer.count(testhost::type_close, id_of(n)), 1);
    CHECK_EQ(rig.world.conn_open_results.size(), 5);  // the access list is asked before the server
    CHECK_EQ(rig.world.conns.size(), 2);
    CHECK_EQ(rig.world.sock_closes, 0);
  });
  CHECK(rig.world.until([&] { return rig.counter(Counters::refused_access) == 1; }));
  CHECK_EQ(rig.counter(Counters::refused_limit), 2);
  CHECK_EQ(rig.counter(Counters::refused_address), 1);
  CHECK_EQ(rig.counter(Counters::refused_closing), 0);
  CHECK_EQ(rig.counter(Counters::channels_opened), 2);

  snitun::AccessList bad;
  bad.networks.push_back({ten, 33});
  CHECK_EQ(whsnitun::set_access_list(rig.handle, bad), whsnitun::invalid);
}

void a_closing_listener_drains() {
  Rig rig;
  rig.world.run([&] { rig.world.echo = true; });
  CHECK(rig.up(1));
  const std::string id = id_of(1);
  const std::uint64_t conn = rig.open(id, 1);
  rig.world.run([&] { rig.world.drain(); });
  CHECK_EQ(rig.open(id_of(2), 1), 0);
  CHECK_EQ(rig.counter(Counters::refused_closing), 1);
  // The open request goes on.
  rig.world.run([&] { rig.world.peer_send(Peer::payload(id, "late")); });
  CHECK(rig.world.until([&] { return rig.world.peer.data[id] == "late"; }));
  CHECK(whsnitun::state(rig.handle).phase == Phase::connected);
  std::uint64_t attempt = 0;
  CHECK_EQ(whsnitun::connect(rig.handle, args(1), &attempt), whsnitun::busy);
  rig.world.run([&] { rig.world.conn_closed(conn, 0); });
  const State state = rig.wait_phase(Phase::closed);
  CHECK(state.phase == Phase::closed);
  CHECK_EQ(state.disconnects, 1);
  CHECK_EQ(state.disconnect_reason, whsnitun::reason_listener_closed);
  CHECK_EQ(rig.world.end_reason.load(), WH_END_LISTENER_CLOSED);
  CHECK_EQ(whsnitun::connect(rig.handle, args(1), &attempt), whsnitun::closed);
  CHECK_EQ(whsnitun::disconnect(rig.handle, 1), whsnitun::closed);
}

void a_closing_listener_ends_an_attempt() {
  Rig rig;
  rig.world.run([&] { rig.world.silent_peer = true; });
  rig.connect(1);
  CHECK(rig.world.until([&] { return rig.world.peer.stage != Peer::Stage::token || rig.world.sock != 0; }));
  rig.world.run([&] { rig.world.drain(); });
  const State state = rig.wait_phase(Phase::closed);
  CHECK(state.phase == Phase::closed);
  CHECK_EQ(state.connect_error, e_stopped);
  CHECK_EQ(state.disconnects, 0);
}

void a_connect_on_a_draining_listener() {
  Rig rig;
  const std::string id = id_of(1);
  CHECK(rig.up(1));
  rig.open(id, 1);  // keeps the attachment alive through the drain
  rig.world.run([&] { rig.world.drain(); });
  CHECK_EQ(rig.stop(), WH_OK);
  // The tunnel is gone, and with it the connection: the attachment ends.
  const State state = rig.wait_phase(Phase::closed);
  CHECK_EQ(state.disconnects, 1);
  CHECK_EQ(state.disconnect_reason, e_stopped);
}

void a_forced_end() {
  Rig rig;
  CHECK(rig.up(2));
  const std::uint64_t conn = rig.open(id_of(1), 2);
  rig.open(id_of(2), 2);
  rig.world.run([&] {
    rig.world.hold_writes = true;
    rig.world.conn_send(conn, std::string(600 * 1024, 'f'));  // a write in flight, and more queued
    rig.world.end(WH_END_FORCED);
  });
  const State state = rig.wait_phase(Phase::closed);
  CHECK(state.phase == Phase::closed);
  CHECK_EQ(state.disconnects, 1);
  CHECK_EQ(state.disconnect_reason, whsnitun::reason_listener_closed);
  CHECK_EQ(rig.counter(Counters::channels_open), 0);
  CHECK_EQ(testhost::ciphers_alive.load(), 0);
  CHECK_EQ(rig.world.sock_closes, 0);  // nothing of the host is called from on_end()
}

void the_server_goes_away_and_comes_back() {
  Rig rig;
  rig.world.run([&] { rig.world.echo = true; });
  CHECK(rig.up(1));
  const std::string id = id_of(1);
  const std::uint64_t conn = rig.open(id, 1);
  rig.open(id_of(2), 1);
  rig.world.run([&] {
    rig.world.hold_writes = true;
    rig.world.conn_send(conn, std::string(300 * 1024, 'x'));  // a write in flight fails first
    rig.world.peer_close();
    CHECK(rig.world.conns.empty());  // every caller is gone with the tunnel
    rig.world.hold_writes = false;
  });
  State state = rig.wait_phase(Phase::idle);
  CHECK(state.phase == Phase::idle);
  CHECK_EQ(state.disconnects, 1);
  CHECK_EQ(state.disconnect_reason, e_connection_lost);
  CHECK_EQ(rig.counter(Counters::channels_open), 0);
  CHECK_EQ(testhost::ciphers_alive.load(), 0);

  // The application connects again: the same handle, a new tunnel, and the counters go on.
  CHECK(rig.up(1));
  CHECK(rig.open(id, 1) != 0);
  rig.world.run([&] { rig.world.peer_send(Peer::payload(id, "again")); });
  CHECK(rig.world.until([&] { return rig.world.peer.data[id] == "again"; }));
  CHECK(rig.world.until([&] { return rig.counter(Counters::channels_opened) == 3; }));
  CHECK_EQ(rig.counter(Counters::channels_open), 1);
  CHECK_EQ(rig.world.sockets, 2);
  state = whsnitun::state(rig.handle);
  CHECK_EQ(state.attempt, 2);
  CHECK_EQ(state.disconnects, 1);
}

void pings() {
  Rig rig;
  CHECK(rig.up(1));
  const auto pings = [&] {
    std::size_t n = 0;
    for (const testhost::Frame& frame : rig.world.peer.frames) {
      n += frame.type == testhost::type_ping && frame.extra.compare(0, 4, "ping") == 0;
    }
    return n;
  };
  rig.world.run([&] { CHECK_EQ(pings(), 0); });
  // The server's ping is answered.
  rig.world.run([&] { rig.world.peer_send(Peer::header(id_of(7), testhost::type_ping, 0, "ping")); });
  CHECK(rig.world.until([&] {
    const auto& frames = rig.world.peer.frames;
    return !frames.empty() && frames.back().id == id_of(7) && frames.back().extra.compare(0, 4, "pong") == 0;
  }));
  // The client's own, when its time comes, on the host's timer.
  rig.world.advance(std::chrono::seconds(51));
  CHECK(rig.world.until([&] { return pings() == 1; }));
  rig.world.run(
      [&] { rig.world.peer_send(Peer::header(rig.world.peer.frames.back().id, testhost::type_ping, 0, "pong")); });
  rig.world.run([] {});
  rig.world.advance(std::chrono::seconds(51));
  CHECK(rig.world.until([&] { return pings() == 2; }));
  CHECK(whsnitun::state(rig.handle).phase == Phase::connected);
  // This one gets no answer.
  rig.world.advance(std::chrono::seconds(91));
  const State state = rig.wait_phase(Phase::idle);
  CHECK(state.phase == Phase::idle);
  CHECK_EQ(state.disconnect_reason, e_ping_timeout);
  CHECK_EQ(rig.world.sock_closes, 1);
  rig.world.run([&] { CHECK(rig.world.timers.empty()); });
}

void connect_failures() {
  struct Case {
    int result;
    snitun::errc code;
  };
  for (const Case& c :
       {Case{WH_E_RESOLVE, snitun::errc::resolve_failed}, Case{WH_E_CONNECT, snitun::errc::connect_failed},
        Case{WH_E_TIMEOUT, snitun::errc::connect_timeout}}) {
    Rig rig;
    rig.world.run([&] { rig.world.connect_result = c.result; });
    rig.connect(1);
    if (c.result == WH_E_TIMEOUT) {
      CHECK(rig.world.until([&] { return rig.world.sockets == 1; }));
      CHECK(whsnitun::state(rig.handle).phase == Phase::connecting);
      rig.world.advance(std::chrono::seconds(31));
    }
    const State state = rig.wait_phase(Phase::idle);
    CHECK(state.phase == Phase::idle);
    CHECK_EQ(state.connect_error, static_cast<int>(c.code));
    CHECK_EQ(state.disconnects, 0);
    // And the next attempt works.
    rig.world.run([&] { rig.world.connect_result = WH_OK; });
    CHECK(rig.up(1));
    CHECK_EQ(whsnitun::state(rig.handle).connect_error, 0);
  }
  {  // The server takes the token and says nothing: the handshake has the rest of the same time.
    Rig rig;
    rig.world.run([&] { rig.world.silent_peer = true; });
    rig.connect(1);
    CHECK(rig.world.until([&] { return !rig.world.timers.empty(); }));
    rig.world.advance(std::chrono::seconds(31));
    const State state = rig.wait_phase(Phase::idle);
    CHECK_EQ(state.connect_error, e_connect_timeout);
    CHECK_EQ(rig.world.sock_closes, 1);
  }
  {  // The server closes instead of sending its challenge.
    Rig rig;
    rig.world.run([&] { rig.world.silent_peer = true; });
    rig.connect(1);
    CHECK(rig.world.until([&] { return !rig.world.timers.empty() && !rig.world.write_in_flight; }));
    rig.world.run([&] { rig.world.peer_close(); });
    const State state = rig.wait_phase(Phase::idle);
    CHECK_EQ(state.connect_error, static_cast<int>(snitun::errc::handshake_closed));
  }
  {  // A listener that does not end TLS.
    Rig rig(false, 0);
    rig.connect(1);
    const State state = rig.wait_phase(Phase::idle);
    CHECK_EQ(state.connect_error, whsnitun::reason_no_tls);
    CHECK_EQ(rig.world.sockets, 0);
  }
  {  // Garbage after the handshake.
    Rig rig;
    CHECK(rig.up(1));
    rig.world.run([&] { rig.world.peer_send(std::string(32, '\x7f')); });
    const State state = rig.wait_phase(Phase::idle);
    CHECK_EQ(state.disconnect_reason, static_cast<int>(snitun::errc::protocol_error));
  }
}

void the_handle() {
  {  // What attach() refuses.
    World world;
    whsnitun::Handle* handle = nullptr;
    wh_connector_ref ref{WH_CONNECTOR_REF_SIZE_1_0, 0, &testhost::table, &world};
    world.attach_result = WH_E_LISTENER_CLOSED;
    CHECK_EQ(whsnitun::attach(&ref, false, &handle), WH_E_LISTENER_CLOSED);
    ref.size = 8;
    CHECK_EQ(whsnitun::attach(&ref, false, &handle), WH_E_VERSION);
    wh_connector_host other = testhost::table;
    other.major = WH_CONNECTOR_MAJOR + 1;
    ref = {WH_CONNECTOR_REF_SIZE_1_0, 0, &other, &world};
    CHECK_EQ(whsnitun::attach(&ref, false, &handle), WH_E_VERSION);
    CHECK(handle == nullptr);
  }
  Rig rig(true);
  const int fd = whsnitun::wake_fd(rig.handle);
  CHECK(fd >= 0);
  pollfd poll_fd{fd, POLLIN, 0};
  CHECK_EQ(::poll(&poll_fd, 1, 0), 0);

  std::uint64_t attempt = 0;
  CHECK_EQ(whsnitun::connect(rig.handle, args(1, "not a token"), &attempt), whsnitun::invalid);
  CHECK_EQ(whsnitun::connect(rig.handle, args(3), &attempt), whsnitun::invalid);
  whsnitun::ConnectArgs no_host = args(1);
  no_host.host.clear();
  CHECK_EQ(whsnitun::connect(rig.handle, std::move(no_host), &attempt), whsnitun::invalid);
  CHECK(whsnitun::state(rig.handle).phase == Phase::idle);
  CHECK_EQ(whsnitun::disconnect(rig.handle, 0), whsnitun::invalid);  // an attempt has a number
  CHECK_EQ(whsnitun::disconnect(rig.handle, 1), whsnitun::invalid);  // and there was none yet

  // An attempt that is ended before it has a tunnel.
  rig.world.run([&] { rig.world.connect_result = WH_E_TIMEOUT; });
  const std::uint64_t first = rig.connect(1);
  CHECK_EQ(first, 1);
  CHECK_EQ(whsnitun::connect(rig.handle, args(1), &attempt), whsnitun::busy);
  CHECK_EQ(::poll(&poll_fd, 1, 5000), 1);
  CHECK(rig.world.until([&] { return rig.world.sockets == 1; }));
  CHECK_EQ(whsnitun::disconnect(rig.handle, first + 1), whsnitun::invalid);  // not one that was begun
  rig.world.run([] {});
  CHECK(whsnitun::state(rig.handle).phase == Phase::connecting);
  CHECK_EQ(whsnitun::disconnect(rig.handle, first), WH_OK);
  State state = rig.wait_phase(Phase::idle);
  CHECK_EQ(state.connect_error, e_stopped);
  CHECK_EQ(rig.world.sock_closes, 1);

  // A tunnel that is ended.
  rig.world.run([&] { rig.world.connect_result = WH_OK; });
  CHECK(rig.up(1));
  rig.open(id_of(1), 1);
  CHECK_EQ(rig.stop(), WH_OK);
  state = rig.wait_phase(Phase::idle);
  CHECK_EQ(state.disconnects, 1);
  CHECK_EQ(state.disconnect_reason, e_stopped);
  rig.world.run([&] {
    CHECK(rig.world.conns.empty());
    CHECK_EQ(rig.world.sock_closes, 2);
  });
  CHECK(!whsnitun::wait(rig.handle, state.serial, 20));  // nothing changes any more

  // close(), with a tunnel up: any number of times, and everything says closed afterwards.
  CHECK(rig.up(1));
  whsnitun::close(rig.handle);
  whsnitun::close(rig.handle);
  state = whsnitun::state(rig.handle);
  CHECK(state.phase == Phase::closed);
  CHECK_EQ(state.disconnects, 2);
  CHECK_EQ(state.disconnect_reason, e_stopped);
  CHECK_EQ(whsnitun::connect(rig.handle, args(1), &attempt), whsnitun::closed);
  CHECK_EQ(whsnitun::disconnect(rig.handle, 0), whsnitun::closed);
  CHECK_EQ(whsnitun::set_access_list(rig.handle, std::nullopt), whsnitun::closed);
  CHECK(rig.world.until([&] { return rig.world.ends.load() == 1; }));
  CHECK_EQ(rig.world.end_reason.load(), WH_END_DETACHED);
  CHECK_EQ(whsnitun::state(rig.handle).disconnects, 2);  // the end does not count it again
}

void a_handle_closed_with_commands_on_their_way() {
  // Tasks that the host hands back as dropped free their argument (the leak check says so).
  for (int round = 0; round < 20; ++round) {
    Rig rig;
    std::uint64_t attempt = 0;
    whsnitun::connect(rig.handle, args(round % 3), &attempt);
    whsnitun::set_access_list(rig.handle, snitun::AccessList{});
    rig.stop();
    whsnitun::connect(rig.handle, args(1), &attempt);
  }
}

void every_function_from_many_threads() {
  Rig rig;
  rig.world.run([&] { rig.world.echo = true; });
  std::atomic<bool> stop{false};
  std::vector<std::thread> threads;
  for (int n = 0; n < 4; ++n) {
    threads.emplace_back([&, n] {
      for (int i = 0; i < 300 && !stop; ++i) {
        std::uint64_t attempt = 0;
        const int rc = whsnitun::connect(rig.handle, args(static_cast<unsigned>((n + i) % 3)), &attempt);
        const State state = whsnitun::state(rig.handle);
        whsnitun::wait(rig.handle, state.serial, 1);
        (void)whsnitun::counters(rig.handle);
        if (i % 3 == n % 3)
          whsnitun::set_access_list(rig.handle, i % 2 ? std::optional(snitun::AccessList{}) : std::nullopt);
        if (rc == WH_OK && i % 2 == 0) whsnitun::disconnect(rig.handle, attempt);
        if (i % 7 == 0) whsnitun::disconnect(rig.handle, whsnitun::state(rig.handle).attempt);
      }
    });
  }
  // Meanwhile the server at the other end opens channels on whatever tunnel is up.
  for (unsigned i = 0; i < 200; ++i) {
    rig.world.run([&] {
      if (rig.world.sock != 0 && rig.world.peer.stage == Peer::Stage::frames) {
        rig.world.peer_send(Peer::open(id_of(i), v4, 1) + Peer::payload(id_of(i), "x"));
      }
    });
    std::this_thread::sleep_for(Ms(1));
  }
  std::thread closer([&] { whsnitun::close(rig.handle); });
  for (std::thread& thread : threads) thread.join();
  closer.join();
  CHECK(whsnitun::state(rig.handle).phase == Phase::closed);
}

void a_disconnect_ends_what_it_names_and_nothing_later() {
  Rig rig;
  CHECK(rig.up(1));  // attempt 1
  CHECK_EQ(whsnitun::disconnect(rig.handle, 1), WH_OK);
  State state = rig.wait_phase(Phase::idle);
  CHECK_EQ(state.disconnects, 1);
  CHECK(rig.up(1));  // attempt 2
  // A disconnect for the first one that comes late: the second tunnel is not its to end.
  CHECK_EQ(whsnitun::disconnect(rig.handle, 1), WH_OK);
  rig.world.run([] {});
  rig.world.run([] {});
  state = whsnitun::state(rig.handle);
  CHECK(state.phase == Phase::connected);
  CHECK_EQ(state.disconnects, 1);
  CHECK_EQ(whsnitun::disconnect(rig.handle, 3), whsnitun::invalid);
  CHECK_EQ(whsnitun::disconnect(rig.handle, 2), WH_OK);
  state = rig.wait_phase(Phase::idle);
  CHECK_EQ(state.disconnects, 2);
  CHECK_EQ(state.disconnect_reason, e_stopped);
}

void a_disconnect_that_overtakes_its_connect() {
  // Tasks of two threads have no order between them: the disconnect of another thread may reach the
  // I/O thread before the connect it means. That attempt must not start behind it.
  Rig rig;
  rig.started();
  rig.world.hold(true);
  const std::uint64_t attempt = rig.connect(1);
  CHECK_EQ(whsnitun::disconnect(rig.handle, attempt), WH_OK);
  rig.world.hold(false, true);
  State state = rig.wait_phase(Phase::idle);
  CHECK(state.phase == Phase::idle);
  CHECK_EQ(state.connect_error, e_stopped);
  rig.world.run([&] { CHECK_EQ(rig.world.sockets, 0); });
  // It took nothing from the attempts that follow.
  CHECK(rig.up(1));
  CHECK_EQ(rig.stop(), WH_OK);
  state = rig.wait_phase(Phase::idle);
  CHECK_EQ(state.disconnects, 1);
}

void a_timer_that_cannot_be_set_ends_the_tunnel() {
  {  // In the handshake: nothing would ever end an attempt on a server that says nothing.
    Rig rig;
    rig.world.run([&] {
      rig.world.silent_peer = true;
      rig.world.timer_result = WH_E_NOMEM;
    });
    rig.connect(1);
    const State state = rig.wait_phase(Phase::idle);
    CHECK(state.phase == Phase::idle);
    CHECK_EQ(state.connect_error, whsnitun::reason_no_memory);
    CHECK_EQ(state.disconnects, 0);
    rig.world.run([&] {
      CHECK_EQ(rig.world.sock, 0);
      CHECK_EQ(rig.world.sock_closes, 1);
    });
  }
  {  // With a tunnel up: without the timer it would send no ping and notice no silence.
    Rig rig;
    CHECK(rig.up(1));
    rig.open(id_of(1), 1);
    rig.world.run([&] { rig.world.timer_result = WH_E_NOMEM; });
    rig.world.advance(std::chrono::seconds(51));  // the ping's time: the timer fires and wants setting again
    const State state = rig.wait_phase(Phase::idle);
    CHECK(state.phase == Phase::idle);
    CHECK_EQ(state.disconnects, 1);
    CHECK_EQ(state.disconnect_reason, whsnitun::reason_no_memory);
    rig.world.run([&] {
      CHECK_EQ(rig.world.sock, 0);
      CHECK(rig.world.conns.empty());
      CHECK_EQ(rig.world.conns_reset, 1);
      rig.world.timer_result = WH_OK;
    });
    CHECK(rig.up(1));
  }
}

void no_memory_ends_an_attempt_and_not_the_process() {
#ifdef WH_NO_ALLOCATION_TEST
  std::fprintf(stderr, "  not run: this build cannot make allocations fail (clang with ThreadSanitizer)\n");
  return;
#endif
  {  // Before the socket: nothing can be allocated.
    Rig rig;
    rig.started();
    rig.world.fail_posted = 0;
    rig.connect(1);
    State state = rig.wait_phase(Phase::idle);
    CHECK(state.phase == Phase::idle);
    CHECK_EQ(state.connect_error, whsnitun::reason_no_memory);
    rig.world.run([&] { CHECK_EQ(rig.world.sockets, 0); });
    rig.world.fail_posted = -1;
    CHECK(rig.up(1));
  }
  // When the socket is connected: the session and the channels' table are made. Every allocation of
  // that step fails in turn, until the step needs no more than it gets.
  bool came_up = false;
  long steps = 0;
  for (; steps < 200 && !came_up; ++steps) {
    Rig rig;
    rig.world.fail_connected = steps;
    rig.connect(1);
    const State state = rig.wait([](const State& now) { return now.phase != Phase::connecting; });
    if (state.phase == Phase::connected) {
      came_up = true;
      continue;
    }
    CHECK(state.phase == Phase::idle);
    CHECK(state.connect_error != 0);
    if (steps == 0) CHECK_EQ(state.connect_error, whsnitun::reason_no_memory);
    rig.world.run([&] { CHECK_EQ(rig.world.sock, 0); });
    rig.world.fail_connected = -1;
    CHECK(rig.up(1));  // nothing of the failed one is in the way
  }
  CHECK(came_up);
  CHECK(steps > 3);
  CHECK_EQ(testhost::ciphers_alive.load(), 0);
  {  // An access list that cannot be copied for the tunnel that is up: no tunnel rather than the old list.
    Rig rig;
    CHECK(rig.up(1));
    snitun::AccessList list;
    list.action = snitun::AccessList::Action::block;
    snitun::Network network;
    network.address.family = snitun::Address::Family::v4;
    network.address.bytes = {192, 0, 2, 0};
    network.prefix_length = 24;
    list.networks.assign(100, network);
    rig.world.fail_posted = 0;
    CHECK_EQ(whsnitun::set_access_list(rig.handle, list), WH_OK);
    const State state = rig.wait_phase(Phase::idle);
    CHECK(state.phase == Phase::idle);
    CHECK_EQ(state.disconnect_reason, whsnitun::reason_no_memory);
    rig.world.fail_posted = -1;
    CHECK(rig.up(1));  // and the next tunnel has the list
    CHECK_EQ(rig.open(id_of(1), 1), 0);
    CHECK_EQ(rig.counter(Counters::refused_access), 1);
  }
}

void counters_are_carried_over_a_reconnect() {
  Rig rig;
  rig.world.run([&] {
    rig.world.echo = true;
    rig.world.conn_open_result = WH_OK;
  });
  CHECK(rig.up(1));
  rig.open(id_of(1), 1);
  rig.world.run([&] { rig.world.peer_send(Peer::payload(id_of(1), "hello")); });
  CHECK(rig.world.until([&] { return rig.world.peer.data[id_of(1)] == "hello"; }));
  CHECK(rig.world.until([&] { return rig.counter(Counters::bytes_sent) == 5; }));
  CHECK_EQ(rig.counter(Counters::bytes_received), 5);
  CHECK_EQ(rig.counter(Counters::channels_opened), 1);
  CHECK_EQ(rig.stop(), WH_OK);
  rig.wait_phase(Phase::idle);
  CHECK_EQ(rig.counter(Counters::channels_open), 0);
  // The next tunnel counts on from there, from its first moment.
  CHECK(rig.up(1));
  CHECK_EQ(rig.counter(Counters::bytes_received), 5);
  CHECK_EQ(rig.counter(Counters::bytes_sent), 5);
  CHECK_EQ(rig.counter(Counters::channels_opened), 1);
  rig.open(id_of(2), 1);
  rig.world.run([&] { rig.world.peer_send(Peer::payload(id_of(2), "again!")); });
  CHECK(rig.world.until([&] { return rig.counter(Counters::bytes_sent) == 11; }));
  CHECK_EQ(rig.counter(Counters::bytes_received), 11);
  CHECK_EQ(rig.counter(Counters::channels_opened), 2);
  CHECK_EQ(rig.counter(Counters::channels_open), 1);
}

void a_write_that_fails_is_not_taken_for_written() {
  Rig rig;
  CHECK(rig.up(1));
  const std::uint64_t conn = rig.open(id_of(1), 1);
  const std::uint64_t before = rig.counter(Counters::bytes_sent);
  rig.world.run([&] {
    rig.world.hold_writes = true;
    rig.world.conn_send(conn, std::string(600 * 1024, 'w'));  // more than one write takes
  });
  CHECK(rig.world.until([&] { return rig.world.write_in_flight; }));
  std::size_t writes = 0;
  rig.world.run([&] {
    writes = rig.world.writes;
    rig.world.peer_close();  // on_tcp_written(WH_E_IO), then on_tcp_closed()
  });
  const State state = rig.wait_phase(Phase::idle);
  CHECK_EQ(state.disconnect_reason, e_connection_lost);
  rig.world.run([&] {
    CHECK_EQ(rig.world.writes, writes);  // no second write on a socket whose write failed
    CHECK_EQ(rig.world.stale_calls, 0);
  });
  CHECK_EQ(rig.counter(Counters::bytes_sent), before);
}

void a_finished_response_waits_for_the_tunnel_as_long_as_the_server_would() {
  for (const std::uint32_t write_timeout_ms : {30000u, 0u}) {
    Rig rig(false, WH_LISTENER_TLS, write_timeout_ms);
    CHECK(rig.up(1));
    const std::string id = id_of(1);
    const std::uint64_t conn = rig.open(id, 1);
    std::size_t handed_over = 0;
    rig.world.run([&] {
      rig.world.hold_writes = true;
      rig.world.conn_send(conn, std::string(240 * 1024, 'r'));
    });
    CHECK(rig.world.until([&] { return rig.world.write_in_flight; }));
    rig.world.run([&] {
      rig.world.conn_send(conn, std::string(100 * 1024, 's'));  // queued behind the write in flight
      handed_over = rig.world.conns.at(conn).delivered;
      rig.world.conn_closed(conn, 0);
    });
    CHECK(handed_over > 256 * 1024);              // more than the write in flight took
    rig.world.advance(std::chrono::seconds(60));  // more than the server's write timeout, less than a ping's
    rig.world.run([] {});
    rig.world.run([] {});
    CHECK(rig.world.until([&] {
      rig.world.release_write();
      return rig.world.conns.empty();
    }));
    CHECK(whsnitun::state(rig.handle).phase == Phase::connected);
    rig.world.run([&] {
      CHECK_EQ(rig.world.peer.count(testhost::type_close, id), 1);
      if (write_timeout_ms == 0) {
        CHECK_EQ(rig.world.peer.data[id].size(), handed_over);  // no limit: all of it, however late
      } else {
        CHECK(rig.world.peer.data[id].size() < handed_over);  // given up after 30 seconds
      }
      CHECK_EQ(rig.world.conns_reset, 0);  // the server had closed: nothing of its input is in question
    });
  }
}

void a_caller_beyond_its_input_limit_is_reset() {
  // A handler that does not read, and a caller that sends on: the session ends the channel at its
  // limit (64 MiB after the stop on version 1, 256 MiB on version 0, which has no stop), and what the
  // server holds unread for it must go with it.
  for (const unsigned version : {1u, 0u}) {
    Rig rig;
    CHECK(rig.up(version));
    const std::string id = id_of(1), other = id_of(2);
    const std::uint64_t conn = rig.open(id, version);
    const std::uint64_t reader = rig.open(other, version);
    CHECK(conn != 0 && reader != 0);
    rig.world.run([&] { rig.world.conn_input_wanted(conn, 0); });
    const std::size_t limit = (version == 0 ? 256 : 64) * MiB;
    const std::string piece = Peer::payload(id, std::string(48 * 1024, 'u'));
    std::size_t sent = 0;
    while (sent < limit + MiB) {
      rig.world.run([&] {
        for (int i = 0; i < 64; ++i) rig.world.peer_send(piece);
      });
      sent += 64 * 48 * 1024;
      rig.world.run([] {});
      if (sent < limit - 8 * MiB) {
        rig.world.run([&] { CHECK_EQ(rig.world.conns.count(conn), 1); });
      }
    }
    CHECK(rig.world.until([&] { return rig.world.conns.count(conn) == 0; }));
    rig.world.run([&] {
      CHECK_EQ(rig.world.conns_reset, 1);
      CHECK_EQ(rig.world.conns.count(reader), 1);  // alone: the others keep their connections
      CHECK_EQ(rig.world.peer.count(testhost::type_close, id), 1);
    });
    CHECK(whsnitun::state(rig.handle).phase == Phase::connected);
    // A caller that goes away by itself is no reset: the server reads what it sent.
    rig.world.run(
        [&] { rig.world.peer_send(Peer::payload(other, "whole") + Peer::header(other, testhost::type_close, 0)); });
    CHECK(rig.world.until([&] { return rig.world.conns.empty(); }));
    rig.world.run([&] { CHECK_EQ(rig.world.conns_reset, 1); });
    // A tunnel that ends takes its callers with it as a lost connection does.
    const std::uint64_t last = rig.open(id_of(3), version);
    CHECK(last != 0);
    CHECK_EQ(rig.stop(), WH_OK);
    rig.wait_phase(Phase::idle);
    rig.world.run([&] {
      CHECK(rig.world.conns.empty());
      CHECK_EQ(rig.world.conns_reset, 2);
    });
  }
}

void a_caller_that_closes_leaves_no_more_than_its_allowance() {
  // Below the session's limits nothing ends the channel, and when the caller closes nothing counts
  // what the server holds unread for it any more. What was fed since the server said stop decides: up
  // to the allowance the server reads it (a small request sent just before the close), beyond it the
  // backlog goes with the connection.
  const std::size_t allowance = whsnitun::closed_unread_allowance;
  Rig rig;
  CHECK(rig.up(0));
  unsigned next = 0;
  // Feeds `bytes` to a new or an open channel and waits until the server has them.
  const auto feed = [&](const std::string& id, std::uint64_t conn, std::size_t bytes) {
    std::size_t before = 0;
    rig.world.run([&] { before = rig.world.conns.at(conn).fed_bytes; });
    for (std::size_t left = bytes; left != 0;) {
      const std::size_t part = std::min<std::size_t>(left, 32 * 1024);
      rig.world.run([&] { rig.world.peer_send(Peer::payload(id, std::string(part, 'u'))); });
      left -= part;
    }
    CHECK(rig.world.until([&] { return rig.world.conns.at(conn).fed_bytes == before + bytes; }));
  };
  // The caller closes; whether the connector reset the connection.
  const auto closed_with_reset = [&](const std::string& id, std::uint64_t conn) {
    std::size_t before = 0;
    rig.world.run([&] {
      before = rig.world.conns_reset;
      rig.world.peer_send(Peer::header(id, testhost::type_close, 0));
    });
    CHECK(rig.world.until([&] { return rig.world.conns.count(conn) == 0; }));
    std::size_t after = 0;
    rig.world.run([&] { after = rig.world.conns_reset; });
    return after != before;
  };
  struct Case {
    std::size_t before_stop, after_stop;
    bool reset;
  };
  for (const Case& c :
       {Case{300 * 1024, allowance - 1, false}, Case{300 * 1024, allowance, false},
        Case{300 * 1024, allowance + 1, true}, Case{0, 3 * allowance, true}, Case{4 * allowance, 0, false}}) {
    // The stop comes from the loop, between two reads of the tunnel.
    const std::string id = id_of(++next);
    const std::uint64_t conn = rig.open(id, 0);
    if (c.before_stop != 0) feed(id, conn, c.before_stop);  // the server has not said stop: not counted
    if (c.after_stop != 0 || c.before_stop == 0) {
      rig.world.run([&] { rig.world.conn_input_wanted(conn, 0); });
      feed(id, conn, c.after_stop);
    }
    CHECK_EQ(closed_with_reset(id, conn), c.reset);
  }
  {  // "Go on" in between: the server has read what was fed, and the next stop counts from zero.
    const std::string id = id_of(++next);
    const std::uint64_t conn = rig.open(id, 0);
    rig.world.run([&] { rig.world.conn_input_wanted(conn, 0); });
    feed(id, conn, allowance - 1);
    rig.world.run([&] { rig.world.conn_input_wanted(conn, 1); });
    feed(id, conn, allowance + 5);  // the server takes input: nothing of it counts
    rig.world.run([&] { rig.world.conn_input_wanted(conn, 0); });
    feed(id, conn, allowance);
    CHECK(!closed_with_reset(id, conn));
  }
  {  // "Go on" and no stop after it: the server reads, so nothing is a backlog, however much comes.
    const std::string id = id_of(++next);
    const std::uint64_t conn = rig.open(id, 0);
    rig.world.run([&] { rig.world.conn_input_wanted(conn, 0); });
    feed(id, conn, 64 * 1024);
    rig.world.run([&] { rig.world.conn_input_wanted(conn, 1); });
    feed(id, conn, 3 * allowance);
    CHECK(!closed_with_reset(id, conn));
  }
  {  // And once more over the allowance after it.
    const std::string id = id_of(++next);
    const std::uint64_t conn = rig.open(id, 0);
    rig.world.run([&] { rig.world.conn_input_wanted(conn, 0); });
    feed(id, conn, allowance + 1);
    rig.world.run([&] {
      rig.world.conn_input_wanted(conn, 1);
      rig.world.conn_input_wanted(conn, 0);
    });
    feed(id, conn, allowance + 1);
    CHECK(closed_with_reset(id, conn));
  }
  // The stop comes from inside the conn_feed() that crosses the server's mark, as it does on a real
  // server: the bytes of that call are not counted, whatever its size.
  for (const bool over : {false, true}) {
    const std::string id = id_of(++next);
    rig.world.run([&] { rig.world.stop_input_at = 100 * 1024; });
    const std::uint64_t conn = rig.open(id, 0);
    feed(id, conn, 96 * 1024);  // below the mark
    feed(id, conn, 32 * 1024);  // crosses it: on_conn_input_wanted(0) inside this feed
    rig.world.run([&] { CHECK(rig.world.conns.at(conn).stopped); });
    feed(id, conn, allowance + (over ? 1 : 0));
    CHECK_EQ(closed_with_reset(id, conn), over);
    rig.world.run([&] { rig.world.stop_input_at = 0; });
  }
  CHECK(whsnitun::state(rig.handle).phase == Phase::connected);
}

struct Test {
  const char* name;
  void (*run)();
};
const Test tests[] = {
    {"requests_on_every_version", requests_on_every_version},
    {"an_ipv6_caller", an_ipv6_caller},
    {"many_channels_reuse_their_slots", many_channels_reuse_their_slots},
    {"a_response_is_one_write", a_response_is_one_write},
    {"a_handler_that_finishes_has_its_output_sent_first", a_handler_that_finishes_has_its_output_sent_first},
    {"a_reset_connection_is_closed_at_once", a_reset_connection_is_closed_at_once},
    {"a_slow_tunnel_pauses_the_handler", a_slow_tunnel_pauses_the_handler},
    {"a_slow_handler_pauses_the_server", a_slow_handler_pauses_the_server},
    {"refused_callers_are_told_and_counted", refused_callers_are_told_and_counted},
    {"a_closing_listener_drains", a_closing_listener_drains},
    {"a_closing_listener_ends_an_attempt", a_closing_listener_ends_an_attempt},
    {"a_connect_on_a_draining_listener", a_connect_on_a_draining_listener},
    {"a_forced_end", a_forced_end},
    {"the_server_goes_away_and_comes_back", the_server_goes_away_and_comes_back},
    {"pings", pings},
    {"connect_failures", connect_failures},
    {"the_handle", the_handle},
    {"a_handle_closed_with_commands_on_their_way", a_handle_closed_with_commands_on_their_way},
    {"every_function_from_many_threads", every_function_from_many_threads},
    {"a_disconnect_ends_what_it_names_and_nothing_later", a_disconnect_ends_what_it_names_and_nothing_later},
    {"a_disconnect_that_overtakes_its_connect", a_disconnect_that_overtakes_its_connect},
    {"a_timer_that_cannot_be_set_ends_the_tunnel", a_timer_that_cannot_be_set_ends_the_tunnel},
    {"no_memory_ends_an_attempt_and_not_the_process", no_memory_ends_an_attempt_and_not_the_process},
    {"counters_are_carried_over_a_reconnect", counters_are_carried_over_a_reconnect},
    {"a_write_that_fails_is_not_taken_for_written", a_write_that_fails_is_not_taken_for_written},
    {"a_finished_response_waits_for_the_tunnel_as_long_as_the_server_would",
     a_finished_response_waits_for_the_tunnel_as_long_as_the_server_would},
    {"a_caller_beyond_its_input_limit_is_reset", a_caller_beyond_its_input_limit_is_reset},
    {"a_caller_that_closes_leaves_no_more_than_its_allowance", a_caller_that_closes_leaves_no_more_than_its_allowance},
};

}  // namespace

int main(int argc, char** argv) {
  int ran = 0;
  for (const Test& test : tests) {
    if (argc > 1 && std::strcmp(argv[1], test.name) != 0) continue;
    const int before = failures;
    std::fprintf(stderr, "%s\n", test.name);
    test.run();
    ++ran;
    if (failures != before) std::fprintf(stderr, "  ^ %s failed\n", test.name);
  }
  std::fprintf(stderr, "%d tests, %d failed checks\n", ran, failures);
  return failures == 0 && ran != 0 ? 0 : 1;
}
