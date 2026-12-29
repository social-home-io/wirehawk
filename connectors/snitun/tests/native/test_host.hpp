// SPDX-License-Identifier: MPL-2.0
// A host for the connector's native tests: wirehawk/connector.h, implemented in memory.
//
// It has what the connector uses of the interface and keeps the rules the connector relies on: one I/O
// thread that calls the plugin, tasks of post() that run there or are handed back as dropped, timers,
// one TCP socket whose other end is a small SniTun server (Peer), and connections of the listener
// whose "server side" the test plays. Nothing here is the real host: tests/test_snitun_connector.py
// runs the connector on that. This one exists so that the connector's own code runs under the
// sanitizers with every step in the test's hand: a write that does not complete, a clock that jumps a
// minute, a listener that drains.
//
// The clock is the real one plus an offset that a test moves (World::advance). The cipher changes
// nothing and the hash is a toy: the session only needs both ends to agree.
#pragma once

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <future>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <wirehawk/connector.h>

namespace testhost {

inline std::atomic<std::uint64_t> clock_offset{0};
inline std::atomic<int> ciphers_alive{0};

// Allocations that fail, for the thread that says so (test_tunnel.cpp replaces operator new and asks
// here). -1: none. n: the next n succeed, and every one after them fails. The host's own functions
// put it aside: only the plugin's code is short of memory.
inline thread_local long allocations_left = -1;
struct Allocations {
  explicit Allocations(long left) noexcept : saved_(std::exchange(allocations_left, left)) {}
  ~Allocations() { allocations_left = saved_; }
  Allocations(const Allocations&) = delete;
  Allocations& operator=(const Allocations&) = delete;
  long saved_;
};
inline bool allocation_fails() noexcept {
  if (allocations_left < 0) return false;
  if (allocations_left == 0) return true;
  --allocations_left;
  return false;
}

inline std::uint64_t now_ns() noexcept {
  const auto real =
      std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
  return static_cast<std::uint64_t>(real) + clock_offset.load() + 1;
}

inline void toy_hash(const std::uint8_t* data, std::size_t size, std::uint8_t out[32]) noexcept {
  for (std::size_t i = 0; i < 32; ++i) out[i] = static_cast<std::uint8_t>((data[i % size] ^ 0x5a) + i);
}

constexpr std::uint8_t type_new = 0x01, type_data = 0x02, type_close = 0x04, type_ping = 0x08, type_pause = 0x16,
                       type_resume = 0x32;

struct Frame {
  std::string id;  // 16 bytes
  std::uint8_t type = 0;
  std::string extra;  // 11 bytes
  std::string payload;
};

/// The SniTun server at the other end of the tunnel's socket: it takes the token, sends a challenge,
/// checks the answer, and then keeps what the client sends, frame by frame. I/O thread only.
struct Peer {
  enum class Stage { token, answer, frames } stage = Stage::token;
  std::string inbox;
  std::string token;
  bool answer_ok = false;
  std::vector<Frame> frames;                // every frame the client sent, in order
  std::map<std::string, std::string> data;  // channel id -> payload received
  std::uint8_t challenge[32];

  Peer() {
    for (std::size_t i = 0; i < 32; ++i) challenge[i] = static_cast<std::uint8_t>(0xa0 + i);
  }

  /// What the client wrote. Returns what the server answers at once (the challenge).
  std::string receive(const std::string& bytes) {
    std::string reply;
    inbox += bytes;
    if (stage == Stage::token) {
      token = std::exchange(inbox, {});
      stage = Stage::answer;
      reply.assign(reinterpret_cast<const char*>(challenge), 32);
      return reply;
    }
    if (stage == Stage::answer) {
      if (inbox.size() < 32) return reply;
      std::uint8_t expected[32];
      toy_hash(challenge, 32, expected);
      answer_ok = std::memcmp(inbox.data(), expected, 32) == 0;
      inbox.erase(0, 32);
      stage = Stage::frames;
    }
    while (inbox.size() >= 32) {
      const auto* h = reinterpret_cast<const std::uint8_t*>(inbox.data());
      const std::size_t size =
          (std::size_t{h[17]} << 24) | (std::size_t{h[18]} << 16) | (std::size_t{h[19]} << 8) | h[20];
      const std::size_t payload = h[16] == type_data ? size : 0;
      if (inbox.size() < 32 + payload) break;
      Frame frame;
      frame.id = inbox.substr(0, 16);
      frame.type = h[16];
      frame.extra = inbox.substr(21, 11);
      frame.payload = inbox.substr(32, payload);
      if (frame.type == type_data) data[frame.id] += frame.payload;
      frames.push_back(std::move(frame));
      inbox.erase(0, 32 + payload);
    }
    return reply;
  }

  std::size_t count(std::uint8_t type, const std::string& id = {}) const {
    std::size_t n = 0;
    for (const Frame& frame : frames) n += frame.type == type && (id.empty() || frame.id == id);
    return n;
  }

  static std::string header(const std::string& id, std::uint8_t type, std::uint32_t size,
                            const std::string& extra = {}) {
    std::string h(32, '\0');
    std::memcpy(h.data(), id.data(), 16);
    h[16] = static_cast<char>(type);
    h[17] = static_cast<char>(size >> 24);
    h[18] = static_cast<char>(size >> 16);
    h[19] = static_cast<char>(size >> 8);
    h[20] = static_cast<char>(size);
    std::memcpy(h.data() + 21, extra.data(), std::min<std::size_t>(extra.size(), 11));
    return h;
  }
  /// A New frame for a caller with `address` (4 or 16 bytes), as protocol `version` writes it.
  static std::string open(const std::string& id, const std::string& address, unsigned version) {
    const char family = address.size() == 4 ? '4' : '6';
    if (version < 2) return header(id, type_new, 0, std::string(1, family) + address.substr(0, 4));
    std::string unit(address.size() == 4 ? 16 : 32, '\0');
    unit[0] = family;
    std::memcpy(unit.data() + 1, address.data(), address.size());
    return header(id, type_new, static_cast<std::uint32_t>(unit.size())) + unit;
  }
  static std::string payload(const std::string& id, const std::string& bytes) {
    return header(id, type_data, static_cast<std::uint32_t>(bytes.size())) + bytes;
  }
};

/// A connection of the listener, as the server holds it.
struct Conn {
  std::uint64_t user = 0;
  wh_address remote{};
  bool server_closed = false;
  bool paused = false;
  bool echo = false;     // what is fed comes back as output, from inside conn_feed()
  bool stopped = false;  // on_conn_input_wanted(0) was sent for stop_input_at
  std::string fed;       // what the plugin fed (the first 64 MiB of it)
  std::size_t fed_bytes = 0;
  std::string pending;  // output the server has not handed over yet
  std::size_t delivered = 0;
};

struct World;

/// An attachment: what wh_att points to.
struct Att {
  World* world = nullptr;
  wh_connector_plugin plugin{};
  void* ctx = nullptr;
  bool started = false;
  bool ended = false;  // under World::mu
  std::atomic<bool> released{false};
  std::atomic<bool> end_returned{false};
};

struct World {
  // ---- what a test sets before it attaches or connects (or inside run())
  std::uint32_t listener_flags = WH_LISTENER_TLS;
  int attach_result = WH_OK;
  int connect_result = WH_OK;  // of tcp_connect()'s on_tcp_connected(); WH_E_TIMEOUT comes after timeout_ms
  int conn_open_result = WH_OK;
  bool hold_writes = false;       // a tcp_writev() does not complete until release_write()
  bool echo = false;              // for connections opened from now on
  bool silent_peer = false;       // the peer takes the token and never sends its challenge
  std::size_t stop_input_at = 0;  // not 0: on_conn_input_wanted(0) from inside the conn_feed() that reaches it
  int timer_result = WH_OK;       // of timer_set()
  std::uint32_t write_timeout_ms = 30000;
  std::atomic<long> fail_posted{-1};     // allocations_left while a task of post() runs
  std::atomic<long> fail_connected{-1};  // and while on_tcp_connected() runs
  bool hold_posted = false;              // under mu: tasks of post() wait

  // ---- what a test reads inside run()
  Peer peer;
  std::map<std::uint64_t, Conn> conns;  // open: not yet closed by the plugin
  std::vector<int> conn_open_results;
  std::size_t conns_closed = 0;
  std::size_t conns_reset = 0;  // of them, with reset 1
  std::size_t stale_calls = 0;  // tcp_writev() and tcp_close() for a socket that has ended
  std::size_t pauses = 0, resumes = 0;
  std::uint64_t sock = 0;       // the open socket, or 0
  std::size_t sockets = 0;      // tcp_connect() calls
  std::size_t sock_closes = 0;  // tcp_close() calls
  std::size_t writes = 0;       // tcp_writev() calls
  bool draining = false;
  std::atomic<int> ends{0}, end_reason{0}, dropped{0}, wrong_thread{0}, broken_rule{0};

  std::mutex mu;
  std::condition_variable cv;
  std::deque<std::function<void()>> tasks;
  struct Posted {
    Att* att;
    void (*fn)(void*, int) noexcept;
    void* arg;
  };
  std::deque<Posted> posted;
  bool quit = false;
  std::thread thread;
  std::thread::id loop_id;
  std::vector<std::thread> helpers;  // I/O thread adds; joined at the end
  std::atomic<bool> stopping{false};

  Att* att = nullptr;  // the one attachment; I/O thread
  std::uint64_t next_handle = 100;
  std::map<std::uint64_t, std::uint64_t> timers;  // id -> deadline
  std::uint64_t sock_user = 0;
  bool sock_connected = false;
  bool in_conn_callback = false;
  bool write_in_flight = false;
  std::vector<wh_iovec> flight;  // the plugin's bytes: read when the write completes, as a kernel would

  World() {
    thread = std::thread([this] { loop(); });
    loop_id = thread.get_id();
  }
  ~World() {
    stopping = true;
    run([] {});  // no helper is added after this
    for (std::thread& helper : helpers) helper.join();
    run([this] {
      if (att != nullptr && !att->ended) end(WH_END_ENGINE_STOPPED);
    });
    {
      const std::lock_guard lock(mu);
      quit = true;
    }
    cv.notify_all();
    thread.join();
    if (att != nullptr && att->released) delete att;
  }

  bool on_loop() const { return std::this_thread::get_id() == loop_id; }

  /// Runs `fn` on the I/O thread and waits for it.
  void run(std::function<void()> fn) {
    std::promise<void> done;
    {
      const std::lock_guard lock(mu);
      tasks.push_back([&] {
        fn();
        done.set_value();
      });
    }
    cv.notify_all();
    done.get_future().wait();
  }
  /// Queues `fn` for the I/O thread, behind everything queued so far.
  void defer(std::function<void()> fn) {
    {
      const std::lock_guard lock(mu);
      tasks.push_back(std::move(fn));
    }
    cv.notify_all();
  }
  /// Waits until `check`, evaluated on the I/O thread, holds. False after 5 seconds.
  bool until(const std::function<bool()>& check) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    for (;;) {
      bool ok = false;
      run([&] { ok = check(); });
      if (ok) return true;
      if (std::chrono::steady_clock::now() >= deadline) return false;
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
  }
  /// Holds the tasks of post() back, or lets them go: in the order they came, or the last one first.
  /// The interface orders the tasks of one thread only.
  void hold(bool held, bool reversed = false) {
    {
      const std::lock_guard lock(mu);
      hold_posted = held;
      if (reversed) std::reverse(posted.begin(), posted.end());
    }
    cv.notify_all();
  }
  /// Moves the clock forward; due timers fire.
  void advance(std::chrono::milliseconds by) {
    clock_offset += static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(by).count());
    cv.notify_all();
  }

  void loop() {
    std::unique_lock lock(mu);
    for (;;) {
      if (!tasks.empty()) {
        auto fn = std::move(tasks.front());
        tasks.pop_front();
        lock.unlock();
        fn();
        lock.lock();
        continue;
      }
      if (!posted.empty() && !hold_posted && posted.front().att->started) {
        const Posted task = posted.front();
        posted.pop_front();
        lock.unlock();
        {
          const Allocations short_of(fail_posted.load());
          task.fn(task.arg, WH_POST_RUN);
        }
        lock.lock();
        continue;
      }
      std::uint64_t due = 0;
      for (const auto& [id, deadline] : timers) {
        if (deadline <= now_ns()) {
          due = id;
          break;
        }
      }
      if (due != 0) {
        timers.erase(due);
        lock.unlock();
        if (att != nullptr && !att->ended) att->plugin.on_timer(att->ctx, due);
        lock.lock();
        continue;
      }
      if (quit) return;
      cv.wait_for(lock, std::chrono::milliseconds(2));
    }
  }

  // ---- the end of the attachment (I/O thread)

  void end(int reason) {
    std::deque<Posted> left;
    {
      const std::lock_guard lock(mu);
      if (att->ended) return;
      att->ended = true;
      left.swap(posted);
    }
    // Every handle ends in the same step, without a callback for any of them.
    timers.clear();
    conns.clear();
    sock = 0;
    write_in_flight = false;
    flight.clear();
    for (const Posted& task : left) {
      ++dropped;
      task.fn(task.arg, WH_POST_DROPPED);
    }
    end_reason = reason;
    void* ctx = att->ctx;
    att->plugin.on_end(ctx, reason);
    att->end_returned = true;
    ++ends;
  }

  /// The listener closes: on_drain(), and the end when the plugin has no connection open.
  void drain() {
    draining = true;
    if (att->plugin.on_drain != nullptr) att->plugin.on_drain(att->ctx, now_ns() + 10'000'000'000ull);
    drained();
  }
  void drained() {
    if (draining && conns.empty() && !att->ended) defer([this] { end(WH_END_LISTENER_CLOSED); });
  }

  // ---- the tunnel's socket, from the peer's side (I/O thread)

  /// The peer sends `bytes`: on_tcp_read() in pieces of at most `piece`.
  void peer_send(std::string bytes, std::size_t piece = 64 * 1024) {
    const std::uint64_t to = sock;
    for (std::size_t at = 0; at < bytes.size(); at += piece) {
      std::string part = bytes.substr(at, piece);
      defer([this, to, part = std::move(part)]() mutable {
        if (sock != to || to == 0) return;
        att->plugin.on_tcp_read(att->ctx, to, sock_user, reinterpret_cast<std::uint8_t*>(part.data()), part.size());
      });
    }
  }
  /// The peer closes, or the socket fails. A write in flight fails first.
  void peer_close(int error = WH_E_EOF) {
    const std::uint64_t was = std::exchange(sock, 0);
    if (was == 0) return;
    if (std::exchange(write_in_flight, false)) {
      flight.clear();
      att->plugin.on_tcp_written(att->ctx, was, sock_user, WH_E_IO);
      if (att->ended) return;
    }
    att->plugin.on_tcp_closed(att->ctx, was, sock_user, error, 0);
  }
  /// Completes the write in flight: the peer reads the bytes now.
  void release_write() {
    if (!std::exchange(write_in_flight, false)) return;
    std::string bytes;
    for (const wh_iovec& piece : flight) bytes.append(static_cast<const char*>(piece.data), piece.size);
    flight.clear();
    const std::string reply = silent_peer ? std::string() : peer.receive(bytes);
    const std::uint64_t to = sock;
    att->plugin.on_tcp_written(att->ctx, to, sock_user, WH_OK);
    if (!reply.empty() && sock == to) peer_send(reply);
  }

  // ---- connections, from the server's side (I/O thread)

  void conn_callback(const std::function<void()>& call) {
    if (in_conn_callback) ++broken_rule;  // the host never calls an on_conn_* from inside another
    in_conn_callback = true;
    call();
    in_conn_callback = false;
  }
  /// Hands over what the server has for the connection, while it is not paused.
  void deliver(std::uint64_t id) {
    for (;;) {
      const auto found = conns.find(id);
      if (found == conns.end() || found->second.paused || found->second.pending.empty()) return;
      Conn& conn = found->second;
      const std::string part = conn.pending.substr(0, 64 * 1024);
      conn.pending.erase(0, part.size());
      conn.delivered += part.size();
      const std::uint64_t user = conn.user;
      conn_callback([&] {
        att->plugin.on_conn_output(att->ctx, id, user, reinterpret_cast<const std::uint8_t*>(part.data()), part.size());
      });
    }
  }
  void conn_send(std::uint64_t id, const std::string& bytes) {
    conns.at(id).pending += bytes;
    deliver(id);
  }
  void conn_closed(std::uint64_t id, int reset) {
    Conn& conn = conns.at(id);
    conn.server_closed = true;
    const std::uint64_t user = conn.user;
    conn_callback([&] { att->plugin.on_conn_closed(att->ctx, id, user, reset); });
  }
  void conn_input_wanted(std::uint64_t id, int wanted) {
    const std::uint64_t user = conns.at(id).user;
    conn_callback([&] { att->plugin.on_conn_input_wanted(att->ctx, id, user, wanted); });
  }
  std::uint64_t only_conn() const { return conns.size() == 1 ? conns.begin()->first : 0; }
};

// ---- the table

inline Att* att_of(wh_att* att) { return reinterpret_cast<Att*>(att); }

/// WH_OK if the call may go on: the attachment lives and the caller is its I/O thread.
inline int check(Att* att) {
  World& world = *att->world;
  {
    const std::lock_guard lock(world.mu);
    if (att->ended) return WH_E_STOPPED;
  }
  if (!world.on_loop()) {
    ++world.wrong_thread;
    return WH_E_THREAD;
  }
  return WH_OK;
}

inline int host_attach(void* listener, const wh_attach* args, wh_att** out) noexcept {
  const Allocations enough(-1);
  World& world = *static_cast<World*>(listener);
  if (world.attach_result != WH_OK) return world.attach_result;
  if (args->size != WH_ATTACH_SIZE_1_0 || args->plugin->size != WH_CONNECTOR_PLUGIN_SIZE_1_0) return WH_E_INVALID;
  Att* att = new Att;
  att->world = &world;
  att->plugin = *args->plugin;  // copied during the call
  att->ctx = args->ctx;
  *out = reinterpret_cast<wh_att*>(att);
  world.defer([&world, att] {
    world.att = att;
    {
      const std::lock_guard lock(world.mu);
      if (att->ended) return;
      att->started = true;
    }
    att->plugin.on_start(att->ctx, reinterpret_cast<wh_att*>(att));
  });
  return WH_OK;
}

inline int host_detach(wh_att* handle) noexcept {
  const Allocations enough(-1);
  Att* att = att_of(handle);
  World& world = *att->world;
  {
    const std::lock_guard lock(world.mu);
    if (att->ended) return WH_E_STOPPED;
  }
  world.defer([&world, att] {
    world.att = att;
    world.end(WH_END_DETACHED);
  });
  return WH_OK;
}

inline void host_release(wh_att* handle) noexcept {
  const Allocations enough(-1);
  Att* att = att_of(handle);
  host_detach(handle);
  att->released = true;  // freed by the World: the test may still look at it
}

inline int host_info(wh_att* handle, wh_info* out) noexcept {
  const Allocations enough(-1);
  Att* att = att_of(handle);
  if (const int rc = check(att)) return rc;
  if (out->size < WH_INFO_SIZE_1_0) return WH_E_INVALID;
  out->size = WH_INFO_SIZE_1_0;
  out->listener_flags = att->world->listener_flags;
  out->conn_input_high = 256 * 1024;
  out->conn_input_low = 64 * 1024;
  out->conn_output_max = 64 * 1024;
  out->tcp_read_max = 64 * 1024;
  out->iov_max = 64;
  out->write_timeout_ms = att->world->write_timeout_ms;
  return WH_OK;
}

inline int host_post(wh_att* handle, void (*fn)(void*, int) noexcept, void* arg) noexcept {
  Att* att = att_of(handle);
  World& world = *att->world;
  {
    const std::lock_guard lock(world.mu);
    if (att->ended) return WH_E_STOPPED;
    world.posted.push_back({att, fn, arg});
  }
  world.cv.notify_all();
  return WH_OK;
}

inline std::uint64_t host_now() noexcept { return now_ns(); }

inline int host_timer_set(wh_att* handle, std::uint64_t id, std::uint64_t deadline) noexcept {
  const Allocations enough(-1);
  Att* att = att_of(handle);
  if (const int rc = check(att)) return rc;
  if (att->world->timer_result != WH_OK) return att->world->timer_result;
  att->world->timers[id] = deadline;
  return WH_OK;
}
inline int host_timer_cancel(wh_att* handle, std::uint64_t id) noexcept {
  const Allocations enough(-1);
  Att* att = att_of(handle);
  if (const int rc = check(att)) return rc;
  att->world->timers.erase(id);
  return WH_OK;
}

inline int host_tcp_connect(wh_att* handle, const wh_tcp_connect* args, wh_sock* out) noexcept {
  const Allocations enough(-1);
  Att* att = att_of(handle);
  if (const int rc = check(att)) return rc;
  World& world = *att->world;
  if (args->size != WH_TCP_CONNECT_SIZE_1_0 || args->timeout_ms == 0 || args->host.size == 0) return WH_E_INVALID;
  const std::uint64_t sock = ++world.next_handle;
  ++world.sockets;
  world.sock = sock;
  world.sock_user = args->user;
  world.sock_connected = false;
  world.peer = Peer();
  const int result = world.connect_result;
  const auto done = [&world, att, sock, result] {
    if (world.sock != sock || att->ended) return;  // closed meanwhile: nothing is called for it
    if (result != WH_OK) world.sock = 0;
    world.sock_connected = result == WH_OK;
    const Allocations short_of(world.fail_connected.load());
    att->plugin.on_tcp_connected(att->ctx, sock, world.sock_user, result, 0);
  };
  if (result == WH_E_TIMEOUT) {
    // After timeout_ms on the test's clock: a timer of the host's own, which the plugin does not see.
    const std::uint64_t at = now_ns() + std::uint64_t{args->timeout_ms} * 1'000'000u;
    world.helpers.emplace_back([&world, at, done] {
      while (now_ns() < at && !world.stopping) std::this_thread::sleep_for(std::chrono::milliseconds(1));
      if (!world.stopping) world.defer(done);
    });
  } else {
    world.defer(done);
  }
  *out = sock;
  return WH_OK;
}

inline int host_tcp_writev(wh_att* handle, wh_sock sock, const wh_iovec* iov, std::size_t count) noexcept {
  const Allocations enough(-1);
  Att* att = att_of(handle);
  if (const int rc = check(att)) return rc;
  World& world = *att->world;
  if (count == 0 || count > 64) return WH_E_INVALID;
  if (sock != world.sock || sock == 0) {
    ++world.stale_calls;
    return WH_E_STALE;
  }
  if (world.write_in_flight || !world.sock_connected) return WH_E_STATE;
  world.write_in_flight = true;
  ++world.writes;
  world.flight.assign(iov, iov + count);  // the pieces, not the array, stay the plugin's
  if (!world.hold_writes) {
    world.defer([&world, sock] {
      if (world.sock == sock) world.release_write();
    });
  }
  return WH_OK;
}

inline int host_tcp_pause_read(wh_att*, wh_sock, int) noexcept { return WH_E_UNSUPPORTED; }

inline int host_tcp_close(wh_att* handle, wh_sock sock) noexcept {
  const Allocations enough(-1);
  Att* att = att_of(handle);
  if (const int rc = check(att)) return rc;
  World& world = *att->world;
  if (sock != world.sock || sock == 0) {
    ++world.stale_calls;
    return WH_E_STALE;
  }
  world.sock = 0;
  world.write_in_flight = false;
  world.flight.clear();
  ++world.sock_closes;
  return WH_OK;
}

struct ToyCipher {
  int unused = 0;
};
inline int host_cipher_new(const wh_cipher_spec* spec, wh_cipher** out) noexcept {
  const Allocations enough(-1);
  if (spec->size != WH_CIPHER_SPEC_SIZE_1_0 || spec->key_size != 32 || spec->iv_size != 16) return WH_E_INVALID;
  ++ciphers_alive;
  *out = reinterpret_cast<wh_cipher*>(new ToyCipher);
  return WH_OK;
}
inline int host_cipher_update(wh_cipher*, std::uint8_t*, std::size_t size) noexcept {
  const Allocations enough(-1);
  return size % 16 == 0 ? WH_OK : WH_E_INVALID;
}
inline void host_cipher_free(wh_cipher* cipher) noexcept {
  const Allocations enough(-1);
  if (cipher == nullptr) return;
  --ciphers_alive;
  delete reinterpret_cast<ToyCipher*>(cipher);
}
inline int host_sha256(const std::uint8_t* data, std::size_t size, std::uint8_t out[32]) noexcept {
  const Allocations enough(-1);
  toy_hash(data, size, out);
  return WH_OK;
}
inline int host_random(std::uint8_t* out, std::size_t size) noexcept {
  const Allocations enough(-1);
  static std::atomic<std::uint32_t> state{12345};
  for (std::size_t i = 0; i < size; ++i) out[i] = static_cast<std::uint8_t>(state.fetch_add(2654435761u) >> 13);
  return WH_OK;
}

inline int host_conn_open(wh_att* handle, const wh_conn_open* args, wh_conn* out) noexcept {
  const Allocations enough(-1);
  Att* att = att_of(handle);
  if (const int rc = check(att)) return rc;
  World& world = *att->world;
  if (args->size != WH_CONN_OPEN_SIZE_1_0 || args->flags != 0 || args->zero != 0 || args->remote.zero != 0) {
    return WH_E_INVALID;
  }
  const int result = world.draining ? WH_E_LISTENER_CLOSED : world.conn_open_result;
  world.conn_open_results.push_back(result);
  if (result != WH_OK) return result;
  const std::uint64_t id = ++world.next_handle;
  Conn& conn = world.conns[id];
  conn.user = args->user;
  conn.remote = args->remote;
  conn.echo = world.echo;
  *out = id;
  return WH_OK;
}

inline int host_conn_feed(wh_att* handle, wh_conn id, const std::uint8_t* data, std::size_t size) noexcept {
  const Allocations enough(-1);
  Att* att = att_of(handle);
  if (const int rc = check(att)) return rc;
  World& world = *att->world;
  const auto found = world.conns.find(id);
  if (found == world.conns.end()) return WH_E_STALE;
  Conn& conn = found->second;
  if (conn.server_closed) return WH_OK;
  conn.fed_bytes += size;
  if (conn.fed.size() < (std::size_t{64} << 20)) conn.fed.append(reinterpret_cast<const char*>(data), size);
  if (world.stop_input_at != 0 && !conn.stopped && conn.fed_bytes >= world.stop_input_at) {
    conn.stopped = true;
    world.conn_input_wanted(id, 0);  // before conn_feed() returns
  }
  if (world.conns.count(id) != 0 && conn.echo) {
    conn.pending.append(reinterpret_cast<const char*>(data), size);
    // Before it returns, unless this is called from inside an on_conn_* function: then from the loop.
    if (world.in_conn_callback) {
      world.defer([&world, id] { world.deliver(id); });
    } else {
      world.deliver(id);
    }
  }
  return WH_OK;
}

inline int host_conn_pause_output(wh_att* handle, wh_conn id, int paused) noexcept {
  const Allocations enough(-1);
  Att* att = att_of(handle);
  if (const int rc = check(att)) return rc;
  World& world = *att->world;
  if (paused != 0 && paused != 1) return WH_E_UNSUPPORTED;
  const auto found = world.conns.find(id);
  if (found == world.conns.end()) return WH_E_STALE;
  Conn& conn = found->second;
  if (conn.server_closed) return WH_OK;
  if (conn.paused == (paused == 1)) return WH_OK;
  conn.paused = paused == 1;
  ++(paused == 1 ? world.pauses : world.resumes);
  if (paused == 0) {
    if (world.in_conn_callback) {
      world.defer([&world, id] { world.deliver(id); });
    } else {
      world.deliver(id);
    }
  }
  return WH_OK;
}

inline int host_conn_close(wh_att* handle, wh_conn id, int reset) noexcept {
  const Allocations enough(-1);
  Att* att = att_of(handle);
  if (const int rc = check(att)) return rc;
  World& world = *att->world;
  if (world.conns.erase(id) == 0) return WH_E_STALE;
  ++world.conns_closed;
  if (reset != 0) ++world.conns_reset;
  world.drained();
  return WH_OK;
}

inline const wh_connector_host table = {
    WH_CONNECTOR_HOST_SIZE_1_0,
    WH_CONNECTOR_MAJOR,
    WH_CONNECTOR_MINOR,
    0,
    0,
    &host_attach,
    &host_detach,
    &host_release,
    &host_info,
    &host_post,
    &host_now,
    &host_timer_set,
    &host_timer_cancel,
    &host_tcp_connect,
    &host_tcp_writev,
    &host_tcp_pause_read,
    &host_tcp_close,
    &host_cipher_new,
    &host_cipher_update,
    &host_cipher_free,
    &host_sha256,
    &host_random,
    &host_conn_open,
    &host_conn_feed,
    &host_conn_pause_output,
    &host_conn_close,
};

}  // namespace testhost
