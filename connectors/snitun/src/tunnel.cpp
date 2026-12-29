// SPDX-License-Identifier: MPL-2.0
// See tunnel.hpp. A comment that begins with "Rule:" names what of wirehawk/connector.h or of
// snitun_client's docs/session.md the code relies on.
#include "tunnel.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <memory>
#include <mutex>
#include <new>
#include <span>
#include <utility>
#include <vector>

#include "snitun/error.hpp"
#include "snitun/session.hpp"

namespace whsnitun {

namespace {

using snitun::ChannelId;
using snitun::Session;
using snitun::TimePoint;

// Rule: "The host reads an array of these as bytes, so a plugin may pass an array of a type of its own
// that has this layout": a batch of the session goes to tcp_writev() as it is.
static_assert(sizeof(snitun::ConstBuffer) == sizeof(wh_iovec) && alignof(snitun::ConstBuffer) == alignof(wh_iovec));
static_assert(offsetof(snitun::ConstBuffer, data) == offsetof(wh_iovec, data));
static_assert(offsetof(snitun::ConstBuffer, size) == offsetof(wh_iovec, size));
static_assert(Session::max_batch_buffers <= 64, "iov_max is at least 64");

constexpr std::uint64_t timer_id = 1;
constexpr int code_stopped = static_cast<int>(snitun::errc::stopped);

TimePoint time_of(std::uint64_t ns) noexcept {
  return TimePoint(std::chrono::duration_cast<TimePoint::duration>(std::chrono::nanoseconds(ns)));
}
std::uint64_t ns_of(TimePoint time) noexcept {
  const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(time.time_since_epoch()).count();
  return ns > 0 ? static_cast<std::uint64_t>(ns) : 1;
}

int code_of(std::error_code ec) noexcept {
  if (ec.category() == snitun::error_category()) return ec.value();
  return static_cast<int>(snitun::errc::connection_lost);
}

// ---- crypto: the session's primitives from the host's library

void* cipher_new(void* ctx, bool encrypt, const std::byte* key, const std::byte* iv) noexcept {
  const auto* host = static_cast<const wh_connector_host*>(ctx);
  wh_cipher_spec spec{};
  spec.size = WH_CIPHER_SPEC_SIZE_1_0;
  spec.cipher = WH_CIPHER_AES_256_CBC;
  spec.encrypt = encrypt ? 1 : 0;
  spec.key = reinterpret_cast<const std::uint8_t*>(key);
  spec.key_size = 32;
  spec.iv = reinterpret_cast<const std::uint8_t*>(iv);
  spec.iv_size = 16;
  wh_cipher* cipher = nullptr;
  return host->cipher_new(&spec, &cipher) == WH_OK ? cipher : nullptr;
}
bool cipher_update(void* ctx, void* cipher, std::byte* data, std::size_t size) noexcept {
  const auto* host = static_cast<const wh_connector_host*>(ctx);
  return host->cipher_update(static_cast<wh_cipher*>(cipher), reinterpret_cast<std::uint8_t*>(data), size) == WH_OK;
}
void cipher_free(void* ctx, void* cipher) noexcept {
  static_cast<const wh_connector_host*>(ctx)->cipher_free(static_cast<wh_cipher*>(cipher));
}
bool sha256(void* ctx, const std::byte* data, std::size_t size, std::byte* out) noexcept {
  const auto* host = static_cast<const wh_connector_host*>(ctx);
  return host->sha256(reinterpret_cast<const std::uint8_t*>(data), size, reinterpret_cast<std::uint8_t*>(out)) == WH_OK;
}
bool random_bytes(void* ctx, std::byte* out, std::size_t size) noexcept {
  const auto* host = static_cast<const wh_connector_host*>(ctx);
  return host->random_bytes(reinterpret_cast<std::uint8_t*>(out), size) == WH_OK;
}

// ---- what the I/O thread and Python's threads share

struct Shared {
  mutable std::mutex mu;
  mutable std::condition_variable cv;
  State state;  // under mu
  std::atomic<std::uint64_t> counters[Counters::count] = {};
  int read_fd = -1;
  int write_fd = -1;

  Shared() = default;
  Shared(const Shared&) = delete;
  Shared& operator=(const Shared&) = delete;
  ~Shared() {
    if (read_fd >= 0) ::close(read_fd);
    if (write_fd >= 0) ::close(write_fd);
  }

  bool make_pipe() noexcept {
    int fds[2];
    if (::pipe(fds) != 0) return false;
    for (const int fd : fds) {
      ::fcntl(fd, F_SETFD, ::fcntl(fd, F_GETFD) | FD_CLOEXEC);
      ::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL) | O_NONBLOCK);
    }
    read_fd = fds[0];
    write_fd = fds[1];
    return true;
  }

  // Never waits: the mutex is held for a few assignments by every side, and a full pipe already says
  // what one more byte would say.
  template <typename Change>
  void change(Change&& apply) noexcept {
    {
      const std::lock_guard lock(mu);
      apply(state);
      ++state.serial;
    }
    cv.notify_all();
    if (write_fd >= 0) {
      const char byte = 0;
      [[maybe_unused]] const auto written = ::write(write_fd, &byte, 1);
    }
  }
};

}  // namespace

// ---- the attachment: I/O thread only

class Tunnel final : private snitun::SessionEvents {
 public:
  Tunnel(const wh_connector_host* host, std::shared_ptr<Shared> shared) : host_(host), shared_(std::move(shared)) {
    crypto_.ctx = const_cast<wh_connector_host*>(host);
    crypto_.cipher_new = &cipher_new;
    crypto_.cipher_update = &cipher_update;
    crypto_.cipher_free = &cipher_free;
    crypto_.sha256 = &sha256;
    crypto_.random_bytes = &random_bytes;
  }

  static const wh_connector_plugin table;

  // What Python asks for, through post().
  struct Command {
    enum class Kind { connect, disconnect, access_list } kind;
    Tunnel* tunnel;
    std::uint64_t attempt = 0;
    ConnectArgs args;
    std::optional<snitun::AccessList> list;
  };
  static void run(void* arg, int run) noexcept {
    const std::unique_ptr<Command> command(static_cast<Command*>(arg));
    // Rule: a dropped task frees its argument and nothing else.
    if (run != WH_POST_RUN) return;
    Tunnel& t = *command->tunnel;
    switch (command->kind) {
      case Command::Kind::connect: t.begin(*command); break;
      case Command::Kind::disconnect: t.stop(command->attempt); break;
      case Command::Kind::access_list:
        t.access_ = std::move(command->list);
        if (t.live()) t.apply_access_list();
        break;
    }
  }

 private:
  // Counts the calls into the session that are on the stack. What follows from a call (the next write,
  // the timer, a resumed connection, the end of the tunnel) is done when the outermost one has
  // returned: the session forbids most calls from inside its callbacks.
  struct Call {
    explicit Call(Tunnel& tunnel) noexcept : tunnel_(tunnel) { ++tunnel_.depth_; }
    ~Call() { --tunnel_.depth_; }
    Call(const Call&) = delete;
    Call& operator=(const Call&) = delete;
    Tunnel& tunnel_;
  };

  struct Channel {
    wh_conn conn = 0;  // 0: the slot has no connection
    std::uint32_t generation = 0;
    bool closing = false;      // the server closed it (on_conn_closed): only its output is still owed
    bool stopped = false;      // on_conn_input_wanted(0) is in force
    std::uint64_t unread = 0;  // bytes fed since then: the server has read none of them
    bool paused = false;       // conn_pause_output(1) is in force
    bool resume = false;       // the session wants more: conn_pause_output(0) is due
    bool listed = false;       // the slot is in resume_; outlives the channel, so the list has a slot once
  };

  static std::uint64_t pack(ChannelId id) noexcept {
    return (static_cast<std::uint64_t>(id.generation) << 32) | id.index;
  }
  static ChannelId unpack(std::uint64_t user) noexcept {
    return {static_cast<std::uint32_t>(user), static_cast<std::uint32_t>(user >> 32)};
  }
  TimePoint now() const noexcept { return time_of(host_->now_ns()); }
  bool live() const noexcept { return session_ != nullptr && !dead_; }

  // Rule: `user` is an index, not a pointer. A callback for a connection that this side has closed, or
  // whose slot a later channel took, finds nothing: the slot then holds no connection or another one.
  Channel* channel_of(wh_conn conn, std::uint64_t user) noexcept {
    const ChannelId id = unpack(user);
    if (id.index >= channels_.size()) return nullptr;
    Channel& channel = channels_[id.index];
    return channel.conn == conn ? &channel : nullptr;
  }

  void count(unsigned which) noexcept { shared_->counters[which].fetch_add(1, std::memory_order_relaxed); }

  // ---- connect

  void begin(Command& command) noexcept {
    attempt_ = begun_ = command.attempt;
    established_ = false;
    // Its disconnect() was here first: tasks of two threads come in no order.
    if (attempt_ <= cancelled_) return attempt_over(code_stopped);
    if (draining_) return attempt_over(reason_listener_closed);
    // What a SniTun server forwards is the caller's TLS connection, and nothing in the tunnel
    // authenticates a byte of it: a listener that does not end TLS could serve none of it.
    if ((info_.listener_flags & WH_LISTENER_TLS) == 0) return attempt_over(reason_no_tls);
    args_.reset(new (std::nothrow) ConnectArgs(std::move(command.args)));  // the move takes no memory
    if (args_ == nullptr) return attempt_over(reason_no_memory);
    deadline_ns_ = host_->now_ns() + static_cast<std::uint64_t>(args_->timeout_ms) * 1'000'000u;
    wh_tcp_connect connect{};
    connect.size = WH_TCP_CONNECT_SIZE_1_0;
    connect.timeout_ms = args_->timeout_ms;
    connect.host.data = args_->host.data();
    connect.host.size = args_->host.size();
    connect.user = attempt_;
    connect.port = args_->port;
    // Rule: `*out` is a handle at once, and on_tcp_connected() comes later, from the loop.
    if (host_->tcp_connect(att_, &connect, &sock_) != WH_OK) {
      sock_ = 0;
      attempt_over(static_cast<int>(snitun::errc::connect_failed));
    }
  }

  void connected(wh_sock sock, int error) noexcept {
    if (sock != sock_ || attempt_ == 0) return;
    if (error != WH_OK) {
      sock_ = 0;  // Rule: the handle has ended
      const snitun::errc code = error == WH_E_RESOLVE   ? snitun::errc::resolve_failed
                                : error == WH_E_TIMEOUT ? snitun::errc::connect_timeout
                                                        : snitun::errc::connect_failed;
      return attempt_over(static_cast<int>(code));
    }
    snitun::SessionConfig config;
    // Rule: one on_conn_output() call hands over at most conn_output_max bytes, and after
    // conn_pause_output(1) at most that many more come. The pause is asked for above
    // channel_output_high, so the session's limit for a producer that does not stop is never met.
    const std::size_t needed = config.budgets.channel_output_high + 3 * static_cast<std::size_t>(info_.conn_output_max);
    if (config.budgets.channel_output_limit < needed) config.budgets.channel_output_limit = needed;
    int failed = reason_none;
    try {
      // The session's constructor takes its memory at once and throws if there is none; so do the
      // two tables here and the copy of the access list.
      channels_.assign(config.max_channels, Channel{});
      resume_.clear();
      resume_.reserve(config.max_channels);
      session_.reset(new Session(config, std::move(args_->credentials), crypto_, *this));
      session_->set_access_list(access_);
      if (const std::error_code refused = session_->start(time_of(deadline_ns_))) failed = code_of(refused);
    } catch (const std::bad_alloc&) {
      failed = reason_no_memory;
    }
    args_.reset();
    if (failed != reason_none) {
      session_.reset();
      host_->tcp_close(att_, sock_);
      sock_ = 0;
      return attempt_over(failed);
    }
    pump();
  }

  // The list for the tunnel that is up. Without the memory for the session's copy the old list would
  // stay in force, which may admit whom the new one keeps out: the tunnel ends instead.
  void apply_access_list() noexcept {
    try {
      session_->set_access_list(access_);
    } catch (const std::bad_alloc&) {
      lose(reason_no_memory);
    }
  }

  // Ends the tunnel or the handshake as a lost connection does, for a reason of this side.
  void lose(int reason) noexcept {
    if (!live()) return;
    end_reason_ = reason;
    {
      const Call call(*this);
      session_->transport_closed();
    }
    pump();
  }

  void stop(std::uint64_t attempt) noexcept {
    if (attempt > begun_) {
      // Its connect() is still on its way here: begin() will find this.
      cancelled_ = std::max(cancelled_, attempt);
      return;
    }
    if (attempt_ == 0 || attempt != attempt_) return;
    if (live()) {
      {
        const Call call(*this);
        session_->stop();
      }
      return pump();
    }
    if (session_ == nullptr) {  // still resolving or connecting
      if (sock_ != 0) host_->tcp_close(att_, sock_);
      sock_ = 0;
      attempt_over(code_stopped);
    }
  }

  // The attempt is over and nothing of it is left: tells Python.
  void attempt_over(int code) noexcept {
    const bool was_up = established_;
    attempt_ = 0;
    established_ = false;
    args_.reset();
    shared_->change([&](State& state) {
      if (state.phase == Phase::closed) return;
      state.phase = Phase::idle;
      if (was_up) {
        ++state.disconnects;
        state.disconnect_reason = code;
      } else {
        state.connect_error = code;
      }
    });
  }

  // ---- after every call into the session

  void pump() noexcept {
    if (depth_ != 0) return;
    resume_connections();
    if (live()) flush();
    if (live()) arm();
    publish();
    if (dead_) reap();
  }

  // What the server hands over for a caller comes in several calls, one after the other: a response is
  // its head and then its body. While a write is in flight they collect anyway; when none is, the
  // write waits for the task below, which runs when those calls are through, so that they share one
  // write and the server at the other end reads one piece.
  void pump_soon() {
    if (writing_ || !live()) return pump();
    if (soon_) return;
    // Rule: fn(arg, WH_POST_RUN) comes on this thread while the attachment lives, which is as long as
    // this object does; a dropped task frees its argument and nothing else, and this one has none.
    if (host_->post(att_, &Tunnel::soon, this) != WH_OK) return pump();
    soon_ = true;
  }
  static void soon(void* arg, int run) noexcept {
    if (run != WH_POST_RUN) return;
    Tunnel& t = *static_cast<Tunnel*>(arg);
    t.soon_ = false;
    t.pump();
  }

  // Rule: conn_pause_output(conn, 0) may call on_conn_output(), on_conn_input_wanted() and
  // on_conn_closed() of that connection before it returns. They call the session, so this runs
  // outside every session call; the depth is held so that they do not come back here.
  void resume_connections() {
    if (resume_.empty()) return;
    const Call call(*this);
    while (!resume_.empty()) {
      const std::uint32_t index = resume_.back();
      resume_.pop_back();
      Channel& channel = channels_[index];
      channel.listed = false;
      if (!std::exchange(channel.resume, false) || channel.conn == 0 || !channel.paused) continue;
      channel.paused = false;
      host_->conn_pause_output(att_, channel.conn, 0);
    }
  }

  void flush() {
    if (writing_ || sock_ == 0 || !session_->wants_write()) return;
    std::span<const snitun::ConstBuffer> batch;
    {
      const Call call(*this);  // a failing crypto function ends the session in here
      batch = session_->next_batch(now());
    }
    if (batch.empty() || dead_) return;
    // Rule: the bytes stay valid and unchanged until on_tcp_written() or this side's tcp_close(); the
    // session keeps them until batch_written() or its destruction, and tcp_close() comes before that.
    if (host_->tcp_writev(att_, sock_, reinterpret_cast<const wh_iovec*>(batch.data()), batch.size()) == WH_OK) {
      writing_ = true;
      return;
    }
    const Call call(*this);
    session_->transport_closed();
  }

  void arm() {
    const std::optional<TimePoint> wanted = session_->next_deadline();
    const std::uint64_t deadline = wanted ? ns_of(*wanted) : 0;
    if (deadline == armed_) return;
    if (deadline == 0) {
      armed_ = 0;
      host_->timer_cancel(att_, timer_id);
      return;
    }
    if (host_->timer_set(att_, timer_id, deadline) == WH_OK) {
      armed_ = deadline;
      return;
    }
    // Without its timer the session sends no ping, notices no silence and ends no handshake: the
    // tunnel would look up for ever. It ends here, as a connection that was lost.
    armed_ = 0;
    end_reason_ = reason_no_memory;
    const Call call(*this);
    session_->transport_closed();
  }

  void publish() noexcept {
    if (session_ == nullptr) return;
    const snitun::Stats stats = session_->stats();
    const auto set = [&](unsigned which, std::uint64_t value) {
      shared_->counters[which].store(base_.value[which] + value, std::memory_order_relaxed);
    };
    set(Counters::channels_open, stats.channels_open);
    set(Counters::channels_opened, stats.channels_opened);
    set(Counters::refused_access, stats.channels_refused);
    set(Counters::bytes_received, stats.bytes_received);
    set(Counters::bytes_sent, stats.bytes_sent);
  }

  // The session has ended (on_end below) and no call into it is on the stack.
  void reap() {
    const snitun::Stats stats = session_->stats();
    base_.value[Counters::channels_opened] += stats.channels_opened;
    base_.value[Counters::refused_access] += stats.channels_refused;
    base_.value[Counters::bytes_received] += stats.bytes_received;
    base_.value[Counters::bytes_sent] += stats.bytes_sent;
    session_.reset();
    dead_ = false;
    const int own = std::exchange(end_reason_, reason_none);
    attempt_over(own != reason_none ? own : code_of(end_code_));
  }

  // ---- SessionEvents: inside a call into the session

  void on_established() noexcept override {
    established_ = true;
    shared_->change([](State& state) {
      if (state.phase == Phase::connecting) state.phase = Phase::connected;
    });
  }

  bool on_channel(ChannelId id, const snitun::Address& remote) noexcept override {
    wh_conn_open open{};
    open.size = WH_CONN_OPEN_SIZE_1_0;
    open.user = pack(id);
    // Rule: the address is what the tunnel declares. The tunnel tells no port: 0, unknown. A channel
    // without an address never gets here: the session refuses the unspecified address.
    open.remote.family = remote.family == snitun::Address::Family::v4 ? WH_IPV4 : WH_IPV6;
    std::memcpy(open.remote.bytes, remote.bytes.data(), remote.family == snitun::Address::Family::v4 ? 4 : 16);
    wh_conn conn = 0;
    const int rc = host_->conn_open(att_, &open, &conn);
    if (rc != WH_OK) {
      // The session answers the server with a Close for this caller. A draining listener refuses
      // here, with WH_E_LISTENER_CLOSED.
      count(rc == WH_E_ADDRESS           ? Counters::refused_address
            : rc == WH_E_LISTENER_CLOSED ? Counters::refused_closing
                                         : Counters::refused_limit);
      return false;
    }
    Channel& channel = channels_[id.index];
    channel.conn = conn;
    channel.generation = id.generation;
    channel.closing = channel.stopped = channel.paused = channel.resume = false;
    channel.unread = 0;
    return true;
  }

  void on_data(ChannelId id, std::span<const std::byte> data) noexcept override {
    Channel& channel = channels_[id.index];
    if (channel.conn == 0 || channel.generation != id.generation) return;
    // Counted before the call: an on_conn_input_wanted(0) from inside it starts the count at zero, so
    // the bytes that made the server say stop are never part of it, wherever that call comes from.
    if (channel.stopped) channel.unread += data.size();
    // Rule: always taken, and copied. It may call on_conn_output(), on_conn_input_wanted() and
    // on_conn_closed() of this connection before it returns; each of them calls only what the session
    // allows from inside a callback. Nothing of `channel` is used afterwards.
    host_->conn_feed(att_, channel.conn, reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
  }

  void on_writable(ChannelId id, bool writable) noexcept override {
    Channel& channel = channels_[id.index];
    if (channel.conn == 0 || channel.generation != id.generation) return;
    if (!writable) {
      channel.resume = false;
      if (!std::exchange(channel.paused, true)) host_->conn_pause_output(att_, channel.conn, 1);
    } else if (channel.paused) {
      channel.resume = true;                                                  // done in pump()
      if (!std::exchange(channel.listed, true)) resume_.push_back(id.index);  // room was reserved
    }
  }

  void on_close(ChannelId id, std::error_code ec) noexcept override {
    Channel& channel = channels_[id.index];
    if (channel.conn == 0 || channel.generation != id.generation) return;
    // Rule: conn_close() exactly once per connection. Before on_conn_closed() it says the client is
    // gone; after it, that the output is on the tunnel's wire or given up, and `reset` has no effect.
    // Until here the connection has kept its place in the server's limits.
    //
    // No error: the caller closed, as with the FIN of a socket, and the server reads what it sent.
    // An error on a connection the server has not closed: the session ended the channel (it took
    // more input than its limit after the server said stop, or more output than the tunnel carries)
    // or the whole tunnel ended. That is the RST of a socket. Rule: with reset 1 the server drops
    // what it has not read before the call returns; the session's limits on input bound memory only
    // because of that.
    //
    // The session's limits count a channel only while it is open. A caller that sent less than the
    // limit and then closed would leave all of it with the server, counted by nobody, for as long as
    // its handler runs: beyond closed_unread_allowance that backlog goes with the connection too.
    const bool backlog = channel.unread > closed_unread_allowance;
    host_->conn_close(att_, channel.conn, (ec || backlog) && !channel.closing ? 1 : 0);
    channel.conn = 0;
  }

  void on_end(std::error_code ec) noexcept override {
    dead_ = true;
    end_code_ = ec;
    // Rule: tcp_close() ends the handle at once, nothing is called for it afterwards, and the bytes of
    // a write in flight are free when it returns: the session may go (reap) without waiting.
    if (sock_ != 0) host_->tcp_close(att_, sock_);
    sock_ = 0;
    writing_ = false;
    if (std::exchange(armed_, 0) != 0) host_->timer_cancel(att_, timer_id);
  }

  // ---- the plugin's table

  static Tunnel& self(void* ctx) noexcept { return *static_cast<Tunnel*>(ctx); }

  static void plugin_start(void* ctx, wh_att* att) noexcept {
    Tunnel& t = self(ctx);
    t.att_ = att;
    t.info_.size = WH_INFO_SIZE_1_0;
    // Without the numbers nothing can be sized: the attachment ends, and Python sees it closed.
    if (t.host_->info(att, &t.info_) != WH_OK) t.host_->detach(att);
  }

  static void plugin_drain(void* ctx, std::uint64_t) noexcept {
    // Rule: conn_open() refuses from now on, open requests finish, and the attachment ends when the
    // last connection is closed here, or at the deadline. So new channels are refused and the open
    // ones go on; an attempt that has no tunnel yet has no reason to go on.
    Tunnel& t = self(ctx);
    t.draining_ = true;
    if (t.attempt_ != 0 && !t.established_) t.stop(t.attempt_);
  }

  static void plugin_end(void* ctx, int reason) noexcept {
    // Rule: every socket, timer and connection ended in the same step, and no host function works any
    // more. The session is destroyed without its callbacks. This may run on the thread that stops the
    // engine: it waits for nothing.
    const std::unique_ptr<Tunnel> t(&self(ctx));
    const int code = reason == WH_END_DETACHED ? code_stopped : reason_listener_closed;
    t->session_.reset();
    t->shared_->counters[Counters::channels_open].store(0, std::memory_order_relaxed);
    t->shared_->change([&](State& state) {
      // close() of the handle has said it already, if that is what ended the attachment.
      if (state.phase == Phase::connected) {
        ++state.disconnects;
        state.disconnect_reason = code;
      } else if (state.phase == Phase::connecting) {
        state.connect_error = code;
      }
      state.phase = Phase::closed;
    });
  }

  static void plugin_timer(void* ctx, std::uint64_t id) noexcept {
    Tunnel& t = self(ctx);
    if (id != timer_id) return;
    t.armed_ = 0;
    if (!t.live()) return;
    {
      const Call call(t);
      t.session_->on_time(t.now());
    }
    t.pump();
  }

  static void plugin_tcp_connected(void* ctx, wh_sock sock, std::uint64_t, int error, int) noexcept {
    self(ctx).connected(sock, error);
  }

  static void plugin_tcp_read(void* ctx, wh_sock sock, std::uint64_t, std::uint8_t* data, std::size_t size) noexcept {
    Tunnel& t = self(ctx);
    if (sock != t.sock_ || !t.live()) return;
    {
      const Call call(t);
      // Rule: the plugin may change the bytes in place during the call: the session decrypts there.
      t.session_->feed({reinterpret_cast<std::byte*>(data), size}, t.now());
    }
    t.pump();
  }

  static void plugin_tcp_written(void* ctx, wh_sock sock, std::uint64_t, int error) noexcept {
    Tunnel& t = self(ctx);
    if (sock != t.sock_ || !t.live()) return;
    t.writing_ = false;
    if (error != WH_OK) return;  // Rule: after WH_E_IO, on_tcp_closed() follows
    {
      const Call call(t);
      t.session_->batch_written(t.now());
    }
    t.pump();
  }

  static void plugin_tcp_closed(void* ctx, wh_sock sock, std::uint64_t, int, int) noexcept {
    Tunnel& t = self(ctx);
    if (sock != t.sock_) return;
    t.sock_ = 0;  // Rule: the handle has ended
    t.writing_ = false;
    if (!t.live()) return;
    {
      const Call call(t);
      t.session_->transport_closed();
    }
    t.pump();
  }

  static void plugin_conn_output(void* ctx, wh_conn conn, std::uint64_t user, const std::uint8_t* data,
                                 std::size_t size) noexcept {
    Tunnel& t = self(ctx);
    if (!t.live() || t.channel_of(conn, user) == nullptr) return;
    {
      const Call call(t);
      // Rule: valid during the call only, so the session copies. Above its high-water mark it calls
      // on_writable(false), which pauses the connection from inside this call.
      t.session_->write(unpack(user), {reinterpret_cast<const std::byte*>(data), size});
    }
    t.pump_soon();
  }

  static void plugin_conn_input_wanted(void* ctx, wh_conn conn, std::uint64_t user, int wanted) noexcept {
    Tunnel& t = self(ctx);
    Channel* const channel = t.live() ? t.channel_of(conn, user) : nullptr;
    if (channel == nullptr) return;
    // Every stop begins a count of its own, and the server's "go on" says it has read what was fed.
    channel->stopped = wanted == 0;
    channel->unread = 0;
    {
      const Call call(t);
      // Rule: the tunnel's socket carries every channel and is never paused for one of them. The
      // session tells the server where the protocol can, counts what still arrives for the channel,
      // and closes that channel alone when its budget is overrun. conn_feed() takes the bytes meanwhile.
      t.session_->want_data(unpack(user), wanted != 0);
    }
    t.pump_soon();
  }

  static void plugin_conn_closed(void* ctx, wh_conn conn, std::uint64_t user, int reset) noexcept {
    Tunnel& t = self(ctx);
    Channel* const channel = t.live() ? t.channel_of(conn, user) : nullptr;
    if (channel == nullptr) return;
    {
      const Call call(t);
      if (reset != 0) {
        // Rule: "it drops what it holds and resets the channel, then conn_close()". Nothing of the
        // connection is owed to anyone, so it gives its place in the server's limits back now, and
        // not when a slow tunnel has taken the Close frame; on_close() then finds no connection.
        t.host_->conn_close(t.att_, conn, 1);
        channel->conn = 0;
        t.session_->abort(unpack(user));
      } else {
        // What is queued goes out first, for as long as the server would wait for a client on a
        // socket; on_close() follows, and conn_close() there.
        channel->closing = true;
        const std::uint32_t limit = t.info_.write_timeout_ms;
        const auto drain = limit != 0 ? std::chrono::milliseconds(limit) : std::chrono::milliseconds::max();
        t.session_->close(unpack(user), drain, t.now());
      }
    }
    t.pump_soon();
  }

  const wh_connector_host* host_;
  wh_att* att_ = nullptr;  // from on_start(); every other function comes after it
  std::shared_ptr<Shared> shared_;
  wh_info info_{};
  snitun::Crypto crypto_;
  std::optional<snitun::AccessList> access_;
  bool draining_ = false;

  // The attempt, and the tunnel that comes of it.
  std::uint64_t attempt_ = 0;          // 0: none
  std::uint64_t begun_ = 0;            // the number of the last attempt that got here
  std::uint64_t cancelled_ = 0;        // attempts up to this number were ended before they got here
  std::unique_ptr<ConnectArgs> args_;  // until the socket is connected
  std::uint64_t deadline_ns_ = 0;
  wh_sock sock_ = 0;
  bool writing_ = false;
  bool soon_ = false;  // the task of pump_soon() is on its way
  bool established_ = false;
  bool dead_ = false;  // the session called on_end(); reap() is due
  std::error_code end_code_;
  int end_reason_ = reason_none;  // set: the tunnel ends for this reason of the connector, not for end_code_
  std::unique_ptr<Session> session_;
  std::vector<Channel> channels_;  // by ChannelId::index
  std::vector<std::uint32_t> resume_;
  unsigned depth_ = 0;
  std::uint64_t armed_ = 0;  // the timer's deadline; 0: not set
  Counters base_;            // of the tunnels before this one
};

const wh_connector_plugin Tunnel::table = {
    WH_CONNECTOR_PLUGIN_SIZE_1_0,
    WH_CONNECTOR_MAJOR,
    WH_CONNECTOR_MINOR,
    0,
    0,
    &Tunnel::plugin_start,
    &Tunnel::plugin_drain,
    &Tunnel::plugin_end,
    &Tunnel::plugin_timer,
    &Tunnel::plugin_tcp_connected,
    &Tunnel::plugin_tcp_read,
    &Tunnel::plugin_tcp_written,
    &Tunnel::plugin_tcp_closed,
    &Tunnel::plugin_conn_output,
    &Tunnel::plugin_conn_input_wanted,
    &Tunnel::plugin_conn_closed,
};

// ---- the handle: any thread

class Handle {
 public:
  const wh_connector_host* host = nullptr;
  wh_att* att = nullptr;
  Tunnel* tunnel = nullptr;  // only ever passed back to the I/O thread: on_end() frees it
  std::shared_ptr<Shared> shared;
  std::mutex api;       // serialises the calls below; never taken on the I/O thread
  bool closed = false;  // under api
  pid_t pid = ::getpid();

  // Hands a command to the I/O thread. WH_OK, `closed` or `no_memory`.
  int post(std::unique_ptr<Tunnel::Command> command) {
    if (command == nullptr) return no_memory;
    command->tunnel = tunnel;
    const int rc = host->post(att, &Tunnel::run, command.get());
    if (rc == WH_OK) {
      // Rule: the host has `arg` until fn is called, which happens exactly once
      static_cast<void>(command.release());
      return WH_OK;
    }
    return rc == WH_E_NOMEM ? no_memory : whsnitun::closed;
  }
};

int attach(const wh_connector_ref* ref, bool wake_fd, Handle** out) {
  // Rule: check ref->size, host->size and host->major before anything else is read.
  if (ref == nullptr || ref->size < WH_CONNECTOR_REF_SIZE_1_0 || ref->host == nullptr) return WH_E_VERSION;
  const wh_connector_host* host = ref->host;
  if (host->size < WH_CONNECTOR_HOST_SIZE_1_0 || host->major != WH_CONNECTOR_MAJOR) return WH_E_VERSION;

  std::unique_ptr<Handle> handle(new (std::nothrow) Handle);
  std::shared_ptr<Shared> shared;
  try {
    shared = std::make_shared<Shared>();
  } catch (const std::bad_alloc&) {
  }
  if (handle == nullptr || shared == nullptr || (wake_fd && !shared->make_pipe())) return no_memory;
  std::unique_ptr<Tunnel> tunnel(new (std::nothrow) Tunnel(host, shared));
  if (tunnel == nullptr) return no_memory;

  wh_attach args{};
  args.size = WH_ATTACH_SIZE_1_0;
  args.plugin = &Tunnel::table;
  args.ctx = tunnel.get();
  args.name.data = "snitun";
  args.name.size = 6;
  // Rule: the context is ready before the call: plugin functions may run before attach() returns, and
  // on_end() may have freed the context by then. So nothing of it is read afterwards.
  handle->tunnel = tunnel.get();
  const int rc = host->attach(ref->listener, &args, &handle->att);
  if (rc != WH_OK) return rc;  // Rule: if attach() fails, nothing of the plugin is ever called
  (void)tunnel.release();      // Rule: on_end() comes exactly once, and frees it
  handle->host = host;
  handle->shared = std::move(shared);
  *out = handle.release();
  return WH_OK;
}

bool host_version(const wh_connector_ref* ref, unsigned* major, unsigned* minor) {
  if (ref == nullptr || ref->size < WH_CONNECTOR_REF_SIZE_1_0 || ref->host == nullptr) return false;
  if (ref->host->size < offsetof(wh_connector_host, zero)) return false;
  *major = ref->host->major;
  *minor = ref->host->minor;
  return true;
}

int connect(Handle* handle, ConnectArgs args, std::uint64_t* attempt) {
  if (args.host.empty() || args.host.size() > 253 || args.timeout_ms == 0) return invalid;
  if (Session::validate(args.credentials)) return invalid;
  std::unique_ptr<Tunnel::Command> command(new (std::nothrow)
                                               Tunnel::Command{Tunnel::Command::Kind::connect, nullptr, 0, {}, {}});
  if (command == nullptr) return no_memory;
  command->args = std::move(args);

  const std::lock_guard api(handle->api);
  if (handle->closed) return closed;
  Shared& shared = *handle->shared;
  std::uint64_t number = 0;
  int refused = WH_OK;
  shared.change([&](State& state) {
    if (state.phase != Phase::idle) {
      refused = state.phase == Phase::closed ? closed : busy;
      return;
    }
    state.phase = Phase::connecting;
    state.connect_error = reason_none;
    number = ++state.attempt;
  });
  if (refused != WH_OK) return refused;
  command->attempt = number;
  const int rc = handle->post(std::move(command));
  if (rc != WH_OK) {
    // Nothing runs for this attempt. `closed`: the attachment has ended, or this is the child of a
    // fork(), where on_end() never comes to say so.
    shared.change([&](State& state) {
      if (state.phase == Phase::connecting) state.phase = rc == closed ? Phase::closed : Phase::idle;
      if (state.connect_error == reason_none) state.connect_error = code_stopped;
    });
    return rc;
  }
  *attempt = number;
  return WH_OK;
}

int disconnect(Handle* handle, std::uint64_t attempt) {
  const std::lock_guard api(handle->api);
  if (handle->closed) return closed;
  if (attempt == 0 || attempt > state(handle).attempt) return invalid;
  std::unique_ptr<Tunnel::Command> command(new (std::nothrow)
                                               Tunnel::Command{Tunnel::Command::Kind::disconnect, nullptr, 0, {}, {}});
  if (command != nullptr) command->attempt = attempt;
  return handle->post(std::move(command));
}

int set_access_list(Handle* handle, std::optional<snitun::AccessList> list) {
  if (list && !list->valid()) return invalid;
  const std::lock_guard api(handle->api);
  if (handle->closed) return closed;
  std::unique_ptr<Tunnel::Command> command(new (std::nothrow)
                                               Tunnel::Command{Tunnel::Command::Kind::access_list, nullptr, 0, {}, {}});
  if (command != nullptr) command->list = std::move(list);
  return handle->post(std::move(command));
}

State state(const Handle* handle) {
  const std::lock_guard lock(handle->shared->mu);
  return handle->shared->state;
}

Counters counters(const Handle* handle) {
  Counters out;
  for (unsigned i = 0; i < Counters::count; ++i) {
    out.value[i] = handle->shared->counters[i].load(std::memory_order_relaxed);
  }
  return out;
}

bool wait(const Handle* handle, std::uint64_t serial, std::int64_t timeout_ms) {
  Shared& shared = *handle->shared;
  std::unique_lock lock(shared.mu);
  const auto changed = [&] { return shared.state.serial != serial; };
  if (timeout_ms < 0) {
    shared.cv.wait(lock, changed);
    return true;
  }
  return shared.cv.wait_for(lock, std::chrono::milliseconds(timeout_ms), changed);
}

int wake_fd(const Handle* handle) { return handle->shared->read_fd; }

void close(Handle* handle) {
  const std::lock_guard api(handle->api);
  if (std::exchange(handle->closed, true)) return;
  // Rule: release() on a live attachment detaches it, and on_end() still comes and frees the context.
  // Where it never comes (a child of fork(), a halted engine), this side says that the handle is done.
  handle->host->release(handle->att);
  handle->shared->change([](State& state) {
    if (state.phase == Phase::connecting && state.connect_error == reason_none) state.connect_error = code_stopped;
    if (state.phase == Phase::connected) {
      ++state.disconnects;
      state.disconnect_reason = code_stopped;
    }
    state.phase = Phase::closed;
  });
}

void destroy(Handle* handle) {
  if (::getpid() != handle->pid) return;
  close(handle);
  delete handle;
}

}  // namespace whsnitun
