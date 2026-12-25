// An example of the byte entry of wirehawk/connector.h: the whole SniTun connector, which is
// `snitun::Session` (the protocol, without I/O) on the host's socket, timers and crypto.
//
// Compile only (check.sh, when SNITUN_CLIENT_INCLUDE names the include directory of snitun_client): it
// shows that the header is enough to write this. The real adapter lives in snitun_client. A comment
// that begins with "Rule:" names the sentence of the header that the code relies on.
#include <wirehawk/connector.h>

#include <chrono>
#include <cstring>
#include <memory>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

#include <snitun/session.hpp>

namespace snitun_connector {

// Events for the Python side. `notify` is called on the server's I/O thread, and `ended` possibly on the
// thread that stops the engine while it holds the GIL. Rule: no plugin function blocks or takes the
// GIL, so `notify` only sets a flag and writes to a pipe or eventfd that the event loop watches.
enum Event : int { established = 1, disconnected = 2, connect_failed = 3, ended = 4 };
using Notify = void (*)(void* arg, int event, int code) noexcept;

struct Connector;  // what the Python object holds
int attach(const void* capsule_pointer, Notify notify, void* arg, Connector** out);
int connect(Connector* connector, std::string host, std::uint16_t port, snitun::Credentials credentials);
int stop(Connector* connector);
void release(Connector* connector);

namespace {

using snitun::ChannelId;
using snitun::TimePoint;

constexpr std::uint64_t timer_session = 1;
constexpr auto handshake_time = std::chrono::seconds(30);
constexpr auto close_drain = std::chrono::seconds(10);
constexpr std::uint32_t connect_timeout_ms = 30000;

// Rule: the host reads the array as bytes, so a type of the plugin's with the layout of struct iovec may
// be passed. A batch of the session goes to tcp_writev() as it is.
static_assert(sizeof(snitun::ConstBuffer) == sizeof(wh_iovec) && alignof(snitun::ConstBuffer) == alignof(wh_iovec));
static_assert(offsetof(snitun::ConstBuffer, data) == offsetof(wh_iovec, data));
static_assert(offsetof(snitun::ConstBuffer, size) == offsetof(wh_iovec, size));
static_assert(std::is_standard_layout_v<snitun::ConstBuffer>);
constexpr std::size_t batch_max = 64;  // of Session::next_batch(). Rule: iov_max is at least 64.

std::uint64_t pack(ChannelId id) noexcept { return (std::uint64_t{id.index} << 32) | id.generation; }
ChannelId unpack(std::uint64_t user) noexcept {
  return {static_cast<std::uint32_t>(user >> 32), static_cast<std::uint32_t>(user)};
}

// --- snitun::Crypto on the host's functions. Rule: any thread, always, also without an attachment.
const wh_connector_host* host_of(void* ctx) noexcept { return static_cast<const wh_connector_host*>(ctx); }
void* crypto_new(void* ctx, bool encrypt, const std::byte* key, const std::byte* iv) noexcept {
  wh_cipher_spec spec{};
  spec.size = WH_CIPHER_SPEC_SIZE_1_0;
  spec.cipher = WH_CIPHER_AES_256_CBC;
  spec.encrypt = encrypt ? 1 : 0;
  spec.key = reinterpret_cast<const std::uint8_t*>(key);
  spec.key_size = 32;
  spec.iv = reinterpret_cast<const std::uint8_t*>(iv);
  spec.iv_size = 16;
  wh_cipher* out = nullptr;
  return host_of(ctx)->cipher_new(&spec, &out) == WH_OK ? out : nullptr;
}
bool crypto_update(void* ctx, void* cipher, std::byte* data, std::size_t size) noexcept {
  return host_of(ctx)->cipher_update(static_cast<wh_cipher*>(cipher), reinterpret_cast<std::uint8_t*>(data), size) == WH_OK;
}
void crypto_free(void* ctx, void* cipher) noexcept { host_of(ctx)->cipher_free(static_cast<wh_cipher*>(cipher)); }
bool crypto_sha256(void* ctx, const std::byte* data, std::size_t size, std::byte* out) noexcept {
  return host_of(ctx)->sha256(reinterpret_cast<const std::uint8_t*>(data), size, reinterpret_cast<std::uint8_t*>(out)) == WH_OK;
}
bool crypto_random(void* ctx, std::byte* out, std::size_t size) noexcept {
  return host_of(ctx)->random_bytes(reinterpret_cast<std::uint8_t*>(out), size) == WH_OK;
}

struct Tunnel;

// One connection to the SniTun server: a socket of the host's and, once it is connected, a session.
struct Attempt final : snitun::SessionEvents {
  explicit Attempt(Tunnel& owner) : tunnel(owner) {}

  void on_established() override;
  bool on_channel(ChannelId id, const snitun::Address& remote) override;
  void on_data(ChannelId id, std::span<const std::byte> data) override;
  void on_writable(ChannelId id, bool writable) override;
  void on_close(ChannelId id, std::error_code ec) override;
  void on_end(std::error_code ec) override;

  Tunnel& tunnel;
  wh_sock sock = 0;
  snitun::Credentials credentials;  // until the session takes them
  std::unique_ptr<snitun::Session> session;
  std::vector<wh_conn> conns;  // by ChannelId::index; 0: none
  bool writing = false;   // a tcp_writev() awaits on_tcp_written()
  bool finished = false;  // over: the socket is closed, settle() destroys this
  int end_event = 0, end_code = 0;
};

struct Command {
  enum Kind { connect, stop } kind;
  Tunnel* tunnel;
  std::string host;
  std::uint16_t port = 0;
  snitun::Credentials credentials;
};

// The context of the attachment. Rule: it lives from before attach() until on_end(), which frees it.
struct Tunnel {
  Tunnel(const wh_connector_host* h, Notify n, void* arg) : host(h), notify(n), notify_arg(arg) {
    crypto = {const_cast<wh_connector_host*>(h), crypto_new, crypto_update, crypto_free, crypto_sha256, crypto_random};
  }

  // The session reads no clock: the host's is its only one.
  TimePoint now() const noexcept {
    return TimePoint(std::chrono::duration_cast<snitun::Clock::duration>(std::chrono::nanoseconds(host->now_ns())));
  }
  static std::uint64_t ns(TimePoint t) noexcept {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(t.time_since_epoch()).count());
  }

  // Every plugin function that drives the session holds one. Rule: conn_feed() and
  // conn_pause_output(conn, 0) may call on_conn_* before they return, so plugin functions nest; the
  // outermost one writes, arms the timer and destroys what is over (a session callback must not).
  struct Enter {
    explicit Enter(Tunnel& t) noexcept : tunnel(t) { ++tunnel.depth; }
    ~Enter() {
      if (--tunnel.depth == 0) tunnel.settle();
    }
    Tunnel& tunnel;
  };

  Attempt* live(wh_sock sock) noexcept {
    // Rule: nothing is called for a socket after tcp_close(), so a callback's socket is the current one.
    return current != nullptr && current->sock == sock && !current->finished ? current.get() : nullptr;
  }
  Attempt* running() noexcept {
    return current != nullptr && current->session != nullptr && !current->finished ? current.get() : nullptr;
  }

  void settle() {
    Attempt* a = running();
    if (a != nullptr) {
      flush(*a);
      if (!a->finished) {
        // Most plugin functions leave the session's deadline where it was: the timer is touched only
        // when it moved. 0 stands for "none"; now_ns() is never 0.
        const auto deadline = a->session->next_deadline();
        const std::uint64_t wanted = deadline ? ns(*deadline) : 0;
        if (wanted != armed) {
          if (wanted != 0) host->timer_set(att, timer_session, wanted);
          else host->timer_cancel(att, timer_session);
          armed = wanted;
        }
      }
    }
    if (current != nullptr && current->finished) {
      const int event = current->end_event, code = current->end_code;
      // Rule: the bytes of a write in flight are free when tcp_close() returns, and Attempt::on_end()
      // or fail_connect() closed the socket: the session and its blocks can go now.
      current.reset();
      notify(notify_arg, event, code);
    }
  }

  void flush(Attempt& a) {
    if (a.writing || !a.session->wants_write()) return;
    const std::span<const snitun::ConstBuffer> batch = a.session->next_batch(now());
    if (batch.empty()) return;
    // Rule: all pieces as one write; the bytes stay valid until on_tcp_written(), which is what the
    // session promises for a batch until batch_written().
    const int rc = host->tcp_writev(att, a.sock, reinterpret_cast<const wh_iovec*>(batch.data()), batch.size());
    // Rule: a failed function has done nothing. Out of memory for a write: the tunnel is given up.
    if (rc != WH_OK) return a.session->transport_closed();
    a.writing = true;
  }

  const wh_connector_host* const host;
  const Notify notify;
  void* const notify_arg;
  wh_att* att = nullptr;  // the I/O thread's copy, from on_start()
  wh_info info{};
  snitun::Crypto crypto{};
  std::unique_ptr<Attempt> current;
  std::uint64_t armed = 0;  // the deadline of timer_session, 0: not set
  unsigned depth = 0;
  bool draining = false;
};

// --- session events: all inside a session call, which is inside a plugin function with an Enter
void Attempt::on_established() { tunnel.notify(tunnel.notify_arg, established, 0); }

bool Attempt::on_channel(ChannelId id, const snitun::Address& remote) {
  if (tunnel.draining) return false;  // Rule: conn_open() would say WH_E_LISTENER_CLOSED
  wh_conn_open args{};
  args.size = WH_CONN_OPEN_SIZE_1_0;
  args.user = pack(id);
  // Rule: a declared address, as the tunnel names it; the port is unknown (0).
  args.remote.family = remote.family == snitun::Address::Family::v4 ? WH_IPV4 : WH_IPV6;
  std::memcpy(args.remote.bytes, remote.bytes.data(), args.remote.family == WH_IPV4 ? 4 : 16);
  wh_conn conn = 0;
  // WH_E_LIMIT, WH_E_ADDRESS, WH_E_LISTENER_CLOSED, WH_E_NOMEM: there is no connection; the session
  // refuses the channel in the protocol's way.
  if (tunnel.host->conn_open(tunnel.att, &args, &conn) != WH_OK) return false;
  if (conns.size() <= id.index) conns.resize(id.index + 1);
  conns[id.index] = conn;
  return true;
}

void Attempt::on_data(ChannelId id, std::span<const std::byte> data) {
  const wh_conn conn = conns[id.index];
  // Rule: always taken, and copied. It may call on_conn_output(), on_conn_input_wanted() and
  // on_conn_closed() of this connection before it returns; each of them calls only what a session
  // callback may call.
  if (conn != 0) tunnel.host->conn_feed(tunnel.att, conn, reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
}

void Attempt::on_writable(ChannelId id, bool writable) {
  const wh_conn conn = conns[id.index];
  // Rule: paused 0 may call on_conn_output() before it returns, unless this is inside an on_conn_*
  // function; either way on_conn_output() only calls Session::write().
  if (conn != 0) tunnel.host->conn_pause_output(tunnel.att, conn, writable ? 0 : 1);
}

void Attempt::on_close(ChannelId id, std::error_code) {
  const wh_conn conn = std::exchange(conns[id.index], 0);
  // Rule: exactly one conn_close() per connection. Before on_conn_closed() it says that the client is
  // gone; after it, that the output is on the wire (the session reports this when the channel's Close
  // frame was written) or given up.
  if (conn != 0) tunnel.host->conn_close(tunnel.att, conn);
}

void Attempt::on_end(std::error_code ec) {
  finished = true;
  end_event = disconnected;
  end_code = ec.value();
  // Rule: tcp_close() ends the handle at once; no completion follows, also not for a write in flight.
  tunnel.host->tcp_close(tunnel.att, sock);
  tunnel.host->timer_cancel(tunnel.att, timer_session);
  tunnel.armed = 0;
}

// --- the plugin's table
Tunnel& self(void* ctx) noexcept { return *static_cast<Tunnel*>(ctx); }

void on_start(void* ctx, wh_att* att) noexcept {
  Tunnel& t = self(ctx);
  t.att = att;  // Rule: before every other call but on_end(); posted tasks run after it
  t.info.size = WH_INFO_SIZE_1_0;
  // SniTun carries the client's TLS: a listener without TLS cannot serve it.
  const bool usable = t.host->info(att, &t.info) == WH_OK && t.info.iov_max >= batch_max &&
                      (t.info.listener_flags & WH_LISTENER_TLS) != 0;
  if (!usable) t.host->detach(att);  // on_end(WH_END_DETACHED) follows and tells Python
}

void on_drain(void* ctx, std::uint64_t) noexcept {
  // Rule: the server lets open requests finish; each channel ends with its conn_close(), and the
  // attachment ends when none is open, at the latest at the deadline. New channels are refused.
  self(ctx).draining = true;
}

void on_end(void* ctx, int reason) noexcept {
  Tunnel* t = &self(ctx);
  // Rule: every handle has ended and nothing was called for any; the plugin's bytes of a write are free.
  // Destroying the session frees its ciphers: the crypto functions work as always. Rule: this may be
  // the thread that stops the engine, so nothing here waits; `notify` does not either.
  t->current.reset();
  const Notify notify = t->notify;
  void* const arg = t->notify_arg;
  delete t;
  notify(arg, ended, reason);
}

void on_timer(void* ctx, std::uint64_t id) noexcept {
  Tunnel& t = self(ctx);
  Tunnel::Enter enter(t);
  Attempt* a = t.running();
  if (a == nullptr) return;
  t.armed = 0;  // Rule: a timer that fired is not set
  if (id == timer_session) a->session->on_time(t.now());
}

void fail_connect(Attempt& a, int code) noexcept {
  a.finished = true;
  a.end_event = connect_failed;
  a.end_code = code;
}

void on_tcp_connected(void* ctx, wh_sock sock, std::uint64_t, int error, int) noexcept {
  Tunnel& t = self(ctx);
  Tunnel::Enter enter(t);
  Attempt* a = t.live(sock);
  if (a == nullptr) return;
  // Rule: with an error the handle has ended already: no tcp_close() is due.
  if (error != WH_OK) return fail_connect(*a, error);
  a->session = std::make_unique<snitun::Session>(snitun::SessionConfig{}, std::move(a->credentials), t.crypto, *a);
  if (const std::error_code ec = a->session->start(t.now() + handshake_time)) {
    t.host->tcp_close(t.att, sock);
    fail_connect(*a, ec.value());
  }
}

void on_tcp_read(void* ctx, wh_sock sock, std::uint64_t, std::uint8_t* data, std::size_t size) noexcept {
  Tunnel& t = self(ctx);
  Tunnel::Enter enter(t);
  // Rule: the bytes may be changed in place during the call: the session decrypts headers where they are.
  if (Attempt* a = t.live(sock)) a->session->feed({reinterpret_cast<std::byte*>(data), size}, t.now());
}

void on_tcp_written(void* ctx, wh_sock sock, std::uint64_t, int error) noexcept {
  Tunnel& t = self(ctx);
  Tunnel::Enter enter(t);
  Attempt* a = t.live(sock);
  if (a == nullptr) return;
  a->writing = false;
  // Rule: a write that failed may have sent a part, and on_tcp_closed() follows unless the plugin closes
  // first. The session ends here, and its on_end() closes the socket.
  if (error != WH_OK) return a->session->transport_closed();
  a->session->batch_written(t.now());
}

void on_tcp_closed(void* ctx, wh_sock sock, std::uint64_t, int, int) noexcept {
  Tunnel& t = self(ctx);
  Tunnel::Enter enter(t);
  // Rule: the handle has ended. tcp_close() in Attempt::on_end() then returns WH_E_STALE and does nothing.
  if (Attempt* a = t.live(sock)) a->session->transport_closed();
}

void on_conn_output(void* ctx, wh_conn, std::uint64_t user, const std::uint8_t* data, std::size_t size) noexcept {
  Tunnel& t = self(ctx);
  Tunnel::Enter enter(t);
  // Rule: valid during the call only, so the session copies. It may call on_writable(false), and with it
  // conn_pause_output(conn, 1), from inside this call.
  if (Attempt* a = t.running()) a->session->write(unpack(user), {reinterpret_cast<const std::byte*>(data), size});
}

void on_conn_input_wanted(void* ctx, wh_conn conn, std::uint64_t user, int wanted) noexcept {
  Tunnel& t = self(ctx);
  Tunnel::Enter enter(t);
  Attempt* a = t.running();
  const ChannelId id = unpack(user);
  if (a == nullptr || id.index >= a->conns.size() || a->conns[id.index] != conn) return;
  // Rule: holding the peer to this is the plugin's duty, and a socket with several channels is not
  // paused for one of them. The session tells the peer where the protocol can (a Pause frame), counts
  // what still arrives for the channel against its input budget, and closes that channel alone when the
  // budget is overrun. Meanwhile conn_feed() takes what arrives. One path for every protocol version.
  a->session->want_data(id, wanted != 0);
}

void on_conn_closed(void* ctx, wh_conn conn, std::uint64_t user, int reset) noexcept {
  Tunnel& t = self(ctx);
  Tunnel::Enter enter(t);
  Attempt* a = t.running();
  const ChannelId id = unpack(user);
  // Rule: a connection has no callback after conn_close(), so the channel is still this connection's.
  if (a == nullptr || id.index >= a->conns.size() || a->conns[id.index] != conn) return;
  // conn_close() follows from Attempt::on_close(): when the Close frame is written, or given up.
  if (reset != 0) a->session->abort(id);
  else a->session->close(id, std::chrono::duration_cast<std::chrono::milliseconds>(close_drain), t.now());
}

// Rule: called exactly once for a post() that returned WH_OK: run on the I/O thread after on_start(), or
// dropped just before on_end() to free the argument and nothing else.
void run_command(void* arg, int run) noexcept {
  const std::unique_ptr<Command> cmd(static_cast<Command*>(arg));
  if (run != WH_POST_RUN) return;  // on_end() follows and tells Python
  Tunnel& t = *cmd->tunnel;
  Tunnel::Enter enter(t);
  if (cmd->kind == Command::stop) {
    if (Attempt* a = t.running()) {
      a->session->stop();
    } else if (t.current != nullptr && !t.current->finished) {
      t.host->tcp_close(t.att, t.current->sock);  // Rule: also ends a connect in progress, without a callback
      fail_connect(*t.current, WH_E_STOPPED);  // stopped by this side
    }
    return;
  }
  if (t.current != nullptr || t.draining) return t.notify(t.notify_arg, connect_failed, WH_E_STATE);
  auto attempt = std::make_unique<Attempt>(t);
  attempt->credentials = std::move(cmd->credentials);
  wh_tcp_connect args{};
  args.size = WH_TCP_CONNECT_SIZE_1_0;
  args.timeout_ms = connect_timeout_ms;
  args.host = {cmd->host.data(), cmd->host.size()};
  args.port = cmd->port;
  // Rule: `*out` is a handle at once, so the connect can be cancelled before on_tcp_connected().
  if (const int rc = t.host->tcp_connect(t.att, &args, &attempt->sock); rc != WH_OK)
    return t.notify(t.notify_arg, connect_failed, rc);
  t.current = std::move(attempt);
}

const wh_connector_plugin plugin_table = {
    WH_CONNECTOR_PLUGIN_SIZE_1_0, WH_CONNECTOR_MAJOR, WH_CONNECTOR_MINOR, 0, 0,
    on_start, on_drain, on_end, on_timer,
    on_tcp_connected, on_tcp_read, on_tcp_written, on_tcp_closed,
    on_conn_output, on_conn_input_wanted, on_conn_closed,
};

}  // namespace

// --- what the Python binding calls: any thread

// Outlives the Tunnel, which on_end() frees. Rule: `att` is valid until release() AND on_end().
struct Connector {
  const wh_connector_host* host;
  wh_att* att;
  Tunnel* tunnel;  // passed on to posted tasks only; never read through here
};

namespace {
int post(Connector* connector, Command* command) noexcept {
  // Rule: WH_OK hands the argument to the host; any other result never calls the function.
  const int rc = connector->host->post(connector->att, run_command, command);
  if (rc != WH_OK) delete command;  // WH_E_STOPPED: the attachment has ended
  return rc;
}
}  // namespace

int attach(const void* capsule_pointer, Notify notify, void* arg, Connector** out) {
  const auto* ref = static_cast<const wh_connector_ref*>(capsule_pointer);
  if (ref == nullptr || ref->size < WH_CONNECTOR_REF_SIZE_1_0 || ref->host == nullptr) return WH_E_VERSION;
  const wh_connector_host* host = ref->host;
  if (host->size < WH_CONNECTOR_HOST_SIZE_1_0 || host->major != WH_CONNECTOR_MAJOR) return WH_E_VERSION;
  auto connector = std::make_unique<Connector>(Connector{host, nullptr, nullptr});
  auto tunnel = std::make_unique<Tunnel>(host, notify, arg);
  wh_attach args{};
  args.size = WH_ATTACH_SIZE_1_0;
  args.plugin = &plugin_table;  // Rule: copied during the call
  args.ctx = tunnel.get();
  args.name = {"snitun", 6};
  connector->tunnel = tunnel.get();
  // Rule: the context is ready before the call, and `*out` is written before anything is called. It
  // points into the Connector, which this side owns: on_end() may free the Tunnel before attach() returns.
  const int rc = host->attach(ref->listener, &args, &connector->att);
  if (rc != WH_OK) return rc;  // Rule: nothing of the plugin is ever called; both objects go here
  (void)tunnel.release();      // on_end() frees it
  *out = connector.release();
  return WH_OK;
}

int connect(Connector* connector, std::string host, std::uint16_t port, snitun::Credentials credentials) {
  return post(connector, new Command{Command::connect, connector->tunnel, std::move(host), port, std::move(credentials)});
}

int stop(Connector* connector) { return post(connector, new Command{Command::stop, connector->tunnel, {}, 0, {}}); }

void release(Connector* connector) {
  // Rule: release() on a live attachment detaches it; on_end() still comes (Event::ended) and frees the
  // Tunnel. In the three cases without on_end() the process is ending, and the Tunnel is leaked.
  connector->host->release(connector->att);
  delete connector;
}

}  // namespace snitun_connector
