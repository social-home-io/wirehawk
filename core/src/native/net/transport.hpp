// wirehawk core: byte-stream transports (plain or TLS, over TCP or any other connected stream socket).
#pragma once

#include <asio.hpp>
#include <asio/ssl.hpp>

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "base/io.hpp"
#include "net/deadline.hpp"
#include "net/stream.hpp"
#include "tls/tls.hpp"

namespace wh {

using tcp = asio::ip::tcp;

// Where the connections of a listener come from. Only the first kind has
// addresses of this host: for the others local_endpoint() is empty.
enum class ListenerKind {
  ip,
  // A Unix domain socket (UnixListenSpec). Its peers have no IP address
  // either: remote_address() is kUnixPeerAddress, remote_port() 0. (Not
  // `unix`, which GCC defines as a macro.)
  unix_socket,
  // Sockets that the application hands over (AdoptedListenSpec). The client
  // reached some other host and port than this server's (a relay's), so
  // nothing of the server's own addresses is told to it: no automatic Alt-Svc
  // for the HTTP/3 listener.
  adopted,
};

// The listener of a connection. `tag`: for PeerInfo::listener_tag.
struct ListenerRef {
  ListenerKind kind = ListenerKind::ip;
  uint32_t id = 0;
  std::shared_ptr<const void> tag;
};

// A transport without memory, or a kernel, tells a callback so. For the client, whose steps all end in the same way
// then: as if an allocation of their own had failed.
inline void throw_if_no_memory(const asio::error_code& ec) {
  if (ec == asio::error::no_memory) throw std::bad_alloc();
}

class Transport : public ByteStream, public std::enable_shared_from_this<Transport> {
 public:
  // `peer`: its address, if known already (accept() reports it). Without it
  // the socket is asked, which fails once the peer has reset the connection.
  explicit Transport(IoThread& io, std::optional<tcp::endpoint> peer = {}) : io_(io), peer_(std::move(peer)) {}
  ~Transport() override = default;

  // shutdown(): graceful close (TLS close_notify, then TCP shutdown),
  // bounded in time.
  virtual tcp::socket& socket() = 0;
  virtual SSL* ssl() { return nullptr; }
  // TLS: send close_notify without waiting for the peer's, leaving the
  // socket open (the caller may still half-close and read it); `done` runs
  // once it was written or failed. Plain TCP: `done` runs at once.
  virtual void send_close_notify(std::function<void()> done) { done(); }
  // TLS: hands the sending side to the kernel (see kernel_tls.hpp), for good.
  // Then what goes to socket() directly, with sendfile(), is encrypted as
  // well. False: it didn't, and nothing has changed. Not while a write is in
  // progress.
  virtual bool start_kernel_tls() { return false; }
  // Whether that has happened.
  virtual bool kernel_tls() const noexcept { return false; }
  // Kernel TLS: sendfile() goes on without an error when the connection has
  // ended. So whoever uses it asks here from time to time. (write() does.)
  virtual asio::error_code kernel_tls_error() { return {}; }
  // A write failed, but what the peer sent before may still be read. Ends our
  // side of the connection, so that a peer that is still there closes it too.
  void stop_sending() {
    asio::error_code ec;
    socket().shutdown(tcp::socket::shutdown_send, ec);
  }

  // The close that follows tells the peer that the connection broke: a
  // reset (SO_LINGER 0), not an orderly end.
  void reset_on_close() override {
    asio::error_code ec;
    socket().set_option(asio::socket_base::linger(true, 0), ec);
  }

  IoThread& io() noexcept override { return io_; }
  std::string remote_address();
  uint16_t remote_port();
  // Address and port; empty and 0 if the connection has none.
  std::pair<std::string, uint16_t> local_endpoint();

  // The connection belongs to this listener of the server. See ListenerKind
  // for what that says about its addresses.
  void set_listener(ListenerRef listener) noexcept {
    kind_ = listener.kind;
    listener_ = listener.id;
    listener_tag_ = std::move(listener.tag);
  }
  // A client's connection to a Unix domain socket (ConnectSpec::unix_path):
  // the addresses read as those of a Unix listener's, and listener() stays 0.
  void set_unix_peer() noexcept { kind_ = ListenerKind::unix_socket; }
  bool is_unix() const noexcept { return kind_ == ListenerKind::unix_socket; }
  bool is_adopted() const noexcept { return kind_ == ListenerKind::adopted; }
  // No socket behind it (MemoryTransport): socket() is one that is never opened.
  bool is_memory() const noexcept { return memory_; }
  // The id of the listener the connection belongs to; 0: an IP listener (or a client's connection).
  uint32_t listener() const noexcept { return listener_; }
  const std::shared_ptr<const void>& listener_tag() const noexcept { return listener_tag_; }

  // Called on the I/O thread whenever a write in flight moves bytes, so a
  // write timeout can bound a stall rather than the whole write.
  void set_write_progress(std::function<void()> fn) {
    progress_ = fn ? std::make_shared<Progress>(std::move(fn)) : nullptr;
  }
  // TLS: called once, on the I/O thread, if a step between a call and its callback runs out of memory. That callback
  // was destroyed, uncalled, and the connection is of no use any more. Must not throw. Without it, the exception goes
  // to the loop. (Plain TCP has no such steps of its own.)
  void set_on_lost(std::function<void()> fn) noexcept override { on_lost_ = std::move(fn); }
  // Bytes handed to the socket since set_write_progress() (TLS: before encryption).
  uint64_t written() const noexcept { return progress_ ? progress_->bytes : 0; }
  // Bytes in the socket that the peer's kernel has not acknowledged yet (0 if
  // the platform doesn't tell).
  virtual size_t unacked();
  // How much of written() it has acknowledged. TLS records make it look a
  // little less while some are on their way.
  uint64_t taken();

 protected:
  struct Progress {
    explicit Progress(std::function<void()> f) : fn(std::move(f)) {}
    std::function<void()> fn;
    uint64_t bytes = 0;
  };
  // asio completion condition: transfer_all, reporting progress.
  struct ProgressCondition {
    std::shared_ptr<Progress> progress;
    size_t seen = 0;
    size_t operator()(const asio::error_code& ec, size_t n) {
      if (n != seen) {
        progress->bytes += n - seen;
        seen = n;
        progress->fn();
      }
      return ec ? 0 : 65536;  // asio::transfer_all()'s chunk limit
    }
  };
  template <class Stream>
  void write_on(Stream& s, const std::vector<asio::const_buffer>& bufs, IoCallback cb) {
    if (progress_)
      asio::async_write(
          s, bufs, ProgressCondition{progress_},
          [p = progress_, before = progress_->bytes, cb = std::move(cb)](const asio::error_code& ec, size_t n) {
            p->bytes = before + n;  // the condition isn't asked after the last part
            cb(ec, n);
          });
    else
      asio::async_write(s, bufs, std::move(cb));
  }

  IoThread& io_;
  const std::optional<tcp::endpoint> peer_;
  std::shared_ptr<Progress> progress_;
  std::function<void()> on_lost_;
  ListenerKind kind_ = ListenerKind::ip;
  uint32_t listener_ = 0;
  std::shared_ptr<const void> listener_tag_;
  bool memory_ = false;
};

// What stands for the peer of a Unix domain socket connection wherever an IP
// address is expected: the unspecified IPv6 address, which no TCP or QUIC peer
// has (the listeners refuse connections without an address).
inline constexpr const char* kUnixPeerAddress = "::";

// Notices that the peer takes what was written while the socket doesn't ask for
// more: the kernel reports a full socket as writable only once a good part of
// its buffer is free, which can take a slow peer many seconds. Runs only while
// something is not acknowledged and matters to somebody. I/O thread only.
class TakenWatch {
 public:
  // `moved`: the peer took more. It is given what taken() was before.
  // `awaited`: the shortest timeout, in seconds, of those that wait for the
  // peer to take more than `taken` (0: nobody does).
  TakenWatch(Transport& t, std::function<void(uint64_t before)> moved, std::function<double(uint64_t taken)> awaited)
      : t_(t), moved_(std::move(moved)), awaited_(std::move(awaited)), tick_(t.io()) {
    tick_.on_expire([this] { look(); });  // a member: it doesn't outlive this
  }
  // A write starts that must not stall for longer than `timeout` seconds (0:
  // it may). For each write: one that goes out in one part reports no progress.
  void start(double timeout);
  // Looks four times per timeout. Whoever gives up looks once more before: the
  // peer may have taken something since.
  void look();
  // What the peer had taken at the last look. Unlike Transport::taken() it never
  // goes down, as that does over TLS while a small record is on its way.
  uint64_t seen() const noexcept { return seen_; }
  bool on() const noexcept { return on_; }

 private:
  Transport& t_;
  std::function<void(uint64_t before)> moved_;
  std::function<double(uint64_t taken)> awaited_;
  Deadline tick_;
  double interval_ = 0;
  uint64_t seen_ = 0;
  bool on_ = false;
};

class TcpTransport final : public Transport {
 public:
  TcpTransport(IoThread& io, tcp::socket s, std::optional<tcp::endpoint> peer = {})
      : Transport(io, std::move(peer)), sock_(std::move(s)) {}
  void read_some(asio::mutable_buffer buf, IoCallback cb) override { sock_.async_read_some(buf, std::move(cb)); }
  void write(const std::vector<asio::const_buffer>& bufs, IoCallback cb) override {
    write_on(sock_, bufs, std::move(cb));
  }
  void close() override {
    asio::error_code ec;
    sock_.close(ec);
  }
  void shutdown(std::function<void()> done) override {
    asio::error_code ec;
    sock_.shutdown(tcp::socket::shutdown_send, ec);
    sock_.close(ec);
    if (done) done();
  }
  tcp::socket& socket() override { return sock_; }
  bool is_open() override { return sock_.is_open(); }

 private:
  tcp::socket sock_;
};

// TLS on a socket: the engine works on memory, this moves its records. Kept
// apart from asio::ssl::stream, which sends one record at a time, fills only
// half of it from small buffers and holds four record buffers per connection.
// At most one read_some() and one write(), handshake() or shutdown() at a time.
class TlsTransport final : public Transport {
 public:
  TlsTransport(IoThread& io, tcp::socket s, std::shared_ptr<TlsContext> ctx, std::optional<tcp::endpoint> peer = {});
  ~TlsTransport() override;
  void handshake(asio::ssl::stream_base::handshake_type type, std::function<void(const asio::error_code&)> cb);
  void read_some(asio::mutable_buffer buf, IoCallback cb) override;
  void write(const std::vector<asio::const_buffer>& bufs, IoCallback cb) override;
  void close() override {
    asio::error_code ec;
    sock_.close(ec);
  }
  void shutdown(std::function<void()> done) override;
  void send_close_notify(std::function<void()> done) override;
  bool start_kernel_tls() override;
  bool kernel_tls() const noexcept override { return kernel_; }
  asio::error_code kernel_tls_error() override;
  tcp::socket& socket() override { return sock_; }
  SSL* ssl() override { return ssl_; }
  bool is_open() override { return sock_.is_open(); }
  const std::shared_ptr<TlsContext>& context() const { return ctx_; }

 private:
  using Done = std::function<void(const asio::error_code&)>;
  // Records on their way to the socket, or collected for it.
  struct Records {
    std::unique_ptr<char[]> data;
    size_t size = 0, cap = 0;
    bool reserve(size_t total) noexcept;
  };
  struct Write;    // a write() in progress
  struct Sending;  // the records that the socket takes right now
  struct Reading;  // the read of the socket in progress
  struct Bio;      // the engine's side of `in_` and `out_`

  std::shared_ptr<TlsTransport> self() { return std::static_pointer_cast<TlsTransport>(shared_from_this()); }
  void read_on(asio::mutable_buffer buf, IoCallback cb, bool first);
  void write_on(std::shared_ptr<Write> w, bool first);
  bool write_step(const std::shared_ptr<Write>& w, asio::error_code& ec);
  asio::error_code encrypt(Write& w, size_t& taken);
  // Calls `step` until it wants no more input, then `done`.
  void drive(int (*step)(SSL*), Done done, bool first);
  // Gives `out_` to the socket. `done` may be empty.
  void send(std::shared_ptr<Progress> progress, size_t plain, Done done);
  void send_some(std::shared_ptr<Sending> s);
  // `done` once nothing waits for the socket any more; at once if so already.
  void flushed(Done done);
  // The same with kernel TLS, for a close_notify. Never calls `done` from inside.
  void send_notify(std::shared_ptr<const Done> done, bool first);
  void send_plain(const std::shared_ptr<Write>& w);
  // Kernel TLS: nothing more is sent, by nobody. Tells the peer why, if there is room in the socket.
  void stop_kernel_tls(const asio::error_code& why);
  // One read of the socket into `in_`, which the engine has emptied.
  void more_input(Done done);
  asio::error_code error_of(int result);

  // A handler of the socket: see set_on_lost().
  template <class F>
  void step(F&& f);
  const std::shared_ptr<TlsContext> ctx_;
  tcp::socket sock_;
  SSL* ssl_ = nullptr;
  std::unique_ptr<char[]> in_;  // not cleared: an idle connection has touched little of it
  size_t in_cap_ = 0, in_pos_ = 0, in_end_ = 0;
  Records out_;  // only while something is written
  // Owned by the socket's operation, which a stopped loop destroys.
  std::weak_ptr<Sending> sending_;
  std::weak_ptr<Reading> reading_;
  // Kernel TLS: the engine only reads. It believes that it has sent its
  // close_notify, so it makes no alerts. The one record that it still can
  // make, the answer to a KeyUpdate, is dropped and ends the connection.
  bool kernel_ = false, kernel_tried_ = false;
  bool notify_ = false;      // close_notify is to be sent
  bool notified_ = false;    // or was
  asio::error_code broken_;  // a write to the socket failed, maybe inside a record: nothing may follow
};

}  // namespace wh
