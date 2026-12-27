// wirehawk core: a byte-stream transport without a socket. The application
// feeds it what the peer sent and is handed what the peer shall get, as
// bytes in memory: for connections that reach the process inside another
// one (a tunnel's channels). Plain, or the server side of TLS.
#pragma once

#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "net/transport.hpp"

namespace wh {

class MemoryTransport final : public Transport {
 public:
  // The application's end. Called on the transport's I/O thread, also from
  // inside feed() and the other calls of the application; abandoned() alone
  // comes from the thread that stops the loop.
  class Peer {
   public:
    virtual ~Peer() = default;
    // Once, from the constructor of the transport that owns this.
    virtual void attached(MemoryTransport&) {}
    // Bytes for the peer, in order, kOutputChunk at most (TLS: records, which
    // need not end where a call ends). Always taken; a peer that has enough
    // says so with pause_output(), also from inside this call.
    virtual void output(std::string_view data) = 0;
    // false: enough input waits to be read, feed no more (what still comes is
    // kept). true: feed again.
    virtual void input_wanted(bool wanted) = 0;
    // The server closed the connection: all its output was handed over, no
    // call follows. `reset`: it gave up in the middle of a response whose
    // end the peer cannot tell from its framing, and must not take what it
    // got for the whole (what SO_LINGER 0 and a RST are to a socket). Not
    // after lost().
    virtual void closed(bool reset) = 0;
    // The loop of the transport stopped with the connection open: nothing
    // of it runs any more, and no call follows.
    virtual void abandoned() = 0;
  };

  // `tls`: null for plaintext.
  MemoryTransport(IoThread& io, const tcp::endpoint& peer, std::shared_ptr<TlsContext> tls,
                  std::unique_ptr<Peer> app);
  ~MemoryTransport() override;
  // Once, from any thread, before the first call below and before the
  // connection is served: from now on the loop tells the transport when it
  // stops (Peer::abandoned()). false: it is stopped already, and nothing
  // will come of this transport.
  bool watch_loop();

  // ---- The application's side. On the I/O thread, and not from inside a
  // callback of the transport's user (the connection): they complete reads.
  // From inside output() they are allowed: they only take note, and a task of
  // the loop does the rest. The connection is never entered from its own write.
  // What the peer sent. Kept until it is read, whatever input_wanted() said.
  // TLS: a call with more than INT_MAX bytes ends the connection (abort())
  // and takes nothing. That bounds one call, not what waits in all.
  void feed(std::string_view data);
  // The peer sends no more; it still takes output.
  void feed_eof();
  // The connection is gone: no more input, and output has nowhere to go.
  // Nothing of Peer is called from now on.
  void lost();
  // The connection is gone as a socket is that the peer reset: as lost(),
  // but what was fed and is not read yet is dropped, and its memory is free
  // when this returns. A read that waits, and every later one, fails with
  // connection_reset. Also from inside output().
  void peer_reset();
  // Input that was fed and that the connection has not read (TLS: records).
  size_t unread() const { return buffered(); }
  // The peer takes no more output for now (true), or again (false). A write
  // in flight stops after the part it hands over, and goes on later: this is
  // what a full socket is to the connection, write timeout included. It holds
  // for all output, also what TLS sends of its own (the handshake, the
  // answer to a KeyUpdate, an alert, close_notify): that waits here, the
  // handshake goes on when the peer takes output again (within
  // ServerTimeouts::tls_handshake). What waits is a write's last part and
  // what TLS added, which does not grow with the input. Only the close of
  // the connection hands it over, in calls of kOutputChunk at most, before
  // Peer::closed().
  void pause_output(bool paused);

  // ---- TLS
  bool secure() const noexcept { return ssl_ != nullptr; }
  // The server side of the handshake; `cb` like TlsTransport::handshake()'s.
  void handshake(asio::ssl::stream_base::handshake_type type, std::function<void(const asio::error_code&)> cb);

  // ---- Transport
  void read_some(asio::mutable_buffer buf, IoCallback cb) override;
  void write(const std::vector<asio::const_buffer>& bufs, IoCallback cb) override;
  // Output that was handed over is the peer's; a write in flight ends
  // unfinished. TLS: close_notify goes out first.
  void close() override;
  void abort() override;
  void shutdown(std::function<void()> done) override;
  void send_close_notify(std::function<void()> done) override;
  bool is_open() override { return open_; }
  // Closed by the server, or lost to it (it may still read what was fed).
  bool ended() const noexcept { return !open_ || lost_; }
  // Never open. What a connection does with its socket beyond reading and
  // writing is for the kernel's sake and fails here, each in the way that
  // suits a stream in memory: the half-close and the drain of unread input
  // before a close (a TCP close with unread input resets the connection and
  // may cost the peer the response) end at once in close(), which hands over
  // all output first; available() reports nothing; sendfile() is not tried
  // (is_memory()). Nothing is ever started on it, so nothing of it waits in
  // the io_context.
  tcp::socket& socket() override { return none_; }
  void reset_on_close() override { reset_ = true; }
  size_t unacked() override { return 0; }
  SSL* ssl() override { return ssl_; }

  static constexpr size_t kInputHigh = 256 * 1024;  // input_wanted(false) above
  static constexpr size_t kInputLow = 64 * 1024;    // input_wanted(true) at or below
  static constexpr size_t kOutputChunk = 64 * 1024;  // one output() call, at most
  // TLS: what the engine's own buffer holds of the input that waits, at most: one feed of up to
  // this size, given to it when it has read everything before.
  static constexpr size_t kTlsAhead = kInputHigh;

 private:
  // Input that waits to be read, in blocks of kBlock at most: adding to it never moves what is
  // there, however much that is, and what was read is given back block by block. One block is
  // kept when all is read, for the next input. `wipe`: a block is wiped before it is freed or
  // used again, as the TLS engine wipes its own buffers.
  class Backlog {
   public:
    static constexpr size_t kBlock = 64 * 1024;  // one allocation
    static constexpr size_t kInline = 16;        // the first bytes need no memory, as in a string
    explicit Backlog(bool wipe) noexcept : wipe_(wipe) {}
    ~Backlog() { clear(); }
    Backlog(const Backlog&) = delete;
    Backlog& operator=(const Backlog&) = delete;
    size_t size() const noexcept { return size_; }
    bool empty() const noexcept { return !size_; }
    // All of `data`, or nothing (false: no memory).
    bool append(std::string_view data) noexcept;
    // The first bytes, as far as they lie in one piece.
    std::string_view front() const noexcept;
    void consume(size_t n) noexcept;  // of front()
    void clear() noexcept;            // all of it, and its memory
   private:
    struct Block {
      Block* next;
      char* bytes;
      size_t room, begin, end;
    };
    Block* get(size_t room) noexcept;
    void put(Block* b) noexcept;
    Block first_{};  // of kInline bytes, in the object itself
    char first_bytes_[kInline];
    Block* head_ = nullptr;
    Block* tail_ = nullptr;
    size_t size_ = 0;
    const bool wipe_;
  };
  std::shared_ptr<MemoryTransport> self() { return std::static_pointer_cast<MemoryTransport>(shared_from_this()); }
  // Completions never run inside the call that asked: as with a socket.
  // Takes `cb`, and leaves it empty. Without memory for it this throws, and
  // `cb` is as it was: a completion is never lost on the way.
  void later(IoCallback& cb, asio::error_code ec, size_t n);
  // later() for a call that the peer or the end makes, with nobody to throw
  // to. False: no memory, and `cb` is as it was.
  bool later_or_keep(IoCallback& cb, asio::error_code ec, size_t n);
  // The peer's side could not complete what waits here: the end, as reset.
  void give_up();
  size_t buffered() const;
  // Moves input to `buf`. 0 with `ec` unset: nothing yet.
  size_t take_input(asio::mutable_buffer buf, asio::error_code& ec);
  void on_input();        // complete the handshake or the read that waits, inline
  void input_taken();     // input_wanted(true) once enough was read
  void drain_output();    // go on with the write in flight
  void wrote(size_t n);   // it advances
  void emit(std::string_view data);  // Peer::output()
  bool put_off();         // inside output(): true, and a task goes on with input and output
  void flush_tls(bool closing = false);  // records from the TLS engine to the peer
  // The engine has read all it was given: the next block of what waits goes to it. False: nothing
  // waits, or there is no memory for it (`ec`).
  bool tls_refill(asio::error_code& ec);
  size_t tls_pending() const;            // of them, not handed over yet
  void resume_output();   // pause_output(false)
  void advance_handshake();
  // close() / abort(). `inline_ok`: the call is not the connection's own, so
  // what waits and cannot be posted is called here instead of being dropped.
  void end(bool notify, bool inline_ok = false);
  // The callbacks that wait here own the connection, which owns this: a loop
  // that stops without closing its connections lets go of them (IoThread::park).
  void abandon();
  asio::error_code tls_error(int result);

  const std::unique_ptr<Peer> app_;
  tcp::socket none_;
  std::shared_ptr<TlsContext> tls_;
  SSL* ssl_ = nullptr;
  BIO* rbio_ = nullptr;  // owned by ssl_; null after peer_reset()
  BIO* wbio_ = nullptr;
  size_t wsent_ = 0;  // of what wbio_ holds: handed over already

  bool open_ = true;
  bool eof_ = false;         // no more input will come
  bool lost_ = false;
  bool reset_by_peer_ = false;  // peer_reset(): lost, and no input is handed out any more
  bool told_ = false;        // Peer::closed() was called, or must not be
  bool reset_ = false;       // reset_on_close()
  bool abandoned_ = false;   // the loop stopped: callbacks are not kept any more
  bool out_paused_ = false;
  bool in_paused_ = false;   // input_wanted(false) was said
  bool in_output_ = false;   // inside Peer::output()
  bool unsettled_ = false;   // give_up() from inside output(): the end waits for output() to return
  bool put_off_ = false;     // the task of put_off() waits
  bool handshaking_ = false;
  bool handshaken_ = false;
  bool tls_eof_ = false;     // close_notify arrived
  bool notified_ = false;    // ours was sent
  bool write_wants_input_ = false;

  // Input not read yet. TLS: what was fed while the engine had not read all of its own (rbio_,
  // kTlsAhead at most); handed to it block by block as it reads.
  Backlog rx_;
  asio::mutable_buffer rbuf_;
  IoCallback rcb_;
  std::vector<asio::const_buffer> wbufs_;
  size_t wi_ = 0, woff_ = 0, wtotal_ = 0;
  IoCallback wcb_;
  std::function<void(const asio::error_code&)> hcb_;
  std::string scratch_;  // small parts of one write, as one TLS record or one output()
  IoThread::Ticket parked_;
};

}  // namespace wh
