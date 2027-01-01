// wirehawk core: one server-side request/response exchange, independent of
// the HTTP version that carries it.
#pragma once

#include <atomic>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <string>
#include <type_traits>
#include <vector>

#include "base/common.hpp"
#include "base/io.hpp"
#include "base/told.hpp"
#include "tls/tls.hpp"
#include "websocket/limit.hpp"
#include "websocket/options.hpp"

namespace wh {

class Deadline;
struct FileBody;
struct FileParts;
class FileWorkers;
class WebSocket;

struct RequestHead {
  std::string method;
  std::string target;     // raw request-target (path + query)
  std::string scheme;     // "http" / "https"
  std::string authority;  // Host / :authority
  std::string protocol;   // :protocol of extended CONNECT (RFC 8441/9220)
  uint8_t version_major = 1;
  uint8_t version_minor = 1;
  Headers headers;
  int64_t content_length = -1;
  bool keep_alive = true;
  bool expect_continue = false;
  bool upgrade = false;  // HTTP/1.1 Upgrade request
};

struct PeerInfo {
  std::string address;
  uint16_t port = 0;
  // Where the connection arrived. Empty and 0 if its listener is no IP listener.
  std::string local_address;
  uint16_t local_port = 0;
  std::shared_ptr<const TlsInfo> tls;  // null for plaintext
  // The listener the connection belongs to: 0 for an IP listener (TCP or
  // QUIC), otherwise the id of a Unix domain socket listener
  // (Server::listen_unix; `address` is kUnixPeerAddress then) or of an
  // adopted one (Server::open_adopted; `address` is what Server::adopt() was
  // told, `port` 0).
  uint32_t listener = 0;
  // What the application attached to that listener (UnixListenSpec::tag,
  // AdoptedListenSpec::tag); null for an IP listener. The id is only unique among the listeners of one
  // Server while they run; this tells the listener itself, and is owned by
  // the exchange for as long as that lives.
  std::shared_ptr<const void> listener_tag;
};

// Why an exchange lost its connection or stream before its response was
// handed over (Exchange::loss()). The texts are for logs and for the
// application's errors.
enum class Loss : uint8_t {
  none,           // not lost (or nobody watches)
  closed,         // the connection or stream ended, and nothing says who ended it
  client,         // the client closed, reset or stopped sending (HTTP/1.x half-close)
  write_timeout,  // the client took none of the response for its write timeout
  stopped,        // the server closed the connection: its listener, or all of it, stops
  ended,          // the application: Exchange::end()
};
constexpr const char* loss_text(Loss why) noexcept {
  switch (why) {
    case Loss::none: return "";
    case Loss::closed: return "connection closed";
    case Loss::client: return "client disconnected";
    case Loss::write_timeout: return "response write timeout";
    case Loss::stopped: return "listener stopped";
    case Loss::ended: return "ended by the application";
  }
  return "";
}

inline Error short_response_error() {
  return Error::make(ErrorKind::invalid, "response ended before the declared Content-Length was sent");
}

// One request/response exchange.
//
// Application API (respond ... accept_websocket, read_body): thread-safe. Each
// call hops to the exchange's I/O thread and is forwarded to the protocol
// (do_* hooks) while the exchange is attached to its connection or stream;
// once detached it fails with ErrorKind::closed. Callbacks run on the I/O
// thread - except once the Engine that owns the I/O thread is gone (the
// server was stopped and released while the application still held the
// exchange): calls then fail with ErrorKind::closed on the calling thread.
// The exchange only holds the Engine weakly: an attached exchange keeps its
// connection, and through it the Engine, alive; a detached one must not
// extend the life of a server's dedicated I/O threads.
//
// Every callback given to these calls runs once, unless the call throws: an
// operation that is lost on its way (out of memory) fails with
// ErrorKind::closed, and the exchange loses its connection. The callback may
// run just before that, from inside the step that failed: it may call the
// exchange, but not rely on attached().
//
// Request bodies that are not delivered inline (body_complete == false) go
// through the body queue below, shared by HTTP/1.1, HTTP/2 and HTTP/3: the
// protocol appends received bytes (coalesced into chunks of up to
// kBodyCoalesce bytes), then marks EOF or an error; the queue hands chunks to
// one waiting read_body() callback at a time. Delivery order: queued chunks,
// then the error if there is one, else EOF (an error always wins over EOF; an
// error reported after EOF is ignored). A reader that waits longer than the
// body timeout without data fails with ErrorKind::timeout, and so does the
// next read once the body took longer than its total. Protocol hooks
// return flow-control credit as chunks are consumed.
//
// Body cap: every exchange starts with ServerLimits::max_body_size as its
// cap; the application may change it (per route, per request) until it
// first takes or reads the body, which commits the cap. The protocols
// enforce it on received bytes from then on (before the commit, bytes are
// only buffered up to body_high_water / the flow-control window). A commit
// that finds the body already over the cap (declared Content-Length, inline
// body, or bytes received so far) fails the read with ErrorKind::too_large,
// as for a body that grows past the cap while streaming. The application
// still answers: the protocol only stops taking the body (on_body_rejected).
// Extended CONNECT tunnels are never capped.
class Exchange : public std::enable_shared_from_this<Exchange> {
  // A copyable task that runs f(true) once, or f(false) when the last copy is
  // destroyed without having run (IoThread::stop drops queued tasks).
  template <class F>
  class OnceTask {
   public:
    // Without memory `f` is as it was.
    explicit OnceTask(F& f) : st_(std::make_shared<State>(std::move(f))) {}
    void forget() noexcept { st_->ran = true; }  // whoever submits it tells its caller
    void operator()() {
      st_->ran = true;
      st_->f(true);
    }

   private:
    struct State {
      explicit State(F&& fn) : f(std::move(fn)) {}
      ~State() {
        if (ran) return;
        try {
          f(false);
        } catch (...) {
        }
      }
      F f;
      bool ran = false;
    };
    std::shared_ptr<State> st_;
  };

 public:
  using DoneCb = std::function<void(Error)>;
  using ChunkCb = std::function<void(Payload chunk, bool eof, Error err)>;
  using WsCb = std::function<void(std::shared_ptr<WebSocket>, Error)>;
  using GoneCb = std::function<void(const std::shared_ptr<Exchange>&)>;
  using SettledCb = std::function<void(bool gone)>;

  // Received body bytes are sealed into one chunk at this size (or when a
  // reader takes them): many tiny DATA frames must not become many heap
  // payloads and many handler round trips.
  static constexpr size_t kBodyCoalesce = 64 * 1024;
  // The window of write_ahead().
  static constexpr size_t kAheadBytes = 64 * 1024;
  static constexpr uint32_t kAheadChunks = 16;
  static constexpr double kAbortGrace = 5;

  Exchange(IoThread& io, std::weak_ptr<Engine> engine);
  virtual ~Exchange();
  Exchange(const Exchange&) = delete;
  Exchange& operator=(const Exchange&) = delete;

  RequestHead head;
  std::string body;            // complete body when body_complete
  bool body_complete = false;  // false: stream via read_body()
  PeerInfo peer;

  // ---- application API
  // Bindings claim the head after validation and before posting either kind
  // of send. A fire-and-forget respond must learn synchronously if it lost.
  // This only arbitrates callers: protocol state stays on the I/O thread.
  bool try_claim_response() noexcept { return !response_claimed_.test_and_set(std::memory_order_relaxed); }
  bool response_claimed() const noexcept { return response_claimed_.test(std::memory_order_relaxed); }
  // For HTTP/2 access logging, notify on HEADERS instead of waiting for
  // the response body (which can be blocked by stream flow control).
  void respond(int status, Headers headers, Payload body, DoneCb done, bool notify_head = false);
  void start_response(int status, Headers headers, DoneCb done);
  void write(Payload chunk, DoneCb done);
  // Take a chunk of a streamed body without reporting when it is written, for
  // one sender that hands over its chunks in order. At most kAheadChunks
  // chunks with kAheadBytes together are under way like that. False: the
  // chunk was not taken, and the sender uses write() and waits for it. That
  // is so if the window is full (a larger chunk never fits), an earlier chunk
  // failed or the exchange was aborted. The first failure is what every later
  // write() and finish() reports; nothing is sent after it.
  bool write_ahead(Payload chunk);
  void finish(Headers trailers, DoneCb done);
  // The whole response with `file` as its body, with a Content-Length header
  // of exactly file->remaining; `done` runs once it was written. Plaintext
  // HTTP/1.x doesn't copy it through the process (sendfile()); elsewhere
  // threads for files read it (pump_file()).
  void respond_file(int status, Headers headers, std::shared_ptr<FileBody> file, DoneCb done);
  // As respond_file(), with `parts` of the file and what goes around them as the body. `file` is
  // at the first of them. See send_file_parts().
  void respond_file_parts(int status, Headers headers, std::shared_ptr<FileBody> file, FileParts parts, DoneCb done);
  // A chunk of a started response: file->remaining bytes (not 0) of `file`, which is the caller's again once `done`
  // runs. Only for a connection that sends files itself (send_file_parts()).
  void write_file(std::shared_ptr<FileBody> file, DoneCb done);
  void read_body(ChunkCb cb);
  // Read the rest of the body into `body`, as if it had been delivered inline (body_complete), then
  // call `done`: nobody waits in a thread for it meanwhile. It is a reader like read_body(): it
  // commits the cap, its timeouts apply, and there can't be another one. If it fails, `done` gets
  // the error, what had arrived is dropped, and later reads fail with the same error.
  //
  // Until `done`, `body` and `body_complete` belong to the I/O thread: other threads ask
  // collecting() first.
  void collect_body(DoneCb done);
  bool collecting() const noexcept { return collect_.load(std::memory_order_acquire) == Collect::running; }
  // Whether anything read (part of) the body. A collected body that nobody took is as good as one
  // that came with the request.
  bool body_touched() const noexcept {
    const Collect c = collect_.load(std::memory_order_acquire);
    return c == Collect::none ? body_limit_committed() : c != Collect::whole;
  }
  // The body is handed out.
  void body_taken() noexcept {
    auto whole = Collect::whole;
    collect_.compare_exchange_strong(whole, Collect::over, std::memory_order_acq_rel);
  }
  // A nonblocking EOF probe from the application thread. Only publish an
  // empty stream: nonempty chunks may still be queued or in flight.
  bool empty_stream() const noexcept { return empty_stream_.load(std::memory_order_relaxed); }
  // Drop the exchange without (finishing) its response: HTTP/1.x closes the
  // connection, HTTP/2 resets the stream (RST_STREAM INTERNAL_ERROR), HTTP/3
  // resets and stops the request stream (H3_INTERNAL_ERROR). With
  // `connection`, HTTP/2 and HTTP/3 also end the whole connection (GOAWAY /
  // CONNECTION_CLOSE with INTERNAL_ERROR), failing its other exchanges.
  // Chunks that write_ahead() took are written first, for at most
  // kAbortGrace seconds, unless the sender still waits in write(). finish()
  // drops a response that is too short in the same way.
  void abort(bool connection = false);
  // Drop the exchange as abort() does, but from outside of it: whoever still owes the response is
  // told as if the client had left (Loss::ended), so disconnected() turns true. Only the stream ends on
  // HTTP/2 and HTTP/3, and chunks that write_ahead() took are not waited for. Nothing if the exchange has left
  // its connection or stream, or became a WebSocket (one that is being accepted, if that succeeds): end that.
  void end();
  // Before anything of the application runs, on the thread that dispatches the exchange: take a place for
  // the WebSocket that it asks for. False: none is free. The place is given back when another response is
  // claimed, the exchange is aborted, accepting fails or the session ends.
  bool reserve_websocket(const std::shared_ptr<WebSocketLimit>& limit) {
    if (!ws_place_) ws_place_ = limit->take();
    return ws_place_ != nullptr;
  }
  // It gets another answer, or none. Nothing once accept_websocket() has the place.
  void release_websocket() noexcept {
    if (ws_place_) ws_place_->abandon();
  }
  // Without a reserved place it takes one now, or fails before anything is sent.
  void accept_websocket(Headers headers, WsOptions opts, WsCb cb);
  // Call `lost` once (on the I/O thread) when the peer goes away: the
  // connection or stream ends, or on HTTP/1.x the peer closes its side, which
  // is only noticed while watched: a peer that half-closes after its request
  // counts as gone. Replaces the former watcher. May also run after the
  // response was completed.
  void watch_peer(std::function<void()> lost);
  // ---- the client went away, for the application; thread-safe. Next to
  // watch_peer(), which stays the proxy's: neither replaces the other.
  //
  // "Gone" is: the exchange left its connection or stream (as for
  // watch_peer(), with its limits on HTTP/1.x) before the application handed
  // the complete response over (respond, respond_file, finish), accepted a
  // WebSocket or aborted the exchange. After that nothing is reported: the
  // end of a complete response is no loss, and a WebSocket reports its own.
  //
  // Whether that happened. The first call starts watching and so answers
  // false; a client that was gone before it shows in a later call.
  bool disconnected();
  // Also call `gone` once (on the I/O thread) when it happens, at once if it
  // already did. Replaces a former callback. Never called for an exchange
  // whose response is over, and dropped with the exchange.
  void on_disconnect(GoneCb gone);
  // Call `settled` once when it is known whether the client went away: true
  // when disconnected() turns true, false when that can't happen any more
  // (see above). At once if it is known already. Each call adds a callback, and
  // leaves that of on_disconnect() alone. Dropped without being told, for lack
  // of memory, `settled` is called with true: the connection ends then.
  void when_settled(SettledCb settled);
  // The same for threads that block: one slot for all of them, which gets its
  // value once. The first call starts watching.
  std::shared_ptr<SyncSlot<bool>> settled_slot();
  // Why: Loss::none until disconnected() is true (and set before a callback runs).
  Loss loss() const noexcept { return gone_why_.load(std::memory_order_acquire); }
  virtual const char* http_version() const noexcept = 0;
  // False once the connection/stream carrying the exchange is gone (I/O thread).
  virtual bool attached() const noexcept = 0;

  IoThread& io() noexcept { return io_; }
  // Any thread. Dropped if the Engine is gone or being torn down. Without
  // memory this throws and `f` stays with the caller. Taken, `f` is empty.
  void run_on_io(std::function<void()>& f);

  // ---- body queue: protocol side, I/O thread only
  void body_append(const char* data, size_t n);
  void body_end() noexcept;  // EOF (ignored after an error)
  void body_fail(Error e);   // first error wins (ignored after EOF)
  // The whole body arrived before dispatch: move the queue into `body` and
  // mark it complete (no further hooks run for it).
  void body_to_inline();
  // The exchange leaves its connection: fail a pending read with `why`
  // (unless the body is complete) and drop the read deadline. The caller
  // runs pump() afterwards, outside any protocol-library callback.
  void release_body(Error why);
  // Hand queued chunks / the error / EOF to a waiting reader.
  void pump();
  // For an exchange that has left its connection, instead of release_body() and pump() where
  // these may not have come to their end: whoever waits is told. Outside any protocol-library
  // callback if possible; never throws.
  void abandon() noexcept;

  // ---- timeouts of this exchange in seconds, <= 0: none; thread-safe. The
  // protocols start with the server's (ServerTimeouts).
  // Idle limit for a waiting reader, from its next read on (none for tunnels, WebSockets).
  void set_body_timeout(double seconds) noexcept { body_timeout_.store(seconds, std::memory_order_relaxed); }
  double body_timeout() const noexcept { return body_timeout_.load(std::memory_order_relaxed); }
  // Limit for the time that the body takes to arrive, next to the idle limit. It counts from the
  // first read until the body is complete, reader or not: a client that sends tiny pieces as fast
  // as the handler takes them is slow all the same. Only while the buffer is too full to tell
  // (init_body_total()) is the reader the slow one, until it reads on. None where there is no idle limit.
  void set_body_total(double seconds) noexcept { body_total_.store(seconds, std::memory_order_relaxed); }
  double body_total() const noexcept { return body_total_.load(std::memory_order_relaxed); }
  // Protocol side, before dispatch. `buffer`: the least that the client can send without a reader
  // (high water, flow-control windows). A quarter of it is full enough: flow control may hold a
  // client back before all of it is used.
  void init_body_total(double seconds, size_t buffer) noexcept {
    set_body_total(seconds);
    body_full_ = std::max<size_t>(buffer / 4, 1);
  }
  // How long the peer may take no output of the response. Set before the response starts.
  void set_write_timeout(double seconds) noexcept { write_timeout_.store(seconds, std::memory_order_relaxed); }
  double write_timeout() const noexcept { return write_timeout_.load(std::memory_order_relaxed); }

  // ---- body cap (see above); thread-safe
  // False (and no change) once the cap is committed.
  bool set_body_limit(uint64_t n) noexcept;
  uint64_t body_limit() const noexcept { return body_limit_.load(std::memory_order_relaxed); }
  bool body_limit_committed() const noexcept { return limit_committed_.load(std::memory_order_acquire); }
  // Commit the cap; true if the declared length or the inline body exceeds
  // it (the caller then rejects the body: reject_body()).
  bool commit_body_limit() noexcept;
  // Fail the body with ErrorKind::too_large and let the protocol stop the
  // upload. The application still answers.
  void reject_body();
  // Protocol side, before dispatch: the server-wide default cap.
  void init_body_limit(uint64_t n) noexcept { body_limit_.store(n, std::memory_order_relaxed); }

  bool peer_watched() const noexcept { return lost_ || gone_watched_; }  // I/O thread
  void peer_lost();  // I/O thread, outside any protocol-library callback
  // Protocol side, I/O thread: what is about to take the exchange from its
  // connection or stream, or took the client (before peer_lost()). The first
  // cause stays; without one the loss is Loss::closed.
  void lost_to(Loss why) noexcept {
    if (loss_ == Loss::none) loss_ = why;
  }
  bool loss_known() const noexcept { return loss_ != Loss::none; }  // I/O thread

  size_t body_queued() const noexcept { return queued_; }
  bool body_eof() const noexcept { return eof_; }
  bool body_failed() const noexcept { return static_cast<bool>(error_); }
  const Error& body_error() const noexcept { return error_; }
  bool body_finished() const noexcept { return eof_ || error_; }
  bool body_waiting() const noexcept { return static_cast<bool>(waiter_); }

 protected:
  // ---- protocol hooks (I/O thread; do_* only while attached)
  virtual void do_respond(int status, Headers headers, Payload body, DoneCb done, bool notify_head) = 0;
  virtual void do_start_response(int status, Headers headers, DoneCb done) = 0;
  virtual void do_write(Payload chunk, DoneCb done) = 0;
  // For write_ahead(): `done` runs when an abort can't take the chunk back
  // any more, which may be later than for do_write().
  virtual void do_write_ahead(Payload chunk, DoneCb done) { do_write(std::move(chunk), std::move(done)); }
  virtual void do_finish(Headers trailers, DoneCb done) = 0;
  virtual void do_abort(bool connection) = 0;
  // Ends the connection as do_abort(true) does, but also after the exchange
  // left it (I/O thread). Doesn't keep the connection alive. HTTP/1.x: none,
  // the exchange leaves its connection only when that is over.
  virtual std::function<void()> connection_abort() { return {}; }
  // Abort after the exchange left its connection (e.g. while its file is sent).
  virtual void do_abort_detached() {}
  virtual void do_respond_file(int status, Headers headers, std::shared_ptr<FileBody> file, DoneCb done);
  virtual void do_respond_file_parts(int status, Headers headers, std::shared_ptr<FileBody> file, FileParts parts,
                                     DoneCb done);
  virtual void do_write_file(std::shared_ptr<FileBody> file, DoneCb done);
  // Bytes of a declared Content-Length are missing: do_finish() would drop
  // the stream, and what is queued on it (HTTP/2, HTTP/3).
  virtual bool finish_resets() const noexcept { return false; }
  virtual std::shared_ptr<FileWorkers> file_workers() const = 0;
  virtual void do_accept_websocket(Headers headers, WsOptions opts, WsCb cb) = 0;
  virtual const std::shared_ptr<WebSocketLimit>& websocket_limit() const = 0;
  // A reader registered (after queued data was offered): e.g. send
  // 100-continue, resume reading the socket.
  virtual void on_body_read() {}
  // The application wants to know when the peer goes away.
  virtual void on_watch_peer() {}
  // `n` body bytes were handed to the reader: return flow-control credit.
  virtual void on_body_consumed(size_t) {}
  // The body is over the cap, or a reader waited the body timeout without
  // data (the error is already set): take no more of it. The application
  // answers, unless a response started. May run again for later reads of an
  // inline body.
  virtual void on_body_rejected() {}
  // A step of the exchange had no memory, while it was attached: end the connection. (A step of
  // the connection in one of the hooks above ends it by itself.)
  virtual void on_out_of_memory() noexcept {}

  // Run f(live) on the I/O thread: live == true. When the Engine owning
  // that thread is gone, or the task is dropped unrun because the Engine is
  // being torn down, f(false) runs instead, on the calling (or tearing-down)
  // thread: it must then only fail the operation's callback.
  // Without memory for the task this throws, and `told` (the operation's
  // callback, null: none) is not called. Without memory in f() itself the
  // connection ends, also if f() was called from here.
  template <class F>
  void on_io(F&& f, Told* told = nullptr) {
    static_assert(!std::is_lvalue_reference_v<F>);
    auto engine = engine_.lock();  // keeps io_ alive while submitting
    if (!engine) {
      f(false);
      return;
    }
    if (io_.in_thread()) {
      const auto self = shared_from_this();
      run_step([&f] { f(true); });
      return;
    }
    auto step = [self = shared_from_this(), f = std::forward<F>(f)](bool live) mutable {
      if (!live) return f(false);
      self->run_step([&f] { f(true); });
    };
    using Task = OnceTask<decltype(step)>;
    std::optional<Task> once;
    std::function<void()> task;
    try {
      once.emplace(step);
      task = *once;  // takes memory of its own: until it has it, `once` keeps the step from ending
      once.reset();  // the loop has the only copy
      io_.submit_kept(task);
    } catch (...) {
      // One of `step`, `once` and `task` still has the callback, so `told` is valid.
      if (told) told->forget();
      if (once) once->forget();
      if (auto* t = task.target<Task>()) t->forget();
      throw;
    }
  }
  // Runs f(). std::bad_alloc is not for its caller, which is the loop or an application that was
  // promised a callback: the connection ends, and whoever waits is told.
  template <class F>
  void run_step(F&& f) {
    try {
      f();
    } catch (const std::bad_alloc&) {
      out_of_memory();
    }
  }
  IoThread& io_;
  const std::weak_ptr<Engine> engine_;

 private:
  void out_of_memory() noexcept;
  void collect_next(std::shared_ptr<std::string> into, DoneCb done);
  void seal();
  void arm_body_deadline();
  // The clock of body_total().
  void stop_body_clock() noexcept;
  bool body_took_too_long() noexcept;
  void drop_deadline(std::unique_ptr<Deadline>& deadline) noexcept;
  void drop_deadlines() noexcept {
    if (deadline_) drop_deadline(deadline_);
    if (abort_deadline_) drop_deadline(abort_deadline_);
  }
  // The declared length or the inline body exceeds the cap (any thread).
  bool declared_over_limit() const noexcept;
  // I/O thread: fail the body with too_large; true if this set the error.
  bool fail_too_large();

  // Whether the application can still send (I/O thread).
  bool sendable() const noexcept { return attached() && abort_ == Abort::none; }
  void ahead_done(size_t size, Error e);
  void abort_after_chunks(bool connection);
  void abort_now(bool connection);

  std::atomic_flag response_claimed_{};
  // Set before the exchange leaves the thread that dispatches it, and never changed after.
  std::shared_ptr<WebSocketPlace> ws_place_;
  // write_ahead(): what is under way, and whether it refuses more.
  std::atomic<size_t> ahead_bytes_{0};
  std::atomic<uint32_t> ahead_chunks_{0};
  std::atomic<bool> ahead_closed_{false};
  // I/O thread
  Error ahead_error_;     // of the first chunk that failed
  bool awaited_ = false;  // a write() behind such chunks has not reported yet
  enum class Abort : uint8_t { none, stream, connection };
  Abort abort_ = Abort::none;               // waits for the chunks
  std::function<void()> abort_connection_;  // for Abort::connection
  std::deque<Payload> chunks_;
  std::string acc_;  // received bytes not yet sealed into chunks_
  size_t queued_ = 0;
  uint64_t received_ = 0;  // bytes appended to the queue, in total
  std::atomic<uint64_t> body_limit_{0};
  std::atomic<bool> limit_committed_{false};
  // collect_body(): whole: `body` is all of the body, and nobody took it yet; over: it failed, a part
  // was read before, or the body was taken.
  enum class Collect : uint8_t { none, running, whole, over };
  std::atomic<Collect> collect_{Collect::none};
  std::atomic<bool> empty_stream_{false};
  bool eof_ = false;
  bool pumping_ = false;
  Error error_;
  ChunkCb waiter_;
  std::function<void()> lost_;  // watch_peer()
  // disconnected() / on_disconnect()
  void watch_gone(GoneCb gone);
  void start_gone_watch();  // I/O thread
  // The application is done with the response: its client can't be lost any more.
  void response_over() noexcept {
    response_over_.store(true, std::memory_order_relaxed);
    if (!settled_.empty()) tell_settled(std::exchange(settled_, {}), false);
  }
  static void tell_settled(std::vector<SettledCb> waiting, bool gone) noexcept;
  std::atomic_flag gone_asked_{};  // somebody started the watch
  std::atomic<bool> gone_{false};
  std::atomic<Loss> gone_why_{Loss::none};  // written before gone_
  Loss loss_ = Loss::none;                  // I/O thread: lost_to()
  void set_gone() noexcept;                 // I/O thread (or the last thread, once the engine is gone)
  std::atomic<bool> response_over_{false};  // written on the I/O thread
  bool gone_watched_ = false;               // I/O thread
  // I/O thread: accept_websocket() is under way or has succeeded (`ended`: end() came in between).
  enum class Upgrade : uint8_t { none, accepting, ended };
  Upgrade websocket_ = Upgrade::none;
  GoneCb on_gone_;                  // I/O thread
  std::vector<SettledCb> settled_;  // I/O thread: when_settled()
  std::once_flag settled_once_;
  std::shared_ptr<SyncSlot<bool>> settled_slot_;  // set once
  std::atomic<double> body_timeout_{0};
  std::atomic<double> body_total_{0};
  // I/O thread: for body_total_
  size_t body_full_ = SIZE_MAX;
  double body_took_ = 0;         // without the time since body_from_
  Clock::time_point body_from_;  // if body_clock_runs_
  bool body_clock_runs_ = false;
  bool body_total_next_ = false;  // the armed deadline is the total's
  std::atomic<double> write_timeout_{0};
  std::unique_ptr<Deadline> deadline_;
  std::unique_ptr<Deadline> abort_deadline_;  // kAbortGrace
};

using RequestHandler = std::function<void(std::shared_ptr<Exchange>)>;

}  // namespace wh
