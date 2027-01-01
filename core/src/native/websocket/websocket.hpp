// wirehawk core: RFC 6455 WebSocket session over any ByteStream, with
// RFC 7692 permessage-deflate.
#pragma once

#include <asio.hpp>

#include <atomic>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "base/common.hpp"
#include "base/told.hpp"
#include "net/stream.hpp"
#include "websocket/deflate.hpp"
#include "websocket/limit.hpp"
#include "websocket/options.hpp"

namespace wh {

struct WsMessage {
  // closing: a receive() woken by interrupt_receive() (a local close started).
  enum Type : int { text = 1, binary = 2, close = 8, ping = 9, pong = 10, closing = 0x100, error = -1 };
  Type type = binary;
  std::string data;
  uint16_t close_code = 0;
  std::string reason;  // close reason or error message
};

namespace ws {
// Sec-WebSocket-Accept for a given Sec-WebSocket-Key.
std::string accept_key(std::string_view key);
// A fresh random Sec-WebSocket-Key.
std::string make_key();
// Validate a client key (base64 of 16 bytes).
bool valid_key(std::string_view key);
// UTF-8 validation (RFC 3629, rejects overlongs and surrogates).
bool valid_utf8(std::string_view s) noexcept;
// XOR mask in place, `offset` is the position within the frame payload.
void apply_mask(char* data, size_t n, const uint8_t key[4], size_t offset) noexcept;

// permessage-deflate negotiation. `offer` is the client's
// Sec-WebSocket-Extensions header. On success, returns the response header
// value and fills `opts`.
bool negotiate_deflate_server(std::string_view offer, WsOptions& opts, std::string& response);
std::string deflate_offer(const WsOptions& opts);
bool accept_deflate_client(std::string_view response, WsOptions& opts);
}  // namespace ws

class WebSocket : public std::enable_shared_from_this<WebSocket> {
 public:
  using DoneCb = std::function<void(Error)>;
  using RecvCb = std::function<void(WsMessage)>;

  static std::shared_ptr<WebSocket> create(std::shared_ptr<ByteStream> s, WsOptions opts, std::string leftover);
  ~WebSocket();

  void start();
  // A step of the session threw (out of memory): nothing may be left that only this step would have
  // gone on with. The session ends as one whose connection was lost. Never throws.
  void give_up();
  // Thread-safe API; callbacks run on the I/O thread. After release_io() they
  // run on a calling thread, maybe before the call returns. That of send() and
  // close() runs once, whatever has no memory, unless the call throws.
  // Returns an id for cancel_receive(). After interrupt_receive(), only a
  // `drain` receive (the closing side's) reads; others get `closing`.
  uint64_t receive(RecvCb cb, bool drain = false);
  // The next message if one waits, at once on the calling thread. Not for a caller
  // whose receive() has not been answered yet: that one has the message before.
  // Nothing also if only receive() can tell what comes next (unreceive(), interrupt_receive()).
  std::optional<WsMessage> take();
  // Withdraw a receive() that has not been given a message yet: its callback
  // is never called. No-op if it already ran (or another receive() waits).
  void cancel_receive(uint64_t id);
  // A local close starts: wake the receive() waiting now, if any, and every
  // later non-drain receive() with a `closing` message.
  void interrupt_receive();
  // Put a message taken by receive() back at the head of the inbox (its
  // consumer went away before seeing it).
  void unreceive(WsMessage m);
  void send(int opcode, Payload data, DoneCb done);
  // Thread-safe, in the session's order: the limit for inbound messages from
  // the frames parsed after it (0: none). What a send() called later makes the
  // peer answer is already under it; messages in the inbox stay.
  void set_max_message_size(uint64_t size);
  // try_send() queues no more once this many bytes wait to be written,
  static constexpr size_t kMaxUnsent = 64 * 1024;
  // but one message of up to this size when nothing waits: the trip to the I/O thread and back would cost its
  // sender more than the write. Not one of any size: close() gives what is queued only close_timeout.
  static constexpr size_t kMaxAlone = 256 * 1024;
  // Would try_send() queue a message of this size, going by what waits at the moment?
  bool has_room(size_t size) const noexcept { return fits(unsent_.load(std::memory_order_relaxed), size); }
  // Queue a text or binary message without telling when it is written. False, and `data` is as
  // before: the session no longer takes messages, or enough wait to be written. send() then says
  // why not, or when it is written.
  bool try_send(int opcode, Payload& data);
  void close(uint16_t code, std::string reason, DoneCb done);
  // Close the session from outside of its reader. Messages that no receive() has taken are dropped, and so is
  // all that the peer still sends: a receive() gets `close` at once, with this code and reason (with the
  // peer's if it closed first). Once this returns, take() gives nothing any more. Nothing if a local close() runs,
  // whose reader gets no messages either. An invalid code or reason (see close()) counts as 1008 without one. If this
  // throws (no memory), the session still gives no messages, and the next call goes on with its end.
  void end(uint16_t code, std::string reason);
  void abort();

  // "In the session's order" is inside its callbacks and on_io(): on the I/O
  // thread, until release_io().
  // In the session's order: call `cb` once, there, when the session has ended.
  void add_on_close(std::function<void()> cb) { on_close_.push_back(std::move(cb)); }
  // In the session's order, after close() or the peer's close frame: call `cb` once,
  // there, when our close frame was written or the session has ended, after the
  // close timeout at the latest (0: at once, as in close()).
  void when_answered(std::function<void()> cb);
  // An owner of the I/O thread (Engine) the session runs on.
  // The session owns asio timers and its stream, which must neither be used
  // nor destroyed after that thread's io_context; the application may hold
  // the session past the end of the server or client. Set before the session is handed
  // out; released once the session has ended and nothing of it is in flight,
  // see release_io().
  void set_keepalive(std::shared_ptr<void> k) { keepalive_ = std::move(k); }
  // Given back when the session ends, before anybody is told. After the close frame of the peer nothing
  // comes any more, so that is the end too, although the connection may stay for a moment. Set before start().
  void set_place(std::shared_ptr<WebSocketPlace> p) { place_ = std::move(p); }
  bool closed() const noexcept { return state_ == State::closed; }
  uint16_t close_code() const noexcept { return close_code_; }
  // Any thread: end() was called.
  bool ended() const noexcept { return ended_; }
  // In the session's order: the peer has sent its close frame.
  bool peer_closed() const noexcept { return close_received_; }
  // Why the session ends (any thread): the peer's close reason, the local
  // close() reason, or the failure that ended it. Unset while open.
  std::optional<std::string> close_reason() const;
  // The failure (protocol error, lost connection, missed pong, stalled
  // write) that ended the session, if any.
  std::optional<std::string> failure() const;
  // Thread-safe: run `f` in the session's order, for each thread in the order of
  // its calls: on the I/O thread, inline if called there. After release_io() on
  // a calling thread, one call at a time.
  template <class F>
  void on_io(F&& f) {
    route(std::forward<F>(f), /*here=*/true);
  }
  // on_io(), but not inside another callback of the session. After release_io() it
  // may run `f` before it returns, on the caller's thread: also one of another session.
  template <class F>
  void post_io(F&& f) {
    route(std::forward<F>(f), /*here=*/false);
  }

 private:
  WebSocket(std::shared_ptr<ByteStream> s, WsOptions opts, std::string leftover);
  enum class State { open, closing, closed };

  void do_read();
  void on_read(const asio::error_code& ec, size_t n);
  bool process();  // parse frames from rbuf_; false on fatal error
  bool process_frames();
  bool handle_frame(int opcode, bool fin, bool rsv1, std::string_view payload);
  void deliver(WsMessage m);
  void leave_place() noexcept {
    if (place_) place_->leave();
  }
  void put_back(WsMessage m);  // the end of unreceive()
  // Send our close frame, and give the peer the close timeout for its own.
  void begin_close(uint16_t code, std::string_view reason);
  void fail(uint16_t code, std::string reason);
  void queue_frame(int opcode, std::string_view payload, Payload keep, bool rsv1, DoneCb done, bool keepalive = false);
  void flush();
  void write_timed_out();
  void end_write_timeout();
  // `aborted`: without a wait for the write in flight.
  void finish_close(bool aborted = false);
  void arm_ping();
  // An ended session lets go of the I/O thread and what set_keepalive() gave
  // it: the application may hold the session for much longer.
  void release_when_idle();
  void release_io();
  void finish_release();
  void run_late();
  // `here`: inline if this thread has the session now.
  // Without memory for it this throws, and `told` (the callback of the call, null: none) is not called.
  template <class F>
  void route(F&& f, bool here, Told* told = nullptr) {
    if (here) {
      std::unique_lock lk(io_mu_);
      if (io_ ? io_->in_thread() : late_runner_ == std::this_thread::get_id()) {
        lk.unlock();
        f();
        return;
      }
    }
    auto kept = [self = shared_from_this(), f = std::forward<F>(f)]() mutable { f(); };
    std::function<void()> task;
    try {
      task = std::move(kept);  // allocates before it moves
      std::lock_guard lk(io_mu_);
      if (io_ && !draining_) {
        io_->submit_kept(task);
        return;
      }
      late_.push_back(std::move(task));
      if (io_ || late_runner_ != std::thread::id{}) return;  // finish_release(), or that thread, runs it
      late_runner_ = std::this_thread::get_id();
    } catch (...) {
      if (told) told->forget();
      throw;
    }
    run_late();
  }
  // Runs f(), a step that has nobody to throw to: without memory in it the session gives up.
  // (Other exceptions are the application's, from one of its callbacks.)
  template <class F>
  void step(F&& f) {
    auto self = shared_from_this();
    try {
      f();
    } catch (const std::bad_alloc&) {
      give_up();
    }
  }
  // The session ends without the peer's close frame: close code 1006.
  void lose(std::string_view reason);
  // Record why the session ends; a failure is kept over later reasons.
  void note_close(std::string_view reason, bool failed);
  std::string reason_now() const noexcept;

  std::shared_ptr<void> keepalive_;         // first: destroyed after every I/O object below
  std::shared_ptr<ByteStream> stream_;      // null after release_io()
  std::shared_ptr<WebSocketPlace> place_;   // null: there is no limit. Not changed after start()
  std::mutex io_mu_;                        // guards the four fields below, never held while a callback runs
  IoThread* io_;                            // null after finish_release()
  bool draining_ = false;                   // release_io() ran: calls go to late_, behind those the loop still has
  std::deque<std::function<void()>> late_;  // calls after release_io()
  std::thread::id late_runner_;             // the thread that runs them now, if any
  bool releasing_ = false;
  WsOptions opts_;
  // Atomic: closed() / close_code() are read from application threads.
  std::atomic<State> state_{State::open};
  // abort(), close() or end() was called: try_send() queues nothing behind it that would be dropped without a word.
  std::atomic<bool> ending_{false};
  std::atomic<uint16_t> close_code_{0};
  mutable std::mutex info_mu_;  // guards the three fields below
  bool reason_set_ = false;
  bool failed_ = false;
  std::string close_reason_;
  bool close_sent_ = false;
  bool close_received_ = false;

  std::string rbuf_;
  size_t rpos_ = 0;
  std::unique_ptr<char[]> readchunk_;  // kReadChunk bytes, not zeroed: an idle connection doesn't touch them
  bool reading_ = false;               // no whole frame is left in rbuf_, unless the inbox was full
  bool processing_ = false;
  bool started_ = false;

  // fragmented message assembly
  int frag_opcode_ = 0;
  bool frag_compressed_ = false;
  std::string frag_;

  std::mutex inbox_mu_;  // guards the fields below up to end_posted_, never held while a callback runs
  std::deque<WsMessage> inbox_;
  uint64_t inbox_bytes_ = 0;
  // The inbox was full: rbuf_ may hold whole frames, and nothing is read before resume() has parsed
  // them. Changed on the I/O thread alone: a read must not start because take() has made room meanwhile.
  bool paused_ = false;
  bool resuming_ = false;     // take() has asked for resume()
  int putting_back_ = 0;      // messages that may come back to the front of inbox_: only receive() knows the order
  bool interrupted_ = false;  // interrupt_receive() was called
  // end() was called: messages are dropped. Written with the lock, read also without.
  std::atomic<bool> ended_{false};
  bool end_posted_ = false;  // its step is on the way to the I/O thread
  bool full() const noexcept {
    return inbox_.size() >= opts_.max_queue || (opts_.max_queue_bytes && inbox_bytes_ >= opts_.max_queue_bytes);
  }
  // Room for more than a message or two, so that take() doesn't wake the I/O thread for each.
  bool roomy() const noexcept {
    return inbox_.size() <= opts_.max_queue / 2 &&
           (!opts_.max_queue_bytes || inbox_bytes_ <= opts_.max_queue_bytes / 2);
  }
  // Whether to stop; if so, whoever makes room sees to it that resume() runs.
  bool pause_if_full();
  std::optional<WsMessage> pop_locked();
  void resume();
  RecvCb waiter_;
  bool receiver_threw_ = false;  // deliver(): what was thrown came out of the application's receiver
  uint64_t waiter_id_ = 0;
  std::atomic<uint64_t> next_receive_id_{0};

  struct Out {
    int opcode = 0;
    bool keepalive = false;  // the ping of arm_ping(), not one of the application
    std::string head;
    Payload body;
    std::string owned;  // masked / compressed copy
    DoneCb done;
  };
  // Messages of send() and try_send(): bytes, and kMessageCost for each. Before the queues, whose callbacks count.
  std::atomic<size_t> unsent_{0};
  static bool fits(size_t waiting, size_t size) noexcept;
  std::deque<Out> outq_;
  void post_message(int opcode, Payload data, DoneCb done, Told* told = nullptr);
  std::vector<Out> inflight_;
  std::vector<asio::const_buffer> wbufs_;
  bool writing_ = false;
  uint64_t write_id_ = 0;  // of the write that write_timer_ bounds

  std::unique_ptr<ws::Deflater> deflater_;
  std::unique_ptr<ws::Inflater> inflater_;

  // Unset after release_io().
  std::optional<Timer> ping_timer_;
  std::optional<Timer> close_timer_;
  std::optional<Timer> write_timer_;
  bool awaiting_pong_ = false;  // a keepalive ping is due an answer, or still queued
  bool ping_queued_ = false;    // it waits in outq_: no pong can answer it yet
  std::vector<std::function<void()>> on_close_;
};

}  // namespace wh
