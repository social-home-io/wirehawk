// wirehawk core: common machinery of one QUIC connection carrying HTTP/3
// (server or client side): packet input, the nghttp3/ngtcp2 write loop with
// UDP GSO batching, loss/idle timers and the closing/draining periods.
// Everything runs on the connection's I/O thread.
//
// Out of memory: everything that a packet, a timer, the socket, a task or the
// application begins runs in step(). A std::bad_alloc on the way ends the
// connection there (give_up()), so a function may throw with its work half
// done: nothing goes on with it. ngtcp2 and nghttp3 are C, and no exception may
// pass through them: what they call back is a FromC<...>::call, and they are
// called in in_lib() where they may call back. A failure in there ends the
// connection too, but not before the library has returned.
#pragma once

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <nghttp3/nghttp3.h>
#include <openssl/ssl.h>

#include <memory>
#include <new>
#include <type_traits>
#include <vector>

#include "base/unwind.hpp"
#include "http3/quic_util.hpp"
#include "tls/tls.hpp"

namespace wh::h3 {

class QuicConnBase {
 public:
  enum class State { handshaking, active, closing, draining, closed };

  explicit QuicConnBase(IoThread& io);
  virtual ~QuicConnBase();
  QuicConnBase(const QuicConnBase&) = delete;
  QuicConnBase& operator=(const QuicConnBase&) = delete;

  // Feed one received datagram. Does not write; call flush() afterwards
  // (the listener batches reads and flushes each touched connection once).
  void on_datagram(const RxPacket& p);
  // Write everything ngtcp2/nghttp3 want to send and re-arm the timer.
  void flush();
  // Post a flush() to the I/O thread (coalesced).
  void schedule_flush();
  // The socket is writable again after a blocked send.
  void on_writable();
  bool send_blocked() const noexcept { return blocked_; }
  State state() const noexcept { return state_; }
  bool closed() const noexcept { return state_ == State::closed; }
  // The peer ended the connection (its CONNECTION_CLOSE arrived): also true once closed.
  bool peer_closed() const noexcept { return peer_closed_; }
  bool usable_state() const noexcept { return state_ == State::handshaking || state_ == State::active; }
  ngtcp2_conn* native() noexcept { return conn_; }
  IoThread& thread() noexcept { return io_; }
  // Must be called right after make_shared (timers hold weak references).
  void bind_self(std::weak_ptr<void> w) { weak_ = std::move(w); }

  // Runs f(), a step that has nobody to throw to: without memory in it the connection gives up.
  template <class F>
  void step(F&& f) {
    const auto keep = weak_.lock();
    try {
      f();
    } catch (const std::bad_alloc&) {
      out_of_memory();
    }
  }
  // The end of a step without memory. Inside ngtcp2 or nghttp3 the connection must stay whole:
  // in_lib() throws when the library has returned, and the step around it gets here again.
  void out_of_memory() {
    no_memory_ = true;
    if (!in_lib_) give_up();
  }

 protected:
  // The connection ends now, and whoever waits for it is told. Not inside ngtcp2 or nghttp3.
  // Must not throw.
  virtual void give_up() = 0;

  // What ngtcp2 and nghttp3 get as a callback in place of F: when F throws, the library's error
  // for a failed callback comes back, and in_lib() throws std::bad_alloc.
  template <auto F>
  struct FromC;
  template <class R, class Lib, class... A, R (*F)(Lib*, A...)>
  struct FromC<F> {
    static R call(Lib* lib, A... args) {
      constexpr R kFailed = std::is_same_v<Lib, ngtcp2_conn> ? NGTCP2_ERR_CALLBACK_FAILURE : NGHTTP3_ERR_CALLBACK_FAILURE;
      QuicConnBase* const conn = user(args...);
      if (conn->no_memory_) return kFailed;  // it ends already
      try {
        return F(lib, args...);
      }
      WH_RETHROW_FORCED_UNWIND
      catch (...) {
        conn->no_memory_ = true;
        return kFailed;
      }
    }

   private:
    // Their user data: the first void* of every callback.
    template <class T, class... Rest>
    static QuicConnBase* user(T first, Rest... rest) {
      if constexpr (std::is_same_v<T, void*>)
        return static_cast<QuicConnBase*>(first);
      else
        return user(rest...);
    }
  };
  // Runs f(), a call of ngtcp2 or nghttp3 that may call back, and returns its result.
  template <class F>
  auto in_lib(F&& f) {
    ++in_lib_;
    const auto rv = f();
    --in_lib_;
    if (no_memory_) throw std::bad_alloc();
    return rv;
  }
  // The result of ngtcp2 or nghttp3, unless that is their own lack of memory.
  template <class R>
  static R checked(R rv) {
    if (rv == NGTCP2_ERR_NOMEM || rv == NGHTTP3_ERR_NOMEM) throw std::bad_alloc();
    return rv;
  }
  // nghttp3 failed with `rv` in a callback of ngtcp2: the connection will close with its code.
  int h3_failed(nghttp3_ssize rv);

  // ---- hooks for the derived (server / client) connection
  virtual UdpSocket& sock() = 0;
  // Arrange for on_writable() to be called once the socket can send again.
  virtual void request_writable() = 0;
  // Terminal notification; the connection is dead afterwards. Never called
  // from inside an ngtcp2/nghttp3 callback.
  virtual void on_closed(const Error& err) = 0;
  // Stream bytes were packetized (client uses this for retry safety).
  virtual void on_stream_written(int64_t /*sid*/) {}
  // The connection entered the closing or draining period: it can no longer
  // carry requests (on_closed follows after ~3 PTO).
  virtual void on_closing() {}

  // Begin the closing period, sending CONNECTION_CLOSE with `err` (or
  // last_error_ when unset). Safe to call repeatedly.
  void close_connection(const ngtcp2_ccerr* err = nullptr);
  void close_application(uint64_t code, const char* reason);
  // Map a negative ngtcp2 return value onto close/drain/terminate.
  void handle_error(int rv);
  void start_draining();
  void terminate(Error err);
  void update_timer();
  // Return flow-control credit for `n` consumed bytes of stream `sid`.
  void consume(int64_t sid, size_t n);
  // The same for the connection only: the stream may send no more.
  void extend_connection(size_t n);
  // Error to report when the connection ends; derived classes may refine.
  Error closing_error() const;

  IoThread& io_;
  ngtcp2_conn* conn_ = nullptr;
  nghttp3_conn* h3_ = nullptr;
  // Outlives ssl_, whose callbacks point to it. A server listener may switch
  // to another context meanwhile.
  std::shared_ptr<TlsContext> tls_;
  SSL* ssl_ = nullptr;
  // For conn_ and h3_: malloc() as ever, and no_memory_ if it has none. The code between ngtcp2
  // and OpenSSL would make a failed handshake of that.
  const ngtcp2_mem quic_mem_;
  const nghttp3_mem h3_mem_;
  ngtcp2_crypto_conn_ref conn_ref_{};
  ngtcp2_ccerr last_error_{};
  State state_ = State::handshaking;
  bool peer_closed_ = false;
  Error terminal_error_;  // set before close for a precise report
  SockAddr remote_;
  SockAddr local_;
  std::weak_ptr<void> weak_;
  int in_lib_ = 0;  // > 0 while inside ngtcp2/nghttp3 (callbacks may run)
  bool no_memory_ = false;  // something had none: the connection ends, see step()

 private:
  static ngtcp2_ssize write_pkt_cb(ngtcp2_conn* conn, ngtcp2_path* path, ngtcp2_pkt_info* pi,
                                   uint8_t* dest, size_t destlen, ngtcp2_tstamp ts, void* ud);
  ngtcp2_ssize write_pkt(ngtcp2_path* path, ngtcp2_pkt_info* pi, uint8_t* dest, size_t destlen,
                         ngtcp2_tstamp ts);
  bool write_loop();
  void arm_close_timer();
  void send_close_packet();

  asio::steady_timer timer_;
  ngtcp2_tstamp armed_ = UINT64_MAX;
  uint64_t timer_gen_ = 0;
  bool flush_scheduled_ = false;
  bool in_flush_ = false;
  // blocked send
  bool blocked_ = false;
  std::vector<uint8_t> pending_;
  size_t pending_gso_ = 0;
  unsigned pending_ecn_ = 0;
  SockAddr pending_remote_, pending_local_;
  // closing period
  std::vector<uint8_t> closebuf_;
  uint64_t close_rx_count_ = 0;
};

}  // namespace wh::h3
