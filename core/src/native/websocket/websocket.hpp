// wirehawk core: RFC 6455 WebSocket session over any ByteStream, with
// RFC 7692 permessage-deflate.
#pragma once

#include <asio.hpp>

#include <deque>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "base/common.hpp"
#include "net/stream.hpp"
#include "websocket/deflate.hpp"
#include "websocket/options.hpp"

namespace wh {

struct WsMessage {
  enum Type : int { text = 1, binary = 2, close = 8, ping = 9, pong = 10, error = -1 };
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

  static std::shared_ptr<WebSocket> create(std::shared_ptr<ByteStream> s, WsOptions opts,
                                           std::string leftover);
  ~WebSocket();

  void start();
  // Thread-safe API; callbacks run on the I/O thread.
  void receive(RecvCb cb);
  // Put a message taken by receive() back at the head of the inbox (its
  // consumer went away before seeing it).
  void unreceive(WsMessage m);
  void send(int opcode, Payload data, DoneCb done);
  void close(uint16_t code, std::string reason, DoneCb done);
  void abort();

  void set_on_close(std::function<void()> cb) { on_close_ = std::move(cb); }
  // Server side: an owner of the I/O thread (Engine) the session runs on.
  // The session owns asio timers and its stream, which must neither be used
  // nor destroyed after that thread's io_context; the application may hold
  // the session past the server's shutdown. Set before the session is handed
  // out; released last.
  void set_keepalive(std::shared_ptr<void> k) { keepalive_ = std::move(k); }
  bool closed() const noexcept { return state_ == State::closed; }
  uint16_t close_code() const noexcept { return close_code_; }
  IoThread& io() noexcept { return stream_->io(); }

 private:
  WebSocket(std::shared_ptr<ByteStream> s, WsOptions opts, std::string leftover);
  enum class State { open, closing, closed };

  template <class F>
  void on_io(F&& f) {
    if (io().in_thread())
      f();
    else
      io().submit(std::forward<F>(f));
  }

  void do_read();
  void on_read(const asio::error_code& ec, size_t n);
  bool process();             // parse frames from rbuf_; false on fatal error
  bool handle_frame(int opcode, bool fin, bool rsv1, std::string_view payload);
  void deliver(WsMessage m);
  void fail(uint16_t code, std::string reason);
  void queue_frame(int opcode, std::string_view payload, Payload keep, bool rsv1, DoneCb done);
  void flush();
  void finish_close();
  void arm_ping();

  std::shared_ptr<void> keepalive_;  // first: destroyed after every I/O object below
  std::shared_ptr<ByteStream> stream_;
  WsOptions opts_;
  State state_ = State::open;
  uint16_t close_code_ = 0;
  bool close_sent_ = false;
  bool close_received_ = false;

  std::string rbuf_;
  size_t rpos_ = 0;
  std::vector<char> readchunk_;
  bool reading_ = false;
  bool started_ = false;

  // fragmented message assembly
  int frag_opcode_ = 0;
  bool frag_compressed_ = false;
  std::string frag_;

  std::deque<WsMessage> inbox_;
  uint64_t inbox_bytes_ = 0;
  bool inbox_full() const noexcept {
    return inbox_.size() >= opts_.max_queue || (opts_.max_queue_bytes && inbox_bytes_ >= opts_.max_queue_bytes);
  }
  RecvCb waiter_;

  struct Out {
    int opcode = 0;
    std::string head;
    Payload body;
    std::string owned;  // masked / compressed copy
    DoneCb done;
  };
  std::deque<Out> outq_;
  std::vector<Out> inflight_;
  std::vector<asio::const_buffer> wbufs_;
  bool writing_ = false;

  std::unique_ptr<ws::Deflater> deflater_;
  std::unique_ptr<ws::Inflater> inflater_;

  asio::steady_timer ping_timer_;
  asio::steady_timer close_timer_;
  asio::steady_timer write_timer_;
  bool awaiting_pong_ = false;
  std::function<void()> on_close_;
};

}  // namespace wh
