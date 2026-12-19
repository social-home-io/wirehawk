// wirehawk core: HTTP/1.1 server connection (llhttp, strict mode).
#pragma once

#include <llhttp.h>

#include <deque>
#include <memory>
#include <string>

#include "net/deadline.hpp"
#include "net/transport.hpp"
#include "server/server.hpp"

namespace wh {

class H1Exchange;

class H1ServerConn final : public ServerConnection,
                           public std::enable_shared_from_this<H1ServerConn> {
 public:
  H1ServerConn(std::shared_ptr<ServerCore> core, std::shared_ptr<Transport> t,
               std::shared_ptr<const TlsInfo> tls);
  ~H1ServerConn() override;

  void start(std::string initial);
  void graceful_shutdown() override;
  void force_close() override;

  // ---- called by H1Exchange on the I/O thread
  void send_full(H1Exchange* ex, int status, Headers headers, Payload body, Exchange::DoneCb done);
  void send_head(H1Exchange* ex, int status, Headers headers, Exchange::DoneCb done);
  void send_chunk(H1Exchange* ex, Payload chunk, Exchange::DoneCb done);
  void send_end(H1Exchange* ex, Headers trailers, Exchange::DoneCb done);
  void want_body(H1Exchange* ex);
  void abort_exchange(H1Exchange* ex);
  void upgrade_websocket(H1Exchange* ex, Headers headers, WsOptions opts, Exchange::WsCb cb);

 private:
  friend struct H1Callbacks;
  enum class Phase { idle, head, body_inline, dispatched_streaming, waiting_response, upgraded, closed };

  void do_read();
  void on_read(const asio::error_code& ec, size_t n);
  void parse();
  void dispatch();
  void reset_message();
  void after_response();
  void fail_request(int status, const char* why);
  std::string build_head(int status, Headers& headers, int64_t content_length, bool chunked,
                         bool& keep_alive, bool head_only);
  struct OutItem {
    std::string head;
    Payload body;
    std::string tail;
    Exchange::DoneCb done;
    bool last = false;  // completes the response
  };
  void queue_write(OutItem item);
  void flush();
  void on_written(const asio::error_code& ec);
  void close_now();
  void set_deadline(double seconds);
  void on_deadline();
  void notify_body_waiter();
  void flush_body();
  void parse_once();
  void release_exchange(H1Exchange& ex, const char* why);

  std::shared_ptr<ServerCore> core_;
  std::shared_ptr<Transport> t_;
  std::shared_ptr<const TlsInfo> tls_;
  const ServerConfig& cfg_;
  Deadline deadline_;

  llhttp_t parser_{};
  void resize_buffer(size_t cap);
  std::unique_ptr<char[]> rbuf_;
  size_t rcap_ = 0, rbeg_ = 0, rend_ = 0;
  bool reading_ = false;
  bool in_parse_ = false;
  bool reparse_ = false;
  bool delivering_ = false;
  bool read_eof_ = false;
  bool paused_ = false;

  // current message parse state
  Phase phase_ = Phase::idle;
  std::string url_, field_, value_;
  size_t head_bytes_ = 0;
  bool streaming_ = false;
  bool message_done_ = false;
  bool headers_done_ = false;      // later header callbacks are chunked trailers
  size_t trailer_count_ = 0;
  std::string body_acc_;           // streamed body bytes not yet handed to cur_
  bool continue_sent_ = false;
  uint64_t total_streamed_ = 0;
  std::shared_ptr<H1Exchange> cur_;

  // response state
  bool response_started_ = false;
  bool response_done_ = false;
  bool response_ending_ = false;  // the final write is queued
  bool response_chunked_ = false;
  bool response_head_only_ = false;
  bool keep_alive_ = true;
  bool closing_ = false;
  bool shutting_down_ = false;

  std::deque<OutItem> outq_;
  std::vector<OutItem> inflight_;
  std::vector<asio::const_buffer> wbufs_;
  bool writing_ = false;
};

class H1Exchange final : public Exchange {
 public:
  H1Exchange(IoThread& io, std::shared_ptr<H1ServerConn> conn) : Exchange(io), conn_(std::move(conn)) {}

  void respond(int status, Headers headers, Payload body, DoneCb done) override;
  void start_response(int status, Headers headers, DoneCb done) override;
  void write(Payload chunk, DoneCb done) override;
  void finish(Headers trailers, DoneCb done) override;
  void read_body(ChunkCb cb) override;
  void abort() override;
  void accept_websocket(Headers headers, WsOptions opts, WsCb cb) override;
  const char* http_version() const noexcept override {
    return head.version_minor == 0 ? "1.0" : "1.1";
  }

  // body streaming state (I/O thread only)
  std::deque<Payload> chunks;
  size_t queued = 0;
  bool eof = false;
  Error body_error;
  ChunkCb waiter;
  void detach() { conn_.reset(); }

 private:
  std::shared_ptr<H1ServerConn> conn_;
};

}  // namespace wh
