// wirehawk core: HTTP/1.1 server connection (llhttp, strict mode).
#pragma once

#include <llhttp.h>

#include <deque>
#include <memory>
#include <string>

#include "net/deadline.hpp"
#include "net/transport.hpp"
#include "server/file_parts.hpp"
#include "server/response_head.hpp"
#include "server/server.hpp"

namespace wh {

class H1Exchange;

class H1ResumedStream;
class H1ServerConn final : public ServerConnection, public std::enable_shared_from_this<H1ServerConn> {
 public:
  H1ServerConn(std::shared_ptr<ServerCore> core, std::shared_ptr<Transport> t, std::shared_ptr<const TlsInfo> tls);
  ~H1ServerConn() override;

  void start(std::string initial);
  void graceful_shutdown() override;
  void force_close() override;
  // A step of this connection threw (out of memory): what it had begun is not finished, and
  // nothing may be left that only this step would have gone on with. The connection is closed
  // and the server forgets it, whatever state it is in. Never throws.
  void give_up();
  // Runs f(), a step that has nobody to throw to: without memory in it the connection gives up.
  // (Other exceptions are the application's, from one of its callbacks.)
  template <class F>
  void step(F&& f) {
    auto keep = shared_from_this();
    try {
      f();
    } catch (const std::bad_alloc&) {
      give_up();
    }
  }

  // ---- called by H1Exchange on the I/O thread
  void send_full(H1Exchange* ex, int status, Headers headers, Payload body, Exchange::DoneCb done);
  void send_head(H1Exchange* ex, int status, Headers headers, Exchange::DoneCb done);
  void send_chunk(H1Exchange* ex, Payload chunk, Exchange::DoneCb done);
  void send_file(H1Exchange* ex, int status, Headers headers, std::shared_ptr<FileBody> file, Exchange::DoneCb done);
  // A chunk of a started response with a Content-Length (Exchange::write_file).
  void send_file_chunk(H1Exchange* ex, std::shared_ptr<FileBody> file, Exchange::DoneCb done);
  // Whether send_file() can take a file of this size. With TLS only the kernel's (ServerConfig::kernel_tls_min_file):
  // a large file is what makes the connection change to it, and then all files go that way.
  bool can_send_file(uint64_t size) {
    if (!FileBody::supported() || t_->is_memory()) return false;
    if (!tls_ || t_->kernel_tls()) return true;
    return cfg_.kernel_tls_min_file && size >= cfg_.kernel_tls_min_file && !writing_ && outq_.empty() &&
           t_->start_kernel_tls();
  }
  const std::shared_ptr<FileWorkers>& file_workers() const noexcept { return core_->file_workers; }
  const std::shared_ptr<WebSocketLimit>& websocket_limit() const noexcept { return core_->websockets; }
  // Close the connection unless the file was sent completely.
  void abort_file(const std::weak_ptr<FileBody>& file);
  void send_end(H1Exchange* ex, Headers trailers, Exchange::DoneCb done);
  void body_wanted(H1Exchange* ex);
  void body_rejected(H1Exchange* ex);
  void watch_peer(H1Exchange* ex);
  void abort_exchange(H1Exchange* ex);
  void upgrade_websocket(H1Exchange* ex, Headers headers, WsOptions opts, Exchange::WsCb cb);

 private:
  friend struct H1Callbacks;
  enum class Phase { idle, head, body_inline, dispatched_streaming, waiting_response, upgraded, closed };

  void do_read();
  void on_read(const asio::error_code& ec, size_t n);
  void parse();
  void parse_once();
  void dispatch();
  void reset_message();
  void response_queued();
  void advance();
  void fail_request(int status, const char* why);
  bool build_head(int status, const Headers& headers, int64_t body_size, bool& keep_alive, std::string& out,
                  ResponseFraming& framing, bool& chunked);
  struct OutItem {
    std::string head;
    Payload body;
    std::string tail;
    Exchange::DoneCb done;
    std::shared_ptr<FileBody> file;  // sent instead of the fields above
    bool last = false;               // completes a response
    double write_timeout = 0;        // the exchange's (queue_write())
    size_t size() const noexcept { return head.size() + body.size + tail.size(); }
  };
  bool attach_socket(FileBody& file);
  void queue_write(OutItem item);
  void flush();
  void send_file_part(std::shared_ptr<FileBody> file);
  void on_file_part(std::shared_ptr<FileBody> file, FileProgress progress);
  void on_written(const asio::error_code& ec);
  void on_output(const Error& err);
  // `why`: what the exchange in flight loses its connection to, if that is known (Exchange::lost_to).
  void close_now(Loss why = Loss::none);
  bool has_unread_input();
  void linger_close();
  void on_linger_deadline();
  void linger_read();
  void linger_half_close();
  void on_linger_read(const asio::error_code& ec, size_t n);
  void finish_linger();
  void close_after_output(bool graceful = false);
  void set_deadline(double seconds);
  void arm_inline_deadline();
  void on_deadline();
  void on_write_deadline();
  void release_exchange(H1Exchange& ex, const char* why);
  bool may_read_ahead() const noexcept;

  std::shared_ptr<ServerCore> core_;
  std::shared_ptr<Transport> t_;
  std::shared_ptr<const TlsInfo> tls_;
  // The same for every request of the connection, so the socket is asked once.
  std::string local_addr_;
  uint16_t local_port_ = 0;
  const ServerConfig& cfg_;
  // Whether responses advertise the server's HTTP/3 listener (ServerConfig::alt_svc):
  // not on an adopted connection, see ListenerKind::adopted.
  const bool alt_svc_;
  // Read side: keep-alive idle / request head / inline body (one at a time,
  // by phase). Handler time is unbounded.
  Deadline deadline_;
  Clock::time_point body_from_;  // Phase::body_inline: when it began
  // Write side: armed while a write is in flight, cleared when the output
  // queue drains (a paused streamed response is not a stalled peer).
  Deadline write_deadline_;
  double write_timeout_ = 0;  // of the output in flight, or written last

  llhttp_t parser_{};
  void resize_buffer(size_t cap);
  std::unique_ptr<char[]> rbuf_;
  size_t rcap_ = 0, rbeg_ = 0, rend_ = 0;
  bool reading_ = false;
  std::shared_ptr<H1ResumedStream> resumed_;  // upgraded while a read was pending
  bool in_parse_ = false;
  bool reparse_ = false;
  bool read_eof_ = false;
  bool paused_ = false;

  // current message parse state
  Phase phase_ = Phase::idle;
  std::string url_, field_, value_;
  size_t head_bytes_ = 0;
  bool streaming_ = false;
  bool message_done_ = false;
  bool headers_done_ = false;  // later header callbacks are chunked trailers
  size_t trailer_count_ = 0;
  bool continue_sent_ = false;
  // The declared length is over the server-wide cap: the body stays unread
  // (no parsing, no socket reads) until a read admits it under the
  // exchange's committed cap.
  bool held_ = false;
  uint64_t total_streamed_ = 0;
  std::shared_ptr<H1Exchange> cur_;

  // response state (current message)
  bool response_started_ = false;
  bool response_ending_ = false;  // the final write is queued
  bool response_chunked_ = false;
  bool response_head_only_ = false;
  // Streamed response with a Content-Length: bytes still owed (-1: none
  // declared). Writes past it are refused; finishing short closes the
  // connection (the peer must not take the next bytes as a new response).
  int64_t response_remaining_ = -1;
  bool keep_alive_ = true;
  bool closing_ = false;  // close once the output queue is flushed
  bool graceful_close_ = false;
  bool lingering_ = false;           // closing, draining unread input (linger_close)
  size_t linger_unsent_ = 0;         // response bytes in the socket at the last check
  double linger_stalled_ = 0;        // seconds since fewer were left
  bool linger_half_closed_ = false;  // close_notify (TLS) sent, then SHUT_WR
  bool linger_eof_ = false;          // the client has closed, for sending at least (kernel TLS)
  bool linger_fin_ = false;          // the FIN that had to wait is sent (kernel TLS)
  size_t linger_left_ = 0;
  bool shutting_down_ = false;

  // Pipelining: responses fully queued but not yet written, and what they
  // hold. The next request is parsed while may_read_ahead(); otherwise parsing
  // waits (advance_waiting_) until writes complete.
  size_t pending_responses_ = 0;
  size_t unwritten_bytes_ = 0;  // of outq_ and inflight_, without files
  size_t unwritten_files_ = 0;
  bool advance_waiting_ = false;

  std::deque<OutItem> outq_;
  std::vector<OutItem> inflight_;
  std::vector<asio::const_buffer> wbufs_;
  bool writing_ = false;
  bool writing_file_ = false;
  bool write_timed_out_ = false;  // close_now(Loss::write_timeout): what the write in flight reports
};

class H1Exchange final : public Exchange {
 public:
  H1Exchange(IoThread& io, std::weak_ptr<Engine> engine, std::shared_ptr<H1ServerConn> conn)
      : Exchange(io, std::move(engine)), conn_(std::move(conn)) {}

  const char* http_version() const noexcept override { return head.version_minor == 0 ? "1.0" : "1.1"; }
  bool attached() const noexcept override { return conn_ != nullptr; }
  void detach() { conn_.reset(); }

 protected:
  // The connection may release this exchange (and its last owner) while a
  // call runs: each hook keeps its own reference.
  void do_respond(int status, Headers headers, Payload body, DoneCb done, bool /*notify_head*/) override {
    auto c = conn_;
    c->step([&] { c->send_full(this, status, std::move(headers), std::move(body), std::move(done)); });
  }
  void do_start_response(int status, Headers headers, DoneCb done) override {
    auto c = conn_;
    c->step([&] { c->send_head(this, status, std::move(headers), std::move(done)); });
  }
  void do_write(Payload chunk, DoneCb done) override {
    auto c = conn_;
    c->step([&] { c->send_chunk(this, std::move(chunk), std::move(done)); });
  }
  void do_finish(Headers trailers, DoneCb done) override {
    auto c = conn_;
    c->step([&] { c->send_end(this, std::move(trailers), std::move(done)); });
  }
  void do_abort(bool) override {  // HTTP/1.x: the connection is the exchange's
    auto c = conn_;
    c->step([&] { c->abort_exchange(this); });
  }
  void do_respond_file(int status, Headers headers, std::shared_ptr<FileBody> file, DoneCb done) override {
    auto c = conn_;
    file_ = file;
    file_conn_ = c;
    c->step([&] {
      if (c->can_send_file(file->remaining))
        c->send_file(this, status, std::move(headers), std::move(file), std::move(done));
      else
        Exchange::do_respond_file(status, std::move(headers), std::move(file), std::move(done));
    });
  }
  void do_respond_file_parts(int status, Headers headers, std::shared_ptr<FileBody> file, FileParts parts,
                             DoneCb done) override {
    auto c = conn_;
    file_ = file;
    file_conn_ = c;
    c->step([&] {
      uint64_t size = 0;
      for (const auto& part : parts.parts) size += part.length;
      const bool direct = c->can_send_file(size);
      send_file_parts(shared_from_this(), c->file_workers(), status, std::move(headers), std::move(file),
                      std::move(parts), direct, std::move(done));
    });
  }
  void do_write_file(std::shared_ptr<FileBody> file, DoneCb done) override {
    auto c = conn_;
    c->step([&] { c->send_file_chunk(this, std::move(file), std::move(done)); });
  }
  std::shared_ptr<FileWorkers> file_workers() const override { return conn_->file_workers(); }
  const std::shared_ptr<WebSocketLimit>& websocket_limit() const override { return conn_->websocket_limit(); }
  void do_abort_detached() override {
    if (auto c = file_conn_.lock()) c->step([&] { c->abort_file(file_); });
  }
  void do_accept_websocket(Headers headers, WsOptions opts, WsCb cb) override {
    auto c = conn_;
    c->step([&] { c->upgrade_websocket(this, std::move(headers), opts, std::move(cb)); });
  }
  void on_body_read() override {
    auto c = conn_;
    c->step([&] { c->body_wanted(this); });
  }
  void on_watch_peer() override {
    auto c = conn_;
    c->step([&] { c->watch_peer(this); });
  }
  void on_body_rejected() override {
    auto c = conn_;
    c->body_rejected(this);
  }
  void on_out_of_memory() noexcept override {
    auto c = conn_;
    c->give_up();
  }

 private:
  std::shared_ptr<H1ServerConn> conn_;
  // The file this exchange sends, with sendfile() or in parts. It outlives the attachment (see send_file).
  std::weak_ptr<FileBody> file_;
  std::weak_ptr<H1ServerConn> file_conn_;
};

}  // namespace wh
