// wirehawk core: HTTP/2 client connection on nghttp2.
//
// Same I/O model as the server session (see server_session.cpp): one read
// buffer into nghttp2_session_mem_recv2(), one gathered write at a time out
// of nghttp2_session_mem_send2() with zero-copy request bodies, and no
// PendingRequest / owner callback ever invoked from inside nghttp2 (they are
// queued and run, in order, after nghttp2 returns).
#include "http2/client_conn.hpp"

#include <nghttp2/nghttp2.h>

#include <algorithm>
#include <charconv>
#include <unordered_map>
#include <utility>

#include "http2/h2_util.hpp"

namespace wh {

namespace {
constexpr size_t kReadBuf = 64 * 1024;
constexpr size_t kBatchCap = 512 * 1024;
constexpr size_t kDefaultCapacity = 100;
constexpr auto kSlack = std::chrono::milliseconds(5);  // for timers due together
}  // namespace

class H2ClientConn final : public ClientConn {
 public:
  H2ClientConn(std::shared_ptr<Transport> t, std::shared_ptr<const TlsInfo> tls, ClientConnLimits limits)
      : t_(std::move(t)),
        tls_(std::move(tls)),
        limits_(limits),
        rbuf_(std::make_unique_for_overwrite<uint8_t[]>(kReadBuf)) {}
  ~H2ClientConn() override {
    if (ng_) nghttp2_session_del(ng_);
  }

  void start();
  const char* version() const noexcept override { return "2"; }
  bool multiplexed() const noexcept override { return true; }
  size_t active() const noexcept override { return streams_.size(); }
  size_t capacity() const noexcept override {
    if (!peer_settings_ || !ng_) return std::min(kDefaultCapacity, expected_capacity);
    uint32_t v = nghttp2_session_get_remote_settings(ng_, NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS);
    return std::min<size_t>(v, 1u << 20);
  }
  bool usable() const noexcept override {
    return ng_ && !closed_ && !goaway_ && !terminating_ && !stalled_ && !write_error_;
  }
  void submit(std::shared_ptr<PendingRequest> pr) override;
  void close() override;

  // ---- nghttp2 glue (public for the C callbacks)
  struct CStream {
    int32_t id = 0;
    std::shared_ptr<PendingRequest> pr;
    int status = 0;
    Headers headers;
    size_t hdr_bytes = 0;
    size_t hdr_count = 0;
    bool too_large = false;
    bool final_seen = false;  // final (non-1xx) response head received
    size_t held = 0;          // received, but not yet returned to the stream's window
    h2::OutQueue out;         // request body
    bool out_eof = true;
    bool end_due = false;  // the upload has ended, but the empty frame that says so waits to go out

    uint64_t batch = 0;        // the last write with a part of the body in it
    uint64_t sent_to = 0;      // where that part ends in Transport::written(), or the empty frame after it starts;
                               // before that: where the head ends
    bool body_out = false;     // `sent_to` is about the body
    bool head_waited = false;  // the server took something ahead of the head, but not all of the head

    // The rest of the request, or its head, waits for the server to take what is ahead of it.
    bool unsent() const { return !pr->sent_any || pr->sending() || end_due; }
  };
  CStream* find(int32_t id) {
    auto it = streams_.find(id);
    return it == streams_.end() ? nullptr : it->second.get();
  }
  // `pr`: the request that `fn` is about, which fails if `fn` runs out of memory. Whatever `fn` alone would still
  // know of it is changed after this call, which may throw.
  void defer(std::function<void()> fn, std::shared_ptr<PendingRequest> pr = nullptr) {
    pending_.push_back({std::move(fn), std::move(pr)});
  }
  void on_begin_headers(CStream* s);
  int on_header(CStream* s, std::string_view name, std::string_view value);
  void on_headers_done(CStream* s, bool end_stream);
  void on_data(int32_t id, const uint8_t* data, size_t len);
  void on_end_stream(CStream* s);
  void on_stream_close(int32_t id, uint32_t code);
  void on_goaway(int32_t last_id, uint32_t code);
  void on_settings();
  void on_frame_send(const nghttp2_frame* f);

  nghttp2_session* ng_ = nullptr;
  h2::OutBatch batch_;
  uint64_t batch_no_ = 1;
  uint64_t batch_start_ = 0;  // in Transport::written()
  uint64_t body_batch_ = 0;   // the last batch with a part of a body in it

 private:
  std::shared_ptr<H2ClientConn> self() { return std::static_pointer_cast<H2ClientConn>(shared_from_this()); }
  // Each step of the connection that something else than the pool begins. Without memory nobody would go on with what
  // it was about to do: the connection ends, and its requests.
  template <class F>
  void step(F&& f) {
    try {
      f();
    } catch (const std::bad_alloc&) {
      close_now(no_memory_error());
    }
  }
  void do_read();
  void on_read(const asio::error_code& ec, size_t n);
  void pull_upload(int32_t id);
  void flush();
  bool behind_write(const CStream& s) const;
  void on_write_progress();
  void on_taken(uint64_t before);
  void watch_taken();
  void watch(double timeout);
  double awaited(uint64_t taken) const;
  bool stuck(const CStream& s, double timeout) const;
  void left(const CStream& s);
  double owed_timeout() const;  // the shortest
  void arm_owed();
  void on_owed();
  void on_stalled();
  void on_written(const asio::error_code& ec);
  void run_pending();
  void maybe_finish();
  void close_now(Error why);
  void reset_stream(int32_t id, uint32_t code);
  void release(int32_t id);
  void on_timeout(int32_t id);
  void cancel_stream(int32_t id);
  void notify_available();
  void notify_changed(bool fewer);
  void notify_closed();

  std::shared_ptr<Transport> t_;
  std::unique_ptr<TakenWatch> taken_;  // made for the first request
  // Requests that the caller gave up while the server had still to take something for them: up to
  // where in Transport::written(), and their timeout. They tell of a stall like the others.
  // Only those that matter: whatever reaches further has a longer timeout.
  struct Owed {
    uint64_t to;
    double timeout;
  };
  std::vector<Owed> owed_;
  std::unique_ptr<Deadline> owed_deadline_;
  std::shared_ptr<const TlsInfo> tls_;
  ClientConnLimits limits_;
  std::unique_ptr<uint8_t[]> rbuf_;  // not zeroed: an idle connection doesn't touch it
  std::string remote_addr_;
  uint16_t remote_port_ = 0;

  std::unordered_map<int32_t, std::unique_ptr<CStream>> streams_;
  struct Work {
    std::function<void()> fn;
    std::shared_ptr<PendingRequest> pr;
  };
  std::vector<Work> pending_;
  bool running_pending_ = false;
  bool reading_ = false, writing_ = false, in_ng_ = false;
  bool closed_ = false, goaway_ = false, terminating_ = false, peer_settings_ = false;
  bool stalled_ = false;  // the server took nothing for as long as a request allows: no new ones
  // The server took something, or nobody waited for that until then.
  Clock::time_point moved_at_ = Clock::now();
  bool closed_notified_ = false;
  size_t told_capacity_ = 0;  // capacity() when the owner heard of the last SETTINGS
  bool settings_due_ = false, peer_settings_told_ = false;
  Error write_error_;  // nothing more can be sent; reported once the read side ends
};

// ============================================================ nghttp2 glue
namespace {
H2ClientConn* C(void* ud) { return static_cast<H2ClientConn*>(ud); }

int cb_begin_headers(nghttp2_session*, const nghttp2_frame* f, void* ud) {
  if (f->hd.type != NGHTTP2_HEADERS) return 0;
  auto* c = C(ud);
  if (auto* s = c->find(f->hd.stream_id)) c->on_begin_headers(s);
  return 0;
}

int cb_header(nghttp2_session*, const nghttp2_frame* f, const uint8_t* name, size_t namelen, const uint8_t* value,
              size_t valuelen, uint8_t, void* ud) {
  if (f->hd.type != NGHTTP2_HEADERS) return 0;
  auto* c = C(ud);
  auto* s = c->find(f->hd.stream_id);
  if (!s) return 0;
  return c->on_header(s, {reinterpret_cast<const char*>(name), namelen},
                      {reinterpret_cast<const char*>(value), valuelen});
}

int cb_frame_recv(nghttp2_session*, const nghttp2_frame* f, void* ud) {
  auto* c = C(ud);
  switch (f->hd.type) {
    case NGHTTP2_HEADERS:
      if (auto* s = c->find(f->hd.stream_id)) c->on_headers_done(s, (f->hd.flags & NGHTTP2_FLAG_END_STREAM) != 0);
      break;
    case NGHTTP2_DATA:
      if (f->hd.flags & NGHTTP2_FLAG_END_STREAM)
        if (auto* s = c->find(f->hd.stream_id)) c->on_end_stream(s);
      break;
    case NGHTTP2_GOAWAY: c->on_goaway(f->goaway.last_stream_id, f->goaway.error_code); break;
    case NGHTTP2_SETTINGS:
      if (!(f->hd.flags & NGHTTP2_FLAG_ACK)) c->on_settings();
      break;
    default: break;
  }
  return 0;
}

int cb_data_chunk(nghttp2_session*, uint8_t, int32_t id, const uint8_t* data, size_t len, void* ud) {
  C(ud)->on_data(id, data, len);
  return 0;
}

int cb_stream_close(nghttp2_session*, int32_t id, uint32_t code, void* ud) {
  C(ud)->on_stream_close(id, code);
  return 0;
}

int cb_frame_send(nghttp2_session*, const nghttp2_frame* f, void* ud) {
  C(ud)->on_frame_send(f);
  return 0;
}

int cb_send_data(nghttp2_session*, nghttp2_frame* f, const uint8_t* framehd, size_t length, nghttp2_data_source*,
                 void* ud) {
  auto* c = C(ud);
  auto* s = c->find(f->hd.stream_id);
  if (!s || s->out.bytes < length) return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
  c->batch_.append(framehd, 9);
  size_t padlen = f->data.padlen;
  if (padlen > 0) {
    uint8_t b = static_cast<uint8_t>(padlen - 1);
    c->batch_.append(&b, 1);
  }
  s->out.emit(length, c->batch_);
  s->batch = c->body_batch_ = c->batch_no_;
  if (padlen > 1) {
    static const uint8_t zeros[256] = {};
    c->batch_.append(zeros, padlen - 1);
  }
  // nghttp2 asks for the next frame without returning to flush(): one write
  // would hold as much as the windows allow.
  return c->batch_.bytes() >= kBatchCap ? NGHTTP2_ERR_PAUSE : 0;
}

nghttp2_ssize cb_read(nghttp2_session*, int32_t id, uint8_t*, size_t length, uint32_t* flags, nghttp2_data_source*,
                      void* ud) {
  auto* s = C(ud)->find(id);
  if (!s) return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
  size_t n = std::min(length, s->out.bytes);
  if (n > 0) *flags |= NGHTTP2_DATA_FLAG_NO_COPY;
  if (!n && !s->out_eof) return NGHTTP2_ERR_DEFERRED;
  if (s->out_eof && n == s->out.bytes) *flags |= NGHTTP2_DATA_FLAG_EOF;
  return static_cast<nghttp2_ssize>(n);
}

nghttp2_session_callbacks* client_callbacks() {
  static nghttp2_session_callbacks* cbs = [] {
    nghttp2_session_callbacks* c = nullptr;
    nghttp2_session_callbacks_new(&c);
    nghttp2_session_callbacks_set_on_begin_headers_callback(c, cb_begin_headers);
    nghttp2_session_callbacks_set_on_header_callback(c, cb_header);
    nghttp2_session_callbacks_set_on_frame_recv_callback(c, cb_frame_recv);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(c, cb_data_chunk);
    nghttp2_session_callbacks_set_on_stream_close_callback(c, cb_stream_close);
    nghttp2_session_callbacks_set_on_frame_send_callback(c, cb_frame_send);
    nghttp2_session_callbacks_set_send_data_callback(c, cb_send_data);
    return c;
  }();
  return cbs;
}
}  // namespace

// =============================================================== lifecycle
void H2ClientConn::start() {
  remote_addr_ = t_->remote_address();
  remote_port_ = t_->remote_port();
  nghttp2_option* opt = nullptr;
  nghttp2_option_new(&opt);
  nghttp2_option_set_no_auto_window_update(opt, 1);
  nghttp2_option_set_no_closed_streams(opt, 1);
  nghttp2_option_set_max_continuations(opt, 8);
  nghttp2_option_set_peer_max_concurrent_streams(opt, kDefaultCapacity);
  nghttp2_option_set_max_deflate_dynamic_table_size(opt, 4096);
  int rv = nghttp2_session_client_new2(&ng_, client_callbacks(), this, opt);
  nghttp2_option_del(opt);
  if (rv != 0) {
    ng_ = nullptr;
    close_now(Error::make(ErrorKind::internal, "nghttp2_session_client_new2 failed"));
    return;
  }
  nghttp2_settings_entry iv[] = {
      {NGHTTP2_SETTINGS_ENABLE_PUSH, 0},
      {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 100},
      {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE,
       std::min<uint32_t>(limits_.h2_initial_window_size, NGHTTP2_MAX_WINDOW_SIZE)},
      {NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE, limits_.h2_max_header_list_size},
  };
  nghttp2_submit_settings(ng_, NGHTTP2_FLAG_NONE, iv, sizeof(iv) / sizeof(iv[0]));
  if (limits_.h2_connection_window_size > NGHTTP2_INITIAL_CONNECTION_WINDOW_SIZE)
    nghttp2_session_set_local_window_size(
        ng_, NGHTTP2_FLAG_NONE, 0,
        static_cast<int32_t>(std::min<uint32_t>(limits_.h2_connection_window_size, NGHTTP2_MAX_WINDOW_SIZE)));
  std::weak_ptr<H2ClientConn> weak = self();
  t_->set_write_progress([weak] {
    if (auto c = weak.lock(); c && !c->closed_) c->step([&] { c->on_write_progress(); });
  });
  if (t_->ssl())
    t_->set_on_lost([weak] {
      if (auto c = weak.lock()) c->close_now(no_memory_error());
    });
  flush();
  do_read();
}

// Whether a request waits for the server to take what is being written: with a
// part of its body in it, or for its turn, perhaps with all of it. If there is no body in it and the
// connection's window is closed, they don't wait for their turn, but for that
// window.
bool H2ClientConn::behind_write(const CStream& s) const {
  if (!writing_ || !s.pr || !s.unsent()) return false;
  // Without a stream not even its head is out. The pool keeps to the stream
  // limit, so that waits for our writes, or for a limit lowered since.
  if (!nghttp2_session_find_stream(ng_, s.id) || s.batch == batch_no_) return true;
  return (body_batch_ == batch_no_ || nghttp2_session_get_remote_window_size(ng_) > 0) &&
         nghttp2_session_get_stream_remote_window_size(ng_, s.id) > 0;
}

// The server takes what is being written: no body in it is stuck, and none
// that only waits for its turn.
void H2ClientConn::on_write_progress() {
  moved_at_ = Clock::now();
  for (auto& [id, s] : streams_) {
    if (s->pr && !s->pr->done() && behind_write(*s)) s->pr->arm_deadline();
  }
}

// Before each write, and for what comes to wait for the one in flight.
void H2ClientConn::watch_taken() {
  if (const double timeout = awaited(t_->written()); timeout > 0) watch(timeout);
}

void H2ClientConn::watch(double timeout) {
  if (!taken_)
    taken_ = std::make_unique<TakenWatch>(
        *t_,
        [this](uint64_t before) {
          auto keep = self();
          step([&] { on_taken(before); });
        },
        [this](uint64_t taken) { return awaited(taken); });
  // Nobody has waited so far: a quiet connection isn't a stalled one.
  if (!taken_->on()) moved_at_ = Clock::now();
  taken_->start(timeout);
}

// The server took more of what is in the socket, which may have no room for
// more yet. That counts for what is being written, and for each body with a
// part that was still in there. For a head only if it had to wait behind other
// data: else the time for the answer began when it was sent.
void H2ClientConn::on_taken(uint64_t before) {
  if (closed_) return;
  on_write_progress();
  for (auto& [id, s] : streams_) {
    if (!s->pr || s->pr->done() || s->sent_to <= before) continue;
    if (s->sent_to > taken_->seen()) s->head_waited = true;
    if (s->body_out || s->head_waited) s->pr->arm_deadline();
  }
}

// The shortest timeout of the requests that wait for the server to take what
// is being written, or a part of theirs that is still in the socket.
double H2ClientConn::awaited(uint64_t taken) const {
  double shortest = 0;
  for (const auto& o : owed_)
    if (o.to > taken && (!(shortest > 0) || o.timeout < shortest)) shortest = o.timeout;
  for (auto& [id, s] : streams_) {
    if (!s->pr || s->pr->done() || !(behind_write(*s) || s->sent_to > taken)) continue;
    const double timeout = s->pr->stall_timeout();
    if (timeout > 0 && (!(shortest > 0) || timeout < shortest)) shortest = timeout;
  }
  return shortest;
}

// Whether the server has taken nothing for `timeout` seconds, although the
// request waits for that. (Not if it only waits for its own window, or for an
// answer: that says nothing about the connection.) After a failed write the
// connection takes no more requests anyway, and what the server sent can still
// be read.
bool H2ClientConn::stuck(const CStream& s, double timeout) const {
  // (The request's own time began a moment before its write.)
  return !stalled_ && !write_error_ && timeout > 0 && Clock::now() - moved_at_ >= timer_duration(timeout) - kSlack &&
         (behind_write(s) || (taken_ && s.sent_to > taken_->seen()));
}

// The caller gives up the request of `s`, which is still there. Whether the
// server has stopped to take anything may only show later.
void H2ClientConn::left(const CStream& s) {
  if (closed_ || stalled_ || write_error_ || !s.pr) return;
  const double timeout = s.pr->stall_timeout();
  const uint64_t to = behind_write(s) ? batch_start_ + batch_.bytes() : s.sent_to;
  if (!(timeout > 0) || to <= t_->taken()) return;
  if (std::any_of(owed_.begin(), owed_.end(), [&](const Owed& o) { return o.to >= to && o.timeout <= timeout; }))
    return;
  std::erase_if(owed_, [&](const Owed& o) { return o.to <= to && o.timeout >= timeout; });
  owed_.push_back({to, timeout});
  watch(timeout);
  if (!owed_deadline_) {
    owed_deadline_ = std::make_unique<Deadline>(t_->io());
    owed_deadline_->on_expire([this] {  // a member: it doesn't outlive this
      auto keep = self();
      step([&] { on_owed(); });
    });
  }
  arm_owed();
}

double H2ClientConn::owed_timeout() const {
  return std::min_element(owed_.begin(), owed_.end(), [](auto& a, auto& b) { return a.timeout < b.timeout; })->timeout;
}

// A moment before the requests whose time began with the same look at the
// socket: those that wait for their turn can still go to another connection.
void H2ClientConn::arm_owed() {
  const std::chrono::duration<double> passed = Clock::now() - moved_at_ + kSlack;
  owed_deadline_->expire_after(std::max(owed_timeout() - passed.count(), 0.001));
}

void H2ClientConn::on_owed() {
  if (closed_ || stalled_ || write_error_) return;
  auto keep = self();
  taken_->look();
  std::erase_if(owed_, [&](const Owed& o) { return o.to <= taken_->seen(); });
  if (owed_.empty()) return;
  if (Clock::now() - moved_at_ < timer_duration(owed_timeout()) - kSlack) return arm_owed();
  stalled_ = true;
  on_stalled();
}

// The connection takes no new requests. Those of which nothing went out go to
// another one if they can. The others stay: their own timeouts may be longer.
void H2ClientConn::on_stalled() {
  auto keep = self();
  if (auto o = owner.lock()) {
    for (auto& [id, s] : streams_) {
      if (!s->pr || s->pr->done() || s->pr->sent_any || !o->retry(s->pr)) continue;
      s->pr = nullptr;
      nghttp2_submit_rst_stream(ng_, NGHTTP2_FLAG_NONE, id, NGHTTP2_CANCEL);
    }
  }
  maybe_finish();
  notify_changed(false);  // unless it has closed: the pool knows that
}

void H2ClientConn::do_read() {
  if (reading_ || closed_) return;
  reading_ = true;
  auto keep = self();
  t_->read_some(asio::buffer(rbuf_.get(), kReadBuf),
                [this, keep](const asio::error_code& ec, size_t n) { step([&] { on_read(ec, n); }); });
}

void H2ClientConn::on_read(const asio::error_code& ec, size_t n) {
  reading_ = false;
  if (closed_) return;
  if (ec) {
    throw_if_no_memory(ec);
    close_now(write_error_ ? write_error_
                           : Error::make(ErrorKind::closed, "connection closed by peer: " + ec.message()));
    return;
  }
  in_ng_ = true;
  nghttp2_ssize rv = nghttp2_session_mem_recv2(ng_, rbuf_.get(), n);
  in_ng_ = false;
  if (rv < 0) {
    run_pending();
    close_now(Error::make(ErrorKind::protocol, "http2: " + h2::error_string(static_cast<int>(rv))));
    return;
  }
  run_pending();
  flush();
  maybe_finish();
  if (!closed_) do_read();
}

void H2ClientConn::flush() {
  if (closed_ || !ng_ || writing_ || in_ng_ || write_error_) return;
  in_ng_ = true;
  for (;;) {
    if (batch_.bytes() >= kBatchCap) break;
    const uint8_t* p = nullptr;
    nghttp2_ssize n = nghttp2_session_mem_send2(ng_, &p);
    if (n < 0) {
      in_ng_ = false;
      close_now(Error::make(ErrorKind::protocol, "http2: " + h2::error_string(static_cast<int>(n))));
      return;
    }
    if (n == 0) break;
    batch_.append(p, static_cast<size_t>(n));
  }
  in_ng_ = false;
  if (!batch_.empty()) {
    writing_ = true;
    watch_taken();
    auto keep = self();
    t_->write(batch_.buffers(), [this, keep](const asio::error_code& ec, size_t) { step([&] { on_written(ec); }); });
  }
  run_pending();
}

void H2ClientConn::on_written(const asio::error_code& ec) {
  writing_ = false;
  throw_if_no_memory(ec);
  ++batch_no_;
  batch_start_ = t_->written();
  auto dones = batch_.take_dones();
  batch_.clear();
  for (auto& d : dones) d(ec ? Error::make(ErrorKind::closed, ec.message()) : Error{});
  if (closed_) return;
  if (ec) {
    // The server may have answered and closed: what it sent can still be read.
    write_error_ = Error::make(ErrorKind::closed, "write failed: " + ec.message());
    t_->stop_sending();
    for (auto& [id, s] : streams_)
      if (s->pr)
        defer(
            [pr = s->pr] {
              if (!pr->done()) pr->upload_dropped();
            },
            s->pr);
    defer([this] { notify_changed(false); });
    run_pending();
    maybe_finish();
    return;
  }
  run_pending();
  flush();
  maybe_finish();
}

void H2ClientConn::run_pending() {
  if (running_pending_) return;
  running_pending_ = true;
  bool lost = false;
  while (!pending_.empty()) {
    auto work = std::move(pending_);
    pending_.clear();
    for (auto& w : work) {
      try {
        w.fn();
      } catch (const std::bad_alloc&) {
        lost = true;
        if (w.pr) w.pr->fail(no_memory_error());
      }
    }
  }
  running_pending_ = false;
  if (lost) close_now(no_memory_error());
}

void H2ClientConn::maybe_finish() {
  if (closed_ || in_ng_ || !ng_) return;
  if (stalled_ &&
      std::none_of(streams_.begin(), streams_.end(), [](auto& e) { return e.second->pr && !e.second->pr->done(); })) {
    // Not even the resets of what it had may ever go out.
    close_now(Error::make(ErrorKind::closed, "the server takes no more data"));
    return;
  }
  if (writing_) return;
  if ((goaway_ || terminating_ || write_error_) && streams_.empty()) {
    close_now(write_error_ ? write_error_ : Error::make(ErrorKind::closed, "connection closed (GOAWAY)"));
    return;
  }
  if (!nghttp2_session_want_read(ng_) && !nghttp2_session_want_write(ng_))
    close_now(Error::make(ErrorKind::closed, "connection closed"));
}

void H2ClientConn::close_now(Error why) {
  if (closed_) return;
  auto keep = self();
  closed_ = true;
  in_ng_ = false;  // out of memory in there, perhaps: it isn't called again
  auto ss = std::move(streams_);
  streams_.clear();
  for (auto& [id, s] : ss) {
    if (!s->pr) continue;
    auto pr = s->pr;
    try {
      // Never sent (no HEADERS frame went out): another connection may take it.
      defer(
          [this, pr, e = why]() mutable {
            if (pr->sent_any)
              pr->fail(std::move(e));
            else
              retry_or_fail(pr, std::move(e), true);
          },
          pr);
    } catch (const std::bad_alloc&) {
      pr->fail(no_memory_error());
    }
  }
  t_->close();
  run_pending();
  notify_closed();
}

void H2ClientConn::notify_closed() {
  if (closed_notified_) return;
  closed_notified_ = true;
  auto keep = self();
  const auto tell_owner = [keep] {
    if (auto o = keep->owner.lock()) o->conn_closed(keep.get());
  };
  // Asynchronous, as this may be called from anywhere.
  try {
    asio::post(t_->io().context(), tell_owner);
  } catch (const std::bad_alloc&) {
    tell_owner();  // the pool can take that, too
  }
}

void H2ClientConn::notify_available() {
  if (closed_) return;
  if (!usable()) return notify_changed(false);
  if (auto o = owner.lock()) o->conn_available(this);
}

void H2ClientConn::notify_changed(bool fewer) {
  if (closed_) return;
  if (auto o = owner.lock()) o->conn_changed(this, fewer);
}

void H2ClientConn::close() {
  if (!t_->io().in_thread()) {  // nghttp2 is driven only from the I/O thread
    auto self = shared_from_this();
    t_->io().submit([self] { self->close(); });
    return;
  }
  if (closed_) return;
  if (ng_ && !terminating_) {
    terminating_ = true;
    try {
      nghttp2_session_terminate_session(ng_, NGHTTP2_NO_ERROR);
      flush();
    } catch (const std::bad_alloc&) {
      // Without a GOAWAY.
    }
  }
  close_now(Error::make(ErrorKind::cancelled, "connection closed locally"));
}

void H2ClientConn::reset_stream(int32_t id, uint32_t code) {
  if (closed_ || !ng_) return;
  nghttp2_submit_rst_stream(ng_, NGHTTP2_FLAG_NONE, id, code);
  flush();
}

// ================================================================= submit
void H2ClientConn::submit(std::shared_ptr<PendingRequest> pr) {
  if (!t_->io().in_thread()) {
    auto self = shared_from_this();
    t_->io().submit([self, pr = std::move(pr)]() mutable { self->submit(std::move(pr)); });
    return;
  }
  if (!usable()) {
    retry_or_fail(pr, Error::make(ErrorKind::closed, "HTTP/2 connection is closing"), true);
    return;
  }
  const ClientRequest& r = pr->req;
  h2::NvList nv;
  nv.add(":method", r.method);
  nv.add(":scheme",
         r.origin.scheme.empty() ? (origin.secure() ? "https" : "http") : (r.origin.secure() ? "https" : "http"));
  nv.add(":authority", r.origin.host.empty() ? origin.authority() : r.origin.authority());
  nv.add(":path", r.target.empty() ? "/" : r.target);
  bool has_cl = false;
  for (auto& [k, v] : r.headers) {
    std::string name = k;
    if (!h2::normalize_field(name, v)) {
      pr->fail(Error::make(ErrorKind::invalid, "invalid request header: " + printable(k, 64)));
      return;
    }
    if (h2::is_connection_specific(name) || name == "host") {
      if (name == "te" && iequals(v, "trailers")) nv.add("te", "trailers");
      continue;
    }
    if (name == "content-length") {
      if (!r.has_body) continue;
      has_cl = true;
    }
    nv.add(std::move(name), v);
  }
  if (r.has_body && !r.upload && !has_cl) nv.add("content-length", std::to_string(r.body.size));

  auto s = std::make_unique<CStream>();
  s->pr = pr;
  nghttp2_data_provider2 prd{};
  prd.read_callback = cb_read;
  s->out_eof = !r.upload;
  bool with_body = r.upload || (r.has_body && r.body.size > 0);
  const bool whole = with_body && !r.upload;
  int32_t id = nghttp2_submit_request2(ng_, nullptr, nv.data(), nv.size(), with_body ? &prd : nullptr, nullptr);
  if (id < 0) {
    retry_or_fail(pr, Error::make(ErrorKind::closed, "http2 submit failed: " + h2::error_string(id)), true);
    return;
  }
  s->id = id;
  CStream* stream = s.get();
  try {
    streams_.emplace(id, std::move(s));
  } catch (const std::bad_alloc&) {
    nghttp2_submit_rst_stream(ng_, NGHTTP2_FLAG_NONE, id, NGHTTP2_CANCEL);
    throw;
  }
  idle_since = Clock::now();
  step([&] {
    std::weak_ptr<H2ClientConn> weak = self();
    if (whole) {
      pr->request_starts();
      // The end of the body was written: the server speaks next.
      stream->out.push(r.body, [weak, id](Error) {
        auto c = weak.lock();
        auto* st = c && !c->closed_ ? c->find(id) : nullptr;
        if (!st || !st->pr || st->pr->done()) return;
        st->pr->request_sent();
        st->pr->arm_deadline();
      });
    }
    pr->deadline.on_expire([weak, id] {
      if (auto c = weak.lock()) c->step([&] { c->on_timeout(id); });
    });
    pr->arm_deadline();
    pr->set_abort([weak, id] {
      if (auto c = weak.lock()) c->step([&] { c->cancel_stream(id); });
    });
    if (r.upload) pull_upload(id);
    // It waits for the write in flight. (The others are watched already.)
    if (const double timeout = pr->stall_timeout(); writing_ && !pr->done() && timeout > 0) watch(timeout);
    flush();
  });
}

void H2ClientConn::pull_upload(int32_t id) {
  auto* stream = find(id);
  if (!stream || !stream->pr || stream->pr->done()) return;
  std::weak_ptr<H2ClientConn> weak = self();
  stream->pr->await_producer();
  stream->pr->req.upload->pull(stream->pr->io, [weak, id](Payload chunk) {
    auto c = weak.lock();
    if (!c || c->closed_ || c->write_error_) return;
    c->step([&] {
      auto* s = c->find(id);
      if (!s || !s->pr || s->pr->done()) return;
      s->out_eof = chunk.empty();
      if (s->out_eof) {
        s->end_due = true;
        s->pr->producer_done();
        s->pr->arm_deadline();
        s->pr->upload_complete();
      } else {
        s->pr->await_write();
      }
      if (!s->out_eof) {
        s->out.push(std::move(chunk), [weak, id](Error err) {
          if (auto conn = weak.lock(); conn && !err) conn->pull_upload(id);
        });
      }
      nghttp2_session_resume_data(c->ng_, id);
      if (c->writing_) c->watch_taken();
      c->flush();
    });
  });
}

void H2ClientConn::cancel_stream(int32_t id) {
  auto* s = find(id);
  if (!s || !s->pr) return;
  left(*s);
  s->pr = nullptr;  // the caller fails the request
  reset_stream(id, NGHTTP2_CANCEL);
  if (stalled_) maybe_finish();
}

void H2ClientConn::on_timeout(int32_t id) {
  auto* s = find(id);
  if (!s || !s->pr || s->pr->done()) return;
  auto pr = s->pr;
  if (taken_) {
    taken_->look();
    if (pr->deadline.is_set()) return;  // the server took something for it since the last look
  }
  // Something it took would have moved the deadline. The request may wait behind
  // a write for less than its timeout: its window opened only now.
  const bool stalled = stuck(*s, pr->stall_timeout());
  if (!stalled) left(*s);
  if (stalled) stalled_ = true;  // before the stream ends: a request that waits for its place must not get it
  s->pr = nullptr;
  pr->fail(pr->timeout_error());
  reset_stream(id, NGHTTP2_CANCEL);
  if (stalled)
    on_stalled();
  else if (stalled_)
    maybe_finish();
}

// =========================================================== stream events
void H2ClientConn::on_frame_send(const nghttp2_frame* f) {
  if (f->hd.type != NGHTTP2_HEADERS && f->hd.type != NGHTTP2_DATA) return;
  auto* s = find(f->hd.stream_id);
  if (!s || !s->pr) return;
  s->sent_to = batch_start_ + batch_.bytes();
  if (f->hd.type == NGHTTP2_HEADERS) s->pr->sent_any = true;
  if (f->hd.type != NGHTTP2_DATA || s->pr->done()) return;
  s->body_out = true;
  if (f->hd.flags & NGHTTP2_FLAG_END_STREAM) s->end_due = false;
  s->pr->arm_deadline();  // the server opened the window for it
}

void H2ClientConn::on_begin_headers(CStream* s) {
  s->status = 0;
  s->headers.clear();
  s->hdr_bytes = 0;
  s->hdr_count = 0;
  if (s->pr && !s->pr->done()) s->pr->server_spoke();
}

int H2ClientConn::on_header(CStream* s, std::string_view name, std::string_view value) {
  if (s->final_seen) return 0;  // trailers: ignored
  s->hdr_bytes += name.size() + value.size();
  if (s->hdr_bytes > limits_.max_header_size * 4 + 65536) return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
  if (s->too_large) return 0;
  if (name == ":status") {
    int st = 0;
    auto r = std::from_chars(value.data(), value.data() + value.size(), st);
    if (r.ec == std::errc()) s->status = st;
    return 0;
  }
  if (!name.empty() && name[0] == ':') return 0;
  if (s->hdr_bytes > limits_.max_header_size || ++s->hdr_count > limits_.max_headers) {
    s->too_large = true;
    return 0;
  }
  s->headers.emplace_back(std::string(name), std::string(value));
  return 0;
}

void H2ClientConn::on_headers_done(CStream* s, bool end_stream) {
  auto pr = s->pr;
  if (!pr) return;
  int32_t id = s->id;
  if (s->final_seen) {  // trailers
    if (end_stream) on_end_stream(s);
    return;
  }
  if (s->too_large) {
    defer(
        [this, pr, id] {
          reset_stream(id, NGHTTP2_CANCEL);
          pr->fail(Error::make(ErrorKind::too_large, "response header too large"));
        },
        pr);
    s->pr = nullptr;
    return;
  }
  if (s->status >= 100 && s->status < 200) {  // interim response: skip
    s->headers.clear();
    return;
  }
  s->final_seen = true;
  Headers hs = std::move(s->headers);
  s->headers.clear();
  int status = s->status;
  defer(
      [this, pr, id, status, hs = std::move(hs)]() mutable {
        if (pr->done()) return;
        if (auto o = owner.lock()) {
          for (auto& [k, v] : hs)
            if (k == "alt-svc") o->alt_svc(origin, v);
        }
        if (!pr->deliver_head(status, std::move(hs), "2", tls_, remote_addr_, remote_port_)) {
          reset_stream(id, NGHTTP2_CANCEL);
          return;
        }
        if (pr->req.stream) {
          std::weak_ptr<H2ClientConn> weak = self();
          pr->set_on_drain([weak, id] {
            if (auto c = weak.lock()) c->step([&] { c->release(id); });
          });
          pr->set_on_cancel([weak, id] {
            auto c = weak.lock();
            if (!c) return;
            c->step([&] {
              // The reset may never go out, and then nothing else ends the request.
              auto* st = c->find(id);
              if (st) c->left(*st);
              if (auto request = st ? std::exchange(st->pr, nullptr) : nullptr)
                request->fail(Error::make(ErrorKind::cancelled, "response stream closed"));
              c->reset_stream(id, NGHTTP2_CANCEL);
              if (c->stalled_) c->maybe_finish();
            });
          });
        }
      },
      pr);
  if (end_stream) on_end_stream(s);
}

void H2ClientConn::on_data(int32_t id, const uint8_t* data, size_t len) {
  auto* s = find(id);
  if (!s || !s->pr) {
    nghttp2_session_consume(ng_, id, len);
    return;
  }
  // The connection's window is shared: a stream whose caller is slow holds
  // back only its own, or a few of them would stop every other request.
  nghttp2_session_consume_connection(ng_, len);
  s->held += len;
  auto pr = s->pr;
  defer(
      [this, pr, id, buf = std::string(reinterpret_cast<const char*>(data), len)] {
        if (pr->done()) {
          release(id);
          return;
        }
        pr->server_spoke();
        if (!pr->deliver_data(buf.data(), buf.size())) {
          reset_stream(id, NGHTTP2_CANCEL);
          release(id);
          return;
        }
        if (pr->wants_more()) {
          release(id);
          return;
        }
        if (auto* st = find(id); st && st->pr) {
          pr->hold_back();  // until release()
          pr->arm_deadline();
        }
      },
      pr);
}

void H2ClientConn::release(int32_t id) {
  if (closed_ || !ng_) return;
  auto* s = find(id);
  if (!s) return;
  // Not only with bytes held: those may have been returned before the pause.
  if (s->pr && !s->pr->done() && s->pr->release()) s->pr->arm_deadline();
  if (s->held == 0) return;
  nghttp2_session_consume_stream(ng_, id, s->held);
  s->held = 0;
  flush();
}

void H2ClientConn::on_end_stream(CStream* s) {
  auto pr = s->pr;
  if (!pr) return;
  defer(
      [this, pr, id = s->id] {
        if (!pr->done()) pr->deliver_end({});
        // An early response stops the producer. End the deferred send side too.
        if (auto* stream = find(id); stream && !stream->out_eof) reset_stream(id, NGHTTP2_CANCEL);
      },
      pr);
}

void H2ClientConn::on_stream_close(int32_t id, uint32_t code) {
  auto it = streams_.find(id);
  if (it == streams_.end()) return;
  if (auto pr = it->second->pr) {
    defer(
        [this, pr, code] {
          if (pr->done()) return;
          if (code == NGHTTP2_REFUSED_STREAM) {
            // RFC 9113 8.7: not processed, safe to retry (any method).
            retry_or_fail(pr, Error::make(ErrorKind::closed, "stream refused by server"), true);
          } else if (code != NGHTTP2_NO_ERROR) {
            pr->fail(Error::make(ErrorKind::protocol,
                                 std::string("stream reset by server: ") + nghttp2_http2_strerror(code)));
          } else {
            pr->fail(Error::make(ErrorKind::closed, "stream closed before response completed"));
          }
        },
        pr);
  }
  streams_.erase(it);
  if (streams_.empty()) idle_since = Clock::now();
  defer([this] { notify_available(); });
}

void H2ClientConn::on_goaway(int32_t last_id, uint32_t code) {
  const bool first = !std::exchange(goaway_, true);
  for (auto& [id, s] : streams_) {
    if (id <= last_id || !s->pr) continue;
    auto pr = s->pr;
    defer(
        [this, pr] {
          // The server guarantees it was not processed.
          retry_or_fail(pr, Error::make(ErrorKind::closed, "GOAWAY received before the request was processed"), true);
        },
        pr);
    s->pr = nullptr;
  }
  (void)code;
  if (first) defer([this] { notify_changed(false); });
}

void H2ClientConn::on_settings() {
  peer_settings_ = true;
  if (std::exchange(settings_due_, true)) return;
  // Once for all that were read together.
  defer([this] {
    settings_due_ = false;
    const size_t before = std::exchange(told_capacity_, capacity());
    if (auto o = owner.lock()) o->conn_limit(this, told_capacity_);
    if (!std::exchange(peer_settings_told_, true))
      notify_available();
    else if (told_capacity_ != before)
      notify_changed(told_capacity_ < before);
  });
}

// ================================================================ factory
std::shared_ptr<ClientConn> make_h2_client_conn(std::shared_ptr<Transport> t, std::shared_ptr<const TlsInfo> tls,
                                                const Origin& origin, const ClientConnLimits& limits,
                                                std::weak_ptr<ConnOwner> owner) {
  auto c = std::make_shared<H2ClientConn>(std::move(t), std::move(tls), limits);
  c->origin = origin;
  c->owner = std::move(owner);
  c->start();
  return c;
}

}  // namespace wh
