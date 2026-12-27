#include "net/memory_transport.hpp"

#include <asio/ssl/error.hpp>

#include "base/unwind.hpp"

#include <algorithm>
#include <climits>
#include <cstring>
#include <new>

namespace wh {

namespace {
constexpr size_t kTlsRecord = 16384;
// What a record is longer than its content, at most, with the ciphers in use
// (a head, a tag or an IV, a MAC and its padding). Only to choose when to
// hand over: flush_tls() keeps to kOutputChunk whatever a record weighs.
constexpr size_t kTlsRecordOverhead = 256;
}

MemoryTransport::Backlog::Block* MemoryTransport::Backlog::get(size_t room) noexcept {
  void* p = nullptr;
  if (wipe_) {
    p = OPENSSL_malloc(sizeof(Block) + room);
  } else {
    try {
      p = ::operator new(sizeof(Block) + room);
    } catch (const std::bad_alloc&) {
    }
  }
  if (!p) return nullptr;
  return new (p) Block{nullptr, static_cast<char*>(p) + sizeof(Block), room, 0, 0};
}

void MemoryTransport::Backlog::put(Block* b) noexcept {
  if (b == &first_) {
    if (wipe_) OPENSSL_cleanse(first_bytes_, b->end);
    return;
  }
  if (wipe_)
    OPENSSL_free(b);  // wipes it
  else
    ::operator delete(b);
}

bool MemoryTransport::Backlog::append(std::string_view data) noexcept {
  if (!tail_ && !data.empty()) {
    first_ = Block{nullptr, first_bytes_, kInline, 0, 0};
    head_ = tail_ = &first_;
  }
  const size_t fits = tail_ ? std::min(data.size(), tail_->room - tail_->end) : 0;
  // The blocks for the rest first: with all of them there, nothing can fail. Small input gets a
  // small block, and each one twice the room of the one before, up to kBlock.
  Block* first = nullptr;
  Block* last = nullptr;
  size_t room = tail_ ? tail_->room : 0;
  for (size_t left = data.size() - fits; left;) {
    room = std::min(kBlock - sizeof(Block), std::max({left, 2 * room, size_t{256}}));
    Block* b = get(room);
    if (!b) {
      while (first) put(std::exchange(first, first->next));
      return false;
    }
    (last ? last->next : first) = b;
    last = b;
    left -= std::min(left, room);
  }
  if (fits) {
    std::memcpy(tail_->bytes + tail_->end, data.data(), fits);
    tail_->end += fits;
  }
  size_t done = fits;
  for (Block* b = first; b; b = b->next) {
    b->end = std::min(data.size() - done, b->room);
    std::memcpy(b->bytes, data.data() + done, b->end);
    done += b->end;
  }
  if (first) {
    (tail_ ? tail_->next : head_) = first;
    tail_ = last;
  }
  size_ += data.size();
  return true;
}

std::string_view MemoryTransport::Backlog::front() const noexcept {
  return head_ ? std::string_view(head_->bytes + head_->begin, head_->end - head_->begin) : std::string_view();
}

void MemoryTransport::Backlog::consume(size_t n) noexcept {
  head_->begin += n;
  size_ -= n;
  if (head_->begin < head_->end) return;
  if (head_ == tail_) {  // the last one is kept, for the next input
    if (wipe_) OPENSSL_cleanse(head_->bytes, head_->end);
    head_->begin = head_->end = 0;
    return;
  }
  put(std::exchange(head_, head_->next));
}

void MemoryTransport::Backlog::clear() noexcept {
  while (head_) put(std::exchange(head_, head_->next));
  tail_ = nullptr;
  size_ = 0;
}

MemoryTransport::MemoryTransport(IoThread& io, const tcp::endpoint& peer, std::shared_ptr<TlsContext> tls,
                                 std::unique_ptr<Peer> app)
    : Transport(io, peer), app_(std::move(app)), none_(io.context()), tls_(std::move(tls)), rx_(tls_ != nullptr) {
  memory_ = true;
  app_->attached(*this);
  if (!tls_) return;
  ssl_ = SSL_new(tls_->native());
  rbio_ = BIO_new(BIO_s_mem());
  wbio_ = BIO_new(BIO_s_mem());
  if (!ssl_ || !rbio_ || !wbio_) {
    if (ssl_) SSL_free(ssl_);
    if (rbio_) BIO_free(rbio_);
    if (wbio_) BIO_free(wbio_);
    throw std::bad_alloc();
  }
  BIO_set_mem_eof_return(rbio_, -1);  // empty is "not yet", never the end
  BIO_set_mem_eof_return(wbio_, -1);
  SSL_set_bio(ssl_, rbio_, wbio_);
  SSL_set_mode(ssl_, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
  SSL_set_mode(ssl_, SSL_MODE_RELEASE_BUFFERS);
}

MemoryTransport::~MemoryTransport() {
  parked_.release();
  if (ssl_) SSL_free(ssl_);
}

bool MemoryTransport::watch_loop() {
  parked_ = io_.park([weak = weak_from_this()] {
    if (auto t = std::static_pointer_cast<MemoryTransport>(weak.lock())) t->abandon();
  });
  if (!parked_) abandoned_ = told_ = true, open_ = false;
  return static_cast<bool>(parked_);
}

void MemoryTransport::abandon() {
  // Moved out first: destroying one may destroy the connection, and this with it.
  auto keep = shared_from_this();
  abandoned_ = true;
  open_ = false;
  auto r = std::exchange(rcb_, nullptr);
  auto w = std::exchange(wcb_, nullptr);
  auto h = std::exchange(hcb_, nullptr);
  wbufs_.clear();
  if (!std::exchange(told_, true)) app_->abandoned();
}

namespace {

// A completion on its way through the loop.
struct Completion {
  std::shared_ptr<ByteStream> keep;
  IoCallback cb;
  asio::error_code ec;
  size_t n;
  void operator()() { cb(ec, n); }
};

}  // namespace

void MemoryTransport::later(IoCallback& cb, asio::error_code ec, size_t n) {
  if (!cb || abandoned_) {  // a stopped loop keeps no callback: it would never let go of it
    cb = nullptr;
    return;
  }
  // The callback may own the connection, and a connection whose callback went without a call
  // waits for good: whatever has no memory here gives it back.
  Completion c{shared_from_this(), std::move(cb), ec, n};
  cb = nullptr;
  std::function<void()> fn;
  try {
    fn = std::move(c);  // allocates before it moves
    io_.submit_kept(fn);
  }
  WH_RETHROW_FORCED_UNWIND
  catch (...) {
    Completion* held = fn ? fn.target<Completion>() : &c;
    cb = std::move(held->cb);
    held->cb = nullptr;
    throw;
  }
}

bool MemoryTransport::later_or_keep(IoCallback& cb, asio::error_code ec, size_t n) {
  try {
    later(cb, ec, n);
    return true;
  }
  WH_RETHROW_FORCED_UNWIND
  catch (...) {
    return false;
  }
}

void MemoryTransport::give_up() {
  reset_ = true;
  // Not from inside output(): what waits cannot be called there, and must not be dropped. emit()
  // ends it once output() has returned.
  if (in_output_) {
    unsettled_ = true;
    return;
  }
  end(false, true);
}

size_t MemoryTransport::buffered() const {
  return rx_.size() + (rbio_ ? BIO_ctrl_pending(rbio_) : 0);
}

void MemoryTransport::emit(std::string_view data) {
  {
    struct Inside {
      explicit Inside(bool& f) : flag(f), outer(std::exchange(f, true)) {}
      ~Inside() { flag = outer; }  // also if output() is out of memory
      bool& flag;
      const bool outer;
    } inside(in_output_);
    app_->output(data);
  }
  // The peer lost the connection in there when nothing could be posted (give_up()): the end comes
  // here, whoever called. What waits is completed with operation_aborted, as by a close; nothing
  // is thrown to a caller that may be the application's, with no catch for the peer's sake.
  if (!in_output_ && std::exchange(unsettled_, false)) end(false, true);
}

// The application calls from inside output(): the connection, the TLS engine
// or a loop above is in the middle of something. Its turn comes after that.
bool MemoryTransport::put_off() {
  if (!in_output_) return false;
  if (put_off_) return true;
  io_.submit([this, keep = shared_from_this()] {
    put_off_ = false;
    if (abandoned_) return;
    try {
      resume_output();
      on_input();
    }
    WH_RETHROW_FORCED_UNWIND
    catch (...) {  // as in pause_output(): nobody here to tell, and nothing may wait for good
      give_up();
    }
  });
  put_off_ = true;  // not if there was no memory for the task: the next call asks again
  return true;
}

asio::error_code MemoryTransport::tls_error(int result) {
  const int err = SSL_get_error(ssl_, result);
  if (err == SSL_ERROR_ZERO_RETURN) return asio::error::eof;
  const unsigned long code = ERR_get_error();
  ERR_clear_error();
  if (code) return asio::error_code(static_cast<int>(code), asio::error::get_ssl_category());
  if (eof_) return asio::error::eof;
  return asio::error::connection_reset;
}

size_t MemoryTransport::take_input(asio::mutable_buffer buf, asio::error_code& ec) {
  if (reset_by_peer_) {  // also what the TLS engine had decrypted and not handed out
    ec = asio::error::connection_reset;
    return 0;
  }
  if (!ssl_) {
    size_t n = 0;
    while (n < buf.size() && !rx_.empty()) {
      const std::string_view part = rx_.front();
      const size_t take = std::min(part.size(), buf.size() - n);
      std::memcpy(static_cast<char*>(buf.data()) + n, part.data(), take);
      rx_.consume(take);
      n += take;
    }
    if (!n && eof_) ec = asio::error::eof;
    return n;
  }
  if (tls_eof_) {
    ec = asio::error::eof;
    return 0;
  }
  int r;
  for (;;) {
    ERR_clear_error();
    r = SSL_read(ssl_, buf.data(), static_cast<int>(std::min<size_t>(buf.size(), INT_MAX)));
    if (r > 0) break;
    // Asked before output(), whose user may use this thread's error queue.
    const int err = SSL_get_error(ssl_, r);
    if (err == SSL_ERROR_WANT_READ && tls_refill(ec)) continue;
    if (ec) break;  // no memory to go on with what waits
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
      if (eof_) ec = asio::error::eof;  // the peer went without close_notify
    } else {
      ec = tls_error(r);
      if (ec == asio::error::eof) tls_eof_ = true;
    }
    break;
  }
  // An alert, or what the engine did not keep for its next write. It never
  // grows with the input while the peer takes no output: the engine has one
  // answer to a KeyUpdate waiting at most, and an alert ends the connection.
  if (tls_pending()) flush_tls();
  return r > 0 ? static_cast<size_t>(r) : 0;
}

bool MemoryTransport::tls_refill(asio::error_code& ec) {
  if (!rbio_ || rx_.empty()) return false;
  // One block. The engine asks for more when it has taken all it was given: its buffer is empty,
  // so nothing in it is moved, and it does not grow beyond a block.
  const std::string_view part = rx_.front();
  if (BIO_write(rbio_, part.data(), static_cast<int>(part.size())) <= 0) {
    ec = asio::error::no_memory;
    return false;
  }
  rx_.consume(part.size());
  return true;
}

void MemoryTransport::input_taken() {
  if (in_paused_ && open_ && !lost_ && buffered() <= kInputLow) {
    in_paused_ = false;
    app_->input_wanted(true);
  }
}

void MemoryTransport::read_some(asio::mutable_buffer buf, IoCallback cb) {
  if (abandoned_) return;
  if (!open_) return later(cb, asio::error::operation_aborted, 0);
  if (rcb_) return later(cb, asio::error::already_started, 0);
  if (handshaking_) {  // not before the handshake is over
    rbuf_ = buf;
    rcb_ = std::move(cb);
    return;
  }
  asio::error_code ec;
  const size_t n = take_input(buf, ec);
  if (n || ec) {
    later(cb, ec, n);
    if (n) input_taken();
    return;
  }
  rbuf_ = buf;
  rcb_ = std::move(cb);
}

void MemoryTransport::on_input() {
  if (put_off()) return;
  if (handshaking_) {
    advance_handshake();
    if (handshaking_ || !open_) return;
  }
  if (write_wants_input_) {
    write_wants_input_ = false;
    drain_output();
  }
  if (!rcb_ || !open_) return;
  asio::error_code ec;
  const size_t n = take_input(rbuf_, ec);
  // The flush of a TLS alert in there may have called the peer, whose reset completes the read.
  if (!rcb_) return;
  if (!n && !ec) return;
  auto cb = std::move(rcb_);
  rcb_ = nullptr;
  if (n) input_taken();
  cb(ec, n);  // may close, or ask for the next read
}

void MemoryTransport::feed(std::string_view data) {
  if (!open_ || eof_ || data.empty()) return;
  auto keep = shared_from_this();
  if (ssl_) {
    // All of it or nothing, for want of memory; a call takes INT_MAX bytes at most.
    // Never a part of it: the stream would go on with a hole.
    if (data.size() > INT_MAX) return abort();
    // To the engine when it has read all it was given, which is the connection that keeps up.
    // Whatever comes while its buffer holds something waits in blocks: a write to a memory BIO
    // moves all the BIO holds (onto itself if nothing was read since; only some C libraries see
    // that there is nothing to do), and the BIO grows by copying all of it. With a backlog either
    // is a pause of this thread that grows with the backlog, for every feed.
    if (rx_.empty() && data.size() <= kTlsAhead && !BIO_ctrl_pending(rbio_)) {
      if (BIO_write(rbio_, data.data(), static_cast<int>(data.size())) <= 0) return abort();
    } else if (!rx_.append(data)) {
      return abort();
    }
  } else if (rcb_ && rx_.empty() && !in_output_) {
    // Straight to the read that waits; the rest, if any, is kept.
    const size_t n = std::min(data.size(), rbuf_.size());
    if (!rx_.append(data.substr(n))) throw std::bad_alloc();
    std::memcpy(rbuf_.data(), data.data(), n);
    auto cb = std::move(rcb_);
    rcb_ = nullptr;
    if (!in_paused_ && rx_.size() > kInputHigh) {
      in_paused_ = true;
      app_->input_wanted(false);
    }
    cb({}, n);
    return;
  } else if (!rx_.append(data)) {
    throw std::bad_alloc();
  }
  on_input();
  if (open_ && !lost_ && !in_paused_ && buffered() > kInputHigh) {
    in_paused_ = true;
    app_->input_wanted(false);
  }
}

void MemoryTransport::feed_eof() {
  if (!open_ || eof_) return;
  auto keep = shared_from_this();
  eof_ = true;
  on_input();
}

void MemoryTransport::lost() {
  if (lost_) return;
  auto keep = shared_from_this();
  lost_ = true;
  eof_ = true;
  told_ = true;
  if (!open_) return;
  if (wcb_) {
    if (!later_or_keep(wcb_, asio::error::connection_reset, 0)) return give_up();
    wbufs_.clear();
  }
  on_input();  // what was fed is still read; then the end
}

void MemoryTransport::peer_reset() {
  if (reset_by_peer_) return;
  auto keep = shared_from_this();
  reset_by_peer_ = lost_ = eof_ = told_ = true;
  // The memory first, and without a step that could fail. Every block goes, and so does the BIO:
  // BIO_reset() would keep what it has allocated. Nothing reads from the engine after
  // this (take_input()), and it writes nothing once the connection is lost. What it sent and the
  // peer has not taken is left to flush_tls(), which may be handing a part of it over right now.
  rx_.clear();
  if (ssl_) {
    SSL_set0_rbio(ssl_, nullptr);
    rbio_ = nullptr;
  }
  if (!open_) return;
  if (hcb_) {
    handshaking_ = false;
    io_.submit([keep, cb = std::exchange(hcb_, nullptr)] { cb(asio::error::connection_reset); });
  }
  // Without memory to post one, what waits is completed by the end instead, in this call if need be.
  if (!later_or_keep(rcb_, asio::error::connection_reset, 0) || !later_or_keep(wcb_, asio::error::connection_reset, 0))
    return give_up();
  wbufs_.clear();
}

void MemoryTransport::pause_output(bool paused) {
  if (out_paused_ == paused) return;
  out_paused_ = paused;
  if (!paused) {
    if (put_off()) return;
    auto keep = shared_from_this();
    try {
      resume_output();
    }
    WH_RETHROW_FORCED_UNWIND
    catch (...) {  // no memory to complete the write: nobody here to tell, and the write must not wait for good
      give_up();
    }
  }
}

// The peer takes output again: first what TLS made meanwhile, then the write in flight.
void MemoryTransport::resume_output() {
  if (ssl_ && open_ && tls_pending()) flush_tls();
  drain_output();
}

size_t MemoryTransport::tls_pending() const { return BIO_ctrl_pending(wbio_) - wsent_; }

// In parts of kOutputChunk at most, and none while the peer takes no output:
// the rest waits in the BIO, behind `wsent_`, for pause_output(false) or the
// close (`closing`), which hands everything over.
void MemoryTransport::flush_tls(bool closing) {
  while (!lost_ && (closing || !out_paused_)) {
    char* p = nullptr;  // asked again each time: the BIO does not change inside output(), but between the parts it may
    const long have = BIO_get_mem_data(wbio_, &p);
    const size_t left = have > 0 ? static_cast<size_t>(have) - wsent_ : 0;
    if (!left) break;
    const size_t n = std::min(left, kOutputChunk);
    const std::string_view part(p + wsent_, n);
    wsent_ += n;
    emit(part);  // may call pause_output() or lost()
  }
  if (lost_ || wsent_ == BIO_ctrl_pending(wbio_)) {
    (void)BIO_reset(wbio_);
    wsent_ = 0;
  }
}

void MemoryTransport::advance_handshake() {
  asio::error_code ec;
  bool more = false;
  for (;;) {
    ERR_clear_error();
    const int r = SSL_do_handshake(ssl_);
    if (r == 1) break;
    const int err = SSL_get_error(ssl_, r);  // before output(), as in take_input()
    if (err == SSL_ERROR_WANT_READ && tls_refill(ec)) continue;
    if (ec) break;
    more = err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE;
    if (!more) ec = tls_error(r);
    break;
  }
  const bool ended = eof_;  // as it was for SSL_do_handshake(): what comes inside output() has its own turn
  if (tls_pending()) flush_tls();
  if (more) {
    if (!ended) return;
    ec = asio::error::eof;
  }
  handshaking_ = false;
  handshaken_ = !ec;
  auto cb = std::move(hcb_);
  hcb_ = nullptr;
  if (cb) io_.submit([keep = shared_from_this(), cb = std::move(cb), ec] { cb(ec); });
}

void MemoryTransport::handshake(asio::ssl::stream_base::handshake_type type,
                                std::function<void(const asio::error_code&)> cb) {
  if (abandoned_) return;
  if (!ssl_ || !open_ || handshaking_ || handshaken_) {
    io_.submit([cb = std::move(cb)] { cb(asio::error::operation_aborted); });
    return;
  }
  if (type == asio::ssl::stream_base::server)
    SSL_set_accept_state(ssl_);
  else
    SSL_set_connect_state(ssl_);
  hcb_ = std::move(cb);
  handshaking_ = true;
  advance_handshake();
}

void MemoryTransport::write(const std::vector<asio::const_buffer>& bufs, IoCallback cb) {
  if (abandoned_) return;
  if (!open_) return later(cb, asio::error::operation_aborted, 0);
  if (lost_) return later(cb, asio::error::connection_reset, 0);
  if (wcb_) return later(cb, asio::error::already_started, 0);
  wbufs_ = bufs;
  wi_ = woff_ = wtotal_ = 0;
  wcb_ = std::move(cb);
  drain_output();
}

// The write in flight advances by `n` bytes, over the parts they came from.
void MemoryTransport::wrote(size_t n) {
  wtotal_ += n;
  for (size_t left = n; left;) {
    const size_t step = std::min(left, wbufs_[wi_].size() - woff_);
    woff_ += step;
    left -= step;
    if (woff_ == wbufs_[wi_].size() && left) {
      ++wi_;
      woff_ = 0;
    }
  }
  if (progress_) {
    progress_->bytes += n;
    progress_->fn();
  }
}

void MemoryTransport::drain_output() {
  while (wcb_ && !out_paused_ && open_ && !lost_) {
    while (wi_ < wbufs_.size() && woff_ == wbufs_[wi_].size()) {
      ++wi_;
      woff_ = 0;
    }
    if (wi_ == wbufs_.size()) {
      if (ssl_ && tls_pending()) flush_tls();
      if (!wcb_) break;  // lost() from inside output()
      // Not done before the peer has all of it: a part that waits, waits with the write (and its timeout).
      if (ssl_ && tls_pending()) break;
      later(wcb_, {}, wtotal_);
      wbufs_.clear();
      break;
    }
    const char* p = static_cast<const char*>(wbufs_[wi_].data()) + woff_;
    size_t n = wbufs_[wi_].size() - woff_;
    // One record, or one output(), for what is small (a head and its body), no copy for what is large.
    // A record is filled up with the beginning of a large part. Without TLS that would save nothing.
    if (n < kTlsRecord && wi_ + 1 < wbufs_.size() && (ssl_ || wbufs_[wi_ + 1].size() <= kTlsRecord - n)) {
      scratch_.assign(p, n);
      for (size_t i = wi_ + 1; i < wbufs_.size() && scratch_.size() < kTlsRecord; ++i) {
        const size_t take = std::min(wbufs_[i].size(), kTlsRecord - scratch_.size());
        if (!ssl_ && take < wbufs_[i].size()) break;
        scratch_.append(static_cast<const char*>(wbufs_[i].data()), take);
        if (take < wbufs_[i].size()) break;
      }
      p = scratch_.data();
      n = scratch_.size();
    } else {
      n = std::min(n, ssl_ ? kTlsRecord : kOutputChunk);
    }
    if (!ssl_) {
      wrote(n);
      emit(std::string_view(p, n));  // may call pause_output() or lost(), which leave scratch_ alone
      continue;
    }
    ERR_clear_error();
    const int r = SSL_write(ssl_, p, static_cast<int>(n));
    if (r <= 0) {
      const int err = SSL_get_error(ssl_, r);
      asio::error_code ec;
      if (err == SSL_ERROR_WANT_READ && tls_refill(ec)) continue;
      const bool more = err == SSL_ERROR_WANT_READ && !ec;
      if (!more && !ec) ec = tls_error(r);
      if (tls_pending()) flush_tls();
      if (more) {  // a renegotiation: goes on with the next input
        write_wants_input_ = true;
        break;
      }
      if (wcb_) {
        later(wcb_, ec, 0);
        wbufs_.clear();
      }
      break;
    }
    wrote(static_cast<size_t>(r));
    // Before another record could make it more than one call may carry.
    if (tls_pending() > kOutputChunk - kTlsRecord - kTlsRecordOverhead) flush_tls();
  }
}

void MemoryTransport::end(bool notify, bool inline_ok) {
  if (!open_) return;
  auto keep = shared_from_this();
  open_ = false;
  if (hcb_) {
    handshaking_ = false;
    io_.submit([cb = std::exchange(hcb_, nullptr)] { cb(asio::error::operation_aborted); });
  }
  // Without memory to post one: called here if the call is not the connection's own, which would
  // otherwise never hear of the end; dropped if it is, the connection being at its end by itself.
  for (IoCallback* waits : {&rcb_, &wcb_}) {
    if (!*waits || later_or_keep(*waits, asio::error::operation_aborted, 0)) continue;
    auto cb = std::exchange(*waits, nullptr);
    if (!inline_ok || in_output_) continue;
    try {
      cb(asio::error::operation_aborted, 0);
    }
    WH_RETHROW_FORCED_UNWIND
    catch (...) {
    }
  }
  wbufs_.clear();
  if (ssl_ && !lost_) {
    if (notify && !reset_ && handshaken_ && !notified_) {
      notified_ = true;
      ERR_clear_error();
      (void)SSL_shutdown(ssl_);
      ERR_clear_error();
    }
    if (tls_pending()) flush_tls(true);
  }
  parked_.release();
  if (!told_) {
    told_ = true;
    app_->closed(reset_);
  }
}

void MemoryTransport::close() { end(true); }

void MemoryTransport::abort() { end(false); }

void MemoryTransport::shutdown(std::function<void()> done) {
  end(true);
  if (done) done();
}

void MemoryTransport::send_close_notify(std::function<void()> done) {
  if (ssl_ && open_ && !lost_ && handshaken_ && !notified_) {
    auto keep = shared_from_this();
    notified_ = true;
    ERR_clear_error();
    (void)SSL_shutdown(ssl_);
    ERR_clear_error();
    if (tls_pending()) flush_tls();
  }
  if (done) done();
}

}  // namespace wh
