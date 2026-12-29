#include <sys/socket.h>
#include <asio/ssl/error.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <climits>
#include <cstring>

#include "net/kernel_tls.hpp"
#include "net/transport.hpp"

namespace wh {

namespace {
constexpr size_t kRecord = 16384;  // the most a record can carry
// What a record is longer than its content, at most (head, IV, MAC, padding).
constexpr size_t kOverhead = 256;
constexpr size_t kOut = 4 * (kRecord + kOverhead);  // handed to the socket at a time
// Read from the socket at a time: more while the peer sends that much and more
// waits already. A connection that waits for its peer doesn't keep the larger one.
constexpr size_t kIn = kRecord + kOverhead;
constexpr size_t kInBusy = 4 * kIn;

// Small buffers of a write are joined here into one record.
char* join_buffer() {
  thread_local const auto buf = std::make_unique_for_overwrite<char[]>(kRecord);
  return buf.get();
}
}  // namespace

bool TlsTransport::Records::reserve(size_t total) noexcept {
  if (total <= cap) return true;
  std::unique_ptr<char[]> more(new (std::nothrow) char[total]);
  if (!more) return false;
  if (size) std::memcpy(more.get(), data.get(), size);
  data = std::move(more);
  cap = total;
  return true;
}

struct TlsTransport::Bio {
  static TlsTransport& of(BIO* b) { return *static_cast<TlsTransport*>(BIO_get_data(b)); }
  static int read(BIO* b, char* to, int len) {
    BIO_clear_retry_flags(b);
    auto& t = of(b);
    const size_t n = std::min(t.in_end_ - t.in_pos_, static_cast<size_t>(std::max(len, 0)));
    if (!n) {
      BIO_set_retry_read(b);
      return -1;
    }
    std::memcpy(to, t.in_.get() + t.in_pos_, n);
    t.in_pos_ += n;
    return static_cast<int>(n);
  }
  // Takes everything: the engine never has to wait in the middle of a record.
  static int write(BIO* b, const char* from, int len) {
    BIO_clear_retry_flags(b);
    if (len <= 0) return 0;
    auto& t = of(b);
    if (t.broken_ || t.kernel_) return len;  // nobody will get it
    auto& out = t.out_;
    const size_t n = static_cast<size_t>(len);
    if (out.size + n > out.cap && !out.reserve(std::max(out.size + n, 2 * out.cap))) {
      t.broken_ = asio::error::no_memory;  // for error_of(): the engine only knows that it failed
      return -1;
    }
    std::memcpy(out.data.get() + out.size, from, n);
    out.size += n;
    return len;
  }
  static long ctrl(BIO*, int cmd, long, void*) { return cmd == BIO_CTRL_FLUSH ? 1 : 0; }
  static const BIO_METHOD* method() {
    static const BIO_METHOD* const m = [] {
      BIO_METHOD* made = BIO_meth_new(BIO_get_new_index() | BIO_TYPE_SOURCE_SINK, "wirehawk");
      if (made) {
        BIO_meth_set_read(made, read);
        BIO_meth_set_write(made, write);
        BIO_meth_set_ctrl(made, ctrl);
      }
      return made;
    }();
    return m;
  }
};

struct TlsTransport::Write {
  std::vector<asio::const_buffer> bufs;
  IoCallback cb;
  std::shared_ptr<Progress> progress;
  size_t i = 0, off = 0;  // the next byte to encrypt (kernel TLS: to send)
  size_t left = 0;        // from there on
  size_t written = 0;
  void advance(size_t n) {
    left -= n;
    while (n) {
      const size_t part = std::min(n, bufs[i].size() - off);
      off += part;
      n -= part;
      if (n) {
        ++i;
        off = 0;
      }
    }
  }
};

struct TlsTransport::Sending {
  std::shared_ptr<TlsTransport> t;
  Records records;
  size_t pos = 0;
  std::shared_ptr<Progress> progress;
  size_t plain = 0;  // of what the records carry: not reported to `progress` yet
  Done done;
  std::vector<std::function<void()>> after;  // what waits for the socket meanwhile
};

struct TlsTransport::Reading {
  std::vector<std::function<void()>> after;
};

TlsTransport::TlsTransport(IoThread& io, tcp::socket s, std::shared_ptr<TlsContext> ctx,
                           std::optional<tcp::endpoint> peer)
    : Transport(io, std::move(peer)), ctx_(std::move(ctx)), sock_(std::move(s)) {
  const BIO_METHOD* method = Bio::method();
  BIO* bio = method ? BIO_new(method) : nullptr;
  ssl_ = bio ? SSL_new(ctx_->native()) : nullptr;
  if (!ssl_) {
    if (bio) BIO_free(bio);
    throw std::bad_alloc();
  }
  BIO_set_data(bio, this);
  BIO_set_init(bio, 1);
  SSL_set_bio(ssl_, bio, bio);
}

TlsTransport::~TlsTransport() { SSL_free(ssl_); }

asio::error_code TlsTransport::error_of(int result) {
  const int err = SSL_get_error(ssl_, result);
  const unsigned long code = ERR_get_error();
  ERR_clear_error();
  if (broken_ == asio::error::no_memory) return broken_;
  if (err == SSL_ERROR_ZERO_RETURN) return asio::error::eof;
  if (code) return asio::error_code(static_cast<int>(code), asio::error::get_ssl_category());
  return asio::ssl::error::unexpected_result;
}

template <class F>
void TlsTransport::step(F&& f) {
  auto keep = self();  // what `f` holds goes first
  try {
    f();
  } catch (const std::bad_alloc&) {
    if (!on_lost_) throw;
    std::exchange(on_lost_, nullptr)();
  }
}

// ---- The socket

void TlsTransport::send(std::shared_ptr<Progress> progress, size_t plain, Done done) {
  auto s = std::make_shared<Sending>();
  s->t = self();
  s->records = std::exchange(out_, {});
  s->progress = std::move(progress);
  s->plain = plain;
  s->done = std::move(done);
  sending_ = s;
  send_some(std::move(s));
}

void TlsTransport::send_some(std::shared_ptr<Sending> s) {
  auto& r = s->records;
  const auto rest = asio::buffer(r.data.get() + s->pos, r.size - s->pos);
  sock_.async_write_some(rest, [this, s = std::move(s)](const asio::error_code& ec, size_t n) mutable {
    step([&] {
      s->pos += n;
      const bool more = !ec && s->pos < s->records.size;
      if (s->progress && !ec) {
        const size_t step = more ? std::min(n, s->plain) : s->plain;
        s->plain -= step;
        s->progress->bytes += step;
        if (more) s->progress->fn();
      }
      if (more) return send_some(std::move(s));
      if (ec) {
        broken_ = ec;
        out_ = {};
      }
      sending_.reset();
      if (!out_.data && !ec) {  // for the next records of this write
        out_ = std::move(s->records);
        out_.size = 0;
      }
      if (s->done) s->done(ec);
      for (auto& f : s->after) f();
      if (!sending_.expired()) return;
      if (out_.size && sock_.is_open())
        send({}, 0, {});  // from the engine itself, meanwhile
      else
        out_ = {};
    });
  });
}

void TlsTransport::flushed(Done done) {
  if (kernel_) return send_notify(std::make_shared<const Done>(std::move(done)), true);
  if (auto s = sending_.lock()) {
    s->after.push_back([this, done = std::move(done)]() mutable { flushed(std::move(done)); });
    return;
  }
  if (out_.size) return send({}, 0, std::move(done));
  done(broken_);
}

// ---- Kernel TLS

namespace {
constexpr std::array<uint8_t, 2> kCloseNotify{SSL3_AL_WARNING, SSL_AD_CLOSE_NOTIFY};
}  // namespace

bool TlsTransport::start_kernel_tls() {
  if (kernel_) return true;
#if defined(__linux__)
  if (kernel_tried_ || broken_ || !sending_.expired()) return false;
  // Session tickets, or the answer to a KeyUpdate, may still wait in the
  // engine for its next write. The kernel's records come after them.
  ERR_clear_error();
  if (SSL_write(ssl_, "", 0) < 0) {
    ERR_clear_error();
    return false;
  }
  if (out_.size) {
    const ssize_t n = ::send(sock_.native_handle(), out_.data.get(), out_.size, MSG_DONTWAIT | MSG_NOSIGNAL);
    if (n < 0 || static_cast<size_t>(n) < out_.size) {  // later, perhaps
      if (n > 0) {
        out_.size -= static_cast<size_t>(n);
        std::memmove(out_.data.get(), out_.data.get() + n, out_.size);
      }
      send({}, 0, {});
      return false;
    }
    out_.size = 0;
  }
  kernel_tried_ = true;
  if (!kernel_tls_start(sock_.native_handle(), ssl_)) return false;
  kernel_ = true;
  out_ = {};
  SSL_set_shutdown(ssl_, SSL_SENT_SHUTDOWN);
#endif
  return kernel_;
}

// `done` may own the connection. So a handler keeps it until step() is through, also if there is no memory to go on.
void TlsTransport::send_notify(std::shared_ptr<const Done> done, bool first) {
  int error = 0;
  if (notify_ && !broken_) error = kernel_tls_send_alert(sock_.native_handle(), kCloseNotify);
  if (error == EAGAIN) {
    sock_.async_wait(tcp::socket::wait_write, [this, done](const asio::error_code& ec) {
      step([&] {
        if (ec) return (*done)(ec);
        send_notify(done, false);
      });
    });
    return;
  }
  notify_ = false;
  if (error) broken_ = asio::error_code(error, asio::system_category());
  if (!first) return (*done)(broken_);
  asio::post(io_.context(), [this, keep = self(), done] { step([&] { (*done)(broken_); }); });
}

asio::error_code TlsTransport::kernel_tls_error() {
  if (kernel_ && !broken_ && kernel_tls_lost(sock_.native_handle())) broken_ = asio::error::connection_reset;
  return kernel_ ? broken_ : asio::error_code{};
}

void TlsTransport::stop_kernel_tls(const asio::error_code& why) {
  if (broken_) return;
  broken_ = why;
  // The first error of a record that can't be decrypted is the cipher's.
  const auto code = static_cast<uint32_t>(why.value());
  if (why.category() != asio::error::get_ssl_category())  // not close_notify: a response may be cut off here
    kernel_tls_send_alert(sock_.native_handle(), {SSL3_AL_FATAL, SSL_AD_INTERNAL_ERROR});
  else if (ERR_GET_LIB(code) != ERR_LIB_SSL || ERR_GET_REASON(code) == SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC)
    kernel_tls_send_alert(sock_.native_handle(), {SSL3_AL_FATAL, SSL_AD_BAD_RECORD_MAC});
  else if (ERR_GET_REASON(code) < SSL_AD_REASON_OFFSET)  // else it is an alert of the peer's
    kernel_tls_send_alert(sock_.native_handle(), {SSL3_AL_FATAL, SSL_AD_UNEXPECTED_MESSAGE});
  // Also ends a sendfile() of another thread, on a duplicate of the socket.
  stop_sending();
}

void TlsTransport::more_input(Done done) {
  if (auto r = reading_.lock()) {  // the other operation reads: look again at what it got
    r->after.push_back([done = std::move(done)] { done({}); });
    return;
  }
  asio::error_code ignored;
  if (const size_t cap = in_end_ >= kIn && sock_.available(ignored) ? kInBusy : kIn; cap != in_cap_) {
    in_.reset();
    in_cap_ = in_pos_ = in_end_ = 0;
    in_.reset(new (std::nothrow) char[cap]);
    if (!in_)
      return asio::post(io_.context(), [keep = self(), done = std::move(done)] { done(asio::error::no_memory); });
    in_cap_ = cap;
  }
  auto r = std::make_shared<Reading>();
  reading_ = r;
  sock_.async_read_some(asio::buffer(in_.get(), in_cap_),
                        [this, keep = self(), r = std::move(r), done = std::move(done)](asio::error_code ec, size_t n) {
                          reading_.reset();
                          in_pos_ = 0;
                          in_end_ = n;
                          if (ec == asio::error::eof && !(SSL_get_shutdown(ssl_) & SSL_RECEIVED_SHUTDOWN))
                            ec = asio::ssl::error::stream_truncated;
                          step([&] {
                            done(ec);
                            for (auto& f : r->after) f();
                          });
                        });
}

// ---- Reading

void TlsTransport::read_some(asio::mutable_buffer buf, IoCallback cb) { read_on(buf, std::move(cb), true); }

void TlsTransport::read_on(asio::mutable_buffer buf, IoCallback cb, bool first) {
  asio::error_code ec;
  size_t n = 0;
  bool more = false;
  ERR_clear_error();
  while (n < buf.size()) {
    if (n && in_pos_ == in_end_ && !SSL_pending(ssl_)) break;
    const int r =
        SSL_read(ssl_, static_cast<char*>(buf.data()) + n, static_cast<int>(std::min<size_t>(buf.size() - n, INT_MAX)));
    if (r > 0) {
      n += static_cast<size_t>(r);
      continue;
    }
    if (n)
      ERR_clear_error();  // the next read gets it again
    else if (SSL_get_error(ssl_, r) == SSL_ERROR_WANT_READ)
      more = true;
    else
      ec = error_of(r);
    break;
  }
  if (kernel_) {
    if (SSL_get_key_update_type(ssl_) != SSL_KEY_UPDATE_NONE) {
      // The peer wants our next record under new keys. The kernel has the old
      // ones, and many versions can't replace them: the connection is over.
      ec = asio::error::operation_not_supported;
      n = 0;
      more = false;
    }
    if (ec == asio::error::operation_not_supported || ec.category() == asio::error::get_ssl_category())
      stop_kernel_tls(ec);
  }
  if (more) {
    if (out_.size && sending_.expired()) send({}, 0, {});  // the engine's own
    return more_input([this, buf, cb = std::move(cb)](const asio::error_code& e) mutable {
      if (e) return cb(e, 0);
      read_on(buf, std::move(cb), false);
    });
  }
  if (ec && out_.size)  // an alert: before the caller closes
    return flushed([keep = self(), cb = std::move(cb), ec](const asio::error_code&) { cb(ec, 0); });
  if (out_.size && sending_.expired()) send({}, 0, {});
  if (!first) return cb(ec, n);
  asio::post(io_.context(), [keep = self(), cb = std::move(cb), ec, n] { cb(ec, n); });
}

// ---- Writing

void TlsTransport::write(const std::vector<asio::const_buffer>& bufs, IoCallback cb) {
  static_cast<void>(kernel_tls_error());  // is in `broken_` then
  auto w = std::make_shared<Write>();
  w->bufs = bufs;
  w->cb = std::move(cb);
  w->progress = progress_;
  w->left = asio::buffer_size(w->bufs);
  write_on(std::move(w), true);
}

// The next records of `w`, as many as one send takes. `taken`: what they carry.
asio::error_code TlsTransport::encrypt(Write& w, size_t& taken) {
  ERR_clear_error();
  if (!out_.reserve(std::min(kOut, out_.size + w.left + (w.left / kRecord + 1) * kOverhead)))
    return asio::error::no_memory;
  while (w.left && (!taken || out_.size + std::min(w.left, kRecord) + kOverhead <= kOut)) {
    while (w.off == w.bufs[w.i].size()) {
      ++w.i;
      w.off = 0;
    }
    const char* p = static_cast<const char*>(w.bufs[w.i].data()) + w.off;
    size_t n = std::min(w.bufs[w.i].size() - w.off, kRecord);
    if (n < kRecord && n < w.left) {
      char* const joined = join_buffer();
      std::memcpy(joined, p, n);
      for (size_t i = w.i + 1; i < w.bufs.size() && n < kRecord; ++i) {
        const size_t part = std::min(w.bufs[i].size(), kRecord - n);
        if (part) std::memcpy(joined + n, w.bufs[i].data(), part);
        n += part;
      }
      p = joined;
    }
    const int r = SSL_write(ssl_, p, static_cast<int>(n));
    if (r <= 0) return error_of(r);
    n = static_cast<size_t>(r);
    taken += n;
    w.advance(n);
  }
  return {};
}

// Kernel TLS: the next part of `w`, for the kernel to encrypt.
void TlsTransport::send_plain(const std::shared_ptr<Write>& w) {
  std::array<asio::const_buffer, 16> part;
  size_t count = 0, size = 0;
  for (size_t i = w->i, off = w->off; i < w->bufs.size() && count < part.size() && size < kOut; ++i, off = 0) {
    const auto rest = asio::buffer(w->bufs[i] + off, kOut - size);
    if (!rest.size()) continue;
    part[count++] = rest;
    size += rest.size();
  }
  sock_.async_write_some(part, [this, keep = self(), w](const asio::error_code& ec, size_t n) {
    step([&] {
      w->advance(n);
      w->written += n;
      if (w->progress) w->progress->bytes += n;
      if (ec) broken_ = ec;
      if (ec || !w->left) return w->cb(ec, w->written);
      if (w->progress) w->progress->fn();
      write_on(w, false);
    });
  });
}

// True: the write goes on with the socket, and `w` hears of it there.
bool TlsTransport::write_step(const std::shared_ptr<Write>& w, asio::error_code& ec) {
  if (auto s = sending_.lock()) {
    s->after.push_back([this, w] { write_on(w, false); });
    return true;
  }
  size_t taken = 0;
  ec = broken_;
  if (kernel_) {
    if (ec || !w->left) return false;
    send_plain(w);
    return true;
  }
  if (!ec && w->left) {
    ec = encrypt(*w, taken);
    if (ec && taken) {  // some records are lost: none may follow
      broken_ = ec;
      out_ = {};
    }
  }
  if (ec || !taken) return false;
  send(w->progress, taken, [this, w, taken](const asio::error_code& e) {
    if (e) return w->cb(e, w->written);
    w->written += taken;
    if (!w->left) return w->cb({}, w->written);
    if (w->progress) w->progress->fn();
    write_on(w, false);
  });
  return true;
}

void TlsTransport::write_on(std::shared_ptr<Write> w, bool first) {
  asio::error_code ec;
  try {
    if (write_step(w, ec)) return;
  } catch (const std::bad_alloc&) {
    // No memory to wait for the socket or to send. The records that were made are lost, so none
    // may follow. write() tells its caller. A write that goes on does so from a callback of the
    // loop, where the exception would reach nobody: its own callback is all that its owner waits
    // for, so that is where it ends.
    ec = asio::error::no_memory;
    broken_ = ec;
    out_ = {};
    if (first) throw;
  }
  auto end = [w = std::move(w), ec] { w->cb(ec, w->written); };
  if (first)
    asio::post(io_.context(), [keep = self(), end = std::move(end)] { end(); });
  else
    end();
}

// ---- Handshake and close_notify

void TlsTransport::drive(int (*step)(SSL*), Done done, bool first) {
  asio::error_code ec = broken_;
  bool more = false;
  if (!ec) {
    ERR_clear_error();
    const int r = step(ssl_);
    more = r <= 0 && SSL_get_error(ssl_, r) == SSL_ERROR_WANT_READ;
    if (r <= 0 && !more) ec = error_of(r);
  }
  if (out_.size || !sending_.expired() || notify_)
    return flushed([this, step, done = std::move(done), more, ec](const asio::error_code& e) mutable {
      if (ec || e || !more) return done(ec ? ec : e);
      drive(step, std::move(done), false);
    });
  if (more)
    return more_input([this, step, done = std::move(done)](const asio::error_code& e) mutable {
      if (e) return done(e);
      drive(step, std::move(done), false);
    });
  if (!first) return done(ec);
  asio::post(io_.context(), [keep = self(), done = std::move(done), ec] { done(ec); });
}

void TlsTransport::handshake(asio::ssl::stream_base::handshake_type type,
                             std::function<void(const asio::error_code&)> cb) {
  if (type == asio::ssl::stream_base::server)
    SSL_set_accept_state(ssl_);
  else
    SSL_set_connect_state(ssl_);
  drive(SSL_do_handshake, std::move(cb), true);
}

namespace {
// Sends close_notify, then waits for the peer's.
int shutdown_step(SSL* s) {
  const int r = SSL_shutdown(s);
  return r == 0 ? SSL_shutdown(s) : r;
}
}  // namespace

void TlsTransport::shutdown(std::function<void()> done) {
  if (kernel_ && !std::exchange(notified_, true)) notify_ = true;
  auto keep = self();
  auto timer = std::make_shared<Timer>(io_);
  timer->expires_after(std::chrono::seconds(2));
  timer->async_wait([keep](const asio::error_code& ec) {
    if (!ec) keep->close();
  });
  drive(
      shutdown_step,
      [keep, timer, done = std::move(done)](const asio::error_code&) {
        timer->cancel();
        keep->close();
        if (done) done();
      },
      true);
}

void TlsTransport::send_close_notify(std::function<void()> done) {
  if (kernel_ && !std::exchange(notified_, true)) notify_ = true;
  // Behave as if the peer's close_notify had arrived: SSL_shutdown() then
  // only writes ours and reports completion, so the shutdown operation ends
  // once it is written instead of reading (and waiting) for the peer's.
  SSL_set_shutdown(ssl_, SSL_get_shutdown(ssl_) | SSL_RECEIVED_SHUTDOWN);
  drive(shutdown_step, [keep = self(), done = std::move(done)](const asio::error_code&) { done(); }, true);
}

}  // namespace wh
