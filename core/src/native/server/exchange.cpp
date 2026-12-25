#include "server/exchange.hpp"

#include "net/deadline.hpp"
#include "server/file_pump.hpp"
#include "server/file_send.hpp"

namespace wh {

namespace {
Error closed_error() { return Error::make(ErrorKind::closed, "connection closed"); }
}  // namespace

Exchange::Exchange(IoThread& io, std::weak_ptr<Engine> engine) : io_(io), engine_(std::move(engine)) {}
Exchange::~Exchange() { drop_deadline(); }

// ------------------------------------------------------------- application
void Exchange::respond(int status, Headers headers, Payload body, DoneCb done, bool notify_head) {
  on_io([self = shared_from_this(), status, headers = std::move(headers), body = std::move(body),
         done = std::move(done), notify_head](bool live) mutable {
    if (!live || !self->attached()) {
      if (done) done(closed_error());
      return;
    }
    self->response_over();
    self->do_respond(status, std::move(headers), std::move(body), std::move(done), notify_head);
  });
}

void Exchange::start_response(int status, Headers headers, DoneCb done) {
  on_io([self = shared_from_this(), status, headers = std::move(headers), done = std::move(done)](bool live) mutable {
    if (!live || !self->attached()) {
      if (done) done(closed_error());
      return;
    }
    self->do_start_response(status, std::move(headers), std::move(done));
  });
}

void Exchange::write(Payload chunk, DoneCb done) {
  on_io([self = shared_from_this(), chunk = std::move(chunk), done = std::move(done)](bool live) mutable {
    if (!live || !self->attached()) {
      if (done) done(closed_error());
      return;
    }
    self->do_write(std::move(chunk), std::move(done));
  });
}

void Exchange::finish(Headers trailers, DoneCb done) {
  on_io([self = shared_from_this(), trailers = std::move(trailers), done = std::move(done)](bool live) mutable {
    if (!live || !self->attached()) {
      if (done) done(closed_error());
      return;
    }
    self->response_over();
    self->do_finish(std::move(trailers), std::move(done));
  });
}

void Exchange::respond_file(int status, Headers headers, std::shared_ptr<FileBody> file, DoneCb done) {
  on_io([self = shared_from_this(), status, headers = std::move(headers), file = std::move(file),
         done = std::move(done)](bool live) mutable {
    if (!live || !self->attached()) {
      if (done) done(closed_error());
      return;
    }
    self->response_over();
    self->do_respond_file(status, std::move(headers), std::move(file), std::move(done));
  });
}

void Exchange::do_respond_file(int status, Headers headers, std::shared_ptr<FileBody> file, DoneCb done) {
  pump_file(shared_from_this(), file_workers(), status, std::move(headers), std::move(file), std::move(done));
}

void Exchange::run_on_io(std::function<void()> f) {
  on_io([f = std::move(f)](bool live) {
    if (live) f();
  });
}

void Exchange::abort(bool connection) {
  on_io([self = shared_from_this(), connection](bool live) {
    if (!live) return;
    self->response_over();
    if (self->attached())
      self->do_abort(connection);
    else
      self->do_abort_detached();
  });
}

void Exchange::accept_websocket(Headers headers, WsOptions opts, WsCb cb) {
  on_io([self = shared_from_this(), headers = std::move(headers), opts, cb = std::move(cb)](bool live) mutable {
    if (!live || !self->attached()) {
      cb(nullptr, closed_error());
      return;
    }
    self->response_over();
    self->do_accept_websocket(std::move(headers), opts, std::move(cb));
  });
}

void Exchange::watch_peer(std::function<void()> lost) {
  on_io([self = shared_from_this(), lost = std::move(lost)](bool live) mutable {
    if (!live) {
      lost();
      return;
    }
    self->lost_ = std::move(lost);
    if (self->attached())
      self->on_watch_peer();
    else
      self->peer_lost();
  });
}

void Exchange::peer_lost() {
  if (!gone_watched_) {
    if (auto lost = std::exchange(lost_, {})) lost();
    return;
  }
  auto keep = shared_from_this();  // `lost` may drop the caller's reference
  // All of it before `lost` runs: a relay aborts the exchange there, which is no answer of the
  // application's, and that comes back here.
  gone_watched_ = false;
  auto gone = std::exchange(on_gone_, {});
  const bool over = response_over_.load(std::memory_order_relaxed);
  if (auto lost = std::exchange(lost_, {})) lost();
  if (over) return;  // complete, upgraded or aborted: no loss
  set_gone();
  if (gone) gone(keep);
}

void Exchange::set_gone() noexcept {
  gone_why_.store(loss_ == Loss::none ? Loss::closed : loss_, std::memory_order_release);
  gone_.store(true, std::memory_order_release);
}

bool Exchange::disconnected() {
  if (!gone_asked_.test_and_set(std::memory_order_relaxed)) watch_gone({});
  return gone_.load(std::memory_order_acquire);
}

void Exchange::on_disconnect(GoneCb gone) {
  gone_asked_.test_and_set(std::memory_order_relaxed);
  watch_gone(std::move(gone));
}

void Exchange::watch_gone(GoneCb gone) {
  on_io([self = shared_from_this(), gone = std::move(gone)](bool live) mutable {
    if (self->gone_.load(std::memory_order_acquire)) {
      if (gone) gone(self);
      return;
    }
    if (self->response_over_.load(std::memory_order_relaxed)) return;
    if (!live) {  // the server was stopped and released: nobody is left to answer
      self->lost_to(Loss::stopped);
      self->set_gone();
      if (gone) gone(self);
      return;
    }
    self->gone_watched_ = true;
    if (gone) self->on_gone_ = std::move(gone);
    if (self->attached())
      self->on_watch_peer();
    else
      self->peer_lost();
  });
}

void Exchange::read_body(ChunkCb cb) {
  on_io([self = shared_from_this(), cb = std::move(cb)](bool live) mutable {
    if (self->body_complete) {
      if (self->commit_body_limit()) {  // arrived whole, but over the cap
        if (live && self->attached()) self->on_body_rejected();
        cb({}, false, Error::make(ErrorKind::too_large, "request body too large"));
        return;
      }
      // Delivered inline: hand it out once, then EOF.
      if (!self->body.empty()) {
        Payload p = Payload::from_string(std::move(self->body));
        self->body.clear();
        cb(std::move(p), false, {});
      } else {
        cb({}, true, {});
      }
      return;
    }
    if (!live) {  // no I/O thread left (see on_io): the queue is not ours to touch
      cb({}, false, closed_error());
      return;
    }
    if (self->waiter_) {
      cb({}, false, Error::make(ErrorKind::invalid, "concurrent body reads"));
      return;
    }
    self->waiter_ = std::move(cb);
    bool rejected = false;
    if (!self->attached()) {
      self->body_fail(closed_error());
    } else {
      self->limit_committed_.store(true, std::memory_order_release);
      // Bytes buffered before the commit may already be over the cap.
      uint64_t lim = self->body_limit();
      bool over = self->declared_over_limit() || (lim && self->head.method != "CONNECT" && self->received_ > lim);
      if (over && self->fail_too_large()) {
        rejected = true;
        self->on_body_rejected();
      }
    }
    self->pump();
    if (!rejected && self->attached()) self->on_body_read();
    if (self->waiter_ && !self->body_finished()) self->arm_body_deadline();
  });
}

// ---------------------------------------------------------------- body cap
bool Exchange::set_body_limit(uint64_t n) noexcept {
  if (body_limit_committed()) return false;
  body_limit_.store(n, std::memory_order_relaxed);
  return true;
}

bool Exchange::commit_body_limit() noexcept {
  limit_committed_.store(true, std::memory_order_release);
  return declared_over_limit();
}

bool Exchange::declared_over_limit() const noexcept {
  uint64_t lim = body_limit();
  if (!lim || head.method == "CONNECT") return false;  // tunnels are never capped
  if (head.content_length > 0 && static_cast<uint64_t>(head.content_length) > lim) return true;
  return body_complete && body.size() > lim;
}

bool Exchange::fail_too_large() {
  if (error_) return false;
  // Wins over EOF, unlike body_fail(): a body that arrived completely before
  // the commit is still refused, and nothing of it is handed out.
  error_ = Error::make(ErrorKind::too_large, "request body too large");
  chunks_.clear();
  acc_ = std::string();
  queued_ = 0;
  return true;
}

void Exchange::reject_body() {
  on_io([self = shared_from_this()](bool live) {
    if (!live) return;
    self->limit_committed_.store(true, std::memory_order_release);
    if (self->body_complete) {
      if (self->attached()) self->on_body_rejected();
      return;
    }
    if (!self->fail_too_large()) return;
    if (self->attached()) self->on_body_rejected();
    self->pump();
  });
}

// -------------------------------------------------------------- body queue
void Exchange::body_append(const char* data, size_t n) {
  if (n == 0) return;
  acc_.append(data, n);
  queued_ += n;
  received_ += n;
  if (acc_.size() >= kBodyCoalesce) seal();
}

void Exchange::seal() {
  if (acc_.empty()) return;
  chunks_.push_back(Payload::from_string(std::move(acc_)));
  acc_ = std::string();
}

void Exchange::body_end() noexcept {
  if (error_) return;
  eof_ = true;
  if (received_ == 0) empty_stream_.store(true, std::memory_order_relaxed);
}

void Exchange::body_fail(Error e) {
  if (eof_ || error_) return;
  error_ = std::move(e);
}

void Exchange::body_to_inline() {
  seal();
  body.reserve(body.size() + queued_);
  for (auto& c : chunks_) body.append(c.data, c.size);
  chunks_.clear();
  queued_ = 0;
  body_complete = true;
}

void Exchange::release_body(Error why) {
  body_fail(std::move(why));
  drop_deadline();
}

void Exchange::pump() {
  // A reader usually asks for the next chunk from inside its callback; the
  // loop below serves it instead of recursing once per queued chunk.
  if (peer_watched() && !attached()) {
    auto self = shared_from_this();  // the callback may drop the last reference
    peer_lost();
  }
  if (pumping_ || !waiter_) return;
  auto keep = shared_from_this();  // a callback may drop the last reference
  pumping_ = true;
  while (waiter_) {
    if (chunks_.empty()) seal();
    if (!chunks_.empty()) {
      Payload p = std::move(chunks_.front());
      chunks_.pop_front();
      queued_ -= p.size;
      auto cb = std::move(waiter_);
      waiter_ = nullptr;
      if (deadline_) deadline_->clear();
      if (attached()) on_body_consumed(p.size);
      cb(std::move(p), false, {});
    } else if (error_ || eof_) {
      auto cb = std::move(waiter_);
      waiter_ = nullptr;
      if (deadline_) deadline_->cancel();
      if (error_)
        cb({}, false, error_);
      else
        cb({}, true, {});
    } else {
      break;
    }
  }
  pumping_ = false;
}

void Exchange::arm_body_deadline() {
  const double timeout = body_timeout();
  if (timeout <= 0) return;
  if (!deadline_) {
    deadline_ = std::make_unique<Deadline>(io_);
    std::weak_ptr<Exchange> weak = weak_from_this();
    deadline_->on_expire([weak] {
      auto ex = weak.lock();
      if (!ex || !ex->waiter_ || ex->body_finished()) return;
      ex->body_fail(Error::make(ErrorKind::timeout, "request body read timeout"));
      if (ex->attached()) ex->on_body_rejected();
      ex->pump();
    });
  }
  deadline_->expire_after(timeout);
}

void Exchange::drop_deadline() {
  if (!deadline_) return;
  // Never destroyed in place: this may run inside the deadline's own expiry
  // callback, or on a non-I/O thread (the application dropped the last
  // reference). The timer belongs to the I/O thread. Protocols release the
  // body (release_body) on the I/O thread before dropping an exchange, so
  // the destructor normally finds no deadline left.
  auto engine = engine_.lock();
  if (!engine) {
    // The I/O thread and its io_context are gone: the timer can be neither
    // cancelled nor destroyed safely. Leak it (only reachable when an
    // exchange outlived its server's engine with a read deadline armed).
    static_cast<void>(deadline_.release());
    return;
  }
  std::shared_ptr<Deadline> d(std::move(deadline_));
  if (io_.in_thread()) d->cancel();
  io_.submit([d] {});
}

}  // namespace wh
