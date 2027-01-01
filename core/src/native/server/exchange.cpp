#include "server/exchange.hpp"

#include <algorithm>
#include <exception>

#include "base/unwind.hpp"
#include "net/deadline.hpp"
#include "server/file_parts.hpp"
#include "server/file_pump.hpp"
#include "server/file_send.hpp"
#include "websocket/websocket.hpp"

namespace wh {

namespace {
Error closed_error() { return Error::make(ErrorKind::closed, "connection closed"); }
constexpr const char* kBodyTooSlow = "request body took too long";

Told* tell_once(Exchange::ChunkCb& cb) {
  return wh::tell_once<Payload, bool, Error>(cb, [](Exchange::ChunkCb& fn) { fn({}, false, closed_error()); });
}
Told* tell_once(Exchange::WsCb& cb) {
  return wh::tell_once<std::shared_ptr<WebSocket>, Error>(cb, [](Exchange::WsCb& fn) { fn(nullptr, closed_error()); });
}
}  // namespace

Exchange::Exchange(IoThread& io, std::weak_ptr<Engine> engine) : io_(io), engine_(std::move(engine)) {}
Exchange::~Exchange() {
  drop_deadlines();
  if (!deadline_ && !abort_deadline_) return;
  const auto engine = engine_.lock();  // io_ may be gone without it
  if (engine && io_.in_thread()) return;
  // Still there: no memory to send them to their thread. They can't end on this one.
  static_cast<void>(deadline_.release());
  static_cast<void>(abort_deadline_.release());
}

// ------------------------------------------------------------- application
void Exchange::respond(int status, Headers headers, Payload body, DoneCb done, bool notify_head) {
  Told* const told = wh::tell_once(done);
  on_io(
      [self = shared_from_this(), status, headers = std::move(headers), body = std::move(body), done = std::move(done),
       notify_head](bool live) mutable {
        if (!live || !self->attached()) {
          if (done) done(closed_error());
          return;
        }
        self->response_over();
        self->do_respond(status, std::move(headers), std::move(body), std::move(done), notify_head);
      },
      told);
}

void Exchange::start_response(int status, Headers headers, DoneCb done) {
  Told* const told = wh::tell_once(done);
  on_io(
      [self = shared_from_this(), status, headers = std::move(headers), done = std::move(done)](bool live) mutable {
        if (!live || !self->attached()) {
          if (done) done(closed_error());
          return;
        }
        self->do_start_response(status, std::move(headers), std::move(done));
      },
      told);
}

void Exchange::write(Payload chunk, DoneCb done) {
  Told* const told = wh::tell_once(done);
  on_io(
      [self = shared_from_this(), chunk = std::move(chunk), done = std::move(done)](bool live) mutable {
        if (!live || self->ahead_error_ || !self->sendable()) {
          if (done) done(live && self->ahead_error_ ? self->ahead_error_ : closed_error());
          return;
        }
        if (!self->ahead_chunks_.load(std::memory_order_relaxed))
          return self->do_write(std::move(chunk), std::move(done));
        self->awaited_ = true;
        self->do_write(std::move(chunk), [self, done = std::move(done)](Error e) {
          self->awaited_ = false;
          if (done) done(std::move(e));
        });
      },
      told);
}

bool Exchange::write_ahead(Payload chunk) {
  const size_t size = chunk.size;
  // Only the sender adds, so the window can only have become larger since these loads.
  if (ahead_closed_.load(std::memory_order_relaxed) || ahead_chunks_.load(std::memory_order_relaxed) >= kAheadChunks ||
      size > kAheadBytes || ahead_bytes_.load(std::memory_order_relaxed) > kAheadBytes - size)
    return false;
  ahead_bytes_.fetch_add(size, std::memory_order_relaxed);
  ahead_chunks_.fetch_add(1, std::memory_order_relaxed);
  on_io([self = shared_from_this(), chunk = std::move(chunk), size](bool live) mutable {
    if (!live) return self->ahead_closed_.store(true, std::memory_order_relaxed);
    if (self->ahead_error_ || !self->sendable()) return self->ahead_done(size, closed_error());
    self->do_write_ahead(std::move(chunk), [self, size](Error e) { self->ahead_done(size, std::move(e)); });
  });
  return true;
}

void Exchange::ahead_done(size_t size, Error e) {
  if (e && !ahead_error_) {
    ahead_error_ = std::move(e);
    ahead_closed_.store(true, std::memory_order_relaxed);
  }
  ahead_bytes_.fetch_sub(size, std::memory_order_relaxed);
  if (ahead_chunks_.fetch_sub(1, std::memory_order_relaxed) != 1) return;
  // Not from here: the protocol is still busy with its written output.
  if (abort_ == Abort::none) return;
  if (auto engine = engine_.lock())
    io_.submit([self = shared_from_this()] { self->abort_now(self->abort_ == Abort::connection); });
}

void Exchange::finish(Headers trailers, DoneCb done) {
  Told* const told = wh::tell_once(done);
  on_io(
      [self = shared_from_this(), trailers = std::move(trailers), done = std::move(done)](bool live) mutable {
        if (!live || self->ahead_error_ || !self->sendable()) {
          if (done) done(live && self->ahead_error_ ? self->ahead_error_ : closed_error());
          return;
        }
        self->response_over();
        if (self->ahead_chunks_.load(std::memory_order_relaxed) && self->finish_resets()) {
          self->ahead_closed_.store(true, std::memory_order_relaxed);
          self->abort_after_chunks(false);
          if (done) done(short_response_error());
          return;
        }
        self->do_finish(std::move(trailers), std::move(done));
      },
      told);
}

void Exchange::respond_file(int status, Headers headers, std::shared_ptr<FileBody> file, DoneCb done) {
  Told* const told = wh::tell_once(done);
  on_io(
      [self = shared_from_this(), status, headers = std::move(headers), file = std::move(file),
       done = std::move(done)](bool live) mutable {
        if (!live || !self->attached()) {
          if (done) done(closed_error());
          return;
        }
        self->response_over();
        self->do_respond_file(status, std::move(headers), std::move(file), std::move(done));
      },
      told);
}

void Exchange::respond_file_parts(int status, Headers headers, std::shared_ptr<FileBody> file, FileParts parts,
                                  DoneCb done) {
  Told* const told = wh::tell_once(done);
  on_io(
      [self = shared_from_this(), status, headers = std::move(headers), file = std::move(file),
       parts = std::move(parts), done = std::move(done)](bool live) mutable {
        if (!live || !self->attached()) {
          if (done) done(closed_error());
          return;
        }
        self->response_over();
        self->do_respond_file_parts(status, std::move(headers), std::move(file), std::move(parts), std::move(done));
      },
      told);
}

void Exchange::do_respond_file_parts(int status, Headers headers, std::shared_ptr<FileBody> file, FileParts parts,
                                     DoneCb done) {
  send_file_parts(shared_from_this(), file_workers(), status, std::move(headers), std::move(file), std::move(parts),
                  /*direct=*/false, std::move(done));
}

void Exchange::write_file(std::shared_ptr<FileBody> file, DoneCb done) {
  Told* const told = wh::tell_once(done);
  on_io(
      [self = shared_from_this(), file = std::move(file), done = std::move(done)](bool live) mutable {
        if (!live || !self->sendable()) {
          if (done) done(closed_error());
          return;
        }
        self->do_write_file(std::move(file), std::move(done));
      },
      told);
}

void Exchange::do_write_file(std::shared_ptr<FileBody>, DoneCb done) {
  if (done) done(Error::make(ErrorKind::internal, "this connection doesn't send files itself"));
}

void Exchange::do_respond_file(int status, Headers headers, std::shared_ptr<FileBody> file, DoneCb done) {
  pump_file(shared_from_this(), file_workers(), status, std::move(headers), std::move(file), std::move(done));
}

void Exchange::run_on_io(std::function<void()>& f) {
  auto kept = std::make_shared<std::function<void()>>();
  kept->swap(f);
  try {
    on_io([kept](bool live) {
      if (auto run = std::exchange(*kept, nullptr); live) run();
    });
  } catch (...) {
    kept->swap(f);
    throw;
  }
}

void Exchange::abort(bool connection) {
  release_websocket();
  ahead_closed_.store(true, std::memory_order_relaxed);  // the sender's next chunk fails, not a later one
  on_io([self = shared_from_this(), connection](bool live) {
    if (!live) return;
    self->response_over();
    if (!self->ahead_chunks_.load(std::memory_order_relaxed) || self->awaited_ || !self->attached())
      return self->abort_now(connection || self->abort_ == Abort::connection);  // one may wait for its chunks
    self->abort_after_chunks(connection);
  });
}

void Exchange::end() {
  ahead_closed_.store(true, std::memory_order_relaxed);
  on_io([self = shared_from_this()](bool live) {
    if (!live) return;
    self->lost_to(Loss::ended);
    if (self->websocket_ == Upgrade::accepting) self->websocket_ = Upgrade::ended;
    if (self->websocket_ != Upgrade::none) return;
    self->abort_now(self->abort_ == Abort::connection);  // one may wait for its chunks
  });
}

void Exchange::abort_after_chunks(bool connection) {
  if (connection && abort_ != Abort::connection) {
    abort_ = Abort::connection;
    abort_connection_ = connection_abort();
  } else if (abort_ == Abort::none) {
    abort_ = Abort::stream;
  }
  if (abort_deadline_) return;
  abort_deadline_ = std::make_unique<Deadline>(io_);
  abort_deadline_->on_expire([weak = weak_from_this()] {
    if (auto ex = weak.lock()) ex->run_step([&] { ex->abort_now(ex->abort_ == Abort::connection); });
  });
  abort_deadline_->expire_after(kAbortGrace);
}

void Exchange::abort_now(bool connection) {
  if (abort_deadline_) drop_deadline(abort_deadline_);
  auto abort_connection = std::exchange(abort_connection_, {});
  if (attached())
    do_abort(connection);
  else if (abort_connection)  // the stream ended while the abort waited
    abort_connection();
  else
    do_abort_detached();
}

void Exchange::accept_websocket(Headers headers, WsOptions opts, WsCb cb) {
  // The place is the session's from here on: how this ends decides about it, not the exchange.
  auto place = std::make_shared<std::shared_ptr<WebSocketPlace>>();
  if (ws_place_ && ws_place_->opened()) *place = ws_place_;
  cb = [weak = weak_from_this(), place, cb = std::move(cb)](std::shared_ptr<WebSocket> ws, Error e) {
    if (ws) {  // before it starts, and before the application has it
      (*place)->started();
      ws->set_place(std::move(*place));
    } else if (*place) {
      (*place)->leave();
    }
    if (auto self = ws ? nullptr : weak.lock()) {  // refused: whatever still can be answered is a request again
      if (std::exchange(self->websocket_, Upgrade::none) == Upgrade::ended) self->end();
    }
    cb(std::move(ws), std::move(e));
  };
  Told* const told = tell_once(cb);
  auto step = [self = shared_from_this(), headers = std::move(headers), opts, place,
               cb = std::move(cb)](bool live) mutable {
    if (!live || !self->attached()) {
      cb(nullptr, closed_error());
      return;
    }
    if (!*place) {
      const auto& limit = self->websocket_limit();
      if (!(*place = limit->take())) {
        cb(nullptr, Error::make(ErrorKind::internal,
                                "too many open WebSockets (max_websockets=" + std::to_string(limit->max()) + ")",
                                ErrorDetail::websocket_limit));
        return;
      }
      (*place)->opened();
    }
    self->response_over();
    self->websocket_ = Upgrade::accepting;
    self->do_accept_websocket(std::move(headers), opts, std::move(cb));
  };
  try {
    on_io(std::move(step), told);
  } catch (...) {  // no memory: `cb` is not called
    if (*place) (*place)->leave();
    throw;
  }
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
  auto waiting = std::exchange(settled_, {});
  const bool over = response_over_.load(std::memory_order_relaxed);
  // What one of them throws keeps nothing from the other: neither gets a second call.
  std::exception_ptr thrown;
  try {
    if (auto lost = std::exchange(lost_, {})) lost();
  }
  WH_RETHROW_FORCED_UNWIND
  catch (...) {
    thrown = std::current_exception();
  }
  if (!over) {  // complete, upgraded or aborted: no loss
    set_gone();
    tell_settled(std::move(waiting), true);
    if (gone) gone(keep);
  } else {
    tell_settled(std::move(waiting), false);
  }
  if (thrown) std::rethrow_exception(thrown);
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
    if (gone) self->on_gone_ = std::move(gone);
    self->start_gone_watch();
  });
}

void Exchange::start_gone_watch() {
  gone_watched_ = true;
  if (attached())
    on_watch_peer();
  else
    peer_lost();
}

void Exchange::when_settled(SettledCb settled) {
  gone_asked_.test_and_set(std::memory_order_relaxed);
  Told* const told = tell_once<bool>(settled, [](SettledCb& fn) { fn(true); });
  on_io(
      [self = shared_from_this(), settled = std::move(settled)](bool live) mutable {
        if (self->gone_.load(std::memory_order_acquire)) return settled(true);
        if (self->response_over_.load(std::memory_order_relaxed)) return settled(false);
        if (!live) {  // as in watch_gone()
          self->lost_to(Loss::stopped);
          self->set_gone();
          return settled(true);
        }
        self->settled_.push_back(std::move(settled));
        self->start_gone_watch();
      },
      told);
}

std::shared_ptr<SyncSlot<bool>> Exchange::settled_slot() {
  std::call_once(settled_once_, [this] {
    auto slot = std::make_shared<SyncSlot<bool>>();
    when_settled([slot](bool gone) { slot->set(gone); });
    settled_slot_ = std::move(slot);
  });
  return settled_slot_;
}

void Exchange::tell_settled(std::vector<SettledCb> waiting, bool gone) noexcept {
  for (auto& settled : waiting) {
    try {
      settled(gone);
    } catch (...) {  // no memory to tell this one: the others still are
    }
  }
}

void Exchange::read_body(ChunkCb cb) {
  Told* const told = tell_once(cb);
  on_io(
      [self = shared_from_this(), cb = std::move(cb)](bool live) mutable {
        if (self->body_complete) {
          if (self->commit_body_limit()) {  // arrived whole, but over the cap
            if (live && self->attached()) self->on_body_rejected();
            cb({}, false, Error::make(ErrorKind::too_large, "request body too large"));
            return;
          }
          // Delivered inline: hand it out once, then EOF.
          self->body_taken();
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
        if (!rejected && self->attached() && self->body_took_too_long()) {
          rejected = true;
          self->body_fail(Error::make(ErrorKind::timeout, kBodyTooSlow));
          self->on_body_rejected();
        }
        self->pump();
        if (!rejected && self->attached()) self->on_body_read();
        if (self->waiter_ && !self->body_finished()) self->arm_body_deadline();
      },
      told);
}

void Exchange::collect_body(DoneCb done) {
  if (collecting()) {
    return on_io([done = std::move(done)](bool) { done(Error::make(ErrorKind::invalid, "concurrent body reads")); });
  }
  if (body_complete) return on_io([done = std::move(done)](bool) { done({}); });
  const auto then = body_limit_committed() ? Collect::over : Collect::whole;  // over: it lacks what was read
  done = [self = shared_from_this(), then, done = std::move(done)](Error e) {
    self->collect_.store(e ? Collect::over : then, std::memory_order_release);
    done(std::move(e));
  };
  Told* const told = tell_once(done);
  collect_.store(Collect::running, std::memory_order_release);
  on_io(
      [self = shared_from_this(), done = std::move(done)](bool live) mutable {
        if (!live) return done(closed_error());
        self->collect_next(std::make_shared<std::string>(), std::move(done));
      },
      told);
}

// I/O thread. pump() serves the reads that the callback starts, so they don't nest.
void Exchange::collect_next(std::shared_ptr<std::string> into, DoneCb done) {
  read_body([self = shared_from_this(), into = std::move(into), done = std::move(done)](Payload p, bool eof,
                                                                                        Error e) mutable {
    if (e) {
      into.reset();
      return done(std::move(e));
    }
    if (eof) {
      self->body = std::move(*into);
      self->body_complete = true;
      return done({});
    }
    try {
      // Grow with what arrived, not to a length that is only announced, and never beyond it.
      if (const size_t need = into->size() + p.size; need > into->capacity()) {
        const uint64_t most =
            self->head.content_length > 0 ? static_cast<uint64_t>(self->head.content_length) : self->body_limit();
        size_t room = into->capacity() * 2;
        if (most && most < room) room = static_cast<size_t>(most);
        into->reserve(std::max(need, room));
      }
      into->append(p.data, p.size);
    } catch (const std::bad_alloc&) {
      into.reset();
      done(closed_error());
      throw;  // the connection ends (run_step())
    }
    self->collect_next(std::move(into), std::move(done));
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
  if (body_clock_runs_ && queued_ >= body_full_) stop_body_clock();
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
  drop_deadlines();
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
  struct Scope {                   // also if a callback throws
    bool& flag;
    ~Scope() { flag = false; }
  } scope{pumping_ = true};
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
        cb({}, false, error_.copy());
      else
        cb({}, true, {});
    } else {
      break;
    }
  }
}

void Exchange::abandon() noexcept {
  const auto keep = weak_from_this().lock();
  release_body(closed_error());
  try {
    pump();
  } catch (...) {
  }
  // (Inside a callback of pump() its loop goes on, and finds the error.)
  // If pump() did not get there, the reader is told by the end of its callback.
  if (!pumping_) const auto untold = std::exchange(waiter_, nullptr);
}

void Exchange::out_of_memory() noexcept {
  if (attached()) on_out_of_memory();
  if (!attached()) abandon();
}

void Exchange::stop_body_clock() noexcept {
  body_clock_runs_ = false;
  body_took_ += std::chrono::duration<double>(Clock::now() - body_from_).count();
}

// On each read of an unfinished body: brings the clock up to date, and lets it run unless the
// buffer is full.
bool Exchange::body_took_too_long() noexcept {
  const double total = body_total();
  if (total <= 0 || body_timeout() <= 0 || body_finished()) {
    body_clock_runs_ = false;  // time without a limit doesn't count, should it get one again
    return false;
  }
  if (body_clock_runs_) stop_body_clock();
  if (body_took_ >= total) return true;
  if (queued_ < body_full_) {
    body_from_ = Clock::now();
    body_clock_runs_ = true;
  }
  return false;
}

void Exchange::arm_body_deadline() {
  double timeout = body_timeout();
  if (timeout <= 0) return;
  body_total_next_ = false;
  if (const double total = body_total(); total > 0) {
    const double left = std::max(total - body_took_, 0.001);  // 0 would be no deadline
    body_total_next_ = left < timeout;
    timeout = std::min(timeout, left);
  }
  if (!deadline_) {
    deadline_ = std::make_unique<Deadline>(io_);
    std::weak_ptr<Exchange> weak = weak_from_this();
    deadline_->on_expire([weak] {
      auto ex = weak.lock();
      if (!ex || !ex->waiter_ || ex->body_finished()) return;
      ex->run_step([&] {
        ex->body_fail(
            Error::make(ErrorKind::timeout, ex->body_total_next_ ? kBodyTooSlow : "request body read timeout"));
        if (ex->attached()) ex->on_body_rejected();
        ex->pump();
      });
    });
  }
  deadline_->expire_after(timeout);
}

void Exchange::drop_deadline(std::unique_ptr<Deadline>& deadline) noexcept {
  // Never destroyed in place: this may run inside the deadline's own expiry
  // callback, or on a non-I/O thread (the application dropped the last
  // reference). The timer belongs to the I/O thread. Protocols release the
  // body (release_body) on the I/O thread before dropping an exchange, so
  // the destructor normally finds no deadline left.
  auto engine = engine_.lock();
  if (!engine) {
    // The I/O thread and its io_context are gone: the timer can be neither
    // cancelled nor destroyed safely. Leak it (only reachable when an
    // exchange outlived its server's engine with a deadline armed).
    static_cast<void>(deadline.release());
    return;
  }
  const bool here = io_.in_thread();
  if (here) deadline->cancel();
  std::function<void()> task;
  try {
    auto kept = std::make_shared<std::unique_ptr<Deadline>>();
    task = [kept] {};
    kept->swap(deadline);
    try {
      io_.submit_kept(task);
    } catch (const std::bad_alloc&) {
      kept->swap(deadline);
    }
  } catch (const std::bad_alloc&) {
  }
  // Without memory it is still here, cancelled, and goes with the exchange. That may be inside its expiry callback,
  // which then does nothing more: to let go of the exchange is the last thing it does.
}

}  // namespace wh
