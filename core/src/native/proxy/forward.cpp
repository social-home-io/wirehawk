#include "proxy/forward.hpp"

#include <asio.hpp>
#include <charconv>
#include <chrono>
#include <optional>
#include <utility>

namespace wh {

// ------------------------------------------------------------- ForwardBody
Error ForwardBody::attach(ClientRequest& r) {
  if (!attached_) {
    attached_ = true;
    // The caller has checked it (Exchange.body_touched): never send a part as the whole.
    if (ex_->body_touched()) return Error::make(ErrorKind::invalid, "the request body was already read");
    if (ex_->body_complete) {
      if (ex_->commit_body_limit()) {
        ex_->reject_body();
        return Error::make(ErrorKind::too_large, "request body too large");
      }
      ex_->body_taken();
      inline_ = Payload::from_string(std::move(ex_->body));
      ex_->body = std::string();
      whole_ = true;
    }
  }
  const int64_t declared = ex_->head.content_length;
  if (whole_) {
    r.body = inline_;
    r.has_body = declared >= 0 || !inline_.empty();
    return {};
  }
  {
    std::lock_guard lk(mu_);
    if (supplied_) return Error::make(ErrorKind::invalid, "a part of the request body was already sent");
  }
  r.upload = shared_from_this();
  r.has_body = true;
  if (declared >= 0) {
    length = std::to_string(declared);
    r.headers.emplace_back("Content-Length", length);  // HTTP/2 and HTTP/3; HTTP/1.1 frames by `length`
  }
  return {};
}

void ForwardBody::bind(std::shared_ptr<RequestHandle> request) {
  Error failed;
  {
    std::lock_guard lk(mu_);
    request_ = request;
    failed = failure_;
  }
  if (failed) {  // before the handle was known
    request->cancel();
    return;
  }
  std::weak_ptr<ForwardBody> weak = weak_from_this();
  ex_->watch_peer([weak] {
    if (auto self = weak.lock()) self->fail(Error::make(ErrorKind::closed, "client disconnected"));
  });
}

Error ForwardBody::failure() const {
  std::lock_guard lk(mu_);
  return failure_;
}

void ForwardBody::pull(IoThread& io, std::function<void(Payload)> consume) {
  {
    std::lock_guard lk(mu_);
    if (failure_) return;  // the request is being cancelled
    consumer_ = std::move(consume);
    io_ = &io;
    if (buffered_) {
      buffered_ = false;
      dispatch(std::exchange(pending_, {}));
      return;
    }
    if (reading_) return;  // the read a former connection started
    reading_ = true;
  }
  ex_->read_body([self = shared_from_this()](Payload chunk, bool eof, Error err) {
    self->on_chunk(std::move(chunk), eof, std::move(err));
  });
}

bool ForwardBody::detach_for_retry() {
  std::lock_guard lk(mu_);
  if (supplied_ || failure_) return false;
  consumer_ = {};
  return true;
}

void ForwardBody::ended() {
  std::function<void(Payload)> consumer;  // destroyed without the lock
  std::lock_guard lk(mu_);
  consumer.swap(consumer_);
  io_ = nullptr;
  // What was read and not sent stays: after a failed connect the caller may
  // send the same body in a new request.
}

void ForwardBody::on_chunk(Payload chunk, bool eof, Error err) {
  if (err) {
    fail(std::move(err));
    return;
  }
  std::lock_guard lk(mu_);
  reading_ = false;
  if (eof) chunk = {};
  if (consumer_) {
    dispatch(std::move(chunk));
  } else {
    pending_ = std::move(chunk);
    buffered_ = true;
  }
}

void ForwardBody::dispatch(Payload chunk) {
  supplied_ = true;
  // Never inline: `consumer_` belongs to the connection's thread, and pull()
  // runs inside its write path.
  io_->submit([fn = std::exchange(consumer_, {}), chunk = std::move(chunk)]() mutable { fn(std::move(chunk)); });
}

void ForwardBody::fail(Error e) {
  std::shared_ptr<RequestHandle> request;
  {
    std::lock_guard lk(mu_);
    if (failure_) return;
    failure_ = std::move(e);
    consumer_ = {};
    pending_ = {};
    request = request_;
  }
  if (request) request->cancel();
}

// ------------------------------------------------------------------- relay
namespace {

class Relay : public std::enable_shared_from_this<Relay> {
 public:
  Relay(std::shared_ptr<Exchange> ex, std::shared_ptr<ResponseBody> body, RelayCb done)
      : ex_(std::move(ex)), body_(std::move(body)), done_(std::move(done)) {}
  ~Relay() {
    // Dropped unfinished: an I/O thread stopped with a step still queued.
    if (!finished_.test_and_set()) {
      try {
        ex_->abort();
        done_({true, {}});
      } catch (...) {
      }
    }
  }

  void start(int status, Headers headers) {
    std::weak_ptr<Relay> weak = weak_from_this();
    // Takes over from the ForwardBody, if the request has one: there is one
    // watcher. peer_gone() cancels the upstream request, which ends the body, too.
    ex_->watch_peer([weak] {
      // The last write reports its own failure, and its success ends the exchange, too.
      if (auto self = weak.lock(); self && !self->ending_) self->peer_gone();
    });
    if (ex_->head.method == "HEAD" || status == 204 || status == 304) {
      ex_->respond(status, std::move(headers), {}, last());
      return;
    }
    const int64_t length = declared_length(headers);
    if (length < 0 || length > kWhole) {
      send_head(status, std::move(headers));
      step();
      return;
    }
    if (length == 0) {
      ex_->respond(status, std::move(headers), {}, last());
      return;
    }
    // Mostly the body came with the head: one write then sends both.
    body_->post([self = shared_from_this(), status, headers = std::move(headers), length]() mutable {
      auto head = std::make_shared<std::optional<Headers>>(std::move(headers));
      const auto send_head = [self, status, head] {
        if (auto h = std::exchange(*head, std::nullopt)) self->send_head(status, std::move(*h));
      };
      self->body_->read([self, status, head, send_head, length](Payload chunk, bool eof, Error err) {
        if (*head && !err && !eof && chunk.size == static_cast<uint64_t>(length)) {
          auto h = std::exchange(*head, std::nullopt);
          self->ex_->respond(status, std::move(*h), std::move(chunk), self->last());
          return;
        }
        send_head();
        self->on_chunk(std::move(chunk), eof, std::move(err));
      });
      send_head();  // the body isn't there yet: don't keep the client waiting for the head
    });
  }

 private:
  static constexpr int64_t kWhole = 64 * 1024;

  static int64_t declared_length(const Headers& headers) {
    for (const auto& [k, v] : headers) {
      if (!iequals(k, "content-length")) continue;
      int64_t n = -1;
      auto r = std::from_chars(v.data(), v.data() + v.size(), n);
      return r.ec == std::errc() && r.ptr == v.data() + v.size() ? n : -1;
    }
    return -1;
  }

  void send_head(int status, Headers headers) {
    ex_->start_response(status, std::move(headers), [self = shared_from_this()](Error e) {
      if (e) self->peer_gone();
    });
  }

  void step() {
    body_->read([self = shared_from_this()](Payload chunk, bool eof, Error err) {
      self->on_chunk(std::move(chunk), eof, std::move(err));
    });
  }

  void on_chunk(Payload chunk, bool eof, Error err) {
    if (err) {
      if (finished_.test_and_set()) return;
      ex_->abort();
      done_({false, std::move(err)});
      return;
    }
    if (eof) {
      ex_->finish({}, last());
      return;
    }
    ex_->write(std::move(chunk), [self = shared_from_this()](Error e) {
      if (e) {
        self->peer_gone();
        return;
      }
      // Not inline while chunks are queued: a write that completes at once would recurse, once for each.
      self->body_->post([self] { self->step(); });
    });
  }

  Exchange::DoneCb last() {
    ending_ = true;
    return [self = shared_from_this()](Error e) {
      if (e) {
        self->peer_gone();
        return;
      }
      if (self->finished_.test_and_set()) return;
      self->let_go();
      self->done_({});
    };
  }

  // The peer has the whole response. The end of the upstream's is mostly there
  // or about to arrive; one that never ends its stream doesn't get to keep it.
  void let_go() {
    body_->post([body = body_] {
      if (body->over()) return;
      auto timer = std::make_shared<Timer>(body->io());
      timer->expires_after(std::chrono::seconds(1));
      timer->async_wait([body](const asio::error_code& ec) {
        if (!ec) body->cancel();
      });
      body->read([body, timer](Payload, bool eof, Error err) {
        timer->cancel();
        if (!eof && !err) body->cancel();  // more than it declared
      });
    });
  }

  void peer_gone() {
    if (finished_.test_and_set()) return;
    body_->cancel();
    ex_->abort();
    done_({true, {}});
  }

  const std::shared_ptr<Exchange> ex_;
  const std::shared_ptr<ResponseBody> body_;
  const RelayCb done_;
  std::atomic_flag finished_{};
  std::atomic<bool> ending_{false};  // the end of the response was handed over
};

}  // namespace

void relay_response(std::shared_ptr<Exchange> ex, int status, Headers headers, std::shared_ptr<ResponseBody> body,
                    RelayCb done) {
  std::make_shared<Relay>(std::move(ex), std::move(body), std::move(done))->start(status, std::move(headers));
}

}  // namespace wh
