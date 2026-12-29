#include "proxy/ws_relay.hpp"

#include <atomic>
#include <mutex>
#include <utility>

namespace wh {
namespace {

// Handed to the other session, but not written yet: above one of these limits
// the next message waits in the inbox of the session it came from.
constexpr size_t kMaxBytes = 256 * 1024;
constexpr size_t kMaxMessages = 32;

// Called once by each of the two directions.
struct Both {
  explicit Both(std::function<void()> done) : done_(std::move(done)) {}
  void ended() {
    if (left_.fetch_sub(1, std::memory_order_acq_rel) == 1) done_();
  }

 private:
  std::atomic<int> left_{2};
  const std::function<void()> done_;
};

// The messages from one session to the other.
class Direction : public std::enable_shared_from_this<Direction> {
 public:
  Direction(std::shared_ptr<WebSocket> from, std::shared_ptr<WebSocket> to, std::shared_ptr<Both> both)
      : from_(std::move(from)), to_(std::move(to)), both_(std::move(both)) {}

  void start() {
    from_->on_io([self = shared_from_this()] { self->pump(); });
  }

 private:
  // In from_'s order (on its I/O thread, until it has let go of it), as on_message(). A queued message is delivered
  // before receive() returns: the loop takes the next one, not a recursion.
  void pump() {
    if (pumping_) {
      again_ = true;
      return;
    }
    pumping_ = true;
    do {
      again_ = false;
      from_->receive([self = shared_from_this()](WsMessage m) { self->on_message(std::move(m)); });
    } while (again_);
    pumping_ = false;
  }

  void on_message(WsMessage m) {
    if (m.type != WsMessage::text && m.type != WsMessage::binary) {
      end(m);
      return;
    }
    const size_t n = m.data.size();
    bool more;
    {
      std::lock_guard lk(mu_);
      bytes_ += n;
      ++messages_;
      more = !full();
      paused_ = !more;
    }
    // A failed send needs no answer: `to_` has ended, and the other direction
    // sees that. What still comes from here is read and dropped until then.
    in_turn([self = shared_from_this(), type = m.type, data = Payload::from_string(std::move(m.data)), n]() mutable {
      self->to_->send(type, std::move(data), [self, n](Error) { self->on_sent(n); });
    });
    if (more) pump();
  }

  // Use `to_` after all that was handed to it before. While `from_` is open, that
  // comes from one thread. After its end pump() may run on to_'s thread, where a
  // call is inline: it would overtake what from_'s thread has left in the queue.
  template <class F>
  void in_turn(F&& f) {
    if (from_->closed())
      to_->post_io(std::forward<F>(f));
    else
      f();
  }

  // In to_'s order, maybe inside its write callback.
  void on_sent(size_t n) {
    bool resume, drop;
    {
      std::lock_guard lk(mu_);
      bytes_ -= n;
      --messages_;
      resume = paused_ && !full();
      if (resume) paused_ = false;
      drop = drop_ && !messages_;
    }
    if (drop) to_->abort();
    if (resume) from_->post_io([self = shared_from_this()] { self->pump(); });
  }

  void end(const WsMessage& m) {
    if (m.type == WsMessage::closing) {  // our side closes `from_`: its client or server stops
      in_turn([to = to_] { to->close(1001, "", nullptr); });
      // If that is cut short, nobody waits for the answer of the other peer.
      if (from_->closed()) {
        if (!from_->peer_closed()) drop_told(to_);
      } else {
        from_->add_on_close([from = std::weak_ptr(from_), to = to_] {
          if (auto f = from.lock(); !f || !f->peer_closed()) drop_told(to);
        });
      }
    } else if (m.type == WsMessage::close && from_->ended() && !from_->peer_closed() && !from_->failure()) {
      in_turn([to = to_, code = m.close_code, reason = m.reason] { to->close(code, reason, nullptr); });
      // Its peer answers, or the close timeout runs out: a cut before that could take our close frame with it.
      if (!from_->closed()) {
        from_->add_on_close([both = both_] { both->ended(); });
        return;
      }
    } else if (m.type != WsMessage::close || !from_->peer_closed() || from_->failure()) {
      bool idle;
      {
        std::lock_guard lk(mu_);
        drop_ = true;
        idle = !messages_;
      }
      if (idle) to_->abort();
    } else {
      // After the messages queued before.
      in_turn([to = to_, code = m.close_code, reason = m.reason] { to->close(code, reason, nullptr); });
      // Our answer may still wait behind other messages: an abort would drop it.
      from_->when_answered([both = both_] { both->ended(); });
      return;
    }
    both_->ended();
  }

  // Cut `to` once the close frame it was given is written, within its close timeout.
  static void drop_told(const std::shared_ptr<WebSocket>& to) {
    to->post_io([to] { to->when_answered([to] { to->abort(); }); });
  }

  bool full() const noexcept { return bytes_ >= kMaxBytes || messages_ >= kMaxMessages; }

  const std::shared_ptr<WebSocket> from_, to_;
  const std::shared_ptr<Both> both_;
  bool pumping_ = false, again_ = false;
  std::mutex mu_;  // guards the fields below
  size_t bytes_ = 0;
  size_t messages_ = 0;
  bool paused_ = false;  // no receive() waits
  bool drop_ = false;    // abort `to_` after the last send
};

}  // namespace

void relay_websockets(std::shared_ptr<WebSocket> a, std::shared_ptr<WebSocket> b, std::function<void()> done) {
  auto both = std::make_shared<Both>(std::move(done));
  std::make_shared<Direction>(a, b, both)->start();
  std::make_shared<Direction>(std::move(b), std::move(a), std::move(both))->start();
}

}  // namespace wh
