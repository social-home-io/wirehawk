#include "client/pool.hpp"

#include <algorithm>
#include <cassert>
#include <charconv>

#include "base/told.hpp"
#include "client/shards.hpp"
#include "http1/client_conn.hpp"
#include "http2/client_conn.hpp"
#include "http3/client_conn.hpp"

namespace wh {

namespace {
// Native resolver tag (DnsResolver::cancel_tag): an origin's pool dials.
std::string dial_dns_tag(const std::string& origin_key) { return "dial " + origin_key; }

// Closes `c`, which the pool needn't have any more. An HTTP/3 connection without memory for that ends with its
// timeouts.
void end(ClientConn& c) {
  try {
    c.close();
  } catch (const std::bad_alloc&) {
  }
}

Error pool_timeout_error() {
  return Error::make(ErrorKind::timeout, "timed out waiting for a connection (pool timeout)",
                     ErrorDetail::pool_timeout);
}

bool idempotent(std::string_view m) {
  return m == "GET" || m == "HEAD" || m == "OPTIONS" || m == "PUT" || m == "DELETE" || m == "TRACE";
}

// Protocol-independent request-line checks shared by request() and
// websocket(): HTTP/2 and HTTP/3 carry these in pseudo-headers, and an
// intermediary downgrading to HTTP/1 would otherwise split the request on
// CR/LF/space.
Error check_target_and_host(const ClientRequest& req) {
  if (req.target.empty() || (req.target.front() != '/' && req.target != "*") ||
      std::any_of(req.target.begin(), req.target.end(),
                  [](char c) { return static_cast<unsigned char>(c) <= 0x20 || c == 0x7f; }))
    return Error::make(ErrorKind::invalid, "invalid request target (whitespace or control characters)");
  if (req.origin.host.empty() || !valid_authority(req.origin.host))
    return Error::make(ErrorKind::invalid, "invalid host");
  return {};
}
}  // namespace

std::shared_ptr<Pool> Pool::create(std::shared_ptr<Engine> engine, PoolOptions opts) {
  auto pool = std::shared_ptr<Pool>(new Pool(std::move(engine), std::move(opts)));
  // Nothing runs on a stopped loop that would ever end a request: whoever waits for one hears now.
  pool->parked_ = pool->io_.park([weak = std::weak_ptr<Pool>(pool)] {
    auto self = weak.lock();
    if (self && !self->engine_->halted()) self->end_all(Error::make(ErrorKind::cancelled, "the engine was stopped"));
  });
  return pool;
}

Pool::Pool(std::shared_ptr<Engine> engine, PoolOptions opts)
    : engine_(std::move(engine)),
      io_(engine_->next()),
      opts_(std::move(opts)),
      slots_(std::make_shared<PoolSlots>(opts_.max_connections, opts_.max_connections_per_host)),
      queue_alarm_(io_.context()),
      wake_timer_(io_.context()),
      reaper_(io_.context()) {
  if (!opts_.unix_path.empty()) {
    // Everything goes to the socket. What needs an IP address is off, here
    // and once: no request and no dial then asks whether the pool is such a
    // one (the client's configuration refuses these settings beforehand).
    opts_.http3 = false;       // no Alt-Svc is recorded
    opts_.quic_tls = nullptr;  // use_h3() is false
    opts_.proxy = {};
    opts_.dns = {};
    opts_.local_address.clear();
  }
  if (!opts_.proxy.scheme.empty()) proxy_ = std::make_shared<const ProxyOptions>(opts_.proxy);
  if (opts_.dns.enabled) dns_ = DnsResolver::create(io_, opts_.dns);
}

Pool::~Pool() {
  parked_.release();
  // The pools of a group end together. Nobody serves its queue any more.
  if (queue_) queue_->close(Error::make(ErrorKind::cancelled, "request abandoned"));
}

void RequestHandle::cancel() {
  if (opening_ && opening_->place) opening_->place->abandon();
  auto pool = pool_.lock();
  if (!pool) return;
  pool->io_.try_submit([pool, h = shared_from_this()] { pool->cancel(*h); });
}

void RequestHandle::discard() {
  if (opening_) opening_->discard();
  cancel();  // last: it may throw for lack of memory
}

void Pool::cancel(RequestHandle& h) {
  if (h.cancelled_) return;
  h.cancelled_ = true;
  if (auto w = h.dns_.lock()) w->cancel();  // lookup: fails it
  if (h.queued_) {
    queue_->cancel(h);
    return;
  }
  auto pr = h.pr_.lock();
  if (!pr || pr->done()) return;
  unqueue(pr);
  pr->cancel();
}

void Submission::fail(Error e) {
  auto ended = std::exchange(cb, {});
  if (!ended) return;
  slot.reset();  // before the caller learns of the end, and sends the next one
  if (req.upload) req.upload->ended();
  tell(ended, nullptr, std::move(e));
}

void Submission::start_clocks() {
  const auto now = Clock::now();
  if (req.pool_timeout > 0) pool_until = now + timer_duration(req.pool_timeout);
  if (req.total_timeout > 0) total_until = now + timer_duration(req.total_timeout);
}

Error Submission::expired(Clock::time_point now) const {
  if (std::min(pool_until, total_until) > now) return {};
  if (pool_until < total_until) return pool_timeout_error();
  return Error::make(ErrorKind::timeout, "total timeout", ErrorDetail::total_timeout);
}

Error Submission::resume() {
  if (!ticket) return {};
  const auto now = Clock::now();
  if (Error e = expired(now)) return e;
  const auto left = [now](Clock::time_point until) { return std::chrono::duration<double>(until - now).count(); };
  if (pool_until != Clock::time_point::max()) req.pool_timeout = left(pool_until);
  if (total_until != Clock::time_point::max()) req.total_timeout = left(total_until);
  return {};
}

RequestHandlePtr Pool::request(ClientRequest req, ResponseCb user_cb) {
  auto handle = std::make_shared<RequestHandle>();
  handle->pool_ = weak_from_this();
  // Counts requests until their response head (or error) is delivered.
  // A waiting request is owned by hosts_. It must not keep the pool (and
  // thus a stopped engine with no way to deliver the response) alive.
  // Nor the engine: a streamed body gets that when it is handed out.
  ResponseCb cb = [handle, engine = std::weak_ptr<Engine>(engine_), user_cb = std::move(user_cb)](
                      std::shared_ptr<ClientResponse> r, Error e) {
    if (auto pool = handle->counted_.lock()) pool->inflight_.fetch_sub(1, std::memory_order_relaxed);
    if (r && r->stream && !r->stream->over()) {
      if (auto alive = engine.lock()) {
        r->stream->set_keepalive(std::move(alive));
      } else {  // its last owner waits for this very thread to end
        r = nullptr;
        e = Error::make(ErrorKind::cancelled, "request abandoned");
      }
    }
    user_cb(std::move(r), std::move(e));
  };
  auto s = std::make_shared<Submission>(std::move(req), std::move(cb), handle);
  try {
    s->sharing = s->req.version == 1 || s->req.fresh_connection || opts_.force_close ? Sharing::never
                 : s->req.version                                                    ? Sharing::yes
                                                                                     : Sharing::maybe;
    if (queue_) {
      s->key = s->req.origin.key();
      Refusal why{};
      if (!queue_->waiting()) s->slot = slots_->try_take(s->key, s->req.stream, s->sharing, false, why);
      if (s->slot)
        PoolSlots::keep_key(s->slot, std::exchange(s->key, {}));
      else if (!check(s->req)) {  // (what can't be sent has nothing to wait for)
        handle->queued_ = true;
        if (queue_->add(s, shard_)) return handle;
        handle->queued_ = false;  // closed: the I/O thread says so
      }
    }
    if (!s->slot) s->slot = slots_->take(s->req.origin, s->req.stream, s->sharing);
    start(s);
  } catch (const std::bad_alloc&) {
    // From here on the callback tells, and only that.
    s->fail(no_memory_error());
  }
  return handle;
}

Error Pool::check(const ClientRequest& req) const {
  const auto invalid = [](std::string message) { return Error::make(ErrorKind::invalid, std::move(message)); };
  if (req.origin.scheme != "http" && req.origin.scheme != "https")
    return invalid("unsupported URL scheme: " + req.origin.scheme);
  if (!is_token(req.method)) return invalid("invalid HTTP method");
  if (Error e = check_target_and_host(req)) return e;
  if (req.version == 3 && !opts_.proxy.scheme.empty()) return invalid("HTTP/3 cannot be used through a proxy");
  if (req.version == 3 && !opts_.unix_path.empty()) return invalid("HTTP/3 cannot be used over a Unix domain socket");
  if (req.origin.secure() && !opts_.tls) return invalid("no TLS context configured");
  return {};
}

bool Pool::start(const SubmissionPtr& s) {
  inflight_.fetch_add(1, std::memory_order_relaxed);
  s->handle->counted_ = weak_from_this();
  return io_.try_submit([self = shared_from_this(), s] {
    try {
      self->begin(*s);
    } catch (const std::bad_alloc&) {
      s->fail(no_memory_error());
    }
  });
}

void Pool::begin(Submission& s) {
  RequestHandle& handle = s.placed ? *s.placed : *s.handle;
  Error refused = closed_             ? Error::make(ErrorKind::closed, "client is closed")
                  : handle.cancelled_ ? Error::make(ErrorKind::cancelled, "request cancelled")
                                      : check(s.req);
  if (!refused) refused = s.resume();
  if (refused) {
    s.fail(std::move(refused));
    return;
  }
  ClientRequest& req = s.req;
  // Grouped apart: a dial for another version, or for a request of the other
  // kind, may not serve it, so it must not count (nor time out) as its dial.
  if (req.version) req.origin.pin_id.insert(0, "v" + std::to_string(req.version) + ",");
  if (req.websocket)
    req.origin.pin_id.insert(0, "ws,");
  else if (req.fresh_connection)
    req.origin.pin_id.insert(0, "fresh,");
  std::string key = req.origin.key();
  // Without memory for it `s` still has all it needs to fail.
  auto pr = std::make_shared<PendingRequest>(io_, std::move(req), std::move(s.cb));
  s.cb = nullptr;
  pr->bulk = bulk_;
  pr->slot = std::exchange(s.slot, {});
  pr->key = std::move(key);
  handle.pr_ = pr;
  if (pr->req.total_timeout > 0) {
    try {
      // One deadline for the whole exchange: queueing, connecting, retries,
      // sending and the response body. Not moved by any of them.
      std::weak_ptr<Pool> weak = weak_from_this();
      std::weak_ptr<PendingRequest> wpr = pr;
      pr->total_deadline.on_expire([weak, wpr] {
        auto p = wpr.lock();
        if (!p || p->done()) return;
        if (auto pool = weak.lock()) pool->unqueue(p);
        p->expire_total();
      });
      pr->total_deadline.expire_after(pr->req.total_timeout);
    } catch (const std::bad_alloc&) {
      pr->fail(no_memory_error());
      return;
    }
  }
  enqueue(std::move(pr));
}

void Pool::unqueue(const std::shared_ptr<PendingRequest>& pr) {
  // Still queued for a connection: leave the queue (frees the slot it would
  // have taken and keeps the connection math honest).
  auto hit = hosts_.find(pr->key);
  if (hit != hosts_.end()) {
    Host& h = hit->second;
    auto& w = h.waiting;
    w.erase(std::remove(w.begin(), w.end(), pr), w.end());
    abandon_lookups_if_unwanted(h);
    // Callers (cancel, deadlines) run from their own tasks, never inside dispatch().
    if (unwanted(h)) {  // whoever waits for a place can have that of the dial
      const size_t per_host = opts_.max_connections_per_host;
      if (per_host && !w.empty() && h.conns.size() + h.connecting + h.h3_racing >= per_host) return dispatch(h);
      wake_starved();
    }
    forget_if_unused(h);
  }
}

void Pool::abandon_lookups_if_unwanted(const Host& h) {
  // Nobody waits for this origin any more (cancelled, timed out, or failed by
  // a dial): dials still resolving its name (native resolver) give up, so an
  // abandoned name holds no lookup, and a request arriving later gets a dial
  // of its own instead of a stale one's outcome.
  if (!dns_ || !std::all_of(h.waiting.begin(), h.waiting.end(), [](auto& p) { return p->done(); })) return;
  try {
    dns_->cancel_tag(dial_dns_tag(*h.key));
  } catch (const std::bad_alloc&) {
    // They end with the timeout of their dial.
  }
}

double Pool::connect_timeout(const PendingRequest& pr) {
  // 0, negative or NaN: the connect timeout has already expired (a dial
  // bounded by it times out at once).
  const double t = pr.req.connect_timeout;
  return t > 0 ? t : 0.0;
}

void Pool::start_connect_clock(PendingRequest& pr) {
  // From now on its own connect timeout bounds the wait (instead of the pool
  // timeout), whichever request the dial was started for.
  const double timeout = connect_timeout(pr);
  pr.wait_until = Clock::now() + timer_duration(timeout);
  // Already expired: fail it from the next turn of the loop (a dial shared
  // with others is not cut short for it).
  pr.deadline.expire_after(timeout > 0 ? timeout : 1e-9);
  pr.dialing = true;  // last: without memory for the clock, this is still to be done
}

double Pool::dial_timeout(const PendingRequest& pr) {
  // What is left of its connect timeout (0: the dial times out at once).
  return std::max(0.0, std::chrono::duration<double>(pr.wait_until - Clock::now()).count());
}

void Pool::enqueue(std::shared_ptr<PendingRequest> pr) {
  if (pr->done()) return;  // failed (e.g. total timeout) while a retry was being scheduled
  Host* host = nullptr;
  try {
    auto [it, inserted] = hosts_.try_emplace(pr->key);
    Host& h = it->second;
    if (inserted) {
      count_origins();
      h.key = &it->first;
      h.origin = pr->req.origin;
      h.origin.pin.clear();  // per request: each dial uses the front request's pin
    }
    pr->set_abort(nullptr);  // re-queued: the previous connection's hook is stale
    pr->queue_seq = ++queue_seq_;
    pr->dialing = false;
    // Pool timeout while waiting for a connection; once a dial serves the
    // request, its connect timeout (start_connect_clock).
    std::weak_ptr<Pool> weak = shared_from_this();
    std::weak_ptr<PendingRequest> wpr = pr;
    pr->deadline.on_expire([weak, wpr] {
      auto self = weak.lock();
      auto p = wpr.lock();
      if (!self || !p || p->sent_any || p->done()) return;
      // Out of the queue only: a dial it shared goes on for the others.
      self->unqueue(p);
      if (p->dialing)
        p->fail(Error::make(ErrorKind::timeout, "connect timeout", ErrorDetail::connect_timeout));
      else
        p->fail(pool_timeout_error());
    });
    // The pool timeout bounds the wait for a connection slot; once a dial
    // serves the request, its connect timeout takes over (start_connect_clock).
    const double wait = pr->req.pool_timeout;
    pr->wait_until = wait > 0 ? Clock::now() + timer_duration(wait) : Clock::time_point::max();
    pr->deadline.expire_after(wait);
    h.waiting.push_back(pr);
    host = &h;
  } catch (const std::bad_alloc&) {
    unqueue(pr);  // its origin may be there for it alone
    pr->fail(no_memory_error());
    return;
  }
  dispatch(*host);
}

bool Pool::use_h3(const Host& h, int version, bool pinned) const {
  if (!h.origin.secure() || !opts_.quic_tls) return false;
  if (version == 3) return true;
  if (version != 0 || !opts_.http3) return false;
  if (!opts_.proxy.scheme.empty()) return false;
  auto it = alt_svc_.find(*h.key);
  if (it == alt_svc_.end() || it->second.expires <= Clock::now()) return false;
  // Pinned: the address filter vetted (address, origin port); an Alt-Svc
  // endpoint on another port was never put through it.
  return !pinned || it->second.port == h.origin.port;
}

bool Pool::serves(const ClientRequest& req, const ClientConn& c) const {
  if (one_request(c) && c.dispatched > 0) return false;
  if (req.fresh_connection != c.single_use || static_cast<bool>(req.websocket) != c.websocket) return false;
  const std::string_view v = c.version();
  if (req.version == 1 && v != "1.1") return false;
  if (req.version == 2 && v != "2") return false;
  if (req.version == 3 && v != "3") return false;
  // Pinned: only a connection to one of the request's vetted addresses.
  return req.origin.allows_peer(c.peer);
}

template <class Pred>
std::shared_ptr<ClientConn> Pool::detach_idle(Host& h, Pred pred) {
  auto victim = h.conns.end();
  for (auto it = h.conns.begin(); it != h.conns.end(); ++it)
    if ((*it)->active() == 0 && pred(**it) && (victim == h.conns.end() || (*it)->idle_since < (*victim)->idle_since))
      victim = it;
  if (victim == h.conns.end()) return nullptr;
  auto c = *victim;
  // Out of the pool before close(): conn_closed() then finds nothing to do
  // (no double count, no re-entrant dispatch of `h`).
  unlist_idle(*c);
  h.conns.erase(victim);
  --total_conns_;
  return c;
}

std::shared_ptr<ClientConn> Pool::detach_idle_elsewhere(const Host& h) {
  for (auto v = idle_.begin(); v != idle_.end();) {
    ClientConn* c = *v++;
    if (c->active() != 0 || !c->usable()) {
      unlist_idle(*c);  // busy or closing: not idle after all
      continue;
    }
    if (c->pool_key == *h.key) continue;
    auto other = hosts_.find(c->pool_key);
    if (other == hosts_.end()) return nullptr;
    // Out of its origin's pool before close(), like detach_idle(): its
    // conn_closed() then finds nothing to do, so that origin is not
    // dispatched from in here (it would take the slot just freed).
    auto& oc = other->second.conns;
    auto pos = std::find_if(oc.begin(), oc.end(), [c](auto& p) { return p.get() == c; });
    unlist_idle(*c);
    if (pos == oc.end()) return nullptr;  // not pooled any more (cannot happen: listed only while pooled)
    auto victim = *pos;
    oc.erase(pos);
    --total_conns_;
    tell_slots(other->second);
    forget_if_unused(other->second);
    return victim;
  }
  return nullptr;
}

void Pool::dispatch(Host& h) {
  if (closed_) return;
  ++h.busy;
  while (!closed_) {  // (a callback may close the pool, and `h` is gone then)
    try {
      // Requests first: what they need decides whether a race has room.
      if (wants_race(h)) {
        const Origin dial = h.waiting.front()->req.origin;
        const double timeout = h.waiting.front()->req.connect_timeout;
        serve(h, true);
        start_race(h, dial, timeout);
      } else {
        serve(h, false);
      }
      break;
    } catch (const std::bad_alloc&) {
      // One request pays for it, and the others are tried again: whatever becomes of them, nobody would come back here
      // for their sake.
      if (closed_ || !fail_waiter(h, false)) break;  // (closed: by a callback in serve())
    }
  }
  if (closed_) return;  // by a callback: `h` is gone
  tell_slots(h);
  if (!starved_.empty() && unwanted(h)) wake_starved();  // its request got another connection
  release(h);
}

void Pool::release(Host& h) {
  if (--h.busy == 0) forget_if_unused(h);
}

bool Pool::fail_waiter(Host& h, bool undialed_only) {
  auto one = h.waiting.end();
  for (auto w = h.waiting.begin(); w != h.waiting.end(); ++w) {
    if ((*w)->done() || ((*w)->dialing && (undialed_only || one != h.waiting.end()))) continue;
    one = w;
    if (!(*w)->dialing) break;
  }
  if (one == h.waiting.end()) return false;
  auto pr = std::move(*one);
  h.waiting.erase(one);
  pr->fail(no_memory_error());
  return true;
}

// (Not again and again while requests keep needing the slot.)
bool Pool::wants_race(const Host& h) const {
  return !h.h3_racing && !h.conns.empty() && !h.waiting.empty() && h.waiting.front()->req.version == 0 &&
         use_h3(h, 0, !h.waiting.front()->req.origin.pin.empty()) &&
         std::none_of(h.conns.begin(), h.conns.end(), [](auto& c) { return std::string_view(c->version()) == "3"; }) &&
         h.race_after <= Clock::now();
}

void Pool::start_race(Host& h, const Origin& dial, double timeout) {
  if (closed_ || h.h3_racing) return;  // submit() may have run callbacks
  if (!starved_.empty()) return;       // a request waits for a slot
  if (!alt_svc_.count(*h.key)) return;
  const size_t per_host = opts_.max_connections_per_host;
  if ((per_host && h.conns.size() + h.connecting >= per_host) ||
      (opts_.max_connections && total_conns_ >= opts_.max_connections)) {
    auto idle = detach_idle(h, [](const ClientConn& c) { return !c.single_use; });
    if (!idle) return;  // tried again with a later request
    end(*idle);
  }
  h.h3_racing = true;
  try {
    open_connection(h, dial, timeout, 0, false, Dial::race);
  } catch (const std::bad_alloc&) {
    h.h3_racing = false;  // tried again with a later request
  }
}

bool Pool::abandon_race(const Host& h) {
  if (!h.h3_racing) return false;
  for (auto& [id, dial] : dials_) {
    if (!dial.race || dial.host != &h) continue;
    abandon(id);
    return true;
  }
  return false;
}

bool Pool::abandon_any_race(const Host& first) {
  if (abandon_race(first)) return true;
  for (auto& [id, dial] : dials_) {
    if (!dial.race) continue;
    abandon(id);
    return true;
  }
  return false;
}

const std::string* Pool::unwanted(const Host& h) const {
  for (auto& [pin, dials] : h.connecting_by_pin) {
    size_t waiting = 0;
    for (auto& pr : h.waiting)
      if (!pr->done() && pr->req.origin.pin_id == pin && ++waiting >= dials) break;
    if (waiting < dials) return &pin;
  }
  return nullptr;
}

Pool::Host* Pool::find_unwanted() {
  ++scan_no_;
  for (auto& [id, dial] : dials_) {
    if (dial.race || std::exchange(dial.host->scanned, scan_no_) == scan_no_) continue;
    if (unwanted(*dial.host)) return dial.host;
  }
  return nullptr;
}

bool Pool::abandon_unwanted(Host* h) {
  const std::string* pin = h ? unwanted(*h) : nullptr;
  if (!pin) return false;
  // The n-th dial serves the n-th request that waits: the last one is left over.
  for (auto at = dials_.rbegin(); at != dials_.rend(); ++at) {
    auto& [id, dial] = *at;
    if (dial.race || dial.host != h || dial.pin != *pin) continue;
    abandon(id);
    return true;
  }
  return false;
}

void Pool::abandon(uint64_t id) {
  const auto node = dials_.extract(id);
  const Dialing& dial = node.mapped();
  Host& h = *dial.host;
  if (dial.race) {
    h.h3_racing = false;
    h.race_pause = std::clamp(h.race_pause * 2, 1.0, 300.0);
    h.race_after = Clock::now() + timer_duration(h.race_pause);
  } else {
    uncount_dial(h, dial.pin);
    if (dial.alt_svc) h.h3_dials.erase(dial.pin);
  }
  --total_conns_;
  if (auto tcp = dial.tcp.lock())
    tcp->cancel();
  else if (dial.h3)
    dial.h3();
  forget_if_unused(h);  // (not the one that dispatch() works on)
}

void Pool::tell_slots(Host& h) {
  Host::Told now;
  for (auto& c : h.conns) {
    if (!c->multiplexed() || one_request(*c)) {
      ++now.others;
      continue;
    }
    ++now.multiplexed;
    now.capacity += c->usable() ? c->capacity() : c->active();
  }
  if (now == h.told) return;
  try {
    slots_->connections(*h.key, now.multiplexed, now.capacity, now.others);
    h.told = now;
  } catch (const std::bad_alloc&) {
    // Told with the next change.
  }
}

void Pool::erase_host(std::unordered_map<std::string, Host>::iterator it) {
  if (it->second.told != Host::Told{}) slots_->connections(it->first, 0, 0);
  hosts_.erase(it);
  count_origins();
}

void Pool::serve(Host& h, bool race) {
  // While HTTP/3 is only being raced in the background, size the TCP side
  // as if it did not exist: requests must not queue behind a QUIC dial.
  // Nor behind one that follows a race which gave way, before the next race.
  const bool racing = race || h.h3_racing || (!h.conns.empty() && h.race_after > Clock::now());
  // Hand out connections in queue order. A request no connection can take
  // now (all busy, or none to one of its vetted addresses) stays queued;
  // later ones (another pin, another version) may still be served.
  // Index-based: submit() may run callbacks that touch the queue.
  std::vector<std::pair<int, const std::string*>> stuck;  // (version, pin) no connection can take
  uint64_t short_seq = UINT64_MAX;                        // the oldest request here that needs a slot and gets none
  const size_t per_host = opts_.max_connections_per_host;
  const auto at_limit = [&] {
    return (per_host && h.conns.size() + h.connecting + h.h3_racing >= per_host) ||
           (opts_.max_connections && total_conns_ >= opts_.max_connections);
  };
  bool passed = false;  // a request that no connection can take, and no dial serves yet
  for (size_t i = 0; i < h.waiting.size();) {
    auto pr = h.waiting[i];
    if (pr->done()) {
      h.waiting.erase(h.waiting.begin() + static_cast<std::ptrdiff_t>(i));
      continue;
    }
    int want = pr->req.version;
    const std::string* pid = &pr->req.origin.pin_id;
    if (std::any_of(stuck.begin(), stuck.end(), [&](auto& s) { return s.first == want && *s.second == *pid; })) {
      passed = passed || !pr->dialing;
      ++i;  // same needs as one already found unservable
      continue;
    }
    ClientConn* best = nullptr;
    for (auto& c : h.conns) {
      if (!c->usable() || c->active() >= c->capacity()) continue;
      if (!serves(pr->req, *c)) continue;
      // Preference: HTTP/3 > other multiplexed > HTTP/1.1.
      auto rank = [](const ClientConn* x) {
        return std::string_view(x->version()) == "3" ? 2 : x->multiplexed() ? 1 : 0;
      };
      if (!best || rank(c.get()) > rank(best)) best = c.get();
      if (rank(best) == 2) break;
    }
    if (best && best->active() == 0 && !best->single_use &&
        (older_starved(pr->queue_seq, h) || (passed && at_limit()))) {
      // An idle connection is a slot: an origin queued earlier and waiting
      // for one gets it first (evicting it), this request waits its turn.
      // So does one behind a request here that needs a connection of its own.
      // (Not one dialled for a single request: that is this one's slot.)
      // Marked in both cases, for the pass that follows: that request may
      // need only one of several idle connections, or none, having taken
      // over the dial of a cancelled one.
      short_seq = std::min(short_seq, pr->queue_seq);
      best = nullptr;
    }
    if (!best) {
      stuck.emplace_back(want, pid);
      passed = passed || !pr->dialing;
      ++i;
      continue;
    }
    h.waiting.erase(h.waiting.begin() + static_cast<std::ptrdiff_t>(i));
    stuck.clear();  // the queue may have changed under submit(): re-check from here
    ++best->dispatched;
    unlist_idle(*best);
    ++progress_;
    try {
      best->submit(pr);
    } catch (const std::bad_alloc&) {
      pr->fail(no_memory_error());
      if (closed_) return;
      const auto at = std::find_if(h.conns.begin(), h.conns.end(), [&](auto& c) { return c.get() == best; });
      if (at != h.conns.end() && best->active() == 0) {
        // NOLINTNEXTLINE(performance-unnecessary-copy-initialization): keeps the connection alive
        const auto keep = *at;
        list_idle(*best);
        if (one_request(*best)) end(*best);  // that was its request
      }
    }
    if (closed_) return;  // by a callback: `h` is gone
  }
  if (h.waiting.empty()) return;

  // Need more connections: sized per pin, since a connection dialled for one
  // pin can only serve requests that vetted its address. Groups in order of
  // their oldest waiter.
  struct Group {
    std::string pin;
    std::shared_ptr<PendingRequest> front;
    size_t waiting = 0;
  };
  std::vector<Group> groups;
  for (auto& pr : h.waiting) {
    const std::string& k = pr->req.origin.pin_id;
    auto g = std::find_if(groups.begin(), groups.end(), [&](const Group& x) { return x.pin == k; });
    if (g == groups.end())
      groups.push_back(Group{k, pr, 1});
    else
      ++g->waiting;
  }
  for (auto& g : groups) {
    const auto& front = g.front->req;
    const bool pinned = !front.origin.pin.empty();
    const bool advertised = !racing && front.version == 0 && use_h3(h, 0, pinned);
    auto cit = h.connecting_by_pin.find(g.pin);
    const size_t connecting = cit == h.connecting_by_pin.end() ? 0 : cit->second;
    // An origin that spoke HTTP/2 once does so again only if the dial offers it.
    const bool dials_h2 = front.version == 2 || (front.version == 0 && h.origin.secure() && opts_.http2);
    const bool multiplexed = !opts_.force_close && !front.fresh_connection &&
                             ((h.h2_known && dials_h2) || advertised || (front.version == 3 && use_h3(h, 3, pinned)));
    size_t want_new;
    if (multiplexed)
      want_new = connecting == 0 ? 1 : 0;  // one multiplexed connection is enough
    else
      want_new = g.waiting > connecting ? g.waiting - connecting : 0;
    bool full = false;  // max_connections reached, nothing to evict (or an older origin's turn)
    // The group's waiters in queue order: the n-th dial in flight serves the
    // n-th of them (a multiplexed one serves them all).
    std::vector<PendingRequest*> members;
    for (auto& pr : h.waiting)
      if (!pr->done() && pr->req.origin.pin_id == g.pin) members.push_back(pr.get());
    // An idle connection this group cannot use (its peer is not among the
    // group's vetted addresses, e.g. after the name moved) gives way to it.
    // Likewise one of another HTTP version than the group needs (an idle
    // HTTP/1.1 connection for HTTP/2-only requests), or one that carries no
    // more requests: whatever the hand-out above rejects for the group.
    auto unusable = [this, &front](const ClientConn& c) { return !serves(front, c); };
    // The dial serves the next waiter no dial serves yet; a multiplexed one
    // all of them.
    auto next_waiter = [&]() -> size_t {
      auto served = h.connecting_by_pin.find(g.pin);
      return multiplexed || served == h.connecting_by_pin.end() ? 0 : served->second;
    };
    auto next_seq = [&] {
      const size_t next = next_waiter();
      return next < members.size() ? members[next]->queue_seq : g.front->queue_seq;
    };
    while (want_new-- > 0) {
      if (opts_.max_connections && older_starved(next_seq(), h)) {
        full = true;  // a slot goes to the origin queued earlier first
        break;
      }
      // Detached from the pool but not closed yet: closed on every way out.
      struct Evicted {
        std::shared_ptr<ClientConn> conn;
        ~Evicted() {
          if (conn) end(*conn);
        }
      };
      if (opts_.max_connections_per_host &&
          h.conns.size() + h.connecting + h.h3_racing >= opts_.max_connections_per_host) {
        // The limit holds for this group: wait for a connection to free up.
        // A later group (another pin) may still have one it can evict.
        const Evicted own{detach_idle(h, unusable)};
        if (!own.conn && !abandon_unwanted(&h) && !abandon_race(h)) break;
      }
      if (opts_.max_connections && total_conns_ >= opts_.max_connections) {
        // Evict an idle connection of this host that this group cannot use.
        // Else a dial that nobody waits for gives way: it may never get an
        // answer. Else another host's idle one, or a background dial.
        Evicted one{detach_idle(h, unusable)};
        const bool room = one.conn || abandon_unwanted(find_unwanted());
        if (!room) one.conn = detach_idle_elsewhere(h);
        if (!room && !one.conn && !abandon_any_race(h)) {
          full = true;
          break;
        }
      }
      // Bounded by the connect timeout of the waiters it serves.
      const size_t next = next_waiter();
      double timeout = front.connect_timeout, shortest = 0;
      if (multiplexed) {
        timeout = 0.0;
        for (auto* m : members) {
          if (!m->dialing) start_connect_clock(*m);
          const double left = dial_timeout(*m);
          timeout = std::max(timeout, left);
          if (left > 0 && (!(shortest > 0) || left < shortest)) shortest = left;
        }
      } else if (next < members.size()) {
        if (!members[next]->dialing) start_connect_clock(*members[next]);
        timeout = shortest = dial_timeout(*members[next]);
      }
      // Nobody asked for HTTP/3, and UDP may be blocked: leave them time for TCP.
      if (advertised && shortest > 0) timeout = advertised_dial(shortest);
      open_connection(h, front.origin, timeout, front.version, front.fresh_connection,
                      advertised        ? Dial::advertised
                      : front.websocket ? Dial::websocket
                                        : Dial::requested);
    }
    // A request that joins an advertised dial may have less time than those it was made for.
    // (One that needs a connection of its own doesn't join: it waits for its own dial.)
    const auto dial = advertised && multiplexed ? h.h3_dials.find(g.pin) : h.h3_dials.end();
    if (dial != h.h3_dials.end()) {
      double shortest = 0;
      for (auto* m : members) {
        if (m->dialing) continue;  // counted when it joined
        start_connect_clock(*m);
        const double left = dial_timeout(*m);
        if (left > 0 && (!(shortest > 0) || left < shortest)) shortest = left;
      }
      if (shortest > 0) dial->second(advertised_dial(shortest));
    }
    // The dials in flight for this pin serve its oldest waiters (a
    // multiplexed one serves them all): their connect timeouts run.
    auto served = h.connecting_by_pin.find(g.pin);
    size_t serving = served == h.connecting_by_pin.end() ? 0 : served->second;
    if (multiplexed && serving) serving = g.waiting;
    for (auto& pr : h.waiting) {
      if (serving == 0) break;
      if (pr->req.origin.pin_id != g.pin) continue;
      --serving;
      if (!pr->dialing) start_connect_clock(*pr);
    }
    // (A later group may hold an older request that is still to get its dial.)
    if (full) short_seq = std::min(short_seq, next_seq());
  }
  if (short_seq != UINT64_MAX) {
    // Woken when a slot frees up or a connection elsewhere goes idle.
    mark_starved(h, short_seq);
    wake_starved();  // in case the slot is left for an origin queued earlier
  }
}

void Pool::open_connection(Host& h, const Origin& dial, double timeout, int version, bool fresh, Dial mode) {
  const bool race = mode == Dial::race;
  const std::string key = *h.key;
  // The pool owns the resolver and engine. Both can hold the dial's
  // callback indefinitely if the engine stops before DNS completes.
  auto weak = weak_from_this();
  std::weak_ptr<ConnOwner> owner = weak;
  const std::string dial_pin = dial.pin_id;
  const bool h3_dial = race || mode == Dial::advertised || (version == 3 && use_h3(h, 3));
  const uint64_t id = ++dial_no_;
  // Counted, unless it doesn't come to a dial.
  struct Count {
    Pool& pool;
    Host& h;
    const std::string& pin;
    const uint64_t id;
    const bool race;
    bool dials = false;
    Count(Pool& p, Host& host, const std::string& pin_id, uint64_t dial_id, bool r)
        : pool(p), h(host), pin(pin_id), id(dial_id), race(r) {
      if (!race) {
        ++h.connecting_by_pin[pin];
        ++h.connecting;
      }
      ++pool.total_conns_;
    }
    ~Count() {
      if (dials) return;
      pool.dials_.erase(id);
      if (!race) pool.uncount_dial(h, pin);
      --pool.total_conns_;
    }
  } count(*this, h, dial_pin, id, race);
  Dialing& record = dials_
                        .try_emplace(id, Dialing{&h,
                                                 dial_pin,
                                                 queue_seq_,
                                                 Clock::now() + timer_duration(timeout),
                                                 race,
                                                 h3_dial && version != 3,
                                                 {},
                                                 {}})
                        .first->second;

  if (h3_dial) {
    uint16_t port = h.origin.port;
    auto it = alt_svc_.find(key);
    if (version != 3 && it != alt_svc_.end()) port = it->second.port;
    // A background race is never abandoned with the origin's dials (it
    // would mark the Alt-Svc endpoint broken): no tag.
    // (A place for what comes back, while nothing has begun.)
    using Dials = decltype(h.h3_dials);
    Dials hurried;
    if (mode == Dial::advertised && !fresh) hurried[dial_pin];
    h.h3_dials.reserve(h.h3_dials.size() + 1);
    auto h3 = connect_h3(io_, dial, port, opts_.quic_tls, opts_.limits, timeout, owner,
                         DnsUse{dns_, race ? std::string() : dial_dns_tag(key)},
                         [weak, id, fresh](std::shared_ptr<ClientConn> c, Error e) {
                           auto self = weak.lock();
                           if (!self) {
                             if (c) end(*c);
                             return;
                           }
                           if (c) c->single_use = fresh;
                           self->on_connected(id, std::move(c), std::move(e));
                         });
    assert(h3.give_up && h3.hurry);  // on the I/O thread
    // (It doesn't fail before this returns.)
    record.h3 = std::move(h3.give_up);
    if (!hurried.empty()) {
      hurried.begin()->second = std::move(h3.hurry);
      h.h3_dials.erase(dial_pin);
      h.h3_dials.merge(hurried);
    }
    count.dials = true;
    ++progress_;
    return;
  }

  ConnectSpec spec;
  spec.origin = dial;
  spec.timeout = timeout;
  spec.happy_eyeballs_delay = opts_.happy_eyeballs_delay;
  spec.local_address = opts_.local_address;
  spec.unix_path = opts_.unix_path;
  spec.proxy = proxy_;
  spec.dns = DnsUse{dns_, dial_dns_tag(key)};
  if (h.origin.secure()) spec.tls = (version == 1 || !opts_.http2) ? opts_.tls_h1 : opts_.tls;
  const bool websocket = mode == Dial::websocket;
  spec.force_tunnel = websocket;  // a proxy tunnels ws:// too, by CONNECT or SOCKS
  const bool via_proxy = spec.proxy != nullptr;
  const bool pinned = !dial.pin.empty();
  // Through a proxy the peer that matters is the tunnel target (pinned: pin[0]).
  std::string tunnel_peer = via_proxy && pinned ? dial.pin.front() : std::string();
  // Out of memory in there: the dial has failed like any other.
  auto make = [version, fresh, websocket, owner, via_proxy, pinned, tunnel_peer](
                  Pool& self, const Origin& origin, const std::shared_ptr<Transport>& t,
                  const std::shared_ptr<const TlsInfo>& info, Error& e) -> std::shared_ptr<ClientConn> {
    bool h2 = (info && info->alpn == "h2") || (!info && version == 2);
    if (version == 2 && !h2) {
      e = Error::make(ErrorKind::protocol, "server does not support HTTP/2");
      return nullptr;
    }
    std::shared_ptr<ClientConn> conn;
    if (websocket) {
      conn = std::make_shared<WebSocketDial>(t, info, origin, owner);
    } else if (h2) {
      conn = make_h2_client_conn(t, info, origin, self.opts_.limits, owner);
      if (!conn) {
        e = Error::make(ErrorKind::internal, "HTTP/2 unavailable");
        return nullptr;
      }
    } else {
      H1ClientOptions o;
      o.limits = self.opts_.limits;
      o.force_close = self.opts_.force_close || fresh;
      // (A pinned origin is tunnelled: see connect_transport.)
      if (!self.opts_.proxy.scheme.empty() && self.opts_.proxy.scheme == "http" && !origin.secure() && !pinned) {
        o.absolute_form = true;
        o.proxy_authorization = self.opts_.proxy.authorization;
      }
      auto c1 = std::make_shared<H1ClientConn>(t, info, origin, std::move(o), owner);
      c1->start();
      conn = c1;
    }
    conn->single_use = fresh;
    if (via_proxy) {
      conn->peer = tunnel_peer;
    } else {
      asio::error_code aec;
      auto peer = asio::ip::make_address(t->remote_address(), aec);
      if (!aec) conn->peer = canonical_address(peer);
    }
    return conn;
  };
  record.tcp = connect_transport(
      io_, std::move(spec),
      [weak, id, make = std::move(make)](std::shared_ptr<Transport> t, std::shared_ptr<const TlsInfo> info, Error e) {
        auto self = weak.lock();
        if (!self) {
          if (t) t->close();
          return;
        }
        std::shared_ptr<ClientConn> conn;
        if (!e) {
          auto at = self->dials_.find(id);
          if (at == self->dials_.end() || self->closed_) {
            e = Error::make(ErrorKind::cancelled, "pool closed");
          } else {
            try {
              conn = make(*self, at->second.host->origin, t, info, e);
            } catch (const std::bad_alloc&) {
              e = no_memory_error();
            }
          }
          if (!conn) t->close();
        }
        self->on_connected(id, std::move(conn), std::move(e));
      });
  count.dials = true;
  ++progress_;
}

void Pool::uncount_dial(Host& h, const std::string& dial_pin) noexcept {
  if (h.connecting) --h.connecting;
  auto cp = h.connecting_by_pin.find(dial_pin);
  if (cp != h.connecting_by_pin.end() && --cp->second == 0) h.connecting_by_pin.erase(cp);
}

void Pool::on_connected(uint64_t id, std::shared_ptr<ClientConn> c, Error err) {
  const auto node = dials_.extract(id);
  if (node.empty() || closed_) {  // given up, by abandon() or with the pool
    if (c) end(*c);
    return;
  }
  const auto& [host, dial_pin, dial_seq, dial_until, race, alt_svc, tcp, h3] = node.mapped();
  Host& h = *host;
  const std::string& key = *h.key;  // (a copy could run out of memory, and nobody would hear of the end)
  if (!race) uncount_dial(h, dial_pin);
  if (alt_svc && !race)
    h.h3_dials.erase(dial_pin);  // (or that of requests which share theirs: it isn't shortened then)
  if (race) {                    // (a dial for a request may end while the race goes on)
    h.h3_racing = false;
    h.race_pause = 0;
  }
  if (c) {
    try {
      c->pool_key = key;
      c->expected_capacity = h.h2_limit;
      h.conns.push_back(c);
    } catch (const std::bad_alloc&) {
      end(*c);
      c = nullptr;
      err = no_memory_error();
    }
  }
  if (err || !c) {
    --total_conns_;
    wake_starved();  // a slot is free: other origins may be waiting for one
    if (err.kind == ErrorKind::cancelled) {
      // Abandoned while resolving (no request waited for it any more): a
      // request queued since then gets its own dial.
      dispatch(h);
      return;
    }
    if (alt_svc) {
      // Alt-Svc endpoint unreachable: forget it, and ignore re-advertisements
      // for a while so every response does not restart a doomed dial.
      alt_svc_.erase(key);
      // Bounded like alt_svc_: expired marks go first; if the map is still
      // full of live ones, an arbitrary one makes room (worst case: one more
      // doomed dial for that origin).
      const auto now = Clock::now();
      if (alt_svc_broken_.size() >= 1024) std::erase_if(alt_svc_broken_, [&](auto& kv) { return kv.second <= now; });
      if (alt_svc_broken_.size() >= 4096 && !alt_svc_broken_.count(key)) alt_svc_broken_.erase(alt_svc_broken_.begin());
      try {
        alt_svc_broken_[key] = now + std::chrono::minutes(5);
      } catch (const std::bad_alloc&) {
        // One more doomed dial at worst.
      }
      dispatch(h);  // (its TCP connection may have closed meanwhile)
      return;
    }
    // Fail the oldest waiting request this dial was for (same pin, already
    // waiting when the dial started): a request pinned elsewhere does not pay
    // for an address it never vetted, nor one queued later for a dial started
    // before it (perhaps for a request long gone, with another's timeout).
    // A dial that ran out its own time was bounded by some waiter's connect
    // timeout: it fails only a waiter a dial serves whose own deadline is up
    // too (within the slack for timers due together). Any other waiter keeps
    // waiting, for another dial: one no dial served yet (still in its pool
    // wait), or one whose own deadline lies clearly later. A new dial is
    // bounded by its waiter's own deadline, so each waiter is spared at most
    // once per dial. (A lookup that gave up earlier is a failure like any
    // other.)
    const auto slack = std::chrono::milliseconds(5);
    const bool timed_out = err.detail == ErrorDetail::connect_timeout && dial_until <= Clock::now() + slack;
    for (auto w = h.waiting.begin(); w != h.waiting.end();) {
      auto pr = *w;
      if (pr->done()) {
        w = h.waiting.erase(w);
        continue;
      }
      if (pr->req.origin.pin_id != dial_pin || pr->queue_seq > dial_seq) {
        ++w;
        continue;
      }
      if (timed_out && (!pr->dialing || (connect_timeout(*pr) > 0 && pr->wait_until > dial_until + slack))) {
        ++w;  // its own time is not up: look for one whose is
        continue;
      }
      h.waiting.erase(w);
      pr->fail(err ? std::move(err) : Error::make(ErrorKind::connect, "connection failed"));
      if (closed_) return;  // by its callback: `h` is gone
      break;
    }
    // That was the last waiter: sibling dials still resolving give up.
    abandon_lookups_if_unwanted(h);
    dispatch(h);
    return;
  }
  if (std::string_view(c->version()) == "2") h.h2_known = true;
  list_idle(*c);
  dispatch(h);
  // Its request is gone: a connection kept for later would not be fresh.
  if (c->single_use && c->dispatched == 0) end(*c);
  // Still idle, its request ended meanwhile: an origin waiting for a slot can evict it.
  if (c->active() == 0) wake_starved();
  if (!reaper_armed_ && opts_.keepalive_expiry > 0) reap_idle();
}

void Pool::conn_available(ClientConn* c) {
  auto it = hosts_.find(c->pool_key);
  if (it == hosts_.end()) return;
  if (one_request(*c) && c->dispatched > 0) {
    // No keep-alive: HTTP/2 and HTTP/3 connections close once their only
    // request ended (HTTP/1.1 closes itself after "Connection: close").
    if (c->active() == 0) end(*c);
    return;
  }
  if (c->active() == 0)
    list_idle(*c);
  else
    unlist_idle(*c);
  dispatch(it->second);
  // Still idle: an origin waiting for a slot can evict it.
  if (c->active() == 0) wake_starved();
}

void Pool::conn_changed(ClientConn* c, bool fewer) {
  auto it = hosts_.find(c->pool_key);
  if (it == hosts_.end()) return;
  if (fewer)
    tell_slots(it->second);
  else
    dispatch(it->second);
}

void Pool::conn_limit(ClientConn* c, size_t requests) {
  auto it = hosts_.find(c->pool_key);
  if (it == hosts_.end()) return;
  Host& h = it->second;
  // Not 0: the server may take a request on a new connection by now, and that connection gets one before it has said.
  const size_t before = std::exchange(h.h2_limit, std::max<size_t>(requests, 1));
  if (h.h2_limit == before) return;
  for (auto& other : h.conns) other->expected_capacity = h.h2_limit;
  // Now, for the connections that have not said their own limit: `c` may have nothing more to report itself.
  if (h.h2_limit > before)
    dispatch(h);
  else
    tell_slots(h);
}

void Pool::conn_closed(ClientConn* c) {
  auto it = hosts_.find(c->pool_key);
  if (it == hosts_.end()) return;
  Host& h = it->second;
  auto& v = h.conns;
  auto pos = std::find_if(v.begin(), v.end(), [c](auto& p) { return p.get() == c; });
  if (pos == v.end()) return;
  unlist_idle(*c);
  v.erase(pos);  // (it keeps itself until this returns)
  --total_conns_;
  dispatch(h);
  wake_starved();  // a slot is free: other origins may be waiting for one
}

void Pool::forget_if_unused(const std::string& key) {
  if (auto it = hosts_.find(key); it != hosts_.end()) forget_if_unused(it->second);
}

void Pool::forget_if_unused(Host& h) {
  if (h.busy || !h.unused()) return;
  forget_starved(h);
  erase_host(hosts_.find(*h.key));
}

void Pool::mark_starved(Host& h, uint64_t seq) {
  if (h.starved_seq == seq) return;
  if (!wake_armed_ && !wake_posted_) arm_wake();
  if (h.starved_seq) {
    auto node = starved_.extract(h.starved_seq);
    node.key() = seq;
    starved_.insert(std::move(node));
  } else {
    starved_.emplace(seq, &h);
  }
  h.starved_seq = seq;
}

void Pool::forget_starved(Host& h) {
  if (h.starved_seq) starved_.erase(std::exchange(h.starved_seq, 0));
}

bool Pool::older_starved(uint64_t seq, const Host& h) const {
  // The oldest starved origin other than `h` (`h` itself is at most second).
  for (auto& [at, host] : starved_) {
    if (at >= seq) return false;
    if (host != &h) return true;
  }
  return false;
}

void Pool::list_idle(ClientConn& c) {
  c.idle_since = Clock::now();
  idle_.splice(idle_.end(), c.idle_listed ? idle_ : c.idle_node, c.idle_pos);
  c.idle_listed = true;
}

void Pool::unlist_idle(ClientConn& c) {
  if (!c.idle_listed) return;
  c.idle_node.splice(c.idle_node.end(), idle_, c.idle_pos);
  c.idle_listed = false;
}

bool Pool::any_idle() {
  // Front first: drop entries that went busy or are closing (amortised O(1)).
  while (!idle_.empty() && (idle_.front()->active() != 0 || !idle_.front()->usable())) unlist_idle(*idle_.front());
  return !idle_.empty();
}

void Pool::wake_starved() {
  // Inside a pass (a dispatch() it runs): the pass itself decides whether
  // another one follows.
  if (closed_ || wake_posted_ || waking_ || starved_.empty()) return;
  wake_posted_ = true;
  // From a later task: callers are inside a connection, a dial callback or dispatch().
  wake_armed_ = false;
  wake_timer_.cancel();
}

void Pool::arm_wake() {
  wake_timer_.expires_at(Clock::time_point::max());
  wake_timer_.async_wait([weak = weak_from_this()](const asio::error_code&) {
    if (auto self = weak.lock()) self->wake_pass();
  });
  wake_armed_ = true;
}

void Pool::wake_pass() {
  wake_posted_ = false;
  if (closed_ || starved_.empty()) return;
  try {
    arm_wake();
  } catch (const std::bad_alloc&) {
    fail_starved();
    return;
  }
  // Oldest waiter first, each origin at most once per pass (one that is
  // still short of a slot marks itself again, for a later pass).
  const uint64_t before = progress_;
  ++wake_no_;
  waking_ = true;
  uint64_t seq = 0;
  for (auto next = starved_.begin(); next != starved_.end(); next = starved_.upper_bound(seq)) {
    if (opts_.max_connections && total_conns_ >= opts_.max_connections && !any_idle() && !find_unwanted()) break;
    seq = next->first;
    Host& h = *next->second;
    if (std::exchange(h.woken, wake_no_) == wake_no_) continue;
    forget_starved(h);
    dispatch(h);
  }
  waking_ = false;
  // Another pass only after this one got something done (a request handed
  // out or a dial opened) and there is still room: never a spin.
  if (progress_ != before && !starved_.empty() &&
      (!opts_.max_connections || total_conns_ < opts_.max_connections || any_idle() || find_unwanted()))
    wake_starved();
}

void Pool::fail_starved() {
  while (!starved_.empty()) {
    Host& h = *starved_.begin()->second;
    forget_starved(h);
    ++h.busy;
    while (fail_waiter(h, true))
      if (closed_) return;  // by a callback: `h` is gone
    release(h);
  }
}

bool Pool::retry(std::shared_ptr<PendingRequest> pr) {
  if (closed_ || pr->done() || pr->cancelled() || pr->head_delivered()) return false;
  // Bytes may have reached the server: only idempotent methods, once.
  // Never sent (or the peer guaranteed it did not process them): a few
  // attempts whatever the method.
  if (pr->sent_any ? (!idempotent(pr->req.method) || pr->retries > 0) : pr->retries >= 3) return false;
  if (pr->req.upload && !pr->req.upload->detach_for_retry()) return false;
  ++pr->retries;
  pr->sent_any = false;
  pr->restart_upload();
  try {
    io_.submit([self = shared_from_this(), pr] { self->enqueue(pr); });
  } catch (const std::bad_alloc&) {
    return false;
  }
  return true;
}

namespace {
std::string_view trim_ows(std::string_view v) {
  while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
  while (!v.empty() && (v.back() == ' ' || v.back() == '\t')) v.remove_suffix(1);
  return v;
}

// Split on `sep` outside double quotes.
std::vector<std::string_view> split_unquoted(std::string_view v, char sep) {
  std::vector<std::string_view> out;
  bool quoted = false;
  size_t start = 0;
  for (size_t i = 0; i < v.size(); ++i) {
    if (v[i] == '"')
      quoted = !quoted;
    else if (v[i] == sep && !quoted) {
      out.push_back(trim_ows(v.substr(start, i - start)));
      start = i + 1;
    }
  }
  out.push_back(trim_ows(v.substr(start)));
  return out;
}
}  // namespace

// RFC 7838: `clear`, or a list of `proto="[host]:port"; ma=N; persist=1`.
// Only same-host "h3" alternatives are used.
void Pool::alt_svc(const Origin& o, const std::string& value) try {
  if (!opts_.http3 || !o.secure()) return;
  const std::string key = o.key();
  const auto now = Clock::now();
  if (trim_ows(value) == "clear") {
    alt_svc_.erase(key);
    return;
  }
  if (auto b = alt_svc_broken_.find(key); b != alt_svc_broken_.end()) {
    if (b->second > now) return;
    alt_svc_broken_.erase(b);
  }
  for (auto entry : split_unquoted(value, ',')) {
    auto params = split_unquoted(entry, ';');
    std::string_view alt = params[0];
    size_t eq = alt.find('=');
    if (eq == std::string_view::npos || trim_ows(alt.substr(0, eq)) != "h3") continue;
    std::string_view auth = trim_ows(alt.substr(eq + 1));
    if (auth.size() < 2 || auth.front() != '"' || auth.back() != '"') continue;
    auth = auth.substr(1, auth.size() - 2);
    size_t colon = auth.rfind(':');
    if (colon == std::string_view::npos) continue;
    std::string_view host = auth.substr(0, colon);
    if (!host.empty() && !iequals(host, o.host)) continue;  // only same-host alternatives
    uint16_t port = 0;
    auto r = std::from_chars(auth.data() + colon + 1, auth.data() + auth.size(), port);
    if (r.ec != std::errc() || r.ptr != auth.data() + auth.size() || port == 0) continue;
    uint32_t ma = 86400;
    for (size_t i = 1; i < params.size(); ++i) {
      std::string_view p = params[i];
      if (p.size() > 3 && p.substr(0, 3) == "ma=") {
        uint32_t v = 0;
        auto rr = std::from_chars(p.data() + 3, p.data() + p.size(), v);
        if (rr.ec == std::errc()) ma = std::min<uint32_t>(v, 7 * 86400);
      }
    }
    if (ma == 0) {
      alt_svc_.erase(key);
      return;
    }
    // Bound the cache: drop expired entries before adding new origins.
    if (alt_svc_.size() >= 1024) std::erase_if(alt_svc_, [&](auto& kv) { return kv.second.expires <= now; });
    if (alt_svc_.size() < 4096 || alt_svc_.count(key)) alt_svc_[key] = AltSvc{port, now + std::chrono::seconds(ma)};
    return;  // first usable h3 alternative wins
  }
} catch (const std::bad_alloc&) {
  // The next response says it again.
}

void Pool::reap_idle() {
  reaper_armed_ = false;
  if (closed_) return;
  auto now = Clock::now();
  auto expiry = timer_duration(opts_.keepalive_expiry);
  std::vector<std::shared_ptr<ClientConn>> victims;
  bool any = false;
  try {
    for (auto& [k, h] : hosts_) {
      for (auto& c : h.conns) {
        any = true;
        if (c->active() == 0 && now - c->idle_since > expiry) victims.push_back(c);
      }
    }
  } catch (const std::bad_alloc&) {
    // The others the next time.
  }
  for (auto& c : victims) end(*c);
  if (!any) return;
  try {
    reaper_.expires_after(std::max<Clock::duration>(expiry / 2, std::chrono::milliseconds(500)));
    std::weak_ptr<Pool> weak = shared_from_this();
    reaper_.async_wait([weak](const asio::error_code& ec) {
      if (ec) return;
      if (auto s = weak.lock()) s->reap_idle();
    });
    reaper_armed_ = true;
  } catch (const std::bad_alloc&) {
    // With the next connection.
  }
}

void Pool::fail_waiting(Host& h, const Error& e) {
  while (!h.waiting.empty()) {
    auto pr = std::move(h.waiting.front());
    h.waiting.pop_front();
    pr->fail(e.copy());
  }
}

void Pool::close(std::function<void()> done) {
  // Also if the task goes unrun: a stopped loop refuses it or drops it, and whoever waits for `done`
  // would wait for nothing.
  tell_once<>(done, [](std::function<void()>& untold) { untold(); });
  std::function<void()> fn = [self = shared_from_this(), done = std::move(done)] {
    // With the close, also if that throws: not with the other tasks that the loop took beside it.
    struct Now {
      const std::function<void()>& done;
      ~Now() {
        if (done) done();
      }
    } now{done};
    self->end_all(Error::make(ErrorKind::closed, "client closed"));
  };
  if (io_.in_thread()) {
    fn();
    return;
  }
  io_.try_submit(std::move(fn));  // the only one that has it: `done` is called with the task, not here
}

void Pool::end_all(const Error& why) {
  if (closed_) return;
  closed_ = true;
  reaper_.cancel();
  queue_alarm_.cancel();
  wake_timer_.cancel();
  starved_.clear();
  for (auto& [id, dial] : std::exchange(dials_, {}))
    if (dial.race) dial.h3();
  for (auto& [k, h] : hosts_)
    for (auto& c : h.conns) unlist_idle(*c);
  try {
    if (dns_) dns_->close();  // ends every lookup: their dials fail and are dropped
  } catch (const std::bad_alloc&) {
    // The rest end with their timeouts.
  }
  if (queue_) queue_->close(why);
  // Out of the pool first: what they say while they end finds nothing to do.
  auto hosts = std::exchange(hosts_, {});
  count_origins();
  for (auto& [k, h] : hosts) fail_waiting(h, why);
  for (auto& [k, h] : hosts) {
    total_conns_ -= h.conns.size();
    if (h.told != Host::Told{}) slots_->connections(k, 0, 0);
    // From Engine::stop() this is another thread than the loop's, and close() only queues a task
    // there, which the stop drops: the connection then ends with what the loop held for it.
    for (auto& c : h.conns) end(*c);
  }
}

RequestHandlePtr Pool::websocket(ClientRequest req, WsOptions opts, WsConnectCb cb) {
  if (req.origin.scheme == "ws") req.origin.scheme = "http";
  if (req.origin.scheme == "wss") req.origin.scheme = "https";
  req.version = 1;
  req.fresh_connection = true;
  req.stream = false;
  req.total_timeout = 0;
  auto opening = std::make_shared<WebSocketOpening>();
  opening->opts = opts;
  if (auto& limit = opts_.websocket_limit) {
    opening->place = limit->take();
    if (!opening->place) {
      cb({}, Error::make(ErrorKind::internal,
                         "too many open WebSockets (max_websockets=" + std::to_string(limit->max()) + ")",
                         ErrorDetail::websocket_limit));
      return std::make_shared<RequestHandle>();
    }
  }
  req.websocket = opening;
  // Weak: a request that waits must not keep a stopped engine.
  auto handle = request(std::move(req), [opening, engine = std::weak_ptr<Engine>(engine_), cb = std::move(cb)](
                                            std::shared_ptr<ClientResponse>, Error e) {
    if (auto& ws = opening->result.ws) {
      if (auto alive = engine.lock()) {
        ws->set_keepalive(std::move(alive));  // the application may hold it past the client's end
      } else {                                // its last owner waits for this very thread to end
        std::exchange(ws, nullptr)->abort();
        if (!e) e = Error::make(ErrorKind::cancelled, "request abandoned");
      }
    }
    if (auto& ws = opening->result.ws; ws && !opening->deliver(ws)) {
      std::exchange(ws, nullptr)->abort();
      if (!e) e = Error::make(ErrorKind::cancelled, "request cancelled");
    }
    if (e && opening->place) opening->place->leave();  // before the caller learns of it, and opens the next one
    cb(std::move(opening->result), std::move(e));
  });
  handle->opening_ = std::move(opening);
  return handle;
}

RequestHandlePtr Pool::resolve(std::string host, double timeout, DnsCb cb) {
  auto self = shared_from_this();
  auto handle = std::make_shared<RequestHandle>();
  handle->pool_ = self;
  io_.submit([self, handle, host = std::move(host), timeout, cb = std::move(cb)]() mutable {
    if (self->closed_) {
      cb({}, Error::make(ErrorKind::closed, "client is closed"));
      return;
    }
    if (handle->cancelled_) {
      cb({}, Error::make(ErrorKind::cancelled, "DNS lookup cancelled"));
      return;
    }
    if (!self->dns_) {
      cb({}, Error::make(ErrorKind::invalid, "no native resolver configured"));
      return;
    }
    handle->dns_ = self->dns_->resolve(host, timeout, std::move(cb));
  });
  return handle;
}

}  // namespace wh
