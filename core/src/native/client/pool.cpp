#include "client/pool.hpp"

#include <algorithm>
#include <charconv>

#include "http1/client_conn.hpp"
#include "http2/client_conn.hpp"
#include "http3/client_conn.hpp"

namespace wh {

namespace {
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
  return std::shared_ptr<Pool>(new Pool(std::move(engine), std::move(opts)));
}

Pool::Pool(std::shared_ptr<Engine> engine, PoolOptions opts)
    : engine_(std::move(engine)), io_(engine_->next()), opts_(std::move(opts)), reaper_(io_.context()) {}

Pool::~Pool() = default;

void RequestHandle::cancel() {
  auto pool = pool_.lock();
  if (!pool) return;
  pool->io_.submit([pool, h = shared_from_this()] { pool->cancel(*h); });
}

void Pool::cancel(RequestHandle& h) {
  if (h.cancelled_) return;
  h.cancelled_ = true;
  if (auto t = h.transport_.lock()) t->close();  // WebSocket handshake: fails it
  auto pr = h.pr_.lock();
  if (!pr || pr->done()) return;
  // Still queued for a connection: leave the queue (frees the slot it would
  // have taken and keeps the connection math honest).
  auto hit = hosts_.find(pr->req.origin.key());
  if (hit != hosts_.end()) {
    auto& w = hit->second.waiting;
    w.erase(std::remove(w.begin(), w.end(), pr), w.end());
  }
  pr->cancel();
}

RequestHandlePtr Pool::request(ClientRequest req, ResponseCb user_cb) {
  auto self = shared_from_this();
  auto handle = std::make_shared<RequestHandle>();
  handle->pool_ = self;
  inflight_.fetch_add(1, std::memory_order_relaxed);
  // Counts requests until their response head (or error) is delivered.
  ResponseCb cb = [self, user_cb = std::move(user_cb)](std::shared_ptr<ClientResponse> r, Error e) {
    self->inflight_.fetch_sub(1, std::memory_order_relaxed);
    user_cb(std::move(r), std::move(e));
  };
  io_.submit([self, handle, req = std::move(req), cb = std::move(cb)]() mutable {
    if (self->closed_) {
      cb(nullptr, Error::make(ErrorKind::closed, "client is closed"));
      return;
    }
    if (handle->cancelled_) {
      cb(nullptr, Error::make(ErrorKind::cancelled, "request cancelled"));
      return;
    }
    if (req.origin.scheme != "http" && req.origin.scheme != "https") {
      cb(nullptr, Error::make(ErrorKind::invalid, "unsupported URL scheme: " + req.origin.scheme));
      return;
    }
    if (!is_token(req.method)) {
      cb(nullptr, Error::make(ErrorKind::invalid, "invalid HTTP method"));
      return;
    }
    if (Error e = check_target_and_host(req)) {
      cb(nullptr, std::move(e));
      return;
    }
    if (req.version == 3 && !self->opts_.proxy.scheme.empty()) {
      cb(nullptr, Error::make(ErrorKind::invalid, "HTTP/3 cannot be used through a proxy"));
      return;
    }
    if (req.origin.secure() && !self->opts_.tls) {
      cb(nullptr, Error::make(ErrorKind::invalid, "no TLS context configured"));
      return;
    }
    auto pr = std::make_shared<PendingRequest>(self->io_, std::move(req), std::move(cb));
    handle->pr_ = pr;
    self->enqueue(std::move(pr));
  });
  return handle;
}

void Pool::enqueue(std::shared_ptr<PendingRequest> pr) {
  const std::string key = pr->req.origin.key();
  auto [it, inserted] = hosts_.try_emplace(key);
  Host& h = it->second;
  if (inserted) h.origin = pr->req.origin;
  pr->set_abort(nullptr);  // re-queued: the previous connection's hook is stale
  // Pool timeout while waiting for a connection.
  std::weak_ptr<Pool> weak = shared_from_this();
  std::weak_ptr<PendingRequest> wpr = pr;
  pr->deadline.on_expire([weak, wpr, key] {
    auto self = weak.lock();
    auto p = wpr.lock();
    if (!self || !p || p->sent_any) return;
    auto hit = self->hosts_.find(key);
    if (hit != self->hosts_.end()) {
      auto& w = hit->second.waiting;
      w.erase(std::remove(w.begin(), w.end(), p), w.end());
    }
    p->fail(Error::make(ErrorKind::timeout, "timed out waiting for a connection (pool timeout)", ErrorDetail::pool_timeout));
  });
  // Connect + pool waiting time are bounded by pool_timeout + connect_timeout.
  pr->deadline.expire_after(pr->req.pool_timeout + pr->req.connect_timeout);
  h.waiting.push_back(std::move(pr));
  dispatch(h);
}

bool Pool::use_h3(const Host& h, int version) const {
  if (!h.origin.secure() || !opts_.quic_tls) return false;
  if (version == 3) return true;
  if (version != 0 || !opts_.http3) return false;
  if (!opts_.proxy.scheme.empty()) return false;
  auto it = alt_svc_.find(h.origin.key());
  return it != alt_svc_.end() && it->second.expires > Clock::now();
}

void Pool::dispatch(Host& h) {
  if (closed_) return;
  // Alt-Svc advertised HTTP/3 while we already talk TCP to this origin: dial
  // QUIC in the background and keep using the TCP connection meanwhile.
  if (!h.h3_racing && !h.conns.empty() && !h.waiting.empty() && h.waiting.front()->req.version == 0 &&
      use_h3(h, 0) &&
      std::none_of(h.conns.begin(), h.conns.end(), [](auto& c) { return std::string_view(c->version()) == "3"; })) {
    h.h3_racing = true;
    open_connection(h, 0, Dial::race);
  }
  while (!h.waiting.empty()) {
    auto pr = h.waiting.front();
    if (pr->done()) {
      h.waiting.pop_front();
      continue;
    }
    int want = pr->req.version;
    ClientConn* best = nullptr;
    for (auto& c : h.conns) {
      if (!c->usable() || c->active() >= c->capacity()) continue;
      if (want == 1 && std::string_view(c->version()) != "1.1") continue;
      if (want == 2 && std::string_view(c->version()) != "2") continue;
      if (want == 3 && std::string_view(c->version()) != "3") continue;
      // Preference: HTTP/3 > other multiplexed > HTTP/1.1.
      auto rank = [](const ClientConn* x) {
        return std::string_view(x->version()) == "3" ? 2 : x->multiplexed() ? 1 : 0;
      };
      if (!best || rank(c.get()) > rank(best)) best = c.get();
      if (rank(best) == 2) break;
    }
    if (best) {
      h.waiting.pop_front();
      best->submit(std::move(pr));
      continue;
    }
    break;
  }
  if (h.waiting.empty()) return;

  // Need more connections.
  // While HTTP/3 is only being raced in the background, size the TCP side as
  // if it did not exist: requests must not queue behind a QUIC dial.
  const int front_version = h.waiting.front()->req.version;
  const Dial mode = h.h3_racing && front_version != 3 ? Dial::tcp : Dial::auto_;
  size_t want_new;
  if (h.h2_known || (mode == Dial::auto_ && use_h3(h, front_version)))
    want_new = h.connecting == 0 ? 1 : 0;  // one multiplexed connection is enough
  else
    want_new = h.waiting.size() > h.connecting ? h.waiting.size() - h.connecting : 0;
  while (want_new-- > 0) {
    size_t host_total = h.conns.size() + h.connecting;
    if (opts_.max_connections_per_host && host_total >= opts_.max_connections_per_host) break;
    if (opts_.max_connections && total_conns_ >= opts_.max_connections) {
      // Evict an idle connection of another host, if any.
      std::shared_ptr<ClientConn> victim;
      for (auto& [k, other] : hosts_) {
        if (&other == &h) continue;
        for (auto& c : other.conns)
          if (c->active() == 0 && (!victim || c->idle_since < victim->idle_since)) victim = c;
      }
      if (!victim) break;
      victim->close();
      if (opts_.max_connections && total_conns_ >= opts_.max_connections) break;
    }
    open_connection(h, front_version, mode);
  }
}

void Pool::open_connection(Host& h, int version, Dial mode) {
  const bool race = mode == Dial::race;
  if (!race) ++h.connecting;
  ++total_conns_;
  std::string key = h.origin.key();
  auto self = shared_from_this();
  std::weak_ptr<ConnOwner> owner = std::static_pointer_cast<ConnOwner>(self);
  double timeout = h.waiting.empty() ? 10.0 : h.waiting.front()->req.connect_timeout;

  if (mode != Dial::tcp && use_h3(h, version)) {
    uint16_t port = h.origin.port;
    auto it = alt_svc_.find(key);
    if (version != 3 && it != alt_svc_.end()) port = it->second.port;
    connect_h3(io_, h.origin, port, opts_.quic_tls, opts_.limits, timeout, owner,
               [self, key, version, race](std::shared_ptr<ClientConn> c, Error e) {
                 // 3 = HTTP/3 forced by the request, 13 = chosen via Alt-Svc
                 self->on_connected(key, std::move(c), std::move(e), version == 3 ? 3 : 13, race);
               });
    return;
  }

  ConnectSpec spec;
  spec.origin = h.origin;
  spec.timeout = timeout;
  spec.happy_eyeballs_delay = opts_.happy_eyeballs_delay;
  spec.local_address = opts_.local_address;
  spec.proxy = opts_.proxy.scheme.empty() ? nullptr : &opts_.proxy;
  if (h.origin.secure()) spec.tls = (version == 1 || !opts_.http2) ? opts_.tls_h1 : opts_.tls;
  connect_transport(io_, std::move(spec),
                    [self, key, version, owner](std::shared_ptr<Transport> t, std::shared_ptr<const TlsInfo> info, Error e) {
                      if (e) {
                        self->on_connected(key, nullptr, std::move(e), version, false);
                        return;
                      }
                      auto hit = self->hosts_.find(key);
                      if (hit == self->hosts_.end() || self->closed_) {
                        t->close();
                        self->on_connected(key, nullptr, Error::make(ErrorKind::cancelled, "pool closed"), version, false);
                        return;
                      }
                      const Origin& origin = hit->second.origin;
                      bool h2 = (info && info->alpn == "h2") || (!info && version == 2);
                      if (version == 2 && !h2) {
                        t->close();
                        self->on_connected(key, nullptr, Error::make(ErrorKind::protocol, "server does not support HTTP/2"), version, false);
                        return;
                      }
                      std::shared_ptr<ClientConn> conn;
                      if (h2) {
                        conn = make_h2_client_conn(t, info, origin, self->opts_.limits, owner);
                        if (!conn) {
                          t->close();
                          self->on_connected(key, nullptr, Error::make(ErrorKind::internal, "HTTP/2 unavailable"), version, false);
                          return;
                        }
                      } else {
                        H1ClientOptions o;
                        o.limits = self->opts_.limits;
                        // (A pinned origin is tunnelled: see connect_transport.)
                        if (!self->opts_.proxy.scheme.empty() && self->opts_.proxy.scheme == "http" && !origin.secure() &&
                            origin.pin.empty()) {
                          o.absolute_form = true;
                          o.proxy_authorization = self->opts_.proxy.authorization;
                        }
                        auto c1 = std::make_shared<H1ClientConn>(t, info, origin, std::move(o), owner);
                        c1->start();
                        conn = c1;
                      }
                      self->on_connected(key, std::move(conn), {}, version, false);
                    });
}

void Pool::on_connected(const std::string& key, std::shared_ptr<ClientConn> c, Error err, int version,
                        bool race) {
  auto it = hosts_.find(key);
  if (it == hosts_.end()) {
    if (c) c->close();
    return;
  }
  Host& h = it->second;
  if (!race && h.connecting) --h.connecting;
  bool h3_auto = version == 13;  // HTTP/3 chosen through Alt-Svc
  if (h3_auto) h.h3_racing = false;
  if (err || !c) {
    --total_conns_;
    if (closed_) return;
    if (h3_auto) {
      // Alt-Svc endpoint unreachable: forget it, and ignore re-advertisements
      // for a while so every response does not restart a doomed dial.
      alt_svc_.erase(key);
      // Bounded like alt_svc_: expired marks go first; if the map is still
      // full of live ones, an arbitrary one makes room (worst case: one more
      // doomed dial for that origin).
      const auto now = Clock::now();
      if (alt_svc_broken_.size() >= 1024)
        std::erase_if(alt_svc_broken_, [&](auto& kv) { return kv.second <= now; });
      if (alt_svc_broken_.size() >= 4096 && !alt_svc_broken_.count(key))
        alt_svc_broken_.erase(alt_svc_broken_.begin());
      alt_svc_broken_[key] = now + std::chrono::minutes(5);
      dispatch(h);
      return;
    }
    // Fail the oldest waiting request that has not started yet.
    while (!h.waiting.empty()) {
      auto pr = h.waiting.front();
      h.waiting.pop_front();
      if (pr->done()) continue;
      pr->fail(err ? err : Error::make(ErrorKind::connect, "connection failed"));
      break;
    }
    dispatch(h);
    return;
  }
  if (closed_) {
    c->close();
    return;
  }
  if (std::string_view(c->version()) == "2") h.h2_known = true;
  c->idle_since = Clock::now();
  h.conns.push_back(std::move(c));
  dispatch(h);
  if (!reaper_armed_ && opts_.keepalive_expiry > 0) reap_idle();
}

void Pool::conn_available(ClientConn* c) {
  auto it = hosts_.find(c->origin.key());
  if (it == hosts_.end()) return;
  if (c->active() == 0) c->idle_since = Clock::now();
  dispatch(it->second);
}

void Pool::conn_closed(ClientConn* c) {
  auto it = hosts_.find(c->origin.key());
  if (it == hosts_.end()) return;
  Host& h = it->second;
  auto& v = h.conns;
  auto pos = std::find_if(v.begin(), v.end(), [c](auto& p) { return p.get() == c; });
  if (pos == v.end()) return;
  // Keep the object alive until we return: the caller is inside it.
  auto keep = *pos;
  v.erase(pos);
  --total_conns_;
  io_.submit([keep] {});
  if (!closed_) dispatch(h);
  if (v.empty() && h.waiting.empty() && h.connecting == 0) hosts_.erase(it);
}

bool Pool::retry(std::shared_ptr<PendingRequest> pr) {
  if (closed_ || pr->done() || pr->cancelled() || pr->head_delivered()) return false;
  // Bytes may have reached the server: only idempotent methods, once.
  // Never sent (or the peer guaranteed it did not process them): a few
  // attempts whatever the method.
  if (pr->sent_any ? (!idempotent(pr->req.method) || pr->retries > 0) : pr->retries >= 3) return false;
  ++pr->retries;
  pr->sent_any = false;
  io_.submit([self = shared_from_this(), pr] { self->enqueue(pr); });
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
    if (v[i] == '"') quoted = !quoted;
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
void Pool::alt_svc(const Origin& o, const std::string& value) {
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
    if (alt_svc_.size() < 4096 || alt_svc_.count(key))
      alt_svc_[key] = AltSvc{port, now + std::chrono::seconds(ma)};
    return;  // first usable h3 alternative wins
  }
}

void Pool::reap_idle() {
  reaper_armed_ = false;
  if (closed_) return;
  auto now = Clock::now();
  auto expiry = std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double>(opts_.keepalive_expiry));
  std::vector<std::shared_ptr<ClientConn>> victims;
  bool any = false;
  for (auto& [k, h] : hosts_) {
    for (auto& c : h.conns) {
      any = true;
      if (c->active() == 0 && now - c->idle_since > expiry) victims.push_back(c);
    }
  }
  for (auto& c : victims) c->close();
  if (any || !victims.empty()) {
    reaper_armed_ = true;
    reaper_.expires_after(std::max<Clock::duration>(expiry / 2, std::chrono::milliseconds(500)));
    std::weak_ptr<Pool> weak = shared_from_this();
    reaper_.async_wait([weak](const asio::error_code& ec) {
      if (ec) return;
      if (auto s = weak.lock()) s->reap_idle();
    });
  }
}

void Pool::fail_waiting(Host& h, const Error& e) {
  auto waiting = std::move(h.waiting);
  h.waiting.clear();
  for (auto& pr : waiting) pr->fail(e);
}

void Pool::close(std::function<void()> done) {
  auto self = shared_from_this();
  auto fn = [self, done = std::move(done)] {
    struct Notify {
      const std::function<void()>& d;
      ~Notify() {
        if (d) d();
      }
    } notify{done};
    if (self->closed_) return;
    self->closed_ = true;
    self->reaper_.cancel();
    std::vector<std::shared_ptr<ClientConn>> all;
    for (auto& [k, h] : self->hosts_) {
      self->fail_waiting(h, Error::make(ErrorKind::closed, "client closed"));
      for (auto& c : h.conns) all.push_back(c);
    }
    for (auto& c : all) c->close();
    self->hosts_.clear();
  };
  if (io_.in_thread())
    fn();
  else
    io_.submit(fn);
}

void Pool::resolve(std::string host, uint16_t port, double timeout, ResolveCb cb) {
  struct Lookup {
    explicit Lookup(IoThread& io) : resolver(io.context()), timer(io.context()) {}
    tcp::resolver resolver;
    asio::steady_timer timer;
    ResolveCb cb;
    std::string host;
    void finish(std::vector<std::string> out, Error e) {
      if (!cb) return;
      auto f = std::move(cb);
      cb = nullptr;
      timer.cancel();
      resolver.cancel();
      f(std::move(out), std::move(e));
    }
  };
  auto self = shared_from_this();
  io_.submit([self, host = std::move(host), port, timeout, cb = std::move(cb)]() mutable {
    auto l = std::make_shared<Lookup>(self->io_);
    l->cb = std::move(cb);
    l->host = std::move(host);
    if (self->closed_) {
      l->finish({}, Error::make(ErrorKind::closed, "client is closed"));
      return;
    }
    if (l->host.empty() || !valid_authority(l->host)) {
      l->finish({}, Error::make(ErrorKind::invalid, "invalid host"));
      return;
    }
    l->timer.expires_after(std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double>(timeout)));
    l->timer.async_wait([l](const asio::error_code& ec) {
      if (!ec)
        l->finish({}, Error::make(ErrorKind::timeout, "timed out resolving " + l->host, ErrorDetail::connect_timeout));
    });
    l->resolver.async_resolve(l->host, std::to_string(port),
                              [l](const asio::error_code& ec, tcp::resolver::results_type res) {
                                if (ec || res.empty()) {
                                  l->finish({}, Error::make(ErrorKind::connect,
                                                            "cannot resolve " + l->host + ": " +
                                                                (ec ? ec.message() : "no addresses")));
                                  return;
                                }
                                std::vector<std::string> out;
                                for (auto& e : res) {
                                  auto a = e.endpoint().address();
                                  if (a.is_v6() && a.to_v6().is_v4_mapped())
                                    a = asio::ip::make_address_v4(asio::ip::v4_mapped, a.to_v6());
                                  auto s = a.to_string();
                                  if (std::find(out.begin(), out.end(), s) == out.end()) out.push_back(std::move(s));
                                  if (out.size() >= kMaxPinnedAddresses) break;
                                }
                                l->finish(std::move(out), {});
                              });
  });
}

RequestHandlePtr Pool::websocket(ClientRequest req, WsOptions opts, WsConnectCb cb) {
  auto self = shared_from_this();
  auto handle = std::make_shared<RequestHandle>();
  handle->pool_ = self;
  io_.submit([self, handle, req = std::move(req), opts, cb = std::move(cb)]() mutable {
    if (self->closed_) {
      cb({}, Error::make(ErrorKind::closed, "client is closed"));
      return;
    }
    if (handle->cancelled_) {
      cb({}, Error::make(ErrorKind::cancelled, "websocket connect cancelled"));
      return;
    }
    const std::string& scheme = req.origin.scheme;
    if (scheme != "ws" && scheme != "wss" && scheme != "http" && scheme != "https") {
      cb({}, Error::make(ErrorKind::invalid, "unsupported URL scheme: " + scheme));
      return;
    }
    if (Error e = check_target_and_host(req)) {
      cb({}, std::move(e));
      return;
    }
    ConnectSpec spec;
    spec.origin = req.origin;
    spec.timeout = req.connect_timeout;
    spec.happy_eyeballs_delay = self->opts_.happy_eyeballs_delay;
    spec.local_address = self->opts_.local_address;
    // Proxies tunnel WebSockets via CONNECT/SOCKS for both ws and wss.
    std::shared_ptr<ProxyOptions> pxp;
    if (!self->opts_.proxy.scheme.empty()) {
      pxp = std::make_shared<ProxyOptions>(self->opts_.proxy);
      spec.proxy = pxp.get();
      spec.force_tunnel = true;
    }
    bool secure = req.origin.scheme == "wss" || req.origin.scheme == "https";
    req.origin.scheme = secure ? "https" : "http";
    spec.origin = req.origin;
    if (secure) {
      if (!self->opts_.tls_h1) {
        cb({}, Error::make(ErrorKind::invalid, "no TLS context configured"));
        return;
      }
      spec.tls = self->opts_.tls_h1;
    }
    connect_transport(self->io_, std::move(spec),
                      [self, handle, pxp, req = std::move(req), opts, cb = std::move(cb)](
                          std::shared_ptr<Transport> t, std::shared_ptr<const TlsInfo> info, Error e) mutable {
                        if (e) {
                          cb({}, std::move(e));
                          return;
                        }
                        if (handle->cancelled_) {
                          t->close();
                          cb({}, Error::make(ErrorKind::cancelled, "websocket connect cancelled"));
                          return;
                        }
                        handle->transport_ = t;
                        h1_websocket_handshake(t, info, req, opts,
                                               [handle, cb = std::move(cb)](std::shared_ptr<WebSocket> ws,
                                                                    std::shared_ptr<ClientResponse> resp,
                                                                    std::string ext, Error err) {
                                                 handle->transport_.reset();
                                                 WsConnectResult r;
                                                 r.ws = std::move(ws);
                                                 r.response = std::move(resp);
                                                 r.extensions = std::move(ext);
                                                 if (r.response) {
                                                   for (auto& [k, v] : r.response->headers)
                                                     if (iequals(k, "sec-websocket-protocol")) r.subprotocol = v;
                                                 }
                                                 // RFC 6455 4.1: the server selects one token.
                                                 if (!err && !r.subprotocol.empty() && !is_token(r.subprotocol)) {
                                                   if (r.ws) r.ws->abort();
                                                   r.ws = nullptr;
                                                   err = Error::make(ErrorKind::protocol,
                                                                     "invalid Sec-WebSocket-Protocol in handshake response: " +
                                                                         printable(r.subprotocol, 64));
                                                 }
                                                 if (!err && handle->cancelled_) {
                                                   if (r.ws) r.ws->abort();
                                                   r.ws = nullptr;
                                                   err = Error::make(ErrorKind::cancelled, "websocket connect cancelled");
                                                 }
                                                 cb(std::move(r), std::move(err));
                                               });
                      });
  });
  return handle;
}

}  // namespace wh
