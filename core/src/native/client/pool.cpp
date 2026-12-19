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
}  // namespace

std::shared_ptr<Pool> Pool::create(std::shared_ptr<Engine> engine, PoolOptions opts) {
  return std::shared_ptr<Pool>(new Pool(std::move(engine), std::move(opts)));
}

Pool::Pool(std::shared_ptr<Engine> engine, PoolOptions opts)
    : engine_(std::move(engine)), io_(engine_->next()), opts_(std::move(opts)), reaper_(io_.context()) {}

Pool::~Pool() = default;

void Pool::request(ClientRequest req, ResponseCb user_cb) {
  auto self = shared_from_this();
  inflight_.fetch_add(1, std::memory_order_relaxed);
  // Counts requests until their response head (or error) is delivered.
  ResponseCb cb = [self, user_cb = std::move(user_cb)](std::shared_ptr<ClientResponse> r, Error e) {
    self->inflight_.fetch_sub(1, std::memory_order_relaxed);
    user_cb(std::move(r), std::move(e));
  };
  io_.submit([self, req = std::move(req), cb = std::move(cb)]() mutable {
    if (self->closed_) {
      cb(nullptr, Error::make(ErrorKind::closed, "client is closed"));
      return;
    }
    if (req.origin.scheme != "http" && req.origin.scheme != "https") {
      cb(nullptr, Error::make(ErrorKind::invalid, "unsupported URL scheme: " + req.origin.scheme));
      return;
    }
    // Protocol-independent request-line checks: HTTP/2 and HTTP/3 carry these
    // in pseudo-headers, and an intermediary downgrading to HTTP/1 would
    // otherwise split the request on CR/LF/space.
    if (!is_token(req.method)) {
      cb(nullptr, Error::make(ErrorKind::invalid, "invalid HTTP method"));
      return;
    }
    if (req.target.empty() || (req.target.front() != '/' && req.target != "*") ||
        std::any_of(req.target.begin(), req.target.end(),
                    [](char c) { return static_cast<unsigned char>(c) <= 0x20 || c == 0x7f; })) {
      cb(nullptr, Error::make(ErrorKind::invalid, "invalid request target (whitespace or control characters)"));
      return;
    }
    if (req.origin.host.empty() || !valid_authority(req.origin.host)) {
      cb(nullptr, Error::make(ErrorKind::invalid, "invalid host"));
      return;
    }
    if (req.origin.secure() && !self->opts_.tls) {
      cb(nullptr, Error::make(ErrorKind::invalid, "no TLS context configured"));
      return;
    }
    auto pr = std::make_shared<PendingRequest>(self->io_, std::move(req), std::move(cb));
    self->enqueue(std::move(pr));
  });
}

void Pool::enqueue(std::shared_ptr<PendingRequest> pr) {
  const std::string key = pr->req.origin.key();
  auto [it, inserted] = hosts_.try_emplace(key);
  Host& h = it->second;
  if (inserted) h.origin = pr->req.origin;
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
    p->fail(Error::make(ErrorKind::timeout, "timed out waiting for a connection (pool timeout)"));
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
    open_connection(h, 0);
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
  size_t want_new;
  if (h.h2_known || use_h3(h, h.waiting.front()->req.version))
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
    open_connection(h, h.waiting.front()->req.version);
  }
}

void Pool::open_connection(Host& h, int version) {
  ++h.connecting;
  ++total_conns_;
  std::string key = h.origin.key();
  auto self = shared_from_this();
  std::weak_ptr<ConnOwner> owner = std::static_pointer_cast<ConnOwner>(self);
  double timeout = h.waiting.empty() ? 10.0 : h.waiting.front()->req.connect_timeout;

  if (use_h3(h, version)) {
    uint16_t port = h.origin.port;
    auto it = alt_svc_.find(key);
    if (version != 3 && it != alt_svc_.end()) port = it->second.port;
    connect_h3(io_, h.origin, port, opts_.quic_tls, opts_.limits, timeout, owner,
               [self, key, version](std::shared_ptr<ClientConn> c, Error e) {
                 // 3 = HTTP/3 forced by the request, 13 = chosen via Alt-Svc
                 self->on_connected(key, std::move(c), std::move(e), version == 3 ? 3 : 13);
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
                        self->on_connected(key, nullptr, std::move(e), version);
                        return;
                      }
                      auto hit = self->hosts_.find(key);
                      if (hit == self->hosts_.end() || self->closed_) {
                        t->close();
                        self->on_connected(key, nullptr, Error::make(ErrorKind::cancelled, "pool closed"), version);
                        return;
                      }
                      const Origin& origin = hit->second.origin;
                      bool h2 = (info && info->alpn == "h2") || (!info && version == 2);
                      if (version == 2 && !h2) {
                        t->close();
                        self->on_connected(key, nullptr, Error::make(ErrorKind::protocol, "server does not support HTTP/2"), version);
                        return;
                      }
                      std::shared_ptr<ClientConn> conn;
                      if (h2) {
                        conn = make_h2_client_conn(t, info, origin, self->opts_.limits, owner);
                        if (!conn) {
                          t->close();
                          self->on_connected(key, nullptr, Error::make(ErrorKind::internal, "HTTP/2 unavailable"), version);
                          return;
                        }
                      } else {
                        H1ClientOptions o;
                        o.limits = self->opts_.limits;
                        if (!self->opts_.proxy.scheme.empty() && self->opts_.proxy.scheme == "http" && !origin.secure()) {
                          o.absolute_form = true;
                          o.proxy_authorization = self->opts_.proxy.authorization;
                        }
                        auto c1 = std::make_shared<H1ClientConn>(t, info, origin, std::move(o), owner);
                        c1->start();
                        conn = c1;
                      }
                      self->on_connected(key, std::move(conn), {}, version);
                    });
}

void Pool::on_connected(const std::string& key, std::shared_ptr<ClientConn> c, Error err, int version) {
  auto it = hosts_.find(key);
  if (it == hosts_.end()) {
    if (c) c->close();
    return;
  }
  Host& h = it->second;
  if (h.connecting) --h.connecting;
  bool h3_auto = version == 13;  // HTTP/3 chosen through Alt-Svc
  if (h3_auto) h.h3_racing = false;
  if (err || !c) {
    --total_conns_;
    if (closed_) return;
    if (h3_auto) {
      // Alt-Svc endpoint unreachable: forget it and fall back to TCP.
      alt_svc_.erase(key);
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
  if (closed_ || !idempotent(pr->req.method) || pr->retries > 0 || pr->head_delivered()) return false;
  ++pr->retries;
  pr->sent_any = false;
  io_.submit([self = shared_from_this(), pr] { self->enqueue(pr); });
  return true;
}

void Pool::alt_svc(const Origin& o, const std::string& value) {
  if (!opts_.http3 || !o.secure()) return;
  std::string_view v = value;
  if (v.find("clear") == 0) {
    alt_svc_.erase(o.key());
    return;
  }
  // Look for h3="[host]:port"; ma=N
  size_t p = v.find("h3=\"");
  if (p == std::string_view::npos) return;
  size_t q = v.find('"', p + 4);
  if (q == std::string_view::npos) return;
  std::string_view auth = v.substr(p + 4, q - p - 4);
  size_t colon = auth.rfind(':');
  if (colon == std::string_view::npos) return;
  std::string_view host = auth.substr(0, colon);
  if (!host.empty() && host != o.host) return;  // only same-host alternatives
  uint16_t port = 0;
  auto r = std::from_chars(auth.data() + colon + 1, auth.data() + auth.size(), port);
  if (r.ec != std::errc() || port == 0) return;
  uint32_t ma = 86400;
  size_t m = v.find("ma=", q);
  size_t next_entry = v.find(',', q);
  if (m != std::string_view::npos && (next_entry == std::string_view::npos || m < next_entry))
    std::from_chars(v.data() + m + 3, v.data() + v.size(), ma);
  alt_svc_[o.key()] = AltSvc{port, Clock::now() + std::chrono::seconds(ma)};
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

void Pool::websocket(ClientRequest req, WsOptions opts, WsConnectCb cb) {
  auto self = shared_from_this();
  io_.submit([self, req = std::move(req), opts, cb = std::move(cb)]() mutable {
    if (self->closed_) {
      cb({}, Error::make(ErrorKind::closed, "client is closed"));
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
                      [self, pxp, req = std::move(req), opts, cb = std::move(cb)](
                          std::shared_ptr<Transport> t, std::shared_ptr<const TlsInfo> info, Error e) mutable {
                        if (e) {
                          cb({}, std::move(e));
                          return;
                        }
                        h1_websocket_handshake(t, info, req, opts,
                                               [cb = std::move(cb)](std::shared_ptr<WebSocket> ws,
                                                                    std::shared_ptr<ClientResponse> resp,
                                                                    std::string ext, Error err) {
                                                 WsConnectResult r;
                                                 r.ws = std::move(ws);
                                                 r.response = std::move(resp);
                                                 r.extensions = std::move(ext);
                                                 if (r.response) {
                                                   for (auto& [k, v] : r.response->headers)
                                                     if (iequals(k, "sec-websocket-protocol")) r.subprotocol = v;
                                                 }
                                                 cb(std::move(r), std::move(err));
                                               });
                      });
  });
}

}  // namespace wh
