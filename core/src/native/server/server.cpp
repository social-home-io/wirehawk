#include "server/server.hpp"

#include <cstring>

#include "http1/server_conn.hpp"
#include "http2/server_session.hpp"
#include "http3/server.hpp"

#if !defined(_WIN32)
#include <sys/socket.h>
#endif

namespace wh {

namespace {
constexpr std::string_view kH2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
}

// --------------------------------------------------------------- ServerCore
bool ServerCore::add(const std::shared_ptr<ServerConnection>& c, ClientLimiter::SlotPtr client, bool always) {
  std::lock_guard lk(mu_);
  // stop() sets `draining` before broadcast() takes this lock for its
  // snapshot: seeing it false here means the snapshot will include `c`.
  if (draining.load() && !always) return false;
  c->id = next_id_.fetch_add(1, std::memory_order_relaxed);
  conns_.emplace(c->id, Entry{c, std::move(client)});
  return true;
}

void ServerCore::replace(uint64_t id, const std::shared_ptr<ServerConnection>& c) {
  std::lock_guard lk(mu_);
  auto it = conns_.find(id);
  if (it == conns_.end()) return;
  c->id = id;
  it->second.conn = c;
}

void ServerCore::remove(uint64_t id) {
  std::function<void()> cb;
  {
    std::lock_guard lk(mu_);
    if (conns_.erase(id) == 0) return;
    if (conns_.empty() && draining.load()) cb = on_idle_;
  }
  if (cb) cb();
}

size_t ServerCore::connection_count() {
  std::lock_guard lk(mu_);
  return conns_.size();
}

void ServerCore::set_idle_callback(std::function<void()> cb) {
  std::lock_guard lk(mu_);
  on_idle_ = std::move(cb);
}

void ServerCore::broadcast(bool force) {
  std::vector<std::shared_ptr<ServerConnection>> live;
  {
    std::lock_guard lk(mu_);
    for (auto& [id, e] : conns_)
      if (auto c = e.conn.lock()) live.push_back(std::move(c));
  }
  for (auto& c : live) {
    c->io->submit([c, force] {
      if (force)
        c->force_close();
      else
        c->graceful_shutdown();
    });
  }
}

void ServerCore::serve_tcp(IoThread& io, tcp::socket sock, std::shared_ptr<TlsContext> tls) {
  asio::error_code ec;
  if (draining.load()) {  // stop() ran since the accept
    sock.close(ec);
    return;
  }
  sock.set_option(tcp::no_delay(true), ec);
  if (config.limits.max_connections &&
      connection_count() + pending_.load(std::memory_order_relaxed) >= config.limits.max_connections) {
    sock.close(ec);
    return;
  }
  ClientLimiter::SlotPtr client;
  if (clients->enabled()) {
    auto peer = sock.remote_endpoint(ec);
    if (ec || !clients->acquire(peer.address(), client)) {  // an error: the peer is gone already
      sock.close(ec);
      return;
    }
  }
  auto slot = std::make_shared<PendingSlot>(shared_from_this(), std::move(client));
  if (!tls) {
    serve_plain(std::make_shared<TcpTransport>(io, std::move(sock)), std::move(slot));
    return;
  }
  auto t = std::make_shared<TlsTransport>(io, std::move(sock), std::move(tls));
  auto timer = std::make_shared<asio::steady_timer>(io.context());
  timer->expires_after(timer_duration(config.timeouts.tls_handshake));
  timer->async_wait([t](const asio::error_code& e) {
    if (!e) t->close();
  });
  auto self = shared_from_this();
  t->handshake(asio::ssl::stream_base::server, [self, t, timer, slot](const asio::error_code& e) {
    timer->cancel();
    // stop() may have run during the handshake: it never saw this socket.
    if (e || self->draining.load()) {
      t->close();
      return;
    }
    auto info = std::make_shared<TlsInfo>(TlsContext::info(t->ssl()));
    if (info->alpn == "h2" && self->config.http2.enabled)
      self->start_h2(t, info, {}, slot->client);
    else if (self->config.http1.enabled)
      self->start_h1(t, info, {}, slot->client);
    else
      t->close();
  });
}

void ServerCore::serve_plain(std::shared_ptr<Transport> t, std::shared_ptr<PendingSlot> slot) {
  if (!config.http2.enabled || !config.http2.cleartext) {
    start_h1(std::move(t), nullptr, {}, slot->client);
    return;
  }
  // The sniff is bounded by the request-header timeout, like a partial
  // HTTP/1 head would be.
  auto timer = std::make_shared<asio::steady_timer>(t->io().context());
  timer->expires_after(timer_duration(config.timeouts.request_header > 0 ? config.timeouts.request_header : 10.0));
  timer->async_wait([t](const asio::error_code& e) {
    if (!e) t->close();
  });
  // Sniff for the HTTP/2 connection preface (h2c prior knowledge). Only the
  // pending read handler owns the sniffer (no self-reference): if the
  // io_context stops with the read pending, everything is released.
  struct Sniff : std::enable_shared_from_this<Sniff> {
    std::shared_ptr<ServerCore> core;
    std::shared_ptr<Transport> t;
    std::shared_ptr<asio::steady_timer> timer;
    std::shared_ptr<PendingSlot> slot;
    std::string buf;
    char tmp[4096];

    void read() {
      auto self = shared_from_this();
      t->read_some(asio::buffer(tmp), [self](const asio::error_code& ec, size_t n) { self->on_read(ec, n); });
    }
    void on_read(const asio::error_code& ec, size_t n) {
      // stop() may have run during the sniff: it never saw this socket.
      if (ec || core->draining.load()) {
        timer->cancel();
        t->close();
        return;
      }
      buf.append(tmp, n);
      size_t cmp = std::min(buf.size(), kH2Preface.size());
      bool prefix_match = std::memcmp(buf.data(), kH2Preface.data(), cmp) == 0;
      if (prefix_match && buf.size() < kH2Preface.size()) {
        read();
        return;
      }
      timer->cancel();
      if (prefix_match)
        core->start_h2(t, nullptr, std::move(buf), slot->client);
      else if (core->config.http1.enabled)
        core->start_h1(t, nullptr, std::move(buf), slot->client);
      else
        t->close();
    }
  };
  auto st = std::make_shared<Sniff>();
  st->core = shared_from_this();
  st->t = std::move(t);
  st->timer = std::move(timer);
  st->slot = std::move(slot);
  st->read();
}

void ServerCore::start_h1(std::shared_ptr<Transport> t, std::shared_ptr<const TlsInfo> info,
                          std::string initial, ClientLimiter::SlotPtr client) {
  auto keep = t;
  auto c = std::make_shared<H1ServerConn>(shared_from_this(), std::move(t), std::move(info));
  if (!add(c, std::move(client))) {  // stop() began after this socket was accepted
    keep->close();
    return;
  }
  c->start(std::move(initial));
}

void ServerCore::start_h2(std::shared_ptr<Transport> t, std::shared_ptr<const TlsInfo> info,
                          std::string initial, ClientLimiter::SlotPtr client) {
  auto keep = t;
  auto c = std::make_shared<H2ServerSession>(shared_from_this(), std::move(t), std::move(info));
  if (!add(c, std::move(client))) {  // stop() began after this socket was accepted
    keep->close();
    return;
  }
  c->start(std::move(initial));
}

// ---------------------------------------------------------------- listeners
struct Server::TcpListener : std::enable_shared_from_this<TcpListener> {
  TcpListener(IoThread& io, std::shared_ptr<ServerCore> core, std::shared_ptr<TlsContext> tls)
      : io(io), acceptor(io.context()), core(std::move(core)), tls(std::move(tls)) {}

  void accept() {
    if (!acceptor.is_open()) return;
    IoThread* target = &core->engine->next();
    // Weak capture: a pending accept must not keep the listener (and through
    // it the core and engine) alive; Server::listeners_ owns it. `target` is
    // only used once `self` is locked: self->core->engine owns that thread.
    std::weak_ptr<TcpListener> weak = shared_from_this();
    acceptor.async_accept(target->context(), [weak, target](const asio::error_code& ec, tcp::socket s) {
      auto self = weak.lock();
      if (!self || ec == asio::error::operation_aborted || !self->acceptor.is_open()) return;
      if (!ec && !self->core->draining.load()) {
        auto sock = std::make_shared<tcp::socket>(std::move(s));
        target->submit([self, target, sock] { self->core->serve_tcp(*target, std::move(*sock), self->tls.get()); });
      }
      if (ec && ec != asio::error::connection_aborted) {
        // EMFILE/ENFILE/ENOBUFS/ENOMEM and anything unexpected: back off
        // briefly instead of spinning on a failing accept. A connection the
        // peer reset while queued (ECONNABORTED) is harmless: accept again.
        auto timer = std::make_shared<asio::steady_timer>(self->io.context(), std::chrono::milliseconds(50));
        timer->async_wait([weak, timer](const asio::error_code&) {
          if (auto l = weak.lock()) l->accept();
        });
        return;
      }
      self->accept();
    });
  }

  IoThread& io;
  tcp::acceptor acceptor;
  std::shared_ptr<ServerCore> core;
  TlsSlot tls;  // null: plaintext
  std::shared_ptr<Http3Listener> h3;  // the QUIC listener on the same port, if any
};

Server::Server(std::shared_ptr<Engine> engine, ServerConfig cfg, RequestHandler handler)
    : core_(std::make_shared<ServerCore>(std::move(engine), std::move(cfg), std::move(handler))) {}

Server::~Server() {
  for (auto& l : listeners_) {
    auto lp = l;
    l->io.submit([lp] {
      asio::error_code e;
      lp->acceptor.close(e);
    });
  }
}

Error Server::listen(const ListenSpec& spec, uint16_t& bound) {
  asio::error_code ec;
  auto addr = asio::ip::make_address(spec.host.empty() ? "0.0.0.0" : spec.host, ec);
  if (ec) {
    // Resolve hostnames such as "localhost".
    asio::io_context tmp;
    tcp::resolver r(tmp);
    auto res = r.resolve(spec.host, std::to_string(spec.port), ec);
    if (ec || res.empty()) return Error::make(ErrorKind::invalid, "cannot resolve listen host " + spec.host);
    addr = res.begin()->endpoint().address();
  }
  // With port 0 and HTTP/3, the UDP socket must take the ephemeral port the
  // kernel gave the TCP listener; if that UDP port is busy, try another one.
  const int attempts = (spec.port == 0 && spec.http3) ? 16 : 1;
  Error last;
  for (int attempt = 0; attempt < attempts; ++attempt) {
    tcp::endpoint ep(addr, spec.port);
    auto& io = core_->engine->at(listeners_.size());
    auto l = std::make_shared<TcpListener>(io, core_, spec.tls);
    l->acceptor.open(ep.protocol(), ec);
    if (ec) return Error::make_bind("socket", ec);
    l->acceptor.set_option(tcp::acceptor::reuse_address(true), ec);
#if defined(SO_REUSEPORT) && !defined(_WIN32)
    if (spec.reuse_port) {
      int one = 1;
      ::setsockopt(l->acceptor.native_handle(), SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
    }
#endif
    if (addr.is_v6()) l->acceptor.set_option(asio::ip::v6_only(false), ec);
    l->acceptor.bind(ep, ec);
    if (ec) return Error::make_bind("bind " + spec.host + ":" + std::to_string(spec.port), ec);
    l->acceptor.listen(spec.backlog > 0 ? spec.backlog : asio::socket_base::max_listen_connections, ec);
    if (ec) return Error::make_bind("listen " + spec.host + ":" + std::to_string(spec.port), ec);
    uint16_t port = l->acceptor.local_endpoint().port();

    std::shared_ptr<Http3Listener> h3;
    if (spec.http3) {
      last = Http3Listener::create(core_, io, addr.to_string(), port, spec.quic_tls, spec.reuse_port, h3);
      if (last) {
        asio::error_code ignored;
        l->acceptor.close(ignored);  // not registered yet: nothing else refers to it
        continue;
      }
    }
    bound = port;
    listeners_.push_back(l);
    if (h3) {
      l->h3 = h3;
      h3_listeners_.push_back(h3);
      // Advertise the first QUIC endpoint on h1/h2 responses (RFC 7838)
      // unless the application configured its own Alt-Svc value.
      if (core_->config.alt_svc.empty()) {
        const uint16_t alt = core_->config.http3.alt_svc_port;
        const uint16_t public_port = alt ? alt : bound;
        core_->config.alt_svc = "h3=\":" + std::to_string(public_port) + "\"; ma=" +
                                std::to_string(core_->config.http3.alt_svc_max_age);
      }
    }
    return {};
  }
  return last;
}

void Server::start() {
  for (auto& l : listeners_) {
    auto lp = l;
    l->io.submit([lp] { lp->accept(); });
  }
  for (auto& h : h3_listeners_) h->start();
}

Error Server::set_tls(const std::vector<ListenerTls>& contexts) {
  if (contexts.size() != listeners_.size())
    return Error::make(ErrorKind::invalid, "set_tls needs the TLS contexts of every listener");
  for (size_t i = 0; i < contexts.size(); ++i) {
    auto& l = *listeners_[i];
    if (!contexts[i].tcp != !l.tls.get() || !contexts[i].quic != !l.h3)
      return Error::make(ErrorKind::invalid, "TLS cannot be turned on or off on a running listener");
    if (l.h3)
      if (Error e = Http3Listener::prepare_tls(contexts[i].quic)) return e;
  }
  // Nothing below can fail.
  for (size_t i = 0; i < contexts.size(); ++i) {
    listeners_[i]->tls.set(contexts[i].tcp);
    if (listeners_[i]->h3) listeners_[i]->h3->set_tls(contexts[i].quic);
  }
  return {};
}

void Server::stop(double grace, std::function<void()> done) {
  if (stopped_.exchange(true)) {
    if (done) done();
    return;
  }
  core_->draining.store(true);
  for (auto& l : listeners_) {
    auto lp = l;
    l->io.submit([lp] {
      asio::error_code ec;
      lp->acceptor.close(ec);
    });
  }
  for (auto& h : h3_listeners_) h->stop();

  struct StopState {
    std::mutex mu;
    bool fired = false;
    std::function<void()> done;
    std::shared_ptr<asio::steady_timer> timer;
  };
  auto st = std::make_shared<StopState>();
  st->done = std::move(done);
  auto& io = core_->engine->at(0);
  std::weak_ptr<ServerCore> weak_core = core_;
  std::weak_ptr<Engine> weak_engine = core_->engine;
  // Runs once: when the last connection leaves or the grace period ends.
  // Cancels the grace timer and clears the idle callback so nothing keeps
  // the ServerCore (and through it the Engine) alive afterwards. It may run
  // after the core is gone (grace timer), so it holds nothing by reference.
  auto fire = [st, weak_core, weak_engine] {
    std::function<void()> d;
    std::shared_ptr<asio::steady_timer> timer;
    {
      std::lock_guard lk(st->mu);
      if (st->fired) return;
      st->fired = true;
      d = std::move(st->done);
      timer = std::move(st->timer);
    }
    if (timer)
      if (auto engine = weak_engine.lock()) engine->at(0).submit([timer] { timer->cancel(); });
    if (auto core = weak_core.lock()) core->set_idle_callback(nullptr);
    if (d) d();
  };
  core_->set_idle_callback(fire);
  core_->broadcast(false);
  if (core_->connection_count() == 0) {
    fire();
    return;
  }
  auto timer = std::make_shared<asio::steady_timer>(io.context());
  {
    std::lock_guard lk(st->mu);
    if (st->fired) return;  // went idle in the meantime
    st->timer = timer;
  }
  timer->expires_after(timer_duration(grace));
  io.submit([timer, weak_core, fire] {
    timer->async_wait([weak_core, fire](const asio::error_code& e) {
      if (e == asio::error::operation_aborted) return;
      auto core = weak_core.lock();
      if (!core) {
        fire();
        return;
      }
      core->broadcast(true);
      // Give force-closed connections a moment to unregister, then report.
      auto t2 = std::make_shared<asio::steady_timer>(core->engine->at(0).context(), std::chrono::milliseconds(50));
      t2->async_wait([t2, fire](const asio::error_code&) { fire(); });
    });
  });
}

}  // namespace wh
