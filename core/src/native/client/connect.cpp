// TCP connect with Happy Eyeballs (RFC 8305), HTTP CONNECT / SOCKS5 proxy
// tunnels, the connect to a Unix domain socket and the TLS handshake.
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <charconv>
#include <cstddef>
#include <cstring>

#include "client/connect.hpp"
#include "client/dial_handler.hpp"

namespace wh {

namespace {

using Endpoints = std::vector<tcp::endpoint>;

// Interleave address families, starting with the first returned (RFC 8305 4).
Endpoints interleave(const Endpoints& in) {
  Endpoints v6, v4, out;
  for (auto& e : in) (e.address().is_v6() ? v6 : v4).push_back(e);
  bool six_first = !in.empty() && in.front().address().is_v6();
  auto& a = six_first ? v6 : v4;
  auto& b = six_first ? v4 : v6;
  for (size_t i = 0; i < std::max(a.size(), b.size()); ++i) {
    if (i < a.size()) out.push_back(a[i]);
    if (i < b.size()) out.push_back(b[i]);
  }
  return out;
}

// The errno of the system call that failed; 0 for an error that is not one of the system's.
int os_errno_of(const asio::error_code& ec) {
  return ec.category() == asio::error::get_system_category() ? ec.value() : 0;
}

struct Connector final : ConnectAttempt, std::enable_shared_from_this<Connector> {
  IoThread& io;
  ConnectSpec spec;
  ConnectCb cb;
  tcp::resolver resolver;
  // Native resolver lookup in progress. Weak, and the resolver itself is not
  // kept: the lookup owns the waiter, whose callback owns this connector, so
  // a strong reference back would be a cycle (leaking the channel and its
  // sockets when the engine stops mid-lookup).
  std::weak_ptr<DnsWaiter> dns_wait;
  asio::steady_timer deadline;
  asio::steady_timer stagger;
  Endpoints eps;
  size_t next = 0;
  size_t inflight = 0;
  std::vector<std::shared_ptr<tcp::socket>> attempts;
  // The connected socket while a proxy is asked for the tunnel, and the
  // transport while its TLS handshake runs: both belong to pending handlers,
  // which would keep them open until the peer says something.
  std::shared_ptr<tcp::socket> tunnel_sock;
  std::weak_ptr<TlsTransport> handshaking;
  bool done = false;
  ConnectCb cancelled;  // cancel(): still to be told
  bool lost = false;    // see lose()
  bool resolving = false;
  std::string last_error;
  int last_errno = 0;  // of the system call behind it; 0 if there was none
  std::string connect_host;
  uint16_t connect_port = 0;
  bool via_proxy = false;
  bool tunnel = false;
  // Unix domain socket: where to, and the wait before the next try while the
  // server's backlog is full.
  sockaddr_un unix_addr{};
  socklen_t unix_len = 0;
  double unix_wait = 0.001;

  Connector(IoThread& i, ConnectSpec s, ConnectCb c)
      : io(i),
        spec(std::move(s)),
        cb(std::move(c)),
        resolver(i.context()),
        deadline(i.context()),
        stagger(i.context()) {}

  void finish(std::shared_ptr<Transport> t, std::shared_ptr<const TlsInfo> info, Error e) {
    if (done) return;
    give_up(t.get());
    std::exchange(cb, {})(std::move(t), std::move(info), std::move(e));
  }

  // Everything but `keep`. Must not throw: the callback is still to be told.
  void give_up(const Transport* keep) {
    done = true;
    deadline.cancel();
    stagger.cancel();
    asio::error_code ec;
    try {
      if (resolving) resolver.cancel();
      if (auto w = dns_wait.lock()) w->cancel();  // ends the lookup (if nobody else waits for it)
    } catch (const std::bad_alloc&) {
      // It goes on for nobody.
    }
    dns_wait.reset();
    for (auto& s : attempts)
      if (s) s->close(ec);
    attempts.clear();
    if (auto s = std::exchange(tunnel_sock, nullptr)) s->close(ec);
    if (auto h = std::exchange(handshaking, {}).lock(); h && h.get() != keep) h->close();
  }

  void cancel() override {
    if (done) return;
    cancelled = std::exchange(cb, {});
    give_up(nullptr);  // the deadline then tells it, from a later task, which needs no memory
  }

  // For its handlers, see DialHandler: the deadline, whose wait is there, tells of one that was lost.
  bool over() const noexcept { return done; }
  void lose() {
    lost = true;
    deadline.cancel();
  }
  void fail(Error e) { finish(nullptr, nullptr, std::move(e)); }
  template <class F>
  auto safely(F f) {
    return DialHandler<Connector, F>(shared_from_this(), std::move(f));
  }

  // Fail from a later task: the caller never sees its callback run from
  // inside connect_transport() (the pool may be iterating its state).
  void fail_later(Error e) {
    asio::post(io.context(), [self = shared_from_this(), e = std::move(e)]() mutable {
      self->finish(nullptr, nullptr, std::move(e));
    });
  }

  void start() {
    auto self = shared_from_this();
    deadline.expires_after(timer_duration(spec.timeout));
    deadline.async_wait([self](const asio::error_code& ec) {
      if (auto c = std::exchange(self->cancelled, {}))
        c(nullptr, nullptr, Error::make(ErrorKind::cancelled, "connect cancelled"));
      else if (self->lost)
        self->finish(nullptr, nullptr, no_memory_error());
      else if (!ec)
        self->finish(nullptr, nullptr,
                     Error::make(ErrorKind::timeout, "connect timeout", ErrorDetail::connect_timeout));
    });
    if (!spec.unix_path.empty()) {
      // Asynchronously, like a lookup: the caller never sees its callback
      // run from inside connect_transport().
      asio::post(io.context(), self->safely([self] {
        if (!self->done) self->open_unix();
      }));
      return;
    }
    const auto& px = spec.proxy;
    if (px && !px->scheme.empty()) {
      via_proxy = true;
      connect_host = px->host;
      connect_port = px->port;
      // A pinned origin is always tunnelled: a forwarding proxy would look
      // the name up itself.
      tunnel =
          px->scheme.rfind("socks", 0) == 0 || spec.origin.secure() || spec.force_tunnel || !spec.origin.pin.empty();
      if (px->scheme == "https") {
        fail_later(Error::make(ErrorKind::proxy, "https:// proxies are not supported; use http:// or socks5://"));
        return;
      }
    } else {
      connect_host = spec.origin.host;
      connect_port = spec.origin.port;
      if (!spec.origin.pin.empty()) {
        // Pinned: dial exactly the vetted addresses, no DNS lookup.
        Endpoints pinned;
        for (const auto& a : spec.origin.pin) {
          asio::error_code ec;
          auto addr = pinned_address(a, ec);
          if (ec) {
            fail_later(Error::make(ErrorKind::invalid, "invalid pinned address: " + printable(a, 64)));
            return;
          }
          pinned.emplace_back(addr, connect_port);
        }
        eps = interleave(pinned);
        // Asynchronously, like a lookup: the caller never sees its callback
        // run from inside connect_transport().
        asio::post(io.context(), self->safely([self] {
          if (!self->done) self->attempt();
        }));
        return;
      }
    }
    if (spec.dns) {
      // The native resolver (no lookup thread); the deadline above bounds
      // the lookup and the connect together.
      auto dns = std::move(spec.dns.resolver);
      dns_wait = dns->resolve(connect_host, 0, copyable(self->safely([self](DnsAnswer a, Error e) {
                                if (self->done) return;
                                self->dns_wait.reset();
                                if (e) {
                                  // Whatever the resolver could not do: no address, so nothing was dialled.
                                  if (e.kind == ErrorKind::connect) e.detail = ErrorDetail::resolve;
                                  self->finish(nullptr, nullptr, std::move(e));
                                  return;
                                }
                                Endpoints all;
                                for (const auto& addr : a.addresses) all.emplace_back(addr, self->connect_port);
                                self->eps = interleave(all);
                                self->attempt();
                              })),
                              spec.dns.tag);
      return;
    }
    resolving = true;
    resolver.async_resolve(connect_host, std::to_string(connect_port),
                           self->safely([self](const asio::error_code& ec, tcp::resolver::results_type res) {
                             self->resolving = false;
                             if (self->done) return;
                             if (ec || res.empty()) {
                               // No errno: the resolver's codes are its own.
                               self->finish(nullptr, nullptr,
                                            Error::make(ErrorKind::connect,
                                                        "cannot resolve " + self->connect_host + ": " +
                                                            (ec ? ec.message() : "no addresses"),
                                                        ErrorDetail::resolve));
                               return;
                             }
                             Endpoints all;
                             for (auto& e : res) all.push_back(e.endpoint());
                             self->eps = interleave(all);
                             self->attempt();
                           }));
  }

  void attempt() {
    if (done) return;
    if (next >= eps.size()) {
      if (inflight == 0)
        finish(nullptr, nullptr,
               Error{ErrorKind::connect,
                     "cannot connect to " + connect_host + ":" + std::to_string(connect_port) +
                         (last_error.empty() ? "" : ": " + last_error),
                     ErrorDetail::none, last_errno});
      return;
    }
    auto ep = eps[next++];
    auto sock = std::make_shared<tcp::socket>(io.context());
    asio::error_code ec;
    sock->open(ep.protocol(), ec);
    if (!ec && !spec.local_address.empty()) {
      auto la = asio::ip::make_address(spec.local_address, ec);
      if (!ec) sock->bind(tcp::endpoint(la, 0), ec);
    }
    if (ec) {
      last_error = ec.message();
      last_errno = os_errno_of(ec);
      attempt();
      return;
    }
    sock->set_option(tcp::no_delay(true), ec);
    attempts.push_back(sock);
    ++inflight;
    auto self = shared_from_this();
    sock->async_connect(ep, self->safely([self, sock](const asio::error_code& e) {
      --self->inflight;
      if (self->done) return;
      if (e) {
        self->last_error = e.message();
        self->last_errno = os_errno_of(e);
        // Failure: start the next attempt immediately (RFC 8305 5).
        self->stagger.cancel();
        self->attempt();
        return;
      }
      // Winner: detach it from the attempt list, close the rest.
      for (auto& s : self->attempts)
        if (s == sock) s.reset();
      self->stagger.cancel();
      asio::error_code ec2;
      for (auto& s : self->attempts)
        if (s) s->close(ec2);
      self->attempts.clear();
      self->connected(std::move(*sock));
    }));
    if (next < eps.size()) {
      stagger.expires_after(timer_duration(spec.happy_eyeballs_delay));
      stagger.async_wait(self->safely([self](const asio::error_code& e) {
        if (!e && !self->done) self->attempt();
      }));
    }
  }

  // ---- Unix domain socket
  void fail_unix(const char* step, int err) {
    finish(nullptr, nullptr,
           Error{ErrorKind::connect,
                 std::string("cannot ") + step + " Unix socket " + unix_path_shown(spec.unix_path) + ": " +
                     std::strerror(err),
                 ErrorDetail::none, err});
  }

  void open_unix() {
    const std::string& path = spec.unix_path;
    const bool abstract = path.front() == '\0';
#ifndef __linux__
    if (abstract) {
      finish(nullptr, nullptr, Error::make(ErrorKind::invalid, "abstract Unix socket names exist on Linux only"));
      return;
    }
#endif
    // A path is a C string, so nothing follows a NUL in it and one ends it; an
    // abstract name is all of its bytes after the first.
    if (path.size() > kUnixPathMax + (abstract ? 1 : 0) || path.find('\0', 1) != std::string::npos) {
      finish(nullptr, nullptr,
             Error::make(ErrorKind::invalid, "invalid Unix socket path (a NUL byte, or longer than " +
                                                 std::to_string(kUnixPathMax) + " bytes): " + unix_path_shown(path)));
      return;
    }
    unix_addr.sun_family = AF_UNIX;
    std::memcpy(unix_addr.sun_path, path.data(), path.size());
    unix_len = abstract ? static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + path.size())
                        : static_cast<socklen_t>(sizeof(unix_addr));
    auto sock = std::make_shared<tcp::socket>(io.context());
    const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
      fail_unix("open a socket for", errno);
      return;
    }
    ::fcntl(fd, F_SETFD, FD_CLOEXEC);
#ifdef SO_NOSIGPIPE
    // Asio sets it on the sockets it opens itself (elsewhere each send says so).
    const int on = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
#endif
    // The transports are written for TCP sockets, and all they do with one
    // works on any stream socket (ServerCore::serve_fd does the same). The
    // addresses would be read wrongly: Transport answers for them itself
    // (set_unix_peer, in secure()).
    asio::error_code ec;
    try {
      sock->assign(tcp::v6(), fd, ec);
    } catch (const std::bad_alloc&) {
      ::close(fd);
      throw;
    }
    if (ec) {
      ::close(fd);
      fail_unix("open a socket for", ec.value());
      return;
    }
    sock->native_non_blocking(true, ec);
    if (ec) {
      const int err = ec.value();
      sock->close(ec);
      fail_unix("open a socket for", err);
      return;
    }
    attempts.push_back(sock);  // finish() closes it: the deadline, a cancelled dial
    connect_unix(std::move(sock));
  }

  void connect_unix(std::shared_ptr<tcp::socket> sock) {
    if (done) return;
    const int fd = sock->native_handle();
    if (::connect(fd, reinterpret_cast<const sockaddr*>(&unix_addr), unix_len) == 0) {
      unix_connected(std::move(sock));
      return;
    }
    const int err = errno;
    auto self = shared_from_this();
    if (err == EAGAIN) {
      // Linux: the server's backlog is full. Nothing tells when there is room
      // again (the socket never becomes writable for it), so ask again, at
      // first soon and then every 50 ms, until the connect timeout.
      stagger.expires_after(timer_duration(unix_wait));
      unix_wait = std::min(unix_wait * 2, 0.05);
      stagger.async_wait(self->safely([self, sock = std::move(sock)](const asio::error_code& e) mutable {
        if (!e) self->connect_unix(std::move(sock));
      }));
      return;
    }
    if (err == EINPROGRESS || err == EINTR) {
      // The connect goes on in the kernel: the socket is writable once it ended.
      tcp::socket& s = *sock;
      s.async_wait(tcp::socket::wait_write,
                   self->safely([self, sock = std::move(sock)](const asio::error_code& e) mutable {
                     if (self->done) return;
                     int soerr = e ? e.value() : 0;
                     socklen_t len = sizeof(soerr);
                     if (!e && ::getsockopt(sock->native_handle(), SOL_SOCKET, SO_ERROR, &soerr, &len) != 0)
                       soerr = errno;
                     if (soerr)
                       self->fail_unix("connect to", soerr);
                     else
                       self->unix_connected(std::move(sock));
                   }));
      return;
    }
    // ENOENT: no such file; EACCES: no write permission on it, or no search
    // permission on a directory; ECONNREFUSED: nobody listens (any more).
    fail_unix("connect to", err);
  }

  void unix_connected(std::shared_ptr<tcp::socket> sock) {
    attempts.clear();
    secure(std::move(*sock));
  }

  void connected(tcp::socket sock) {
    if (via_proxy && tunnel) {
      if (spec.proxy->scheme == "http")
        http_connect(std::move(sock));
      else
        socks5(std::move(sock));
      return;
    }
    secure(std::move(sock));
  }

  // ---- HTTP CONNECT tunnel
  void http_connect(tcp::socket s) {
    auto sock = tunnel_sock = std::make_shared<tcp::socket>(std::move(s));
    auto req = std::make_shared<std::string>();
    // Pinned: ask the proxy for the vetted address, not the name.
    const std::string& host = spec.origin.pin.empty() ? spec.origin.host : spec.origin.pin.front();
    std::string target = host.find(':') != std::string::npos ? "[" + host + "]" : host;
    target += ":" + std::to_string(spec.origin.port);
    *req = "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n";
    if (!spec.proxy->authorization.empty()) {
      if (!is_valid_field_value(spec.proxy->authorization)) {
        finish(nullptr, nullptr, Error::make(ErrorKind::invalid, "invalid proxy authorization"));
        return;
      }
      *req += "Proxy-Authorization: " + spec.proxy->authorization + "\r\n";
    }
    *req += "\r\n";
    auto self = shared_from_this();
    asio::async_write(*sock, asio::buffer(*req), self->safely([self, sock, req](const asio::error_code& ec, size_t) {
      if (self->done) return;
      if (ec) {
        self->finish(nullptr, nullptr, Error::make(ErrorKind::proxy, "proxy write failed: " + ec.message()));
        return;
      }
      auto buf = std::make_shared<asio::streambuf>(16 * 1024);
      asio::async_read_until(
          *sock, *buf, "\r\n\r\n", self->safely([self, sock, buf](const asio::error_code& e, size_t n) {
            if (self->done) return;
            if (e) {
              self->finish(nullptr, nullptr, Error::make(ErrorKind::proxy, "proxy CONNECT failed: " + e.message()));
              return;
            }
            std::string head(asio::buffers_begin(buf->data()), asio::buffers_begin(buf->data()) + static_cast<long>(n));
            // "HTTP/1.x 200 ..."
            int status = 0;
            if (head.size() > 12 && head.rfind("HTTP/1.", 0) == 0)
              std::from_chars(head.data() + 9, head.data() + 12, status);
            if (status < 200 || status >= 300) {
              self->finish(nullptr, nullptr,
                           Error::make(ErrorKind::proxy,
                                       "proxy CONNECT rejected: " +
                                           printable(std::string_view(head).substr(0, head.find("\r\n")), 200)));
              return;
            }
            if (buf->size() > n) {
              self->finish(nullptr, nullptr, Error::make(ErrorKind::proxy, "proxy sent data after CONNECT response"));
              return;
            }
            self->secure(std::move(*sock));
          }));
    }));
  }

  // ---- SOCKS5 (RFC 1928 / RFC 1929)
  void socks5(tcp::socket s) {
    auto sock = tunnel_sock = std::make_shared<tcp::socket>(std::move(s));
    bool auth = !spec.proxy->username.empty();
    auto greet = std::make_shared<std::string>();
    if (auth)
      *greet = std::string("\x05\x02\x00\x02", 4);
    else
      *greet = std::string("\x05\x01\x00", 3);
    auto self = shared_from_this();
    auto buf = std::make_shared<std::array<uint8_t, 512>>();
    auto fail = [self](const std::string& m) {
      self->finish(nullptr, nullptr, Error::make(ErrorKind::proxy, "SOCKS5: " + m));
    };
    asio::async_write(*sock, asio::buffer(*greet), self->safely([=](const asio::error_code& ec, size_t) {
      if (self->done) return;
      if (ec) return fail("write failed");
      asio::async_read(*sock, asio::buffer(*buf, 2), self->safely([=](const asio::error_code& e, size_t) {
        if (self->done) return;
        if (e || (*buf)[0] != 5) return fail("bad greeting reply");
        uint8_t method = (*buf)[1];
        auto send_connect = [=] {
          auto req = std::make_shared<std::string>(std::string("\x05\x01\x00", 3));
          asio::error_code aec;
          const auto& pin = self->spec.origin.pin;
          auto ip =
              pin.empty() ? asio::ip::make_address(self->spec.origin.host, aec) : pinned_address(pin.front(), aec);
          if (aec && !pin.empty()) return fail("invalid pinned address");
          if (!aec && ip.is_v4()) {
            req->push_back('\x01');
            auto b = ip.to_v4().to_bytes();
            req->append(reinterpret_cast<const char*>(b.data()), b.size());
          } else if (!aec && ip.is_v6()) {
            req->push_back('\x04');
            auto b = ip.to_v6().to_bytes();
            req->append(reinterpret_cast<const char*>(b.data()), b.size());
          } else {
            const auto& h = self->spec.origin.host;
            if (h.size() > 255) return fail("hostname too long");
            req->push_back('\x03');
            req->push_back(static_cast<char>(h.size()));
            req->append(h);
          }
          req->push_back(static_cast<char>(self->spec.origin.port >> 8));
          req->push_back(static_cast<char>(self->spec.origin.port & 0xff));
          asio::async_write(*sock, asio::buffer(*req), self->safely([=](const asio::error_code& e2, size_t) {
            if (self->done) return;
            if (e2) return fail("connect write failed");
            asio::async_read(*sock, asio::buffer(*buf, 5), self->safely([=](const asio::error_code& e3, size_t) {
              if (self->done) return;
              if (e3 || (*buf)[0] != 5) return fail("bad connect reply");
              if ((*buf)[1] != 0) return fail("connect refused (code " + std::to_string((*buf)[1]) + ")");
              size_t rest = 0;
              switch ((*buf)[3]) {
                case 1: rest = 4 - 1 + 2; break;
                case 4: rest = 16 - 1 + 2; break;
                case 3: rest = static_cast<size_t>((*buf)[4]) + 2; break;
                default: return fail("bad address type");
              }
              asio::async_read(*sock, asio::buffer(buf->data(), rest),
                               self->safely([=](const asio::error_code& e4, size_t) {
                                 if (self->done) return;
                                 if (e4) return fail("short connect reply");
                                 self->secure(std::move(*sock));
                               }));
            }));
          }));
        };
        if (method == 0) {
          send_connect();
        } else if (method == 2 && auth) {
          const auto& u = self->spec.proxy->username;
          const auto& p = self->spec.proxy->password;
          if (u.size() > 255 || p.size() > 255) return fail("credentials too long");
          auto a = std::make_shared<std::string>();
          a->push_back('\x01');
          a->push_back(static_cast<char>(u.size()));
          a->append(u);
          a->push_back(static_cast<char>(p.size()));
          a->append(p);
          asio::async_write(*sock, asio::buffer(*a), self->safely([=](const asio::error_code& e2, size_t) {
            if (self->done) return;
            if (e2) return fail("auth write failed");
            asio::async_read(*sock, asio::buffer(*buf, 2), self->safely([=](const asio::error_code& e3, size_t) {
              if (self->done) return;
              if (e3 || (*buf)[1] != 0) return fail("authentication failed");
              send_connect();
            }));
          }));
        } else {
          fail("no acceptable authentication method");
        }
      }));
    }));
  }

  // ---- TLS (or plaintext)
  void secure(tcp::socket sock) {
    tunnel_sock.reset();  // `sock`, from here on
    const bool unix_peer = !spec.unix_path.empty();
    if (!spec.tls) {
      auto plain = std::make_shared<TcpTransport>(io, std::move(sock));
      if (unix_peer) plain->set_unix_peer();
      finish(std::move(plain), nullptr, {});
      return;
    }
    // (Over a Unix domain socket too: the name to verify is the origin's.)
    auto t = std::make_shared<TlsTransport>(io, std::move(sock), spec.tls);
    if (unix_peer) t->set_unix_peer();
    Error err;
    if (!spec.tls->prepare_client(t->ssl(), spec.origin.host, err)) {
      finish(nullptr, nullptr, err);
      return;
    }
    auto self = shared_from_this();
    handshaking = t;
    t->set_on_lost([] {});  // the handler says it
    t->handshake(asio::ssl::stream_base::client, copyable(self->safely([self, t](const asio::error_code& ec) {
                   if (self->done) return;
                   if (ec) {
                     throw_if_no_memory(ec);  // the certificate may not have been looked at yet
                     std::string detail = TlsContext::verify_failure(t->ssl());
                     if (detail.empty()) detail = ec.message();
                     self->finish(nullptr, nullptr, Error::make(ErrorKind::tls, "TLS handshake failed: " + detail));
                     return;
                   }
                   Error perr;
                   if (!self->spec.tls->verify_peer(t->ssl(), perr)) {
                     self->finish(nullptr, nullptr, perr);
                     return;
                   }
                   auto info = std::make_shared<TlsInfo>(TlsContext::info(t->ssl()));
                   t->set_on_lost(nullptr);
                   self->finish(t, info, {});
                 })));
  }
};

}  // namespace

const size_t kUnixPathMax = sizeof(sockaddr_un{}.sun_path) - 1;

std::string unix_path_shown(const std::string& path) {
  // As ss(8) and lsof(8) show an abstract name; a path as it is (it is the
  // caller's own setting).
  if (!path.empty() && path.front() == '\0') return "@" + printable(std::string_view(path).substr(1), 108);
  return path;
}

std::weak_ptr<ConnectAttempt> connect_transport(IoThread& io, ConnectSpec spec, ConnectCb cb) {
  auto c = std::make_shared<Connector>(io, std::move(spec), std::move(cb));
  try {
    c->start();
  } catch (const std::bad_alloc&) {
    if (!c->done) c->give_up(nullptr);
    c->cb = {};
    throw;
  }
  return c;
}

}  // namespace wh
