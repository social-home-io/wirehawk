// The opt-in native DNS resolver: c-ares channels driven by the io_context.
// See dns.hpp for the design.
#include "client/dns.hpp"

#include <ares.h>
#include <sys/time.h>

#include <algorithm>
#include <charconv>
#include <cstring>

#include "client/request.hpp"

namespace wh {

namespace {

void library_init() {
  // A no-op on POSIX today; required by the API contract before any channel.
  static const int rc = ares_library_init(ARES_LIB_INIT_ALL);
  (void)rc;
}

// One nameserver ("ip", "ip:port", "[ipv6]" or "[ipv6]:port") in the form
// ares_set_servers_ports_csv() takes. Numeric only: never a name.
bool server_entry(std::string_view s, std::string& out) {
  if (s.empty() || s.size() > 64) return false;
  std::string_view host = s, port_s;
  if (s.front() == '[') {
    size_t close = s.find(']');
    if (close == std::string_view::npos) return false;
    host = s.substr(1, close - 1);
    std::string_view rest = s.substr(close + 1);
    if (!rest.empty()) {
      if (rest.front() != ':') return false;
      port_s = rest.substr(1);
      if (port_s.empty()) return false;
    }
  } else if (std::count(s.begin(), s.end(), ':') == 1) {
    size_t colon = s.find(':');
    host = s.substr(0, colon);
    port_s = s.substr(colon + 1);
    if (port_s.empty()) return false;
  }
  if (host.empty() || host.find('%') != std::string_view::npos) return false;  // no scope ids
  unsigned port = 53;
  if (!port_s.empty()) {
    auto r = std::from_chars(port_s.data(), port_s.data() + port_s.size(), port);
    if (r.ec != std::errc() || r.ptr != port_s.data() + port_s.size() || port == 0 || port > 65535) return false;
  }
  asio::error_code ec;
  auto a = asio::ip::make_address(std::string(host), ec);
  if (ec) return false;
  out = a.is_v6() ? "[" + a.to_string() + "]:" + std::to_string(port) : a.to_string() + ":" + std::to_string(port);
  return true;
}

Error servers_csv(const DnsOptions& o, std::string& csv) {
  csv.clear();
  if (o.nameservers.size() > kMaxDnsNameservers)
    return Error::make(ErrorKind::invalid, "too many nameservers (at most " + std::to_string(kMaxDnsNameservers) + ")");
  for (const auto& s : o.nameservers) {
    std::string e;
    if (!server_entry(s, e)) return Error::make(ErrorKind::invalid, "invalid nameserver: " + printable(s, 64));
    if (!csv.empty()) csv += ',';
    csv += e;
  }
  return {};
}

// Host names as URLs carry them (IDNA-encoded ASCII); anything else is
// refused before c-ares sees it.
bool valid_name(std::string_view h) {
  if (h.empty() || h.size() > 254) return false;
  for (char ch : h) {
    unsigned char c = static_cast<unsigned char>(ch);
    if (c <= 0x20 || c >= 0x7f || c == '/' || c == '\\' || c == '@' || c == '#' || c == '?') return false;
  }
  return true;
}

Error status_error(const std::string& host, int status) {
  const std::string name = printable(host, 254);
  switch (status) {
    case ARES_ETIMEOUT:
      return Error::make(ErrorKind::timeout, "timed out resolving " + name, ErrorDetail::connect_timeout);
    case ARES_ENODATA:
      return Error::make(ErrorKind::connect, "cannot resolve " + name + ": no addresses");
    case ARES_ECANCELLED:
    case ARES_EDESTRUCTION:
      return Error::make(ErrorKind::cancelled, "DNS lookup of " + name + " cancelled");
    default:
      return Error::make(ErrorKind::connect, "cannot resolve " + name + ": " + ares_strerror(status));
  }
}

}  // namespace

Error validate_dns_options(const DnsOptions& o) {
  std::string csv;
  if (Error e = servers_csv(o, csv)) return e;
  if (o.timeout_ms < 0 || o.timeout_ms > kMaxDnsTimeoutMs)
    return Error::make(ErrorKind::invalid, "DNS timeout out of range");
  if (o.tries < 0 || o.tries > kMaxDnsTries) return Error::make(ErrorKind::invalid, "DNS tries out of range");
  return {};
}

// ---------------------------------------------------------------- DnsLookup
// One name being resolved: a channel, its sockets and timer, its waiters.
// I/O thread only. Handlers hold a shared_ptr, c-ares callbacks a raw
// pointer (valid while the channel exists: the channel is destroyed by
// teardown() or the destructor, never while c-ares is on the stack).
class DnsLookup : public std::enable_shared_from_this<DnsLookup> {
 public:
  DnsLookup(IoThread& io, std::weak_ptr<DnsResolver> owner, std::string host)
      : io_(io), owner_(std::move(owner)), host_(std::move(host)), timer_(io.context()) {}

  ~DnsLookup() {
    // Normally torn down already; not when the io_context dropped our
    // handlers (engine shutdown). Same order as teardown().
    finished_ = true;
    release_watches();
    if (ch_) {
      auto* c = ch_;
      ch_ = nullptr;
      ares_destroy(c);
    }
  }

  Clock::time_point started() const noexcept { return started_; }
  bool finished() const noexcept { return finished_; }

  void add(const std::shared_ptr<DnsWaiter>& w) { waiters_.push_back(w); }
  void collect(const std::string& tag, std::vector<std::shared_ptr<DnsWaiter>>& out) const {
    for (auto& w : waiters_)
      if (w->tag_ == tag) out.push_back(w);
  }
  size_t waiting() const noexcept { return waiters_.size(); }

  void start(const DnsOptions& o, const std::string& csv, const Error& config_error) {
    library_init();
    if (config_error) {
      complete({}, config_error);
      return;
    }
    ares_options opts{};
    int mask = 0;
    opts.sock_state_cb = &DnsLookup::sock_state_cb;
    opts.sock_state_cb_data = this;
    mask |= ARES_OPT_SOCK_STATE_CB;
    // No c-ares answer cache: one channel per lookup, and the client's own
    // cache (dns_cache_ttl, clear_dns_cache()) is the only one.
    opts.qcache_max_ttl = 0;
    mask |= ARES_OPT_QUERY_CACHE;
    if (o.timeout_ms > 0) {
      opts.timeout = o.timeout_ms;
      mask |= ARES_OPT_TIMEOUTMS;
    }
    if (o.tries > 0) {
      opts.tries = o.tries;
      mask |= ARES_OPT_TRIES;
    }
    if (o.rotate) mask |= ARES_OPT_ROTATE;
    ares_channel_t* ch = nullptr;
    int rc = ares_init_options(&ch, &opts, mask);
    if (rc != ARES_SUCCESS) {
      if (ch) ares_destroy(ch);
      complete({}, Error::make(ErrorKind::connect, std::string("cannot resolve ") + printable(host_, 254) +
                                                       ": DNS resolver unavailable: " + ares_strerror(rc)));
      return;
    }
    ch_ = ch;
    if (!csv.empty()) {
      rc = ares_set_servers_ports_csv(ch_, csv.c_str());
      if (rc != ARES_SUCCESS) {
        complete({}, Error::make(ErrorKind::invalid, std::string("invalid nameservers: ") + ares_strerror(rc)));
        teardown_later();
        return;
      }
    }
    ares_addrinfo_hints hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;  // one entry per address
    ++in_ares_;
    ares_getaddrinfo(ch_, host_.c_str(), nullptr, &hints, &DnsLookup::addrinfo_cb, this);
    --in_ares_;
    after_ares();
  }

  // Waiter `w` leaves (cancelled, timed out). The last one ends the lookup.
  void remove(const DnsWaiter* w) {
    auto self = shared_from_this();  // forget() may drop the last other reference
    auto it = std::find_if(waiters_.begin(), waiters_.end(), [w](auto& p) { return p.get() == w; });
    if (it == waiters_.end()) return;
    waiters_.erase(it);
    if (waiters_.empty() && !finished_) {
      finished_ = true;  // nobody wants the answer: end the queries now
      if (auto r = owner_.lock()) r->forget(this);
      teardown_later();
    }
  }

  // Fail every waiter with `e` and end the lookup (resolver close).
  void abort(const Error& e) {
    if (finished_) return;
    complete({}, e);
  }

 private:
  struct Watch {
    explicit Watch(asio::io_context& ctx) : sd(ctx) {}
    asio::posix::stream_descriptor sd;
    bool want_read = false;
    bool want_write = false;
    bool reading = false;
    bool writing = false;
    bool gone = false;  // released: c-ares closed (or is about to close) the fd
  };

  static void sock_state_cb(void* data, ares_socket_t fd, int readable, int writable) {
    static_cast<DnsLookup*>(data)->on_sock_state(fd, readable != 0, writable != 0);
  }
  static void addrinfo_cb(void* arg, int status, int /*timeouts*/, ares_addrinfo* res) {
    static_cast<DnsLookup*>(arg)->on_result(status, res);
  }

  void on_sock_state(ares_socket_t fd, bool readable, bool writable) {
    if (!ch_) return;  // inside ares_destroy(): the watches are released already
    auto it = watches_.find(fd);
    if (!readable && !writable) {
      // c-ares closes the fd right after this: stop watching it first.
      if (it != watches_.end()) {
        it->second->gone = true;
        it->second->sd.release();
        watches_.erase(it);
      }
      return;
    }
    if (it == watches_.end()) {
      auto w = std::make_shared<Watch>(io_.context());
      asio::error_code ec;
      w->sd.assign(static_cast<int>(fd), ec);
      if (ec) {
        // Cannot watch the socket: fail now rather than wait for the timeout.
        complete({}, Error::make(ErrorKind::connect, "cannot resolve " + printable(host_, 254) + ": " + ec.message()));
        teardown_later();
        return;
      }
      it = watches_.emplace(fd, std::move(w)).first;
    }
    it->second->want_read = readable;
    it->second->want_write = writable;
    arm(it->second, fd);
  }

  void arm(const std::shared_ptr<Watch>& w, ares_socket_t fd) {
    auto self = shared_from_this();
    if (w->want_read && !w->reading) {
      w->reading = true;
      w->sd.async_wait(asio::posix::descriptor_base::wait_read, [self, w, fd](const asio::error_code& ec) {
        w->reading = false;
        if (ec || w->gone || self->finished_ || !w->want_read) return;
        self->process(fd, ARES_FD_EVENT_READ);
        if (!w->gone && !self->finished_) self->arm(w, fd);
      });
    }
    if (w->want_write && !w->writing) {
      w->writing = true;
      w->sd.async_wait(asio::posix::descriptor_base::wait_write, [self, w, fd](const asio::error_code& ec) {
        w->writing = false;
        if (ec || w->gone || self->finished_ || !w->want_write) return;
        self->process(fd, ARES_FD_EVENT_WRITE);
        if (!w->gone && !self->finished_) self->arm(w, fd);
      });
    }
  }

  // Let c-ares handle `events` on `fd` (ARES_SOCKET_BAD: timeouts only).
  void process(ares_socket_t fd, unsigned events) {
    if (finished_ || !ch_) return;
    auto self = shared_from_this();
    ++in_ares_;
    if (fd == ARES_SOCKET_BAD) {
      ares_process_fds(ch_, nullptr, 0, ARES_PROCESS_FLAG_NONE);
    } else {
      ares_fd_events_t ev{};
      ev.fd = fd;
      ev.events = events;
      ares_process_fds(ch_, &ev, 1, ARES_PROCESS_FLAG_NONE);
    }
    --in_ares_;
    after_ares();
  }

  // After a c-ares call returned: re-arm the retransmission timer.
  void after_ares() {
    if (finished_ || !ch_) return;
    timeval tv{};
    if (ares_timeout(ch_, nullptr, &tv) == nullptr) {
      timer_.cancel();
      return;
    }
    auto d = std::chrono::seconds(tv.tv_sec) + std::chrono::microseconds(tv.tv_usec);
    timer_.expires_after(std::chrono::duration_cast<Clock::duration>(d));
    auto self = shared_from_this();
    timer_.async_wait([self](const asio::error_code& ec) {
      if (ec || self->finished_) return;
      self->process(ARES_SOCKET_BAD, 0);
    });
  }

  void on_result(int status, ares_addrinfo* res) {
    struct Free {
      ares_addrinfo* p;
      ~Free() {
        if (p) ares_freeaddrinfo(p);
      }
    } free_res{res};
    if (finished_) return;  // abandoned or destroyed (ARES_EDESTRUCTION)
    if (status != ARES_SUCCESS || !res) {
      complete({}, status_error(host_, status == ARES_SUCCESS ? ARES_ENODATA : status));
      teardown_later();
      return;
    }
    DnsAnswer a;
    for (auto* n = res->nodes; n && a.addresses.size() < kMaxPinnedAddresses; n = n->ai_next) {
      asio::ip::address addr;
      if (n->ai_family == AF_INET && n->ai_addr && n->ai_addrlen >= sizeof(sockaddr_in)) {
        const auto* sin = reinterpret_cast<const sockaddr_in*>(n->ai_addr);
        asio::ip::address_v4::bytes_type b;
        std::memcpy(b.data(), &sin->sin_addr, b.size());
        addr = asio::ip::address_v4(b);
      } else if (n->ai_family == AF_INET6 && n->ai_addr && n->ai_addrlen >= sizeof(sockaddr_in6)) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(n->ai_addr);
        asio::ip::address_v6::bytes_type b;
        std::memcpy(b.data(), &sin6->sin6_addr, b.size());
        auto v6 = asio::ip::address_v6(b, sin6->sin6_scope_id);
        if (v6.is_v4_mapped())
          addr = asio::ip::make_address_v4(asio::ip::v4_mapped, v6);
        else
          addr = v6;
      } else {
        continue;
      }
      if (std::find(a.addresses.begin(), a.addresses.end(), addr) == a.addresses.end()) a.addresses.push_back(addr);
    }
    if (a.addresses.empty()) {
      complete({}, status_error(host_, ARES_ENODATA));
    } else {
      complete(std::move(a), {});
    }
    teardown_later();
  }

  // Deliver to every waiter (each callback is posted) and leave the resolver.
  void complete(DnsAnswer a, const Error& e) {
    auto self = shared_from_this();  // forget() may drop the last other reference
    finished_ = true;
    if (auto r = owner_.lock()) r->forget(this);
    auto waiters = std::move(waiters_);
    waiters_.clear();
    for (auto& w : waiters) {
      DnsAnswer mine;
      if (!e) {
        mine.addresses = a.addresses;
        mine.joined_age = w->joined_age_;
      }
      w->lookup_.reset();
      w->settle(std::move(mine), e);
    }
    if (in_ares_ == 0) teardown();
  }

  // Destroy the channel now, or (inside a c-ares callback) right after.
  void teardown_later() {
    if (!ch_) return;
    if (in_ares_ == 0) {
      teardown();
      return;
    }
    if (teardown_posted_) return;
    teardown_posted_ = true;
    asio::post(io_.context(), [self = shared_from_this()] { self->teardown(); });
  }

  void release_watches() {
    for (auto& [fd, w] : watches_) {
      w->gone = true;
      w->sd.release();  // c-ares owns (and closes) the fd
    }
    watches_.clear();
  }

  void teardown() {
    finished_ = true;
    timer_.cancel();
    release_watches();
    if (!ch_) return;
    auto* c = ch_;
    ch_ = nullptr;
    // Calls back with ARES_EDESTRUCTION (ignored: finished) and closes the sockets.
    ares_destroy(c);
  }

  IoThread& io_;
  std::weak_ptr<DnsResolver> owner_;
  std::string host_;
  asio::steady_timer timer_;
  ares_channel_t* ch_ = nullptr;
  Clock::time_point started_ = Clock::now();
  std::vector<std::shared_ptr<DnsWaiter>> waiters_;
  std::unordered_map<ares_socket_t, std::shared_ptr<Watch>> watches_;
  int in_ares_ = 0;  // c-ares calls on the stack (the channel must not be destroyed)
  bool finished_ = false;
  bool teardown_posted_ = false;
};

// ---------------------------------------------------------------- DnsWaiter
DnsWaiter::DnsWaiter(IoThread& io, std::string host, DnsCb cb)
    : io_(io), host_(std::move(host)), cb_(std::move(cb)), timer_(io.context()) {}

void DnsWaiter::settle(DnsAnswer a, Error e) {
  if (!cb_) return;
  auto f = std::move(cb_);
  cb_ = nullptr;
  timer_.cancel();
  asio::post(io_.context(), [f = std::move(f), a = std::move(a), e = std::move(e)]() mutable {
    f(std::move(a), std::move(e));
  });
}

void DnsWaiter::leave(Error e) {
  if (!cb_) return;
  auto keep = shared_from_this();
  settle({}, std::move(e));
  if (auto l = lookup_.lock()) {
    lookup_.reset();
    l->remove(this);
  }
}

void DnsWaiter::cancel() {
  leave(Error::make(ErrorKind::cancelled, "DNS lookup of " + printable(host_, 254) + " cancelled"));
}

// -------------------------------------------------------------- DnsResolver
std::shared_ptr<DnsResolver> DnsResolver::create(IoThread& io, DnsOptions opts) {
  return std::shared_ptr<DnsResolver>(new DnsResolver(io, std::move(opts)));
}

DnsResolver::DnsResolver(IoThread& io, DnsOptions opts) : io_(io), opts_(std::move(opts)) {
  config_error_ = validate_dns_options(opts_);
  if (!config_error_) servers_csv(opts_, servers_csv_);
}

DnsResolver::~DnsResolver() {
  if (lookups_.empty()) return;
  // Possibly not on the I/O thread: end the lookups there. (If the loop is
  // gone the task is dropped, and each lookup's destructor cleans up.)
  io_.submit([ls = std::move(lookups_)] {
    for (auto& [k, l] : ls) l->abort(Error::make(ErrorKind::closed, "client closed"));
  });
}

void DnsResolver::forget(const DnsLookup* l) {
  for (auto it = lookups_.begin(); it != lookups_.end(); ++it) {
    if (it->second.get() == l) {
      lookups_.erase(it);
      return;
    }
  }
}

void DnsResolver::close() {
  closed_ = true;
  auto ls = std::move(lookups_);
  lookups_.clear();
  for (auto& [k, l] : ls) l->abort(Error::make(ErrorKind::closed, "client closed"));
}

void DnsResolver::cancel_tag(const std::string& tag) {
  if (tag.empty()) return;
  std::vector<std::shared_ptr<DnsWaiter>> hit;
  for (auto& [k, l] : lookups_) l->collect(tag, hit);
  for (auto& w : hit) w->cancel();
}

std::shared_ptr<DnsWaiter> DnsResolver::resolve(const std::string& host, double timeout, DnsCb cb, std::string tag) {
  auto w = std::make_shared<DnsWaiter>(io_, host, std::move(cb));
  w->tag_ = std::move(tag);
  if (closed_) {
    w->settle({}, Error::make(ErrorKind::closed, "client closed"));
    return w;
  }
  if (!valid_name(host)) {
    w->settle({}, Error::make(ErrorKind::invalid, "invalid host name: " + printable(host, 64)));
    return w;
  }
  {
    // An IP literal needs no lookup (nor the system configuration).
    asio::error_code ec;
    auto literal = asio::ip::make_address(host, ec);
    if (!ec) {
      DnsAnswer a;
      if (literal.is_v6() && literal.to_v6().is_v4_mapped())
        literal = asio::ip::make_address_v4(asio::ip::v4_mapped, literal.to_v6());
      a.addresses.push_back(literal);
      w->settle(std::move(a), {});
      return w;
    }
  }
  size_t waiting = 0;
  for (auto& [k, l] : lookups_) waiting += l->waiting();
  std::string key = host;
  to_lower_inplace(key);
  auto it = lookups_.find(key);
  if (waiting >= kMaxDnsWaiters || (it == lookups_.end() && lookups_.size() >= kMaxDnsLookups)) {
    w->settle({}, Error::make(ErrorKind::connect, "cannot resolve " + printable(host, 254) +
                                                      ": too many DNS lookups in flight"));
    return w;
  }
  if (timeout > 0) {
    w->timer_.expires_after(std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double>(timeout)));
    std::weak_ptr<DnsWaiter> weak = w;
    w->timer_.async_wait([weak](const asio::error_code& ec) {
      if (ec) return;
      if (auto s = weak.lock())
        s->leave(Error::make(ErrorKind::timeout, "timed out resolving " + printable(s->host_, 254),
                             ErrorDetail::connect_timeout));
    });
  }
  if (it != lookups_.end()) {
    w->joined_age_ = Clock::now() - it->second->started();
    w->lookup_ = it->second;
    it->second->add(w);
    return w;
  }
  auto l = std::make_shared<DnsLookup>(io_, weak_from_this(), host);
  lookups_.emplace(std::move(key), l);
  w->lookup_ = l;
  l->add(w);
  l->start(opts_, servers_csv_, config_error_);
  return w;
}

}  // namespace wh
