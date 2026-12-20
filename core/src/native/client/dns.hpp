// wirehawk core: the opt-in native DNS resolver (c-ares, driven by an
// IoThread's io_context: no resolver threads, every lookup cancellable).
//
// Each name being resolved gets its own c-ares channel. c-ares has no way to
// cancel one query of a shared channel (ares_cancel() cancels all of them),
// while destroying a channel ends its query at once and closes its sockets:
// so a lookup nobody waits for any more (every caller cancelled or timed
// out, or the pool closed) is really gone, not left running in the
// background. Concurrent lookups of one name share one channel.
//
// The channel's sockets are watched through the io_context (socket-state
// callback -> posix::stream_descriptor::async_wait -> ares_process_fds) and
// its retransmission timeouts through a steady_timer (ares_timeout).
// Everything runs on the owning I/O thread; c-ares is built without thread
// support. A fork() child never touches a parent's resolver (the engine,
// its pools and their channels are leaked there, see Engine::inherited).
#pragma once

#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include "base/common.hpp"
#include "base/io.hpp"

namespace wh {

struct DnsOptions {
  bool enabled = false;
  // "203.0.113.1", "203.0.113.1:5353", "2001:db8::1" or "[2001:db8::1]:5353";
  // empty: the system configuration (resolv.conf; macOS: the system's).
  std::vector<std::string> nameservers;
  int timeout_ms = 0;   // per attempt; 0: system default
  int tries = 0;        // attempts per server; 0: system default
  bool rotate = false;  // true: spread queries over the servers; false: as configured
};

// Distinct names resolving at once, per resolver (pool); more fail at once.
inline constexpr size_t kMaxDnsLookups = 256;
// Callers waiting for answers at once, per resolver; more fail at once.
inline constexpr size_t kMaxDnsWaiters = 4096;
inline constexpr size_t kMaxDnsNameservers = 32;
inline constexpr int kMaxDnsTimeoutMs = 300 * 1000;
inline constexpr int kMaxDnsTries = 16;

// ErrorKind::invalid when `o` is not usable (syntax, ranges).
Error validate_dns_options(const DnsOptions& o);

struct DnsAnswer {
  // In preference order (RFC 6724, as getaddrinfo sorts), IPv4-mapped IPv6
  // as IPv4, no duplicates, at most kMaxPinnedAddresses.
  std::vector<asio::ip::address> addresses;
  // Zero when this caller started the lookup; else how long before this
  // caller joined it the (shared) lookup had started.
  Clock::duration joined_age{};
};
using DnsCb = std::function<void(DnsAnswer, Error)>;

class DnsLookup;
class DnsResolver;

// How a connect uses the native resolver: lookups made with one `tag` can
// be abandoned together (DnsResolver::cancel_tag). No resolver: getaddrinfo.
struct DnsUse {
  std::shared_ptr<DnsResolver> resolver;
  std::string tag;
  explicit operator bool() const noexcept { return resolver != nullptr; }
};

// One caller's wait for a lookup. I/O thread only.
class DnsWaiter : public std::enable_shared_from_this<DnsWaiter> {
 public:
  DnsWaiter(IoThread& io, std::string host, DnsCb cb);
  // Give up: the callback runs with ErrorKind::cancelled (unless it already
  // ran). The last waiter to leave ends the lookup.
  void cancel();

 private:
  friend class DnsLookup;
  friend class DnsResolver;
  // Run the callback once (posted: never from inside the caller's stack).
  void settle(DnsAnswer a, Error e);
  void leave(Error e);

  IoThread& io_;
  std::string host_;
  DnsCb cb_;
  asio::steady_timer timer_;
  std::weak_ptr<DnsLookup> lookup_;
  Clock::duration joined_age_{};
  std::string tag_;
};

class DnsResolver : public std::enable_shared_from_this<DnsResolver> {
 public:
  // Options must have passed validate_dns_options() (else every lookup fails).
  static std::shared_ptr<DnsResolver> create(IoThread& io, DnsOptions opts);
  ~DnsResolver();
  DnsResolver(const DnsResolver&) = delete;
  DnsResolver& operator=(const DnsResolver&) = delete;

  // I/O thread. Resolve `host` (A and AAAA, the hosts file first as the
  // system configures it). `timeout` > 0: this caller's deadline (a timeout
  // error classified as a connect timeout); otherwise the c-ares attempts
  // bound it. `cb` runs exactly once, on the I/O thread, never from inside
  // resolve().
  std::shared_ptr<DnsWaiter> resolve(const std::string& host, double timeout, DnsCb cb, std::string tag = {});
  // I/O thread. Cancel every waiter resolving with `tag` (non-empty).
  void cancel_tag(const std::string& tag);
  // I/O thread. Fail every waiter with ErrorKind::closed and destroy every
  // channel; later lookups fail the same way.
  void close();

  size_t lookups() const noexcept { return lookups_.size(); }
  IoThread& io() noexcept { return io_; }

 private:
  friend class DnsLookup;
  DnsResolver(IoThread& io, DnsOptions opts);
  void forget(const DnsLookup* l);

  IoThread& io_;
  DnsOptions opts_;
  std::string servers_csv_;  // c-ares form of opts_.nameservers ("" = system)
  Error config_error_;
  std::unordered_map<std::string, std::shared_ptr<DnsLookup>> lookups_;  // by lower-cased name
  bool closed_ = false;
};

}  // namespace wh
