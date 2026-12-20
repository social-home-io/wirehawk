// wirehawk core: the opt-in native DNS resolver (c-ares, driven by an
// IoThread's io_context: no resolver threads, every lookup cancellable).
//
// Each name being resolved over DNS gets its own c-ares channel. c-ares has
// no way to cancel one query of a shared channel (ares_cancel() cancels all
// of them), while destroying a channel ends its query at once and closes its
// sockets: so a lookup nobody waits for any more (every caller cancelled or
// timed out, or the pool closed) is really gone, not left running in the
// background. Concurrent lookups of one name share one channel. Those
// channels only do DNS ("b"); the hosts file is answered by one long-lived
// files-only channel per resolver, which keeps the parsed file and re-reads
// it only when its modification time changes (a large hosts file is not
// parsed again on the I/O thread for every lookup). localhost names never
// reach DNS (RFC 6761).
//
// At most kMaxDnsLookups names resolve at once; callers for further names
// wait in a FIFO queue (bounded with every other waiter by kMaxDnsWaiters,
// each by its own deadline) until a lookup ends.
//
// The channel's sockets are watched through the io_context (socket-state
// callback -> posix::stream_descriptor::async_wait -> ares_process_fds) and
// its retransmission timeouts through a steady_timer (ares_timeout).
// Everything runs on the owning I/O thread; c-ares is built without thread
// support. A fork() child never touches a parent's resolver (the engine,
// its pools and their channels are leaked there, see Engine::inherited).
#pragma once

#include <deque>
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
  // The hosts file to read; empty: the system's. (Not exposed to Python:
  // a hook for tests.)
  std::string hosts_file;
};

// Distinct names resolving at once, per resolver (pool); callers for more
// names queue until a lookup ends.
inline constexpr size_t kMaxDnsLookups = 256;
// Callers waiting for answers at once (resolving or queued), per resolver;
// more fail at once.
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
  std::weak_ptr<DnsResolver> queued_in_;  // set while waiting for a lookup slot
  Clock::time_point asked_ = Clock::now();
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

  // I/O thread. Resolve `host` (A and AAAA, the hosts file and DNS in the
  // order the system configures). `timeout` > 0: this caller's deadline (a timeout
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
  size_t queued() const noexcept { return queue_.size(); }
  IoThread& io() noexcept { return io_; }

 private:
  friend class DnsLookup;
  friend class DnsWaiter;
  DnsResolver(IoThread& io, DnsOptions opts);
  void forget(const DnsLookup* l);
  // Join the lookup of `key` or start one (a slot must be free or `key` in flight).
  void begin(const std::string& key, const std::shared_ptr<DnsWaiter>& w);
  void unqueue(const DnsWaiter* w);
  void schedule_drain();
  void drain();
  // The hosts file (and localhost names): true and `out` set when `host` is
  // in it. Synchronous: a files-only channel never does I/O beyond the file.
  bool hosts_lookup(const std::string& host, DnsAnswer& out);
  bool init_files();

  IoThread& io_;
  DnsOptions opts_;
  const long pid_;           // like Engine::inherited(): a fork() child never tears down
  std::string servers_csv_;  // c-ares form of opts_.nameservers ("" = system)
  Error config_error_;
  std::unordered_map<std::string, std::shared_ptr<DnsLookup>> lookups_;  // by lower-cased name
  struct Queued {
    std::string key;
    std::shared_ptr<DnsWaiter> w;
  };
  std::deque<Queued> queue_;  // callers waiting for a lookup slot, oldest first
  bool drain_posted_ = false;
  void* files_ = nullptr;   // ares_channel_t*: files-only, lives as long as the resolver
  bool files_tried_ = false;
  bool files_first_ = true;  // the system's order: hosts file before DNS
  bool use_files_ = true;    // the system consults the hosts file at all
  bool use_dns_ = true;      // ... and DNS
  bool closed_ = false;
};

}  // namespace wh
