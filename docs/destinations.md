# Address filtering and DNS pinning

For URLs that come from users, refuse private destinations and pin the
address that was checked:

```python
from wirehawk import AddressBlockedError
from wirehawk.client import AsyncClient, public_address_only

async with AsyncClient(address_filter=public_address_only, trust_env=False) as c:
    try:
        r = await c.get(user_supplied_url)
    except AddressBlockedError as exc:  # a ConnectError; never retried
        print("refused", exc.host, exc.addresses)
```

With `address_filter=` and/or `resolver=` set, the client resolves each
request's host itself before connecting (an IP-literal host is taken as
written), then calls `address_filter(host, address, port)` for every
address, on the calling thread (the event loop for `AsyncClient`; never a
native I/O thread). Only addresses for which it returns exactly `True` are
used; an exception in the filter refuses the request (chained as
`__cause__`). If none passes, `AddressBlockedError` (a `ConnectError`) is
raised and nothing is connected to. The native connect is then **pinned**
to the allowed addresses: Happy Eyeballs only races those and no second DNS
lookup happens, so DNS rebinding between check and connect is not possible.
TLS SNI, certificate verification and `Host` / `:authority` still use the
host name. This applies to every redirect hop, connect retry, WebSocket
handshake, HTTP/2 and HTTP/3 (forced or via Alt-Svc) connect, the same way
for `Client` and `AsyncClient`. A pooled keep-alive connection is only
reused by a request when the address it is connected to is among that
request's vetted addresses (so rotating DNS answers keep their connection,
and a filter that changes its mind applies to the next request).
Connection limits still count per host; requests with different vetted
addresses dial separately, a failed dial only fails requests with the same
addresses, and when a limit blocks a dial, idle connections to addresses
the waiting requests may not use are closed to make room.

* Without `resolver`, the system resolver (`getaddrinfo`) runs on up to 16
  process-wide background threads (idle ones exit after 30 s), so one name
  that is slow to resolve does not hold up other requests; concurrent
  lookups of one name share one call. A lookup whose callers all gave up
  (timeout, cancellation) is dropped before it starts, and at most 256
  lookups wait for a thread: beyond that a new name fails at once with
  `ConnectError`. A lookup that never returns keeps one thread:
  `getaddrinfo` cannot be interrupted, so a deployment that fetches URLs
  from untrusted input (whose names may be made to resolve slowly) should
  consider an async `resolver=` with `AsyncClient`, e.g. one built on
  aiodns, which is cancelled at the connect timeout.
* Each client caches those answers per host name for `dns_cache_ttl`
  seconds (default 10, like aiohttp's `ttl_dns_cache`; `None` or `0`
  disables the cache; at most 1024 names). Only the answer is cached:
  `address_filter` still runs, and the request is still pinned, on every
  request. The cache belongs to the client: its TTL and
  `client.clear_dns_cache(host=None)` (one host, or every host; on `Client`
  and `AsyncClient`) never affect another client. After a clear, an answer
  from a lookup that was already running is used but not cached.
* Resolving counts against the connect timeout: what the lookup took is
  taken off the connect's budget, so lookup plus connect stay within
  `Timeout.connect`. If `Timeout.total` expires first during lookup or
  connect, the request raises `TotalTimeout`. Each retry resolves and
  vets the addresses again within the same total deadline.
* `resolver(host, port) -> addresses` replaces the system resolver
  (strings or `ipaddress` objects in preference order; raise `OSError` for
  "no such name"). It is called on every request and not cached: cache in
  the resolver if needed. A static answer pins a host to an address of your
  choice: `resolver=lambda host, port: ["203.0.113.7"]`. Both clients call
  a plain function directly: neither timeout can interrupt it (an
  overrun is reported once it returns), and under `AsyncClient`
  it runs on, and blocks, the event loop: keep it fast or make it `async`.
  Only `AsyncClient` takes a coroutine function (awaited, cancelled at the
  earlier deadline); `Client` refuses one with `TypeError` at construction.
  A `TimeoutError` from a resolver becomes `ConnectTimeout`, any other
  `OSError` a `ConnectError`, in both clients.
* A pinned request ignores an Alt-Svc HTTP/3 endpoint on another port than
  the origin's (the filter vetted the origin's port), and keeps using TCP.
* Addresses reach the filter normalised: IPv4-mapped IPv6
  (`::ffff:127.0.0.1`) as the IPv4 address (which is what gets dialled);
  other IPv6 forms embedding IPv4 (NAT64 `64:ff9b::/96`, 6to4, Teredo,
  `::a.b.c.d`) stay IPv6, as do scope ids (`fe80::1%eth0`). URL hosts are
  already canonical (`0x7f.1` and `2130706433` are `127.0.0.1`). At most
  64 addresses per host are considered.
* `public_address_only` (an `address_filter`) and `is_public_address` allow
  globally routable unicast only. They refuse loopback, RFC 1918,
  link-local (incl. `169.254.169.254`), CGNAT `100.64/10`, ULA,
  site-local, multicast, unspecified (`0.0.0.0` and `::` reach the local
  host on Linux), broadcast, reserved, documentation and benchmarking
  ranges, scoped addresses, and IPv6 forms whose embedded IPv4 address is
  any of those. Only the well-known NAT64 prefix `64:ff9b::/96` is judged
  by its embedded IPv4 address (NAT64 addresses of public IPv4 hosts are
  allowed); the local-use `64:ff9b:1::/48` is refused, and a
  network-specific NAT64 prefix of your network is not recognised: refuse
  it in your own filter if its embedded addresses can be private. A filter
  of your own should refuse unspecified addresses too.
* **Proxies.** The proxy's own address is configuration, not a
  destination: it is not filtered. The *target* is resolved and vetted
  locally, and the tunnel is opened to the vetted address, never to the
  name: `CONNECT 203.0.113.7:443` (plain `http://` URLs are then tunnelled
  with CONNECT too instead of forwarded, since a forwarding proxy would
  resolve the name itself), or a SOCKS5 request carrying the IPv4/IPv6
  address. Through a proxy only the first allowed address is used.
  `socks5h://` (remote DNS) cannot vet host names: requests to names are
  refused with `InvalidRequestError` (use `socks5://`); IP-literal hosts
  are vetted and sent as addresses.
* Requests answered by a `wirehawk.testing` interceptor make no connection
  and are not filtered.
