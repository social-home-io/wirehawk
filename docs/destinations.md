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
native I/O thread). Write it like your code, and [don't mix](callback-forms):
`AsyncClient` awaits an `async def` filter, for example one that asks a database, for one address after
the other. `SyncClient` needs a plain `def` and refuses an `async def` with a `TypeError` at
construction. Only addresses for which it returns exactly `True` are
used; an exception in the filter refuses the request (chained as
`__cause__`). If none passes, `AddressBlockedError` (a `ConnectError`) is
raised and nothing is connected to. The native connect is then **pinned**
to the allowed addresses: Happy Eyeballs only races those and no second DNS
lookup happens, so DNS rebinding between check and connect is not possible.
TLS SNI, certificate verification and `Host` / `:authority` still use the
host name. This applies to every redirect hop, connect retry, WebSocket
handshake, HTTP/2 and HTTP/3 (forced or via Alt-Svc) connect, the same way
for `SyncClient` and `AsyncClient`. A pooled keep-alive connection is only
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
  use `resolver=NativeResolver()` (see [Native DNS resolver](#native-dns-resolver)):
  no lookup threads, every lookup ended at the connect timeout, on
  cancellation or on close, the same on `SyncClient` and `AsyncClient`.
* With `resolver=NativeResolver(...)` the lookups above go to the native
  c-ares resolver instead of the thread pool; everything else here (the
  cache, the filter, pinning) is the same.
* Each client caches those answers per host name for `dns_cache_ttl`
  seconds (default 10, like aiohttp's `ttl_dns_cache`; `None` or `0`
  disables the cache; at most 1024 names). Only the answer is cached:
  `address_filter` still runs, and the request is still pinned, on every
  request. The cache belongs to the client: its TTL and
  `client.clear_dns_cache(host=None)` (one host, or every host; on `SyncClient`
  and `AsyncClient`) never affect another client. After a clear, an answer
  from a lookup that was already running is used but not cached.
* Resolving and the filter count against the connect timeout, which also ends an
  `async def` filter: what they took is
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
  earlier deadline); `SyncClient` refuses one with `TypeError` at construction.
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
* A client for a [Unix domain socket](client-unix-socket) (`unix_path=`)
  resolves nothing and has no address to vet: `address_filter=` and
  `resolver=` are refused there (`ValueError`), not ignored.

(redirect-zones)=
## Redirects into the local network

`public_address_only` doesn't suit a client that talks to devices in the local network on purpose.
It can still refuse to be sent there by somebody else:

```python
from wirehawk.client import AsyncClient, RedirectConfig, RedirectZones

async with AsyncClient(redirects=RedirectConfig(zones=RedirectZones.NO_MORE_PRIVATE)) as c:
    await c.get("http://192.168.1.20/status")  # fine: you asked for it
    await c.get("https://example.com/")  # AddressBlockedError if it redirects to 192.168.1.20
```

There are three zones: public addresses, private ones, and loopback. A redirect may lead to
the zone of the server that sent it or to a more public one. Otherwise the client raises
[`AddressBlockedError`](#address-filtering-and-dns-pinning) and connects to nothing.

| Redirect from | To public | To private | To loopback |
| --- | --- | --- | --- |
| A public address | Yes | No | No |
| A private address | Yes | Yes | No |
| Loopback | Yes | Yes | Yes |

Private is every address that is neither loopback nor public by `is_public_address`: `192.168.0.0/16`
and the other private networks, link-local with the metadata services of clouds, CGNAT and so on.
`0.0.0.0` and `::` count as loopback.

* The default is `RedirectZones.ANY`: a redirect may lead anywhere. It works the same in `SyncClient` and `AsyncClient`.
* What counts is the address that the redirect really came from, not its host name. The next host is
  resolved and pinned [as above](#address-filtering-and-dns-pinning), so a name can't change its address after the
  check. If it has addresses in several zones, only the allowed ones are used.
* Only redirects are checked. A host name in the URL that you request can itself lead into the local
  network, if its owner wants that. For URLs that others choose, use `address_filter`. Both work
  together: an address has to pass both.
* The error's `redirect_from` is the zone that the redirect came from, and `None` if `address_filter` refused.
* This computer's own address in the local network is private, not loopback.
* It applies to redirects that the client follows. With `follow_redirects=False`, checking `Location` is up to you.
* **Through a proxy** the client can't see who answered. So it resolves and pins every request
  that may follow redirects, also with a proxy from the environment (`trust_env`). This computer then has to
  be able to look up the host names itself, and the proxy has to allow `CONNECT` for `http://` URLs too
  (to port 80), or the requests fail. Only the first allowed address of a host is tried. `socks5h://` is refused for host names.
* A client for a [Unix domain socket](client-unix-socket) follows no redirect to another origin anyway.
* A redirect from a [mock](testing.md) has no address, so it isn't checked.

(vetting-a-url)=
## Vetting a URL

A guard that checks the URL itself (scheme, port, an allowlist of hosts)
must read it as the client does. `urllib.parse` and other parsers don't:
they disagree on backslashes, missing slashes and odd host spellings. Use
`URL.parse` with `strict=True`, check the result, and pass that `URL` (not
the text) to the client. It works the same for `SyncClient` and
`AsyncClient`:

```python
from wirehawk import URL, InvalidURL

try:
    url = URL.parse(user_supplied_url, strict=True)
except InvalidURL as exc:
    print("refused", exc.error)  # e.g. "invalid-reverse-solidus"
else:
    if url.scheme == "https" and url.effective_port == 443:
        r = client.get(url)
```

Without `strict`, `URL.parse` repairs what a browser would. With it, text
that leaves room for another destination or path raises `InvalidURL`, and
`error` is the WHATWG validation error:

| `error` | Refused, for example |
| --- | --- |
| `invalid-reverse-solidus` | a backslash before the query or fragment: `http://ex.com\@evil.com/` |
| `special-scheme-missing-following-solidus` | `http:ex.com/a`, `http:///ex.com/` |
| `invalid-credentials` | any user-info, also an empty one: `http://@ex.com/` |
| `host-missing` | `http://`, `http://:80/` |
| `port-invalid`, `port-out-of-range` | `http://ex.com:8x/`, `http://ex.com:65536/` |
| `missing-scheme-non-relative-URL` | relative references: `/a`, `//ex.com/` |
| `invalid-URL-unit` | whitespace, ASCII control characters and lone surrogates, anywhere in the text |

The remaining names are wirehawk's own, for text that the standard accepts
without an error or that the parser refuses without saying why:

| `error` | Refused, for example |
| --- | --- |
| `unsupported-scheme` | anything but http, https, ws and wss |
| `percent-encoded-dot-segment` | `http://ex.com/%2e%2e/x` |
| `port-not-canonical` | `http://ex.com:0443/`, `http://ex.com:/` |
| `host-not-canonical` | `http://127.1/`, `http://0x7f.0.0.1/`, `http://%65x.com/`, full-width letters |
| `host-invalid` | `http://256.0.0.1/`, `http://[::1/` |

Letter case, internationalised host names (IDNA), an explicit default port,
the notation of an IPv6 address and plain dot segments (`/a/../b`) are still
normalised. A missing path becomes `/`, and an empty `?` or `#` is dropped.

Links often hold characters after the host that the standard calls invalid
or that need percent-encoding. They can't change the destination, so they are
accepted and sent as a browser sends them: `<` or `é` is percent-encoded,
while `?x[]=1`, `a|b`, a stray `%` and a backslash in the query stay as they
are. A check on the path must look at the returned `URL`, where dot segments
are resolved.

The message of `InvalidURL` quotes the start of the URL without its
user-info but with its query, so log `error` if the query may hold a token.

Strict parsing says nothing about where a host name leads: use
`address_filter` for that. Redirects are resolved without `strict`, so vet
each hop with `address_filter`, limit them with [`RedirectZones`](redirect-zones) or turn them off.

(native-dns-resolver)=
## Native DNS resolver

`resolver=NativeResolver(...)` moves all of a client's name resolution from
the system's `getaddrinfo` (on threads) to [c-ares](https://c-ares.org),
driven by the client's native I/O threads. It is opt-in: `getaddrinfo`
stays the default. `SyncClient` and `AsyncClient` take the same object,
so its name has no `Sync` / `Async` prefix. It plays the role of aiohttp's
aiodns-based resolver:

::::{tab-set}

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.client import NativeResolver, SyncClient, public_address_only

with SyncClient(resolver=NativeResolver(), address_filter=public_address_only) as client:
    r = client.get("https://example.com/")
```

:::

:::{tab-item} Async
:sync: async

```python
from wirehawk.client import AsyncClient, NativeResolver

resolver = NativeResolver(nameservers=["9.9.9.9", "[2620:fe::fe]:53"], timeout=1.0, tries=2)
async with AsyncClient(resolver=resolver) as c:
    r = await c.get("https://example.com/")
```

:::
::::

* **No lookup threads, every lookup ends.** A lookup is a few non-blocking
  sockets and a timer on the I/O loop. It ends when it is answered, when
  the connect timeout expires (`ConnectTimeout`; lookup plus connect stay
  within `Timeout.connect`), when `Timeout.total` expires first
  (`TotalTimeout`; queued lookups and retries included), when its request
  is cancelled, or when the
  client is closed (`ConnectionClosedError`), and then it stops querying
  at once (its sockets are closed). A name whose server never answers
  costs a socket and a timer until its deadline and never delays other
  names. A connect's lookup is shared by the requests waiting for that
  origin: it ends when the last of them is cancelled.
* **Everything the client resolves uses it:** request and WebSocket
  connects, HTTP/3 (QUIC), proxy host names, and, with `address_filter`,
  the per-request lookups whose answer is vetted and pinned. Python is
  never called per lookup.
* **Options.** `nameservers`: IP addresses with an optional port
  (`"192.0.2.53"`, `"192.0.2.53:5353"`, `"2001:db8::53"`,
  `"[2001:db8::53]:5353"`; at most 32; host names are refused), `None`:
  the system's. `timeout`: seconds per attempt, `tries`: attempts per
  query and server; `None`: the system's (resolv.conf `options timeout:` /
  `attempts:`, else 2 s and 3). `rotate=True` spreads queries over the
  servers (`False`: as the system configures). Invalid values raise
  `ValueError` / `TypeError` when the `NativeResolver` is created.
* **Caching.** With `address_filter`, answers go into the client's DNS
  cache exactly like system-resolver answers: `dns_cache_ttl` and
  `clear_dns_cache()` apply. Without `address_filter`, a name is only
  looked up when a new connection is dialled (a pooled connection needs no
  lookup), and that lookup is not cached, the same as the default
  `getaddrinfo` path. The filtered path caches because it looks a name up
  on *every* request; the unfiltered path does not need to, and keeping it
  uncached means a DNS change reaches the next new connection. c-ares's own
  answer cache is disabled, so `dns_cache_ttl` is the only cache.
* **Bounds.** Concurrent lookups of one name share one query. At most 256
  names resolve at once per connection pool shard; callers for further
  names wait in a first-come queue until a lookup ends, each within its
  own connect timeout (and cancellable). At most 4096 callers wait per
  shard, resolving and queued together; beyond that a lookup fails at once
  with `ConnectError` ("too many DNS lookups in flight"). Answers are A
  and AAAA records, sorted by RFC 6724 like `getaddrinfo` sorts them,
  then raced with Happy Eyeballs as before; at most 64 addresses per name
  are used. UDP answers are limited to the EDNS
  size (1232 bytes); a truncated answer is retried over TCP (the DNS
  maximum, 64 KiB). Host names that are not plain ASCII without spaces or
  controls are refused before any query.
* **Errors.** NXDOMAIN, no A/AAAA records, SERVFAIL, a refusing or
  unreachable server and malformed answers raise `ConnectError` ("cannot
  resolve <host>: ...", retried by `RetryConfig.connect_retries` like
  other connect errors). A lookup that times out raises `ConnectTimeout`
  (not retried), whether the connect timeout expired or c-ares gave up
  after `timeout` x `tries` (with `getaddrinfo`, the C library's own
  timeout surfaces as `ConnectError`). Same on both clients, with and
  without `address_filter`.

Differences from the system resolver:

* **No NSS.** c-ares implements DNS and the hosts file, not the
  `nsswitch.conf` modules: mDNS `.local` names (nss-mdns, Avahi; Bonjour on
  macOS), names only systemd-resolved knows (LLMNR, `_gateway`, the
  machine's own host name from nss-myhostname / nss-resolve), NIS and LDAP
  do not resolve. systemd-resolved's stub server (`127.0.0.53` in
  `/etc/resolv.conf`) still answers ordinary DNS names, and so does
  Docker's embedded DNS.
* **Configuration.** Linux: `/etc/resolv.conf` (`nameserver`, `search`,
  `domain`, `options ndots/timeout/attempts/rotate/use-vc`), the
  `LOCALDOMAIN` and `RES_OPTIONS` environment variables, and the order of
  `files` and `dns` on the `hosts:` line of `/etc/nsswitch.conf` (other
  sources are ignored). macOS: the system DNS configuration (the default
  resolvers' servers and search domains that `scutil --dns` shows), not
  `/etc/resolv.conf`; per-domain resolvers (`/etc/resolver/<domain>`,
  split DNS of many VPN clients) are not used. `nameservers=` replaces the
  servers only; search domains and `ndots` still apply.
* **Hosts file.** `/etc/hosts` is consulted before DNS unless
  `nsswitch.conf` orders otherwise (the `CARES_HOSTS` environment variable
  is ignored), with and without `nameservers=`. The resolver rejects names
  with a leading dot or consecutive dots before consulting the hosts file
  or DNS. For a name ending in a single dot,
  the resolver checks the dotted hosts-file entry first. If it finds no
  match, it retries without the final dot. DNS queries keep the dot so the
  name remains absolute. Each connection pool shard
  keeps one parsed copy and parses the file again only after it changes
  (its modification time), so a large hosts file costs one parse per
  change, not one per lookup; edits apply to the next lookup. The order of
  `files` and `dns` is read once, when the shard starts resolving.
* **localhost.** `localhost` and every `*.localhost` name, in any case and
  with or without the final dot, resolve to the loopback addresses
  (hosts-file entries, completed with `127.0.0.1` and `::1`; RFC 6761) and
  are never sent to a DNS server. `.onion` names fail
  without a query (RFC 7686). IP literals need no lookup.
* **No `AI_ADDRCONFIG`.** AAAA answers are used on hosts without IPv6
  connectivity too; RFC 6724 sorting puts unreachable addresses last and
  Happy Eyeballs falls back to IPv4.
* `fork()`: as for the rest of the client: a child builds new connection
  pools, and with them new resolvers, on first use; lookups running in the
  parent at the fork stay the parent's (the child never touches them, it
  leaks them).
