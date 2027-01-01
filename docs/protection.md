# Protecting a server

The [safe defaults](defaults.md) need no setup. This page covers what depends on
your deployment and application. Everything here works the same in `async def`
and `def` handlers.

For stricter defaults and an example of an API behind a reverse proxy, see
[Security profile](security-profile.md).

To require a login, see [Authentication and permissions](authentication.md). To
allow a route from some networks only, see its [`networks`](route-networks), and to allow it
without TLS from some only, its [`plain_http`](plain-http).

To record refused requests, failed logins and bans, see
[security events](security-events.md).

To answer only for your own host names, see [Allowed hosts](allowed-hosts).

To see what a new policy would refuse before it does, see [Trying out a policy](report-only).

To let pages of other sites read responses, see [CORS](cors.md). It is no
protection against [forged requests](cors-and-csrf). To refuse those, see
[requests from other sites](cross-site-requests).

(behind-a-reverse-proxy)=
## Behind a reverse proxy

A reverse proxy opens the connections, so `request.remote_address` is the
proxy's address. List your proxies in `trusted_proxies`, and
`request.client_ip` is the address of the client:

```python
from wirehawk.web import Application, AsyncRequest, Response, ServerConfig

app = Application(config=ServerConfig(trusted_proxies=["10.0.0.0/8", "::1"]))


@app.get("/whoami")
async def whoami(request: AsyncRequest) -> Response:
    return Response(text=str(request.client_ip))
```

| | |
| --- | --- |
| `request.remote_address` | The peer of the connection: a client or a proxy. `::` on a [Unix domain socket](unix-listeners), the declared address on an [adopted connection](adopted-listeners) |
| `request.client_ip` | The client, as an `IPv4Address` or `IPv6Address` |
| `request.client_network` | The client to count or refuse by: an IPv4 address, or an IPv6 network of `ServerLimits.client_ipv6_prefix` bits (`/64`), since one IPv6 client can usually use any address in it |

The client comes from the `X-Forwarded-For` header, which each proxy extends
with the address it was called from:

- The header counts only if the peer is a trusted proxy. `trusted_proxies` is
  empty by default, so nobody's is believed.
- It is read from the right. The first address that is no trusted proxy is the
  client; what stands left of it is only what that client claimed. If all are
  trusted proxies, the leftmost is the client, unless `proxy_hops` (below) ends
  the search before.
- An entry may carry a port (`192.0.2.1:4711`, `[2001:db8::1]:4711`), which is
  ignored. One that is no IP address ends the search, and the last trusted proxy
  found stands for the client.
- IPv4-mapped IPv6 addresses such as `::ffff:192.0.2.1` are IPv4 addresses
  here, in `trusted_proxies` as well.

With `trusted_proxies` set, the built-in [access log](logging.md) line shows
`client_ip`. Trusted proxies are also exempt from the
[limit per client](connections-per-client) on connections, which can't tell
their clients apart.

:::{warning}
Only list proxies that set or extend `X-Forwarded-For` themselves. One that
passes the header on unchanged, such as a TCP load balancer, lets every client
choose its own address. List the proxy's own address or network, not all
private networks, if others can connect from there: every host in it can name
any client, and has no limit on its connections.
:::

If you can't name the proxies exactly, for example because their addresses
change in a container network, say with `proxy_hops` how many there are:

```python
config = ServerConfig(trusted_proxies=["127.0.0.0/8", "172.16.0.0/12"], proxy_hops=1)
```

At most that many entries are read, and the last of them is the client, whatever
network it is in. Without the bound, a client that reaches the proxy from one of
these networks, for example through Docker's NAT, is taken for another proxy, and
the address it wrote into the header itself for the client. Set the exact
number: with a higher one that can still happen, with a lower one `client_ip`
is a proxy's address. The peer still has to be in `trusted_proxies`, and a host
in there that reaches the server directly can still name any client.

`request.scheme`, `request.secure`, `request.host` and `request.url` always
describe the connection to the proxy. For the address clients use, see the
[public origin](public-origin).

(public-origin)=
### The public origin

Behind a proxy that ends TLS, `request.url` may be `http://10.0.0.5:8080/x`,
while the client asked for `https://app.example/x`. For absolute links and
redirects, use the properties below. The
[same-origin check of WebSockets](websocket-origins) uses them, too.

| | |
| --- | --- |
| `request.public_origin` | The scheme, host and port the client uses, as a `str` without a trailing slash: `"https://app.example"` |
| `request.public_scheme` | Its `"http"` or `"https"`, also for a request without a `Host` |
| `request.public_url` | The same with the request's path and query, as a `URL` |

Both are properties of `AsyncRequest` and `SyncRequest`. By default, they are
those of the connection, which is right for a server that clients reach
directly, over HTTP or HTTPS. Behind a proxy, there are two ways to set them.

#### One known address

If clients use one address, configure it. This is the safest way, as nothing a
client or a proxy sends can change it:

::::{tab-set}
:::{tab-item} Async
:sync: async

```python
from wirehawk.web import Application, AsyncRequest, Response, ServerConfig

app = Application(config=ServerConfig(public_origin="https://app.example"))


@app.get("/invite")
async def invite(request: AsyncRequest) -> Response:
    return Response(text=f"{request.public_origin}/join/1234")
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.web import Application, Response, ServerConfig, SyncRequest

app = Application(config=ServerConfig(public_origin="https://app.example"))


@app.get("/invite")
def invite(request: SyncRequest) -> Response:
    return Response(text=f"{request.public_origin}/join/1234")
```

:::
::::

It applies to every request, also to one that reaches the server directly or
under another name, and needs no `trusted_proxies`. The value is
`http(s)://host[:port]`. A path, query or user name is refused with a
`ValueError`.

#### Several addresses

If the address differs between requests, let the proxies name it with
`X-Forwarded-Proto` and `X-Forwarded-Host`:

```python
config = ServerConfig(trusted_proxies=["10.0.0.0/8"], forwarded_origin=True)
```

The outermost proxy, the edge, must **replace** both headers. With nginx:

```nginx
proxy_set_header X-Forwarded-Proto $scheme;
proxy_set_header X-Forwarded-Host  $host;
proxy_set_header X-Forwarded-For   $remote_addr;
```

`$host` has no port: on another port than 80 and 443, write `$host:$server_port`.

Further proxies between the edge and the server must pass both on unchanged, and append the
address they were called from to `X-Forwarded-For`
(`$proxy_add_x_forwarded_for`). They must not set `X-Forwarded-Proto` to their
own `$scheme`: that is the connection from the edge. A
[`ProxyResponse`](proxying.md) preserves every line of both headers when the
edge is in its application's `trusted_proxies`. This lets the server reject
repeated values when it reads the public origin. With two proxies:

```python
config = ServerConfig(trusted_proxies=["10.0.0.0/8"], proxy_hops=2, forwarded_origin=True)
```

:::{warning}
An edge that passes on what the client sent, or appends to it, lets every client
choose the address in your links, such as the one in a password reset mail. If
the edge sets only one of the headers, make it remove the other one. The host is
checked for its form only: an edge that accepts any `Host` passes any on. Let it
refuse unknown names, or set `public_origin`.
:::

- The headers count only if the peer is a trusted proxy. From anybody else they
  are ignored.
- A header that is missing leaves the value of the connection: `request.scheme`,
  or `request.host`, if the proxy passes `Host` on.
- Each header must hold one value. A list (`https, http`) or a repeated header is
  refused, even if the values are the same: it doesn't tell which proxy wrote what.
- The scheme is `http` or `https`. `ws` and `wss`, which some proxies send for
  WebSockets, count as these.
- The host is a name, an IPv4 address or an IPv6 address in brackets, and
  optionally a port. It must be in canonical form: `%65vil.example`, `127.1` and
  `a.example:080` are refused.
- With `proxy_hops`, the request must have passed that many proxies according to
  `X-Forwarded-For`. With fewer, it went around the edge, and nobody replaced
  what the client sent. Without `proxy_hops` this is not checked: make sure that
  clients can't reach the inner proxies.

If a value is refused, reading `public_origin` or `public_url` raises
`HTTPBadRequest`, which the client gets as a 400. Requests whose handlers don't
read them are answered as usual. The same happens if the host has to come from
`Host` and that is missing or invalid.

`forwarded_origin` without `trusted_proxies`, or together with `public_origin`,
is a `ValueError`. `Forwarded` (RFC 7239), `X-Forwarded-Port` and
`X-Forwarded-Prefix` are not evaluated.

(strict-forwarded)=
### Refusing wrong forwarding headers

By default, a forwarding header that doesn't count is ignored, and a chain is
read as far as it is valid. A wrong list of proxies then goes unnoticed: the
application runs, but takes a proxy for the client. If you know exactly how
requests reach the server, let it refuse all others:

```python
config = ServerConfig(trusted_proxies=["10.0.0.0/8"], proxy_hops=1, strict_forwarded=True)
```

This works the same in both execution modes, for `async def` and `def` handlers.
The answer is a 400 before any middleware or handler runs, with one of these
reasons in its body:

| Reason | The request |
| --- | --- |
| `forwarding header from a peer that is no trusted proxy` | has `Forwarded`, `X-Real-IP` or any `X-Forwarded-*`, and its peer is not in `trusted_proxies` |
| `malformed X-Forwarded-For` | comes from a trusted proxy, and any entry of the header is empty or no IP address (a port is fine), also one left of the client |
| `the request passed fewer proxies than expected` | comes from a trusted proxy, and `X-Forwarded-For` shows fewer proxies than `proxy_hops`, or is missing |
| `invalid X-Forwarded-Proto`, `invalid X-Forwarded-Host` | comes from a trusted proxy, and the header is repeated, a list or invalid. Only with [`forwarded_origin`](public-origin), and then for every request, not only when a handler reads the origin |

These are accepted:

- Requests without forwarding headers from peers that are no trusted proxies.
  `strict_forwarded` doesn't keep clients from going around the proxy: do that with the
  listen address or a firewall.
- Several `X-Forwarded-For` lines. They are one list, and some proxies add a
  line instead of extending the last.
- More entries than `proxy_hops`, if all are addresses. They are what the client
  sent to a proxy that appends.
- Without `proxy_hops`, a trusted proxy's request that has no `X-Forwarded-For`.
  With `proxy_hops` it is refused, which includes a health check that the proxy
  sends itself.
- From trusted proxies, headers that the server doesn't evaluate, such as
  `Forwarded` and `X-Real-IP`.

Without `trusted_proxies`, every forwarding header is refused. Clients behind a
company's web proxy may send one without knowing, so on a server that they reach
directly, this locks them out. For the same reason, let the edge replace
`X-Forwarded-For` instead of appending to it: otherwise an entry such as
`unknown`, which some web proxies write, gets the client a 400.

Like the 404 of [`strict_paths`](strict-paths), the 400 goes through
`on_response_prepare` and the access log. No middleware sees the request, so
`BanMiddleware` doesn't count it. If a request is refused for both, it gets the 400.

(diagnosing-forwarded)=
#### Finding the cause

Each refusal is a warning on the `wirehawk.web` logger with the address of the
peer and the reason:

```text
Refused a request from 172.18.0.1 (strict_forwarded): forwarding header from a peer that is no trusted proxy
```

It never contains header fields, neither names nor values, nor the path. Each
reason is logged at most once a minute per process, with the number of lines
left out since the last one. The [access log](logging.md) has every refused
request, as a 400.

| Reason | Check |
| --- | --- |
| `forwarding header from a peer that is no trusted proxy` | Is the address in the warning that of your proxy? Then add it to `trusted_proxies`. In a container network, it is often the one of a gateway. Otherwise a client reached the server directly |
| `malformed X-Forwarded-For` | Does a proxy write names or `unknown` instead of addresses, or does the edge append to what clients send? |
| `the request passed fewer proxies than expected` | Is `proxy_hops` the number of proxies, does each one append its peer to `X-Forwarded-For`, and are all but the client in `trusted_proxies`? Is it a health check, or did a client go around the edge? |
| `invalid X-Forwarded-Proto`, `invalid X-Forwarded-Host` | Does only the edge set the header, and does it replace the client's? |

To try a setup, send the server a request like the proxy's from a trusted
address, for example with `curl -H 'X-Forwarded-For: 203.0.113.7'`, and compare the reasons.

(allowed-hosts)=
## Allowed hosts

By default, the server answers whatever host a request names. With `allowed_hosts` it
answers only for yours, and every other request gets a 421 (Misdirected Request) before the
application sees it:

```python
from wirehawk.web import Application, ServerConfig

app = Application(config=ServerConfig(allowed_hosts=["app.example", "*.app.example", "192.168.1.20"]))
```

It works the same for `async def` and `def` handlers.

Set it for a server that trusts its network or has pages without a login, for example on a
home network or on `localhost`. Without it, a site can let its own host name resolve to your
server's address (DNS rebinding). For the browser, your server is then a part of that site, so its
scripts can send any request **and read the answers**. The `Host` still has the name of
that site, which gives it away. It also keeps the hosts of others out of links
that you build from `request.url`.

| Entry | Allows |
| --- | --- |
| `"app.example"` | This name only. Write international names as the address bar of a browser shows them. |
| `"*.app.example"` | All names below it, at any depth, but not `app.example` itself |
| `"192.168.1.20"`, `"::1"` | This address, without a zone such as `%eth0` |
| `HostGroup.IP_ADDRESSES` | [Every IP address](allowed-ip-addresses) |

- **Ports don't matter:** `app.example` includes `app.example:8443`. Entries with a scheme or port
  are refused with a `ValueError`. Letter case and a final dot don't matter either.
- **List every way in.** That includes `localhost` and the IP addresses that users type. An
  address isn't allowed just because the server listens on it. If you don't know the addresses, allow
  [all of them](allowed-ip-addresses).
- **Health checks and monitoring** often name an IP address. Give them a `Host` from the list. An
  HTTP/1.0 request without `Host` is refused.
- **All HTTP versions** are checked, by `:authority` in HTTP/2 and HTTP/3, and so are WebSocket handshakes. So are all listeners:
  the [Unix](unix-listeners) and [adopted](adopted-listeners) ones, too. Many clients name `localhost`
  on a Unix socket.
- **Behind a proxy**, the `Host` that the proxy sends counts. If it sends the name of the
  backend, list that one, and let the proxy refuse the hosts that aren't yours. `X-Forwarded-Host`
  is not checked: with `forwarded_origin`, your proxy vouches for it. A
  [`public_origin`](public-origin) can't be wrong that way.
- **It is no login.** Clients other than browsers send any `Host` they like.
- The answer is one of the server's [native errors](native-errors): no hook runs for it, and it is
  neither in the access log nor a [security event](security-events.md).
- To find the entries you forgot, [try the list out](report-only) first.

(allowed-ip-addresses)=
### Any IP address

On a home network, users often open a server by an address that it doesn't know: DHCP and IPv6 prefixes change it, and a
container doesn't see the one of its host. `HostGroup.IP_ADDRESSES` allows them all:

```python
from wirehawk.web import Application, HostGroup, ServerConfig

app = Application(config=ServerConfig(allowed_hosts=["home.local", HostGroup.IP_ADDRESSES]))
```

This still stops DNS rebinding, which takes a host **name**: a page under `http://192.168.1.20/` came from that address.

- **What it gives up:** a request to an address that you never meant is served, too. Clients other than browsers can
  send any address, so links that you build from `request.url` can lead to one that isn't yours. For links in emails, such
  as password resets, set a [`public_origin`](public-origin).
- **Only the usual spelling counts:** four decimal numbers, or IPv6 in brackets, both with or without a port. Others that
  some resolvers understand, such as `2130706433`, `127.1` or `0x7f.0.0.1`, are refused. Browsers send the usual one,
  whatever the user typed.

(report-only)=
## Trying out a policy

A new policy can refuse requests that you didn't think of: a monitor that names an IP address, a form
on another of your sites, a page that loads many files at once. List the policy in
`report_only`, and the server serves what it would refuse and reports it as a
[security event](security-events.md):

```python
import logging

from wirehawk.web import (
    Application,
    CrossSiteConfig,
    SecurityEvent,
    SecurityEventOutcome,
    SecurityPolicy,
    ServerConfig,
)

log = logging.getLogger("policies")


def on_security_event(event: SecurityEvent) -> None:
    if event.outcome is SecurityEventOutcome.REPORTED:
        log.info("would refuse %s %s from %s: %s", event.method, event.route, event.client, event.reason)


app = Application(
    config=ServerConfig(
        public_origin="https://app.example",
        allowed_hosts=["app.example"],
        report_only=[SecurityPolicy.ALLOWED_HOSTS],
    ),
    cross_site=CrossSiteConfig(),  # not listed above, so it is enforced
    on_security_event=on_security_event,
)
```

It works the same for `async def` and `def` handlers. When only requests are left that you want to
refuse, remove the policy from the list.

| `SecurityPolicy` | The policy | Reported as |
| --- | --- | --- |
| `ALLOWED_HOSTS` | [`allowed_hosts`](allowed-hosts) | `HOST`, `UNKNOWN_HOST` |
| `CROSS_SITE` | [`cross_site`](cross-site-requests) of the application | `CROSS_SITE`, `FOREIGN_ORIGIN` |
| `MAX_REQUESTS_PER_CLIENT` | [`max_requests_per_client`](requests-per-client) | `THROTTLING`, `REQUEST_LIMIT` |
| `RATE_LIMIT` | Each [`rate_limit`](route-rate-limits) of the routes and the application | `THROTTLING`, `RATE_LIMIT` |

- **A policy in the list protects nothing.** The server logs a warning at its start that names them.
  Logins, permissions, bans, `networks`, signed links, signed requests and decoys can't be listed: they are always enforced.
- **What is reported:** requests that all policies up to `max_requests_per_client` in the
  [order](policy-order) let pass. What one of them refuses, or the server answers as a CORS preflight, causes no
  report. The steps after that go on as usual, so a reported request can still get a 401 or 404.
  A `rate_limit` is reported where it would refuse the request: one by client before the login, the others between `verify` and `authorize`.
- **Several policies:** a request that more than one listed policy would refuse causes a report for each.
- **The value isn't in the event**, since the client chose it. The `wirehawk.web` logger names the
  host, or the other site, at debug level.
- **Running requests** above the limit, and requests above a `rate_limit`, are reported and don't count, as if they had been refused. A
  request that another listed policy would refuse does count, since it runs.
- **Refused at the start:** a policy in the list that isn't set, and a list without `on_security_event`, where
  nobody would hear of the reports.

(route-rate-limits)=
## Limiting how often routes are called

`rate_limit` on a route is a `RateLimit(limit, window)`: at most `limit` requests per user in any `window` seconds.
What is above gets a 429 with `Retry-After`, doesn't reach the handler and doesn't count:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.web import Application, AsyncRequest, RateLimit, RateLimitKey, Response, json_response


async def too_many(request: AsyncRequest, retry_after: int) -> Response:
    return json_response({"error": "too many requests", "retry_after": retry_after}, status=429)


joins = RateLimit(20, 60)  # per user
logins = RateLimit(300, 60, key=RateLimitKey.CLIENT)  # per client network, before the login is checked
exports = [RateLimit(2, 3600), RateLimit(50, 3600, key=lambda request: "all")]  # per user and in total

app = Application(auth=auth, rate_limit=RateLimit(600, 60, refusal=too_many))  # for all other routes


@app.post("/api/spaces/{id}/join-requests", rate_limit=[logins, joins])
async def join(request: AsyncRequest) -> Response: ...


@app.get("/api/export", rate_limit=exports)
async def export(request: AsyncRequest) -> Response: ...


@app.get("/api/health", rate_limit=None)
async def health(request: AsyncRequest) -> Response: ...
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.web import Application, SyncRequest, RateLimit, RateLimitKey, Response, json_response


def too_many(request: SyncRequest, retry_after: int) -> Response:
    return json_response({"error": "too many requests", "retry_after": retry_after}, status=429)


joins = RateLimit(20, 60)  # per user
logins = RateLimit(300, 60, key=RateLimitKey.CLIENT)  # per client network, before the login is checked
exports = [RateLimit(2, 3600), RateLimit(50, 3600, key=lambda request: "all")]  # per user and in total

app = Application(auth=auth, rate_limit=RateLimit(600, 60, refusal=too_many))  # for all other routes


@app.post("/api/spaces/{id}/join-requests", rate_limit=[logins, joins])
def join(request: SyncRequest) -> Response: ...


@app.get("/api/export", rate_limit=exports)
def export(request: SyncRequest) -> Response: ...


@app.get("/api/health", rate_limit=None)
def health(request: SyncRequest) -> Response: ...
```

:::

::::

`auth` is your [`AuthConfig`](authentication.md).

- **Routes with the same object share one count**, others don't. So do all routes that take the limit of the application or
  of a [`RouteTableDef`](route-groups): with the example, a user has 600 requests a minute for all of them together.
- A route's `rate_limit` replaces that of its table, and that of the application. `None` means no limit.
- It works for views, WebSockets and files, too. A WebSocket counts once, when it is opened.
- Requests without a route (404, 405) don't count. A middleware that calls the handler twice counts twice.

| `key` | Counts by | When |
| --- | --- | --- |
| `RateLimitKey.PRINCIPAL`, the default | The principal of the route's `AuthConfig`. On public routes, and on [optional](optional-login) ones without a principal, `request.client_network` | Between `verify` and `authorize` |
| `RateLimitKey.CLIENT` | `request.client_network` | Before a [signed link](signed-routes) and the login are checked: it also limits how often they are |
| A function | What it returns for the request, such as `lambda request: request.match_info["id"]`. `None`: `request.client_network`. One that is always the same makes one count for all requests | Between `verify` and `authorize` |

- **What `authorize` refuses counts too.** A locked device that gets a 423, or a user who asks for spaces they have no seat
  in, uses up the budget. Above the limit, `authorize` isn't called. A wrong login doesn't count for a principal: for
  those, there is [`LoginProtection`](login-protection).
- All limits come before the body is received and the signature of a [signed request](signed-requests.md) is checked.
- **A principal or key has to compare by its value**, like a string, a number, a frozen dataclass or a tuple of those.
  With an object that is a new one for each request, nothing would ever be limited, so that is an error (500), also inside
  a tuple. The principals of most database libraries and ordinary classes are such objects. Return the id:
  `key=lambda request: request[USER].id`. Of a dataclass, all fields count: one that changes, such as the time of the last
  visit, starts a new count. They have to compare by their values as well, which isn't checked: with such an object in a
  field, or in a `frozenset`, nothing is limited.
- **What it remembers:** a principal that is a `str` of up to 64 characters stays in memory as it is while it is counted.
  Of longer ones, of `bytes`, and of all text that a `key` function returns, it keeps only a digest, as
  [`RateLimiter`](rate-limits) does. If your `verify` returns a secret such as the token itself, use `key` to get the
  digest: `key=lambda request: request.get(USER)`.
- **Several limits** count together: a request that one of them refuses takes nothing from those counted at the same time.
  `Retry-After` is the longest of their waits. One with `RateLimitKey.CLIENT` is counted first, and keeps the request if
  the login or a later limit refuses it. If it refuses the request itself, the others aren't asked: after its wait, one of
  them can still refuse the next request. For one that depends on who is calling, there are
  [`RateLimitTiers`](rate-limit-tiers).
- **A limit that changes:** `limit` can be a function without arguments, such as `lambda: max(1, 600 // live_nodes())`. It is
  called for each request, and the requests counted before stay.
- **The answer:** `refusal(request, retry_after)` returns another one, for example an HTML page on public pages. It is
  `async def` next to `async def` handlers and plain `def` next to `def` ones; the threaded mode needs a plain one. It gets
  the same kind of request as the handler, `AsyncRequest` or `SyncRequest`; for static files, it is an
  `AsyncRequest` in the default mode and a `SyncRequest` in the threaded one. `Retry-After` is added if the response has
  none. Make a new response for each call.
- `key` and `limit` must not wait: they can run on the event loop. So does a plain `def` for `refusal` next to an `async def`
  handler. An `async def` one next to a `def` handler gets an `AsyncRequest`.
- **Behind a proxy** that isn't in [`trusted_proxies`](behind-a-reverse-proxy), all clients have one address, and share
  the count of `RateLimitKey.CLIENT`.
- **Each worker process counts for itself**, in its memory: with several, a client can get up to that many times the limit.
  `max_keys` (50,000) is how many keys it remembers, as with [`RateLimiter`](rate-limits), which does the counting.
- A refusal is a [security event](security-events.md) (`RATE_LIMIT`), and
  [`protection_report()`](protection-report) lists the limits of each route. To find a limit that is too tight,
  put `SecurityPolicy.RATE_LIMIT` into [`report_only`](report-only) first.

(rate-limit-tiers)=
### Different limits for different callers

`RateLimitTiers` picks the limit by where the client is and whether it is authenticated. This home server is
generous at home, gives each user 600 requests a minute from outside, and strangers 60:

```python
from wirehawk.web import Application, NetworkList, RateLimit, RateLimitTier, RateLimitTiers

HOME = NetworkList(["192.168.0.0/16", "fd00::/8"])

app = Application(
    auth=auth,
    rate_limit=RateLimitTiers(
        [
            RateLimitTier(RateLimit(6000, 60), networks=HOME),
            RateLimitTier(RateLimit(600, 60), authenticated=True),
        ],
        default=RateLimit(60, 60),
    ),
)
```

It goes wherever a `RateLimit` goes, and works the same for `async def` and `def` handlers.

- **The first tier that fits counts**, and no other: above, a user at home gets the limit of the home. All others get
  `default`. A tier with both `networks` and `authenticated=True` is for authenticated callers in one of the networks.
- **`None` instead of a limit** means that these callers have none.
- **Each limit is a `RateLimit` of its own**, with its own count, `key` and `refusal`. So a user who comes home or logs in
  starts with a new count. With the default `key`, callers with a principal count by that, others by client network.
- **Other limits beside it** count for everybody, for example a total:

  ```python
  browse = RateLimitTiers([RateLimitTier(RateLimit(600, 60), authenticated=True)], default=RateLimit(60, 60))
  total = RateLimit(5000, 60, key=lambda request: "all")


  @app.get("/search", auth_policy=AuthPolicy.OPTIONAL, rate_limit=[browse, total])
  async def search(request: AsyncRequest) -> Response: ...
  ```

`authenticated=True` means that the route's `AuthConfig` has verified a principal, such as a user who has logged in or a
device with an API key. A made-up token doesn't count as that:

| Route | At home | Elsewhere, authenticated | Elsewhere, without or with wrong credentials |
| --- | --- | --- | --- |
| [`AuthPolicy.OPTIONAL`](optional-login) | 6000 | 600 | 60 |
| `AuthPolicy.REQUIRED` | 6000. Without a login a 401, which doesn't count | 600 | A 401, which doesn't count |
| `AuthPolicy.PUBLIC` | 6000 | 60: nobody is asked who they are | 60 |

**Before the login:** these limits count after `verify`, so they don't limit how often it is called. For that, use
[`LoginProtection`](login-protection), or limits with `RateLimitKey.CLIENT`. Tiers by network can have those too. This one
limits everybody but the devices at home before their login is checked:

```python
RateLimitTiers([RateLimitTier(None, networks=HOME)], default=RateLimit(300, 60, key=RateLimitKey.CLIENT))
```

Either all limits in one `RateLimitTiers` have `RateLimitKey.CLIENT` or none has, and none can beside `authenticated=True`.
Pass two of them if you need both.

**Refused when you create it:** a mixture as above, and a tier that can never apply because one before it fits all its
callers. The server doesn't start if a route that isn't public has an `authenticated=True` tier and no `AuthConfig`.

:::{warning}
Networks are compared with [`request.client_ip`](behind-a-reverse-proxy). **List every proxy and tunnel in
`trusted_proxies`**: the clients of one that is missing all have its address, and get the limit of your home if it is there.
The server logs a warning when such a request has forwarding headers;
[`strict_forwarded`](strict-forwarded) refuses it.
:::

**One list for your home:** pass the same `NetworkList` to these tiers, to [`networks`](route-networks) and to
[`plain_http`](plain-http). `HOME.replace([...])` then changes all of them, from the next request on. Each worker process has a
list of its own. Devices at home often use global IPv6 addresses, which aren't in `fd00::/8`.
[`InterfaceNetworks`](interface-networks) is a `NetworkList` that adds the prefix of your network, and follows its changes.

### Failed logins and running requests

For failed logins, use [`LoginProtection`](login-protection) instead: it counts by account and takes back what succeeded.
`max_requests_per_client` [limits what runs at the same time](requests-per-client), not how often.

(rate-limits)=
## Limiting attempts

This is for limits in your own code. For a limit on routes, there is an [option](route-rate-limits).

`RateLimiter(limit, window)` allows `limit` hits per key in any `window`
seconds. The key is whatever you count by: the client, a user name, an API key.

- `hit(key)` counts an attempt and returns 0, or returns the seconds to wait and counts nothing.
- `retry_after(key)` returns the same without counting.
- `refund(key)` takes the newest hit back, and `reset(key)` all of them.

`hit()` and `retry_after()` take a `limit` that replaces the limiter's for that
call. Use it for a limit that changes, such as the share of one node in a cluster
(`logins.hit(client, limit=max(1, 100 // nodes))`): the hits counted before stay.

[`LoginProtection`](login-protection) does the following for a login, together
with optional bans. By hand, count every attempt *before* the password check and take it back
if the password was right. Then only failures add up, and many guesses sent at
once can't all pass while the first is still being checked:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
import math

from wirehawk.web import (
    Application,
    AsyncRequest,
    HTTPTooManyRequests,
    HTTPUnauthorized,
    RateLimiter,
    Response,
    ServerConfig,
)

app = Application(config=ServerConfig(trusted_proxies=["10.0.0.0/8"]))
by_client = RateLimiter(20, 15 * 60)
by_user = RateLimiter(5, 15 * 60)


@app.post("/login")
async def login(request: AsyncRequest) -> Response:
    client = request.client_network
    if wait := by_client.hit(client):
        raise HTTPTooManyRequests(headers={"Retry-After": str(math.ceil(wait))})
    form = await request.post()
    user = str(form.get("user", ""))[:200].casefold()
    if wait := by_user.hit(user):
        raise HTTPTooManyRequests(headers={"Retry-After": str(math.ceil(wait))})
    if not await check_password(user, form.get("password")):
        raise HTTPUnauthorized()
    by_client.refund(client)
    by_user.reset(user)
    return Response(text="welcome")
```

:::

:::{tab-item} Sync
:sync: sync

```python
import math

from wirehawk.web import (
    Application,
    HTTPTooManyRequests,
    HTTPUnauthorized,
    RateLimiter,
    Response,
    ServerConfig,
    SyncRequest,
)

app = Application(config=ServerConfig(trusted_proxies=["10.0.0.0/8"]))
by_client = RateLimiter(20, 15 * 60)
by_user = RateLimiter(5, 15 * 60)


@app.post("/login")
def login(request: SyncRequest) -> Response:
    client = request.client_network
    if wait := by_client.hit(client):
        raise HTTPTooManyRequests(headers={"Retry-After": str(math.ceil(wait))})
    form = request.post()
    user = str(form.get("user", ""))[:200].casefold()
    if wait := by_user.hit(user):
        raise HTTPTooManyRequests(headers={"Retry-After": str(math.ceil(wait))})
    if not check_password(user, form.get("password")):
        raise HTTPUnauthorized()
    by_client.refund(client)
    by_user.reset(user)
    return Response(text="welcome")
```

:::
::::

- Use `request.client_network` as the key, not `client_ip`: an IPv6 client can
  switch between more addresses than you can count.
- Behind a proxy that is not in [`trusted_proxies`](behind-a-reverse-proxy), all
  clients share one key and lock each other out.
- A limit per user name stops guesses from many addresses. It also lets anyone
  lock that user out for the window, so keep it short.
- The limiter stores up to `limit` timestamps (8 bytes each) for each of up to `max_keys` keys
  (50,000). With a `limit` above 256, up to a third more can stay for a while after they left the
  window. Beyond `max_keys` it forgets the key hit longest ago; keys that have
  reached their limit go only when no others are left. Set `max_keys` above the
  number of keys an attacker can create in a window: with more, the hits of a
  key below its limit can be pushed out. In the example, the limit per client
  bounds how many user names one client can add.
- Of a key that is a `str` or `bytes`, also inside a tuple, the limiter keeps only a digest of
  16 bytes. A long user name takes no more memory than a short one, and a password typed into
  the wrong field isn't kept. Everything else is kept as it is,
  with any text in it: other objects such as a `frozenset` or a `memoryview`, and a `str`, `bytes` or
  `tuple` subclass with its own `__hash__`. These don't equal a plain `str` or `bytes` with the same text.
- If all keys have reached their limit, the one hit longest ago is forgotten, and
  a lockout can end early. With `when_full=WhenFull.REFUSE` it never does: `hit()`
  refuses *new* keys instead, and returns the seconds until the first of the
  others may pass again. That protects a key only once it has reached its limit,
  so `max_keys` matters as before. While an attacker keeps the limiter full, that locks out everyone
  who isn't in it yet, so choose it where guessing is the greater danger.

(bans)=
## Banning clients

A `BanList` refuses clients on every route for a while, as fail2ban does. The
application reports failures with `strike()`, and `AsyncBanMiddleware`, or
`SyncBanMiddleware` in the `THREADED` mode, answers banned clients with 403.
Put it first in `middlewares`.

For logins, [`Application(login_protection=...)`](login-protection) does both
without a middleware. Use the list and the middleware directly for failures of
another kind.

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.web import Application, AsyncBanMiddleware, AsyncRequest, BanList, ServerConfig

bans = BanList(strikes=30, window=3600, duration=6 * 3600)
app = Application(
    config=ServerConfig(trusted_proxies=["10.0.0.0/8"]),
    middlewares=[AsyncBanMiddleware(bans)],
)


async def wrong_password(request: AsyncRequest) -> None:
    if bans.strike(request.client_network):
        await notify_admin(f"banned {request.client_network}")
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.web import Application, BanList, ServerConfig, SyncBanMiddleware, SyncRequest

bans = BanList(strikes=30, window=3600, duration=6 * 3600)
app = Application(
    config=ServerConfig(trusted_proxies=["10.0.0.0/8"]),
    middlewares=[SyncBanMiddleware(bans)],
)


def wrong_password(request: SyncRequest) -> None:
    if bans.strike(request.client_network):
        notify_admin(f"banned {request.client_network}")
```

:::
::::

| | |
| --- | --- |
| `strike(client)` | Records a failure. `strikes` of them in `window` seconds ban the client for `duration` seconds. Returns `True` for the one that did: the moment to log, notify or save it. |
| `ban(client, duration)`, `unban(client)` | For a client or a network such as `"198.51.100.0/24"`. `math.inf` bans until `unban()`, which also forgets the strikes. |
| `is_banned(client)` | Also true for a part of a banned network |
| `active()` | The bans with the seconds left of each |
| `widen` | Off by default. [Bans larger networks](wider-bans) when many clients inside are banned. |
| `end_requests` | Off by default. A ban [also ends the client's running requests](bans-end-requests). |
| `on_change` | A function to call after changes, `async def` or plain `def`, to [store the bans](storing-bans) |

A ban hits everyone behind the address, such as a household or a company. A rate limit
on logins stops guessing just as well and only affects logins, so prefer it, and
set `strikes` well above what people reach by mistake.

Strike `request.client_network`, not `client_ip`: an IPv6 client could spread its
strikes over many addresses. Don't clear strikes when a login succeeds, or
anyone with an account can do so between guesses at others.

Clients in `exempt` are never banned. By default that is the machine itself:
without `trusted_proxies`, a reverse proxy on it stands for all clients. An
exempt address also protects the network around it from strikes, for IPv6 its
whole `client_network`. The middlewares never refuse a proxy in
`trusted_proxies`, which stands for the clients it doesn't name, even if strikes
put it on the list. That goes for every address in there, also with
[`proxy_hops`](behind-a-reverse-proxy): it can be a gateway that many clients
share. Use a rate limit for clients in these networks.

:::{warning}
A proxy on another host or in another container has to be in
[`trusted_proxies`](behind-a-reverse-proxy). Otherwise all clients have its
address, and a few wrong passwords from one of them ban everybody.
:::

A ban refuses new requests; WebSockets and responses under way continue, unless you
[end them too](bans-end-requests). Errors the server answers itself never reach the middleware.

(bans-end-requests)=
### Ending what a banned client has running

With `end_requests=True`, a ban also ends the WebSockets, streams, downloads and other
requests that the client has running:

```python
bans = BanList(strikes=30, window=3600, duration=6 * 3600, end_requests=True)
```

They end as with [`ActiveRequests.close()`](ending-sessions): a WebSocket is closed with code
1008, and any other request loses its connection, on HTTP/2 and HTTP/3 only its stream.
A ban of a network ends the requests of every client in it, and a [wider ban](wider-bans) those
of the larger network.

- **It is off by default,** since everybody behind one address is hit at once: people who are
  logged in and did nothing lose what they have open, not only their next request.
- **The request that causes the ban** ends too, without an answer, unless you name it:
  `bans.strike(request.client_network, keep=request)`. `ban()` takes `keep` as well.
  [Login protection](login-protection) does it by itself, so a failed login still gets its 401.
  This ban never ends a request that is kept: if it is a WebSocket or a stream, end it in its handler.
- **Which requests:** those that `AsyncBanMiddleware`, `SyncBanMiddleware` or
  [`BanScope.APPLICATION`](ban-scope) checked by this list. With `BanScope.LOGIN` and no
  middleware there are none.
- Clients in `exempt` and proxies in `trusted_proxies` keep theirs, as they are never refused.
- All clients of a [Unix domain socket](unix-listeners) have the address `::`, unless a trusted
  proxy names theirs. A ban of it ends the requests of all of them.
- Each ban looks at every client that has a request running, which takes about half a millisecond for 10,000.
- Bans and requests of other [worker processes](server.md) are not known here.

(wider-bans)=
### Banning larger networks

Many providers give a customer an IPv6 `/56` or `/48`: 256 or 65,536 networks of the size that is
one client here. Whoever gets one of them banned goes on from the next. With `widen=True`, the list bans
the larger network whole once enough networks inside it are banned:

```python
bans = BanList(strikes=30, window=3600, duration=6 * 3600, widen=True)
```

| Banned at the same time | Bans |
| --- | --- |
| 4 networks (`/64`) in an IPv6 `/56` | the `/56` |
| 16 networks in an IPv6 `/48`, in one or many `/56` | the `/48` |
| 8 addresses in an IPv4 `/24` | the `/24` |

It is off by default, and nothing larger is ever banned by itself. For other steps, pass a list instead, such as this
one that leaves IPv4 alone:

```python
from wirehawk.web import WiderBan

bans = BanList(
    widen=[WiderBan(version=6, prefix=56, bans=8), WiderBan(version=6, prefix=48, bans=32)],
)
```

:::{warning}
A wider ban can hit people who did nothing. An IPv4 `/24` often belongs to many customers of a
provider, and some mobile carriers, campuses and hosting companies give each customer one `/64` of a shared `/56` or `/48`.
One attacker whose provider changes the address with every connection may collect 8 of them alone.
Leave out IPv4, or raise the numbers, if locking them out is worse for you than more guesses.

If a proxy is missing in `trusted_proxies`, its address collects the strikes of all its clients. If one is
listed that passes on any `X-Forwarded-For` unchecked, a client can choose the addresses to get banned, and
with `widen` a few of them take a whole network along.
:::

- **Only bans by strikes count**, those by login protection included. Bans by `ban()` don't, nor do
  those you restored after a restart. Strikes that didn't get their network banned don't count either, so limit
  the guesses per account as well.
- **Never banned this way:** a network with an address in `exempt`, and local ones: loopback, private, link-local and shared
  addresses such as `192.168.0.0/16`, `100.64.0.0/10` and `fc00::/7`. Everyone at home or in the office may be in there,
  the administrator too. The clients in them are banned one by one as before.
- **Networks are counted as you strike them.** With the default [`client_ipv6_prefix`](connections-per-client)
  of 64, that is one `/64`. With 56, only the `/48` can follow, for 16 clients of a `/56` each. With more than 64,
  IPv6 bans never widen: one client has many networks of that size.
- **The wider ban** takes `duration` from its start. It is in `active()`, calls `on_change` once together with
  the ban that led to it, and the `wirehawk.web` logger warns about it. Failed logins also report it as a
  [security event](security-events.md) (`BAN`, `IMPOSED`, `MANY_BANS`). `strike()` only returns `True`, so if
  you call it yourself, look into `active()` for the larger network.
- **To lift it**, call `unban()` with the larger network, such as `bans.unban("2001:db8:0:100::/56")`.
  That also ends the bans inside it, except for those by `ban()`. Lifting the ban of one client inside doesn't help it.
  A wider ban that you restored after a restart is one by `ban()`: lift those inside it one by one.

(decoys)=
### Banning scanners with decoys

Scanners try addresses that your application doesn't have, such as `/.env` or
`/wp-login.php`. Name some, and requests for them count towards a ban:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.web import Application, AsyncBanMiddleware, BanList

probes = BanList(strikes=3, window=3600, duration=24 * 3600)
app = Application(middlewares=[AsyncBanMiddleware(probes)])
app.add_decoys(["/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/"], bans=probes)
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.web import Application, BanList, ExecutionConfig, ExecutionMode, ServerConfig, SyncBanMiddleware

probes = BanList(strikes=3, window=3600, duration=24 * 3600)
app = Application(
    config=ServerConfig(execution=ExecutionConfig(mode=ExecutionMode.THREADED)),
    middlewares=[SyncBanMiddleware(probes)],
)
app.add_decoys(["/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/"], bans=probes)
```

:::
::::

An application has none by default. Each request for a decoy, with any method:

- is a strike in `bans`. The list only counts: something has to refuse the banned clients, here
  the middleware. With the list of your [`login_protection`](ban-scope), probes and wrong
  passwords add up. It needs no middleware, but with `BanScope.LOGIN` it refuses banned clients
  at the login only;
- gets the same 404 as any unknown path, so a scanner can't tell which paths are decoys;
- is a [security event](security-events.md) of the kind `DECOY`.

A request that a web page may have caused is reported, but it is no strike. Otherwise anyone could
put `<img src="https://app.example/.env">` on a page and get its readers banned. That goes for every
request with an `Accept-Language`, `Origin`, `Referer` or `Sec-Fetch-Site` header; browsers always
send the first. A scanner that copies a browser's headers isn't counted either, so decoys
thin out the noise and replace no other protection.

:::{warning}
Programs that follow links for others usually don't send these headers: search engines, link previews in
chats, mail services that fetch images, a partner's server that loads an address it was given.
Someone who puts links to your decoys where such a program finds them can get it banned. If you depend
on one, add its networks to `BanList(exempt=...)`, together with the default `"127.0.0.0/8"` and `"::1"`,
which your list replaces. Listing the decoys in `robots.txt` keeps well-behaved crawlers away, but also
tells scanners which paths to avoid.
:::

Write the paths as `request.path` has them: decoded, without a query, and exactly as they are asked for,
since `/.env` and `/.env/` are two paths. As for routes, a slash that the client encoded (`/.git%2Fconfig`)
doesn't separate segments, so that isn't the decoy `/.git/config`. There are no patterns. The server doesn't start with
a decoy that a route answers, whatever the method, and
[routes added while it runs](runtime-routes) must not answer one. So a route for every path,
such as `/{path:.*}` or static files at `/`, rules out decoys.

Choose paths that nobody asks for without bad intent: no `/robots.txt`, `/favicon.ico` or
anything below `/.well-known/`, and no page that your application had once. What this chapter
says about [bans](bans), such as `trusted_proxies` and people who share an address, goes for these too.

(login-protection)=
## Protecting a login

`LoginProtection` combines both for a login: a limit per client network, one per
account, and optionally bans for networks that go on. It is off until you pass
one to the application, and it checks no credentials: your handler or verifier
does, and reports the outcome with `request.login_attempt()`.

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.web import (
    Application,
    AsyncRequest,
    BanList,
    HTTPUnauthorized,
    LoginProtection,
    RateLimiter,
    Response,
    ServerConfig,
)

app = Application(
    config=ServerConfig(trusted_proxies=["10.0.0.0/8"]),
    login_protection=LoginProtection(
        networks=RateLimiter(20, 15 * 60),
        accounts=RateLimiter(5, 15 * 60),
        bans=BanList(strikes=30, window=3600),
    ),
)


@app.post("/login")
async def login(request: AsyncRequest) -> Response:
    form = await request.post()
    user = str(form.get("user", ""))[:200].casefold()
    with request.login_attempt(user) as attempt:
        if not await check_password(user, form.get("password")):
            attempt.failed()
            raise HTTPUnauthorized()
        attempt.succeeded()
    return Response(text="welcome")
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.web import (
    Application,
    BanList,
    HTTPUnauthorized,
    LoginProtection,
    RateLimiter,
    Response,
    ServerConfig,
    SyncRequest,
)

app = Application(
    config=ServerConfig(trusted_proxies=["10.0.0.0/8"]),
    login_protection=LoginProtection(
        networks=RateLimiter(20, 15 * 60),
        accounts=RateLimiter(5, 15 * 60),
        bans=BanList(strikes=30, window=3600),
    ),
)


@app.post("/login")
def login(request: SyncRequest) -> Response:
    form = request.post()
    user = str(form.get("user", ""))[:200].casefold()
    with request.login_attempt(user) as attempt:
        if not check_password(user, form.get("password")):
            attempt.failed()
            raise HTTPUnauthorized()
        attempt.succeeded()
    return Response(text="welcome")
```

:::
::::

The numbers are examples, and wirehawk has no defaults for them: how many
mistakes are honest depends on your users, on how many of them share an address,
and on how many [worker processes](login-protection-workers) count. `networks`
and `accounts` are required, `bans` is optional.

Entering the block reserves an attempt for `request.client_network` and for the
account, so parallel guesses can't pass while the first is still being checked.
If one of the two has none left, it raises `HTTPTooManyRequests`, with the seconds until both
have one in `Retry-After`. A banned client gets `HTTPForbidden`. A refused attempt counts nowhere.

What the attempt counts as depends on how it ends:

| | |
| --- | --- |
| `attempt.failed()` | The credentials were checked and are wrong. The attempt stays counted, and with `bans` the network gets a strike. Returns `True` if that banned it: the moment to log or notify. |
| `attempt.succeeded()` | The credentials are right. This attempt is taken back at once; earlier failures and strikes stay, unless you [clear them](clear-account). |
| No outcome | The same, at the end of the block. This is for a challenge to a request without credentials, a directory that can't be reached, a cancellation or any other exception. |

- For routes behind an [`AuthConfig`](authentication.md), its
  [`identify`](limiting-guesses) option opens the attempt around `verify` and reports
  the outcome for you. Report it yourself in a public login handler, as above.
- Only `failed()` counts. An `HTTPUnauthorized` raised without it does not, so
  call it wherever a verifier finds wrong credentials. You can pass `attempt` to
  the verifier.
- If the credentials are right but the account may not do something, call
  `succeeded()` and then raise `HTTPForbidden`.
- An attempt takes one outcome, inside its block. Anything else is a
  `RuntimeError`. Open another attempt for a [second factor](second-factor).
- It is a plain `with` in `async def` handlers too: nothing in it waits.
- Reserve for accounts that don't exist as well, or the answers tell which do.
  Use one spelling per account, as `casefold()` does here.
- For credentials that name no account, such as an API key, pass `None`: only
  the network is limited.
- If a cancellation ends the block while a thread still checks the password,
  the attempt is taken back and the outcome of that thread comes too late:
  `failed()` raises there.
- Without `Application(login_protection=...)`, `request.login_attempt()` raises
  a `RuntimeError` that says so.

The advice on [limits](rate-limits) and [bans](bans) applies here too: list your
proxies in `trusted_proxies`, choose `strikes` well above honest mistakes, and
remember that anyone can use up the attempts of an account, unless its owner's
browser is a [known device](known-devices).

(ban-scope)=
### Where bans apply

With `bans`, `ban_scope` says where the application refuses a banned client:

| `ban_scope` | A banned client gets a 403 |
| --- | --- |
| `BanScope.APPLICATION` (the default) | On every route, and where no route matches. The application checks it itself: add no ban middleware for these bans. |
| `BanScope.LOGIN` | Only when it opens a login attempt. Other routes are served. |

```python
from wirehawk.web import BanList, BanScope, LoginProtection, RateLimiter

protection = LoginProtection(
    networks=RateLimiter(20, 15 * 60),
    accounts=RateLimiter(5, 15 * 60),
    bans=BanList(strikes=30, window=3600),
    ban_scope=BanScope.LOGIN,
)
```

- Without `bans`, the protection only limits: nothing is struck or banned, and
  `failed()` returns `False`. `ban_scope` without `bans` is a `ValueError`.
- With `BanScope.APPLICATION`, the check comes after
  [`strict_forwarded`](strict-forwarded), [`strict_paths`](strict-paths) and
  CORS preflights, and before every middleware, the
  [`networks`](route-networks), `verify` and the handler. The
  [policy order](policy-order) has the whole list. A request that is refused
  there reaches none of your code but the `on_response_prepare` hooks, and
  causes one `banned` [security event](security-events.md).
- An attempt still looks at the bans when it opens: a ban may have begun while
  the request was on its way. It refuses with the same 403 and the same single event.
- Update the shared list with `ban()` and `unban()`. The `protection.bans` reference
  is read-only so the dispatcher and login attempts always use the same list.
  Custom middleware that calls `is_banned()` performs an additional check.
- A ban middleware with the same `BanList` would check every request twice, so
  the server refuses to start with one: remove it, or choose `BanScope.LOGIN`.
  With `BanScope.LOGIN` you may add `AsyncBanMiddleware(protection.bans)` or
  `SyncBanMiddleware(protection.bans)` yourself, for example behind a
  middleware of your own that has to see banned clients too.
- While no client is banned, the check of every request is one comparison.
  Otherwise it costs about what the middleware does.
- As with the middleware, a client in `exempt` or a proxy in `trusted_proxies`
  is never refused, and WebSockets and responses under way continue unless the
  list has [`end_requests=True`](bans-end-requests).
- The bans stay yours: [store them](storing-bans) through
  `app.login_protection.bans`, and lift one with its `unban()`.

### In a verifier

`AuthConfig.verify` gets the request, so it opens attempts the same way. Tokens
name no account: pass `None`, and only the network is limited and struck.

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.web import (
    Application,
    AsyncRequest,
    AuthConfig,
    BanList,
    LoginProtection,
    RateLimiter,
    RequestKey,
)

USER = RequestKey("user", str)


async def verify(request: AsyncRequest) -> str | None:
    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    if scheme.lower() != "bearer":
        return None  # no credentials: a challenge, and nothing to count
    with request.login_attempt(None) as attempt:
        user = await find_user(token)  # yours: look up a hash of the token
        if user is None:
            attempt.failed()
        else:
            attempt.succeeded()
    return user


app = Application(
    auth=AuthConfig(principal=USER, verify=verify, challenges=['Bearer realm="api"']),
    login_protection=LoginProtection(
        networks=RateLimiter(100, 15 * 60),
        accounts=RateLimiter(5, 15 * 60),  # for logins with a user name
        bans=BanList(strikes=300, window=3600),
    ),
)
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.web import (
    Application,
    AuthConfig,
    BanList,
    LoginProtection,
    RateLimiter,
    RequestKey,
    SyncRequest,
)

USER = RequestKey("user", str)


def verify(request: SyncRequest) -> str | None:
    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    if scheme.lower() != "bearer":
        return None  # no credentials: a challenge, and nothing to count
    with request.login_attempt(None) as attempt:
        user = find_user(token)  # yours: look up a hash of the token
        if user is None:
            attempt.failed()
        else:
            attempt.succeeded()
    return user


app = Application(
    auth=AuthConfig(principal=USER, verify=verify, challenges=['Bearer realm="api"']),
    login_protection=LoginProtection(
        networks=RateLimiter(100, 15 * 60),
        accounts=RateLimiter(5, 15 * 60),  # for logins with a user name
        bans=BanList(strikes=300, window=3600),
    ),
)
```

:::
::::

wirehawk doesn't wrap `verify` in an attempt by itself: only your code knows
which requests carry credentials and what names the account. The limit per
network also bounds how many tokens of one network are checked at the same time,
since each check reserves an attempt until it is done. Set it above that.

(known-devices)=
### Known devices

A limit per account stops guesses from many addresses, but it also lets anyone lock somebody else
out: five wrong passwords, and the owner has to wait as well. With `known_devices`, a browser that
logged in to an account before has attempts of its own there, which strangers can't use up:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
import os

from wirehawk.web import (
    Application,
    AsyncRequest,
    HTTPUnauthorized,
    KnownDevices,
    LoginProtection,
    RateLimiter,
    Response,
)

app = Application(
    login_protection=LoginProtection(
        networks=RateLimiter(20, 15 * 60),
        accounts=RateLimiter(5, 15 * 60),
        known_devices=KnownDevices(bytes.fromhex(os.environ["DEVICE_KEY"])),  # secrets.token_hex(32)
    ),
)


@app.post("/login")
async def login(request: AsyncRequest) -> Response:
    form = await request.post()
    user = str(form.get("user", ""))[:200].casefold()
    with request.login_attempt(user) as attempt:
        if not await check_password(user, form.get("password")):
            attempt.failed()
            raise HTTPUnauthorized()
        attempt.succeeded()
    response = Response(text="welcome")
    attempt.remember(response)
    return response
```

:::

:::{tab-item} Sync
:sync: sync

```python
import os

from wirehawk.web import (
    Application,
    HTTPUnauthorized,
    KnownDevices,
    LoginProtection,
    RateLimiter,
    Response,
    SyncRequest,
)

app = Application(
    login_protection=LoginProtection(
        networks=RateLimiter(20, 15 * 60),
        accounts=RateLimiter(5, 15 * 60),
        known_devices=KnownDevices(bytes.fromhex(os.environ["DEVICE_KEY"])),  # secrets.token_hex(32)
    ),
)


@app.post("/login")
def login(request: SyncRequest) -> Response:
    form = request.post()
    user = str(form.get("user", ""))[:200].casefold()
    with request.login_attempt(user) as attempt:
        if not check_password(user, form.get("password")):
            attempt.failed()
            raise HTTPUnauthorized()
        attempt.succeeded()
    response = Response(text="welcome")
    attempt.remember(response)
    return response
```

:::
::::

It is off until you pass a `KnownDevices`. `attempt.remember(response)` sets a cookie, after
`succeeded()` only. Later attempts for the same account that come with it count for the device:

- It gets as many as `accounts` allows, counted apart from everybody else's. When they are used up, that
  device waits, and others don't. The bans apply as before, and so does the limit per network unless you
  [leave it out](shared-address).
- All known devices of an account together get five times as many. With `accounts=RateLimiter(5, 15 * 60)`,
  that makes at most 25 wrong passwords in 15 minutes from known devices and 5 from all others.
- **The cookie is no login**, but it stays valid until it expires, also after the next login, a logout or a new
  password. Someone who knew the old password can have several, and use up the attempts of all known
  devices with them. Only a new `key` ends that, for all accounts.
- It is signed for one account and doesn't name it. Several people can use a browser: it has one cookie
  for each.

| `KnownDevices` | |
| --- | --- |
| `key` | A secret of at least 32 random bytes. Use the same in every worker process and after a restart. With a new one, all devices are unknown again. |
| `max_age` | Seconds that a device stays known after a login: 90 days, at most 400. A cookie keeps the time it was made with. |
| `cookie` | What the names of the cookies begin with: `"known_device"`. Choose another one for a second `KnownDevices` on the same host. |
| `secure` | `True`: the cookies are `Secure` and have the `__Host-` prefix, so a browser takes them over HTTPS only. Most make an exception for `http://localhost`, Safari doesn't. `False` is for a server without TLS; another host of the same domain can then replace the cookie. `None` is for a server reached [over both](http-and-https). |
| `network_limit` | `True`: the limit per network applies to known devices too. `False` [leaves it out](shared-address) for them. |

- With [`identify`](limiting-guesses), the attempts around `verify` look for the cookie too. It takes a
  login handler of your own to set it.
- An attempt from a known device takes two of the `max_keys` of the `accounts` limiter, one from another device takes one.
- To answer with a redirect, make it a response: `HTTPSeeOther("/").to_response()`.
- With a [second factor](second-factor), pass the same `KnownDevices` to both protections and call `remember()`
  on the attempt for the code only.
- Accounts have to be a `str`, `bytes`, `int` or a tuple of these; others are a `TypeError`. So make a value
  from a JSON body a `str` first, or a client that sends `true` causes a 500.
- Programs that keep no cookies, and first logins, count as before.
- It is one more cookie that you store on people's devices. Mention it where you tell them about the others.

(shared-address)=
#### People who share an address

Behind NAT, a tunnel or a proxy that the server isn't told about, all people have one `client_network`. Ten wrong
passwords from any of them then use up the limit per network for everybody, known device or not. If the
server is behind a proxy, set [`trusted_proxies`](behind-a-reverse-proxy) first: then each client has its own address again.
For the other cases, leave the limit out for known devices:

```python
protection = LoginProtection(
    networks=RateLimiter(10, 15 * 60),
    accounts=RateLimiter(5, 15 * 60),
    known_devices=KnownDevices(key, network_limit=False),
)
```

- An attempt from a known device then takes none of the network's, and is not refused when the network has none left.
  Its failures don't lock out others at the same address either.
- It stays limited: by `accounts` for the device, and five times that for all known devices of the account.
- It goes for the account that the device is known for. Its attempts for others count for the network, and so
  does a [guard's](limiting-guesses) attempt that names several accounts unless the device is known for all.
- Someone who knew an old password can still have valid cookies. They get up to five times `accounts` guesses per window
  with them, from any network and without its limit, until the cookies expire or the `key` changes.
- Bans are the same for known devices: each failure is a strike for the network, and a banned network is refused.
  With `bans`, somebody behind the shared address can still get all of it banned. Leave them out there, or
  put the address into `exempt`.

(http-and-https)=
#### Over HTTP and HTTPS

A server at home is often reached over plain HTTP inside and over HTTPS from outside. `secure=None` makes each
cookie for the request that it answers: if the scheme of [`request.public_origin`](public-origin) is `https`, it is
`Secure` and has the `__Host-` prefix, else neither.

- The two are separate: a device that logged in over HTTP isn't known over HTTPS until it logs in there, and the
  other way round. A cookie that went over plain HTTP, where others can read it, is worth nothing over HTTPS.
- Over plain HTTP, whoever reads the cookie has the attempts of that device, and the password as well.
- **Behind a proxy that ends TLS, the server has to be told.** Otherwise it sees plain HTTP only, and every cookie is made
  for that, also those that go over HTTPS. Set [`forwarded_origin=True`](public-origin) with `trusted_proxies` and let the
  proxy set `X-Forwarded-Proto`. A fixed `public_origin="https://..."` makes all cookies `Secure`, so over
  plain HTTP no device is known.

(clear-account)=
### Clearing failures

Failures stay counted after a success, until they are older than the window of the limiter. Somebody who mistypes four
times out of five, gets in and then sets up a second phone has one attempt left for it. With
`clear_account_on_success=True`, a success clears them:

```python
protection = LoginProtection(
    networks=RateLimiter(20, 15 * 60),
    accounts=RateLimiter(5, 15 * 60),
    clear_account_on_success=True,
)
```

- It clears what the attempt was counted for: the account, or the [known device](known-devices) alone. The limit for
  all known devices of the account together stays used, and so do that of the network and the strikes.
- It clears attempts under way too: a wrong guess that is still being checked then doesn't count for the account.
- It is off by default because strangers gain by it: each login of the owner without a known device also clears their
  guesses, so they get `accounts` attempts more. The limit per network still holds them.
- With a [second factor](second-factor), a right password clears the failures of the password only. Leave it off for
  the protection of the codes, unless `succeeded()` there means that the whole login is done.
- It is for attempts that you open yourself. Those of [`identify`](limiting-guesses) never clear anything: a guard
  checks the credentials of every request, so a program that polls with the right password would keep clearing the
  guesses of others.

After a password reset, or when an administrator lets somebody in, clear the account yourself. It works in `async def`
and `def` handlers alike, and without `clear_account_on_success`:

```python
request.app.login_protection.clear_account(user)
```

`clear_account()` takes the account as you pass it to `login_attempt()`, and also clears all its known devices. The
cookies of the devices stay valid. The limit per network and the bans stay too: `networks.reset(request.client_network)`
and `bans.unban(...)` are for those. Call it on each `LoginProtection` that counts the account. It looks at every key of
the `accounts` limiter, a few milliseconds with 50,000 of them, so don't call it for each login. With several
[worker processes](login-protection-workers), it clears the account in the one that runs it.

(second-factor)=
### A second factor

A code with six digits needs a stricter limit per account than a password. Make
a second `LoginProtection` for it that shares `networks` and `bans` with the
application's and has `accounts` of its own, and keep it in the application's state:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.web import (
    Application,
    AppKey,
    AsyncRequest,
    BanList,
    HTTPUnauthorized,
    LoginProtection,
    RateLimiter,
    Response,
)

CODES: AppKey[LoginProtection] = AppKey("codes")

passwords = LoginProtection(
    networks=RateLimiter(20, 15 * 60),
    accounts=RateLimiter(5, 15 * 60),
    bans=BanList(strikes=30, window=3600),
)
app = Application(login_protection=passwords)
app[CODES] = LoginProtection(
    networks=passwords.networks,
    accounts=RateLimiter(3, 15 * 60),
    bans=passwords.bans,
)


@app.post("/login/code")
async def code(request: AsyncRequest) -> Response:
    user = await pending_login(request)  # yours: who passed the password check
    form = await request.post()
    with request.app[CODES].attempt(request, user) as attempt:
        if not await check_code(user, form.get("code")):
            attempt.failed()
            raise HTTPUnauthorized()
        attempt.succeeded()
    return Response(text="welcome")
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.web import (
    Application,
    AppKey,
    BanList,
    HTTPUnauthorized,
    LoginProtection,
    RateLimiter,
    Response,
    SyncRequest,
)

CODES: AppKey[LoginProtection] = AppKey("codes")

passwords = LoginProtection(
    networks=RateLimiter(20, 15 * 60),
    accounts=RateLimiter(5, 15 * 60),
    bans=BanList(strikes=30, window=3600),
)
app = Application(login_protection=passwords)
app[CODES] = LoginProtection(
    networks=passwords.networks,
    accounts=RateLimiter(3, 15 * 60),
    bans=passwords.bans,
)


@app.post("/login/code")
def code(request: SyncRequest) -> Response:
    user = pending_login(request)  # yours: who passed the password check
    form = request.post()
    with request.app[CODES].attempt(request, user) as attempt:
        if not check_code(user, form.get("code")):
            attempt.failed()
            raise HTTPUnauthorized()
        attempt.succeeded()
    return Response(text="welcome")
```

:::
::::

- `protection.attempt(request, account)` is what `request.login_attempt(account)`
  calls on the application's protection, with the same outcomes.
- Wrong codes and wrong passwords count against the same network and strike the
  same `BanList`, so the application refuses a client that either one got banned.
- The `ban_scope` of a protection matters only for the one that the application
  owns. Any other one refuses its own attempts for a ban.
- The same works without an application-wide protection at all: keep a
  `LoginProtection` wherever you like, call its `attempt()`, and add a
  [ban middleware](bans) for its bans if the other routes should refuse them too.

(login-protection-workers)=
### Several workers and restarts

:::{note}
`RateLimit`, `RateLimiter`, `BanList` and `LoginProtection` live in the memory of one process. With several
[worker processes](server.md) each one counts for itself, and a restart
forgets everything, unless the application [stores the bans](storing-bans). Their methods never block, and async and blocking handlers
can share an instance.
:::

With `WorkersConfig.processes` above 1 and a `login_protection`, the server logs
one warning on `wirehawk.web` when it starts, before it forks:

```text
Application(login_protection=...) counts in the memory of each of the 4 worker processes (WorkersConfig.processes): a client can get up to 4 times each limit and number of strikes, and a ban applies in the worker that imposed it. Nothing was adjusted: set the limits with that in mind, or let one process answer the logins
```

The limits are never changed for you: which worker gets a connection is up to
the kernel, so dividing them would refuse some clients early without bounding
the others. Decide for your deployment: set the limits lower, keep bans
[in a store](storing-bans) that each worker reads at its start, or run the
logins in one process. wirehawk has no shared storage for the counters.

(storing-bans)=
### Storing bans

wirehawk doesn't store bans. To keep them over a restart, save them where your
application keeps its data. `BanList` has what you need for it:

- `on_change`, an argument or attribute, is called after a ban began, was
  replaced or was lifted: by strikes, `ban()` or `unban()`. It gets no arguments.
  It only says that `active()` is different now.
- `active()` returns all bans. Save them as a whole, in place of those saved
  before: then lifted and shortened bans are right as well, and changes that pile
  up while the storage is slow or down need no queue.
- `ban()` restores them at startup.

Save the time of day at which each ban ends, not the seconds left, so that bans
also run out while the server is down. These functions do it with a JSON file:

```python
import json
import os
import threading
import time
from pathlib import Path

from wirehawk.web import BanList

FILE = Path("bans.json")
bans = BanList(strikes=30, window=3600, duration=6 * 3600)
saving = threading.Lock()


def save() -> None:
    with saving:  # one at a time, so that the newest bans are written last
        now = time.time()
        ends = {str(network): now + left for network, left in bans.active().items()}
        new = FILE.with_suffix(".new")
        new.write_text(json.dumps(ends))
        os.replace(new, FILE)


def restore() -> None:
    if not FILE.exists():  # the first start
        return
    for network, end in json.loads(FILE.read_text()).items():
        left = end - time.time()
        if left > 0:
            bans.ban(network, left)
```

With a database, replace all rows in one transaction instead. Bans without an end
are `math.inf`, which Python's `json` can read back but other programs may not.

`on_change` is an `async def` or a plain `def`:

- **An `async def`** runs on the event loop on which it was set, whichever thread changes the
  bans. So set it in an `on_startup` hook: without a running loop, it is a `RuntimeError`. There is
  one call at a time, and all changes made while it runs are one more call. It works with
  `def` handlers and in `THREADED` mode as well.
- **A plain `def`** runs in the thread that made the change, before `strike()`, `ban()`
  or `unban()` returns. That is the event loop for `async def` handlers and a worker
  thread for `def` handlers, and several threads may call it at once. So don't save
  in it, but wake up a thread that does.

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
import asyncio
import logging

from wirehawk.web import Application, AsyncBanMiddleware


async def save_changes() -> None:
    saved = False
    while not saved and bans.on_change is save_changes:
        try:
            await asyncio.to_thread(save)
            saved = True
        except Exception:
            logging.exception("the bans were not saved")
        await asyncio.sleep(1)  # at most one write a second


async def start_saving(app: Application) -> None:
    await asyncio.to_thread(restore)
    bans.on_change = save_changes


async def stop_saving(app: Application) -> None:
    if bans.on_change is None:  # restore() failed: keep what is stored
        return
    bans.on_change = None  # a call that runs goes on, but there is no new one
    await asyncio.to_thread(save)


app = Application(middlewares=[AsyncBanMiddleware(bans)])
app.on_startup.append(start_saving)
app.on_cleanup.append(stop_saving)
```

The server's stop doesn't wait for `on_change`, hence the last `save()`.

:::

:::{tab-item} Sync
:sync: sync

```python
import logging
import threading

from wirehawk.web import Application, AppKey, SyncBanMiddleware

STOPPING: AppKey[threading.Event] = AppKey("stopping")


def save_changes(changed: threading.Event, stopping: threading.Event) -> None:
    while not stopping.wait(1):  # at most one write a second
        if changed.is_set():
            changed.clear()  # before saving: a change made meanwhile is saved next
            try:
                save()
            except Exception:
                logging.exception("the bans were not saved")
                changed.set()


def start_saving(app: Application) -> None:
    restore()
    changed, stopping = threading.Event(), threading.Event()
    app[STOPPING] = stopping
    bans.on_change = changed.set
    threading.Thread(target=save_changes, args=(changed, stopping), daemon=True).start()


def stop_saving(app: Application) -> None:
    bans.on_change = None
    if STOPPING not in app:
        return
    app[STOPPING].set()
    del app[STOPPING]
    save()


app = Application(middlewares=[SyncBanMiddleware(bans)])
app.on_startup.append(start_saving)
app.on_cleanup.append(stop_saving)
```

:::
::::

- Set `on_change` after restoring. Otherwise each restored ban calls it, and a
  crash in between could leave only some of them saved.
- If `restore()` raises, the server doesn't start. Catch the error if starting
  without bans is better for you.
- A killed process loses the changes since the last save. Leave the cleanup
  [enough time](shutdown-in-containers).
- An exception in `on_change` is logged, and the ban applies all the same. The
  callback may use the list, but a change it makes calls it again.
- `on_change` isn't called when a ban expires. A saved ban that is over does no
  harm: `restore()` skips it.
- Each [worker process](server.md) has its own list, and a snapshot only has the
  bans of its process. Workers that save to the same place overwrite each other,
  so give each one its own.
- Strikes aren't part of `active()`, so a restart forgets them.
