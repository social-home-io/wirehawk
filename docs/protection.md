# Protecting a server

The [safe defaults](defaults.md) need no setup. This page covers what depends on
your deployment and application. Everything here works the same in `async def`
and `def` handlers.

To require a login, see [Authentication and permissions](authentication.md).

To record refused requests, failed logins and bans, see
[security events](security-events.md).

To let pages of other sites read responses, see [CORS](cors.md). It is no
protection against [forged requests](cors-and-csrf).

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
| `request.remote_address` | The peer of the connection: a client or a proxy |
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

(rate-limits)=
## Limiting attempts

`RateLimiter(limit, window)` allows `limit` hits per key in any `window`
seconds. The key is whatever you count by: the client, a user name, an API key.

- `hit(key)` counts an attempt and returns 0, or returns the seconds to wait and counts nothing.
- `retry_after(key)` returns the same without counting.
- `refund(key)` takes the newest hit back, and `reset(key)` all of them.

`hit()` and `retry_after()` take a `limit` that replaces the limiter's for that
call. Use it for a limit that changes, such as the share of one node in a cluster
(`logins.hit(client, limit=max(1, 100 // nodes))`): the hits counted before stay.

[`LoginProtection`](login-protection) does the following for a login, together
with bans. By hand, count every attempt *before* the password check and take it back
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
  (50,000). Beyond that it forgets the key hit longest ago; keys that have
  reached their limit go only when no others are left. Set `max_keys` above the
  number of keys an attacker can create in a window: with more, the hits of a
  key below its limit can be pushed out. In the example, the limit per client
  bounds how many user names one client can add. Keep keys short.
- If all keys have reached their limit, the one hit longest ago is forgotten, and
  a lockout can end early. With `when_full="refuse"` it never does: `hit()`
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
| `active()` | The bans with the seconds left of each. To keep them over a restart, save them and pass them to `ban()` again. |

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

A ban refuses new requests; WebSockets and responses under way continue. Errors
the server answers itself never reach the middleware.

(login-protection)=
## Protecting a login

`LoginProtection` combines both for a login: a limit per client network, one per
account, and bans for networks that go on. It is off until you use it, and it
checks no credentials: your handler or verifier does, and reports the outcome.

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.web import (
    Application,
    AsyncBanMiddleware,
    AsyncRequest,
    BanList,
    HTTPUnauthorized,
    LoginProtection,
    RateLimiter,
    Response,
    ServerConfig,
)

protection = LoginProtection(
    networks=RateLimiter(20, 15 * 60),
    accounts=RateLimiter(5, 15 * 60),
    bans=BanList(strikes=30, window=3600),
)
app = Application(
    config=ServerConfig(trusted_proxies=["10.0.0.0/8"]),
    middlewares=[AsyncBanMiddleware(protection.bans)],
)


@app.post("/login")
async def login(request: AsyncRequest) -> Response:
    form = await request.post()
    user = str(form.get("user", ""))[:200].casefold()
    with protection.attempt(request, user) as attempt:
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
    SyncBanMiddleware,
    SyncRequest,
)

protection = LoginProtection(
    networks=RateLimiter(20, 15 * 60),
    accounts=RateLimiter(5, 15 * 60),
    bans=BanList(strikes=30, window=3600),
)
app = Application(
    config=ServerConfig(trusted_proxies=["10.0.0.0/8"]),
    middlewares=[SyncBanMiddleware(protection.bans)],
)


@app.post("/login")
def login(request: SyncRequest) -> Response:
    form = request.post()
    user = str(form.get("user", ""))[:200].casefold()
    with protection.attempt(request, user) as attempt:
        if not check_password(user, form.get("password")):
            attempt.failed()
            raise HTTPUnauthorized()
        attempt.succeeded()
    return Response(text="welcome")
```

:::
::::

Entering the block reserves an attempt for `request.client_network` and for the
account, so parallel guesses can't pass while the first is still being checked.
If one of the two has none left, it raises `HTTPTooManyRequests`, with the seconds until both
have one in `Retry-After`. A banned client gets `HTTPForbidden`, also without the
middleware, which extends the ban to all other routes. A refused attempt counts nowhere.

What the attempt counts as depends on how it ends:

| | |
| --- | --- |
| `attempt.failed()` | The credentials were checked and are wrong. The attempt stays counted, and the network gets a strike. Returns `True` if that banned it: the moment to log or notify. |
| `attempt.succeeded()` | The credentials are right. This attempt is taken back at once; earlier failures and strikes stay. |
| No outcome | The same, at the end of the block. This is for a challenge to a request without credentials, a directory that can't be reached, a cancellation or any other exception. |

- Only `failed()` counts. An `HTTPUnauthorized` raised without it does not, so
  call it wherever a verifier finds wrong credentials. You can pass `attempt` to
  the verifier.
- If the credentials are right but the account may not do something, call
  `succeeded()` and then raise `HTTPForbidden`.
- An attempt takes one outcome, inside its block. Anything else is a
  `RuntimeError`. Call `protection.attempt()` again for a second factor.
- It is a plain `with` in `async def` handlers too: nothing in it waits.
- Reserve for accounts that don't exist as well, or the answers tell which do.
  Use one spelling per account, as `casefold()` does here, and keep it short.
- For credentials that name no account, such as an API key, pass `None`: only
  the network is limited.
- If a cancellation ends the block while a thread still checks the password,
  the attempt is taken back and the outcome of that thread comes too late:
  `failed()` raises there.

The advice on [limits](rate-limits) and [bans](bans) applies here too: list your
proxies in `trusted_proxies`, choose `strikes` well above honest mistakes, and
remember that anyone can use up the attempts of an account.

:::{note}
`RateLimiter`, `BanList` and `LoginProtection` live in the memory of one process. With several
[worker processes](server.md) each one counts for itself, and a restart
forgets everything. Their methods never block, and async and blocking handlers
can share an instance.
:::
