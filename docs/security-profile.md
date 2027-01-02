# Security profile

`HardenedServerConfig` is a [`ServerConfig`](server.md) with stricter defaults for
a server that faces the internet. Nothing changes unless you use it:

```python
from wirehawk.web import Application, HardenedServerConfig

app = Application(config=HardenedServerConfig())
```

| Setting | `ServerConfig` | `HardenedServerConfig` |
| --- | --- | --- |
| [`strict_paths`](strict-paths) | Off | On: 404 for paths with an encoded slash, a backslash, an empty segment or a dot segment |
| [`security_headers`](security-headers) | None | `SecurityHeadersConfig()`: `nosniff`, `no-referrer` and no framing |
| [`limits.max_body_size`](requests.md) | 64 MiB | 1 MiB |
| [`limits.max_connections_per_client`](connections-per-client) | No limit | 100 |
| [`timeouts.body_total`](body-total) | No limit | 300 seconds for a request body to arrive |
| [`websocket.allowed_origins`](websockets.md) | Not checked | None: browsers get a 403 until you list an origin |

All other settings and their defaults are those of `ServerConfig`, and it works the
same in both execution modes. Every setting you pass wins, so you can turn off one
policy and keep the rest. A section replaces the profile's as a whole:
`limits=ServerLimits(max_body_size=...)` has no limit per client. To change one
limit, start from the profile's:

```python
from dataclasses import replace

from wirehawk.web import HardenedServerConfig

limits = replace(HardenedServerConfig().limits, max_body_size=8 * 1024 * 1024)
config = HardenedServerConfig(limits=limits)
```

The same goes for `timeouts`: `ServerTimeouts(body_read=30)` has no `body_total`, and
`replace(HardenedServerConfig().timeouts, body_read=30)` keeps it.

For an [ASGI](asgi.md) or [WSGI application](wsgi.md) the profile holds as well. Its security headers are added to what
the application sends, unless it sends them itself. Two of its limits are often too strict there: uploads over
1 MiB, and browsers' WebSockets until you list their origin.

For uploads larger than 1 MiB, raise both limits on the route:
`max_body_size=...` and `body_total_timeout=...`.

The origins of WebSockets are the exception: they stay checked if you pass a
`WebSocketConfig` for something else. Without `allowed_origins` it lets no web page in, as
the profile does. List your origins there, or allow every one with `{"*"}`.

## What stays yours

The profile can't know your proxies, users or sites, so it doesn't guess:

| Policy | Without it | Where |
| --- | --- | --- |
| [Proxy trust](behind-a-reverse-proxy) | No forwarding header is believed | `trusted_proxies`, `proxy_hops` |
| [Public origin](public-origin) | That of the connection | `public_origin` or `forwarded_origin` |
| [Allowed hosts](allowed-hosts) | **A site whose name resolves to your server can read what needs no login** | `allowed_hosts` |
| [Authentication](authentication.md) | **No login required** | `Application(auth=...)` |
| [Ending what a session has open](ending-sessions) | WebSockets, streams and downloads under way go on after a logout | `ActiveRequests`, with `add()` in `verify` and `close()` in the logout |
| [Allowed networks](route-networks) | **Every address can call the routes** | `Application(networks=...)`, `networks=...` on the route. [`InterfaceNetworks`](interface-networks) finds the network at home, but isn't for a data centre |
| [HTTPS for all or some routes](plain-http) | **A listener without TLS serves every route.** The profile can't know whether there is one with TLS, or a proxy that ends it | `Application(plain_http=...)`, `plain_http=...` on the route |
| [Who sees the server's status](server-status) | No route shows it. One that you add tells the versions and the addresses of the listeners | `networks=...` or `auth` on the route |
| [Signed links](signed-routes) | No route needs one | `signed=links` on a route |
| [Links that end with a session](signed-link-subject) | A link works until it expires, also after a logout | `sign(..., subject=...)` and `SignedLinks(check_subject=...)` |
| [CORS](cors.md) | No other origin can read responses | `Application(cors=...)` |
| [Running requests per client](requests-per-client) | **One client can keep all handler threads busy** | `limits.max_requests_per_client` |
| [Open files](open-files) | **The system's limit of 1024, on many systems, is reached long before `max_connections`**, and new connections wait | The limit of the process (`LimitNOFILE=`, `ulimit -n`), above `limits.max_connections` |
| [Open WebSockets](server-websocket-limit) | **They can take all of `max_connections`**, and over HTTP/2 and HTTP/3 there is no limit at all | `limits.max_websockets`; the right number depends on the memory each one takes and the room you keep for other requests |
| [Rate limits](route-rate-limits) | A client or user can call a route as often as it likes | `Application(rate_limit=...)`, `rate_limit=...` on the route |
| [More security headers](security-headers) | No `Content-Security-Policy` or `Permissions-Policy`: they depend on what your pages load and use | `security_headers=SecurityHeadersConfig(content_security_policy=..., permissions_policy=...)` |
| [HTTPS only](hsts) | Browsers may open the site over plain HTTP. They remember the header for months, so the profile doesn't send it for you. | `security_headers=SecurityHeadersConfig(hsts=HSTSConfig(...))` if the server ends TLS itself |
| [Requests from other sites](cross-site-requests) | **A page on any site can make a browser send requests, with cookies as their `SameSite` allows** | `Application(cross_site=...)`, `cross_site=...` on the route |
| [Unix domain sockets](unix-listeners) | None is opened; one you start is owner-only (`0o600`) | `start_unix_listener()`, `request.listener` |
| [Adopted connections](adopted-listeners) and [streams](adopted-streams) | None is taken; the address you declare for one is believed | `start_adopted_listener()`, `adopt_connection(..., remote_address=...)`, `adopt_stream(..., remote_address=...)` |
| [Login limits and bans](login-protection) | **Guesses are not limited** | `Application(login_protection=LoginProtection(...))` with [`identify`](limiting-guesses) or `request.login_attempt()` |
| [Known devices](known-devices) | **Strangers can use up the login attempts of an account**, once there is a limit | `LoginProtection(known_devices=KnownDevices(...))`, with a key of yours |
| [Ending what a banned client has running](bans-end-requests) | WebSockets, streams and downloads under way go on after a ban | `BanList(end_requests=True)` |
| [Bans of larger networks](wider-bans) | A client with many IPv6 networks goes on from the next after a ban | `BanList(widen=True)` |
| [Decoys](decoys) for scanners | A client can ask for any number of paths that don't exist | `app.add_decoys([...], bans=...)`; the profile can't know which paths your application doesn't have |
| [Cancelling on disconnect](client-disconnects) | A handler runs to its end after its client left | `client_disconnect=ClientDisconnect.CANCEL`, once the handlers shield the steps they must finish |
| [Trying out a policy](report-only) | Each policy you set is enforced at once | `report_only`, for allowed hosts, requests from other sites, running requests per client and rate limits |
| [WebSockets passed on](client-websocket-limit) by a [`ProxyResponse`](proxying.md) | **Visitors can open any number to the upstream** that the server's connection limits allow | `Limits(max_websockets=...)` of the client that sends to the upstream |
| [Logins and cookies passed on](proxy-credentials) by a [`ProxyResponse`](proxying.md) | **The upstream gets those of your application, and can replace its cookies** | `ProxyResponse(..., credentials=ProxyCredentials(...))` for each upstream you don't trust with them |
| [Logins by WebSocket message](websocket-login) | A stranger may send messages up to `websocket.max_message_size`, for as long as it likes | A deadline and a small `max_message_size` in the handler, `ws.set_max_message_size()` after the login |

The profile also leaves every route at the default `AuthPolicy.REQUIRED` and adds no
credential sources. Which routes may go on without a login
([`AuthPolicy.OPTIONAL`](optional-login)) and which other credentials stand for a login
([`fallbacks`](alternative-credentials)) depends on the application, and both make access
wider, not stricter. An optional route needs `identify` and `login_protection`, so its
wrong credentials are limited like those of other routes.

A valid fallback settles the whole request as a success, even if an earlier
credential was rejected. If each password guess must count, reject mixed
credentials before verification or keep password checks on a separate login route.

Your application decides who is banned and stores the bans. It also decides where to
send [security events](security-events.md) and how long to keep client addresses.
The profile leaves `on_security_event` unset. Pass a callback to `Application` to
receive decisions about logins, permissions, login limits and bans, and refusals by `networks`, `cross_site` and signed links. The callback
cannot change a decision. It receives no events for CORS refusals.
What the server refuses before a handler runs, such as malformed requests and those that `strict_paths` stops,
is reported by [`Application(refusals=...)`](early-refusals), which the profile leaves unset as well: only your
application can say who should hear of it.

:::{warning}
Behind a reverse proxy, list only your [trusted proxies](behind-a-reverse-proxy)
in `trusted_proxies`. Otherwise wirehawk sees the proxy's address for every client
behind it. They share the 100-connection limit and a ban applies to all of them.
If the proxy's address is in the `networks` of a route or the application, **every
client behind that proxy passes the network check**. Any signed link, login and
permission checks still apply. A [warning in the log](route-networks) names such a proxy if it sends forwarding
headers, and [`strict_forwarded`](strict-forwarded) refuses its requests.
:::

[`strict_forwarded`](strict-forwarded) stays off, too. Without `trusted_proxies` it refuses every
request with a forwarding header, and clients behind a company's web proxy may send one
without knowing. Turn it on where all clients come through your proxy.

The profile has no setting for [Unix domain socket listeners](unix-listeners): they
are started at run time, and their default is the strictest there is. Every check of
the profile applies to their requests too. If local callers should skip one, decide
that in your application by `request.listener`, never by a header.

The profile has no setting for [adopted listeners](adopted-listeners) either: whether
your application hands sockets or [streams](adopted-streams) to the server, and which,
depends on the deployment. Every check of the profile applies to their requests, and
the 100-connection limit per client counts them by the address that
`adopt_connection()` or `adopt_stream()` is told. A stream adds no setting and no
trust of its own. For an async stream, though, TLS handshakes and the parsing of what the
peer sends run on your application's event loop, not on the server's I/O threads: clients
that keep reconnecting take time from everything else on that loop, and the limit counts
open connections, not new ones. See [streams or sockets](streams-or-sockets). The declared address
also is what `request.client_ip`, `networks`, `trusted_proxies`, rate limits and bans
see, and wirehawk cannot verify it: the code that hands over a socket vouches for
it. Declare the address that the component which accepted the client reports, and
don't put it in `trusted_proxies` unless that peer really is a proxy of yours. If a
tunnel delivers the clients' TLS streams, set `AdoptedListenConfig.tls`, so the
server ends TLS itself and `request.secure` is true for them.

A [connector plugin](connectors.md) that feeds an adopted listener gets less trust than
your own code, with or without the profile and with nothing to set: the server refuses a
client address from it that is loopback or lies in `trusted_proxies` or `exempt_clients`,
so a tunnel's client can neither have its forwarding headers believed nor pass for a client
that the limits or a ban list leave alone. The 100-connection limit per client counts a
connector's connections by their declared address, each until the plugin has passed on its
last output. It holds as far as those addresses are true: a tunnel that declares a new
address for every connection is bound by `max_connections` alone. A plugin is native code
in your process, though: install only one you would trust with the server itself.

The profile keeps `client_disconnect` at `ClientDisconnect.CONTINUE`. Cancelling
frees what a handler holds as soon as its client leaves, which helps against
clients that start expensive requests and drop them. But it is only safe if no
`async def` handler can be left half done: a cancelled handler stops wherever it
waits, and any client can cause that at will. A `def` handler that waits for a
thread is not started, so a client that doesn't wait for the answer can't rely on it. Only your application knows whether
its handlers [shield what they must finish](client-disconnects). The limits of
the profile (connections per client, body size, timeouts) bound abandoned
requests either way.

The profile doesn't set [`max_requests_per_client`](requests-per-client): the right limit depends on
your `handler_threads`, on how many files your pages load at once, and on how many WebSockets a client keeps
open. Browsers don't repeat a request that got a 429, so a guessed limit would leave holes in pages.

Nor does it set a [`rate_limit`](route-rate-limits). It is an option of the application, not of the server, and how often a user
calls a route in normal use depends on what the route is for.

The profile doesn't set [`allowed_hosts`](allowed-hosts), not even if you set `public_origin`: a proxy may send
another `Host` than the one in the address bar, and health checks often name an IP
address. With a guessed list, all of these would get a 421. If you don't know the addresses of your server,
list its names and [`HostGroup.IP_ADDRESSES`](allowed-ip-addresses).

The profile doesn't refuse [requests from other sites](cross-site-requests). It can't know
which other sites send forms to your server, or whether your
[public origin](public-origin) is right: with a wrong one, users of some browsers could no longer send
your own forms. If browsers log in with cookies, or your server is on a network
that other sites can't reach themselves, set `Application(cross_site=CrossSiteConfig())`
**and `public_origin`**. Without `public_origin`, a site whose name resolves to your server
[passes over plain HTTP](cross-site-requests).

The profile doesn't check the [signatures of webhooks](signed-requests.md): only you know which
routes other services call, with which key and in which format. Set `signed=SignedRequests(...)` on each of them.

The profile doesn't require [signed links](signed-links.md) anywhere: only your
application knows which routes need one, which key signs them and how long they last.
Set `signed=links` on [each of these routes](signed-routes). The server then answers 403
without a valid link, before the handler runs. `auth_policy=AuthPolicy.PUBLIC` skips the login, not the
link, and neither does a route with `AuthPolicy.OPTIONAL`. To accept a signed request
or a login instead, make the signature one of the
[credential sources](alternative-credentials) of the `AuthConfig`. In the
[policy order](policy-order), `strict_paths` rejects paths containing an encoded slash
before either check runs.

(protection-report)=
## What protects each route

It is easy to make a route public by accident, and hard to notice in a review.
`app.protection_report()` lists what the server checks before the handler of each route
runs, after all defaults of the application and the server. It is the same for `async def` and
`def` handlers, and changes nothing about how requests are served:

```python
for route in app.protection_report():
    print(route.method, route.path, route.auth_policy, route.permissions, route.networks)
```

Let a test compare it with an approved copy in your repository. A change of the protection then shows up
in the diff of a pull request:

```python
from pathlib import Path

from myapp import app

APPROVED = Path(__file__).with_name("protection.json")


def test_protection_is_as_approved():
    # After a change that you want: APPROVED.write_text(app.protection_report().to_json())
    assert app.protection_report().to_json() == APPROVED.read_text()
```

| `RouteProtection` | |
| --- | --- |
| `path`, `method` | As registered. `"*"` is every method for which the path has no route of its own. A view has an entry for each method it implements, unless the path has a route of its own for it. |
| `file_tree` | Whether these are the files of `add_static()`, which also answer `HEAD` |
| `auth_policy` | An [`AuthPolicy`](authentication.md). `PUBLIC` if neither the route nor the application has an `AuthConfig` |
| `auth` | The `AuthConfig` that is asked for the route: [its own](route-groups) or else the application's. `None` on public routes. The JSON has the names of its `verify` functions, those of the `fallbacks` last |
| `permissions` | What the caller must have |
| `networks` | [Those](route-networks) of the route or else of the application. `None`: every client. For a `NetworkList`, what it holds now |
| `plain_http` | [Whether](plain-http) it answers without TLS: a `PlainHTTP`, or the networks whose clients may do that. Of the route or else of the application |
| `signed` | `SignatureKind.LINK` for [signed links](signed-routes), `SignatureKind.REQUEST` for [signed requests](signed-requests.md), or `None` |
| `cross_site` | `CrossSite.ALLOW` for all routes if the application has no [`CrossSiteConfig`](cross-site-requests), or if it is only [reported](report-only) |
| `cors` | The [`CORSConfig`](cors.md) of the route or else of the application, or `None` |
| `max_body_size` | [The limit](request-body-limits) of the route or else of the server, in bytes. `None`: no limit |
| `rate_limits` | [Those](route-rate-limits) of the route or else of the application, in the order in which they are counted. Empty: none, or they are only [reported](report-only). [`RateLimitTiers`](rate-limit-tiers) are one entry. The JSON has the names of functions |

Besides `routes`, the report has what applies to the whole server:

| `ProtectionReport` | |
| --- | --- |
| `cross_site_trusted_origins` | Whose pages may [send any request](cross-site-requests) to routes with `CrossSite.CHECK`. `None`: those of every site, as the application has no `CrossSiteConfig` or it is only [reported](report-only) |
| `websocket_origins` | Whose pages [may open WebSockets](websocket-origins). `None`: those of every site |
| `websocket_require_origin` | Whether a handshake needs an `Origin` header |

Routes are sorted by path and method. If several have the same pattern and method, only the first one ever
answers, so the others are left out. The report lists too much rather than too little: a class-based view beside a
`Route` subclass with its own `match()`, or beside a file tree on the same path, is shown with all its methods, even
one that the other route answers.

- **It can't see checks that your middlewares and handlers make**, a `WebSocketConfig` passed to
  `request.websocket()`, or what `verify` and `authorize` decide. A route listed as public may be protected there.
- It doesn't tell which route answers a path that several match, such as `/users/me` and `/users/{id}`, or a file
  tree and a pattern beside it. A route for exactly that path goes first. Patterns and file trees are then
  tried in the order of their registration, which the report doesn't show.
- An application whose routes need an `AuthConfig` that is missing is reported as public, but its server doesn't start.
- `GET` routes also answer `HEAD`. `app.websocket()` makes two, `GET` and `CONNECT`.
- It lists the routes registered so far. If the server gets a config of its own, pass that:
  `app.protection_report(config)`.
- It also doesn't list what applies to every request alike, such as [bans](login-protection) and the limits per
  client, or which key, kind of login or body format a route expects.

## A complete example

An API with bearer tokens behind a reverse proxy that ends TLS. A web app on another
origin uses it.

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from dataclasses import dataclass

from wirehawk.web import (
    AuthPolicy,
    Application,
    AsyncRequest,
    AuthConfig,
    BanList,
    CORSConfig,
    HardenedServerConfig,
    HTTPBadRequest,
    LoginCredentials,
    LoginProtection,
    RateLimiter,
    Request,
    RequestKey,
    Response,
    json_response,
)


@dataclass(frozen=True)
class User:
    name: str
    permissions: frozenset[str] = frozenset()


USER = RequestKey("user", User)
protection = LoginProtection(
    networks=RateLimiter(100, 15 * 60),
    accounts=RateLimiter(5, 15 * 60),  # for credentials that name an account; these tokens name none
    bans=BanList(strikes=300, window=3600),
)


async def find_user(token: str) -> User | None: ...  # yours: look up a hash of the token


def bearer_token(request: Request) -> str | None:
    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    return token if scheme.lower() == "bearer" and token else None


def identify(request: Request) -> LoginCredentials | None:
    """A request with a token is a login attempt of its network; one without is only asked to log in."""
    return None if bearer_token(request) is None else LoginCredentials()


async def verify(request: AsyncRequest) -> User | None:
    token = bearer_token(request)
    return await find_user(token) if token else None  # None counts as a failed attempt


async def authorize(request: AsyncRequest, user: User, permissions: frozenset[str]) -> bool:
    return permissions <= user.permissions


def page_size(request: Request) -> int:
    """The query: nothing but one optional ``limit`` from 1 to 100."""
    values = request.query_all("limit") or ["20"]
    if set(request.query) - {"limit"} or len(values) > 1:
        raise HTTPBadRequest(text="unknown or repeated parameter")
    value = values[0]
    if not (value.isascii() and value.isdecimal() and len(value) <= 3 and 1 <= int(value) <= 100):
        raise HTTPBadRequest(text="limit must be a number from 1 to 100")
    return int(value)


app = Application(
    config=HardenedServerConfig(
        trusted_proxies=["192.0.2.10"],  # the address of your reverse proxy
        public_origin="https://api.example",
    ),
    auth=AuthConfig(
        principal=USER,
        verify=verify,
        authorize=authorize,
        challenges=['Bearer realm="api"'],
        identify=identify,  # wirehawk counts the wrong tokens around verify
    ),
    login_protection=protection,
    cors=CORSConfig(allowed_origins=["https://app.example"], allowed_headers=["Authorization", "Content-Type"]),
)


@app.get("/health", auth_policy=AuthPolicy.PUBLIC)
async def health(request: AsyncRequest) -> Response:
    return Response(text="ok")


@app.get("/items")
async def items(request: AsyncRequest) -> Response:
    return json_response({"user": request[USER].name, "limit": page_size(request)})


@app.put("/avatar", permissions=["avatars:write"], max_body_size=4 * 1024 * 1024)
async def avatar(request: AsyncRequest) -> Response:
    image = await request.read()
    ...  # check and store it
    return Response(status=204)


if __name__ == "__main__":
    app.run()
```

:::

:::{tab-item} Sync
:sync: sync

```python
from dataclasses import dataclass

from wirehawk.web import (
    AuthPolicy,
    Application,
    AuthConfig,
    BanList,
    CORSConfig,
    ExecutionConfig,
    ExecutionMode,
    HardenedServerConfig,
    HTTPBadRequest,
    LoginCredentials,
    LoginProtection,
    RateLimiter,
    Request,
    RequestKey,
    Response,
    SyncRequest,
    json_response,
)


@dataclass(frozen=True)
class User:
    name: str
    permissions: frozenset[str] = frozenset()


USER = RequestKey("user", User)
protection = LoginProtection(
    networks=RateLimiter(100, 15 * 60),
    accounts=RateLimiter(5, 15 * 60),  # for credentials that name an account; these tokens name none
    bans=BanList(strikes=300, window=3600),
)


def find_user(token: str) -> User | None: ...  # yours: look up a hash of the token


def bearer_token(request: Request) -> str | None:
    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    return token if scheme.lower() == "bearer" and token else None


def identify(request: Request) -> LoginCredentials | None:
    """A request with a token is a login attempt of its network; one without is only asked to log in."""
    return None if bearer_token(request) is None else LoginCredentials()


def verify(request: SyncRequest) -> User | None:
    token = bearer_token(request)
    return find_user(token) if token else None  # None counts as a failed attempt


def authorize(request: SyncRequest, user: User, permissions: frozenset[str]) -> bool:
    return permissions <= user.permissions


def page_size(request: Request) -> int:
    """The query: nothing but one optional ``limit`` from 1 to 100."""
    values = request.query_all("limit") or ["20"]
    if set(request.query) - {"limit"} or len(values) > 1:
        raise HTTPBadRequest(text="unknown or repeated parameter")
    value = values[0]
    if not (value.isascii() and value.isdecimal() and len(value) <= 3 and 1 <= int(value) <= 100):
        raise HTTPBadRequest(text="limit must be a number from 1 to 100")
    return int(value)


app = Application(
    config=HardenedServerConfig(
        trusted_proxies=["192.0.2.10"],  # the address of your reverse proxy
        public_origin="https://api.example",
        execution=ExecutionConfig(mode=ExecutionMode.THREADED),
    ),
    auth=AuthConfig(
        principal=USER,
        verify=verify,
        authorize=authorize,
        challenges=['Bearer realm="api"'],
        identify=identify,  # wirehawk counts the wrong tokens around verify
    ),
    login_protection=protection,
    cors=CORSConfig(allowed_origins=["https://app.example"], allowed_headers=["Authorization", "Content-Type"]),
)


@app.get("/health", auth_policy=AuthPolicy.PUBLIC)
def health(request: SyncRequest) -> Response:
    return Response(text="ok")


@app.get("/items")
def items(request: SyncRequest) -> Response:
    return json_response({"user": request[USER].name, "limit": page_size(request)})


@app.put("/avatar", permissions=["avatars:write"], max_body_size=4 * 1024 * 1024)
def avatar(request: SyncRequest) -> Response:
    image = request.read()
    ...  # check and store it
    return Response(status=204)


if __name__ == "__main__":
    app.run()
```

:::
::::

`identify` and the limits stay out of the profile: only your application knows where a
request carries its credentials, whether they name an account, and how many wrong ones
honest clients send. Without `identify`, `verify` is called as before and nothing is counted.

The limit per network also bounds how many tokens of one network are checked at the
same time, since each check reserves an attempt until it is done. Set it above that.

(policy-order)=
## Order

A request passes the policies in this order. The first one that refuses it answers,
and the later ones don't run.

| | Policy | Refused with |
| --- | --- | --- |
| 1 | Connection limits | A closed connection |
| 2 | Syntax and size of the request line and headers | 400, 414, 431 and other [native errors](native-errors) |
| 3 | [`allowed_hosts`](allowed-hosts) | 421 |
| 4 | `strict_paths` | 404 |
| 5 | [CORS preflights](cors.md) are answered | 403, 404, 405 |
| 6 | The bans of [`login_protection`](ban-scope), unless its `ban_scope` is `BanScope.LOGIN` | 403 for a banned client |
| 7 | The [`networks`](route-networks) of the route, or else the application, also if no route matches | 403 |
| 8 | [`plain_http`](plain-http) of the route, or else the application, also if no route matches | 307, or 403 for other methods than `GET` and `HEAD` |
| 9 | [Requests from other sites](cross-site-requests), with `cross_site`, also if no route matches | 403 |
| 10 | [`max_requests_per_client`](requests-per-client), also if no route matches | 429 |
| 11 | [`max_websockets`](server-websocket-limit) for a WebSocket handshake, also if no route matches | 503 |
| 12 | Middlewares, in the order of the list: put a ban middleware of your own first | 403 for a banned client |
| 13 | A route for the path and method. A request for a [decoy](decoys) that passed step 11, or was sent to HTTPS in step 8, was counted before that. | 404, 405 |
| 14 | A [`rate_limit`](route-rate-limits) of the route with `RateLimitKey.CLIENT`, also in [`RateLimitTiers`](rate-limit-tiers) | 429 |
| 15 | The [signed link](signed-routes) of a route with `signed=links` | 403 |
| 16 | Optional `identify`, then `verify` with login limits, each for the config and its [`fallbacks`](alternative-credentials). On an [optional route](optional-login) the handler runs without a principal too. | 401, 429 |
| 17 | The other [`rate_limit`s](route-rate-limits) of the route | 429 |
| 18 | `authorize`, if the route has `permissions` | 403, or what it raises |
| 19 | The handler checks the query and reads the body | 400, 408, 413 |
| 20 | The `Origin` of a WebSocket, when the handler accepts it | 403 |

Every response from step 4 on then gets, in this order, the changes of your
[`on_response_prepare` hooks](response-hooks), the security headers it doesn't have
yet, and the CORS headers. So a script of an allowed origin can read the status of a
401, 413 or 429, too. The errors of steps 2 and 3 get the security headers and
`error_headers`, but no CORS headers.

- A policy in [`report_only`](report-only) refuses nothing. It is checked after step 10, for the requests that
  the others let pass, and a `rate_limit` in steps 14 and 17.
- A ban doesn't stop preflights or refused paths: they are answered before the
  bans and the middlewares, and reach no code of yours but the hooks.
- A login attempt in a handler is part of step 19. Like one in `verify`, it refuses a client whose ban
  began after step 6.
- Choose the allowed networks based on your deployment. They belong to the application
  and its routes, not to the server configuration, and the profile sets none: a public
  server and one for a LAN need opposite answers. If the server is for some networks only, set
  [`Application(networks=...)`](application-networks), so that a route is open to
  others only if it says so.
- The network check applies even to public routes and routes without `AuthConfig`.
  A client outside the allowed networks gets a 403 before a middleware, a signed link or
  `identify` and `verify`, so the refusal does not count as a failed login. With networks for
  the application, it gets that also for a path that doesn't exist. CORS preflights are
  answered before this check.
- Bodies up to `ServerLimits.inline_body_limit` (256 KiB) are received before step 4.
  Larger ones are held back until the handler reads them, so a client without
  credentials can't make the server take in more than the buffers. A route with
  [`body=BodyDelivery.COMPLETE`](body-delivery) collects the body after step 18.
- An allowed CORS origin is neither an allowed WebSocket origin nor one of the
  `trusted_origins` for [requests from other sites](cross-site-requests). List it in each.

## Strict paths

`strict_paths` keeps proxies, middlewares and the router from reading one path in two
ways. Before you use the profile, check that no client needs such paths:

- Identifiers with a slash in one segment, such as `/files/a%2Fb` or a package name
  like `@scope%2Fname`. Pass them in the query, or use a `{path:.+}` parameter with
  plain slashes.
- Clients that join URLs carelessly and send `//items`.
- A server that passes any path on with a [`ProxyResponse`](proxying.md).

If you need them, set `strict_paths=False`. The other policies stay. Then decide by
`request.match_info.route`, as the guard does, and not by the text of the path.

## The query

`strict_paths` doesn't look at the query, and no option filters it. Lists of "bad"
patterns refuse harmless text and miss attacks, because only the handler knows what a
value is used for. The server limits its size, with the path, to
`ServerLimits.max_request_line` (8 KiB). Check the rest in the handler, as `page_size()`
does above:

- Accept what you expect, and answer everything else with 400.
- `request.query` has the first value of a repeated name, while a proxy or another
  server may use the last one. Refuse repeats with `request.query_all()`.
- Values are decoded once, and bytes that are not UTF-8 become `U+FFFD`. Don't decode
  them again.
- Bound the length before `int()`: it raises a `ValueError` for thousands of digits,
  which would be a 500.
- Then use each value as data: SQL parameters, not text put into a statement.

## Without a reverse proxy

Leave `trusted_proxies` empty and end TLS in the server:

```python
from wirehawk.web import HardenedServerConfig, ListenConfig, TLSConfig

config = HardenedServerConfig(
    listen=[ListenConfig(host="0.0.0.0", port=443, tls=TLSConfig(cert_file="server.pem", key_file="server.key"))],
    public_origin="https://api.example",
    allowed_hosts=["api.example"],
)
```

The profile doesn't send `Strict-Transport-Security`, because browsers remember it for
the whole host. Set it in a [hook](response-hooks) or at the proxy once all of the host
uses HTTPS.

If browsers log in with cookies, also
[refuse requests from other sites](cross-site-requests).
The limits and bans count per process: see [the note on workers](login-protection).
