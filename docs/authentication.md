# Authentication and permissions

With an `AuthConfig`, every route needs a login unless it says otherwise. You
supply two functions: `verify` finds out who makes the request, and `authorize`
decides whether they may use a route.

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from dataclasses import dataclass

from wirehawk.web import Application, AsyncRequest, AuthConfig, RequestKey, Response


@dataclass(frozen=True)
class User:
    name: str
    permissions: frozenset[str]


USER = RequestKey("user", User)


async def verify(request: AsyncRequest) -> User | None:
    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    if scheme.lower() != "bearer":
        return None
    return await find_user_by_token(token)  # yours: None if the token is not valid


async def authorize(request: AsyncRequest, user: User, permissions: frozenset[str]) -> bool:
    return permissions <= user.permissions


app = Application(
    auth=AuthConfig(principal=USER, verify=verify, authorize=authorize, challenges=['Bearer realm="api"'])
)


@app.get("/health", public=True)
async def health(request: AsyncRequest) -> Response:
    return Response(text="ok")


@app.get("/me")
async def me(request: AsyncRequest) -> Response:
    return Response(text=request[USER].name)


@app.delete("/users/{id}", permissions=["users:delete"])
async def delete_user(request: AsyncRequest) -> Response: ...
```

:::

:::{tab-item} Sync
:sync: sync

```python
from dataclasses import dataclass

from wirehawk.web import (
    Application,
    AuthConfig,
    ExecutionConfig,
    ExecutionMode,
    RequestKey,
    Response,
    ServerConfig,
    SyncRequest,
)


@dataclass(frozen=True)
class User:
    name: str
    permissions: frozenset[str]


USER = RequestKey("user", User)


def verify(request: SyncRequest) -> User | None:
    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    if scheme.lower() != "bearer":
        return None
    return find_user_by_token(token)  # yours: None if the token is not valid


def authorize(request: SyncRequest, user: User, permissions: frozenset[str]) -> bool:
    return permissions <= user.permissions


app = Application(
    config=ServerConfig(execution=ExecutionConfig(mode=ExecutionMode.THREADED)),
    auth=AuthConfig(principal=USER, verify=verify, authorize=authorize, challenges=['Bearer realm="api"']),
)


@app.get("/health", public=True)
def health(request: SyncRequest) -> Response:
    return Response(text="ok")


@app.get("/me")
def me(request: SyncRequest) -> Response:
    return Response(text=request[USER].name)


@app.delete("/users/{id}", permissions=["users:delete"])
def delete_user(request: SyncRequest) -> Response: ...
```

:::
::::

Wirehawk brings no user database, sessions, token formats or roles. It calls your
functions at the right moment and makes sure that no route is forgotten. Without
an `AuthConfig`, no route needs a login. To share a single resource without one, see
[Signed links](signed-links.md).

| Option | |
| --- | --- |
| `principal` | The [`RequestKey`](requests.md) under which handlers find what `verify` returned: `request[USER]` |
| `verify` | `verify(request)` returns the principal, or `None` without valid credentials |
| `authorize` | `authorize(request, principal, permissions)` returns `True` or `False`. Needed once a route has `permissions`, and only called for those. |
| `challenges` | The `WWW-Authenticate` values of a 401 response, which has to have at least one. Each names a scheme, such as `Bearer` or `Basic realm="files"`. |

## Routes

Every route decorator, `app.websocket()`, `add_route()`, `add_view()` and
`add_static()` take these options:

| | |
| --- | --- |
| *(nothing)* | Any principal may call the route |
| `permissions=["users:delete"]` | `authorize` must agree. It gets all names as one `frozenset` and decides what they mean, for example whether one is enough. |
| `public=True` | Skips login only. Network and signed-link checks still apply. `verify` isn't called, so `request.get(USER)` is `None`. |
| `networks=["192.168.0.0/16"]` | Only for clients in one of these [networks](route-networks), in addition to the above |
| `signed=links` | Also needs a valid [signed link](signed-routes), on public routes too. Not for `app.websocket()`. |

- A static directory is guarded as a whole, before looking for the file. Without
  credentials, a missing file gets a 401 as well.
- For a WebSocket the guard answers the handshake.
  [Check the origin](websockets.md) too if you authenticate with cookies.
- A view has the same options for all its methods. Register a method route
  [beside it](views.md) for one that differs, or look at `request.method` in
  `authorize`.
- An `OPTIONS` route is a route like any other.

A server doesn't start if a route has `permissions` that nobody would check, because
the application has no `AuthConfig` or it has no `authorize`.

(route-networks)=
## Only from some networks

With `networks`, a route can only be called from the networks and addresses you
list, for example those of your LAN. It is a condition of its own: it works
without an `AuthConfig`, and with one the client needs the login and the
`permissions` as well.

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.web import Application, AsyncRequest, Response, ServerConfig

LAN = ["192.168.0.0/16", "fd00::/8"]

app = Application(config=ServerConfig(trusted_proxies=["10.0.0.2"]))


@app.post("/setup", networks=LAN)
async def setup(request: AsyncRequest) -> Response:
    return Response(text=f"hello {request.client_ip}")
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.web import Application, Response, ServerConfig, SyncRequest

LAN = ["192.168.0.0/16", "fd00::/8"]

app = Application(config=ServerConfig(trusted_proxies=["10.0.0.2"]))


@app.post("/setup", networks=LAN)
def setup(request: SyncRequest) -> Response:
    return Response(text=f"hello {request.client_ip}")
```

:::
::::

- Combine it with the other options: `networks=LAN, permissions=["admin"]` needs
  all three, network, login and permission. `networks=LAN, public=True` needs the
  network only.
- A route with [`signed=links`](signed-routes) needs a valid link as well. The
  network is checked before it: a link doesn't work from another network.
- [`request.client_ip`](behind-a-reverse-proxy) decides. Without `trusted_proxies`
  that is the peer of the connection, and `X-Forwarded-For` is ignored.
- List IPv4 and IPv6 networks separately. `0.0.0.0/0` covers only IPv4.
  An IPv4 client of a `"::"` listener
  (`::ffff:192.0.2.1`) counts as IPv4. Devices in a LAN often use global IPv6
  addresses: add the prefix of your network for them, and `fe80::/10` for link-local ones.
- Nothing is included by itself. For the machine the server runs on, add
  `127.0.0.0/8` and `::1`.
- `None`, the default, is any client. An empty list is a `ValueError`, and so is
  a network with host bits such as `192.168.1.1/24`.

:::{warning}
Behind a reverse proxy, the check is only as good as the
[proxy setup](behind-a-reverse-proxy):

- **List every proxy in `trusted_proxies`.** The clients of one that is missing
  all have the proxy's address. If that is in `networks`, as with a proxy on the same
  machine or LAN, **the whole internet passes**.
- **Every listed proxy must set or extend `X-Forwarded-For`.** Without a usable
  entry the proxy itself counts as the client.
- **Name the proxies exactly.** Every host in `trusted_proxies` can claim to be any
  client. If clients can be in these networks, set `proxy_hops`, and don't let them
  reach the server directly.
- NAT hides clients as well. A container network or load balancer that replaces the
  source address without the header makes all of them look local.

Leaving the proxy's own address out of `networks` protects against the first two mistakes.
:::

An address says where a request comes from, not who sends it. Any device or
compromised host in the network passes, and so does a web page that a browser there
opens. Keep the login for anything that matters.

## Answers

| Answer | |
| --- | --- |
| 404, 405 | No route for the path, or for this method. Nothing is verified. |
| 403 | The client is in none of the route's `networks`, or the route needs a [signed link](signed-routes) and the request has no valid one. The network is checked first, then the link. Nothing is verified, so the client isn't asked to log in. |
| 401 with `WWW-Authenticate` | `verify` returned `None`: the client should authenticate |
| 403 | `authorize` returned `False`: other credentials might help, the same ones don't. |
| 500 | One of the functions failed, or returned something else, such as `True` instead of a principal. The handler doesn't run. |

The guard goes by the route that was found, never by the text of the path, so another
spelling of a path doesn't get around it.

For a different answer, raise an [HTTP exception](server.md) in either function: a
redirect to a login page, or a 401 with details such as
`HTTPUnauthorized(headers={"WWW-Authenticate": 'Bearer error="invalid_token"'})`.

[CORS preflights](cors.md) are answered before the guard, since browsers send them
without credentials. With `CORSConfig`, scripts can read the status of a 401 or
403, too. List `Authorization` in its `allowed_headers` if you use that header.

## Order and execution

The guard runs after all middlewares, right before the handler:

- Middlewares see requests that are not verified yet. They can load a session for
  `verify`, [refuse banned clients](bans), and replace the 401 page: it reaches
  them as an exception. After `await handler(request)`, `request.get(USER)`
  is the principal.
- The guard doesn't protect what a middleware answers itself. One that caches responses
  must not hand those of protected routes to others.

`verify` and `authorize` are both `async def` or both plain `def`:

| | `async def` functions | `def` functions |
| --- | --- | --- |
| `AUTO` mode | On the event loop, for all handlers | On a worker thread, for all handlers |
| `THREADED` mode | Refused when the server starts | On the thread of the handler |

They get an `AsyncRequest` or a `SyncRequest` accordingly. To check a signature
over the body, use `request.read()`. The handler can then read the body again.

Compare secrets with `hmac.compare_digest()`, and
[limit failed attempts](rate-limits). For cookies, see also
[CORS is not CSRF protection](cors-and-csrf).

To record who was let in or refused, use [security events](security-events.md).
