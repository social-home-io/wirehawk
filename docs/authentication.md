# Authentication and permissions

With an `AuthConfig`, every route needs a login unless it says otherwise. You
supply two functions: `verify` finds out who makes the request, and `authorize`
decides whether they may use a route.

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from dataclasses import dataclass

from wirehawk.web import Application, AsyncRequest, AuthConfig, AuthPolicy, RequestKey, Response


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


@app.get("/health", auth_policy=AuthPolicy.PUBLIC)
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
    AuthPolicy,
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


@app.get("/health", auth_policy=AuthPolicy.PUBLIC)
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
| `challenges` | The `WWW-Authenticate` values of a 401 response, which has to have at least one. Each names a scheme, such as `Bearer` or `Basic realm="files"`. Or a function that [returns them for a request](request-challenges). |
| `identify` | Optional. `identify(request)` says what the request presents before `verify` looks at it, and wirehawk [limits wrong guesses](limiting-guesses) around `verify`. Without it, nothing is counted unless `verify` does it. |
| `fallbacks` | Optional. [Other credentials](alternative-credentials) a request may present instead, each a `CredentialSource` with a `verify` and an `identify` of its own. |

## Routes

Every route decorator, `app.websocket()`, `add_route()`, `add_view()` and
`add_static()` take these options:

| | |
| --- | --- |
| *(nothing)* | Any principal may call the route |
| `permissions=["users:delete"]` | `authorize` must agree. It gets all names as one `frozenset` and decides what they mean, for example whether one is enough. |
| `auth_policy=AuthPolicy.PUBLIC` | Skips login only. Network and signed-link checks still apply. `verify` isn't called, so `request.get(USER)` is `None`. |
| `auth_policy=AuthPolicy.OPTIONAL` | Verifies credentials without requiring them: [the handler decides](optional-login). Not for `add_static()`. |
| `networks=["192.168.0.0/16"]` | Only for clients in one of these [networks](route-networks), in addition to the above. Replaces the networks of the application. |
| `signed=links` | Also needs a valid [signed link](signed-routes), on public routes too. Not for `app.websocket()`. |

- A static directory is guarded as a whole, before looking for the file. Without
  credentials, a missing file gets a 401 as well.
- For a WebSocket the guard answers the handshake.
  [Check the origin](websockets.md) too if you authenticate with cookies.
- A view has the same options for all its methods. Register a method route
  [beside it](views.md) for one that differs, or look at `request.method` in
  `authorize`.
- An `OPTIONS` route is a route like any other.
- `auth_policy` takes an `AuthPolicy`: `REQUIRED` (the default), `OPTIONAL` or `PUBLIC`.
  `Route.public` tells whether it is `PUBLIC`.

A server doesn't start if a route has `permissions` that nobody would check, because
neither the route nor the application has an `AuthConfig`, or the one that is asked has no `authorize`.

(route-groups)=
### Groups of routes with their own login

A route can have an `auth` config of its own, and a `RouteTableDef` gives one to all routes that are registered with it. It
**replaces** the application's: its `verify`, `fallbacks`, `authorize` and `challenges` are the only ones asked, so
two kinds of credentials never mix. An application without `auth` can have such a group, and its other
routes stay public:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.web import Application, AsyncRequest, AuthConfig, AuthPolicy, RequestKey, Response, RouteTableDef

USER = RequestKey("user", str)
DEVICE = RequestKey("device", str)

app = Application(
    auth=AuthConfig(principal=USER, verify=user_of_the_cookie, challenges=['Cookie realm="app"']),
)
display = RouteTableDef(
    auth=AuthConfig(principal=DEVICE, verify=device_of_the_token, challenges=['Bearer realm="display"']),
)
public = RouteTableDef(auth_policy=AuthPolicy.PUBLIC)


@app.get("/settings")  # the cookie; a token doesn't open it
async def settings(request: AsyncRequest) -> Response:
    return Response(text=request[USER])


@display.get("/api/display/v1/state")  # the token; the cookie isn't looked at
async def state(request: AsyncRequest) -> Response:
    return Response(text=request[DEVICE])


@public.get("/health")
async def health(request: AsyncRequest) -> Response:
    return Response()


app.add_routes(display)
app.add_routes(public)
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.web import Application, AuthConfig, AuthPolicy, RequestKey, Response, RouteTableDef, SyncRequest

USER = RequestKey("user", str)
DEVICE = RequestKey("device", str)

app = Application(
    auth=AuthConfig(principal=USER, verify=user_of_the_cookie, challenges=['Cookie realm="app"']),
)
display = RouteTableDef(
    auth=AuthConfig(principal=DEVICE, verify=device_of_the_token, challenges=['Bearer realm="display"']),
)
public = RouteTableDef(auth_policy=AuthPolicy.PUBLIC)


@app.get("/settings")  # the cookie; a token doesn't open it
def settings(request: SyncRequest) -> Response:
    return Response(text=request[USER])


@display.get("/api/display/v1/state")  # the token; the cookie isn't looked at
def state(request: SyncRequest) -> Response:
    return Response(text=request[DEVICE])


@public.get("/health")
def health(request: SyncRequest) -> Response:
    return Response()


app.add_routes(display)
app.add_routes(public)
```

:::
::::

- A `RouteTableDef` takes every route option as a default: `permissions`, `networks`, `plain_http`, `cross_site`, `cors`, `signed`, the
  limits and timeouts. A route's own value replaces it. `None` counts as a value, and stands for the application's or
  the server's setting: `auth=None` asks the application's config. If the application has none, that route is public.
- **Only `permissions` add up:** a route needs those of its group and its own. With `RouteTableDef(permissions={"member"})`,
  a route with `permissions={"admin"}` needs both. Register a route that needs less outside the group.
- `auth_policy` stays `REQUIRED` in a group too. A route that should be open has to say so, or its group.
- A public or optional route can't be in a group with `permissions`: this is an error at its registration. Register it
  outside the group.
- Besides the decorators, a table has `add_route()`, `add_view()` and `add_static()`. For WebSocket routes and files, the
  defaults that make no sense there are left out, such as the limits for bodies. A table with `signed` takes no WebSocket
  routes, since they would be open without a signature. Its `cross_site` changes nothing for WebSockets: browsers open
  them from any site unless [`allowed_origins`](websocket-origins) says otherwise.
- Its options are for the routes registered with it. Routes of another table can only be added to a table without
  options: they would not get them.
- `add_routes()` copies what the table has at that time.
- Put different principals under different keys, as above, or handlers can't tell a device from a user.
- On an [optional route](optional-login), call `identity(request)` of the config that the route has, not of the application's.
- With [`identify`](limiting-guesses), all configs count in the application's `login_protection`. If the same name can
  exist in two of them, make the account a tuple such as `("display", name)`.
- [`protection_report()`](protection-report) has the config of each route, so a test can assert which credentials open
  what:

  ```python
  def test_only_tokens_open_the_display_api():
      for route in app.protection_report():
          if route.path.startswith("/api/display/"):
              assert route.auth is not None and route.auth.principal is DEVICE
  ```

(group-permissions)=
### Checks that need the user

A check that has to know who is signed in, and applies to a group of routes, is a permission of the group. `authorize`
gets the request, the principal and the permissions, so it can look at the path, and it decides before the body is
received. Whatever HTTP exception it raises is the answer, such as a page of your own, JSON or a redirect:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.web import Application, AsyncRequest, AuthConfig, HTTPClientError, RequestKey, Response, RouteTableDef


class Locked(HTTPClientError):
    status = 423


async def authorize(request: AsyncRequest, session: Session, permissions: frozenset[str]) -> bool:
    if "unlocked" in permissions and session.locked:
        raise Locked(text=LOCK_PAGE, headers={"Content-Type": "text/html"})  # in place of the handler's answer
    if "seat" in permissions and not await has_seat(session.user, request.match_info["space"]):
        return False  # 403
    return True


SESSION = RequestKey("session", Session)
app = Application(
    auth=AuthConfig(
        principal=SESSION, verify=session_of_the_cookie, authorize=authorize, challenges=['Cookie realm="app"']
    )
)
spaces = RouteTableDef(permissions={"seat", "unlocked"})
dashboard = RouteTableDef(permissions={"unlocked"})


@spaces.get("/api/spaces/{space}/members")
async def members(request: AsyncRequest) -> Response: ...


@dashboard.get("/dashboard")
async def show_dashboard(request: AsyncRequest) -> Response: ...


@app.get("/unlock")  # not in the group: a locked session has to get here
async def unlock(request: AsyncRequest) -> Response: ...


app.add_routes(spaces)
app.add_routes(dashboard)
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.web import Application, AuthConfig, HTTPClientError, RequestKey, Response, RouteTableDef, SyncRequest


class Locked(HTTPClientError):
    status = 423


def authorize(request: SyncRequest, session: Session, permissions: frozenset[str]) -> bool:
    if "unlocked" in permissions and session.locked:
        raise Locked(text=LOCK_PAGE, headers={"Content-Type": "text/html"})  # in place of the handler's answer
    if "seat" in permissions and not has_seat(session.user, request.match_info["space"]):
        return False  # 403
    return True


SESSION = RequestKey("session", Session)
app = Application(
    auth=AuthConfig(
        principal=SESSION, verify=session_of_the_cookie, authorize=authorize, challenges=['Cookie realm="app"']
    )
)
spaces = RouteTableDef(permissions={"seat", "unlocked"})
dashboard = RouteTableDef(permissions={"unlocked"})


@spaces.get("/api/spaces/{space}/members")
def members(request: SyncRequest) -> Response: ...


@dashboard.get("/dashboard")
def show_dashboard(request: SyncRequest) -> Response: ...


@app.get("/unlock")  # not in the group: a locked session has to get here
def unlock(request: SyncRequest) -> Response: ...


app.add_routes(spaces)
app.add_routes(dashboard)
```

:::
::::

- A route can add permissions of its own, and keeps those of the group. A route outside the group has none of them. So
  write a test that no route was forgotten:

  ```python
  def test_every_space_route_needs_a_seat():
      for route in app.protection_report():
          if route.path.startswith("/api/spaces/"):
              assert {"seat", "unlocked"} <= set(route.permissions), route.path
  ```

- For a redirect to the lock screen, `raise HTTPSeeOther("/unlock")`.
- For a WebSocket, the refusal answers the handshake.

To renew a session cookie, use a [response hook](response-hooks), not a middleware. It runs before the headers are sent,
also those of a stream. It gets a response for refusals and raised errors too, so the session is renewed with the lock
page as well. Let `verify` decide whether it is time for a new cookie, for example after half of the lifetime: it has the
session, and may wait for a database. The hook only sets what `verify` left for it:

```python
def renew_session(request: Request, response: StreamResponse) -> None:
    session = request.get(SESSION)
    if session is None or session.new_cookie is None:  # nobody signed in, or not yet time
        return
    if "session" not in response.cookies:  # a logout or a new login sets its own
        response.set_cookie("session", session.new_cookie, secure=True, httponly=True)


app.on_response_prepare.append(renew_session)
```

- **WebSockets:** the hook doesn't run for a handshake that is accepted, so a client that only holds a WebSocket gets no
  new cookie.
- **Caches:** the cookie also goes out with the files of a group. Don't give those a `Cache-Control` with `public`, or a
  shared cache could store the cookie of one user and send it to others.

(request-challenges)=
## Challenges that depend on the request

`challenges` can be a function instead of fixed values: `challenges(request)` returns
the `WWW-Authenticate` values for the request it is called with. Use it when a value
names the resource that was asked for. With OAuth, a 401 tells the client where the
metadata of the protected resource is (`resource_metadata`,
[RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)): the well-known path, followed by
the path of the resource.

::::{tab-set}
:::{tab-item} Async
:sync: async

```python
from urllib.parse import quote

from wirehawk.web import (
    Application,
    AsyncRequest,
    AuthConfig,
    AuthPolicy,
    Request,
    Response,
    ServerConfig,
    json_response,
)

WELL_KNOWN = "/.well-known/oauth-protected-resource"
#: What a path may hold as it is, and "%": what the client encoded stays encoded.
PATH_SAFE = "/%:@!$&'()*+,;="


async def verify(request: AsyncRequest) -> User | None:
    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    if scheme.lower() != "bearer":
        return None
    return await find_user_by_token(token)  # yours: None if the token is not valid


def sent_path(request: Request) -> str:
    """The path as it was sent, safe inside a URL and a quoted header value."""
    return quote(request.public_url.path, safe=PATH_SAFE)


def challenges(request: Request) -> list[str]:
    metadata = request.public_origin + WELL_KNOWN + sent_path(request)
    return [f'Bearer resource_metadata="{metadata}"']


app = Application(
    config=ServerConfig(public_origin="https://api.example"),
    auth=AuthConfig(principal=USER, verify=verify, challenges=challenges),
)


@app.get(WELL_KNOWN + "/{resource:.+}", auth_policy=AuthPolicy.PUBLIC)
async def resource_metadata(request: AsyncRequest) -> Response:
    resource = request.public_origin + sent_path(request).removeprefix(WELL_KNOWN)
    return json_response({"resource": resource, "authorization_servers": ["https://login.example"]})
```

:::

:::{tab-item} Sync
:sync: sync

```python
from urllib.parse import quote

from wirehawk.web import (
    Application,
    AuthConfig,
    AuthPolicy,
    Request,
    Response,
    ServerConfig,
    SyncRequest,
    json_response,
)

WELL_KNOWN = "/.well-known/oauth-protected-resource"
#: What a path may hold as it is, and "%": what the client encoded stays encoded.
PATH_SAFE = "/%:@!$&'()*+,;="


def verify(request: SyncRequest) -> User | None:
    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    if scheme.lower() != "bearer":
        return None
    return find_user_by_token(token)  # yours: None if the token is not valid


def sent_path(request: Request) -> str:
    """The path as it was sent, safe inside a URL and a quoted header value."""
    return quote(request.public_url.path, safe=PATH_SAFE)


def challenges(request: Request) -> list[str]:
    metadata = request.public_origin + WELL_KNOWN + sent_path(request)
    return [f'Bearer resource_metadata="{metadata}"']


app = Application(
    config=ServerConfig(public_origin="https://api.example"),
    auth=AuthConfig(principal=USER, verify=verify, challenges=challenges),
)


@app.get(WELL_KNOWN + "/{resource:.+}", auth_policy=AuthPolicy.PUBLIC)
def resource_metadata(request: SyncRequest) -> Response:
    resource = request.public_origin + sent_path(request).removeprefix(WELL_KNOWN)
    return json_response({"resource": resource, "authorization_servers": ["https://login.example"]})
```

:::
::::

`GET /files/a%20b` without a token is answered with:

```text
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer resource_metadata="https://api.example/.well-known/oauth-protected-resource/files/a%20b"
```

The metadata at that address names `https://api.example/files/a%20b` as its `resource`,
which is the URL the client asked for.

The function builds a header from what a client sent, so take care with both parts of
the URL:

- **The origin.** Use `request.public_origin` with the [public origin](public-origin)
  configured: `ServerConfig.public_origin` for one known address, or `forwarded_origin`
  behind an edge that accepts only your host names. Without either, the origin is the
  `Host` header of the request, and any client could make your server point at an
  address of its choice. Don't read `Host` or `X-Forwarded-Host` yourself.
- **The path.** Take it as it was sent, from `request.public_url.path`, and escape what
  is left with `quote(..., safe=PATH_SAFE)`. A path as sent may hold a `"`, which would
  end the quoted value and let the client add parameters of its own. `quote()` encodes
  it, and everything else that a URL or the header can't hold as it is. With `%` in
  `safe`, what the client encoded stays as it is: `/files/a%2Fb` is still one segment
  with a slash in it and not `/files/a/b`, which is another resource to the
  [router](server.md). Don't build the URL from `request.path` or `match_info`. They
  are decoded, and encoding them again can't tell the two apart.

  | Path of the request | Path in `resource_metadata` |
  | --- | --- |
  | `/files/a%20b` | `/files/a%20b` |
  | `/files/a%2Fb` | `/files/a%2Fb` |
  | `/files/a"b` | `/files/a%22b` |
  | `/files/<a>` | `/files/%3Ca%3E` |

The function is written like `verify`: `async def` next to an `async def` `verify`, plain
`def` next to a plain one. It gets the same `AsyncRequest` or `SyncRequest` and runs in
the [same place](how-the-guard-runs). An `async def` can wait, for example to look up
the tenant of the resource:

```python
async def challenges(request: AsyncRequest) -> list[str]:
    tenant = await find_tenant(request.host)  # yours
    return [f'Bearer realm="{tenant.realm}"']
```

A function that only reads the request, like the one above, can stay a plain `def` next
to an `async def` `verify` as well. It runs on the event loop then, so it must not wait
or take time. An `async def` next to a plain `def` `verify` is refused when the
`AuthConfig` is made: nothing could await it on a worker thread.

It is called for each 401 of the guard, with or without [`identify`](limiting-guesses):

| | `challenges(request)` |
| --- | --- |
| The request has no credentials (`verify` or `identify` returned `None`) | Called |
| The credentials are wrong (`verify` returned `None`, with [`fallbacks`](alternative-credentials) each one that was asked) | Called once, after the failed attempt is counted and closed |
| A fallback returned the principal, also after `verify` returned `None` | Not called |
| A route with [`AuthPolicy.OPTIONAL`](optional-login), with or without credentials | Not called: the handler answers |
| `verify` or `identify` raised an [HTTP exception](server.md), such as a 401 of its own | Not called: that answer is sent as it is |
| `authorize` returned `False`, a public route, a 404 or a refused network | Not called |

What it returns is checked like fixed values, each time: a collection with at least one
string, each of them a scheme with optional parameters in ASCII, without line breaks or
other control characters. The values are read once, so what is checked is what is sent.
Anything else is a 500 that is logged and reported as a
[security event](security-events.md), never a 401 without the header or with a broken
one. The log names the position of a value that is not valid, not its content, which may
come from the request. The check doesn't parse the parameters, so quoting and encoding as above stay with
you. If the function raises an HTTP exception, that is the answer. Any other exception
is a 500.

(optional-login)=
## Optional login

Some routes serve everybody and show more to a user who is signed in, such as the page
of a camera with its controls. With `AuthPolicy.OPTIONAL` the guard verifies what the
request presents and lets the handler decide:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.web import AsyncRequest, AuthPolicy, CredentialStatus, HTTPUnauthorized, Response, json_response

# auth is the AuthConfig with identify from "Limiting wrong guesses" below.


@app.get("/cameras/{id}", auth_policy=AuthPolicy.OPTIONAL)
async def camera_page(request: AsyncRequest) -> Response:
    camera = await find_camera(request.match_info["id"])  # yours
    identity = auth.identity(request)
    if identity.status is CredentialStatus.ACCEPTED and can_view(identity.principal, camera):  # yours
        return json_response({"name": camera.name, "controls": camera.controls})
    if not camera.listed:
        # Nobody, and nothing here for nobody: an answer of the handler's own.
        raise HTTPUnauthorized(headers={"WWW-Authenticate": 'Bearer realm="api"'})
    return json_response({"name": camera.name})
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.web import AuthPolicy, CredentialStatus, HTTPUnauthorized, Response, SyncRequest, json_response

# auth is the AuthConfig with identify from "Limiting wrong guesses" below.


@app.get("/cameras/{id}", auth_policy=AuthPolicy.OPTIONAL)
def camera_page(request: SyncRequest) -> Response:
    camera = find_camera(request.match_info["id"])  # yours
    identity = auth.identity(request)
    if identity.status is CredentialStatus.ACCEPTED and can_view(identity.principal, camera):  # yours
        return json_response({"name": camera.name, "controls": camera.controls})
    if not camera.listed:
        # Nobody, and nothing here for nobody: an answer of the handler's own.
        raise HTTPUnauthorized(headers={"WWW-Authenticate": 'Bearer realm="api"'})
    return json_response({"name": camera.name})
```

:::
::::

`auth.identity(request)` returns an `Identity` with a `status` and a `principal`. It
is the same call in both forms, and nothing is awaited:

To let users who are signed in call the route more often than others, give it
[`RateLimitTiers`](rate-limit-tiers).

| `status` | | `principal` | Counted |
| --- | --- | --- | --- |
| `CredentialStatus.ABSENT` | No `identify` returned credentials. `verify` wasn't called. | `None` | Nothing |
| `CredentialStatus.REJECTED` | The request presented credentials, and `verify` returned `None` | `None` | One failed login, as on a route that requires it |
| `CredentialStatus.ACCEPTED` | `verify` returned the principal | The principal, also as `request[USER]` | Nothing: the attempt is given back |

- **The handler is the only check for requests without a principal.** Treat `ABSENT` and
  `REJECTED` as nobody, and never as somebody with fewer rights.
- To refuse, the handler raises an [HTTP error](server.md) of its own, such as the
  `HTTPUnauthorized` above with the `WWW-Authenticate` values it wants, a 403 or a
  redirect to the login page. The guard has decided by then: it sends no 401 for such a
  route, so the [`challenges`](request-challenges) of the config are not used and a
  function for them is not called. There is no method that raises the 401 of the config
  from a handler, because that function may be an `async def`, which nothing in a plain
  `def` handler could await. If a route should answer with exactly the 401 of the guard,
  leave it at the default policy.
- A route with `AuthPolicy.OPTIONAL` can't have `permissions`: `authorize` has nobody to
  ask about for a request without a principal, and the route would look checked. That
  is a `ValueError` when the route is made. Check what the principal may do in the
  handler, as above, or register a second route that requires the login.
- It needs `identify`, and so `login_protection`: without it nothing tells a request
  without credentials from one with wrong ones. A server doesn't start otherwise.
- A wrong credential is a guess whatever the handler does next, so it counts as a failed
  login. A client that has no attempt left gets the 429, and a banned one the 403,
  before the handler runs.
- Don't check a second credential in the handler, such as the token of the camera in the
  query. The guard has counted by then: a wrong login in front of a valid token would be
  a failed login and a strike for a request that may come in. Make the token a
  [source of the config](resource-tokens), so that both are decided together.
- Whatever else ends `verify` ends the request as on other routes: its own HTTP error,
  or a 500. Networks and [signed links](signed-routes) are checked before, as always.
- `auth.identity(request)` also works on routes that require the login, where the status
  is always `ACCEPTED`. On a public route, and in a middleware before the guard ran,
  nothing was verified and it raises a `LookupError`.

(limiting-guesses)=
## Limiting wrong guesses

Anyone can send tokens or passwords to a route that needs a login until one fits.
With `identify`, wirehawk counts the wrong ones for you. It opens a
[login attempt](login-protection) around `verify` and reports the outcome, so
`verify` stays what it is: it returns the principal, or `None`.

:::{warning}
Each verification reserves a slot until it finishes. With a network limit of
100 and 20 recent failures, only 80 checks can run at once. Further requests
get 429 even with valid tokens. Allow for peak concurrency across all clients
sharing an address. Behind NAT, one client’s recent failures also reduce
the slots available to other clients on the same network.

Use `LoginCredentials()` for bearer tokens checked on every request. Reserve
`LoginCredentials(account=...)` for password logins. With a five-attempt
account limit, five simultaneous checks can block a sixth, and five failures
from another network can lock out the owner for 15 minutes. Applying that
limit to bearer tokens would also block sessions already signed in.
:::

`identify` only looks at the request. It returns `LoginCredentials` if the request
presents something to verify, and `None` if it presents nothing:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.web import (
    Application,
    AsyncRequest,
    AuthConfig,
    BanList,
    LoginCredentials,
    LoginProtection,
    RateLimiter,
    Request,
    ServerConfig,
)


def bearer_token(request: Request) -> str | None:
    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    return token if scheme.lower() == "bearer" and token else None


def identify(request: Request) -> LoginCredentials | None:
    token = bearer_token(request)
    if token is None:
        return None  # nothing to verify: a 401 that counts nowhere
    return LoginCredentials()  # limit bearer tokens by network only


async def verify(request: AsyncRequest) -> User | None:
    token = bearer_token(request)
    return await find_user_by_token(token) if token else None  # yours: None if the token is not valid


app = Application(
    config=ServerConfig(trusted_proxies=["10.0.0.0/8"]),  # so that clients are told apart behind your proxy
    auth=AuthConfig(
        principal=USER,
        verify=verify,
        authorize=authorize,
        challenges=['Bearer realm="api"'],
        identify=identify,
    ),
    login_protection=LoginProtection(
        networks=RateLimiter(100, 15 * 60),  # failures plus checks in flight per network
        accounts=RateLimiter(5, 15 * 60),  # for password logins only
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
    LoginCredentials,
    LoginProtection,
    RateLimiter,
    Request,
    ServerConfig,
    SyncRequest,
)


def bearer_token(request: Request) -> str | None:
    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    return token if scheme.lower() == "bearer" and token else None


def identify(request: Request) -> LoginCredentials | None:
    token = bearer_token(request)
    if token is None:
        return None  # nothing to verify: a 401 that counts nowhere
    return LoginCredentials()  # limit bearer tokens by network only


def verify(request: SyncRequest) -> User | None:
    token = bearer_token(request)
    return find_user_by_token(token) if token else None  # yours: None if the token is not valid


app = Application(
    config=ServerConfig(trusted_proxies=["10.0.0.0/8"]),  # so that clients are told apart behind your proxy
    auth=AuthConfig(
        principal=USER,
        verify=verify,
        authorize=authorize,
        challenges=['Bearer realm="api"'],
        identify=identify,
    ),
    login_protection=LoginProtection(
        networks=RateLimiter(100, 15 * 60),  # failures plus checks in flight per network
        accounts=RateLimiter(5, 15 * 60),  # for password logins only
        bans=BanList(strikes=300, window=3600),
    ),
)
```

:::
::::

An [application-wide ban](ban-scope) returns 403 before either function runs, even
when credentials are absent. Otherwise, the two functions determine the outcome.

| `identify` | `verify` | Answer | Counted |
| --- | --- | --- | --- |
| `None` | Not called | 401 with the `challenges` | Nothing: a client that has not logged in yet is no guess |
| `LoginCredentials(account=...)` | `None` | 401 with the `challenges` | One failed attempt for the client network and the account, and a network strike if bans are configured |
| `LoginCredentials()` | `None` | 401 with the `challenges` | The same for the network only: such credentials name no account, as an API key |
| Either | A principal | The route goes on with `authorize` | Nothing: the attempt is given back. Failures before it stay. |
| Either | Raises, or returns something else | Its HTTP error, or a 500 | Nothing: the attempt is given back |
| Either | Not called: no attempt is left, or the network is banned | 429 with `Retry-After`, or 403 | Nothing |

- Only `None` from `verify` is a failed login. If `verify` raises `HTTPUnauthorized`
  itself, for example for an expired token, the client gets that response and nothing
  is counted. Return `None` for whatever a guess looks like.
- A failing directory, a cancelled request and a `verify` that returns something that
  is no principal count as neither a failure nor a success.
- `authorize` runs after the attempt is over. A 403 for a missing permission is no
  failed login: the credentials were right.
- Name an account in one spelling, for those that don't exist as well, and keep it
  short. Anyone can use up the attempts of an account, so the account limit locks
  out its owner too until it runs out: see [Protecting a login](login-protection).
- `identify` runs where `verify` runs, on the event loop or a worker thread, before
  anything is reserved. No limit protects it yet, so it should only read the
  request: no database, no hashing. If the account is in the body, as with a login
  form, read that with `await request.post()` in an `async def`, or `request.post()` in a
  `def`, and set a small [`max_body_size`](request-body-limits) on the route.
- Write `identify` like `verify`. An `async def` next to a plain `def` `verify` is refused.
  A plain `def` that only looks at the headers, as above, also fits an `async def` `verify`.
- If `identify` raises, `verify` is skipped and the usual HTTP
  error handling applies. An invalid return value produces a 500.
- `verify` must not open an attempt of its own for the request, with
  `request.login_attempt()` or `attempt()` of the same `LoginProtection`: the failure
  would count twice. That is a `RuntimeError`, and the request fails with a 500.
- An application with `identify` and no `login_protection` is refused when it is created.

(alternative-credentials)=
### Other credentials for the same login

An API may take a bearer token, or a request that the application signed for somebody,
or [the token of one resource](resource-tokens). `fallbacks` lists these as sources of
the principal. Each has a `verify` like that of the config, and an `identify` that says
whether the request presents credentials of its kind:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.web import AsyncRequest, AuthConfig, CredentialSource, LoginCredentials, Request, SignedLinks


def identify_signature(request: Request) -> LoginCredentials | None:
    return LoginCredentials() if "link_signature" in request.query else None


async def verify_signature(request: AsyncRequest) -> User | None:
    """A GET or HEAD that a session of the user signed: /media/a.mp4?session=...&link_expires=...&link_signature=..."""
    session = await find_session(request.query.get("session", ""))  # yours: None if unknown or revoked
    if session is None or not SignedLinks(session.signing_key).is_valid(request):
        return None
    return session.user


auth = AuthConfig(
    principal=USER,
    verify=verify,  # the bearer token, as above
    identify=identify,
    authorize=authorize,
    challenges=['Bearer realm="api"'],
    fallbacks=[CredentialSource(verify=verify_signature, identify=identify_signature)],
)
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.web import AuthConfig, CredentialSource, LoginCredentials, Request, SignedLinks, SyncRequest


def identify_signature(request: Request) -> LoginCredentials | None:
    return LoginCredentials() if "link_signature" in request.query else None


def verify_signature(request: SyncRequest) -> User | None:
    """A GET or HEAD that a session of the user signed: /media/a.mp4?session=...&link_expires=...&link_signature=..."""
    session = find_session(request.query.get("session", ""))  # yours: None if unknown or revoked
    if session is None or not SignedLinks(session.signing_key).is_valid(request):
        return None
    return session.user


auth = AuthConfig(
    principal=USER,
    verify=verify,  # the bearer token, as above
    identify=identify,
    authorize=authorize,
    challenges=['Bearer realm="api"'],
    fallbacks=[CredentialSource(verify=verify_signature, identify=identify_signature)],
)
```

:::
::::

The application makes such a URL with
`SignedLinks(session.signing_key).sign(f"/media/a.mp4?session={session.id}", 60)`.
[`is_valid()`](signed-links.md) accepts only a `GET` or `HEAD` of exactly that path
and query until it expires. Which key belongs to whom, how long it lives and when it is
revoked stays with you, as does the format of any other token.

Every request gets one decision:

1. Each `identify` is asked, the config's first and then the `fallbacks` in their order.
   A source whose `identify` returns `None` takes no part. If all do, the request has no
   credentials: a 401 that counts nowhere, or `ABSENT` on an [optional route](optional-login).
2. One login attempt is opened for the request, whatever the number of sources. It counts
   for the client network once, and for each account that the credentials name.
3. The `verify` functions of the remaining sources run one after the other, in that
   order. The first principal is the principal of the request, and the later sources
   aren't asked. A source that returns `None` hands over to the next.

| What the sources do | Answer | Counted |
| --- | --- | --- |
| One returns a principal | The route goes on with `authorize` | Nothing: the attempt is given back, also if a source before it returned `None` |
| All that were asked return `None` | 401 with the `challenges`, or `REJECTED` | One failed attempt for the network and each account, and one strike |
| One raises, returns something else, or the request is cancelled | Its HTTP error or a 500. No later source is asked. | Nothing, also if a source before it returned `None` |
| None is asked: no attempt is left, or the network is banned | 429 with `Retry-After`, or 403 | Nothing |

- The order is the precedence. Put the credentials you would rather see first: a valid
  bearer token wins over a valid signature in the same request.
- A wrong credential in front of a right one is not counted, since the request logged in.
  Somebody with one valid credential can therefore try others in front of it without
  being counted. To refuse such requests, let `verify` raise an `HTTPBadRequest` if it
  finds the credentials of an earlier source in the request.
- All `verify` functions are `async def`, or all plain `def`. All sources have an
  `identify`, or none has. Without `identify` every `verify` is called in order until one
  returns a principal, and nothing is counted. Other mixes are refused when the config is
  made.
- A source can't waive what a route asks for. `signed=links` on a route
  [stays a condition of its own](signed-routes), next to the login by any source, and
  so do `networks` and `permissions`.
- The [events](security-events.md) of a request are the same as with one source. They
  don't tell which source accepted: put that into the principal if you need it.

(resource-tokens)=
### The token of one resource

A camera has a token of its own, which a dashboard on a wall or a notification on a phone
puts into the URL of the snapshot: `/cameras/7/snapshot?token=...`. A browser that is
signed in asks for the same URL with its bearer token, and one whose login ran out still
sends the old one next to the token. Make the token a fallback that is scoped to its
route and returns a principal of its own kind:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
import hmac
from dataclasses import dataclass

from wirehawk.web import (
    AsyncRequest,
    AuthConfig,
    CredentialSource,
    HTTPForbidden,
    LoginCredentials,
    Request,
    RequestKey,
)


@dataclass(frozen=True)
class CameraGuest:
    """Whoever holds the token of one camera. No user: it has no name and no permissions."""

    camera_id: str


VIEWER: RequestKey[User | CameraGuest] = RequestKey("viewer")


def camera_token(request: Request) -> str | None:
    """The token, on the one route it is for. Anywhere else the request presents none."""
    route = request.match_info.route
    if route is None or route.name != "snapshot":
        return None
    return request.query.get("token")


def identify_camera(request: Request) -> LoginCredentials | None:
    return None if camera_token(request) is None else LoginCredentials()


async def verify_camera(request: AsyncRequest) -> CameraGuest | None:
    token = camera_token(request)
    camera = await find_camera(request.match_info["id"])  # yours: None if there is none
    if token is None or camera is None or not hmac.compare_digest(token, camera.access_token):
        return None
    return CameraGuest(camera.id)


async def authorize(request: AsyncRequest, viewer: User | CameraGuest, permissions: frozenset[str]) -> bool:
    return isinstance(viewer, User) and permissions <= viewer.permissions


auth = AuthConfig(
    principal=VIEWER,
    verify=verify,  # the bearer token, as above
    identify=identify,
    authorize=authorize,
    challenges=['Bearer realm="api"'],
    fallbacks=[CredentialSource(verify=verify_camera, identify=identify_camera)],
)


@app.get("/cameras/{id}/snapshot", name="snapshot")
async def snapshot(request: AsyncRequest) -> Response:
    camera = await find_camera(request.match_info["id"])
    viewer = request[VIEWER]
    if isinstance(viewer, User) and not can_view(viewer, camera):  # yours
        raise HTTPForbidden()
    return Response(body=await camera.snapshot(), content_type="image/jpeg")


@app.get("/me")
async def me(request: AsyncRequest) -> Response:
    return Response(text=request[VIEWER].name)  # always a User here: see below
```

:::

:::{tab-item} Sync
:sync: sync

```python
import hmac
from dataclasses import dataclass

from wirehawk.web import AuthConfig, CredentialSource, HTTPForbidden, LoginCredentials, Request, RequestKey, SyncRequest


@dataclass(frozen=True)
class CameraGuest:
    """Whoever holds the token of one camera. No user: it has no name and no permissions."""

    camera_id: str


VIEWER: RequestKey[User | CameraGuest] = RequestKey("viewer")


def camera_token(request: Request) -> str | None:
    """The token, on the one route it is for. Anywhere else the request presents none."""
    route = request.match_info.route
    if route is None or route.name != "snapshot":
        return None
    return request.query.get("token")


def identify_camera(request: Request) -> LoginCredentials | None:
    return None if camera_token(request) is None else LoginCredentials()


def verify_camera(request: SyncRequest) -> CameraGuest | None:
    token = camera_token(request)
    camera = find_camera(request.match_info["id"])  # yours: None if there is none
    if token is None or camera is None or not hmac.compare_digest(token, camera.access_token):
        return None
    return CameraGuest(camera.id)


def authorize(request: SyncRequest, viewer: User | CameraGuest, permissions: frozenset[str]) -> bool:
    return isinstance(viewer, User) and permissions <= viewer.permissions


auth = AuthConfig(
    principal=VIEWER,
    verify=verify,  # the bearer token, as above
    identify=identify,
    authorize=authorize,
    challenges=['Bearer realm="api"'],
    fallbacks=[CredentialSource(verify=verify_camera, identify=identify_camera)],
)


@app.get("/cameras/{id}/snapshot", name="snapshot")
def snapshot(request: SyncRequest) -> Response:
    camera = find_camera(request.match_info["id"])
    viewer = request[VIEWER]
    if isinstance(viewer, User) and not can_view(viewer, camera):  # yours
        raise HTTPForbidden()
    return Response(body=camera.snapshot(), content_type="image/jpeg")


@app.get("/me")
def me(request: SyncRequest) -> Response:
    return Response(text=request[VIEWER].name)  # always a User here: see below
```

:::
::::

| Request | Answer | Counted |
| --- | --- | --- |
| `/cameras/7/snapshot?token=<of camera 7>` | The snapshot, for `CameraGuest("7")` | Nothing |
| The same with a rejected bearer token | The snapshot, for `CameraGuest("7")` | Nothing: the request logged in, so the old login is no failed attempt and no strike |
| The same with a valid bearer token | The snapshot, for the `User`: the login comes first | Nothing |
| `/cameras/7/snapshot?token=<wrong, or of camera 8>` | 401 | One failed attempt, also with a rejected bearer token next to it |
| `/me?token=<of camera 7>` | 401: the request has no credentials there | Nothing |
| `/me?token=<of camera 7>` with a rejected bearer token | 401 | One failed attempt, for the bearer token |

- **The decision comes before the counting.** The guard asks the bearer token and then
  the token of the camera inside one login attempt, and reports one outcome. Checking the
  token in the handler instead, behind an [optional login](optional-login), could not do
  that: the rejected bearer token would be counted before the handler runs.
- **The scope is in the source, not in the handler.** `camera_token()` finds a token only
  on the route named `snapshot`, and both `identify_camera` and `verify_camera` use it.
  On every other route the source takes no part, so a camera token never becomes a
  principal there, whatever the handler does. `verify_camera` compares with the token of
  the camera in the path, so the token of one camera doesn't open another.
- **The principal says what it is.** A `CameraGuest` is no `User` with fewer rights.
  `authorize` refuses it, so a route with `permissions` stays closed if the scope is ever
  widened by mistake, and the type checker makes every handler that reads
  `request[VIEWER]` tell the two apart. If several routes take the token, list their names in
  `camera_token()`.
- `signed=links`, `networks` and `permissions` of the route apply to a guest as to a user.
- The token is a secret in a URL: it ends up in logs and histories. Keep it to what it
  opens, let the owner of the camera replace it, and prefer a [signed link](signed-links.md)
  that expires where the client can ask for a new one.

Routes with `AuthPolicy.PUBLIC` are not verified, so nothing is counted for them either. A
login form that issues the tokens is such a route. It opens
[its own attempt](login-protection) with `request.login_attempt(account)` and reports
the outcome, and shares the limits and bans with the tokens. Without `identify`,
`verify` may do the same.

The counters live in the memory of one process: with several
[worker processes](server.md) each counts for itself, and a restart forgets them.
Each attempt is [reported](security-events.md) as `login_failed` or
`login_succeeded`, next to what `verify` reports.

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
  all three, network, login and permission. `networks=LAN, auth_policy=AuthPolicy.PUBLIC` needs the
  network only.
- A route with [`signed=links`](signed-routes) needs a valid link as well. The
  network is checked before it: a link doesn't work from another network.
- [`request.client_ip`](behind-a-reverse-proxy) decides. Without `trusted_proxies`
  that is the peer of the connection, and `X-Forwarded-For` is ignored.
- List IPv4 and IPv6 networks separately. `0.0.0.0/0` covers only IPv4.
  An IPv4 client of a `"::"` listener
  (`::ffff:192.0.2.1`) counts as IPv4. Devices in a LAN often use global IPv6
  addresses: add the prefix of your network for them, and `fe80::/10` for link-local ones. That one fits the direct
  neighbours on every interface, so leave it out on a machine that is also connected to a network of others.
- To let other networks in, but only over HTTPS, use [`plain_http`](plain-http) instead.
- Nothing is included by itself. For the machine the server runs on, add
  `127.0.0.0/8` and `::1`.
- `None`, the default, is what the [application](application-networks) allows: any
  client, unless it has `networks`. An empty list is a `ValueError`, and so is
  a network with host bits such as `192.168.1.1/24`.
- The check comes [before the middlewares](policy-order), like that of the application's bans.
- A refusal is a [security event](security-events.md).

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

If a request passes the check with a forwarding header, but its peer is not in
`trusted_proxies`, a warning on the `wirehawk.web` logger names that peer, at most once a
minute. Add it to `trusted_proxies` if it is your proxy. Otherwise a client sent the header
itself. With [`strict_forwarded`](strict-forwarded) such requests get a 400 instead.
A proxy that sends no such header can't be noticed.
:::

An address says where a request comes from, not who sends it. Any device or
compromised host in the network passes, and so does a web page that a browser there
opens. Keep the login for anything that matters.

(application-networks)=
### For the whole application

`Application(networks=...)` applies to every route that has no `networks` of its own, so
that a forgotten option doesn't open a route. That includes public routes, views, static
directories and WebSockets. The networks of a route replace those of the application, they
are not combined. To open a route to every address, say so:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.web import Application, AsyncRequest, Response

app = Application(networks=["192.168.0.0/16", "fd00::/8"])


@app.get("/status")
async def status(request: AsyncRequest) -> Response:  # from the LAN only
    return Response(text="ok")


@app.post("/webhook", networks=["0.0.0.0/0", "::/0"])
async def webhook(request: AsyncRequest) -> Response:  # from everywhere
    return Response(status=204)
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.web import Application, Response, SyncRequest

app = Application(networks=["192.168.0.0/16", "fd00::/8"])


@app.get("/status")
def status(request: SyncRequest) -> Response:  # from the LAN only
    return Response(text="ok")


@app.post("/webhook", networks=["0.0.0.0/0", "::/0"])
def webhook(request: SyncRequest) -> Response:  # from everywhere
    return Response(status=204)
```

:::
::::

A client outside these networks gets a 403 for every path whose route has no `networks` of its own,
also where a client inside gets a 404 or 405: it doesn't learn which paths exist, and none of your
middlewares runs for it. Only CORS preflights are answered before: with a [`CORSConfig`](cors.md), their answer
still tells everybody whether a path and method exist.

(network-list)=
### Networks that change at runtime

Pass a `NetworkList` instead of a list, to one route, several, or the application. All
of them use its current networks, and `replace()` changes these while the server runs:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.web import Application, AsyncRequest, HTTPBadRequest, NetworkList, Response

lan = NetworkList(["127.0.0.0/8", "::1"])
app = Application(networks=lan)


@app.put("/settings/networks")
async def change(request: AsyncRequest) -> Response:
    try:
        lan.replace((await request.text()).split())
    except ValueError as exc:
        raise HTTPBadRequest(text=str(exc)) from exc
    return Response(status=204)
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.web import Application, HTTPBadRequest, NetworkList, Response, SyncRequest

lan = NetworkList(["127.0.0.0/8", "::1"])
app = Application(networks=lan)


@app.put("/settings/networks")
def change(request: SyncRequest) -> Response:
    try:
        lan.replace(request.text().split())
    except ValueError as exc:
        raise HTTPBadRequest(text=str(exc)) from exc
    return Response(status=204)
```

:::
::::

- **An empty `NetworkList` lets nobody pass**, not even the machine itself. An
  administrator can lock themselves out: check for that before you call `replace()`.
- `replace()` takes the complete new networks. A request sees either the old or the new
  ones. If one of them is invalid, it raises an error and the old ones stay.
- It doesn't block, and any thread may call it. `lan.networks` is a tuple of the
  current networks.
- The next check uses the new networks. Handlers that already run go on, and so do open
  WebSockets and streams. To end them, keep them in an [`ActiveRequests`](ending-sessions).
- With several [worker processes](server.md), each one has its own copy. Tell all of them
  about a change.

(interface-networks)=
### The network that the server is in

Devices at home often use global IPv6 addresses. Their prefix comes from the provider and can change at any time, so a
fixed list misses them. `InterfaceNetworks` is a `NetworkList` that takes the networks from the network interfaces of
the machine, and follows their changes:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.web import Application, AsyncRequest, InterfaceNetworks, PlainHTTP, Response

# The home network, this machine itself, and a VPN.
HOME = InterfaceNetworks(["127.0.0.0/8", "::1", "10.8.0.0/24"])
app = Application(plain_http=PlainHTTP.REDIRECT)


@app.post("/api/webhook/{id}", plain_http=HOME)
async def webhook(request: AsyncRequest) -> Response:
    return Response(text="from home also over HTTP")
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.web import Application, InterfaceNetworks, PlainHTTP, Response, SyncRequest

# The home network, this machine itself, and a VPN.
HOME = InterfaceNetworks(["127.0.0.0/8", "::1", "10.8.0.0/24"])
app = Application(plain_http=PlainHTTP.REDIRECT)


@app.post("/api/webhook/{id}", plain_http=HOME)
def webhook(request: SyncRequest) -> Response:
    return Response(text="from home also over HTTP")
```

:::
::::

It goes wherever a `NetworkList` goes: `networks`, [`plain_http`](plain-http) and the
[tiers of a rate limit](rate-limit-tiers).

:::{warning}
It is for a server in a network whose devices you trust, such as at home. **In a data centre, in a cloud or directly on a provider's line the
neighbours can be strangers**, also with private addresses: name the networks or the interface yourself there. And **list every proxy and tunnel in
[`trusted_proxies`](behind-a-reverse-proxy)**: the clients of one that is missing all have its address, which is at home.
:::

By itself it takes a network only if all of this holds:

| Condition | Leaves out |
| --- | --- |
| The interface has a default route | Container networks of this machine such as `docker0`, a second interface for other devices |
| It is Ethernet or Wi-Fi, or a bridge, bond, team, VLAN, macvlan or ipvlan on it | VPNs, tunnels, dial-up connections, the inside of most containers |
| The network is directly on the interface, not behind a router, and the machine has an address in it | Other VLANs and guest networks |
| IPv4: it is private (`10.0.0.0/8`, `172.16.0.0/12` or `192.168.0.0/16`) | A public address in a data centre, the shared addresses of providers (`100.64.0.0/10`) |
| IPv6: it is private (`fc00::/7`), or it is global and the interface has a private IPv4 network and no public IPv4 address | A public network in a data centre |
| It is larger than two addresses, but no larger than a /8 (IPv4) or a /48 (IPv6) | Point-to-point links |

Loopback and link-local addresses never count. Add those that you want yourself, but not `fe80::/10`: it fits the
neighbours on every interface, also on the side of the internet.

| Option | |
| --- | --- |
| `networks` | Networks that always count, whatever the interfaces have. `replace()` changes these |
| `interfaces` | The names of the interfaces to look at, such as `["eth0"]`. The first two conditions don't apply to them. The default, `None`: by the conditions above |
| `public` | `True`: public IPv4 networks count as well, and global IPv6 networks without a private IPv4 one. Only with `interfaces`. The default is `False` |

`HOME.networks` has all networks that count now, `HOME.fixed` those you gave it, and `HOME.found` those of the interfaces,
each with the name of its interface.

- **Check what it found.** If there is nothing, it logs a warning with the reason for each interface. That is so in a
  container with a network of its own: it can't see the network at home. Use the host's network, or
  name the networks yourself. In a container that is bridged into your network (LXC), pass
  `interfaces=["eth0"]`.
- **Nothing found is no error**, as a machine can start before its network does. With `networks=HOME`, only the networks you
  gave it may call the route until then.
- **On a router, or a machine directly on the provider's line**, the default route is on the side of the internet. If its
  address there is private, as behind a modem or with some providers, that network counts, and no warning says so. Name
  the interface of your home: `interfaces=["br-lan"]`.
- **Changes** count within a second, and a line in the log tells them. The server asks the kernel for them when a request needs the
  list, which takes about a microsecond, and reads them again if there are any: well below a
  millisecond at home, but about 100 ms with a routing table of 30,000 routes. `HOME.refresh()` reads them at once.
- **If reading fails**, the server logs an error and keeps the last networks. Under systemd, `RestrictAddressFamilies=` must have
  `AF_NETLINK`.
- Each worker process looks for itself. `replace()` changes the list of its own process only.
- **Only on Linux.** On other systems it logs a warning and has only the networks you gave it.
- **In tests, use a `NetworkList`:** with `InterfaceNetworks` the
  [protection report](protection-report) has the networks of the machine that runs the test.

(ending-sessions)=
## Ending what a session still has open

A logout refuses the next request. What is already under way goes on: a WebSocket, an
event stream, a camera picture, a long download. `ActiveRequests` knows the running
requests of each session and ends them:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.web import (
    ActiveRequests,
    Application,
    AsyncRequest,
    AuthConfig,
    RequestKey,
    Response,
)

USER = RequestKey("user", str)
sessions: dict[str, str] = {}  # yours: the user of each session id
active = ActiveRequests()


async def verify(request: AsyncRequest) -> str | None:
    session = request.cookies.get("session")
    if session is None:
        return None
    active.add(request, session)  # before the lookup
    return sessions.get(session)


app = Application(auth=AuthConfig(principal=USER, verify=verify, challenges=["Session"]))


@app.post("/logout")
async def logout(request: AsyncRequest) -> Response:
    session = request.cookies["session"]
    sessions.pop(session, None)
    active.close(session, keep=request, reason="logged out")
    return Response(status=204)
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.web import (
    ActiveRequests,
    Application,
    AuthConfig,
    RequestKey,
    Response,
    SyncRequest,
)

USER = RequestKey("user", str)
sessions: dict[str, str] = {}  # yours: the user of each session id
active = ActiveRequests()


def verify(request: SyncRequest) -> str | None:
    session = request.cookies.get("session")
    if session is None:
        return None
    active.add(request, session)  # before the lookup
    return sessions.get(session)


app = Application(auth=AuthConfig(principal=USER, verify=verify, challenges=["Session"]))


@app.post("/logout")
def logout(request: SyncRequest) -> Response:
    session = request.cookies["session"]
    sessions.pop(session, None)
    active.close(session, keep=request, reason="logged out")
    return Response(status=204)
```

:::
::::

`add(request, *keys)` notes what a running request belongs to: a session id, a user, a
token, any hashable value. Wirehawk forgets the request when it is over. `close(*keys)` ends
all that run under these keys and returns how many it ended. It doesn't wait for them.
`count(key)` tells how many are running. Nothing is kept for an application that doesn't use
it, and the [hardened profile](security-profile.md) can't turn it on for you: only your
application knows its sessions.

- **Add before you look the session up.** If the logout comes between the two, `close()`
  finds the request. The other way round, a request that was let in just before the logout
  would stay.
- **`keep=request`** spares the logout request itself, which would otherwise lose its own
  answer.
- **To log a user out everywhere,** remove all of the user's sessions and pass all of their ids to `close()`.
- **A WebSocket** is closed with `code` (default 1008, policy violation) and `reason`. The
  handler's next `receive()` returns the CLOSE message. It gets nothing more that the client sent, not even
  what had arrived before. For a login by message, call `add()` when you check the message.
- **Every other request** loses its connection, or on HTTP/2 and HTTP/3 only its stream, so
  the client's other requests go on. That includes a `FileResponse`, and a
  [`ProxyResponse`](proxying.md), which also ends its request or WebSocket to the upstream.
- **The handler** sees [a client that went away](client-disconnects): `request.disconnected`
  is `True`, reads and writes raise `ConnectionClosedError`, and `ClientDisconnect.CANCEL` cancels
  an `async def` handler. Otherwise a handler that is only computing something runs to
  its end, and its answer is discarded.
- **What was handed over is sent.** A `Response` whose body is in memory is no longer
  running once the handler has returned it.
- **One process.** Each [worker process](server.md) knows its own requests only. With
  several of them, tell all about a logout, for example through your database or message
  broker, and call `close()` in each.

The methods are the same in both forms. They never block, and any thread may call them.

## Answers

| Answer | |
| --- | --- |
| 404, 405 | No route for the path, or for this method. Nothing is verified. A client outside the `networks` of the application gets a 403 instead. |
| 403 | The client is in none of the `networks` of the route or, if it has none, of the application. Or the route needs a [signed link](signed-routes) and the request has no valid one. The network is checked first, then the link. Nothing is verified, so the client isn't asked to log in. |
| 401 with `WWW-Authenticate` | `verify` returned `None`, as did every [fallback](alternative-credentials) that was asked: the client should authenticate. On an [optional route](optional-login) the handler runs instead. |
| 403 | `authorize` returned `False`: other credentials might help, the same ones don't. |
| 500 | One of the functions failed, or returned something else, such as `True` instead of a principal or a [challenge](request-challenges) that is no valid header value. The handler doesn't run. |

The guard goes by the route that was found, never by the text of the path, so another
spelling of a path doesn't get around it.

For a different answer, raise an [HTTP exception](server.md) in either function: a
redirect to a login page, or a 401 with details such as
`HTTPUnauthorized(headers={"WWW-Authenticate": 'Bearer error="invalid_token"'})`.
With `identify`, only `None` from `verify` counts as a failed login: see
[how guesses are limited](limiting-guesses) before you raise an error there.

[CORS preflights](cors.md) are answered before the guard, since browsers send them
without credentials. With `CORSConfig`, scripts can read the status of a 401 or
403, too. List `Authorization` in its `allowed_headers` if you use that header.

(how-the-guard-runs)=
## Order and execution

The [`networks`](route-networks) are checked before the middlewares. The rest of the guard,
the signed link and the login, runs after all of them, right before the handler:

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

They get an `AsyncRequest` or a `SyncRequest` accordingly. `identify` and a
[`challenges` function](request-challenges) are written like them and run in the same
place, and so does a plain `def` one next to `async def` functions. To check a signature
over the body, use `request.read()`. The handler can then read the body again.

Compare secrets with `hmac.compare_digest()`, and
[limit failed attempts](rate-limits). For cookies, see also
[requests from other sites](cross-site-requests).

To record who was let in or refused, use [security events](security-events.md).
