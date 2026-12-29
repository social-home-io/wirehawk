# Cross-origin requests (CORS)

Browsers don't let a script read responses from another origin (scheme, host and
port) unless the server allows it. `CORSConfig` lists the origins that may:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.web import Application, AsyncRequest, CORSConfig, Response, json_response

app = Application(
    cors=CORSConfig(
        allowed_origins=["https://app.example"],
        allowed_headers=["Content-Type", "Authorization"],
        max_age=600,
    )
)


@app.get("/items/{id}")
async def read_item(request: AsyncRequest) -> Response:
    return json_response({"id": request.match_info["id"]})


@app.put("/items/{id}")
async def write_item(request: AsyncRequest) -> Response:
    return json_response(await request.json())
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.web import (
    Application,
    CORSConfig,
    ExecutionConfig,
    ExecutionMode,
    Response,
    ServerConfig,
    SyncRequest,
    json_response,
)

app = Application(
    config=ServerConfig(execution=ExecutionConfig(mode=ExecutionMode.THREADED)),
    cors=CORSConfig(
        allowed_origins=["https://app.example"],
        allowed_headers=["Content-Type", "Authorization"],
        max_age=600,
    ),
)


@app.get("/items/{id}")
def read_item(request: SyncRequest) -> Response:
    return json_response({"id": request.match_info["id"]})


@app.put("/items/{id}")
def write_item(request: SyncRequest) -> Response:
    return json_response(request.json())
```

:::
::::

It is part of the server, not a middleware, and works the same in both
execution modes and for `async def` and `def` handlers. Without a `CORSConfig`
the server adds no CORS headers and treats every `OPTIONS` request as usual.

| Option | |
| --- | --- |
| `allowed_origins` | Required. Exact origins such as `https://app.example`, without a path. They are normalized: lower case, IDNA, no default port. `["*"]` allows any site, `[]` none. |
| `allowed_methods` | Methods a preflight may ask for. By default all that the path has a route for. `GET` includes `HEAD`. |
| `allowed_headers` | Request headers a preflight may ask for. A JSON request needs `Content-Type`. Default: none. |
| `expose_headers` | Response headers scripts may read besides the [safelisted ones](https://developer.mozilla.org/en-US/docs/Glossary/CORS-safelisted_response_header), such as `ETag`. |
| `allow_credentials` | Let scripts read responses to requests with cookies, HTTP authentication or client certificates (`fetch(url, {credentials: "include"})`). Default: `False`. |
| `max_age` | Seconds a browser may reuse a preflight answer. By default the browser decides (5 seconds); 0 turns reuse off. |

Mistakes raise an error when the config is made, so before the server starts:
an entry that is no origin, `*` together with other origins or with
`allow_credentials=True`, and `*` as a method or header name. The origin `null`
is refused, because any site can send it from a sandboxed frame. There are no
patterns for subdomains; list each origin.

## Routes with their own config

Every route decorator, `add_route()`, `add_view()` and `add_static()` take
`cors=`. It replaces the application's config as a whole for that route:

```python
from wirehawk.web import Application, AsyncRequest, CORSConfig, Response

app = Application(cors=CORSConfig(allowed_origins=["https://app.example"]))
app.add_static("/fonts", "fonts", cors=CORSConfig(allowed_origins=["*"]))


@app.delete("/users/{id}", cors=CORSConfig(allowed_origins=["https://admin.example"], allow_credentials=True))
async def delete_user(request: AsyncRequest) -> Response: ...


@app.get("/internal", cors=CORSConfig(allowed_origins=[]))  # no other origin
async def internal(request: AsyncRequest) -> Response: ...
```

Without a config on the application, only the routes that have one use CORS.
Two methods of one path can have different configs.

## Preflight requests

Before a request such as a `PUT`, or one with a JSON body, the browser asks for
permission: an `OPTIONS` request with `Origin` and
`Access-Control-Request-Method`. The server looks up the route for the method
asked for and answers with that route's config. No handler and no middleware
runs, so a middleware or an [`AuthConfig`](authentication.md) that requires a login doesn't get in the way: browsers
send preflights without credentials.

| Answer | |
| --- | --- |
| 204 | Allowed |
| 403 | The origin, the method or a header is not allowed. The body says which. |
| 404, 405 | No route for the path, or for this method |

`on_response_prepare` hooks and the access log see these answers. In a hook,
`request.match_info.route` is the route the browser asked about.

All other `OPTIONS` requests go to your middlewares and handlers. So does a
preflight if neither its route nor the application has a config.

A path that only a middleware answers has no route, and its preflight gets a 404.
Register a route for it.

## Which responses get the headers

All that the application sends: streams, files, proxied responses, redirects, and
errors such as 404, 405 and the 500 page of a failing handler, so scripts can
read the status. A response without a route uses the application's config.

- The headers are added after middlewares and `on_response_prepare` hooks.
  `Access-Control-Allow-Origin`, `Access-Control-Allow-Credentials` and
  `Access-Control-Expose-Headers` come only from the config: those set by a
  handler, a hook or a proxied server are dropped.
- With exact origins, `Origin` is added to `Vary`, next to what is already there,
  so a cache doesn't hand the response for one origin to another. That goes for
  requests without an `Origin`, too.
- Malformed requests that the server refuses before routing, for example with 400
  or 431, don't get them. Add fixed headers there with
  `ServerConfig(error_headers=...)`.

(cors-and-csrf)=
## CORS is not CSRF protection

CORS loosens a rule of the browser. It decides whether a script may *read* a
response, not whether a request is made:

- A form or a script on any site can send a simple `POST` to your server, with the
  user's cookies if their `SameSite` attribute allows it. There is no preflight,
  and **your handler runs**, whatever `allowed_origins` says. Only the response is
  hidden from the script.
- `allowed_methods` and `allowed_headers` only apply to preflights. They
  don't refuse the actual request.
- Clients other than browsers ignore CORS.

If you authenticate with cookies, protect requests that change something: keep
`SameSite=Lax` (the default of `set_cookie()`) or `Strict`, and
[refuse requests from other sites](cross-site-requests). An
origin in `allowed_origins` with `allow_credentials=True` can read
everything the user can, so list only sites you trust as much as your own.

CORS doesn't cover WebSockets either: browsers open them from any site. Use
[`WebSocketConfig(allowed_origins=...)`](websocket-origins).

(cross-site-requests)=
## Refuse requests from other sites

`Application(cross_site=...)` answers requests that another site made a browser send
with a 403. No tokens and no changes to your forms are needed:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.web import Application, AsyncRequest, CrossSite, CrossSiteConfig, Response, ServerConfig

app = Application(
    config=ServerConfig(public_origin="https://app.example"),
    cross_site=CrossSiteConfig(trusted_origins=["https://admin.example"]),
)


@app.post("/settings")
async def settings(request: AsyncRequest) -> Response:  # only from app.example and admin.example
    return Response(text="saved")


@app.post("/payment-result", cross_site=CrossSite.ALLOW)
async def payment_result(request: AsyncRequest) -> Response:  # a form of the payment provider
    ...  # check its signature
    return Response(text="thank you")
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.web import Application, CrossSite, CrossSiteConfig, Response, ServerConfig, SyncRequest

app = Application(
    config=ServerConfig(public_origin="https://app.example"),
    cross_site=CrossSiteConfig(trusted_origins=["https://admin.example"]),
)


@app.post("/settings")
def settings(request: SyncRequest) -> Response:  # only from app.example and admin.example
    return Response(text="saved")


@app.post("/payment-result", cross_site=CrossSite.ALLOW)
def payment_result(request: SyncRequest) -> Response:  # a form of the payment provider
    ...  # check its signature
    return Response(text="thank you")
```

:::
::::

Without the option, nothing is checked. `CrossSiteConfig()` trusts no origin but the
server's own. The first rule that fits decides:

| Request | |
| --- | --- |
| `GET`, `HEAD`, `OPTIONS` or `TRACE`, and `CONNECT`, which opens a WebSocket over HTTP/2 and HTTP/3 | Passes |
| `Sec-Fetch-Site: same-origin`, or `none`: the user made it, not a page | Passes |
| Neither `Sec-Fetch-Site` nor `Origin` | Passes: it doesn't come from a current browser |
| `Origin` is in `trusted_origins` or is the server's [public origin](public-origin) | Passes |
| Anything else | 403 |

The check comes [before](policy-order) the middlewares, the login and the handler, also
where no route matches. So a page can't make a visitor's browser send wrong passwords that
[count against the visitor](login-protection). A refusal is a
[security event](security-events.md), and the `wirehawk.web` logger names the origin at debug level. To see first what the check would refuse, let it [only report](report-only).

:::{warning}
Set `public_origin`, above all for a server on a private network or on `localhost`. Without it, the
server takes its own origin from `Host`. Over plain HTTP, a site whose host name resolves to
your server's address (DNS rebinding) then names itself in both `Origin` and `Host`, and
**passes**. If users open the server by several names or addresses, put the others in
`trusted_origins`. In browsers that send `Origin` with every
`POST`, `PUT`, `PATCH` and `DELETE`, as current ones do, this stops the requests that change
something. Such a site can still read what a `GET` shows without a login. [`allowed_hosts`](allowed-hosts) stops all its requests.
:::

- **A `GET` must not change anything**, since links and images on any site can send one.
- **Behind a proxy**, set `public_origin`, or `forwarded_origin` if the proxy sends the
  headers for it. Browsers send no `Sec-Fetch-Site` over plain HTTP (except to `localhost`), and
  older ones never do. Their `Origin` is compared with the origin that the server sees. If
  the proxy ends TLS or changes `Host`, that is not the one in the address bar, and your own
  forms get a 403. So do forms that `http://` redirects to `https://` with a 307 or 308: serve the
  page itself over HTTPS, and let its forms point there.
- **`Origin: null`** is never trusted: sandboxed frames of any site send it. Browsers also
  send it for forms of a page with `Referrer-Policy: no-referrer`, which the
  [security headers](security-headers) preset sets by default. That does no harm where
  they send `Sec-Fetch-Site: same-origin`, too. If you serve plain HTTP or need older
  browsers, use `SecurityHeadersConfig(referrer_policy=ReferrerPolicy.SAME_ORIGIN)`, or set
  `Referrer-Policy: same-origin` on the pages with forms. The preset keeps it.
- **Another subdomain is another origin.** List it if its pages send requests. The pages of a
  trusted origin can do all that the user can.
- **CORS is separate.** Requests of a page in `allowed_origins` get a 403 as well, unless
  the origin is also in `trusted_origins`.
- **WebSocket handshakes** are not covered. They have [their own check](websocket-origins).
- **It is no login.** Clients other than browsers send any header they like or none.
