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

If you authenticate with cookies, protect requests that change something
yourself: keep `SameSite=Lax` (the default of `set_cookie()`) or `Strict`, and
check a CSRF token, or refuse such requests if their `Origin` is not yours. An
origin in `allowed_origins` with `allow_credentials=True` can read
everything the user can, so list only sites you trust as much as your own.

CORS doesn't cover WebSockets either: browsers open them from any site. Use
[`WebSocketConfig(allowed_origins=...)`](websocket-origins).
