# wirehawk

Fast HTTP for Python: an aiohttp-style **server** and a requests-style
**client**, both with sync *and* async APIs, over **HTTP/1.1, HTTP/2 and
HTTP/3**, with **WebSockets** and **mutual TLS**. The protocol engine is
C++20 (Asio, AWS-LC, llhttp, nghttp2, ngtcp2/nghttp3, ada) bound with nanobind;
the Python layer is plain, typed, dataclass-configured OOP.

```bash
pip install wirehawk            # client
pip install "wirehawk[server]"  # client + server
pip install wirehawk-server     # server only
pip install pytest-wirehawk     # pytest fixtures and client mocking
```

Python 3.12+ · Linux (x86_64, aarch64, glibc and musl), macOS (arm64). Windows is not supported yet.
`wirehawk-core` ships one binary wheel per CPython version (3.12–3.15)
and platform (manylinux_2_28, musllinux_1_2, macOS 11+); there is no
abi3 wheel, and free-threaded builds are not shipped yet. The other packages
are pure Python. All five are released together with the same version.

## Client

```python
import wirehawk

r = wirehawk.get("https://example.com/api", params={"q": "hawk"})
r.raise_for_status()
print(r.http_version, r.json())
```

```python
from wirehawk.client import AsyncClient, Client, ClientConfig, DigestAuth, HTTPVersion

# Sync, connection-pooled, mutual TLS
with Client(base_url="https://internal.example", verify="ca.pem", cert=("client.pem", "client.key")) as c:
    c.post("/items", json={"name": "x"})

# Async (works on asyncio and uvloop event loops)
async with AsyncClient(config=ClientConfig(http3=True)) as c:
    r = await c.get("https://example.com", auth=DigestAuth("user", "pw"))
    async with c.stream("GET", "https://example.com/big") as r:
        async for chunk in r.aiter_bytes():
            ...
    async with await c.websocket("wss://example.com/ws") as ws:
        await ws.send_text("hi")
        print(await ws.receive_text())
```

Features: HTTP/2 via ALPN, HTTP/3 via Alt-Svc (or forced), Happy Eyeballs,
HTTP CONNECT and SOCKS5 proxies (`HTTP(S)_PROXY`/`NO_PROXY`), Basic/Bearer/Digest
auth, cookie jar, redirects that drop credentials across origins, gzip/deflate/br/zstd
decoding with size limits, multipart uploads, timeouts and retries, and an
outbound address filter with DNS pinning (below).

Timeouts: `Timeout(connect=10, read=30, write=30, pool=30)` bound each phase
(`read` is the longest gap between response bytes, not the whole download);
`None` turns a phase off, and so does anything over a year. `total`
(off by default) is one deadline for the whole request: waiting for a
connection, connecting, connect retries, redirects and auth round trips, the
upload and the response body, streamed bodies included (a `stream()` body
that has not fully arrived by the deadline raises when read). It raises
`TotalTimeout`, a `TimeoutException`, in the sync and the async client alike,
also for a mocked (intercepted) request: the async client cancels a slow mock,
the sync client cannot interrupt one and raises once it returns. It does not
apply to WebSocket handshakes. `timeout=5` sets every phase to 5 s and leaves
`total` off.

If the total deadline expires during the first native connection attempt,
`TotalTimeout.__cause__` is `None`. If it expires during a native retry
or its backoff, the last `ConnectError` is available as `__cause__`.

Migrating from aiohttp: `ClientTimeout(total=N)` leaves every other phase
unlimited, while `Timeout(total=N)` keeps the phase defaults above (a server
silent for 30 s fails with `ReadTimeout` first). For the same behaviour, turn
the phases off: `ClientTimeout(total=600, sock_connect=15)` becomes
`Timeout(total=600, connect=15, read=None, write=None, pool=None)`.

Connections are pooled and kept alive; idle ones close after
`Limits(keepalive_expiry=30)` seconds (`0` keeps them until the server closes
them). `Limits(keepalive=False)` turns keep-alive off, like aiohttp's
`TCPConnector(force_close=True)`: every request opens a new connection, which
is closed once its response ended (HTTP/1.1 requests say `Connection: close`;
HTTP/2 and HTTP/3 connections carry one request each).

Request bodies (`content=`, `data=`, `json=`, `files=`) are built in memory
and sent from one buffer: there is no streaming upload yet, so a large file
needs its size in RAM once (file objects are read completely). Response
bodies can be streamed with `stream()`.

`fork()`: clients (and the module-level `wirehawk.get()` & co.) keep
working in a forked child; their connections are rebuilt there. Objects that
were open in the parent at the time of the fork (a streamed response whose
body was not read yet, a WebSocket, a running server) belong to the parent's
I/O threads and are unusable in the child: do not touch them there; close
them in the parent.

### Outbound address filter and DNS pinning (SSRF guard)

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

## Server

```python
from wirehawk.web import Application, Request, Response, SyncRequest, json_response

app = Application()


@app.get("/hello/{name}")
async def hello(request: Request) -> Response:  # async handler
    return Response(text=f"hello {request.match_info['name']}")


@app.post("/report")
def report(request: SyncRequest) -> Response:  # blocking handler: runs on worker threads
    return json_response({"bytes": len(request.read())})


@app.websocket("/ws")
async def ws(request: Request) -> None:  # HTTP/1.1 upgrade or HTTP/2 extended CONNECT
    sock = await request.websocket(subprotocols=["chat"])
    async for msg in sock:
        if isinstance(msg.data, str):  # TEXT; BINARY messages carry bytes
            await sock.send_text(msg.data)


app.run()
```

Everything is configurable through dataclasses:

```python
from wirehawk.web import (
    ClientAuth,
    CompressionConfig,
    ExecutionConfig,
    ExecutionMode,
    ListenConfig,
    ServerConfig,
    ServerLimits,
    ServerTimeouts,
    TLSConfig,
    WorkersConfig,
)

config = ServerConfig(
    listen=[
        ListenConfig(
            host="0.0.0.0",
            port=8443,
            http3=True,
            tls=TLSConfig(
                cert_file="server.pem", key_file="server.key", ca_file="clients.pem", client_auth=ClientAuth.REQUIRED
            ),
        )
    ],
    limits=ServerLimits(max_body_size=16 * 1024 * 1024, max_connections=10_000),
    timeouts=ServerTimeouts(keepalive=30, request_header=10),
    execution=ExecutionConfig(mode=ExecutionMode.AUTO, handler_threads=32),
    workers=WorkersConfig(processes=4),  # SO_REUSEPORT workers (load-balanced on Linux)
    compression=CompressionConfig(enabled=True),
)
Application(config=config).run()
```

Execution modes: `AUTO` (asyncio loop; `async def` handlers on the loop, plain
`def` handlers on native worker threads) or `THREADED` (no event loop, lowest
overhead for blocking code).

Request bodies are capped by `ServerLimits.max_body_size` (64 MiB; 0 =
unlimited). A route can set its own cap, higher or lower, and a middleware
or handler can change it per request before the body is first read:

```python
from wirehawk.web.middleware import AsyncHandler


@app.post("/upload", max_body_size=512 * 1024 * 1024)  # add_route and add_view also accept max_body_size
async def upload(request: Request) -> Response:
    async for chunk in request.iter_chunks():
        ...


async def per_user_cap(request: Request, handler: AsyncHandler) -> StreamResponse:
    if request.headers.get("x-plan") == "free":
        request.set_max_body_size(1024 * 1024)  # RuntimeError once the body was read
    return await handler(request)
```

The cap is enforced natively when the body is read, on HTTP/1.1, HTTP/2 and
HTTP/3 alike: a declared `Content-Length` above it is answered with 413
before the body is handed to the handler (on HTTP/1.1 the connection then
closes), a body that grows past it while streaming with 413 as well, and the
reading handler gets `HTTPRequestEntityTooLarge`. On HTTP/1.1, a body whose
declared length is over the server-wide cap is held back unread until the
first read, with no `100 Continue` before it; if the handler never reads it,
the connection closes after the response. Raising the cap never makes the
server buffer more than `body_high_water` (or the HTTP/2 and HTTP/3
flow-control window) ahead of the handler. Unrouted
requests keep the server-wide cap; a handler that never reads the body is
not affected by it. A server runs one `Application`, so the application-wide
default is its `ServerLimits.max_body_size`.

Also included: routing with `{param}` / `{param:regex}`, middlewares,
`StreamResponse`, `FileResponse` (ETag, Last-Modified, Range), safe static
files, Server-Sent Events, multipart forms, cookies, lifecycle hooks and
graceful shutdown.

Shared application state lives in `app.state` (a `dict`) and per-request
state in `request.state` (created on first use). Keys are typed `AppKey` /
`RequestKey` constants or plain strings; `app[key]` and `request[key]` are
shortcuts for the `state` dicts:

```python
from wirehawk.web import AppKey, RequestKey
from wirehawk.web.middleware import AsyncHandler

DB = AppKey("db", Database)  # or: DB: AppKey[Database] = AppKey("db")
CACHE: AppKey[dict[str, bytes]] = AppKey("cache")
USER = RequestKey("user", User)


async def open_db(app: Application) -> None:
    app[DB] = await Database.connect()  # mypy: the value must be a Database


app.on_startup.append(open_db)


async def auth(request: Request, handler: AsyncHandler) -> StreamResponse:
    request[USER] = await authenticate(request)
    return await handler(request)


@app.get("/me")
async def me(request: Request) -> Response:
    db = request.app[DB]  # mypy: Database
    user = request.get(USER)  # mypy: User | None
    cache = request.app.state.get(CACHE, {})  # mypy: dict[str, bytes]
    ...
```

Keys compare by identity, so two libraries using the same name never clash.
`request` supports `request[key]`, `request[key] = v`, `del request[key]`,
`key in request` and `request.get(key, default)`; `app` supports the same
except `get`: `Application` is not a mapping and `app.get(path)` is always
the GET route decorator, so read optional app state with
`app.state.get(key, default)`. State is not frozen at startup (routes are):
set it before `run()` or in `on_startup` hooks, and treat it as read-only
while serving, since handlers run concurrently on threads and worker
processes each have their own copy. Typing note: `app.state` /
`request.state` are now keyed by `str | AppKey[Any]` /
`str | RequestKey[Any]`, so they no longer match a parameter annotated
`dict[str, Any]` (use `Mapping[Any, Any]`); `update()` and `|=` do not
check values against typed keys. `app.get(KEY)` (aiohttp's state getter)
raises `TypeError`: route paths must be strings.

Class-based views get one instance per request (`self.request`) and are
dispatched by method name; other methods answer `405` with an `Allow` header.
`HEAD` (and a WebSocket extended CONNECT) is served by `get` unless the view
defines `head` (`connect`). Override the public `dispatch()` to wrap every
handler of a view family, e.g. to map domain errors to responses in one place:

```python
from wirehawk.web import Response, StreamResponse, View, json_response


class BaseView(View):
    async def dispatch(self) -> StreamResponse | None:
        try:
            return await super().dispatch()  # runs get(), post(), ... or raises 405
        except LookupError:
            return json_response({"error": "not found"}, status=404)


class Item(BaseView):
    async def get(self) -> StreamResponse:
        return json_response(items[self.request.match_info["id"]])

    async def delete(self) -> StreamResponse:
        del items[self.request.match_info["id"]]
        return Response(status=204)


app.add_view("/items/{id}", Item, name="item")  # also: app.router.add_view, @app.view("/items/{id}")
```

`SyncView` is the same with plain `def` handlers and a blocking
`self.request` (`SyncRequest`); it runs on the worker threads like plain
function handlers, in both execution modes:

```python
from wirehawk.web import SyncView


class Report(SyncView):
    def dispatch(self) -> StreamResponse | None:
        try:
            return super().dispatch()
        except LookupError:
            return json_response({"error": "not found"}, status=404)

    def post(self) -> StreamResponse:
        return json_response({"bytes": len(self.request.read())})


app.add_view("/report", Report)
```

A class cannot mix the two kinds: a plain `def get` (or `def dispatch`) in a
`View`, or an `async def` in a `SyncView`, is a `TypeError` when the class is
defined (a decorator wrapping an `async def` handler in a plain function
must mark the wrapper with `inspect.markcoroutinefunction`). `View` needs
the `AUTO` execution mode (`THREADED` refuses it at start). The method names
are reserved for handlers, and `allowed_methods` is computed when the class
is defined.

Routes on one path (static, or the same `{param}` pattern) resolve in this
order: the request method, then GET for HEAD, then `*` (a view or
`@app.view` handler). So `app.post(path)(fn)` beside `add_view(path, V)`
serves POST, a GET function route serves HEAD before the view, and the
view's `405` lists the routes beside it in `Allow`. Different patterns
are still tried in registration order. Behaviour change: on dynamic
paths, a method route now beats a `*` route of the same pattern
registered before it, HEAD goes to GET before `*` (on static paths too),
and an explicit HEAD route beats GET even when registered after it.
Middlewares see view routes like any other
(`request.match_info.route.handler` is the class). Registering a class that
is not a `View` or `SyncView` fails at registration, as does a view under a
method it does not implement (`app.post(path)(ViewWithoutPost)`).

Access log: `AccessLogConfig(enabled=True)` logs one line per exchange on
the `wirehawk.access` logger, e.g. `127.0.0.1 "GET /items HTTP/1.1" 200
0.153ms` (the query string is not logged; WebSocket sessions show 101).
`formatter=` replaces the line: a callable `(request, response, duration)`
returning the text, or `None` to skip it. `response` is `None` for a WebSocket
session and `duration` is in seconds. `format_access_log` is the built-in line,
so it can be wrapped (e.g. to redact tokens carried in the path):

```python
from wirehawk.web import AccessLogConfig, BaseRequest, ServerConfig, StreamResponse, format_access_log, log_safe


def with_agent(request: BaseRequest, response: StreamResponse | None, duration: float) -> str | None:
    if request.path == "/health":
        return None  # not logged
    agent = log_safe(request.headers.get("user-agent", "-"))  # client-controlled: escape it
    return f'{format_access_log(request, response, duration)} "{agent}"'


config = ServerConfig(access_log=AccessLogConfig(enabled=True, formatter=with_agent))
```

The formatter runs on the event loop or a handler thread, after the response
was sent: keep it fast, thread-safe and non-blocking. It is responsible for
escaping what the client controls (path, headers, query): pass such values
through `log_safe()`, which escapes quotes, backslashes, CR/LF and other control
characters so a request cannot forge log lines (`format_access_log` already
does it for the path). To redact secrets, decide from the decoded request, not
the raw path: `request.raw_path` is the path as the client sent it, so
`GET /%6Aoin/SECRET` routes to `/join/{token}` but slips past a regex for
`/join/` on the raw path. Use `request.match_info` (route and decoded
parameters, e.g. log `match_info.route.path` with `{token}` replaced) or
`request.path` (decoded). `match_info.route` is `None` for 404/405, so
redact or omit the path there too if near-miss URLs can carry secrets. If the formatter raises or returns something other than
`str` / `None`, that line is dropped and the error is logged on `wirehawk.web`
with its traceback, at most once a minute (with a count of the suppressed
failures); the response is never affected. With the access log disabled (the
default) the formatter is never called, nor while the logger filters the
configured `level` out.

Handlers raise `HTTPException` subclasses named as in aiohttp
(`HTTPNotFound`, `HTTPBadGateway`, `HTTPGatewayTimeout`, ... for the common
4xx/5xx statuses under `HTTPClientError` / `HTTPServerError`, plus the
redirects); keyword arguments are `text=`, `body=`,
`headers=`, `content_type=` and `reason=`. As in aiohttp,
`HTTPRequestEntityTooLarge(max_size, actual_size)` answers
`Maximum request body size {max_size} exceeded, actual body size {actual_size}`
(both sizes, int or float, are optional).

A client that disconnects does not cancel its handler (aiohttp's
`handler_cancellation=False`): when an HTTP/1.1 or HTTP/2 connection closes
or an HTTP/2 stream is reset, an `async def` handler keeps running (it gets
no `CancelledError`) and a `def` handler is not interrupted. Both run to
completion and their response is discarded; only server shutdown cancels
handlers. There is no disconnect event: a handler notices when writing a
streamed response (`StreamResponse.write()`) or reading the request body
raises `ConnectionClosedError`. A generator or async generator passed as
`StreamResponse(content=...)` stops at the first failed write and is closed
right away, so its `finally` blocks run.

Shared application state lives in `app.state` (a plain `dict`); `app["db"]`
is a shortcut for `app.state["db"]`. `Application` is not a mapping:
`app.get(path)` is always the GET route decorator.

## WebSockets

Server (`request.websocket()` in `async def` and `def` handlers) and client
(`client.websocket(url)`) sockets share one API: `AsyncWebSocket` for asyncio,
`SyncWebSocket` for blocking code, with the same methods, arguments and
semantics.

```python
from wirehawk.web import Request, SyncRequest, WebSocketConfig, WSMsgType

# Per socket: aiohttp's heartbeat=30, max_msg_size=64 KiB (fields not given keep their defaults;
# dataclasses.replace(app.config.websocket, ...) starts from the application's config instead).
GFS = WebSocketConfig(ping_interval=30, ping_timeout=15, max_message_size=64 * 1024)


@app.websocket("/gfs/ws")
async def gfs(request: Request) -> None:
    ws = await request.websocket(config=GFS)
    try:
        hello = await ws.receive_json(timeout=5)  # TimeoutError: the socket stays usable
    except TimeoutError:
        await ws.close(4408, "hello-timeout")  # application codes 3000-4999
        return
    async for msg in ws:  # ends on CLOSE / CLOSING / CLOSED / ERROR
        ...
    if ws.exception() is not None:  # why the session failed, if it did
        log.warning("ws %s ended: %s (%s)", hello, ws.close_code, ws.exception())


@app.websocket("/sync/ws")
def sync_ws(request: SyncRequest) -> None:
    ws = request.websocket(config=GFS)
    msg = ws.receive(timeout=5)
    ...


# Client side, sync and async alike:
ws = await client.websocket("wss://gfs.example/ws", config=GFS)
msg = await ws.receive(timeout=0.5)
```

* **Receiving:** `receive()`, `receive_text()`, `receive_bytes()` and
  `receive_json()` take `timeout=` (seconds; `None`, `inf` or more than
  1e9 wait forever; negative or NaN raise `ValueError`). On expiry they raise
  `TimeoutError` (the same class as `asyncio.TimeoutError`); the socket stays
  open and a message arriving at that moment is kept for the next call.
  Cancelling an async `receive()` (`asyncio.wait_for`, task cancellation) or
  interrupting a sync one (Ctrl-C) never loses a message either. One task or
  thread receives at a time: a second concurrent `receive()` gets an `ERROR`
  message.
* **Closing states:** a session ends with exactly one `CLOSE` message, whose
  `close_code` and `reason` say why (the peer's close frame; 1006 when none
  arrived, i.e. a lost connection or a peer that did not answer our close
  frame within `close_timeout`; 1002, 1007, 1009 or 1011 for a protocol
  error, an oversized message or a missed pong). Later receives return
  `CLOSED` (same code and reason). A `receive()` waiting in another task or
  thread when `close()` starts, or started while it runs, returns `CLOSING`;
  the closing side's `close()` consumes the peer's `CLOSE`. As in aiohttp,
  the fifth receive answered `CLOSING`/`CLOSED` raises `WebSocketClosed`
  (and an async one yields to the event loop first), so a loop that only
  looks for `CLOSE` ends instead of spinning. `receive_text()` & co. raise
  `WebSocketClosed` for all three. `ERROR` is only for misuse (concurrent
  receives).
* **State:** `closed` (true once `close()` started or the session ended),
  `close_code` and `close_reason` (`None` while open; the peer's code and
  reason once its close frame arrived, else ours or the failure's), and
  `exception()`: a `WebSocketError` naming the failure that ended the session
  (protocol error, oversized message, missed pong, lost connection, close
  handshake timeout, stalled write), or `None` after an orderly close from
  either side or a local `abort()`.
* **`close(code=1000, reason="")`:** sends `code` with `reason` (`str`, or
  UTF-8 `bytes`) and waits for the peer's close frame, at most
  `close_timeout`. Allowed codes (RFC 6455 §7.4) are 1000-1003, 1007-1014 and
  the application range 3000-4999 (e.g. 4401); the reserved 1004, 1005, 1006
  and 1015, other values and a reason over 123 bytes of UTF-8 raise
  `ValueError`, even on a closed socket. Closing a closed or closing socket
  is a no-op. `wirehawk.websocket.validate_close()` runs the same check.
  A received close frame is echoed with its code and reason.
* **Concurrent senders:** any number of tasks (async) or threads (sync) may
  call `send_text()` / `send_bytes()` / `send_json()` / `ping()` on one
  socket at the same time, e.g. a fan-out manager writing to every session
  of a user. Each message is queued whole on the connection's I/O thread
  and written as one frame: messages never interleave, and the messages of
  one sender arrive in the order it sent them.
* **Per-socket settings:** `request.websocket(config=...)` and
  `client.websocket(url, config=...)` take a `WebSocketConfig` for that
  socket alone (otherwise `ServerConfig.websocket` / `ClientConfig.websocket`).
  The heartbeat sends a ping every `ping_interval` seconds (default 20,
  `None` disables it) and fails the session with close code 1011
  ("keepalive ping timeout") when no pong arrives within `ping_timeout`
  (default 20): dead peers are closed. Inbound messages over
  `max_message_size` (default 4 MiB, 0 for no limit) close the session
  with 1009.

## Testing

`pytest-wirehawk` is a pytest plugin (fixtures register automatically) for
testing servers, like `pytest-aiohttp`, and for mocking the client without
network, like `respx` / `pytest-httpx`. Install it with
`pip install pytest-wirehawk` (or `"wirehawk[server,testing]"`); see
[pytest-plugin/README.md](https://github.com/social-home-io/wirehawk/blob/main/pytest-plugin/README.md).

```python
async def test_hello(wirehawk_client):  # pytest-asyncio
    client = await wirehawk_client(app)  # app on 127.0.0.1:<free port>
    r = await client.get("/hello/hawk")
    assert r.text == "hello hawk"


def test_hello_sync(wirehawk_sync_client):
    assert wirehawk_sync_client(app).get("/hello/hawk").status_code == 200


def test_api_call(wirehawk_mock):
    wirehawk_mock.get("https://api.example/users", json=[{"id": 1}])
    assert wirehawk.get("https://api.example/users").json() == [{"id": 1}]
```

## Safe defaults

Defaults are chosen for internet-facing use; every limit is a config field.

* **Server:** request smuggling defences (no CL+TE, obs-fold, bare CR/LF,
  non-`chunked` transfer codings, HTTP/0.9, `Upgrade` with a body); trailers
  never merge into request headers; Host / `:authority` syntax checked and
  `request.secure` taken from the transport; header, body-read, h2c-sniff,
  write and keep-alive timeouts; HTTP/2 rapid-reset, CONTINUATION and
  SETTINGS flood limits; at most 10,000 connections per process by default
  (`ServerLimits.max_connections`, counting handshakes in progress); an
  HTTP/1.1 connection closed with unread input (a refused or unread body,
  pipelined requests) is half-closed (after a TLS close_notify) and drained
  for at most 2 s / 256 KiB first (fixed bounds, not configurable), so the
  kernel does not reset it before the client read the response.
* **WebSocket:** per-message and per-connection inbound byte caps
  (`max_message_size`, `max_queue_bytes`), optional `max_decompressed_ratio`,
  a `write_timeout`, and at most one pending pong. The server does **not**
  check the `Origin` header by default. Browsers send cookies with
  cross-site WebSocket handshakes, so cookie-authenticated endpoints must set
  `WebSocketConfig(allowed_origins={"https://app.example"})` (a handshake
  with another `Origin` gets 403; one without `Origin`, from a non-browser
  client, is accepted) or check `request.headers["Origin"]` themselves.
* **Client:** credentials and cookies never follow a redirect to another
  origin; request method, target and host are validated for every protocol;
  buffered response bodies are capped by `Limits.max_response_body` and
  decompressed bodies by `Limits.max_decompressed_body` (256 MiB each by
  default; stream larger downloads). The cookie jar parses `Set-Cookie` per RFC 6265
  (unknown attributes ignored, lifetimes capped at 400 days), refuses
  single-label and `<registry>.<cc>` domains, `__Secure-` / `__Host-` misuse
  and insecure overwrites of `Secure` cookies, and holds at most 50 cookies
  per domain and 3000 in total. It has no Public Suffix List: other shared
  suffixes (`github.io`, ...) are not recognised. Cookies given without a
  domain (`Client(cookies={...})`, `client.cookies.set(name, value)`) belong
  to the host of `base_url` (or of the first request) and are only sent
  there; `cookie_jar=False` turns the jar off.
* **URLs** are parsed as browsers parse them (the WHATWG URL Standard, with
  the bundled [ada](https://github.com/ada-url/ada) parser), so a URL reaches
  the host a browser would: `\` reads as `/` in http(s) URLs
  (`http://a\@b/` is host `a`), legacy IPv4 forms are canonical (`127.1` is
  `127.0.0.1`), non-ASCII host names go through IDNA UTS 46 as browsers
  apply it (`straße.example` is `xn--strae-oqa.example`), and redirects are
  resolved with the same rules. Dot segments are resolved on the client
  too, also against `base_url` (`base_url="https://h/api/"` plus `"../x"`
  or `"%2e%2e/x"` requests `https://h/x`). Unlike a browser, whitespace and
  control characters anywhere in a URL are refused with
  `InvalidRequestError` rather than silently dropped, and so are IPv6 zone
  ids (`[fe80::1%25eth0]`) and the host characters `"`, `` ` ``, `{` and
  `}`, which WHATWG allows but RFC 3986 does not. A `URL` parsed from text
  joins as that text does: `base.join(URL.parse(s)) == base.join(s)`, also
  for references that depend on the base (`"https:x"` is relative to an
  https base, though `URL.parse("https:x")` alone is `https://x/`), and a
  scheme-relative `//h:80/x` keeps its port.
* **Server URLs:** `request.url` takes its host and port from the `Host`
  header (HTTP/1) or `:authority` (HTTP/2, HTTP/3), never from an
  origin-form target such as `//evil/x` or `/\evil`. For an absolute-form
  target (`GET http://other.example:99/p`, RFC 9112 3.2.2) the target's
  authority replaces `Host`, so `request.host` and `request.url` say
  `other.example:99`, whatever `Host` was sent. A `Host` that is not
  already canonical (`%65vil.example`, `0x7f.1`, `1`) or not a valid host
  makes `request.url` raise `HTTPBadRequest` (a 400), rather than naming
  another host than the peer wrote; equivalent spellings of the same
  endpoint (IPv6 literals such as `[0:0::1]`, ports such as `:080`) are
  accepted. Path and query are taken as sent,
  without dot-segment or backslash normalisation, as routing sees them
  (`unquote(request.url.path) == request.path`; raw non-ASCII bytes are
  percent-encoded there and decoded as UTF-8 in `request.path`).
  The query views agree with it: `request.query_string` is
  `request.url.query` (a `#`, which any peer can send, and raw non-ASCII
  bytes, which HTTP/2 and HTTP/3 peers can send, percent-encoded) and `request.query` decodes values as
  UTF-8. A request target must be origin-form (`/p?q`) or, for `OPTIONS`
  only, `*`: any other target (`GET ftp://h/x`, `GET * HTTP/1.1`, an HTTP/2
  or HTTP/3 `:path` such as `x://h/x` sent with a non-http `:scheme`) is
  answered 400 before routing; plain `CONNECT` is answered 405. (An HTTP/2
  `GET *` with an http(s) `:scheme` is reset by nghttp2 before it gets that
  far.) For `OPTIONS *`, `request.path` and
  `request.url.path` are `*` and `str(request.url)` is the origin
  (`http://h`, the target URI of RFC 9112 3.3), not `http://h/*`.

## Performance

Server numbers from

```bash
bash benchmarks/run_server_bench.sh 10s 1000   # 10 s per run, 1000 connections
```

on a quiet 16-core Linux machine: CPython 3.14 with uvloop, one server
process, hello-world handlers on the `/` route, `wrk -t4` over HTTP/1.1 keep-alive. Note that
the script defaults to 128 connections when run without arguments.

| Server (1 process, wrk, 1000 connections) | req/s | peak RSS |
|---|---|---|
| aiohttp | 45k | 54 MiB |
| wirehawk, `async def` handler | 198k | 39 MiB |
| wirehawk, `def` handler (default `AUTO` execution mode) | 158k | 43 MiB |
| wirehawk, `def` handler (threaded mode) | 192k | 40 MiB |

The client numbers below were not re-measured with the server numbers
above; reproduce them with `benchmarks/client_bench.py <url> [requests]
[concurrency]` against a `benchmarks/servers.py` server.

| Client (64 concurrent / sequential) | async req/s | sync req/s | peak RSS |
|---|---|---|---|
| aiohttp | 25–29k | | 44 MiB |
| requests | | 3.9–4.3k | 32 MiB |
| httpx | | 5.2k | 33 MiB |
| wirehawk | 60k | 20–21k | 31–38 MiB |

HTTP/2 (native engine, h2load, 4 I/O threads): ~1.2M req/s.

## Packages

| Distribution | Contents |
|---|---|
| `wirehawk-core` | native engine, TLS, shared types (`wirehawk`) |
| `wirehawk-client` | `wirehawk.client` |
| `wirehawk-server` | `wirehawk.web` |
| `wirehawk` | core + client; `wirehawk[server]` adds the server |
| `pytest-wirehawk` | `wirehawk.testing`: pytest fixtures, test server/client, client mocking |

## Versioning and releases

All five distributions are released together with one
[CalVer](https://calver.org/) version, `YYYY.M.D` without zero padding: the
UTC release date, e.g. `2026.12.19`. A further release on the same day adds a
fourth number, `YYYY.M.D.PATCH` (`2026.12.19.1`, `2026.12.19.2`, ...). Betas
append `bN` (`2026.12.19b1`). All of these are valid PEP 440 versions and sort
correctly on PyPI. The distributions pin each other exactly
(`wirehawk-client` requires `wirehawk-core==` the same version, and so on).

The version committed to the repository is the placeholder `0.0.0.dev0`:
the real version only ever comes from the release tag. The root `VERSION` file
is the single source; `scripts/bump_version.py` writes it into
`core/python/wirehawk/_version.py` (read by scikit-build-core at build time),
the pure-Python `pyproject.toml` files and the exact pins, and
`scripts/check_version.py` (run in CI) fails if any location disagrees.

Cutting a release:

1. Merge pull requests with a label per kind of change (`breaking`,
   `feature`/`enhancement`, `bugfix`, `security`, `performance`,
   `dependencies`, `documentation`, `ci`/`maintenance`; `skip-changelog` to
   leave one out). Most labels are set automatically from the branch name
   (`feat/...`, `fix/...`, `perf/...`), a Conventional Commits title
   (`feat: ...`, `fix!: ...`) and the changed paths; see
   `.github/release-drafter.yml` and `.github/labels.yml`.
2. On every push to `main`, release-drafter updates a draft GitHub release
   with notes grouped by label, named and tagged `vYYYY.M.D`: today's date, or
   the next `.PATCH` if today was already released
   (`scripts/bump_version.py --next`).
3. Review the draft and publish it (tick "pre-release" and change the tag to
   e.g. `v2026.12.19b1` for a beta).
4. Publishing runs `.github/workflows/wheels.yml`: it takes the version from
   the tag, rejects it unless it is CalVer with a real date, not in the future and newer
   than every earlier release tag, writes it into every package in each build
   job (not committed), builds the `wirehawk-core` wheels with cibuildwheel
   (running the test suite against each), the sdists and pure-Python wheels,
   and uploads them to PyPI with trusted publishing (environment `pypi`).
   Manual runs of that workflow build `0.0.0.dev0` artefacts and never upload.

Setting a version by hand (local builds; not to be committed):

```bash
python scripts/bump_version.py 2026.12.19     # or v2026.12.19, 2026.12.19.1, 2026.12.19b1
python scripts/bump_version.py --next --print # next CalVer from today's date and git tags
python scripts/bump_version.py 0.0.0.dev0     # back to the committed placeholder
python scripts/check_version.py               # every location agrees with VERSION
```

## Development

Test and tool dependencies are defined once, in `requirements-test.txt`
(pytest, pytest-asyncio, pytest-timeout, pytest-cov, cryptography, aioquic, h2) and
`requirements-dev.txt` (adds ruff, mypy, build tools, h2/hypercorn interop
peers); CI and the wheel builds install the same files.

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
pip install -e ./core -e ./client -e ./server -e ./pytest-plugin
pytest
```

Before pushing, run what the CI lint job runs:

```bash
ruff check . && ruff format --check .
mypy -p wirehawk.client -p wirehawk.web -p wirehawk.http -p wirehawk.tls -p wirehawk.websocket -p wirehawk.testing
mypy tests/typing                       # typing checks of the public API (expected errors are type: ignore'd)
python scripts/check_version.py
python scripts/sync_readme.py --check   # meta/README.md is generated: edit README.md, then run it without --check
```

CI (`.github/workflows/`): `ci.yml` runs lint, the test suite on Linux
x86_64/aarch64 and macOS for CPython 3.12–3.15 (with a 99% Python line coverage
gate on Linux x86_64 with CPython 3.14), ASan/UBSan and fuzz smoke tests;
`wheels.yml` builds the release artefacts (see above) with cibuildwheel and runs
the full pytest suite against every `wirehawk-core` wheel, including musllinux;
`native-deps.yml` checks the C/C++ libraries pinned in
`core/cmake/WirehawkDeps.cmake` weekly (`python scripts/check_native_deps.py`)
and keeps one issue listing outdated ones; `release-drafter.yml` keeps the
draft release and labels pull requests, and `labels.yml` syncs
`.github/labels.yml`. Dependabot covers GitHub Actions and Python
dependencies.

Native options (CMake, `core/`): `WIREHAWK_SANITIZE` (ASan/UBSan),
`WIREHAWK_NATIVE_TESTS`, `WIREHAWK_FUZZ`, `WIREHAWK_WERROR` (warnings in
wirehawk's own code are errors; on in the CI sanitizer build). Set `WIREHAWK_DEPS_CACHE` to a
directory to keep downloaded dependency archives between builds.

## License

MPL-2.0 (Mozilla Public License 2.0). Bundled third-party code: see `core/THIRD_PARTY_NOTICES.md`.
