# HTTP server

## Routes and WebSockets

See [WebSockets](websockets.md) for receive timeouts, heartbeat settings and close codes.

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

Also included: routing with `{param}` / `{param:regex}`, middlewares,
`StreamResponse`, `FileResponse` (ETag, Last-Modified, Range), safe static
files, Server-Sent Events, multipart forms, cookies, lifecycle hooks and
graceful shutdown.

## Configuration and execution modes

Everything is configurable through dataclasses:

```python
from wirehawk.web import (
    Application,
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

See [request limits and state](requests.md), [class-based views](views.md) and [access logging](logging.md).

## Response hooks

`app.on_response_prepare` (aiohttp's name and signature) holds hooks called
as `hook(request, response)` right before a response's status line and
headers are sent, e.g. for security or CORS headers:

```python
async def security_headers(request: BaseRequest, response: StreamResponse) -> None:
    response.headers.setdefault("X-Frame-Options", "DENY")


def nosniff(request: BaseRequest, response: StreamResponse) -> None:  # plain def works too
    response.headers["X-Content-Type-Options"] = "nosniff"


app.on_response_prepare += [security_headers, nosniff]
```

- They run once per response, in order: handler and middleware responses,
  `StreamResponse.prepare()` (before the head goes out), `content=`
  iterables, `FileResponse` / static files (after Content-Type, ETag,
  Content-Length and range are known; 206/304/416 included),
  `HTTPException`s, the 500 page of a failing handler and unmatched 404/405.
  A hook may change headers, cookies, `status` and a `Response`'s `body`.
- Async and plain hooks work in both execution modes and with sync and
  async handlers. `request` is the `Request` or `SyncRequest` of the
  handler. Async hooks of responses sent from a worker thread run on the
  event loop (`THREADED`: the lifecycle hook loop) in the thread's context
  variables while the thread waits; shutdown waits for them up to
  `shutdown_grace`, then cancels them. Plain hooks run in the sending
  thread, so they must not block the loop. In `THREADED` mode prefer plain
  hooks: async ones all funnel through that single loop thread.
- Automatic compression runs in the same step, after the hooks: they see
  the uncompressed body, and a hook-set `Vary: Origin` becomes
  `Vary: Origin, Accept-Encoding`. It applies to every `Response`,
  including `HTTPException` bodies and the debug 500 page.
- Changing `status` updates the reason phrase unless one was set explicitly
  (`reason=`). A `Response` object may be shared between requests: the hooks
  run once per request that sends it (but they mutate the shared object).
- A hook that raises discards the response: none of its changes are sent.
  The client gets a 500 (or the hook's `HTTPException`), which itself
  goes through the hooks; if they fail on it too, the connection is closed.
  A failed `prepare()` cannot be retried. Fields a hook adds or changes must
  have token names and RFC 9110 values (no control characters, no leading
  or trailing whitespace; HTTP/2 and HTTP/3 would drop them silently), else
  the client gets a 500.
- Hooks are read when the server starts (after `on_startup`) and dropped
  when it stops; one running server per application. Nothing runs per
  response when there are no hooks and no compression.
- Hooks skip WebSocket handshakes (101) and native errors (HTTP/1 400,
  408, 413, 414, 431, 501, 505; HTTP/2 and HTTP/3 400, 413, 431, 500).
  The protocol sends a 413 when a body read exceeds the cap, with or
  without a declared length. No hooks run for that response. A 413 raised
  in Python before reading the body, including a server-cap rejection on
  an unmatched route, runs each hook once. For native errors, use static
  headers such as
  `ServerConfig(error_headers={"X-Frame-Options": "DENY"})`: at most 64
  fields of 8 KiB together, token names up to 256 characters, visible-ASCII
  values without leading/trailing whitespace, no fields the server sets or
  that describe a body (Content-Length/-Type/-Encoding/-Range, Connection,
  Transfer-Encoding, ...).

## HTTP exceptions

Handlers raise `HTTPException` subclasses named as in aiohttp
(`HTTPNotFound`, `HTTPBadGateway`, `HTTPGatewayTimeout`, ... for the common
4xx/5xx statuses under `HTTPClientError` / `HTTPServerError`, plus the
redirects); keyword arguments are `text=`, `body=`,
`headers=`, `content_type=` and `reason=`. As in aiohttp,
`HTTPRequestEntityTooLarge(max_size, actual_size)` answers
`Maximum request body size {max_size} exceeded, actual body size {actual_size}`
(both sizes, int or float, are optional).

## Client disconnects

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
