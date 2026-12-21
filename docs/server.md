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
`AsyncStreamResponse` / `SyncStreamResponse`, `FileResponse` (ETag,
Last-Modified, Range), safe static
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

Register hooks on `app.on_response_prepare` to set security or CORS headers.
As in aiohttp, the server calls `hook(request, response)` just before it
sends the status line and headers.

```python
from wirehawk.web import Application, BaseRequest, StreamResponse

app = Application()


async def security_headers(request: BaseRequest, response: StreamResponse) -> None:
    response.headers.setdefault("X-Frame-Options", "DENY")


def nosniff(request: BaseRequest, response: StreamResponse) -> None:
    response.headers["X-Content-Type-Options"] = "nosniff"


app.on_response_prepare += [security_headers, nosniff]
```

Hooks run once per response in registration order. They can change headers,
cookies, `status` and a `Response` object's `body`. The following responses go through the hooks.

- Handler and middleware responses, including `AsyncStreamResponse.prepare()` and
  `SyncStreamResponse.prepare()` before they send headers, and streams
  supplied as `content=` iterables.
- `FileResponse` and static files, including 206, 304 and 416 responses.
  The content type, ETag, content length and range are already known.
- `HTTPException` responses, the 500 page of a failing handler and
  unmatched 404 and 405 responses.

Both `async def` and plain `def` hooks work with sync and async handlers in
both execution modes. Each hook receives the handler's `Request` or
`SyncRequest`. Plain hooks run in the sending thread, so avoid blocking
the event loop. When a worker thread sends a response, it waits while
async hooks run on the event loop with the worker's context variables.
In `THREADED` mode, prefer plain hooks because all async hooks share the
single lifecycle event loop. Shutdown waits up to `shutdown_grace` for
worker threads' async hooks, then cancels them.

The server reads the hook list after `on_startup` and releases it when it
stops. Run only one server per application at a time. If hooks and
compression are both disabled, the server skips this step entirely.

### Response changes and failures

- Automatic compression runs after the hooks, so hooks see the uncompressed
  body. A hook that sets `Vary: Origin` gets `Vary: Origin, Accept-Encoding`
  after compression. Compression applies to every `Response`, including
  `HTTPException` bodies and the debug 500 page.
- Changing `status` updates the reason phrase unless you set `reason=`
  explicitly. If requests share a `Response`, the hooks run once for each
  request that sends it and mutate the shared object.
- If a hook raises, the server discards the response and all its changes.
  The resulting 500 or the hook's `HTTPException` goes through the hooks
  again. If they fail on the error response, the connection closes.
  You cannot retry a failed `prepare()`, not even from an async middleware
  around a sync handler.
- Header fields added or changed by a hook must have token names and
  RFC 9110 values without control characters or leading or trailing
  whitespace. Invalid fields cause a 500 because HTTP/2 and HTTP/3 would
  otherwise drop them silently.

### Native errors and static headers

Hooks skip WebSocket handshakes (101) and native errors. These include
400, 408, 413, 414, 431, 501 and 505 on HTTP/1, and 400, 413, 431 and 500
on HTTP/2 and HTTP/3.

Use `ServerConfig.error_headers` to set static headers on native errors.

```python
from wirehawk.web import ServerConfig

config = ServerConfig(error_headers={"X-Frame-Options": "DENY"})
```

You can set up to 64 fields totalling at most 8 KiB. Names must be tokens
of at most 256 characters. Values must use visible ASCII without leading
or trailing whitespace. Omit fields the server sets and fields describing
the body, such as `Content-Length`, `Content-Type`, `Content-Encoding`,
`Content-Range`, `Connection` and `Transfer-Encoding`.

### Request body limits and 413 responses

When a body read exceeds the [request body limit](requests.md), the protocol
sends a native 413 whether or not the request declared its length. No hooks
run for that response. A handler cannot replace it. If the handler catches
`HTTPRequestEntityTooLarge` from the read and returns its own response,
the hooks and [access log](logging.md) see the handler's response, but the
client still receives the native 413.

A 413 raised in Python before reading the body runs each hook once.
This includes requests that exceed the server-wide limit and match no route.

## Streaming responses

A streamed response sends its body in pieces. Pass `content=` (an iterable,
or an async iterable in `async def` handlers) to any `StreamResponse` and
return it, or drive it yourself with the class of the handler's form:
`AsyncStreamResponse` in `async def` handlers and `SyncStreamResponse` in
plain `def` handlers, in both execution modes. Both have the same
`prepare()`, `write()` and `write_eof()`; the async class awaits them, the
sync class blocks.

```python
from wirehawk.web import AsyncStreamResponse, Request, SyncRequest, SyncStreamResponse


@app.get("/report.csv")
async def report(request: Request) -> AsyncStreamResponse:
    resp = AsyncStreamResponse(content_type="text/csv")
    await resp.prepare(request)  # runs the on_response_prepare hooks, sends the head
    async for row in rows():
        await resp.write(row)  # waits while the client is slow to read
    await resp.write_eof()  # optional: write_eof(trailers={...})
    return resp


@app.get("/export.csv")
def export(request: SyncRequest) -> SyncStreamResponse:
    resp = SyncStreamResponse(content_type="text/csv")
    resp.prepare(request)
    for row in sync_rows():
        resp.write(row)  # blocks this worker thread while the client is slow to read
    resp.write_eof()
    return resp
```

Both classes behave the same:

- Without a `Content-Length` header the body is chunked on HTTP/1.1; with one,
  the declared length is enforced. HTTP/2 and HTTP/3 stream the same way.
- `prepare()` runs the `on_response_prepare` hooks once; calling it again does
  nothing. `write()` before `prepare()` and after `write_eof()` raise
  `RuntimeError`; empty writes are skipped and `write_eof()` is idempotent.
- Return the response from the handler. If the handler did not call
  `write_eof()`, the server writes any `content=` and finishes the response
  (for a sync handler behind async middlewares, on the event loop).
- An exception after `prepare()` is too late for an error page: the server
  drops the exchange (see [request limits](requests.md), "Aborting a request").
- Writes are flow controlled: `write()` returns once the chunk was handed
  over, waiting while the client is slow.

A blocked `SyncStreamResponse.write()` holds its worker thread, and the pool
of handler threads is finite (`execution.handler_threads`, by default
`min(32, CPU count + 4)`). A client that stops reading keeps the thread until
`timeouts.write` expires (60 seconds by default), so a few stalled readers can
use up the pool and delay every other sync handler. For slow or untrusted
readers, stream from an `async def` handler: a waiting `await write()` holds
no thread.

`prepare()` takes the request of its own form: `AsyncStreamResponse.prepare()`
with a `SyncRequest` raises `TypeError` ("use SyncStreamResponse in sync
handlers"), and `SyncStreamResponse.prepare()` with a `Request` raises
`TypeError` ("use AsyncStreamResponse in async handlers").

Only streaming by hand is form-specific. Any response may be returned from
either kind of handler and the server sends it: `Response`, `json_response()`,
`FileResponse`, `EventSourceResponse`, a plain `StreamResponse(content=...)`,
and an unprepared `AsyncStreamResponse` or `SyncStreamResponse`.
`StreamResponse` is the common base of every response class and the type for
annotations that accept any response (handlers, middlewares, views,
`on_response_prepare` hooks, access log formatters). It has no `prepare()`,
`write()` or `write_eof()`, and neither do the complete responses
(`Response`, `FileResponse`, `EventSourceResponse`), which derive from it
directly: to send a body by hand, use the streaming class of the handler's form.

### Migrating to `AsyncStreamResponse` / `SyncStreamResponse`

- Manual async streaming moved from `StreamResponse` to `AsyncStreamResponse`
  (same async `prepare()`, `write()` and `write_eof()`). There is no alias:
  `StreamResponse(...).prepare()` is an `AttributeError`.
- `SyncStreamResponse` is new: the same methods, blocking, for `def` handlers.
- `StreamResponse` is now the form-neutral base. Annotations such as
  `-> StreamResponse` on handlers and middlewares and
  `response: StreamResponse` in hooks and access log formatters keep working,
  as does returning `StreamResponse(content=...)`.
- `Response`, `FileResponse` and `EventSourceResponse` no longer have
  `prepare()` / `write()` / `write_eof()` (aiohttp lets you prepare a
  `Response` by hand). Return them, or stream with `AsyncStreamResponse` or
  `SyncStreamResponse`.
- The server's internal `send_async()` / `send_sync()` hooks on the response
  classes are private now (`_send_async()` / `_send_sync()`); don't call them.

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
streamed response (`AsyncStreamResponse.write()` or `SyncStreamResponse.write()`) or reading
the request body raises `ConnectionClosedError`. A generator or async generator passed as
`StreamResponse(content=...)` stops at the first failed write and is closed
right away, so its `finally` blocks run.
