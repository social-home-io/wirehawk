# Request limits and state

## Body size limits

Request bodies are capped by `ServerLimits.max_body_size` (64 MiB; 0 =
unlimited). A route can set its own cap, higher or lower, and a middleware
or handler can change it per request before the body is first read:

```python
from wirehawk.web import Application, AsyncStreamResponse, AsyncRequest, Response, StreamResponse
from wirehawk.web.middleware import AsyncHandler

app = Application()


@app.post("/upload", max_body_size=512 * 1024 * 1024)  # add_route and add_view also accept max_body_size
async def upload(request: AsyncRequest) -> Response:
    size = 0
    async for chunk in request.iter_chunks():
        size += len(chunk)
    return Response(text=str(size))


async def per_user_cap(request: AsyncRequest, handler: AsyncHandler) -> StreamResponse:
    if request.headers.get("x-plan") == "free":
        request.set_max_body_size(1024 * 1024)  # RuntimeError once the body was read
    return await handler(request)
```

The cap is enforced natively when the body is read, on HTTP/1.1, HTTP/2 and
HTTP/3 alike: the read raises `HTTPRequestEntityTooLarge`, for a declared
`Content-Length` above the cap before a byte of the body is handed to the
handler, otherwise once the body grows past it. Uncaught, it is the
[413 response](#request-body-limits); a handler or
middleware may also catch it and answer itself. On HTTP/1.1 the connection
closes after the response, and a body whose
declared length is over the server-wide cap is held back unread until the
first read, with no `100 Continue` before it; if the handler never reads it,
the connection closes after the response. Raising the cap never makes the
server buffer more than `body_high_water` (or the HTTP/2 and HTTP/3
flow-control window) ahead of the handler, unless the route
[waits for the complete body](body-delivery). Unrouted
requests keep the server-wide cap; a handler that never reads the body is
not affected by it. A server runs one `Application`, so the application-wide
default is its `ServerLimits.max_body_size`.

How long a read waits for a client that stops sending is
[another setting](#timeouts) of the server, route or request.

## Streaming request bodies

`await request.read()` / `text()` / `json()` / `post()` buffer the whole body
(capped by `request.max_body_size`). The same cap applies to streaming reads.
A read through `request.content` or `request.multipart()` that exceeds the
cap raises `HTTPRequestEntityTooLarge` too, and so does every later read.

To stream the body, use `request.content`,
an aiohttp-style reader shared with `read()` and `iter_chunks()` (each one
continues where the others stopped):

```python
import asyncio

from wirehawk.web import Application, HTTPBadRequest, AsyncRequest, Response

app = Application()


@app.post("/ingest")
async def ingest(request: AsyncRequest) -> Response:
    if not request.can_read_body:  # no body, or already read; see also request.body_exists
        raise HTTPBadRequest(text="body required")
    try:
        magic = await request.content.readexactly(4)  # read(n), readany(), iter_any() too
    except asyncio.IncompleteReadError as exc:  # the body ended first; exc.partial holds it
        raise HTTPBadRequest(text="short body") from exc
    async for chunk in request.content.iter_chunked(64 * 1024):  # 64 KiB chunks, the last may be shorter
        ...
    return Response(text="ok")
```

Reads are cancel-safe: `await asyncio.wait_for(request.content.readany(), 10)`
(a slow-sender guard) that times out loses no data, and bytes a cancelled
`readexactly()` had collected are returned by the next read.
`request.can_read_body` turns `False` once `Content-Length` bytes were read
or after a 413. Both readers report `at_eof()` before the first read for
a known empty body. For a stream without a declared length, that means
the protocol has received the end of the stream without any body bytes.
Until then the stream may still deliver data. For a nonempty chunked body,
a read returning `b""` signals EOF.
Checking `request.body_exists`, `request.can_read_body` or
`request.content.at_eof()` leaves the body untouched, so middleware can
still call `request.set_max_body_size()` before the first read.

## Multipart uploads

`request.multipart()` streams a `multipart/*` body part by part, so an upload
never has to fit in memory. The request cap includes multipart headers and
boundaries. Enforce any additional per-part limits while reading:

```python
from wirehawk.web import Application, HTTPRequestEntityTooLarge, AsyncRequest, Response

app = Application()
MAX_UPLOAD = 10 * 1024 * 1024  # 10 MiB per file


@app.post("/upload")
async def upload(request: AsyncRequest) -> Response:
    reader = await request.multipart()  # max_parts=1000, max_part_headers=32, max_part_header_size=8 KiB
    while (part := await reader.next()) is not None:  # or: async for part in reader
        if part.name != "file":
            continue  # reader.next() skips any unread data
        total = 0
        while chunk := await part.read_chunk(64 * 1024):
            total += len(chunk)
            if total > MAX_UPLOAD:
                raise HTTPRequestEntityTooLarge()
            ...  # write chunk somewhere
    return Response(text="stored")
```

Parts have `name`, `filename`, `headers`, `read_chunk(n)`, `read()`,
`text()` and `release()`; only `read_chunk()` is cancel-safe, so use it under
timeouts. `filename` (from `filename*` when given, RFC 8187; `name*` is
ignored, as RFC 7578 forbids it) is exactly what the client sent: it may contain `../`, `C:\` or any other
characters, so never use it as a path. A malformed body (bad boundary,
missing final boundary, oversized or invalid part headers, malformed
`Content-Disposition`) raises `MultipartError`, a `ValueError` that answers
400 when not caught. Blocking handlers get the same API without `await`
(`request.content` is a `SyncBodyReader`, `request.multipart()` a
`SyncMultipartReader` of `SyncBodyPartReader` parts; async handlers get an
`AsyncBodyReader`, an `AsyncMultipartReader` and `AsyncBodyPartReader` parts).
`BodyReader`, `MultipartReader` and `BodyPartReader` are their common bases
for annotations. `request.post()` parses forms with the same parser.

`async def` and `def` code share the body of a request: if an `async def` login or
middleware reads a part of `request.content`, a `def` handler behind it reads on from
there, and the other way round. They must not read at the same time, which can happen if a
middleware stops waiting for a `def` handler: its thread goes on.

A blocking handler can iterate over the same parts and chunks using
ordinary `for` and `while` loops. This example uses the same per-file limit.

```python
from wirehawk.web import SyncRequest


@app.post("/upload-sync")
def upload_sync(request: SyncRequest) -> Response:
    for part in request.multipart():
        if part.name != "file":
            continue
        total = 0
        while chunk := part.read_chunk(64 * 1024):
            total += len(chunk)
            if total > MAX_UPLOAD:
                raise HTTPRequestEntityTooLarge()
            ...  # write chunk somewhere
    return Response(text="stored")
```

## Aborting a request

`request.abort()` (on `AsyncRequest` and `SyncRequest`, from handlers or
middlewares, before or after `prepare()`, from any thread) drops the exchange
without sending (or finishing) a response, e.g. for a reader that stalls
mid-body. HTTP/1.x closes the connection (FIN; unsent bytes are discarded,
like aiohttp's `request.transport.close()`; a body delimited only by the
connection closing, as on HTTP/1.0 without `Content-Length`, ends with a RST
instead so it never reads as complete; with pipelining, an earlier response
not yet written, or after a RST one still in the socket's send buffer, is
lost too), HTTP/2 resets the stream (`RST_STREAM`
`INTERNAL_ERROR`) and HTTP/3 resets and stops it (`H3_INTERNAL_ERROR`); other
requests on an HTTP/2 or HTTP/3 connection go on unless you pass
`connection=True` (`GOAWAY` / `CONNECTION_CLOSE`). The first call counts (a
later `connection=True` does not escalate). Chunks of a response's `content=`
that were [handed over ahead](server.md#streamed-content) are sent first, for
at most 5 seconds if the client doesn't take them. Once the complete response was
handed over (`write_eof()` returned) `abort()` does nothing; an abort racing
that completion from another thread is best effort (it may be reported as
aborted although the client got the whole response).

An abort before response preparation skips `on_response_prepare` hooks, even
if the handler then tries to send a response.

After an abort the handler's return value is ignored and `request.aborted` is
true. The access log line has the word `aborted` where the numeric status
would be (`10.0.0.1 "GET /blob HTTP/2" aborted 12.345ms`); exchanges the
server drops itself, such as a handler failing after its response started or
a complete response returned after a stream was prepared (see
[streaming responses](server.md)), are logged the same way. This also
applies when cancellation interrupts the server while it sends an error page.

```python
@app.get("/blob")
async def blob(request: AsyncRequest) -> StreamResponse:
    resp = AsyncStreamResponse(headers={"Content-Length": str(size)})
    await resp.prepare(request)
    try:
        async with asyncio.timeout(30):
            async for chunk in source():
                await resp.write(chunk)
    except TimeoutError:
        request.abort()  # the client sees a truncated body, never a complete one
        return resp
    await resp.write_eof()
    return resp
```

To learn that the client dropped the request, see
[client disconnects](client-disconnects): `request.disconnected`, and
cancellation of `async def` handlers.

## Typed state keys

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


async def auth(request: AsyncRequest, handler: AsyncHandler) -> StreamResponse:
    request[USER] = await authenticate(request)
    return await handler(request)


@app.get("/me")
async def me(request: AsyncRequest) -> Response:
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
`app.state.get(key, default)`. State is not frozen at startup (routes are, see
[changing routes](runtime-routes)):
set it before `run()` or in `on_startup` hooks, and treat it as read-only
while serving, since handlers run concurrently on threads and worker
processes each have their own copy. Typing note: `app.state` /
`request.state` are now keyed by `str | AppKey[Any]` /
`str | RequestKey[Any]`, so they no longer match a parameter annotated
`dict[str, Any]` (use `Mapping[Any, Any]`); `update()` and `|=` do not
check values against typed keys. `app.get(KEY)` (aiohttp's state getter)
raises `TypeError`: route paths must be strings.

(current-request)=
## The current request

A helper deep in the application, such as a policy check or a log filter, can find
the request without getting it passed through every call. Turn this on with
`Application(request_context=True)` and call `current_request()`:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.web import Application, AsyncRequest, HTTPForbidden, RequestKey, Response, current_request

TENANT: RequestKey[str] = RequestKey("tenant")


def require_tenant(tenant: str) -> None:
    if current_request().get(TENANT) != tenant:
        raise HTTPForbidden()


app = Application(request_context=True)


@app.get("/reports/{tenant}")
async def report(request: AsyncRequest) -> Response:
    request[TENANT] = request.headers.get("X-Tenant", "")
    require_tenant(request.match_info["tenant"])
    return Response(text="report")
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.web import Application, HTTPForbidden, RequestKey, Response, SyncRequest, current_request

TENANT: RequestKey[str] = RequestKey("tenant")


def require_tenant(tenant: str) -> None:
    if current_request().get(TENANT) != tenant:
        raise HTTPForbidden()


app = Application(request_context=True)


@app.get("/reports/{tenant}")
def report(request: SyncRequest) -> Response:
    request[TENANT] = request.headers.get("X-Tenant", "")
    require_tenant(request.match_info["tenant"])
    return Response(text="report")
```

:::
::::

It works the same in the `AUTO` and `THREADED` modes, in middlewares,
[`verify` and `authorize`](authentication.md), handlers, `on_response_prepare` hooks
and generators that produce a response body. The result is the object which that code
was called with: an `AsyncRequest` in `async def` code, a `SyncRequest` in a plain
handler, also behind async middlewares. The annotation is their base `Request`, so
check with `isinstance()` before reading the body.

**Outside a request**, `current_request()` raises `RuntimeError`: in lifecycle hooks,
in threads and tasks of your own that no request started, and always without
`request_context=True`. The access log formatter runs after the request; use its
argument instead.

**The end:** the request is the current one until its response was sent, its WebSocket
session ended, or it failed or was cancelled. Cleanup code of a cancelled handler still
finds it. Threads can't be cancelled, so a plain handler that runs on after its request
was cancelled finds it until it returns.

**Background tasks:** a task started with `asyncio.create_task()` and code run with
`asyncio.to_thread()` inherit the current request, but only until it ends. After that,
`current_request()` raises `RuntimeError` there, and a long-running task doesn't keep
the request in memory. The end can come at any `await`, so read what the task needs
first and pass it as an argument:

```python
@app.post("/orders")
async def order(request: AsyncRequest) -> Response:
    tasks.add(task := asyncio.create_task(send_receipt(user=request[USER])))  # not current_request() in there
    task.add_done_callback(tasks.discard)
    return Response(status=202)
```

In a plain handler behind async middlewares, what it started loses the request as soon
as the handler returns. New threads (`threading.Thread`, `ThreadPoolExecutor`) don't
inherit the current request on most Python builds. Run their code with
`contextvars.copy_context().run` if it needs the request while the handler waits.
