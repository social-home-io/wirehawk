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
boundaries. To store an upload, [save it to a file](saving-uploads). To work with
the data yourself, enforce any additional per-part limits while reading:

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
            ...  # hash it, scan it, pass it on
    return Response(text="done")
```

Parts have `name`, `filename`, `headers`, `read_chunk(n)`, `read()`,
`text()`, `save()` and `release()`; only `read_chunk()` is cancel-safe, so use it under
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
            ...  # hash it, scan it, pass it on
    return Response(text="done")
```

(saving-uploads)=
## Saving uploads

`part.save(path)` and `request.save_body(path)` write an upload to a file as it arrives:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
import uuid
from pathlib import Path

from wirehawk.web import Application, AsyncRequest, Response, json_response

app = Application()
UPLOADS = Path("uploads")
UPLOADS.mkdir(exist_ok=True)
MAX_UPLOAD = 200 * 1024 * 1024


@app.post("/photos", max_body_size=2 * MAX_UPLOAD)
async def add_photos(request: AsyncRequest) -> Response:
    saved = {}
    async for part in await request.multipart():
        if part.filename is not None:
            name = uuid.uuid4().hex  # never part.filename: the client chose that
            saved[name] = await part.save(UPLOADS / name, max_size=MAX_UPLOAD)
    return json_response(saved)


@app.put("/backup", max_body_size=8 * 1024**3, body_total_timeout=3600)
async def backup(request: AsyncRequest) -> Response:
    size = await request.save_body(UPLOADS / "backup.tar", replace=True)
    return Response(text=f"{size} bytes")
```

:::

:::{tab-item} Sync
:sync: sync

```python
import uuid
from pathlib import Path

from wirehawk.web import Application, Response, SyncRequest, json_response

app = Application()
UPLOADS = Path("uploads")
UPLOADS.mkdir(exist_ok=True)
MAX_UPLOAD = 200 * 1024 * 1024


@app.post("/photos", max_body_size=2 * MAX_UPLOAD)
def add_photos(request: SyncRequest) -> Response:
    saved = {}
    for part in request.multipart():
        if part.filename is not None:
            name = uuid.uuid4().hex  # never part.filename: the client chose that
            saved[name] = part.save(UPLOADS / name, max_size=MAX_UPLOAD)
    return json_response(saved)


@app.put("/backup", max_body_size=8 * 1024**3, body_total_timeout=3600)
def backup(request: SyncRequest) -> Response:
    size = request.save_body(UPLOADS / "backup.tar", replace=True)
    return Response(text=f"{size} bytes")
```

:::
::::

Both return the number of bytes.

- **No half-written files.** The upload goes to a hidden file in the same directory, which
  gets its name once it is complete. If the client leaves, a limit is exceeded, the disk is full or the
  handler is cancelled, that file is removed. Only a killed process or a power failure can leave
  one behind. To delete such `.wirehawk-*.part` files at startup, look at their age: other
  [worker processes](server.md) may be writing theirs. On a file system without hard links, a new file shows up empty for a moment
  before it is complete.
- **`max_size`** limits this file. One byte more raises `HTTPRequestEntityTooLarge`, a 413. A body whose
  `Content-Length` is larger is refused before it is read. After a part that was too
  large, you can go on with the next one. `max_body_size` limits the whole request as always, so
  raise it on routes for large files.
- **An existing file** is a `FileExistsError`, usually before the upload is read. With
  `replace=True` the new file takes its place in one step. On Linux and macOS, whoever has the old one open can go on
  reading it. If the handler is cancelled during that very last step, the complete new file can be in place already.
- **Permissions of a replaced file** stay as they were for its owner, its group and everyone else. Other bits (setuid,
  setgid, sticky) and ACLs are not copied. Owner and group are those that any new file gets in that directory. If that
  is another group, its members and everyone else get only the access that the old group and everyone else both had.
  The same goes for a file system that refuses to set permissions, less what the umask takes away. A symlink is
  replaced itself, not the file it points to, and the new file gets the permissions of any new file.
- **A full disk**, a missing directory or missing permissions are an `OSError` with the usual
  `errno` and your path as its `filename`. If nothing catches it, the client gets a 500.
- **Memory** stays small: if the disk is slower than the client, the client has to wait. In an
  `async def` handler, threads of the event loop's default executor write the file, which `asyncio.to_thread()` uses, too. If many uploads at a time go to
  a slow disk, give the loop a larger one with `loop.set_default_executor()`. A `def` handler writes the file itself.
- **What was read already** is not in the file. If nothing is left, that is a `RuntimeError`, since an empty
  file would look like an empty upload. A body that `request.read()` returned is kept, and is saved whole.
- A new file has the permissions that `open()` would give it, from the start of the upload. If others must not read it,
  save it in a directory that they can't enter. The file is not flushed to the disk
  (`fsync`), so a power failure can still lose an upload that was just saved.

(upload-digest)=
### A hash of the upload

To find duplicates, to store files by their content or to compare with a checksum that the client sent, pass a new hash
object as `digest`. It is updated with what is written, by the same thread, so nothing is read twice.
This stores each file under its SHA-256:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
import hashlib
import os
import uuid
from pathlib import Path

from wirehawk.web import Application, AsyncRequest, Response

app = Application()
FILES = Path("files")
FILES.mkdir(exist_ok=True)


@app.post("/files", max_body_size=200 * 1024 * 1024)
async def add_file(request: AsyncRequest) -> Response:
    digest = hashlib.sha256()
    new = FILES / f"{uuid.uuid4().hex}.new"
    await request.save_body(new, digest=digest)
    name = digest.hexdigest()
    try:
        os.replace(new, FILES / name)  # the same content again takes the place of the first
    except OSError:
        new.unlink()
        raise
    return Response(text=name)
```

:::

:::{tab-item} Sync
:sync: sync

```python
import hashlib
import os
import uuid
from pathlib import Path

from wirehawk.web import Application, Response, SyncRequest

app = Application()
FILES = Path("files")
FILES.mkdir(exist_ok=True)


@app.post("/files", max_body_size=200 * 1024 * 1024)
def add_file(request: SyncRequest) -> Response:
    digest = hashlib.sha256()
    new = FILES / f"{uuid.uuid4().hex}.new"
    request.save_body(new, digest=digest)
    name = digest.hexdigest()
    try:
        os.replace(new, FILES / name)  # the same content again takes the place of the first
    except OSError:
        new.unlink()
        raise
    return Response(text=name)
```

:::
::::

- `part.save()` takes it, too, for the data of that part. Without `digest`, nothing is hashed.
- **Any object with an `update()`** that takes bytes will do, such as those of `hashlib` and `hmac`. An algorithm's name
  and an `async def update()` are a `TypeError`.
- **After an error or a cancellation**, the hash object has a part of the data, and a thread may still be updating it. Don't use it.
- What was read before saving is not in the file, so it is not in the hash either.

To compare with a checksum, save the file under another name first, in the same directory. With `replace=True` and the
final name, the old file would be gone by the time you compare:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
import hashlib
import hmac
import os
from pathlib import Path
from uuid import uuid4

from wirehawk.web import Application, AsyncRequest, HTTPBadRequest, Response

app = Application()
BACKUP = Path("backup.tar")


@app.put("/backup", max_body_size=8 * 1024**3, body_total_timeout=3600)
async def backup(request: AsyncRequest) -> Response:
    digest = hashlib.sha256()
    new = BACKUP.with_name(f"{uuid4().hex}.new")
    await request.save_body(new, digest=digest)
    try:
        expected = request.headers.get("X-Checksum-SHA256", "")
        if not hmac.compare_digest(digest.hexdigest().encode(), expected.lower().encode()):
            raise HTTPBadRequest(text="wrong checksum")
        os.replace(new, BACKUP)
    finally:
        new.unlink(missing_ok=True)
    return Response(status=204)
```

:::

:::{tab-item} Sync
:sync: sync

```python
import hashlib
import hmac
import os
from pathlib import Path
from uuid import uuid4

from wirehawk.web import Application, HTTPBadRequest, Response, SyncRequest

app = Application()
BACKUP = Path("backup.tar")


@app.put("/backup", max_body_size=8 * 1024**3, body_total_timeout=3600)
def backup(request: SyncRequest) -> Response:
    digest = hashlib.sha256()
    new = BACKUP.with_name(f"{uuid4().hex}.new")
    request.save_body(new, digest=digest)
    try:
        expected = request.headers.get("X-Checksum-SHA256", "")
        if not hmac.compare_digest(digest.hexdigest().encode(), expected.lower().encode()):
            raise HTTPBadRequest(text="wrong checksum")
        os.replace(new, BACKUP)
    finally:
        new.unlink(missing_ok=True)
    return Response(status=204)
```

:::
::::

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
or of `write()` that were [handed over ahead](server.md#streamed-content) are sent first, for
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
[client disconnects](client-disconnects): `request.disconnected`, `request.wait_disconnected()` and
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

**Context variables of your own** work the same way, without `request_context=True`: what a login, a middleware or a
handler sets with `ContextVar.set()` ends with its request, in both execution modes. The next request doesn't see it,
even on the same thread. Within the request, what comes later sees it: a handler what the login (`verify`, `authorize`)
and the `claim` of a [signed request](signed-requests.md) set, and the middlewares around it what all of these set.
That holds for `async def` and `def` in any combination. But call `ContextVar.reset()` only in the function that called
`set()`: in the default execution mode, `def` functions run in threads, each in a copy of the context, and a token is
good only in its own.
