# Request limits and state

## Body size limits

Request bodies are capped by `ServerLimits.max_body_size` (64 MiB; 0 =
unlimited). A route can set its own cap, higher or lower, and a middleware
or handler can change it per request before the body is first read:

```python
from wirehawk.web import Application, Request, Response, StreamResponse
from wirehawk.web.middleware import AsyncHandler

app = Application()


@app.post("/upload", max_body_size=512 * 1024 * 1024)  # add_route and add_view also accept max_body_size
async def upload(request: Request) -> Response:
    size = 0
    async for chunk in request.iter_chunks():
        size += len(chunk)
    return Response(text=str(size))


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

## Streaming request bodies

`await request.read()` / `text()` / `json()` / `post()` buffer the whole body
(capped by `request.max_body_size`). The same cap applies to streaming reads.
To stream the body, use `request.content`,
an aiohttp-style reader shared with `read()` and `iter_chunks()` (each one
continues where the others stopped):

```python
import asyncio

from wirehawk.web import Application, HTTPBadRequest, Request, Response

app = Application()


@app.post("/ingest")
async def ingest(request: Request) -> Response:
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
