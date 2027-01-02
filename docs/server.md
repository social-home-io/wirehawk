# HTTP server

## Routes and WebSockets

See [WebSockets](websockets.md) for receive timeouts, heartbeat settings and close codes.

```python
from wirehawk.web import Application, AsyncRequest, Response, SyncRequest, json_response

app = Application()


@app.get("/hello/{name}")
async def hello(request: AsyncRequest) -> Response:  # async handler
    return Response(text=f"hello {request.match_info['name']}")


@app.post("/report")
def report(request: SyncRequest) -> Response:  # blocking handler: runs on worker threads
    return json_response({"bytes": len(request.read())})


@app.websocket("/ws")
async def ws(request: AsyncRequest) -> None:  # HTTP/1.1 upgrade or HTTP/2 extended CONNECT
    sock = await request.websocket(subprotocols=["chat"])
    async for msg in sock:
        if isinstance(msg.data, str):  # TEXT; BINARY messages carry bytes
            await sock.send_text(msg.data)


app.run()
```

For an explicit method, import `HTTPMethod` from `wirehawk.web` and use
`app.add_route(HTTPMethod.GET, path, handler)` or `@app.route(HTTPMethod.GET, path)`.
For extension methods, use `app.add_route("PROPFIND", "/dav", handler)` or
`@app.route("PROPFIND", "/dav")`. The same method strings work with
`app.router.add_route` and `RouteTableDef.route`, for both blocking and async
handlers. Registration accepts any nonempty RFC 9110 token and raises
`ValueError` for invalid names, including whitespace, separators and non-ASCII
characters. Route definitions and registered routes store uppercase strings.
Send the uppercase spelling on the wire because method matching is case-sensitive.
`"*"` matches any method that reaches the router. If only `PROPFIND` is
registered on a path, a GET receives `405` with `Allow: PROPFIND`.

The protocol determines which methods reach the router.

- HTTP/1.1 uses llhttp. It accepts `GET`, `HEAD`, `POST`, `PUT`, `PATCH`,
  `DELETE`, `OPTIONS`, `TRACE` and the following extensions for ordinary requests.
  Unknown methods such as `X-CUSTOM` receive `400` before routing, even on a
  wildcard path.

  ```text
  ACL BIND CHECKOUT COPY LINK LOCK MERGE MKACTIVITY MKCALENDAR MKCOL MOVE
  M-SEARCH NOTIFY PROPFIND PROPPATCH PURGE QUERY REBIND REPORT SEARCH SOURCE
  SUBSCRIBE UNBIND UNLINK UNLOCK UNSUBSCRIBE
  ```

- HTTP/2 and HTTP/3 accept arbitrary method tokens, including `X-CUSTOM`.
  The server supports `CONNECT` only as extended CONNECT on these protocols.

For [class-based views](views.md), explicitly declare extensions on the
view class, for example `extra_methods = frozenset({"PROPFIND", "MKCOL"})`,
and define `propfind` and `mkcol` handlers. This applies to both view forms.

`HTTPMethodNotAllowed.method` and the members of `.allowed` are uppercase strings
even when you pass enum members. The `Allow` header lists the normalized methods
in sorted order.

Routes match the path segment by segment. `{param}` takes one segment,
`{param:regex}` what the regular expression matches, also across slashes. Each
segment is percent-decoded, and an encoded slash (`%2F`) is part of its
segment, never a separator: `/admin%2Flogin` doesn't match `/admin/login`, and
`/item/a%2Fb` gives `match_info["id"] == "a/b"` for `/item/{id}`. So **a
parameter can hold any character, including `/`**: check it before you use it in
a file path. In a regular expression, `/` stands for a separator; `.` and `[^/]`
also match an encoded slash. Static file routes never match a path with one.

`request.path` is decoded as a whole and doesn't show the difference:
`/public%2Fx/secrets` reads `/public/x/secrets` there, but can match
`/{tenant}/secrets`. A middleware that decides by path, such as one that skips
authentication, should look at `request.match_info.route` instead. An
[`AuthConfig`](authentication.md) does.

(strict-paths)=
If your application has no use for such paths, refuse them all with
`ServerConfig(strict_paths=True)`. A request is then answered with 404, before
any middleware or handler runs, if its path has

- an encoded slash or a backslash (`%2F`, `%5C`, `\`),
- an empty segment (`//`), which static file routes skip, or
- a `.` or `..` segment, also percent-encoded (`%2e%2e`).

The path is decoded once for this, as for routing, and the query is not
checked. Like any 404, it goes through `on_response_prepare`
and the access log. The option is off by default, because a path such as
`/files/a%2Fb` is valid and some APIs use it. It is on in
[`HardenedServerConfig`](security-profile.md).

`request.headers` has the headers as text. `request.raw_headers` is a list of
`(name, value)` pairs in bytes, names in lower case and values as sent, for code that
passes them on in this shape or computes a signature over them. What a middleware changes in
`request.headers` is changed in `request.raw_headers` as well; a value with characters outside of Latin-1 then is a `UnicodeEncodeError`. Both are the same
in `AsyncRequest` and `SyncRequest`.

Also included: routing with `{param}` / `{param:regex}`, middlewares,
`AsyncStreamResponse` / `SyncStreamResponse`, `FileResponse` (ETag,
Last-Modified, Range), safe static
files, Server-Sent Events, multipart forms, cookies, lifecycle hooks and
graceful shutdown.

(file-responses)=
### File responses

Native threads read the files of `FileResponse`, including static files and
ranges, for `async def` and `def` handlers alike. The content doesn't pass
through Python, and a slow disk never holds up the event loop or the I/O threads.
Over HTTP/1.x without TLS these threads send it with `sendfile()` on Linux and
macOS, from the page cache to the socket. With TLS, HTTP/2 and HTTP/3
they read it in parts for the connection, one part ahead of the client.
`ExecutionConfig(file_threads=8)` sets how many there are per server process.
The default is 4, started on demand; a client that reads slowly occupies none
of them. More threads help if many files come from a slow disk or a network file
system. Files on a file system without `sendfile()` support are read and
sent by the same threads, too.

[Several ranges](file-conditions) of a file in one response go the same way, one after the other.

On Linux, the kernel can also encrypt large files for `sendfile()`: see
[kernel TLS](kernel-tls), an experimental option.

In `AUTO` mode, static files (`add_static()`, or a route with a `StaticFiles` handler) are
found by native threads of their own, and the event loop sends the response. A static file
takes no handler thread, and `on_response_prepare` hooks for it run on the event loop.
These threads also read the files of up to 256 KiB, so for many small files on a slow disk
raise `handler_threads`, not `file_threads`: it is the limit for them, too. They start on demand. With
`follow_symlinks=True`, and for a subclass of `StaticFiles` with its own rules, a static
file is handled like any `def` handler.

On Linux, a static file in nested directories is found with `openat2()`, which opens them in one system
call. This is automatic. Where the call is missing or blocked (macOS, most Linux kernels before 5.6, some seccomp filters,
systemd's `RestrictSUIDSGID=`), the directories are opened one by one, with the same result:
neither way follows a symlink or leaves the directory.

A static file that is replaced on disk after it was found is still sent whole, as it was then and
with its own `ETag`. (Only for a request with `If-None-Match` or `If-Modified-Since` that needs the file after
all, it is opened again.)

(file-conditions)=
`FileResponse` and static files answer conditional requests as RFC 9110 describes, in both server forms:

- `If-None-Match` and `If-Modified-Since` get a 304 if the client's copy is current. `If-Match` and
  `If-Unmodified-Since` get a 412 if the file is another one than the client expects.
- `Range` selects parts of the file for a GET request with status 200. One range gets that part with `Content-Range`,
  several get a `multipart/byteranges` response with the parts in the order of the request. Ranges outside the file are
  left out: if one is left, it is sent like a single one, and if none is left, the answer is a 416.
- `Range` is ignored, and the client gets the whole file, if a range is malformed, if there are more than 32, or if several
  are longer than the file together, so that overlapping ranges can't multiply the traffic. `If-Range` needs the same
  strong `ETag` or exactly the same date.
- Ranges of a response with `Content-Encoding` are parts of the coded file. The header stays on the response, also with
  several ranges. A part can't be decoded alone: the client needs the coded file up to there, too.
- An `ETag` or `Last-Modified` that you set on a `FileResponse` is sent and compared instead of that of the file. Change it
  whenever the content changes, or clients keep the old file.
- Conditions only apply to GET and HEAD, and to responses with a 2xx status: an error page sent with
  `FileResponse("404.html", status=404)` always has its body.

The `ETag`, the length and the content always belong to the same file, also if it is replaced while the
response is prepared. To replace a file safely, write a new one and rename it: a file that is changed in place may be sent
half old and half new.

When an `on_response_prepare` hook changed `Content-Length`, `FileResponse` streams the file through the
[regular-file reader](file-streaming) that client uploads use, too.
It reads one chunk at a time and waits for the transport before requesting
another.

Set `ServerConfig(file_chunk_size=512 * 1024)` to read up to
512 KiB at a time in both server forms. The default is 1 MiB. An explicit
`chunk_size` on `FileResponse`, `StaticFiles` or `Application.add_static()`
overrides the server setting. Sizes are positive integers in bytes.
While the client is slow, a file response holds about one chunk of the file in
memory, besides the send buffer of an HTTP/3 connection. Smaller chunks reduce
the memory per response. With `sendfile()` the
chunk size only limits a single system call.
Responses of at most 256 KiB can be sent inline if they fit in one chunk.

A request for a directory gets its index file (`index="index.html"` by default). Without a slash at the end of
the URL, it is redirected with a 301 to the one with the slash first, and the query is kept: a relative link such as
`href="style.css"` in the page would otherwise point to the directory above. The `Location` is relative
(`./docs/`), so it also works behind a proxy that strips a prefix. Requests with a [signed link](signed-links.md) are not
redirected, as the link is only valid for its own path. A directory without an index file is a 404, as is every
directory with `index=None`. A subclass that overrides `resolve()` decides itself.

Set `cache_control` on `app.add_static()`, `update.add_static()` or `StaticFiles`
to send a `Cache-Control` header for a directory in either server form.
The default (`None`) adds no header. Conditional requests still use ETags and
modification times. HEAD, partial responses and 304 responses carry the same
policy as a full download. If a file has a cache policy, an unsatisfiable
range request (416) gets `Cache-Control: no-store` instead.

```python
app.add_static("/assets", "dist/hashed", cache_control="public, max-age=31536000, immutable")
app.add_static("/local", "www", cache_control="private, no-cache")
```

(precompressed-files)=
#### Precompressed files

`CompressionConfig` doesn't compress files. If your build writes compressed files next to the originals, as
many frontend tools do, name their codings in `precompressed`, the preferred one first. It works the same in
both server forms:

```python
app.add_static("/ui", "dist", precompressed=("br", "gzip"))
```

A client that accepts Brotli then gets `app.js.br` for `/ui/app.js`, with `Content-Encoding: br`; another one
`app.js.gz` or `app.js`. The codings are `br` (`.br`), `gzip` (`.gz`) and `zstd` (`.zst`).

- The original has to be there as well: without it the answer is a 404. The content type is that of the original.
- Every variant has its own `ETag`, and all files of the directory get `Vary: Accept-Encoding`, for the caches on the way.
- A range is a part of the compressed file, so that a client can go on with a download. A client that decompresses by
  itself, such as `curl --compressed`, can't decode it: it should ask for one with `Accept-Encoding: identity`.
- Several ranges are parts of the original, which every client can use. They are parts of the compressed file if the request
  shows that the client has some of it: with its `ETag` in `If-Range`, `If-Match` or `If-None-Match`, or with a date in
  `If-Range` or `If-Unmodified-Since`. If the original has changed since or is shorter than the ranges together, all of
  it is sent, not compressed. A cache in front of the server may instead answer from the compressed file that it
  has stored.
- Times aren't compared: write the compressed files again whenever an original changes, or remove them. Otherwise clients
  keep getting the old content.
- The same rules apply as for other files: a compressed file that is a symlink is passed over. With
  `follow_symlinks=True` they are looked for next to the file that the link leads to.
- It is off by default (`()`), because each request looks for up to one more file per coding that the client accepts.
  A subclass that overrides `resolve()` can't use it.

The `Content-Type` comes from Python's `mimetypes`, which also reads the tables of the system, such as
`/etc/mime.types`. So it can differ between machines: `.ts` is a Qt translation file on Debian, not a video segment.
Set `content_types` for the extensions that matter to you, in either server form:

```python
app.add_static("/hls", "segments", content_types={".ts": "video/mp2t", ".m3u8": "application/vnd.apple.mpegurl"})
app.add_static("/docs", "site", content_types={".html": "text/html; charset=utf-8"})
```

The keys are single extensions with their dot, and match in upper and lower case. Extensions that aren't named
keep the type of `mimetypes`. To change a type for the whole process, call `mimetypes.add_type()` at the start. For a single
`FileResponse`, pass `content_type`.

Use long public lifetimes only for public files whose URLs change with their
contents. For user-specific files that must never be stored, use `no-store`.

(kernel-tls)=
### Kernel TLS for large files (experimental)

```{warning}
This option is experimental and off by default. It may change or go away in any
release. Measure with your own files, clients and kernel before you use it in production.
```

Over TLS, the server normally reads a file, encrypts it and sends the result. With kernel TLS
it gives the key of the connection to the Linux kernel, and large files go from the page
cache to the client with `sendfile()`, encrypted by the kernel. That can save CPU time when
the server itself ends TLS and sends large files over HTTP/1.1. It works the same in both
server forms and execution modes:

```python
from wirehawk.web import Application, HTTP2Config, KernelTLSConfig, ServerConfig

config = ServerConfig(
    kernel_tls=KernelTLSConfig(min_file_size=4 * 1024 * 1024),  # default: 1 MiB
    http2=HTTP2Config(enabled=False),  # see below
)
app = Application(config=config)
app.add_static("/downloads", "/srv/downloads")
```

The first `FileResponse` or static file of at least `min_file_size` bytes changes its
connection. For a range request, the size of the range counts, or of all ranges together. From then on the kernel encrypts everything the server
sends on that connection, small responses included; there is no way back within a
connection. The server still decrypts what the client sends.

**What keeps the server's own TLS**, without an error and with the same content:

- connections on which no large file was sent, and files that are sent with their headers
  (at most 256 KiB);
- HTTP/2 and HTTP/3. A client that offers HTTP/2, as browsers do, gets it. To send files to such clients
  with kernel TLS, disable HTTP/2 as above, best on a server of its own for downloads;
- ciphers other than AES-GCM and ChaCha20-Poly1305 of TLS 1.2 and 1.3, or one that this kernel
  doesn't have;
- a large file that is requested while an earlier response is still being sent (pipelining);
- listeners without TLS, Unix domain sockets, and adopted connections that aren't TCP sockets;
- every connection, if the system has no kernel TLS.

**The system.** Kernel TLS needs Linux with the `tls` module. Load it before the server starts, because the
server has no right to do so itself:

```shell
sudo modprobe tls
echo tls | sudo tee /etc/modules-load.d/tls.conf  # after a restart, too
```

In a container, load it on the host. If the option is set and the system can't do it, the
server logs a warning when it starts and serves all files as without the option.
`/proc/net/tls_stat` shows whether it is in use: `TlsTxSw` counts the connections that
changed (`TlsTxDevice` those that a network card encrypts).

**Before you use it:**

- Run a kernel with current stable updates. Kernel TLS has had security
  fixes and corrections for damaged data, and a flaw there affects the kernel, not only the server process.
- The kernel needs a copy of the connection's sending key. The private key of the
  certificate stays in the server process.
- If a client asks for new keys on such a connection (a TLS 1.3 `KeyUpdate` that requests one), the server
  ends the connection with a fatal alert, in the middle of a download if it notices then. Few clients ever do
  that, and only after very many bytes. A client that only renews its own keys is served on.

(runtime-routes)=
### Changing routes while the server runs

The routes are fixed once the server started: `add_route()` and the decorators
then raise a `RuntimeError`. An application that finds its handlers later, such as
one that loads plugins or integrations after startup, opts in with
`Application(runtime_routes=True)` and changes them in updates:

```python
from wirehawk.web import Application, AsyncRequest, AuthPolicy, Response, Route

app = Application(runtime_routes=True)
plugin_routes: dict[str, list[Route]] = {}


async def load_plugin(name: str, directory: str) -> None:
    async def status(request: AsyncRequest) -> Response:
        return Response(text=f"{name} is running")

    with app.update_routes() as update:
        update.add_route("GET", f"/api/{name}/status", status, name=f"{name}-status")
        update.add_static(f"/local/{name}", directory, auth_policy=AuthPolicy.PUBLIC)
        # update.add_view(), update.add_routes() and the decorators (@update.get(...)) work as on the application
    plugin_routes[name] = list(update.added)


async def unload_plugin(name: str) -> None:
    with app.update_routes() as update:
        for route in plugin_routes.pop(name):
            update.remove(route)
```

Nothing changes inside the `with` block. When it ends, the server checks the
whole update and publishes it in one step, so a request is routed by all of its
routes or by none of them. An update is refused as a whole, with the routes left
as they were, when

- the block raises,
- a path without parameters has a route for the method already, or a route
  name is taken,
- a route to remove is not registered (removal goes by the `Route` object that
  `add_route()` returned, or by `app.router.named(name)`),
- a route has `permissions` but its `AuthConfig` has no `authorize`,
- a route has [`AuthPolicy.OPTIONAL`](optional-login) but its `AuthConfig` has no `identify`,
- a route has an `AuthConfig` of its own with `identify`, but the application has no `login_protection`,
- a route has `plain_http` that redirects, but [nothing tells the port](plain-http), or
- an `async def` handler, an `AsyncView` or a route whose own `AuthConfig` has `async def` functions is added to a
  server in threaded mode.

The `AuthConfig` of a route is [its own](route-groups) if it has one, or else that of the application.

The last five are the checks of a server start. The exception is the one the
start would raise, and it reaches the code that made the update: log it there.

Removals are applied first, so one update can replace a route by another with the
same method and path or the same name. To change the options of a route (`cors`,
`auth_policy`, `permissions`, `networks`, `plain_http`, `signed`, `cross_site`, limits), replace the route in one
update; there is no moment at which the path has no route or a route without
its guard. Each request takes the published routes once and uses them for the
CORS preflight check, the route and its guards. A request that already runs keeps
its route and finishes, also when the route was removed meanwhile. Open
WebSockets and streams of a removed route stay open: close them yourself if
they must end with it. `app.url_for()` and `405` answers with their `Allow`
field follow the published routes. Added routes come after the existing ones
where the order matters: patterns are tried in the order of registration, and
static paths win over patterns.

`app.update_routes()` is the same in blocking and `asyncio` code, in both
execution modes. It runs synchronously and can wait for another update to finish.
Call it from an `async def`
handler or hook on the event loop, a `def` handler on a worker thread or any
other thread. Only one server at a time can serve an application with runtime routes.
`add_static()` resolves the directory on the file system when it is called.
With the option, `app.add_route()` and the decorators also work on a running
server, each as an update of one route. Without it, `app.update_routes()` works
until the server starts.

Publishing an update builds the lookup tables anew, which takes about 1 to 3 µs
per registered route, whatever the size of the update. Add the routes of one
plugin in one update rather than one by one. Requests take no lock and their
lookup costs the same as with fixed routes; see
[route lookups](route-lookups) for how patterns are found.

Each worker process (`WorkersConfig.processes > 1`) has its own routes, like its
own [application state](requests.md). An update changes the process that makes
it: make the same updates in every worker, for example in an `on_startup`
hook, or run one process. Routes that only some workers have answer 404 on the
others.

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

`ExecutionConfig` also sets the thread counts: `io_threads` for the network
(see [below](io-threads)), `handler_threads` for `def` handlers and
`file_threads` for [sending files](file-responses). The defaults of the first
two follow the CPUs that the process may use: a CPU set (`taskset`,
`docker --cpuset-cpus`, `CPUAffinity=` in systemd) counts on Linux, a quota
(`docker --cpus`, `CPUQuota=`) doesn't. With a quota, set both, or
`PYTHON_CPU_COUNT` with Python 3.13 or later. The defaults are per worker
process. Each can be set to up to 1024; 0 is the default for the first two.

A section of the wrong type, such as `execution="threaded"` or
`websocket=None`, raises `TypeError` when the `ServerConfig` is made. Leave a
section out to keep its defaults. `json` takes a `wirehawk.json.JSONCodec` or a
subclass of it.

[`HardenedServerConfig`](security-profile.md) is a `ServerConfig` with stricter
defaults.

Execution modes: `AUTO` (asyncio loop; `async def` handlers on the loop, plain
`def` handlers on native worker threads) or `THREADED` (no event loop, lowest
overhead for blocking code).

In `AUTO` mode the event loop shares Python's global interpreter lock with the
threads of `def` handlers. A loop that is busy all the time delays them, and
all other Python threads of the process, for a second or more in the worst
case. That is true of any asyncio program. If it matters, leave the loop idle
time: add worker processes (`WorkersConfig`) or move CPU-heavy work elsewhere.

(io-threads)=
### I/O threads

Native threads do the network work of a server: they accept, encrypt, parse
and write. `ExecutionConfig(io_threads=)` is the most that a server process
uses, by default the number of CPUs that the process may use, up to 4. How
many of them serve connections depends on the load (`io_scaling`):

| `io_scaling` | Threads that serve connections |
|---|---|
| `IoThreadScaling.ADAPTIVE` (default) | two at first; one more, up to `io_threads`, whenever they are busy and Python isn't; fewer again when the load falls |
| `IoThreadScaling.FIXED` | all `io_threads`, always |

More threads are faster only if the network work is what holds a server up:
large responses over TLS, many new TLS connections, uploads. With small
responses Python is the limit, and each extra thread then costs: it sleeps
between two responses and has to be woken for the next one. The adaptive
setting looks at the CPU time of the threads ten times a second. It reacts to
more load within a second or two, and takes a thread away after some seconds
with little to do. A thread that isn't needed sleeps and costs a little memory.

So if a server sends large bodies over TLS and has CPUs to spare, set
`io_threads` higher. Threads that aren't needed sleep, but the connections are
spread over more event loops, which can cost some percent of the highest rate
of small responses:

```python
from wirehawk.web import Application, ExecutionConfig, ServerConfig

app = Application(config=ServerConfig(execution=ExecutionConfig(io_threads=8)))
```

- A connection stays with one of `io_threads` event loops for its life. The
  threads share these loops among them, so what one connection can take is one
  thread.
- Never more threads serve than the process has CPUs, divided by
  `WorkersConfig.processes`. If that leaves two or fewer, one thread serves at
  first. (A quota doesn't count: set `io_threads` there.)
- Only Linux has the adaptive setting. On other systems all `io_threads`
  serve, as with `FIXED`.
- `FIXED` is for a load that you know, and for measurements that have to be
  alike from the first second on.

[`server.status().io_threads`](server-status) tells how many threads serve now
(`active`), and how often one was added (`grown`) and taken away (`shrunk`)
since the start. If `active` stays at `configured` and Python has time left, a
higher `io_threads` may help.

The adaptive setting works for `async def` and `def` handlers and in both execution modes. The
CPU time of Python is that of the event loop's thread and of the
`handler_threads`. Other threads don't count: those of `asyncio.to_thread()`
and `run_in_executor()`, and in the default mode those of `def` handlers behind
an `AsyncMiddleware`. If they do most of the Python work, threads may be added,
and kept, although Python is the limit. For large responses over TLS that is
usually still faster. If you measure that it isn't for your load, use `FIXED`
with fewer `io_threads`, such as two. With several worker processes, each one
decides and counts for itself.

Requests share the loop with your own timers and tasks. Under a steady load the
server starts new `async def` handlers for about 0.1 ms, or as long as the ones
already waiting take, and then gives the loop its turn.

(timeouts)=
### Timeouts

`ServerTimeouts` holds the server-wide timeouts in seconds. They are finite
numbers above 0 (`shutdown_grace` may be 0), as are `HTTP3Config.idle_timeout`
and the durations of `WorkersConfig` (which may be 0): NaN and infinity raise
`ValueError`. For "practically never", use a large number; the native timers
use ten years for anything longer. `body_total` is off (`None`) by default. Three of the timeouts can be changed for one
route, request or response:

| `ServerTimeouts` | Bounds | Route option | For one exchange |
| --- | --- | --- | --- |
| `write` (60) | a client that takes none of a response | `write_timeout` | `response.write_timeout` |
| `body_read` (60) | a body read that waits for the client | `body_read_timeout` | `request.set_body_read_timeout()` |
| `body_total` (`None`) | the time until the whole body has arrived | `body_total_timeout` | `request.set_body_total_timeout()` |

`write` and `body_read` bound a stall, not the whole transfer: any progress starts them again.
For example, a browser stops reading while a video is paused, and a phone
stops sending while it changes networks:

```python
app.add_static("/videos", "videos", write_timeout=3600)


@app.get("/recordings/{name}")
async def recording(request: AsyncRequest) -> FileResponse:
    resp = FileResponse(recording_path(request.match_info["name"]))
    resp.write_timeout = 3600
    return resp


@app.post("/recordings", body_read_timeout=300)
async def upload(request: AsyncRequest) -> Response: ...
```

(body-total)=
#### Bodies that arrive very slowly

A client that sends one byte every few seconds never stalls, so `body_read` alone
lets it hold its handler for a long time, and for a `def` handler a worker thread
(unless the route [waits for the complete body](body-delivery)). `body_total` ends that:

```python
config = ServerConfig(timeouts=ServerTimeouts(body_total=120))


@app.post("/backups", max_body_size=2 * 1024**3, body_total_timeout=3600)
def backup(request: SyncRequest) -> Response: ...
```

It counts from the handler's first read until the body has arrived, so a login check
before that read doesn't count. Neither does a handler that is slower than its
client, such as one that writes to a slow disk: the clock stands still while the
server's buffer for the body is well filled: to a quarter of the smallest of
`ServerLimits.body_high_water` and the HTTP/2 or HTTP/3 windows, 256 KiB by default.
Tiny pieces that keep the handler busy don't fill it, so they count.

Keep these sizes at 256 KiB or more if you rely on the limit: with much smaller
ones, even a slow client fills the buffer. On HTTP/2 and HTTP/3, the uploads of one
connection share its window (16 MiB by default). If slow handlers leave that much
unread, the connection's other uploads have to wait, and their clocks run on. That
can happen behind a proxy that sends many uploads over one connection.

Choose the time that the largest allowed body needs over the slowest connection
you want to serve: 64 MiB at 1 MiB/s take 64 seconds. Routes that take larger
bodies, or keep a request body open to stream events, need a longer time of their
own. A route can't turn the limit off, but `request.set_body_total_timeout(None)`
can, for its request. The read fails like one that ran into `body_read`, with the
message `request body took too long`.

[`HardenedServerConfig`](security-profile.md) sets `body_total` to 300 seconds.

(body-delivery)=
#### Start the handler when the body is complete

A handler starts as soon as the headers are there and reads the body while it
arrives. (A body with a declared length up to `ServerLimits.inline_body_limit`,
256 KiB, is received first.) If a `def` handler reads a larger or chunked body from a
slow client, its worker thread waits with it, and a few such uploads keep all other
`def` handlers waiting. `BodyDelivery.COMPLETE` starts the handler once the whole
body is there, and no thread waits meanwhile:

```python
from wirehawk.web import Application, AsyncRequest, BodyDelivery, Response, SyncRequest

app = Application()


@app.post("/photos", body=BodyDelivery.COMPLETE, max_body_size=20 * 1024 * 1024)
def add_photo(request: SyncRequest) -> Response:
    photo = request.read()  # it is there already
    return Response(status=201, text=f"{len(photo)} bytes")


@app.post("/notes", body=BodyDelivery.COMPLETE)
async def add_note(request: AsyncRequest) -> Response:
    note = await request.json()
    return Response(status=201, text=note["title"])
```

- Bans, `networks`, the check for other sites, middlewares, signed links and the login
  come **before** the body, so a stranger can't make the server take in more than its
  buffers. A client that sent `Expect: 100-continue` gets its go-ahead only after them.
- Each body is kept in memory, up to the route's `max_body_size` (or the server's).
  Choose it with the number of uploads at a time in mind. There has to be a limit: 0 is
  refused, on the route or when the server starts. For large files, keep the default and
  [save them to disk](saving-uploads) as they arrive.
- A body that is too large, stalls or takes longer than [`body_total`](body-total) gets
  its 413 or 408, and if the client leaves, nothing is sent. The handler doesn't run then;
  a middleware sees the error as if the handler had raised it.
- All ways to read the body work as usual: `read()`, `json()`, `post()`, `content`,
  `multipart()`, and a `ProxyResponse` passes it on. If a login's `verify` or a
  middleware reads the body itself, it waits for the client as before: a `def` function
  in its thread.
- In `AUTO` mode, middlewares wait on the event loop and take no thread. In threaded mode
  they run around the handler in the same thread, so with `Application(middlewares=...)`
  that thread does wait for the body.

Progress of a response over HTTP/1.1 and HTTP/2 means that the socket has room
for more, which the kernel reports only once a good part of its buffer is free.
So `write` can also end a large response to a client that reads all the time,
but takes only a few tens of KiB/s. Allow more time for such clients.

The response's value wins over the route's, and the route's over the server's.
Set `write_timeout` before the response is prepared; an `on_response_prepare`
hook may still do it. A middleware or handler can call
`request.set_body_read_timeout()` at any time; it applies from the next read
that has to wait.

A body read that times out raises `wirehawk.exceptions.ReadTimeout`. If nothing
catches it, the client gets a plain-text 408, without a traceback in the log. A
handler or middleware can answer in its own format instead:

```python
from wirehawk.exceptions import ReadTimeout
from wirehawk.web import AsyncRequest, Response, json_response


@app.post("/items")
async def create(request: AsyncRequest) -> Response:
    try:
        item = await request.json()
    except ReadTimeout:
        return json_response({"error": "TIMEOUT"}, status=408)
    return json_response(item, status=201)
```

A plain `def` handler does the same without `await`. The server takes no more
of the body and ends the connection or stream as
[after a 413](#request-body-limits). A `ReadTimeout` of an outgoing request
that the handler makes is an error like any other: a logged 500.

For a WebSocket over HTTP/3, the route's `write_timeout` replaces the server's
as well. One over HTTP/2 always has the server's `write` timeout. See
[the WebSocket's own write timeout](#websocket-write-timeout).

A client that stops reading keeps the response's file or memory, its handler
if that still writes, and on HTTP/1.1 the connection for that long, so set
long timeouts only where they are needed. On HTTP/2 a stalled connection stays
open as long as the most patient response that waits for it; the others end
after their own timeout. A response that the server has already handed to the
stalled connection still arrives if the client reads again, but is logged as
`aborted`.

For the handler, a write timeout is a lost client: its write raises
`ConnectionClosedError` with the message `response write timeout`, and if it
lets that pass, the request is logged as aborted, without a traceback: one
DEBUG line, `Aborted GET /videos/{name}: response write timeout`. That holds
with [`ClientDisconnect.CANCEL`](client-disconnects) as well.

Bodies up to `ServerLimits.inline_body_limit` with a declared length are
received before the route is known: the server's `body_read` and `body_total` (from
the end of the headers on) apply to them, not the route's values, and the server closes the connection (HTTP/1.1) or resets the stream without a
response when one runs out.
WebSockets have their own timeouts. Over HTTP/2 and HTTP/3, `write` also ends
one whose client takes nothing for that long, even without a
[WebSocket write timeout](#websocket-write-timeout); on HTTP/1.1 it ends with
the upgrade.

(connections-per-client)=
### Connections per client

`max_connections` counts all open connections of a server process, on every
listener: TCP and QUIC together, including those still in their handshake. At
the limit, a new TCP connection is closed at once and a QUIC one is refused
with `CONNECTION_REFUSED`.

`server.connection_count` counts registered connections, including QUIC
connections still in their handshake. It can be lower than the number of
slots in use. The following TCP connections take a slot before registration
and are absent from the count during that time.

- Accepted sockets waiting for their I/O thread to start handling them.
- Connections in a TLS handshake.
- Plaintext connections awaiting enough data to distinguish HTTP/2 from
  HTTP/1.1 when `HTTP2Config(cleartext=True)` (the default). With cleartext
  HTTP/2 disabled, registration happens as soon as the I/O thread takes the
  socket, even if the client stays silent.

It is one limit for everybody, so a single client could use it
up. A server that faces the internet directly should also limit each client:

```python
ServerLimits(max_connections=10_000, max_connections_per_client=100)
```

- It counts open TCP and QUIC connections together, including those still in
  their handshake. One more is refused before the TLS handshake. 0, the default,
  turns the limit off.
- Like `max_connections`, it counts a TCP connection as soon as the server
  accepts it, even if the I/O thread that will serve it is busy.
- A client is one IPv4 address or one IPv6 `/64`, the smallest network that
  providers usually hand out (`client_ipv6_prefix` changes the size). Many
  people can share an address, such as those behind a company's NAT, so don't
  set the limit too low.
- **Behind a reverse proxy**, all connections come from the proxy's address.
  Proxies in [`trusted_proxies`](behind-a-reverse-proxy) have no limit. For
  others, use `exempt_clients=["10.0.0.0/8", "2001:db8::/32"]`. IPv4 clients
  only match IPv4 networks, also on a listener for both.
- With several worker processes, each one counts for itself, as for
  `max_connections`.
- An [adopted connection](adopted-listeners) counts for both limits from the
  moment it is handed over, by the address it is declared with.
- The address that opened a connection counts, also if a QUIC client later
  moves to another one. QUIC clients must prove their address once half of the
  limit is used, so forged packets can't take all the slots of someone else.
  That costs one more round trip, with a limit of 1 on every QUIC connection.

(requests-per-client)=
### Running requests per client

Over HTTP/2 and HTTP/3 one connection carries many requests at once, and behind a proxy the server
can't tell clients apart by their connections. So a limit on connections doesn't stop a client
from keeping all handler threads busy while the `def` routes of everybody else wait. Limit its running
requests as well:

```python
ServerConfig(
    limits=ServerLimits(max_requests_per_client=16),
    execution=ExecutionConfig(handler_threads=32),
)
```

One request more gets a 429 with `Retry-After: 1` at once, before middlewares and the handler. It
doesn't wait for its turn: the waiting requests of one client could fill the memory. 0, the default, turns the limit off.

- **What counts:** a request runs from its headers until its handler has ended and the response is
  handed to the connection, over all connections and HTTP versions together. That includes the time that it waits for a
  thread or for its body before the handler starts, and the whole of a stream such as server-sent events.
- **WebSockets** count until their handler ends. If each client holds some open, add them to the limit.
- **A client that leaves** keeps the place until the handler ends, or it could start any number of
  handlers by leaving at once.
- **Choose a limit below `handler_threads`**, or one client can still use all of them. Browsers send up to
  100 requests at once over HTTP/2 and don't repeat one that got a 429. If your pages load many
  files from this server, raise both.
- **A client** is an IPv4 address or an IPv6 network, as above, but here it is
  [`request.client_ip`](behind-a-reverse-proxy): behind a proxy in `trusted_proxies`, the address that the proxy names.
  Behind a proxy that isn't listed there, all clients are one.
- **No limit** for clients in `exempt_clients`, for the own requests of a proxy in `trusted_proxies`, such
  as health checks, and for clients of a [Unix domain socket](unix-listeners), unless a trusted proxy names their address.
- **The proxy has to name the client.** If a trusted proxy sends no valid `X-Forwarded-For`, its requests
  count as its own and have no limit. [`strict_forwarded`](strict-forwarded) with `proxy_hops` refuses them.
- In threaded mode every request needs a thread to get its 429, if only for a moment, and only requests
  that have got a thread count.
- With several worker processes, each one counts for itself.

A refusal is a [security event](security-events.md) (`THROTTLING`, `REQUEST_LIMIT`). To find the right limit, let the server
[only report](report-only) what it would refuse. The limit works the same for `async def`
and `def` handlers.

(open-files)=
### Open files

The system limits how many files and sockets a process may have open, often to
1024. Each connection needs one, and so does each file that is being sent and
each connection of a client or a proxy route. `max_connections` is 10,000 by
default, so a busy server reaches the system's limit first. New connections then
wait, and time out unless others close in time: they are not refused as at
`max_connections`.

wirehawk doesn't change the limit. To serve more connections, raise it to more
than `max_connections`, with room for everything else:

| Started by | Setting |
| --- | --- |
| systemd | `LimitNOFILE=20000` in the `[Service]` section |
| Docker | `docker run --ulimit nofile=20000:20000`, or `ulimits:` in Compose |
| A shell | `ulimit -n 20000` before the start, up to the hard limit (`ulimit -Hn`) |

If you can't raise it, lower `max_connections` to well below the limit: more
clients are then refused at once instead of waiting.

The limit is one of each process, so every worker process has all of it for
itself, like `max_connections`. `ulimit -n` shows the limit of a shell,
`/proc/<pid>/limits` that of a running process on Linux.

The server logs a warning to `wirehawk.web` when it can't accept connections, at
most once a minute, and tries again 20 times a second.
[`server.status().connections.accept_failures`](server-status) counts the
attempts that failed.
The warning comes from the server's event loop, in `THREADED` mode that of the
lifecycle hooks: code that blocks this loop delays it, busy `def` handlers don't.

(server-websocket-limit)=
### Open WebSockets

`max_connections` counts every connection alike. Where clients hold a [WebSocket](websockets.md) open for hours, WebSockets
can use all of it, and the server then closes new connections without an answer: pages, API calls and
health checks too. Over HTTP/2 and HTTP/3 one connection carries several WebSockets, so there
`max_connections` doesn't bound them at all. Give them a limit of their own:

```python
ServerConfig(limits=ServerLimits(max_connections=50_000, max_websockets=45_000))
```

One handshake more gets a 503 with `Retry-After: 1` at once, before middlewares, login and the handler. 0, the
default, turns the limit off. It works the same for `async def` and `def` handlers.

- **What counts:** a WebSocket from its handshake until it is closed, however it ended: by either side, a
  lost connection or a timeout. Its place is free then, even if the handler goes on. The limit holds for the
  whole server process, over all listeners, clients and HTTP versions.
- **Handshakes count, too**, or many could log in at once for the last place. So a slow login or a slow handler
  holds a place before the WebSocket is open. If its client leaves meanwhile, the place is free when the handler
  ends. Any other answer, such as a 401, gives it back at once.
- **Any request that asks for a WebSocket** needs a place, whatever its path. When all are taken, it gets the 503 even where a
  handler would have ignored the upgrade. Other requests are never affected.
- **Leave room for the rest.** Over HTTP/1.1 every WebSocket takes a connection. The difference to
  `max_connections` is what remains for ordinary requests.
- **In a `def` handler** each open WebSocket also holds a thread. `handler_threads` is the limit then, unless it
  is higher, and in threaded mode a request needs a thread to get its 503.
- **Clients that come back:** most try again after a refusal. Have yours wait longer each time, by a
  random amount, so that they don't all come at once.
- [`max_requests_per_client`](requests-per-client) limits what one client can take of it. It is checked first.
- A WebSocket that a [`ProxyResponse`](proxying.md) passes on counts once here. The one to the upstream counts towards
  the [client's limit](client-websocket-limit).
- With several worker processes, each one counts for itself.

`server.websocket_count` is the number of open WebSockets, for your metrics. It works without a limit, too,
so you can look at it before you choose one. Handshakes are left out. `AsyncServer` and `SyncServer` both have it:

```python
from wirehawk.web import AsyncServer, SyncServer


def metrics(server: AsyncServer | SyncServer) -> dict[str, int]:
    return {"connections": server.connection_count, "websockets": server.websocket_count}
```

To hear of the refusals, use [`RefusalConfig`](early-refusals): their reason is `RefusalReason.WEBSOCKETS`.

(http-versions)=
### HTTP versions

`HTTP1Config(enabled=False)` and `HTTP2Config(enabled=False)` turn a version off
for the whole server, `ListenConfig(http3=True)` turns HTTP/3 on for one
listener. If all versions are off everywhere, `ServerConfig` raises a
`ValueError` ("all HTTP versions are disabled") that names no listener.
Otherwise every listener needs a version it can serve, or the `ValueError`
names the listener:

- without TLS: HTTP/1.1, or HTTP/2 with `HTTP2Config(cleartext=True)` (the
  default; clients need prior knowledge),
- with TLS: HTTP/1.1, HTTP/2 or its own `http3=True`. An HTTP/3-only listener
  still takes the TCP port, but serves nothing there.

[Unix domain socket](unix-listeners) and [adopted](adopted-listeners)
listeners serve the same versions without HTTP/3.

### HTTP/3 behind another port

Over HTTP/1.1 and HTTP/2, a server with an `http3=True` listener announces
HTTP/3 in the `Alt-Svc` header, on the port it listens on. If a container or
firewall publishes another UDP port, name that one, or clients never find it:

```python
ServerConfig(
    listen=[ListenConfig(host="0.0.0.0", port=8765, tls=tls, http3=True)],
    http3=HTTP3Config(alt_svc_port=443),  # published as 443 (TCP and UDP)
)
```

It is one port for the whole server. A response that sets its own `Alt-Svc`
header keeps it. Responses on [adopted connections](adopted-listeners) get no
automatic `Alt-Svc`: their clients reached another host and port than this server's.

### Listen addresses

`ListenConfig.host` is one of:

| `host` | The server listens on |
|---|---|
| an IP address | that address |
| a name such as `"localhost"` | every address the name resolves to; one that the machine doesn't have is skipped with a warning, but at least one must be left. A name that doesn't resolve fails the start with a `BindError` |
| `"0.0.0.0"` | all IPv4 interfaces |
| `""` | all interfaces, IPv6 and IPv4 |
| `"::"` | the same on one IPv6 socket: `request.remote_address` of an IPv4 client is an address like `::ffff:192.0.2.1` |

`ipv6_only=True` leaves out IPv4: `"::"` and `""` take IPv6 connections only,
and a name stands for its IPv6 addresses. That holds for TCP and HTTP/3; if the
system can't do it, the start fails with a `BindError`. If one of the addresses can't be
bound, for example because the port is in use, the start fails. All of them get the same port, also with `port=0`, and
`server.addresses` has one entry per `ListenConfig`.

`request.local_address` is the address and port at which a request's connection
arrived, also if the server listens on all interfaces. It is the same in both
forms, and `None` on a [Unix domain socket](unix-listeners) and an
[adopted connection](adopted-listeners), and over HTTP/3 on a listener for all interfaces, except on Linux. On a `"::"` listener
the address of an IPv4 connection can have the form `::ffff:192.0.2.1`. Behind a proxy it is where the proxy connected to, not the
address in the client's URL.

(plain-http)=
### HTTP and HTTPS side by side

A server can listen for HTTP and HTTPS at once. `plain_http` says which routes answer
without TLS. In this example of a home server, everything needs HTTPS, but devices at home may
call the API over HTTP, and any client may reach the certificate check:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.tls import TLSConfig
from wirehawk.web import Application, AsyncRequest, ListenConfig, PlainHTTP, Response, ServerConfig

HOME = ["192.168.0.0/16", "fd00::/8", "127.0.0.0/8", "::1"]

app = Application(
    plain_http=PlainHTTP.REDIRECT,
    config=ServerConfig(
        listen=[
            ListenConfig(host="", port=80),
            ListenConfig(host="", port=443, tls=TLSConfig(cert_file="server.pem", key_file="server.key")),
        ],
    ),
)
app.add_static("/.well-known/acme-challenge", "/var/lib/acme/challenges", plain_http=PlainHTTP.ALLOW)


@app.get("/")
async def index(request: AsyncRequest) -> Response:
    return Response(text="only over HTTPS")


@app.post("/api/webhook/{id}", plain_http=HOME)
async def webhook(request: AsyncRequest) -> Response:
    return Response(text="from home also over HTTP")
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.tls import TLSConfig
from wirehawk.web import Application, ListenConfig, PlainHTTP, Response, ServerConfig, SyncRequest

HOME = ["192.168.0.0/16", "fd00::/8", "127.0.0.0/8", "::1"]

app = Application(
    plain_http=PlainHTTP.REDIRECT,
    config=ServerConfig(
        listen=[
            ListenConfig(host="", port=80),
            ListenConfig(host="", port=443, tls=TLSConfig(cert_file="server.pem", key_file="server.key")),
        ],
    ),
)
app.add_static("/.well-known/acme-challenge", "/var/lib/acme/challenges", plain_http=PlainHTTP.ALLOW)


@app.get("/")
def index(request: SyncRequest) -> Response:
    return Response(text="only over HTTPS")


@app.post("/api/webhook/{id}", plain_http=HOME)
def webhook(request: SyncRequest) -> Response:
    return Response(text="from home also over HTTP")
```

:::
::::

| `plain_http` | A request over plain HTTP |
| --- | --- |
| `PlainHTTP.ALLOW` | is served. The default of an application |
| `PlainHTTP.REDIRECT` | is sent to HTTPS |
| networks, or a [`NetworkList`](route-networks) that can change at runtime | is served if [`request.client_ip`](behind-a-reverse-proxy) is in one of them, and sent to HTTPS otherwise |
| `None`, for routes only | gets what the application says. The default of a route |

Over HTTPS, `plain_http` refuses nobody. To keep other networks out altogether, use
[`networks`](route-networks). The same `NetworkList` can also give your home
[another rate limit](rate-limit-tiers). Every way to register a route takes the option,
[`RouteTableDef`](route-groups), WebSocket routes and `add_static()` too. Paths without a route get
what the application says, so port 80 doesn't tell which paths exist.

**What "sent to HTTPS" means:**

- `GET` and `HEAD` get a 307 to the same path and query. It has `Cache-Control: no-store`, so clients
  notice when you open a route later.
- Other methods and WebSocket handshakes get a 403 whose text names HTTPS. Their content has crossed the network
  unencrypted already. A redirect would work, and nobody would notice that the client has the wrong
  URL. WebSocket clients don't follow redirects. [`Application(refusals=...)`](early-refusals)
  counts these as `RefusalReason.PLAIN_HTTP`.
- This comes [before](policy-order) middlewares, logins and rate limits: a password sent over plain HTTP isn't even looked at.

**Where the redirect goes:** to `public_origin`, if that is an `https://` origin. Otherwise to the
host that the client named, on the port of the listener with TLS. If clients use another port, because a container
or router maps it, set it:

```python
ServerConfig(listen=[...], https_port=443)  # listens on 8443, published as 443
```

If listeners with TLS have different ports, the server doesn't start (`ValueError`) until `https_port` or
`public_origin` says which one is meant. Without a listener with TLS, clients are sent to port 443. The server logs at the
start where it sends them. The client chooses the host it names; [`allowed_hosts`](allowed-hosts) limits that.

**Behind a reverse proxy**, the connection to your server tells nothing about the client's. The `X-Forwarded-Proto` of
your `trusted_proxies` counts instead, also without `forwarded_origin`. So **a proxy that ends TLS must set
`X-Forwarded-Proto`** to exactly one value and replace what clients send. Otherwise, or if the proxy isn't listed,
its clients are redirected in circles. The server logs a warning, but it can't tell a proxy that isn't listed and sends no
forwarding headers from any other client. The redirect goes to port 443 or `https_port`
of the host in `X-Forwarded-Host`, or else in `Host`. Some proxies, such as nginx by default, write the upstream's
name into `Host`, which clients can't reach: let the proxy pass on the client's `Host` or set `X-Forwarded-Host`, or set
`public_origin`.

:::{warning}
With networks, **list every proxy and tunnel in `trusted_proxies`**. The clients of one that is missing all have its
address. If that is one of your networks, the whole internet may use plain HTTP. Address translation has the same
effect and can't be listed: behind some container setups and routers, every client has the address of the gateway. Look
at `request.client_ip` for a client from outside before you rely on networks.
:::

What to consider:

- **Cookies:** set them with `secure=True`. Browsers then don't send them to port 80.
- **[HSTS](hsts):** a browser that has seen the header opens your host only over HTTPS, also the routes that are open for
  HTTP. Other clients, such as devices and scripts, ignore it.
- **Web pages:** a page opened over HTTP can only load scripts, styles and data from routes that are open as well, or
  from `https://` URLs. A page opened over HTTPS can't load anything over HTTP.
- **IPv6:** devices at home often use global addresses, which aren't in `fd00::/8`. Add the prefix of your network.
- **Ports below 1024** need a privilege on most systems. For a systemd service that is
  `AmbientCapabilities=CAP_NET_BIND_SERVICE`.
- **[Unix domain sockets](unix-listeners) and [adopted connections](adopted-listeners)** don't count as plain HTTP:
  behind them is a program of yours, not the network. Only a trusted proxy's `X-Forwarded-Proto: http` changes that.
- **[CORS preflights](cors.md)** are answered over plain HTTP too. Browsers don't follow a redirect for them.

(unix-listeners)=
### Unix domain sockets

A running server can also listen on a Unix domain socket: for a supervisor,
a sidecar or a reverse proxy on the same machine. `start_unix_listener()`
adds the listener and `stop_unix_listener()` removes it, while the TCP
listeners and their connections carry on untouched. The application, its
middlewares, limits and timeouts are the same for all listeners.

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncServer,
    HTTPForbidden,
    Response,
    UnixListenConfig,
)

app = Application()
server = AsyncServer(app)
local = None  # the Unix listener, once it runs


@app.get("/internal/status")
async def status(request: AsyncRequest) -> Response:
    if request.listener is not local:
        raise HTTPForbidden()
    return Response(text="ok")


async def main() -> None:
    global local
    await server.start()
    try:
        local = await server.start_unix_listener(
            UnixListenConfig(path="/run/myapp/control.sock", mode=0o660, group="myapp-admin")
        )
        ...
        await server.stop_unix_listener(local)  # the TCP listeners go on
    finally:
        await server.stop()  # also stops Unix listeners that still run
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.web import (
    Application,
    HTTPForbidden,
    Response,
    SyncRequest,
    SyncServer,
    UnixListenConfig,
)

app = Application()
server = SyncServer(app)
local = None  # the Unix listener, once it runs


@app.get("/internal/status")
def status(request: SyncRequest) -> Response:
    if request.listener is not local:
        raise HTTPForbidden()
    return Response(text="ok")


def main() -> None:
    global local
    server.start()
    try:
        local = server.start_unix_listener(
            UnixListenConfig(path="/run/myapp/control.sock", mode=0o660, group="myapp-admin")
        )
        ...
        server.stop_unix_listener(local)  # the TCP listeners go on
    finally:
        server.stop()  # also stops Unix listeners that still run
```

:::
::::

Both methods work the same in both execution modes. `server.unix_listeners`
lists the Unix listeners that run now.

**Which listener a request came in on.** `request.listener` is a `Listener`
that the server records when it accepts the connection. No header, address or
proxy setting changes it. For a Unix listener it is the very object that
`start_unix_listener()` returned, so `request.listener is local` is true for
its requests only. `request.listener.kind` is `ListenerKind.UNIX` or
`ListenerKind.IP` (TCP and QUIC), and `request.listener.path` the socket file.
A request has its listener from the first one on, which may arrive before
`start_unix_listener()` returned, and keeps it for as long as the request
object lives: also after the listener stopped, after the server restarted and
when a new listener took over the path. Compare with `is`: two listeners on
the same path are equal, but not the same.
wirehawk only reports the listener: whether a request is allowed stays your
application's decision, and a Unix listener skips no check. Authentication,
`networks`, CORS and the limits apply as on TCP.

wirehawk's own clients connect to such a socket with
[`unix_path=`](client-unix-socket), also as the upstream of a
[`ProxyResponse`](proxy-unix-upstream).

**Addresses.** A Unix peer has no IP address. Where one is expected,
`request.remote_address` and `request.client_ip` are `::`, the unspecified
address, which no TCP client has. So:

- `networks` on a route or the application refuses Unix requests unless the
  list contains `::/128`.
- A reverse proxy that connects over the socket is trusted like any other
  proxy: with `trusted_proxies=["::/128"]` its `X-Forwarded-For` gives
  `request.client_ip`. Without it, forwarding headers on the socket are not believed.
- All Unix clients are one client to a rate limiter or ban list keyed by
  `client_network`. Key by something else for them, or leave them out.
- `ServerLimits.max_connections` counts Unix connections;
  `max_connections_per_client` does not apply to them.
  [`max_requests_per_client`](requests-per-client) does only for clients that a trusted proxy names.

**Permissions.** Who may connect is decided by the socket file's permissions
and those of its directory. `mode` is set explicitly, whatever the umask, and
is in place before the first connection is possible.

| `UnixListenConfig` | Default | |
|---|---|---|
| `path` | required | The socket file, as an absolute path of at most about 100 bytes. The directory must exist. |
| `mode` | `0o600` | Permission bits. Connecting needs write permission: `0o600` is the server's user only, `0o660` adds `group`, `0o666` is everybody who can reach the directory. |
| `group` | `None` | A group name (`str`) or id (`int`) that gets the file. The process must be a member of it, or root. `None` keeps the process's group. |
| `backlog` | `1024` | How many connections may wait to be accepted: an `int` from 1 to 2147483647. The system caps it. |

A value of the wrong type or out of range raises `TypeError` or `ValueError`
when the `UnixListenConfig` is made, before any socket is touched. Only a
group name the system does not know is found when the listener starts.

Put the socket in a directory that only the service can write to, such as a
`RuntimeDirectory=` of systemd: whoever can write to the directory can replace
the file, and some systems ignore the permissions of the socket file itself.
Give each service its own path. Serialize starts at the same path so one
process cannot mistake another's newly bound socket for a stale one.
The async server resolves the group and creates the socket in a worker
thread. Cancelling startup waits for that work and closes the new listener
before returning control to the caller.
On Linux with glibc older than 2.32, setting the socket permissions requires
access to `/proc/self/fd`.

**The socket file.** The server creates it and removes it when the listener
stops, with `stop_unix_listener()`, `stop()` or when the server object goes
away. It removes only the file it created: if something else is at the path by
then, that stays. A worker process after `fork()` never removes its parent's
socket. If the path exists when the listener starts:

| At the path | Result |
|---|---|
| a socket that another process listens on | `BindError`, `errno.EADDRINUSE` |
| a socket nobody listens on (left by a crash), owned by the server's user | replaced |
| such a socket of another user (unless the server runs as root) | `BindError`, `errno.EADDRINUSE` |
| any other file, directory or symbolic link | `BindError`, `errno.EEXIST`; it is never removed |

A missing directory gives `ENOENT`, a missing permission `EACCES` or `EPERM`.
A failed start leaves no file behind and the server as it was.

**Stopping.** `stop_unix_listener(listener, grace=...)` stops accepting and
removes the file at once, then waits up to `grace` seconds (default
`ServerTimeouts.shutdown_grace`) for the requests on the listener's
connections. Idle connections close at once, WebSockets get a close frame
(1001), and connections still open after `grace` are closed. A connection
that has sent nothing yet is idle, too: also while the server still reads its
first bytes to tell HTTP/2 from HTTP/1.1 (`HTTP2Config.cleartext`), and when it
was accepted just before the stop. None of them stays until
`ServerTimeouts.request_header` is over. It returns when they are gone. Lifecycle hooks do not run: they belong to the server. Calling
it again, or after `stop()`, does nothing. A handler that came in on the
listener may stop it, but waits for its own request then: it gets the whole
`grace` and loses its connection. With
[`ClientDisconnect.CANCEL`](client-disconnects) it is cancelled at that moment
(`listener stopped`), and the listener stops all the same.
In an async handler, use `await server.stop_unix_listener(...)` with an
`AsyncServer`. The blocking `SyncServer` method can stall the event loop for
the entire grace period.

**Limits.**

- A Unix listener serves plaintext HTTP/1.1 and, with `HTTP2Config.cleartext`,
  HTTP/2 with prior knowledge. There is no TLS and no HTTP/3 on it.
- It needs a running server: `start_unix_listener()` raises `RuntimeError`
  before `start()` returned (also in a startup hook) and after `stop()`. The
  listeners end with the server; start them again after a restart.
- It needs one process. In a worker of `WorkersConfig.processes > 1` it raises
  `RuntimeError`, because one socket file cannot be shared by processes that
  each bind for themselves.
- Linux abstract sockets (a name that starts with a NUL byte) are not supported.
- On a platform without Unix domain sockets it raises `NotImplementedError`.
- The wirehawk client does not connect to Unix sockets.

(adopted-listeners)=
### Adopted connections

Some connections reach the process in another way than a socket the server
could listen on: the channels of a tunnel that multiplexes many clients over
one connection, or sockets that another part of the program accepted. An
*adopted listener* serves them. It has no socket and no accept loop of its
own: the application hands it connected stream sockets, one per connection,
each with the address that stands for its peer, or, for bytes that are in
the process already, [streams without a socket](adopted-streams). Everything
else is as on TCP: the same application, middlewares, limits and timeouts,
HTTP/1.1, HTTP/2 and WebSockets, and optionally TLS that the server ends on
the adopted socket.

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
import socket

from wirehawk import TLSConfig
from wirehawk.web import AdoptedListenConfig, Application, AsyncRequest, AsyncServer, Response

app = Application()
server = AsyncServer(app)
cloud = None  # the adopted listener, once it runs


@app.get("/api/status")
async def status(request: AsyncRequest) -> Response:
    via = "the tunnel" if request.listener is cloud else "the network"
    return Response(text=f"{request.client_ip} over {via}")


async def main() -> None:
    global cloud
    await server.start()
    try:
        cloud = await server.start_adopted_listener(
            AdoptedListenConfig(name="cloud", tls=TLSConfig(cert_file="fullchain.pem", key_file="privkey.pem"))
        )
        ours, theirs = socket.socketpair()
        await server.adopt_connection(cloud, theirs, remote_address="203.0.113.7")
        # `theirs` is the server's now. Whatever is written to `ours` is the
        # client's TLS stream; what is read from it goes back to the client.
        ...
        await server.stop_adopted_listener(cloud)  # the other listeners go on
    finally:
        await server.stop()  # also stops adopted listeners that still run
```

:::

:::{tab-item} Sync
:sync: sync

```python
import socket

from wirehawk import TLSConfig
from wirehawk.web import AdoptedListenConfig, Application, Response, SyncRequest, SyncServer

app = Application()
server = SyncServer(app)
cloud = None  # the adopted listener, once it runs


@app.get("/api/status")
def status(request: SyncRequest) -> Response:
    via = "the tunnel" if request.listener is cloud else "the network"
    return Response(text=f"{request.client_ip} over {via}")


def main() -> None:
    global cloud
    server.start()
    try:
        cloud = server.start_adopted_listener(
            AdoptedListenConfig(name="cloud", tls=TLSConfig(cert_file="fullchain.pem", key_file="privkey.pem"))
        )
        ours, theirs = socket.socketpair()
        server.adopt_connection(cloud, theirs, remote_address="203.0.113.7")
        # `theirs` is the server's now. Whatever is written to `ours` is the
        # client's TLS stream; what is read from it goes back to the client.
        ...
        server.stop_adopted_listener(cloud)  # the other listeners go on
    finally:
        server.stop()  # also stops adopted listeners that still run
```

:::
::::

The three methods work the same in both forms and both execution modes.
`server.adopted_listeners` lists the adopted listeners that run now.

A [connector plugin](connectors.md), such as a tunnel client, feeds an adopted listener from
native code instead: give it `listener.connector_host()`, which is the same call in both
forms.

| `AdoptedListenConfig` | Default | |
|---|---|---|
| `name` | required | What the listener is called in logs, `str(listener)` (`adopted:cloud`) and `request.listener.name`. Not empty, printable, and not the name of another adopted listener that runs on the server. |
| `tls` | `None` | A `TLSConfig` with a certificate: the server ends TLS on the adopted sockets. `None`: they carry plaintext HTTP. |

**Bridging a channel.** A channel that is not a socket, such as a queue of
byte chunks, is either handed over as an [adopted stream](adopted-streams),
without a socket, or bridged with a `socket.socketpair()`: the server gets one
end, and a small pump copies between the channel and the other end
([which to choose](streams-or-sockets)). This pump
is for a channel with `await channel.read()` (`b""` at its end),
`await channel.write(data)` and the client's `ip_address`:

```python
import asyncio
import socket

from wirehawk.web import AsyncServer, Listener


async def serve_channel(server: AsyncServer, cloud: Listener, channel) -> None:
    ours, theirs = socket.socketpair()
    try:
        await server.adopt_connection(cloud, theirs, remote_address=channel.ip_address)
    except BaseException:
        ours.close()
        theirs.close()  # not adopted: both ends are still ours
        raise
    reader, writer = await asyncio.open_connection(sock=ours)

    async def to_server() -> None:
        while data := await channel.read():
            writer.write(data)
            await writer.drain()  # waits while the server is not reading
        writer.write_eof()  # the client is done sending; the server may still answer

    upstream = asyncio.create_task(to_server())
    try:
        while data := await reader.read(65536):  # b"": the server closed the connection
            await channel.write(data)
    finally:
        upstream.cancel()
        writer.close()
```

The kernel's socket buffers are the only coupling between the two sides, and
they carry backpressure in both directions. The server stops reading when it
has enough, the buffer fills, and `writer.drain()` waits. A pump that stops
reading its end makes the server's write wait, under the usual
[write timeout](timeouts). Closing the application's end is the end of
the stream for the server, like a client that closed a TCP connection; the
server closing its end is the end of the stream for the pump. A `SyncServer`
is fed the same way from threads with blocking sockets.

**Ownership of the socket.** `adopt_connection()` checks everything first. If
it raises, the socket is untouched and still yours. Once it returns, the
server owns the descriptor: the socket object is detached (`sock.fileno()` is
`-1`), and the server closes the descriptor when the connection ends, when
the listener or the server stops, or at once if a connection limit refuses
it. Never close or use it yourself afterwards. The socket must be a connected
`SOCK_STREAM` socket of `AF_UNIX` (a socket pair), `AF_INET` or `AF_INET6`.
A listening, unconnected, closed or datagram socket raises `ValueError`.
The call never blocks, so both forms may call it from any thread, task or handler.

**The peer's address.** `remote_address` is required: a `str` or an
`ipaddress` object, an IP address and not the unspecified one (`::` stands
for a [Unix peer](unix-listeners)). The server treats it as the address of
the connected peer in every respect:

- `request.remote_address` has it, with port 0.
- `trusted_proxies` and `request.client_ip` work unchanged: forwarding headers
  on an adopted connection are believed only if the declared address is a
  trusted proxy. Do not list it there unless the other end really is one.
- `networks`, rate limits, [bans](login-protection) and
  `max_connections_per_client` use it like the address of a TCP client.
- An IPv4-mapped IPv6 address (`::ffff:192.0.2.1`) stays as it is in
  `request.remote_address` and is the IPv4 address in `request.client_ip` and
  for the limits, as for a client of a dual-stack TCP listener. A zone
  (`fe80::1%eth0`) is kept in `request.remote_address` if this machine has
  the interface, and is never part of `request.client_ip`.

The socket itself says nothing about the address. It is exactly as
trustworthy as the code that calls `adopt_connection()`: declare what the
component that accepted the client reports, never something from the
client's own data.

**Which listener.** `request.listener is cloud` is true for the requests of
that listener only, as for a [Unix listener](unix-listeners), and no header
changes it. `request.listener.kind` is `ListenerKind.ADOPTED` and
`request.listener.name` the configured name. wirehawk only reports the
listener: an adopted connection skips no check.

**TLS.** With `tls`, the server performs the TLS handshake on the adopted
socket as on a TLS listener of `ServerConfig.listen`: HTTP/2 or HTTP/1.1 by
ALPN, SNI and client certificates in `request.tls`,
`TLSConfig.client_auth`, and `ServerTimeouts.tls_handshake` for a peer that
does not finish. [`reload_tls()`](renewing-tls-certificates) reads the
listener's files again together with those of the other listeners, all or
nothing. Without `tls` the sockets carry plaintext HTTP/1.1 and, with
`HTTP2Config.cleartext`, HTTP/2 with prior knowledge; `request.secure` is
false then. Files are sent with `sendfile` on plaintext sockets only, as on TCP.

**Connection limits.** `ServerLimits.max_connections` counts adopted
connections together with all others, and `max_connections_per_client`
counts them by the declared address. A connection over a limit is closed at
once, and `adopt_connection()` still returns normally: it is refused exactly
like a TCP connection that the server accepts and closes, so the other end of
the socket sees the end of the stream. No
[security event](security-events.md) is reported for it, as for TCP.

**Stopping.** `stop_adopted_listener(listener, grace=...)` makes
`adopt_connection()` refuse further sockets for the listener at once, then
waits up to `grace` seconds (default `ServerTimeouts.shutdown_grace`) for the
requests on its connections. Idle connections close at once, WebSockets get a
close frame (1001), and connections still open after `grace` are closed. A
connection that is still in the TLS handshake, or has not sent enough to tell
HTTP/2 from HTTP/1.1, is idle too. It returns when the connections are gone;
calling it again, or after `stop()`, does nothing. `stop()` ends the adopted
listeners with the server. A socket that is handed over while the listener
or the server stops is either adopted and closed by the server, or refused
with `RuntimeError` and still yours: never both, and never neither.
In an async handler, use `await server.stop_adopted_listener(...)` with an
`AsyncServer`. The blocking `SyncServer` method can stall the event loop for
the entire grace period.

**Limits.**

- It needs a running server: `start_adopted_listener()` and
  `adopt_connection()` raise `RuntimeError` before `start()` returned (also
  in a startup hook) and after `stop()`. The listeners end with the server;
  start them again after a restart.
- It needs one process. In a worker of `WorkersConfig.processes > 1`
  `start_adopted_listener()` raises `RuntimeError`: the sockets exist in the
  process that is handed them, and the workers are several.
- No HTTP/3: that needs datagrams, not a stream socket.
- It needs an [HTTP version](http-versions) it can serve: HTTP/1.1 or HTTP/2
  with TLS, HTTP/1.1 or HTTP/2 with `HTTP2Config.cleartext` without.
  `start_adopted_listener()` raises `ValueError` on a server that has none of
  them enabled.
- The async server reads the certificate files in a worker thread.
  Cancelling the start waits for that and closes the new listener before
  returning control to the caller.

(adopted-streams)=
### Adopted streams

Where the bytes of a peer are in the process already, for instance in the
frames of a tunnel that carries many clients over one connection,
`adopt_stream()` serves them without a socket in between. It belongs to an
adopted listener as `adopt_connection()` does and takes the same
`remote_address`. In place of a socket, the application gets an object that
stands for the connection and passes the bytes through it. Everything in
[adopted connections](adopted-listeners) about the peer's address, the
listener, TLS, the limits and stopping holds for streams too; what differs is
said here.

::::{tab-set}

:::{tab-item} Async
:sync: async

`await server.adopt_stream(listener, remote_address=...)` returns an
`AsyncAdoptedStream`. It is an
[`asyncio.Protocol`](https://docs.python.org/3/library/asyncio-protocol.html):
connect it to the transport that carries the peer's bytes, as you would any
protocol.

```python
import asyncio

from wirehawk.web import AsyncServer, Listener


class ChannelTransport(asyncio.Transport):
    """The server's view of one channel of a tunnel."""

    def __init__(self, channel, stream) -> None:
        super().__init__()
        self._channel = channel
        self._stream = stream

    def write(self, data: bytes) -> None:
        self._channel.send(data)  # must not block; see pause_writing() below

    def pause_reading(self) -> None:
        self._channel.hold()  # the server has enough input for now

    def resume_reading(self) -> None:
        self._channel.release()

    def close(self) -> None:
        self._channel.close()  # the server is done with the connection
        asyncio.get_running_loop().call_soon(self._stream.connection_lost, None)

    def abort(self) -> None:
        self._channel.reset()  # the peer must not take what it got for a whole response
        asyncio.get_running_loop().call_soon(self._stream.connection_lost, None)


async def serve_channel(server: AsyncServer, cloud: Listener, channel) -> None:
    stream = await server.adopt_stream(cloud, remote_address=channel.ip_address)
    stream.connection_made(ChannelTransport(channel, stream))
    channel.on_data = stream.data_received  # bytes from the peer
    channel.on_end = stream.eof_received  # the peer sends no more
    channel.on_full = stream.pause_writing  # the channel cannot take more output
    channel.on_drained = stream.resume_writing
    channel.on_lost = lambda: stream.connection_lost(None)
```

If the bytes already arrive through an asyncio transport, there is nothing to
write: `await loop.create_connection(lambda: stream, sock=sock)`, or any other
call that takes a protocol factory, connects the two.

(adopted-stream-transports)=
**Other transports.** This works with every library that provides asyncio
transports. [aiofastnet](https://github.com/aio-libs/aiofastnet), for example,
has faster ones for sockets and for TLS. wirehawk doesn't need it and doesn't
install it: its own listeners and clients don't use asyncio's transports.

```python
import asyncio
import socket
import ssl

import aiofastnet
from wirehawk.web import AsyncServer, Listener


async def serve_socket(
    server: AsyncServer,
    cloud: Listener,
    sock: socket.socket,
    peer: str,
    context: ssl.SSLContext | None = None,
) -> None:
    sock.setblocking(False)
    stream = await server.adopt_stream(cloud, remote_address=peer)
    await aiofastnet.connect_accepted_socket(asyncio.get_running_loop(), lambda: stream, sock, ssl=context)
```

It pays off if such a transport has to carry the bytes anyway. For a plain
socket, `adopt_connection()` needs no such library, and the connection is served
off the event loop. With an `ssl` context as above, TLS ends in the transport,
not in wirehawk:

- The server sees plaintext: `request.scheme` is `http`, and there is no
  information about the TLS connection or a client certificate.
- The transport chooses the protocol (ALPN). wirehawk serves HTTP/1.1, and HTTP/2
  only as cleartext with prior knowledge (`HTTP2Config.cleartext`).
- TLS transports have no half-close. A client that ends its side before it has
  the response may not get it. For every connection that the client closes first,
  the transport logs the warning `returning true from eof_received() has no effect
  when using ssl` (logger `aiofastnet`, or `asyncio` for the transports of asyncio).

`AdoptedListenConfig(tls=...)` has none of these limits: leave out the `ssl` argument then.

| The application calls | |
|---|---|
| `connection_made(transport)` | Once, first. The server serves the connection from here on. |
| `data_received(data)` | Bytes from the peer. The requests they complete are dispatched before it returns. |
| `eof_received()` | The peer sends no more. Returns `True`: the transport stays open for the response (HTTP/1.1; an HTTP/2 connection ends with it). |
| `pause_writing()`, `resume_writing()` | The transport cannot take more output, or can again. While paused, the server writes nothing and its [write timeout](timeouts) runs. That holds for what TLS sends of its own as well: a handshake that is paused goes on when the transport takes output again, within `tls_handshake`. Only the end of the connection writes what still waited, right before `close()` or `abort()`. |
| `connection_lost(exc)` | The connection is gone, from either side. Call it after the server's `close()` or `abort()` too, as asyncio's transports do. |

| The server calls | |
|---|---|
| `transport.write(data)` | Bytes for the peer, in order, at most 64 KiB a call. A head and its body come in one call if they have at most 16 KiB together. With TLS a call need not end where a record ends. |
| `transport.pause_reading()`, `resume_reading()` | It has enough input that its handler has not read, or wants more again. Stop calling `data_received()` in between. |
| `transport.close()` | It is done with the connection: the response is out, a timeout ended it, a limit refused it, or the listener or the server stopped. |
| `transport.abort()` | It gave up a response whose end only the end of the connection marks (HTTP/1.0 without `Content-Length`): the peer must see a reset, not an end. Also for connections that are still open when the server has stopped. |

Every one of these calls, in both directions, happens on the thread of the
event loop that awaited `adopt_stream()`. The connection is served on that
thread: TLS, HTTP parsing and WebSocket framing run inside
`data_received()`, and a small request costs no thread switch and no system
call. The handlers run where they always do: `async def` handlers on the
server's event loop, plain ones and those of the `THREADED` mode on worker
threads. Several event loops may adopt streams of one server, each for its
own.

:::

:::{tab-item} Sync
:sync: sync

`server.adopt_stream(listener, remote_address=...)` returns a
`SyncAdoptedStream`, connected. One thread writes what the peer sent, another
reads what the peer shall get:

```python
import threading

from wirehawk.web import Listener, SyncServer


def serve_channel(server: SyncServer, cloud: Listener, channel) -> None:
    with server.adopt_stream(cloud, remote_address=channel.ip_address) as stream:

        def to_server() -> None:
            try:
                while data := channel.read():  # b"": the peer sends no more
                    stream.write(data)  # waits while the server has enough
                stream.write_eof()  # the server may still answer
            except BrokenPipeError:
                pass  # the connection has ended

        threading.Thread(target=to_server, daemon=True).start()
        try:
            while data := stream.read():  # b"": the server closed the connection
                channel.write(data)
        except ConnectionResetError:
            channel.reset()  # the peer must not take what it got for a whole response
```

| `SyncAdoptedStream` | |
|---|---|
| `write(data)` | Bytes from the peer (`bytes`, `bytearray` or `memoryview`). Waits while about 256 KiB wait for the handler to read them. `BrokenPipeError` once the connection has ended. |
| `write_eof()` | The peer sends no more; the response is still read (HTTP/1.1; an HTTP/2 connection ends with it). |
| `read()` | Waits for the next bytes for the peer and returns all there are. `b""` once the connection has ended and everything was read. `ConnectionResetError` in place of that if the server gave up a response whose end only the end of the connection marks. |
| `close()` | The peer is gone. Ends the connection and releases a `read()` or `write()` that waits in another thread. Leaving the `with` block calls it. |

`read()` and `write()` have no timeout argument, like the other blocking
calls of the server side: the server's own
[timeouts](timeouts) end a connection that makes no progress, and `close()`
from another thread, `stop_adopted_listener()` and `stop()` release both
calls at once. One thread may read while another writes; two threads must not
read at once, nor write at once. While about 256 KiB wait to be read, the
server stops writing and its write timeout runs, as for a socket whose peer
does not read. The connection is served on an I/O thread of the server, in
both execution modes.

:::
::::

Both classes derive from `AdoptedStream`, which has what does not depend on
the form: `listener`, `remote_address` and `closed` (true once the connection
has ended or was refused). Use it in annotations that take either.

(adopted-stream-forms)=
**Why the two forms differ.** Elsewhere in wirehawk the async and the sync
class of a pair have the same methods, awaited in one and blocking in the
other. Here they do not, on purpose. The async form is driven by a
transport, and asyncio has defined that contract: a protocol with
`data_received()`, `pause_writing()` and the rest. An `AsyncAdoptedStream`
that follows it works with every transport of asyncio, and none of its
methods is awaited, because the event loop calls them. Blocking code has no
such contract; a pair of blocking calls is its natural shape, and they would
be wrong on an event loop. The arguments of `adopt_stream()`, the limits, the
errors and what the server does with the connection are the same in both.

(streams-or-sockets)=
**Streams or sockets.** Both serve the same requests in the same way. Choose
by where the bytes are and where the work should run:

| | `adopt_stream()` | `adopt_connection()` |
|---|---|---|
| The peer's bytes | In the process: a tunnel's frames, another protocol's payload | In a socket that the application accepted |
| Async form: where TLS and HTTP run | On the event loop that feeds the stream | On the server's I/O threads |
| Cost of a small request | No system call, no thread switch | Two socket writes, two reads and two wakeups more |
| Many busy connections, TLS, big bodies | Share the one thread of the event loop | Spread over the I/O threads, in parallel with the event loop |
| File responses | Read by the server's file threads, copied through the transport | `sendfile` on plaintext sockets |
| Backpressure | `pause_reading()` / `pause_writing()`, or blocking `read()` / `write()` | The socket buffers |

For an `asyncio` application that takes bytes off a tunnel, the stream is the
shorter path, and the more so the smaller the requests are: see the
[measurements](adopted-stream-performance). Where one event loop would not
keep up with the encryption or the parsing of all connections, a socket pair
moves that work to the I/O threads. In blocking code the stream saves the
socket pair and its descriptors, not time: a `SyncAdoptedStream` is served by
an I/O thread either way, and for big bodies a socket pair is faster. A file
descriptor per connection matters at some point too: a stream has none.

**What is the same, and what is not.**

- *Limits.* A stream counts for `max_connections` and
  `max_connections_per_client` like an adopted socket. The async form counts
  from `connection_made()` on, and a stream that is never connected takes
  nothing; the sync form counts from `adopt_stream()` on. A refused
  connection is closed at once: `transport.close()` inside
  `connection_made()`, or a `SyncAdoptedStream` that has ended already
  (`closed` is true, `read()` returns `b""`).
- *TLS.* With `AdoptedListenConfig(tls=...)` the server ends TLS on the
  stream: the bytes that pass through it are the TLS records. A single
  `data_received()` call with 2 GiB or more ends the connection and takes
  nothing of its data.
- *Files.* `FileResponse` and static files are read by the server's file
  threads, never on the event loop. `sendfile` needs a socket.
- *HTTP/3.* None, and no `Alt-Svc` header, as for every adopted connection.
- *Stopping.* `stop_adopted_listener()` and `stop()` treat streams like
  sockets: idle ones close at once, requests get the grace period. For a
  stream "closed" means `transport.close()`, or a `read()` that returns
  `b""`. An `adopt_stream()` that races with a stop either raises
  `RuntimeError` or returns a stream that the server closes.
- *Ownership.* The application owns the transport or the channel, and the
  server only asks it to close. Dropping a stream without `connection_lost()`
  or `close()` leaks nothing in the process, but the server keeps the
  connection until one of its timeouts ends it: tell it.

**The event loop of an async stream.** The event loop that awaited
`adopt_stream()` serves the stream, and the server arms one timer of that
loop for the earliest of its timeouts; a server without connections does not
wake the loop. When the server stops, connections that are still open are
aborted (`transport.abort()`), and whatever the application calls on their
streams afterwards is ignored. Stop the server before you close an event
loop that served streams. If a loop is closed without that, the server
notices at the next `adopt_stream()` or when it stops: it gives up that
loop's connections, frees their slots, and their handlers' responses go
nowhere. After `fork()`, the child's copies of both kinds of stream do
nothing: the server that served them is in the parent.

**Limits.**

- A running server and a running adopted listener, as for
  `adopt_connection()`: `RuntimeError` otherwise.
- `AsyncAdoptedStream.connection_made()` raises `RuntimeError` on another
  thread or event loop than the one that awaited `adopt_stream()`, and when
  it is called twice. `data_received()` before it raises too.
- The transport has the methods of `asyncio.Transport` that the server calls
  (see the table above); `connection_made()` raises `TypeError` if one is
  missing. It need not derive from that class: uvloop's transports don't, and
  work.
- The transport must stop calling `data_received()` after `pause_reading()`, as
  asyncio's do. The server doesn't enforce it: it keeps what it is given, so a
  transport that ignores the pause lets a peer fill the memory.
- `data_received()` takes `bytes`, as asyncio's transports give it.
- The transport's `write()` must not block and must accept `bytes`. If it
  raises, the error goes to `sys.unraisablehook` and the connection is
  over: the transport's `abort()` is called and nothing is written any more,
  because the peer could not tell that a part is missing.

## Running the server

`app.run()` (or `run_app(app)`) serves until SIGINT or SIGTERM and is the
usual entry point of a server process. To start and stop a server from your
own code, use the server class of your code's form: `AsyncServer` from
asyncio code, `SyncServer` from blocking code. Both have the same methods
(awaited on `AsyncServer`, blocking on `SyncServer`) and both serve every
execution mode.

Both calls use the configuration of the application. `run_app(app, host=...,
port=...)` changes only the address of its listener and keeps TLS, HTTP/3 and
everything else; with several listeners, or together with `config=`, it raises
`TypeError`. `app.run(config)` and `run_app(app, config=config)` replace the
whole configuration.

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
import asyncio

from wirehawk.web import AsyncServer


async def main() -> None:
    server = AsyncServer(app)  # or app.make_async_server(config)
    await server.start()  # startup hooks, bind, accept
    print(server.addresses[0].url)
    ...
    await server.stop()  # graceful: no new connections, shutdown hooks, running requests end, cleanup hooks


asyncio.run(main())
# or: asyncio.run(AsyncServer(app).run())  serves until SIGINT/SIGTERM
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.web import SyncServer

server = SyncServer(app)  # or app.make_sync_server(config)
server.start()  # startup hooks, bind, accept; returns once it accepts
print(server.addresses[0].url)
...
server.stop()  # graceful: no new connections, shutdown hooks, running requests end, cleanup hooks

# or: SyncServer(app).run()  serves until SIGINT/SIGTERM (what app.run() does)
```

:::
::::

| Method | `AsyncServer` | `SyncServer` |
| --- | --- | --- |
| `start()` | `await server.start()` | `server.start()` |
| `stop()` | `await server.stop()` (does nothing if not running) | `server.stop()` |
| `reload_tls()` | `await server.reload_tls()` (see [below](renewing-tls-certificates)) | `server.reload_tls()` |
| `serve_forever()` | starts if needed, serves until `request_stop()`, `stop()` or cancellation, then stops | starts if needed, serves until `request_stop()` or `stop()`, then stops |
| `run()` | `serve_forever()` with SIGINT/SIGTERM handlers on the running loop | `serve_forever()` with SIGINT/SIGTERM handlers; forks worker processes when `WorkersConfig.processes > 1` |

On SIGHUP, `run()` [reloads the TLS certificates](renewing-tls-certificates).
Both `run()` methods restore the signal handlers they replaced when they
return, including `SIG_IGN` and (`AsyncServer`) a handler the loop had for
the signal.

`Server` is their common base: `app`, `config`, `addresses`, `mode`,
`running`, `connection_count`, `websocket_count`, [`status()`](server-status) and `request_stop()` (thread- and
signal-safe; a request made before or during startup is honoured once the
server serves). Use it in annotations that accept either form;
`Server(app)` raises `TypeError`.

Where the code runs:

- `AUTO` mode: `AsyncServer` runs on the calling event loop. `SyncServer`
  runs its own event loop (made by `ExecutionConfig.loop_factory`): `run()`
  (and so `app.run()` and `run_app()`) runs it on the calling thread, so
  startup hooks on the main thread can add loop signal handlers;
  `start()` and `serve_forever()` run it on a background thread. Lifecycle
  hooks and `async def` handlers run on that loop, plain `def` handlers on
  worker threads.
- `THREADED` mode: handlers run on native worker threads and the lifecycle
  hooks on the server's own hook loop thread, whichever class drives it.
  `AsyncServer` runs the blocking start and stop steps in a worker thread, so
  the calling loop keeps running; a cancelled `start()` waits for the step
  to finish and then stops the server again.

An application can have several servers at a time, for example one for a reverse proxy and one for direct
clients: `SyncServer(app, config)` for each. A request goes by the config of the server it came in on.
`app.config` is that of the last server made with a config of its own; setting it later doesn't change a
server that exists. Each server runs the lifecycle hooks when it starts and
stops. So `on_startup` can run while the application serves already, and `on_cleanup` while another server still
does: count the servers if a hook opens or closes something they share, such as a database pool. With `Application(runtime_routes=True)`, only one can run at a time.

(server-status)=
### Server status

`server.status()` tells what a server is doing now: its listeners, its connections and its threads, and which
versions of the native libraries are in it. In a handler, `request.server` is the server that the request came in on.
Neither blocks or waits, so both are the same for `AsyncServer` and `SyncServer`, and for `async def` and `def` handlers.

::::{tab-set}
:::{tab-item} async

```python
from wirehawk.web import Application, AsyncRequest, NetworkList, Response

ADMINS = NetworkList(["127.0.0.0/8", "::1", "192.168.1.0/24"])
app = Application()


@app.get("/status", networks=ADMINS)
async def status(request: AsyncRequest) -> Response:
    return Response(text=request.server.status().to_json(), content_type="application/json")
```

:::
:::{tab-item} sync

```python
from wirehawk.web import Application, NetworkList, Response, SyncRequest

ADMINS = NetworkList(["127.0.0.0/8", "::1", "192.168.1.0/24"])
app = Application()


@app.get("/status", networks=ADMINS)
def status(request: SyncRequest) -> Response:
    return Response(text=request.server.status().to_json(), content_type="application/json")
```

:::
::::

Protect such a route by [networks](route-networks) or a [login](authentication.md): the versions and the addresses
of the listeners are of use to an attacker. Nothing in it is about a client or a request. A route like this one with
`def` needs a free handler thread to answer, so use `async def` if you want to see from outside that all are taken.

| `ServerStatus` | |
| --- | --- |
| `state` | A `ServerState`: `STOPPED`, `STARTING`, `RUNNING` or `STOPPING` |
| `mode` | The `ExecutionMode` |
| `pid` | The process that answers |
| `uptime` | Seconds since the server runs, `None` unless it is `RUNNING` |
| `listeners` | `kind` (a `ListenerKind`), `address` (`https://127.0.0.1:8443`, `unix:/run/app.sock` or `adopted:name`) and `http3` of each |
| `connections` | `open`: those that are served. `limit`: `ServerLimits.max_connections`. `admitted`: those that count against it, also the ones that wait, are in their TLS handshake or have sent nothing yet. The last two are `None` without a limit. `accept_failures`: how often taking a waiting connection [failed](open-files) since the start |
| `websockets` | `open`, and `limit`: [`ServerLimits.max_websockets`](server-websocket-limit) or `None` |
| `io_threads` | [The threads for the network](io-threads): `configured`, `active`, `grown`, `shrunk` and the `scaling` that applies. That is `FIXED` as well where there is nothing to adapt, such as on other systems than Linux |
| `handler_threads` | The threads for `def` handlers: `threads`, how many are `busy`, how many calls are `queued`, and for how many seconds the oldest of these has waited (`oldest_wait`) |
| `awaited_handler_threads` | The same for the second pool of `AUTO` mode, see below. `None` in threaded mode |
| `loop_delay` | By how many seconds the event loop is late, measured at least once a second. `None` in threaded mode |
| `core` | The versions of `wirehawk` and of its libraries: `tls`, `http2`, `http3` and `quic` |

`to_json()` has the same names. How to read the figures:

- **All handler threads `busy` and calls `queued`:** the `def` handlers wait for something slow, or are too many for the
  threads. Raise `handler_threads`, or find out what they wait for. A `def` handler with an open WebSocket keeps
  its thread busy all the time.
- **`oldest_wait` keeps growing:** no thread gets free. The handlers that run are stuck, or keep their threads for long.
- **`loop_delay` well above 0:** something blocks the event loop, such as `time.sleep()` or a long computation in an
  `async def` handler. While it is blocked, an `async def` status route can't answer either: ask from a `def` handler
  or a thread of your own, which see the delay grow.
- **There are two pools in `AUTO` mode**, each with `handler_threads` threads. A `def` handler runs in the second one,
  `awaited_handler_threads`, if the event loop has to wait for its end: behind a middleware, a login or some rate limits. `def`
  functions of the login itself run there, too. Every other `def` handler is in `handler_threads`.
- **Static files are in neither** in `AUTO` mode: they have [threads of their own](file-responses), which the status doesn't show.
- **`admitted` much higher than `open`:** many clients connect and then send nothing, or don't get further than the handshake.
- The figures are read one after the other while the server goes on, so they need not match exactly.
- **`STOPPING`:** the figures tell what the server still waits for: open connections, WebSockets and busy handler
  threads. See [a stop that takes long](slow-shutdown). Before the server runs and once it is stopped, they are 0.
  `listeners` is empty unless the server is `RUNNING`.
- `status()` works in every state, and from any thread.
- With several worker processes, each one tells its own. `pid` says which one answered.

For metrics, take the figures that you need:

```python
from wirehawk.web import Server


def metrics(server: Server) -> dict[str, float]:
    status = server.status()
    return {
        "connections": status.connections.open,
        "accept_failures": status.connections.accept_failures,
        "websockets": status.websockets.open,
        "io_threads": status.io_threads.active,
        "handlers_busy": status.handler_threads.busy,
        "handlers_queued": status.handler_threads.queued,
        "handlers_oldest_wait": status.handler_threads.oldest_wait,
        "loop_delay": status.loop_delay or 0.0,
    }
```

What protects each route is in another report, [`app.protection_report()`](protection-report).

(shutdown-in-containers)=
### Shutdown in containers and services

On SIGTERM the server gives requests in flight up to
`ServerTimeouts.shutdown_grace` (10 seconds by default) to finish, and runs the
`on_cleanup` hooks after that. One stuck client is enough to use up the whole
grace. Container runtimes and service managers kill the process some time after
SIGTERM: `docker stop` after 10 seconds by default. The hooks may then never
run, so a database isn't closed or a queue not flushed.

The grace and the time your cleanup needs must fit into that stop timeout
together. Either raise the stop timeout (`docker stop -t 30`,
`stop_grace_period: 30s` in Compose, `terminationGracePeriodSeconds` in
Kubernetes, `TimeoutStopSec=` in systemd), or lower the grace:

```python
from wirehawk.web import Application, ServerConfig, ServerTimeouts

app = Application(config=ServerConfig(timeouts=ServerTimeouts(shutdown_grace=5)))
```

With several worker processes, the main process kills a worker that still runs
`shutdown_grace + WorkersConfig.kill_after` seconds (20 by default) after the
signal.

(slow-shutdown)=
### A stop that takes long

While a server stops, [`server.status()`](server-status) tells what it still waits for. Don't count on a
status page then, as the server stops taking connections. Log it from a thread instead, which goes on whatever the
server does:

```python
import logging
import threading
import time

from wirehawk.web import Application, Server, ServerState, SyncServer

log = logging.getLogger("app")


def watch_the_stop(server: Server, every: float = 2.0) -> None:
    while (status := server.status()).state is not ServerState.STOPPED:
        if status.state is ServerState.STOPPING:
            log.warning(
                "still stopping: %d connections, %d WebSockets, %d def handlers",
                status.connections.open,
                status.websockets.open,
                status.handler_threads.busy
                + (status.awaited_handler_threads.busy if status.awaited_handler_threads else 0),
            )
        time.sleep(every)


app = Application()
server = SyncServer(app)
server.start()
threading.Thread(target=watch_the_stop, args=(server,), daemon=True).start()
```

`AsyncServer` works the same: start the thread after `await server.start()`.

What the figures tell:

- **WebSockets are left:** the server has sent each a close frame (1001) already. These clients don't answer it. It
  closes them after `shutdown_grace`.
- **Other connections are left:** requests still run, or their responses are still sent. The server waits for them up to
  `shutdown_grace`. End long streams in an `on_shutdown` hook.
- **Only `def` handlers are left:** nothing can cancel these. The stop waits for those in `handler_threads` even after
  the grace period. It gives up on those in `awaited_handler_threads`, but the process can't exit before they end.
  Give what they wait for a timeout.
- **Nothing is left:** an `on_shutdown` or `on_cleanup` hook takes the time, or an `async def` handler that doesn't end
  when it is cancelled. The server waits up to 5 seconds for such a handler.

### Starting and stopping again

A stop closes the listeners first, and the grace period begins. Then the `on_shutdown` hooks run, while requests still
finish: end long streams there. The `on_cleanup` hooks run after the last request: close what handlers use there, such
as a database pool. The time that `on_shutdown` hooks take is part of the grace period.

`start()` and `stop()` run one at a time, in both classes: a `start()` made
while a `stop()` runs waits for it to finish and then starts the server
again, and a second `stop()` returns once the server is stopped.
`stop()` also waits for a listener that `stop_unix_listener()` or
`stop_adopted_listener()` is still closing. The two share that listener's
wait: it ends when the shorter of the two grace periods is over, and both calls
return once its connections are gone.
`stop()` closes connections without a request at once: idle ones, and those
that are still in the TLS handshake or have not sent enough to tell HTTP/2 from
HTTP/1.1. Running requests, their streamed responses and WebSockets get the
grace period.
When `stop()` returns, the listening sockets are closed: new connections are
refused and another server can bind the port. Don't rely on this while the
interpreter exits: a `stop()` from a late `atexit` handler may raise, and the
port can stay open until the process ends. Stop the server before interpreter
exit. The exit hook stops the I/O threads without a grace period and pending
callbacks and futures may never complete.

In `AUTO` mode an `AsyncServer` needs the event loop that started it, so await
`stop()` there, before the loop is closed. If you forget it (`asyncio.run()`
returns while the server still runs), nothing can answer requests or run the
hooks any more. The server then ends as soon as an event loop uses wirehawk for
the first time, or when you call `start()`, `stop()`, `serve_forever()`
or `run()` in another loop. It closes its port and its connections without a
grace period and logs a warning. `on_shutdown` and `on_cleanup` hooks that have
not run by then don't run. Until the server ends, its port accepts connections
that nobody answers. You can start it again in the new loop; `start()` waits for
plain `def` handlers that still run. If the loop was closed while `start()` was
in a hook, the next `start()` or `stop()` of the server gives that start up,
also with a warning. A server in `THREADED` mode and a `SyncServer` have threads
of their own, so neither is affected.

Size connection and body limits for the available memory. After an allocation
failure, an HTTP/3 listener may stop receiving packets until the server
restarts. See [the limits of the native engine](native-engine-limits).

A handler or startup hook cannot stop its own server with `stop()`: the stop
would wait for that handler or hook, so the call raises `RuntimeError`. Call
`server.request_stop()` instead; `serve_forever()` and `run()` then stop the
server. To fail the start, raise from the startup hook. A `stop()` from a
shutdown or cleanup hook does nothing, since the server is stopping already.
Likewise, a `start()` from a handler or lifecycle hook raises `RuntimeError`.

A startup hook that raises ends the start: the startup hooks after it don't run. All
`on_shutdown` and `on_cleanup` hooks run then, as in every stop, so a cleanup hook has to cope with
something that was never opened. One of these that raises doesn't keep the others from running.
`stop()` raises its error once the server is stopped, or an `ExceptionGroup` if several hooks of a
list failed. If hooks of both lists failed, it raises the error of `on_cleanup`, with that of `on_shutdown` as
its `__context__`. After a failed start their errors are logged, and `start()` raises that of the start.

Only a cancellation ends a list early, such as that of `asyncio.timeout()` around `await server.stop()`,
or an `asyncio.CancelledError` that a hook lets out. If a hook cancels a task and awaits it, catch the
`CancelledError` there.

If an address cannot be bound, `start()`, `serve_forever()`, `run()` and
`run_app()` raise `wirehawk.BindError`, an `OSError` with `errno` and
`strerror` set. That includes a host name that doesn't resolve: `errno` is
`EADDRNOTAVAIL` and `__cause__` the resolver's error. The server is not running
then and can be started again:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
import errno

try:
    await server.start()
except OSError as exc:
    if exc.errno != errno.EADDRINUSE:
        raise
    print(f"port in use: {exc.strerror}")
```

:::

:::{tab-item} Sync
:sync: sync

```python
import errno

try:
    server.start()
except OSError as exc:
    if exc.errno != errno.EADDRINUSE:
        raise
    print(f"port in use: {exc.strerror}")
```

:::
::::

With worker processes, `run()` checks the addresses before it starts the first
one, and raises the same `BindError`. A TCP port that another program shares
(`SO_REUSEPORT`) counts as in use too, such as that of the same server started
twice. To run several on purpose, for example to replace one without a gap,
give all of them `ListenConfig(reuse_port=True)`. HTTP/3 connections can break
when one of them ends. A worker binds its TCP sockets
itself, once its startup hooks ran. If that fails, it is logged and the worker
restarted, as after any other crash.

A worker that ends is restarted after a pause that doubles with every quick
failure (`restart_backoff`, `restart_backoff_max`). After `max_rapid_restarts`
of them in a row its place stays empty, which is logged as an error. When no
worker is left because the last one failed, `run()` raises `RuntimeError`: the
process ends with an exit code other than 0 (also with
`restart_on_crash=False`), and a service manager
(`Restart=on-failure` in systemd) or container runtime can start it again.

(stall-timeout)=
**Workers that are stuck.** A worker whose event loop is blocked, or whose handler threads all
wait for something that never comes, doesn't end. It still accepts its share of
the new connections, and they hang. `stall_timeout` replaces such a worker:

```python
from wirehawk.web import Application, ServerConfig, WorkersConfig

app = Application(config=ServerConfig(workers=WorkersConfig(processes=4, stall_timeout=60)))
```

A worker counts as stuck if for so many seconds

- its event loop did not turn (`AUTO` mode), as with `time.sleep()` or a deadlock in an `async def` handler,
- `def` handlers waited for a thread and none of them got one (both modes), or
- something kept the GIL (both modes), such as an extension module that never releases it.

The main process logs which worker it was and why, and sends it SIGTERM. If it can still react, it stops as on
shutdown, with `shutdown_grace + kill_after` seconds until SIGKILL. If it doesn't begin to stop, SIGKILL comes after
`kill_after` seconds (10 by default; never less than 2 seconds or a quarter of `stall_timeout`, whichever is shorter). It
accepts connections until then, so lower `kill_after` if that is too long. Its other requests and WebSockets end
with it. A new worker follows, after the pause for a failure as above. With `restart_on_crash=False` none does. A worker
that ran for more than `restart_reset_after` seconds isn't a quick failure: with the defaults, workers that get stuck
again and again are replaced again and again.

- It is off by default, because it can't tell a deadlock from work that takes long. Choose a time well above
  the longest that a handler keeps its thread or blocks the loop. For most applications that is a minute or more;
  the minimum is 1 second.
- A `def` handler with an open WebSocket or a long stream keeps its thread. If these take all threads and further
  requests wait, the worker counts as stuck. Set `handler_threads` higher than their number.
- Many waiting requests alone are no reason: as long as one of them gets a thread now and then, the worker goes on.
- It takes a few seconds longer than `stall_timeout` to notice.
- A worker is watched while it serves, not in its startup and shutdown hooks: one that hangs there isn't replaced.
- Time in which the machine sleeps, the worker is stopped (SIGSTOP) or a debugger such as `gdb` is attached to it
  doesn't count. `breakpoint()` does count: leave the option off while you debug.
- It needs `processes` above 1. With one process nobody could replace it, and the server logs a warning. There,
  watch `loop_delay` and `oldest_wait` of the [server status](server-status), or let a service manager or
  container runtime check a route of yours.

**HTTP/3 with several workers.** The main process opens the UDP sockets, one
per worker, and gives those of a worker that ended to the next one. So a restart
doesn't disturb the HTTP/3 connections of the other workers. Until the new worker
is ready, new HTTP/3 connections that the system assigns to its socket have to
wait; browsers use HTTP/2 over TCP meanwhile. With a worker that fails again and
again, that lasts until its place is given up. When a worker's place stays empty, its
sockets close, and HTTP/3 connections of other workers can break once. The
system chooses the worker by the addresses and ports of a datagram: a client
whose address or port changes, such as a phone that leaves the Wi-Fi, can reach
another worker, and has to connect again.

If the main process is killed, its workers stop by themselves as on SIGTERM.
The main process waits for its own workers only. As process 1 of a container it
doesn't clean up after other processes that lost their parent: use an init
(`docker run --init`) if your application leaves such processes behind.

Worker processes (`WorkersConfig.processes > 1`) are forked by
`SyncServer.run()` (and so `app.run()` and `run_app()`) only.
`AsyncServer.run()` raises `TypeError` for them, because a process with a
running event loop cannot fork safely; `start()` and `serve_forever()` of
either class serve in the current process.

A process that calls `fork()` itself while a server runs (`multiprocessing`
with the `fork` start method, `os.fork()`) keeps the server: in the child,
that server is not running. `running` is false there, `stop()` and the
`stop_..._listener()` methods return at once without running a hook, and the
listeners, their sockets and their socket files stay the parent's.
`addresses` still tells where the parent's server listens. This holds for
`SyncServer` and `AsyncServer` alike. The child can start a server of its own,
also for the same application. Python warns about such a fork, because locks of
other libraries can hang the child: fork before you start the server, or use
the `spawn` or `forkserver` start method. In the child of a process with a running
event loop, leave through `os._exit()` or start a new event loop; do not
return into the parent's.

(renewing-tls-certificates)=
### Renewing TLS certificates

`reload_tls()` replaces the certificate of a running server. It reads the
files named in `ListenConfig.tls` again (certificate, key and client CAs) and
uses them for new connections, on every TLS listener and for HTTP/3 too. The
files of an [adopted listener](adopted-listeners) with
`AdoptedListenConfig.tls` are part of the same reload. Open
connections and WebSockets carry on untouched, also those of clients whose CA
is no longer in the file.

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk import TLSError

try:
    await server.reload_tls()
except TLSError as exc:
    print(f"still using the old certificate: {exc}")
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk import TLSError

try:
    server.reload_tls()
except TLSError as exc:
    print(f"still using the old certificate: {exc}")
```

:::
::::

- It is all or nothing: if any file is missing, unreadable or doesn't match
  its key, it raises `TLSError` and every listener keeps what it has.
- Replace the files before the reload, not during it. A certificate and key
  that don't match yet are refused, and the old ones stay in use.
- It raises `RuntimeError` if the server is not running or has no TLS
  listener.
- Handlers may call it. `run_app()` and `app.run()` use a `SyncServer`; to
  call its `reload_tls()`, create the server yourself and use `run()`. From an
  `async def` handler of that server, call it with
  `await asyncio.to_thread(server.reload_tls)`, as it blocks while it reads the
  files.
- Certificates given as `cert_data`, `key_data` or `pkcs12_data` stay as they
  are. Clients can't resume TLS sessions from before the reload; they make a
  full handshake.

**SIGHUP** does the same for a server started with `run()`, `app.run()` or
`run_app()`, so an ACME client's deploy hook needs no code in the application:

```bash
certbot renew --deploy-hook "systemctl kill -s HUP --kill-whom=main my-app.service"
```

The result is logged to `wirehawk.web`; a failed reload keeps the old
certificate. Every `run()` treats the signal alike, in each execution mode,
with or without worker processes:

- SIGHUP never ends the server, also not when its terminal is closed. Stop it
  with SIGINT or SIGTERM. Without a TLS listener there is nothing to reload,
  and the server only logs that.
- If the application installed its own SIGHUP handler before `run()`, the
  server starts the reload and then calls that handler. The exception is one
  installed with `loop.add_signal_handler()` on uvloop, which doesn't let the
  server call it: that handler stays, the server logs a warning, and the
  handler has to call `reload_tls()`.
- A handler installed later, such as in a startup hook, replaces the server's
  in that process.
- Before `run()` has started, SIGHUP does what it does in any Python process:
  it ends it.

As with SIGINT and SIGTERM, only a `run()` on the main thread can handle the
signal. `start()` and `serve_forever()` don't touch signal handlers: call
`reload_tls()` there. Windows has no SIGHUP.

With worker processes, send SIGHUP to the main process, which tells every
worker to reload. The application's own handler is called in each process that
gets the signal, so only in the main process here. `SyncServer.reload_tls()` checks the files, then tells every worker, too,
from the main process or from a handler in any worker. It returns without
waiting for the workers, so for a moment some may still use the old
certificate. A worker that is restarted reads the files as they are then.

## Sync and async classes

Every server class whose methods block in one form and are awaited in the
other comes as a pair with the same method names, plus a common base for
annotations that accept either form. The base cannot be instantiated.

| Area | Common base | Async form | Sync form |
| --- | --- | --- | --- |
| Requests | `Request` | `AsyncRequest` (`async def` handlers) | `SyncRequest` (`def` handlers) |
| Class-based views | `View` | `AsyncView` | `SyncView` |
| Middleware classes | `Middleware` | `AsyncMiddleware` (`AUTO` mode) | `SyncMiddleware` (`THREADED` mode) |
| [Bans](bans) | `BanMiddleware` | `AsyncBanMiddleware` (`AUTO` mode) | `SyncBanMiddleware` (`THREADED` mode) |
| Streaming responses | `StreamResponse` | `AsyncStreamResponse` | `SyncStreamResponse` |
| Request body streams | `BodyReader` | `AsyncBodyReader` | `SyncBodyReader` |
| Multipart readers | `MultipartReader` | `AsyncMultipartReader` | `SyncMultipartReader` |
| Multipart parts | `BodyPartReader` | `AsyncBodyPartReader` | `SyncBodyPartReader` |
| WebSockets | `WebSocket` | `AsyncWebSocket` | `SyncWebSocket` |
| Servers | `Server` | `AsyncServer` | `SyncServer` |

(callback-forms)=
### Callbacks

Callbacks come in both forms as well. Write them like your handlers, and don't mix the two:

| Your application | Callbacks |
| --- | --- |
| `async def` handlers | `async def`. They are awaited on the event loop and can use the same database or HTTP client as the handlers. |
| `def` handlers | Plain `def`, which may block. In `THREADED` mode the server doesn't start with an `async def` that decides about requests, such as `verify`. |

A plain `def` next to `async def` handlers often works, but may run on the event loop, where one that waits
holds up every other request. An `async def` next to `def` handlers costs a change between threads for each call.

This goes for lifecycle hooks, [`on_response_prepare`](response-hooks), [`on_security_event`](security-events.md) and `on_refusals`,
the functions of an [`AuthConfig`](authentication.md), `check_subject` of [`SignedLinks`](signed-link-subject),
`claim` of [`SignedRequests`](signed-requests-repeats), and `on_change` of a [`BanList`](storing-bans). Functions that only compute
something are a plain `def` everywhere: the access log `formatter`, and `message` of `SignedRequests`.

(cgi-variables)=
## CGI variables

`request.cgi_variables(script_name="")` describes the request with the variables of CGI, which gateways to CGI, FastCGI and
similar programs need. It is the same in both forms, and nothing is waited for:

```python
variables = request.cgi_variables("/legacy")
# {"REQUEST_METHOD": "GET", "SCRIPT_NAME": "/legacy", "PATH_INFO": "/report", "QUERY_STRING": "year=2026",
#  "REMOTE_ADDR": "192.0.2.7", "HTTP_HOST": "example.org", ...}
```

- `script_name` is the path that belongs to the program behind the gateway: `PATH_INFO` is what follows it. A path that the
  request isn't under is a `ValueError`.
- `PATH_INFO` is decoded, and `REQUEST_URI` is the path and query as they were sent. The characters of every value stand for bytes (Latin-1).
- A `%2F` in the path is a `/` in `PATH_INFO`, but no separator for the router. A program that routes by `PATH_INFO` may thus
  serve a path that another route answers or protects: refuse such paths with [`strict_paths`](strict-paths), or compare
  `request.raw_path` yourself.
- `HTTP_HOST`, `SERVER_NAME` and `SERVER_PORT` are those of `request.host`, which a middleware that changes the `Host` header doesn't change.
- `REMOTE_ADDR` is the client behind a [trusted proxy](behind-a-reverse-proxy), then without a `REMOTE_PORT`. On a Unix domain
  socket both are missing.
- Headers are those that middlewares left in `request.headers`. Several of one name are joined. `Proxy`, `Transfer-Encoding`
  and names with an underscore are left out: a client could pretend with them to be someone else.

[WSGI applications](wsgi.md) are served with it, and need no gateway of your own.

## Middlewares

A middleware wraps the handler chain: it receives the request and the rest
of the chain as `handler`, and returns a response. Its form follows the
execution mode: async middlewares in `AUTO` mode (they also wrap plain `def`
handlers there), blocking middlewares in `THREADED` mode. The server refuses
a middleware of the other form when it starts, with a `TypeError` that names
the mode it needs.

What a middleware changes in `request.headers` is changed for the rest of the
chain and the handler, `def` handlers behind an async middleware included, and
`request.raw_headers` and `request.cookies` follow. `request.host` and `request.url`
stay as the client sent them, also if the `Host` header is changed. So a
middleware can remove headers that a client must not send, or add what it verified.

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.web import Application, AsyncMiddleware, AsyncRequest, HTTPUnauthorized, StreamResponse
from wirehawk.web.middleware import AsyncHandler


async def timing(request: AsyncRequest, handler: AsyncHandler) -> StreamResponse:
    response = await handler(request)
    response.headers["X-Handled"] = "1"
    return response


class RequireToken(AsyncMiddleware):
    def __init__(self, token: str) -> None:
        self.token = token

    async def __call__(self, request: AsyncRequest, handler: AsyncHandler) -> StreamResponse:
        if request.headers.get("Authorization") != f"Bearer {self.token}":
            raise HTTPUnauthorized()
        return await handler(request)


app = Application(middlewares=[timing, RequireToken("secret")])
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.web import (
    Application,
    ExecutionConfig,
    ExecutionMode,
    HTTPUnauthorized,
    ServerConfig,
    StreamResponse,
    SyncMiddleware,
    SyncRequest,
)
from wirehawk.web.middleware import SyncHandler


def timing(request: SyncRequest, handler: SyncHandler) -> StreamResponse:
    response = handler(request)
    response.headers["X-Handled"] = "1"
    return response


class RequireToken(SyncMiddleware):
    def __init__(self, token: str) -> None:
        self.token = token

    def __call__(self, request: SyncRequest, handler: SyncHandler) -> StreamResponse:
        if request.headers.get("Authorization") != f"Bearer {self.token}":
            raise HTTPUnauthorized()
        return handler(request)


config = ServerConfig(execution=ExecutionConfig(mode=ExecutionMode.THREADED))
app = Application(config=config, middlewares=[timing, RequireToken("secret")])
```

:::
::::

The chain passes `handler` by keyword, so the parameter must be named
`handler`. `Middleware` is the common base of the two classes, for
`isinstance()` checks and annotations; it declares no `__call__` and cannot be
instantiated.

See [authentication](authentication.md), [signed links](signed-links.md), [signed requests](signed-requests.md), [CORS](cors.md), [rate limits and bans](protection.md), [security events](security-events.md), [request limits and state](requests.md), [the current request](current-request), [class-based views](views.md) and [access logging](logging.md).

(security-headers)=
## Security headers

`ServerConfig.security_headers` adds a preset of security headers to the
application's responses and to the [errors the server sends itself](native-errors).
It is off by default and works the same with `async def` and `def` handlers in
both execution modes.

```python
from wirehawk.web import Application, SecurityHeadersConfig, ServerConfig

app = Application(config=ServerConfig(security_headers=SecurityHeadersConfig()))
```

| Header | Value |
| --- | --- |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `referrer_policy`: `ReferrerPolicy.NO_REFERRER` (default), another `ReferrerPolicy` or `None` to leave the header out |
| `X-Frame-Options` | `frame_options`: `FrameOptions.DENY` (default), `FrameOptions.SAMEORIGIN` or `None` to leave the header out |
| `Permissions-Policy` | `permissions_policy`: a string. Not sent by default. |
| `Content-Security-Policy` | `content_security_policy`: a string, for the responses that set none. Not sent by default. |
| `Strict-Transport-Security` | `hsts`: an [`HSTSConfig`](hsts). Not sent by default. |
| Any other | `extra`: names and values, as a mapping or pairs. None by default. |

An application with forms, a camera and a policy for its scripts could use:

```python
from wirehawk.web import Application, FrameOptions, ReferrerPolicy, SecurityHeadersConfig, ServerConfig

headers = SecurityHeadersConfig(
    frame_options=FrameOptions.SAMEORIGIN,
    referrer_policy=ReferrerPolicy.SAME_ORIGIN,
    permissions_policy="camera=(self), microphone=(self), geolocation=()",
    content_security_policy="default-src 'self'; object-src 'none'; base-uri 'none'",
    extra={"X-XSS-Protection": "0"},
)
app = Application(config=ServerConfig(security_headers=headers))
```

Values are checked when the config is built. They must be one line of visible ASCII, and `extra`
follows the rules of [`error_headers`](native-errors). It refuses the headers that have a field of their
own. The whole preset can have up to 64 fields and 8 KiB. What a policy means is not
checked: browsers ignore the parts they don't know, so look at their console once.

:::{warning}
With `no-referrer`, the default, browsers send `Origin: null` with the forms of your own pages.
A check of yours that compares `Origin` with your site then refuses them.
Use `ReferrerPolicy.SAME_ORIGIN` for an application with such a check: other sites still
learn nothing. See also [requests from other sites](cross-site-requests).
:::

The preset covers every response of the application: complete, streamed and
[proxied](proxying.md) ones, files, HTTP exceptions, 404, 405 and the 500 page of
a failing handler.

A header you set yourself wins. The preset only adds a header whose name
(in any case) the response doesn't have, so there are no duplicates:

- In application responses, headers of the handler, of a middleware, of an
  [`on_response_prepare` hook](response-hooks) or of a `ProxyResponse`'s upstream win. The preset is
  applied after the hooks: they don't see its headers and can't remove them, but
  can set another value.
- A page with its own `Content-Security-Policy` replaces that of the preset as a whole.
  The two are not merged, so repeat the parts that should hold there too.
- In the server's own errors, `ServerConfig.error_headers` win. These don't
  apply to application responses.

A dashboard that is embedded in pages of the same origin needs
`frame_options=FrameOptions.SAMEORIGIN`. `X-Frame-Options` can't name other origins. To
allow those, leave it out and name them in the `Content-Security-Policy`:

```python
from wirehawk.web import Application, SecurityHeadersConfig, ServerConfig

headers = SecurityHeadersConfig(
    frame_options=None,
    content_security_policy="frame-ancestors 'self' https://home.example",
)
app = Application(config=ServerConfig(security_headers=headers))
```

Browsers ignore `X-Frame-Options` if the policy has `frame-ancestors`.

A successful WebSocket handshake (101) doesn't get the preset, as it has no document to
protect. Pass `headers=` to `request.websocket()` to add headers there. A
refused handshake, such as the 403 for an `Origin` that isn't allowed, is an ordinary
response and gets the preset. The preset doesn't check `Origin`: for that, set
[`WebSocketConfig.allowed_origins`](websocket-origins).

(hsts)=
### Strict-Transport-Security

`hsts=HSTSConfig()` tells browsers to use only HTTPS for your host. It is for a server
that ends TLS itself. Behind a proxy that does, let the proxy send the header.

```python
from wirehawk.web import Application, HSTSConfig, SecurityHeadersConfig, ServerConfig

headers = SecurityHeadersConfig(hsts=HSTSConfig(max_age=300))
app = Application(config=ServerConfig(security_headers=headers))
```

| `HSTSConfig` | |
| --- | --- |
| `max_age` | How many seconds browsers remember it, a year by default. 0 makes them forget. |
| `include_subdomains` | Also for all subdomains, whoever runs them. Off by default. |
| `preload` | Asks browser vendors to build your domain in, once you submit it to <https://hstspreload.org>. Needs `include_subdomains` and at least a year. Off by default. |

- The application's responses over TLS connections have it (`request.secure`), over every HTTP
  version. Responses over plain HTTP don't, whatever a proxy's headers say.
- The [errors the server sends itself](native-errors) don't have it. Browsers learn it from any other response.
- Browsers can't be told to go back quickly: until `max_age` is over, those that saw the header don't open
  the site without a valid certificate. Start with a few minutes, and raise it when everything works.

(response-hooks)=
## Response hooks

Register hooks on `app.on_response_prepare` to set custom headers. For common security headers, use the [preset](security-headers). For CORS, use [`CORSConfig`](cors.md).
As in aiohttp, the server calls `hook(request, response)` just before it
sends the status line and headers.

```python
from wirehawk.web import Application, Request, StreamResponse

app = Application()


async def security_headers(request: Request, response: StreamResponse) -> None:
    response.headers.setdefault("X-Frame-Options", "DENY")


def nosniff(request: Request, response: StreamResponse) -> None:
    response.headers["X-Content-Type-Options"] = "nosniff"


app.on_response_prepare += [security_headers, nosniff]
```

Hooks run once per response in registration order. They can change headers,
cookies, `status` and a `Response` object's `body`. The following responses go through the hooks.

- Handler and middleware responses, including `AsyncStreamResponse.prepare()` and
  `SyncStreamResponse.prepare()` before they send headers, and streams
  supplied as `content=` iterables.
- `FileResponse` and static files, including 206, 304 and 416 responses.
  The content type, ETag, content length and range are already known. With several ranges, the content type is
  `multipart/byteranges` with the boundary of the body: don't replace it.
- `HTTPException` responses, the 500 page of a failing handler and
  unmatched 404 and 405 responses.

Both `async def` and plain `def` hooks work with sync and async handlers in
both execution modes. Each hook receives the handler's `AsyncRequest` or
`SyncRequest` (annotate it with their common base `Request`). Plain hooks run in the sending thread, so avoid blocking
the event loop. When a worker thread sends a response, it waits while
async hooks run on the event loop with the worker's context variables.
In `THREADED` mode, prefer plain hooks because all async hooks share the
single lifecycle event loop. Shutdown waits up to `shutdown_grace` for
worker threads' async hooks, then cancels them.

The server reads the hook list after `on_startup`. If hooks and
compression are both disabled, it skips this step entirely.

### Response changes and failures

- Automatic compression runs after the hooks, so hooks see the uncompressed
  body. A hook that sets `Vary: Origin` gets `Vary: Origin, Accept-Encoding`
  after compression. Compression applies to every `Response`, including
  `HTTPException` bodies and the debug 500 page.
- Changing `status` updates the reason phrase unless you set `reason=`
  explicitly. If requests share a `Response`, the hooks run once for each
  request that sends it and mutate the shared object.
- If a hook is cancelled, the server drops the exchange and logs it as
  `aborted` without retrying the hooks. This applies to normal responses and
  error pages in both sync and async handlers.
- If a hook raises an `Exception`, the server discards the response and all
  its changes.
  The resulting 500 or the hook's `HTTPException` goes through the hooks
  again. If a hook fails on a raised or returned `HTTPException`, the
  server tries a fresh 500 once, including the hooks. This also applies to
  routing errors such as 404 and 405. If the hooks reject the fallback,
  the server drops the exchange and logs it as `aborted`.
  You cannot retry a `prepare()` that failed in a hook, not even from an async
  middleware around a sync handler.
- Header fields added or changed by a hook must have token names and
  RFC 9110 values without control characters or leading or trailing
  whitespace. Invalid fields cause a 500 because HTTP/2 and HTTP/3 would
  otherwise drop them silently.

(native-errors)=
### Native errors and static headers

Hooks skip WebSocket handshakes (101) and native errors. These include
400, 408, 413 (a `Content-Length` of 2^63 or more), 414, 421
([`allowed_hosts`](allowed-hosts)), 431, 501 and 505 on
HTTP/1, and 400, 421, 431 and 500 on HTTP/2 and HTTP/3.

Use `ServerConfig.error_headers` to set static headers on native errors. The
[security header preset](security-headers) covers these errors, too.

```python
from wirehawk.web import ServerConfig

config = ServerConfig(error_headers={"X-Frame-Options": "DENY"})
```

You can set up to 64 fields totalling at most 8 KiB. Names must be tokens
of at most 256 characters. Values must use visible ASCII without leading
or trailing whitespace. Omit fields the server sets and fields describing
the body, such as `Content-Length`, `Content-Type`, `Content-Encoding`,
`Content-Range`, `Connection` and `Transfer-Encoding`.

(request-body-limits)=
### Request body limits and 413 responses

When a body read exceeds the [request body limit](requests.md), it raises
`HTTPRequestEntityTooLarge`, whether or not the request declared its length.
If nothing catches the exception, the client gets a plain-text 413. A handler
or middleware can answer in its own format instead:

```python
from wirehawk.web import AsyncRequest, HTTPRequestEntityTooLarge, Response, json_response


@app.post("/items")
async def create(request: AsyncRequest) -> Response:
    try:
        item = await request.json()
    except HTTPRequestEntityTooLarge:
        return json_response({"error": "TOO_LARGE"}, status=413)
    return json_response(item, status=201)
```

Either response runs the `on_response_prepare` hooks once, like any other.
So does the 413 for a request that exceeds the server-wide limit and matches
no route.

The server takes no more of the body. On HTTP/1.1 it closes the connection
after the response. On HTTP/2 and HTTP/3 it ends only that request's stream;
until the handler answers, the client gets no further flow-control credit for
it. If the response had already started when the limit was hit, the handler
can finish it on HTTP/1.1 and HTTP/3; HTTP/2 resets the stream. All this also
holds for a body read that [times out](#timeouts).

## Response cookies

Every response class has `set_cookie()` and `del_cookie()`, for both handler
forms. They take the same attributes:

```python
resp = Response(text="signed in")
resp.set_cookie("__Host-sid", token, max_age=3600, secure=True, httponly=True, samesite="Strict")

resp = Response(text="signed out")
resp.del_cookie("__Host-sid", secure=True, httponly=True, samesite="Strict")
```

Delete a cookie with the `path`, `domain` and `partitioned` values it was set
with, or the browser keeps it. Browsers also ignore the deletion of a
`__Secure-` or `__Host-` cookie without `secure=True`. `samesite="None"` and
`partitioned=True` need `secure=True`, otherwise both methods raise
`ValueError`. `set_cookie()` defaults to `samesite="Lax"`, `del_cookie()` sends
no `SameSite`.

`resp.cookies` tells what is set so far: a read-only mapping of name to
`SetCookie` (from `wirehawk.http`), including deletions (`max_age` is 0) and
`Set-Cookie` fields in `resp.headers`. A session middleware can use it to
leave alone the cookie a login or logout handler has just set:

```python
async def extend_session(request, handler):
    resp = await handler(request)
    if "__Host-sid" not in resp.cookies and "__Host-sid" in request.cookies:
        resp.set_cookie("__Host-sid", request.cookies["__Host-sid"], max_age=3600, secure=True, httponly=True)
    return resp
```

If cookies with one name are set for several paths or domains, the mapping has
the last one. A cookie set after `prepare()` is listed, too, but the head is
already sent without it.

## Streaming responses

A streamed response sends its body in pieces. Pass `content=` (an iterable,
or an async iterable in `async def` handlers) to any `StreamResponse` and
return it, or drive it yourself with the class of the handler's form:
`AsyncStreamResponse` in `async def` handlers and `SyncStreamResponse` in
plain `def` handlers, in both execution modes. Both have the same
`prepare()`, `write()` and `write_eof()`; the async class awaits them, the
sync class blocks.

```python
from wirehawk.web import AsyncStreamResponse, AsyncRequest, SyncRequest, SyncStreamResponse


@app.get("/report.csv")
async def report(request: AsyncRequest) -> AsyncStreamResponse:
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
  nothing while the handler is active. Once the dispatcher releases the
  exchange, `prepare()` raises `ConnectionClosedError` without running hooks.
  This can happen when a worker outlives a middleware timeout.
- If an async hook is cancelled, `await resp.prepare(request)` propagates
  `asyncio.CancelledError`. In a `def` handler, calling `resp.prepare(request)`
  on a `SyncStreamResponse` can raise a subclass of `asyncio.CancelledError`.
  In both cases, `except Exception` misses cancellation.
  Use `finally` for cleanup and let cancellation propagate.
- `prepare()` raises `ValueError` for a status or a header that can't be sent, such
  as a value with a line break. Nothing was sent then, and `prepared` stays `False`:
  correct the header and call it again, or send another response. If the error
  leaves the handler, the client gets a 500. The same goes for a returned
  response of any class and for the `headers` of `request.websocket()`.
- `write()` before `prepare()` and after `write_eof()` raise
  `RuntimeError`; empty writes are skipped and `write_eof()` is idempotent.
  With `trailers=` that can't be sent it raises `ValueError` and sends nothing: call it again.
- Return the response from the handler. If the handler did not call
  `write_eof()`, the server writes any `content=` and finishes the response
  (for a sync handler behind async middlewares, on the event loop).
- An exception after `prepare()` is too late for an error page: the server
  drops the exchange (see [request limits](requests.md), "Aborting a request").
- The same goes for any other response sent once a stream was prepared: a
  `Response`, `FileResponse`, `EventSourceResponse` or second stream that the
  handler, a middleware or an error handler returns instead (a 504 from a
  timeout middleware, say) cannot replace headers that are already out. The
  server aborts the exchange as `request.abort()` does: HTTP/1.x closes the
  connection, HTTP/2 and HTTP/3 reset the stream, so the client never waits
  for the rest of the 200, and the access log shows `aborted`, not the
  replacement's status. This holds even when the stream starts while the
  replacement is still running its `on_response_prepare` hooks or reading its
  file, or when another thread starts the stream just as the server submits
  the replacement. A refused replacement does not log a handler error.
  If the stream was complete already (`write_eof()` returned), the
  client has its whole response: nothing is aborted, the replacement is
  dropped and the access log shows the stream's status. Sync and async
  handlers and middlewares behave alike.
- Writes are flow controlled: `write()` sends its chunk at once and waits while the
  client is slow. Small chunks in quick succession are taken
  [a few at a time](streamed-content) without a wait, as those of `content=` are. If
  one of them can't be sent because the client is gone, the next `write()` that
  waits or `write_eof()` raises the `ConnectionClosedError`. With a `Content-Length`
  header each `write()` waits, so a chunk beyond that length is the error of its own
  call. Once `write_eof()`
  returned, all chunks were handed to the connection.

A blocked `SyncStreamResponse.write()` holds its worker thread, and the pool
of handler threads is finite (`execution.handler_threads`, by default
`min(32, CPUs + 4)` with the CPUs that the process may use). A client that stops reading keeps the thread until
the [write timeout](#timeouts) expires (60 seconds by default), so a few stalled readers can
use up the pool and delay every other sync handler. For slow or untrusted
readers, stream from an `async def` handler: a waiting `await write()` holds
no thread.

`EventSourceResponse` sends Server-Sent Events from an iterable or async
iterable of strings and `ServerSentEvent(data, event=..., id=..., retry=...)`.
The browser gets the data as you yield it, including a line break at its end:
yield `line.rstrip("\n")` when you send the lines of a file. Only a line break is
changed, `\r\n` and `\r` arrive as `\n`.

```python
from wirehawk.web import EventSourceResponse, ServerSentEvent


@app.get("/events")
async def events(request: AsyncRequest) -> EventSourceResponse:
    async def updates():
        yield "hello"
        yield ServerSentEvent('{"progress": 50}', event="progress")

    return EventSourceResponse(updates())
```

`prepare()` takes the request of its own form: `AsyncStreamResponse.prepare()`
with a `SyncRequest` raises `TypeError` ("use SyncStreamResponse in sync
handlers"), and `SyncStreamResponse.prepare()` with an `AsyncRequest` raises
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

(streamed-content)=
### How far a streamed response runs ahead

The server sends each chunk of `content=`, each event of an
`EventSourceResponse` and each chunk given to `write()` as soon as it gets it. It never joins chunks and never
holds one back for the next. It doesn't wait for every chunk to be written
before it takes the next one, though, since a wait costs more than sending
a small chunk. The same rules hold for the async and the sync form, in both execution modes:

- **Memory.** At most 16 chunks with 64 KiB together are handed over without
  waiting. The next one is waited for, and so is every chunk above 64 KiB. For a
  client that stops reading, a response so holds at most 64 KiB and one chunk
  of its content, next to what the connection itself has taken.
  The [write timeout](#timeouts) runs meanwhile.
- **Slow content.** The server takes chunks like that for 10 ms after its last
  wait. Chunks that come further apart are waited for one by one, so the first
  one that fails because the client is gone stops the content, or is the `write()` that raises.
  Within these 10 ms `await write()` doesn't give way to other tasks. A handler that computes between its chunks
  and awaits nothing else holds the event loop for that long.
- **Fast content** can be asked for up to 16 more chunks before a failed one stops it, and
  up to 16 calls of `write()` can return before one raises.
- **Order.** Chunks are sent in the order they were yielded. If the content
  raises an exception or calls `request.abort()`, the chunks handed over ahead
  are sent before the response is dropped, for at most 5 seconds if the client
  doesn't take them. Over HTTP/3 this doesn't cover a chunk that was waited
  for: dropping the stream can discard the part of it that is still in transit. An HTTP/1.0 response without `Content-Length` ends with a
  TCP reset, which can discard what is still in the socket's send buffer. A
  server that stops waits for these chunks too, within the same 5 seconds.
- **Errors.** An exception that the content raises is the error of the
  response, at once. The handler doesn't wait for the chunks under way, so
  the error is logged even if the client was gone already. If the content goes
  on or ends instead, the first chunk that could not be sent is the error.

(respond)=
## Going on after the response: `request.respond()`

A handler usually returns its response last. `request.respond(response)` sends it
at once, complete, and the handler goes on: for work that the client need not wait
for. Return the same response at the end; it isn't sent again.

::::{tab-set}
:::{tab-item} Async
:sync: async

```python
from wirehawk.web import Application, AsyncRequest, Response, json_response

app = Application()


@app.post("/orders")
async def order(request: AsyncRequest) -> Response:
    number = await save(await request.json())
    response = json_response({"number": number}, status=201)
    await request.respond(response)
    await send_confirmation(number)
    return response
```

:::
:::{tab-item} Sync
:sync: sync

```python
from wirehawk.web import Application, Response, SyncRequest, json_response

app = Application()


@app.post("/orders")
def order(request: SyncRequest) -> Response:
    number = save(request.json())
    response = json_response({"number": number}, status=201)
    request.respond(response)
    send_confirmation(number)  # keeps this thread until it is done
    return response
```

:::
::::

Both forms behave the same, in both execution modes and for every response that a
handler can return, also one with `content=` and a `FileResponse`:

- The connection serves its next request meanwhile.
- The request counts as running until the handler returns. `stop()` waits for it, up to
  `shutdown_grace`, and it keeps its place in `max_requests_per_client`. The access log has its
  line then, with the time of the whole handler.
- A later error is logged, as is every error of a handler, and the client notices nothing. The work
  isn't tried again, and a server that is killed loses it: work that must not get lost belongs into a queue.
- The handler is no longer cancelled when the client leaves, also with `ClientDisconnect.CANCEL`.
- Middlewares get the response when the handler returns, too late to change it. The
  `on_response_prepare` hooks run before it is sent, and only once.
- Read the body of the request before.
- Return the response at the end as well: a handler that returns `None` is logged as an error. Another
  response, or an `HTTPException`, is dropped without a word, since the client has the first one.
- It takes response objects only. For an `HTTPException` pass its `to_response()`.
- A client that left isn't always noticed: a `Response` is handed over all the same, while one with `content=`
  raises `ConnectionClosedError`. Catch that around `respond()` if the work has to be done in any case.
- A response that fails half-way, for example because its `content=` raises, is aborted, also if the handler catches the error.
- A second response is an `InvalidRequestError`, and the first one goes on. That holds for a stream
  that another task started with `prepare()` as well: the response whose head is sent first counts.
  One after `request.abort()` is a `ConnectionClosedError`. A response that can't be sent, for example for a header with a
  line break, raises what it raises when it is returned (`ValueError`), and another one can follow.

## HTTP exceptions

Handlers can raise or return `HTTPException` subclasses named as in aiohttp
(`HTTPNotFound`, `HTTPBadGateway`, `HTTPGatewayTimeout`, ... for the common
4xx/5xx statuses under `HTTPClientError` / `HTTPServerError`, plus the
redirects); keyword arguments are `text=`, `body=`,
`headers=`, `content_type=` and `reason=`. As in aiohttp,
`HTTPRequestEntityTooLarge(max_size, actual_size)` answers
`Maximum request body size {max_size} exceeded, actual body size {actual_size}`
(both sizes, int or float, are optional).

In both handler forms, middleware receives a returned HTTP exception as a
`Response`. A raised HTTP exception propagates through middleware as usual.

## HTTP/2 response failures and shutdown

If HTTP/2 cannot send a response frame, for example because the response
headers are too large to encode, the server resets that stream with
`INTERNAL_ERROR`. Other streams remain usable. A pending `prepare()` on
either a sync or an async streaming response raises `ConnectionClosedError`.
When HTTP/2 rejects the headers, the access log shows `aborted` for both
a plain `Response` and a streaming response. Returning a plain `Response`
releases the handler without waiting for a socket write. With access logging
enabled, the server records the result when the header write completes.
If the client cancels before the server can send the headers, the access
log shows `aborted` and the server skips the error page.

For both sync and async streaming responses, a normal HTTP/2 stream close
after the final frame does not cause `write_eof()` to raise
`ConnectionClosedError`. The pending write reports its own result.

After the final GOAWAY, the server sends TLS `close_notify` where applicable,
half-closes the socket and drains unread input for up to two seconds or
256 KiB, whichever comes first. The connection still counts toward
`max_connections` during this time. During `stop()`, active streams have
up to `shutdown_grace` to finish. Once the final frames are written, the
server drains only queued input without waiting for the peer to close.

(client-disconnects)=
## Client disconnects

By default a client that disconnects does not cancel its handler (aiohttp's
`handler_cancellation=False`): when a connection closes or an HTTP/2 or HTTP/3
stream is reset, an `async def` handler keeps running (it gets no
`CancelledError`) and a `def` handler is not interrupted. Both run to
completion and their response is discarded; only server shutdown cancels
handlers. ([`ProxyResponse`](proxying.md) does stop asking the other server.)
Writing a streamed response (`AsyncStreamResponse.write()` or
`SyncStreamResponse.write()`) or reading the request body raises
`ConnectionClosedError` then. The handler need not catch it: it isn't
[logged as an error](error-log). A generator or async generator passed as
`StreamResponse(content=...)` stops at the first failed write and is closed
right away, so its `finally` blocks run. (Chunks in quick
succession may be a [few chunks further](streamed-content) by then.)

A handler that waits for something else, such as a long poll, a camera stream
between two frames or a request to another server, writes nothing and so
notices nothing. It can ask, wait or be cancelled. All three work in every execution
mode and over HTTP/1.1, HTTP/2 and HTTP/3, with and without TLS.

### Asking: `request.disconnected`

`request.disconnected` is `True` once the client went away while the handler
still owed the response. It is a property of `Request`, the same for
`AsyncRequest` and `SyncRequest`, and it never blocks, so a `def` handler, which
cannot be cancelled, polls it between two steps:

```python
import queue

from wirehawk.web import Application, Response, SyncRequest, json_response

app = Application()
updates: queue.Queue[dict[str, object]] = queue.Queue()


@app.get("/updates")
def next_update(request: SyncRequest) -> Response:
    while not request.disconnected:
        try:
            return json_response(updates.get(timeout=1))
        except queue.Empty:
            pass
    return Response(status=204)  # discarded: nobody is left to read it
```

An `async def` handler reads the same property (`if request.disconnected:`).
To wait for the disconnect, [use `wait_disconnected()`](wait-disconnected).

- A request is watched from the first time the property is read, so that
  read answers `False` even if the client is already gone. Ask again, as the
  loop above does. A request that never asks costs nothing. (With
  `ClientDisconnect.CANCEL` every request is watched from the start, those of
  `def` handlers too.)
- It stays `False` once the complete response was handed over (a `Response`
  returned, `write_eof()` called, a `FileResponse` begun, a `ProxyResponse` complete or ended
  by its client before anybody asked),
  after `request.abort()`, and after a WebSocket was accepted: the
  [WebSocket](websockets.md) reports its own end. What happens to the connection
  after that is no news.
- When the server itself ends the connection or stream of an unanswered
  request (at the end of `shutdown_grace`, after a write timeout, when
  [its session ends](ending-sessions)), it is `True`
  as well: nobody is left to answer. The property does not say why.
  The error of a failed read or write names a write timeout; otherwise it may only say
  that the connection closed.

(wait-disconnected)=
### Waiting: `request.wait_disconnected()`

`wait_disconnected(timeout=None)` waits until the client goes away and returns
`True`. It returns `False` after `timeout` seconds, or once the client can't go
away any more because the response was handed over, a WebSocket was accepted or
the request was aborted. So a wait never outlives its request. The same rules
as for `request.disconnected` apply, and a request is watched from the first call.

`False` so has two meanings. After the response every call returns it at once, so a loop such as
`while not request.wait_disconnected(timeout=5)` that goes on after `request.respond()` needs an end of its own.

::::{tab-set}
:::{tab-item} Async
:sync: async

Next to the work, in a task of its own. This stops a query that nobody waits for
any more, in one handler and without `ClientDisconnect.CANCEL`:

```python
import asyncio

from wirehawk.web import Application, AsyncRequest, Response, json_response

app = Application()


@app.get("/report")
async def report(request: AsyncRequest) -> Response:
    work = asyncio.create_task(build_report())
    left = asyncio.create_task(request.wait_disconnected())
    await asyncio.wait([work, left], return_when=asyncio.FIRST_COMPLETED)
    if not work.done():
        work.cancel()
        return Response(status=204)  # discarded: nobody is left to read it
    return json_response(work.result())
```

:::
:::{tab-item} Sync
:sync: sync

As a pause that ends early. This sends a reading every five seconds, and stops at
once when the client leaves, not only at the next failed write:

```python
from wirehawk.web import Application, SyncRequest, SyncStreamResponse

app = Application()


@app.get("/temperature")
def temperature(request: SyncRequest) -> SyncStreamResponse:
    response = SyncStreamResponse(content_type="text/plain")
    response.prepare(request)
    while not request.wait_disconnected(timeout=5):
        response.write(f"{read_sensor()}\n")
    return response
```

:::
::::

### Cancelling: `ClientDisconnect.CANCEL`

```python
from wirehawk.web import Application, ClientDisconnect, ServerConfig

app = Application(config=ServerConfig(client_disconnect=ClientDisconnect.CANCEL))
```

With `client_disconnect=ClientDisconnect.CANCEL` (aiohttp's
`handler_cancellation=True`) the task of an `async def` handler is cancelled
when its client goes away: the handler gets `asyncio.CancelledError` at the
`await` where it waits, and so do the middlewares around it. `finally` blocks
and `async with` exits run, as they do for any cancelled task. The default is
`ClientDisconnect.CONTINUE`. The setting is for the whole server; there is none
per route. To keep one handler running, shield its work (below).

```python
@app.get("/camera/{name}")
async def snapshot(request: AsyncRequest) -> Response:
    async with camera(request.match_info["name"]) as cam:  # released when the client leaves
        return Response(body=await cam.next_frame(), content_type="image/jpeg")
```

- **A `def` handler that runs is never cancelled**, in `AUTO` and in `THREADED`
  mode: a thread can't be interrupted. The async middlewares around it are not
  cancelled either, since their cleanup would run while the handler still works.
  Use `request.disconnected` there. Code that a server runs in a thread for an
  `async def` handler, such as a blocking `verify` of a login, finishes in its
  thread; the handler then doesn't start.
- **A `def` handler that waits for a thread doesn't start** if its client has
  left by the time a thread takes the request, in both modes. After a burst the
  server then doesn't work through requests that nobody waits for while new ones
  queue behind them. The blocking login of the route and, in `THREADED` mode,
  the middlewares don't run either. Async middlewares around the handler get
  `asyncio.CancelledError`, as they do for an `async def` handler.
- **Once.** A handler that catches the `CancelledError` and goes on is not
  cancelled again. What it returns is discarded, without an error in the log.
- **Only the request's task.** Tasks that the handler started with
  `asyncio.create_task()` go on. Tasks it waits for, as in `asyncio.gather()` or
  a `TaskGroup`, are cancelled with it, as asyncio does.
- **Not after the response.** A handler that goes on working after
  `write_eof()`, or after a WebSocket was accepted, is left alone. A handler
  that waits before it accepts a WebSocket is cancelled.
- **Streams stop between two writes.** A handler that writes an
  `AsyncStreamResponse`, and an async generator behind `StreamResponse(content=...)`
  or `EventSourceResponse`, are cancelled where they wait for the next item,
  not only when the next write fails. A `FileResponse` and a `ProxyResponse`
  end by their own failed write as before.
- **Watched by the engine.** It watches every request from the moment it hands
  it to Python, and Python hears of a client only if it really leaves. A handler
  that answers without waiting is not even registered for cancellation
  ([measured](disconnect-cost)).
- **In the logs:** one DEBUG line on `wirehawk.web`, `Cancelled GET /camera/{name}:
  client disconnected`, and `aborted` in the access log. The `CancelledError`
  carries the same message, `client disconnected`. Both name the cause, which
  need not be the client (see the table below). A handler that
  [shutdown](shutdown-in-containers) cancels gets neither the line nor the
  message.
- **While the server stops,** only the shutdown cancels: a handler whose client
  leaves during `shutdown_grace` runs until the grace ends and is cancelled
  then, once, like every handler that is still running. Its cleanup is not
  interrupted by a second cancellation when the server closes the connection.
  A `def` handler that still waits for a thread is skipped then as well, unless
  the event loop waits for it in `AUTO` mode: behind a middleware, a login, some
  rate limits or an awaited body.
- **What the server ends itself** leaves the handler nobody to answer either,
  so it is cancelled as well. The line and the message then say what happened,
  not that the client left:

  | Line and message | What happened |
  | --- | --- |
  | `client disconnected` | The client closed or reset the connection or the stream, or stopped sending ([below](what-counts)). |
  | `response write timeout` | The client took none of the response for its [write timeout](#timeouts), and the server closed the connection or reset the stream. |
  | `ended by the application` | [`ActiveRequests.close()`](ending-sessions) or [a ban](bans-end-requests) ended the request. |
  | `listener stopped` | `stop_unix_listener()` or `stop_adopted_listener()` closed the connection when its grace was over. A handler that stops its own listener is cancelled then, too; the listener stops all the same. |
  | `connection closed` | The connection or stream ended and nothing says that the client ended it: the server reset an HTTP/2 stream (a request body over its limit after the response began, a response head it can't send), or closed the connection for a protocol error. |

- **Errors of the server's doing stay errors.** Unless the client left, a read
  or write of the request that the handler awaits at that moment raises its own
  error, exactly as without `CANCEL`, and no `CancelledError` takes its place:
  `ConnectionClosedError` (`response write timeout`) from the write that the
  client did not take, `HTTPRequestEntityTooLarge` from the read of a body over
  its limit. The log then has the line it has without `CANCEL`, such as
  `Aborted GET /videos/{name}: response write timeout`. Only a handler that
  awaits something else is cancelled, with the cause as the message. With a
  write timeout on HTTP/1.1 that is a handler whose write runs in another task;
  on HTTP/2 and HTTP/3 also one whose connection stalled on another stream. A
  handler that catches such an error and goes on is not cancelled afterwards;
  after a write timeout, `request.disconnected` is `True` by then.
- **The [body read timeout](#timeouts) cancels nobody.** It does not end the
  connection: the read raises `ReadTimeout`, and the handler answers or the
  client gets the 408, as without `CANCEL`.

:::{warning}
A cancelled handler stops in the middle of whatever it awaited. If it has to
finish a step that it began, such as the second of two writes that belong
together, a payment or a message that must not be sent twice, protect that
step. Anyone can disconnect at any moment, on purpose as well.

```python
@app.post("/orders")
async def order(request: AsyncRequest) -> Response:
    data = await request.json()
    # Runs to its end even if the client leaves; this handler then gets CancelledError here.
    receipt = await asyncio.shield(place_order(data))
    return json_response(receipt)
```

`asyncio.shield()` keeps `place_order()` running, but nobody waits for it any
more: keep a reference to its task or log its failure yourself if that matters.
A `def` handler runs completely or not at all: a client that sends a request and
leaves without waiting for the answer may find that it was not handled.
A database transaction opened with `async with` rolls back when it is cancelled,
which is usually what you want. Handlers that ran under aiohttp without
`handler_cancellation=True` have never been cancelled this way before.
:::

(what-counts)=
### What counts as a disconnect

| | Reported when |
| --- | --- |
| HTTP/1.1 | The client closes or resets the connection, **or closes only its sending side** (a TCP half-close, or a TLS `close_notify`), as in aiohttp. A response the handler still returns is sent to a client that only half-closed. With `ClientDisconnect.CANCEL` such a client rarely gets one: an `async def` handler is cancelled where it waits, and a `def` handler isn't even started. Don't use `CANCEL` with clients that do this, such as `nc -N`. |
| HTTP/2 | The client resets the stream (`RST_STREAM`), or the connection ends. Other streams of the connection go on. |
| HTTP/3 | The client resets the request stream, or the connection ends (closed, or idle for `HTTP3Config.idle_timeout`). |

HTTP/1.1 has no message for "I left": the server learns it by reading from the
connection, and it only reads what it may use. So a close is **not** seen
before the next write or read

- while the request body is being uploaded and more of it waits for the
  handler than `ServerLimits.body_high_water` (the server then stops reading,
  to hold the client back), or the body was refused as too large. A body that
  the handler reads, or that has arrived completely, is no obstacle, nor is a
  client that waits for `100 Continue`;
- after the client sent more bytes behind the request (a pipelined request).
  They wait for their turn, at most one read buffer of them, and nothing is
  read behind them.

A connection that breaks without a FIN or RST (a pulled cable, a dead NAT entry)
shows only by its timeouts, in every HTTP version.

(disconnect-cost)=
### Cost

With the default `CONTINUE`, and for requests that never read
`request.disconnected` or call `wait_disconnected()`, nothing is added per request
but one flag that the engine sets and two checks when the request ends. Reading
the property costs one message to the request's I/O thread, the first time, and
so does waiting. With `CANCEL` the engine
watches each request without a message between threads (on HTTP/1.1 it starts
the read that would otherwise start after the response), and a handler that
waits is entered in one dictionary. [Performance](disconnect-performance) has
the numbers and the command that measures them.

If shutdown cancels a handler after `write_eof()` returns or a WebSocket
closes, the access log keeps the response status or the WebSocket handshake
status (101). Cancellation during an unfinished exchange logs `aborted`.
