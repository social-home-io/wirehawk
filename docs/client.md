# HTTP client

## Send a request

::::{tab-set}

:::{tab-item} Sync
:sync: sync

```python
import wirehawk

url = "http://127.0.0.1:8080/hello/Ada"
r = wirehawk.get(url)
r.raise_for_status()
print(r.http_version, r.json())
```

:::

:::{tab-item} Async
:sync: async

```python
import asyncio

import wirehawk


async def main():
    url = "http://127.0.0.1:8080/hello/Ada"
    r = await wirehawk.aget(url)
    r.raise_for_status()
    print(r.http_version, r.json())


asyncio.run(main())
```

:::
::::

This example uses the [local server](index.md). For URLs supplied by users, see [Destination filtering](destinations.md).

When passing a method explicitly, use Python's `http.HTTPMethod` enum,
available from `wirehawk`, `wirehawk.client` and `wirehawk.web`. Both sync
and async clients also accept plain strings, including custom methods
such as `"PROPFIND"`.

The async helpers are the sync ones with an `a` prefix. This applies to all HTTP verbs,
`arequest`, `astream` and `awebsocket_connect`.
Sync and async helpers share one process-wide connection pool. They keep
separate cookie jars. Wirehawk owns both clients and releases their connections
at interpreter exit. If a later exit callback uses a stored default client or
a module helper, the shared pool opens new connections on demand.
See {ref}`borrow-client` for using these clients directly.

```python
import asyncio
import wirehawk


async def main():
    async with wirehawk.astream(wirehawk.HTTPMethod.GET, "http://127.0.0.1:8080/hello/Ada") as response:
        response.raise_for_status()
        print(await response.read())


asyncio.run(main())
```

(borrow-client)=
## Borrow a client in a library

Accept a client from the application and fall back to the process-wide
client when none is supplied. `SyncClient.default()` and `AsyncClient.default()`
return the clients used by `wirehawk.get()` and `wirehawk.aget()` respectively.
Both lookups work without a running event loop. Only the async request needs
`await`.

```python
import wirehawk


def fetch(url: str, client: wirehawk.SyncClient | None = None) -> wirehawk.SyncResponse:
    if client is None:
        client = wirehawk.SyncClient.default()
    return client.get(url)


async def fetch_async(url: str, client: wirehawk.AsyncClient | None = None) -> wirehawk.AsyncResponse:
    if client is None:
        client = wirehawk.AsyncClient.default()
    return await client.get(url)
```

You can store the default client in your library. Each form returns the
same object throughout the process, even across threads. Never close a
borrowed client. Both `client.close()` and `await client.close()` raise
`RuntimeError` on their respective defaults. Using a default as a context
manager also raises `RuntimeError` before the block runs.
Create your own client if you need to control its lifetime.

Avoid changing shared headers, auth or cookies. Pass API keys and timeouts
on individual requests. Other callers of the same form share the cookie jar.
Inject a dedicated client for account-specific sessions.

## Reuse connections

Keep one client open across requests to the same server. The context manager
closes the connection pool when the block ends.

::::{tab-set}

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.client import SyncClient

base = "http://127.0.0.1:8080"
with SyncClient(base_url=base) as client:
    for name in ("Ada", "Lin"):
        response = client.get(f"/hello/{name}")
        response.raise_for_status()
        print(response.json())
```

:::

:::{tab-item} Async
:sync: async

In asyncio programs, use `async with` and await each request.

```python
import asyncio

from wirehawk.client import AsyncClient


async def main():
    async with AsyncClient(base_url="http://127.0.0.1:8080") as client:
        response = await client.get("/hello/Ada")
        response.raise_for_status()
        print(response.json())


asyncio.run(main())
```

:::
::::

Settings go to the client as arguments, or together as
`SyncClient(config=ClientConfig(...))`, the same for `AsyncClient`. A section of a
`ClientConfig` must be its dataclass: `Timeout`, `Limits`, `TLSConfig`,
`RedirectConfig`, `RetryConfig`, `WebSocketConfig`, for `proxy` a `ProxyConfig`
or `None`, and for `json` a `wirehawk.json.JSONCodec` or a subclass of it.
Anything else raises `TypeError` when the config is made. Short forms are for
arguments only: `timeout=10` for a client, `proxy="http://proxy.example:3128"`
for a client or a pool.

`follow_redirects=False` and `max_redirects=5` change those fields of `redirects`, and
`verify` and `cert` those of `tls`. Together with the section, they win over
it, in whatever order you pass them:
`SyncClient(redirects=RedirectConfig(max_redirects=5), follow_redirects=False)`
follows no redirects.

(shared-connection-pool)=
## Share a pool across clients

Pass the same `ConnectionPool` to multiple clients to reuse connections
and enforce one set of connection limits per proxy route. This works
across sync and async callers and between clients of the same form.
Borrowers also share HTTP/2 sessions, Alt-Svc and HTTP/3 state, and the TLS
session cache. Without `pool=`, each explicit client owns a private pool.

```python
import asyncio

import wirehawk


async def main():
    url = "http://127.0.0.1:8080/hello/Ada"
    pool = wirehawk.ConnectionPool(limits=wirehawk.Limits(max_connections=20))
    try:
        with wirehawk.SyncClient(pool=pool) as sync:
            async with wirehawk.AsyncClient(pool=pool, timeout=5) as client:
                first = await asyncio.to_thread(sync.get, url)
                second = await client.get(url)
                print(first.status_code, second.status_code)
    finally:
        pool.close()


asyncio.run(main())
```

Closing a borrowing client leaves the pool available to other clients.
After outstanding requests finish, call `pool.close()` from either form.
It immediately rejects new requests and schedules native shutdown without
waiting for it. There is no way to await shutdown completion. Closing a pool
cancels in-flight requests and makes its clients report `is_closed`. An unclosed
pool emits a `ResourceWarning` when garbage-collected.

A request that is under way when its pool is closed (that of a client without
`pool=` closes with it) raises `ConnectionClosedError` while it waits for a
connection, connects or waits for a retry, and `RequestCancelledError` once it
was handed to a connection. Closing a borrowing client doesn't interrupt what
it has handed to the pool, but a retry, redirect or authentication round that
would follow raises `ConnectionClosedError`. A closed client raises
`RuntimeError` for new requests.

A WebSocket handshake under way raises `ConnectionClosedError` in each of these
cases. If a borrowing client closes, that is once the server has accepted; the
new WebSocket is closed. A connection attempt that nobody waits for any more keeps
its socket until it ends, after the connect timeout at the latest. With
`Timeout(connect=None)` there is no such limit.

Set transport options on the pool. Use `wirehawk.ConnectionPoolOptions` to
type a dictionary of keyword arguments for the constructor. Clients inherit
them unless you supply a full `ClientConfig`, in which case the transport
settings must match. Conflicting TLS, proxy, protocol, local address,
[Unix socket](client-unix-socket), I/O
thread, connection limit or resolver settings raise `ValueError`. Resolvers
and address filters must be identical or compare equal. For example, you can
pass `guard.check` separately to the pool and to a client using the same
`guard` instance. Use separate pools for different client certificates or
destination policies.

`ConnectionPool(config)` takes only transport settings from the configuration.
Credentials sent in request headers, cookies, base URLs, retries and timeouts
belong to individual clients. Each client also keeps its own DNS cache and TTL.

(client-unix-socket)=
## Unix domain sockets

`unix_path=` sends every connection of a client to one Unix domain socket: for a
supervisor, a container runtime or a sidecar on the same machine. The URL still
says `http://` or `https://`, a host and a path. Only where the connection goes
changes.

::::{tab-set}

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.client import SyncClient

with SyncClient(unix_path="/run/supervisor/api.sock", base_url="http://supervisor") as client:
    info = client.get("/info").json()
    with client.stream("GET", "/logs/follow") as response:
        for line in response.iter_lines():
            print(line)
    with client.websocket("/events") as ws:
        print(ws.receive_json())
```

:::

:::{tab-item} Async
:sync: async

```python
from wirehawk.client import AsyncClient

async with AsyncClient(unix_path="/run/supervisor/api.sock", base_url="http://supervisor") as client:
    info = (await client.get("/info")).json()
    async with client.stream("GET", "/logs/follow") as response:
        async for line in response.iter_lines():
            print(line)
    async with await client.websocket("/events") as ws:
        print(await ws.receive_json())
```

:::
::::

Both forms take the same option, as a `str` or a path object. It is also a
`ClientConfig` field and a [`ConnectionPool`](shared-connection-pool) option.
There is no setting per request: use one client for the socket and another one
for the network.

Everything else works as over TCP: keep-alive and the connection limits, request
and response streaming, WebSockets, timeouts, retries, cookies, `auth` and
[`ProxyResponse`](proxying.md). In detail:

- **The URL** gives the `Host` header, the path, and the name cookies and `auth`
  go by. Its host is never resolved and its port only appears in `Host`. Requests
  to several hosts all go to the socket, each host over connections of its own.
- **HTTP versions.** `http://` URLs speak HTTP/1.1, or HTTP/2 with prior knowledge
  if you ask for it (`http_version=HTTPVersion.HTTP_2`, for the client or a
  request), which a wirehawk [Unix listener](unix-listeners) understands.
- **`https://` URLs** run TLS over the socket, and negotiate HTTP/2 with ALPN as
  usual. The certificate is verified for the host name in the URL, with the
  client's `tls` settings: the socket file says who you reach, the certificate
  still has to say who answers.
- **HTTP/3** has no way to a Unix socket. `http3=True` and
  `http_version=HTTPVersion.HTTP_3` are refused when the client is made, a request
  with `http_version=HTTPVersion.HTTP_3` raises `InvalidRequestError`, and an
  `Alt-Svc` header is ignored.
- **Redirects** within the origin (scheme, host and port) are followed. One to
  another origin raises `InvalidRequestError` and nothing is sent: the client
  can reach nothing but the socket, and sending the request there under another
  name (as aiohttp does) would give the local service a request that was meant
  for another server. Pass `follow_redirects=False` to get the 3xx response and
  follow it with a client for that origin.
- **Proxies** don't apply: the proxies of the environment (`HTTP_PROXY` and the
  like, `trust_env`) are not used, and `proxy=` is refused.
- **Settings that need an IP address** are refused when the client is made, with
  a `ValueError` that names the setting: `proxy`, `address_filter`, `resolver`,
  `local_address` and HTTP/3. An address filter in particular would vet nothing,
  so it is not silently skipped. Who may connect to a Unix socket is decided by
  the permissions of its file.
- **`response.remote_address`** is `Address("::", 0)`: a Unix peer has no IP
  address, and `::` stands for one here as it does [on the server](unix-listeners).
- **The path** must be absolute and at most 107 bytes long on Linux (103 on macOS);
  the system has no room for more. Anything else raises `ValueError` (or
  `TypeError`) when the client is made. On Linux a name that starts with a NUL
  (`"\0name"`) is an abstract socket, which has no file; error messages show it
  as `@name`.
- **Errors.** A socket file that is missing, one you may not write to, and one
  nobody listens on raise `ConnectError`, with the path and the system's reason
  (`No such file or directory`, `Permission denied`, `Connection refused`).
  `RetryConfig(connect_retries=)` retries them, which bridges the restart of a
  service. A server that accepts no connections runs into `Timeout(connect=)`
  (`ConnectTimeout`).
- **Restarts.** When the service comes back on the same path, the client's
  pooled connections to the old process are closed or found dead, and the next
  request opens a new one, as over TCP.

A shared `ConnectionPool` has one socket, or none: `ConnectionPool(unix_path=...)`.
A client with another `unix_path`, or without one, can't borrow it
(`ValueError`), so a connection through a socket is never used for the same host
name over TCP, or for another socket.

## Sync and async forms

The client comes in two forms with the same method names, arguments, errors
and behaviour. `SyncClient` blocks and returns `SyncResponse` objects;
`AsyncClient` is awaited and returns `AsyncResponse` objects. The async form
awaits `read()` and `close()`, iterates `iter_bytes()`, `iter_text()` and
`iter_lines()` with `async for`, and uses `async with` where the sync form
uses `with`.

| | `SyncClient` | `AsyncClient` |
|---|---|---|
| Send | `r = client.get(url)` | `r = await client.get(url)` |
| Response class | `SyncResponse` | `AsyncResponse` |
| Read a streamed body | `r.read()` | `await r.read()` |
| Iterate a streamed body | `for chunk in r.iter_bytes():` | `async for chunk in r.iter_bytes():` |
| Text and lines | `r.iter_text()`, `r.iter_lines()` | `r.iter_text()`, `r.iter_lines()` (with `async for`) |
| Close a response | `r.close()` / `with r:` | `await r.close()` / `async with r:` |
| Close your own client | `client.close()` / `with SyncClient() as client:` | `await client.close()` / `async with AsyncClient() as client:` |

Everything that doesn't depend on the form lives in the common bases
`Client` and `Response`: status, headers, `cookies`, `url`, `request`, `history`,
`elapsed`, `content` / `text` / `json()` once the body was read, and
`raise_for_status()` on responses; `config`, `headers`, `cookies`,
`base_url` and `build_request()` on clients. Use the bases in annotations
that accept either form; `HTTPStatusError.response` is typed as `Response`
and holds a `SyncResponse` or an `AsyncResponse`. `Client` itself cannot be
instantiated.

Using one form's response like the other fails with Python's usual
`TypeError`: `for chunk in async_response.iter_bytes()` raises
`'async_generator' object is not iterable`, and `with async_response:`
raises that the object does not support the context manager protocol.
`ResponseNotRead`, `StreamConsumed` and `StreamClosed` behave the same in
both forms.

On an `AsyncResponse`, `response.close()` returns a coroutine and nothing
happens until it is awaited. `AsyncClient` and `AsyncResponse` have no
`aclose()` method, so `contextlib.aclosing()` does not apply: use
`async with`, which closes them on exit.

### Response cookies

`response.cookies` maps the name of each cookie the response sets to a
`wirehawk.http.SetCookie`. It works the same in both forms:

```python
cookie = response.cookies["sid"]
cookie.value, cookie.secure, cookie.http_only, cookie.same_site, cookie.max_age
```

The mapping is read-only and holds this response's `Set-Cookie` headers only,
including deletions (`max_age` is `0`) and cookies the jar refuses. The cookies
the client sends are in `client.cookies`; those set by a redirect are on its
response in `response.history`. Headers are parsed as browsers do: malformed
ones are skipped, `max_age` is capped at 400 days, and the last of several
cookies with the same name wins.

### Keep-alive

Connections are pooled and kept alive; idle ones close after
`Limits(keepalive_expiry=30)` seconds (`0` keeps them until the server closes
them). `Limits(keepalive=False)` turns keep-alive off, like aiohttp's
`TCPConnector(force_close=True)`: every request opens a new connection, which
is closed once its response ended (HTTP/1.1 requests say `Connection: close`;
HTTP/2 and HTTP/3 connections carry one request each).

An HTTP/3 connection also ends when there is no traffic on it for
`Limits(h3_idle_timeout=30)` seconds, the QUIC idle timeout. Client and server
each have one, and the shorter applies. The value is a finite number: `0` means
that the client sets no idle timeout of its own, durations above ten years count
as ten years, and negative numbers, NaN and infinity raise `ValueError`.

A server may close an idle connection at the very moment the client sends the
next request on it. The client repeats such a request itself if its method is
idempotent (`GET`, `PUT`, `DELETE`, ...) and its body can be sent again;
otherwise it raises `ConnectionClosedError`, unless the server never got the
request. If the caller cannot repeat it
either, as with live audio, use a connection of its own:

```python
await client.post(url, content=audio_chunks(), fresh_connection=True)
```

`fresh_connection=True` works for every request and HTTP version. It costs one
connection setup, counts towards `max_connections` and
`max_connections_per_host`, and applies to redirects too. The connection is
closed after the response; pooled ones stay open for other requests.

### HTTP/2: how many requests share a connection

An HTTP/2 server says how many requests it takes at once on a connection, but
only after the connection is open. Until then the client assumes 100, or the
limit it remembers for that server if that is lower. So the server may refuse
some requests of a first burst. The client sends these again itself, whatever
their method, up to three times. Each I/O thread (see below) learns the limit by
itself, and remembers what the server said last while it has a connection there.
A request ends with `ConnectionClosedError` if the server keeps refusing it, or if
it uploads an iterable or a stream of which a part was already read.

## I/O threads

A client's connections are spread over up to four native I/O threads
(fewer if the process may use fewer CPUs; `io_threads` sets another number, as
you should under a CPU quota). Requests use the first thread until eight of them
wait for their response there, or a response keeps it busy with a large
body. The next ones then go to the least busy thread. So a client can have one
HTTP/2 or HTTP/3 connection per thread to the same server.

Requests of `stream()` that start together spread at once, because their
responses may be large. Over HTTP/2 and HTTP/3, too, that means one connection
per thread. Large responses of `get()` and the like that start at the same
moment may share a thread: use `stream()` for parallel downloads.

The threads of `io_threads` belong to the client and end with it. A streamed
response that you keep after closing the client still gives you what had arrived,
then its end or an error. Until you have read, closed or dropped that response,
the threads stay.

`max_connections` and `max_connections_per_host` hold for all threads together
(with proxies: for each proxy) and are split between the threads. A request
goes to a thread that has a connection to spare. Once a thread's share is used up, also by idle
connections, one with a connection to the same host is the first choice, then one with
room, then one that would have to close an idle connection to another host. Load still counts: eight
requests (for `stream()` one) more on a thread weigh as much as one step.

(client-connection-limit)=
### Waiting for a connection

A client with a connection limit may keep some connections busy for a long time
(an event stream, a long poll, a large download) and make short requests next to
them. A request that finds the limit reached gets the first connection that becomes
free, on whichever thread that is. Take `Limits(max_connections=2)` with an event
stream and an export that takes a minute: a token refresh sent meanwhile goes out
when the export ends. It does not wait for the event stream.

Requests are served in the order they came, across origins and threads. One whose
host has reached `max_connections_per_host` doesn't hold up requests for other hosts.
`Timeout(pool=)` limits the wait.

A [WebSocket](websockets.md) counts towards the limits until its handshake is over, and
no longer. A client that opens many at once, for example after a restart of the server,
sets up at most `max_connections` at a time; the others wait in the same queue as the
requests. **Open WebSockets don't count**, so they never keep a request waiting, and
a client can have more of them than `max_connections`. They have
[a limit of their own](client-websocket-limit).

If a request or a handshake ends while its connection is still being set up, because you
cancel it or by a timeout, the connection goes on: the next request for the same server
can use it, and otherwise it stays in the pool as an idle connection. Once another request
needs its place under a limit, it is given up. So a server that doesn't answer keeps no
place from the others after you have given up on it.

With both limits set, a request needs room under both on the same thread. With
`Limits(max_connections=4, max_connections_per_host=2)` and two threads, each thread
may open two connections, one of them to any given host. So a request can wait
although the client as a whole is below both limits. `Limits(pool_shards=1)` keeps
all connections on one thread, where the limits are exact.

(client-websocket-limit)=
### Limiting open WebSockets

`Limits(max_websockets=50)` limits how many [WebSockets](websockets.md) a client has open
at once. The default, 0, sets no limit. Set one if users or remote peers decide how many are opened, as in
a server that opens a WebSocket for each of its visitors:

```python
import wirehawk

client = wirehawk.AsyncClient(limits=wirehawk.Limits(max_connections=100, max_websockets=50))


async def follow(url: str) -> None:
    try:
        ws = await client.websocket(url)
    except wirehawk.WebSocketLimitError:
        print("too many live views are open, please try again later")
        return
    async with ws:
        async for message in ws:
            print(message.data)
```

`SyncClient` works the same, with `with` and `for`.

- At the limit, `websocket()` raises `WebSocketLimitError` **at once**, and nothing is sent. It doesn't wait
  as a request does at `max_connections`, because an open WebSocket may last for days.
- A WebSocket counts from the start of its handshake. Its place is free again when the handshake fails or is
  cancelled, and when the session ends: with the close frame of the other side, a lost connection, an error or
  `abort()`. So after `close()` you can open the next one right away, although the server may take
  a moment longer to close the old connection.
- Close each WebSocket, best with `async with` or `with`. One that your code drops without closing it stays open,
  and counts, until the server ends it.
- If you close an event loop by hand while a task still waits for `websocket()`, that WebSocket keeps its place until
  the next `websocket()`, the next use of the client in another event loop, or `close()`. `asyncio.run()` cancels
  such tasks, so it isn't affected.
- The close frame of the other side frees the place when it arrives, even if your code has yet to receive the `CLOSE`
  message. So for a moment you may hold more objects than `max_websockets`; the ended ones can't send any more.
- The limit holds for the whole client: for all its threads, hosts and proxies together. Clients that
  [share a `ConnectionPool`](shared-connection-pool) share the limit too.
- It is separate from `max_connections`. During the handshake a WebSocket counts towards both, and may wait for a
  connection there while it holds its place here.
- A [`ProxyResponse`](proxying.md) that passes a WebSocket on opens one with its client. At the limit its visitor
  gets a 503.

## Timeouts

`Timeout(connect=10, read=30, write=30, pool=30)` sets a limit for each phase.

- `write` is the longest time in which the server takes nothing of the request,
  not the whole upload. Then `WriteTimeout` is raised. An interim response such
  as 103 doesn't extend it. An upload that waits for its turn on a shared HTTP/2
  connection isn't timed out while the server takes what is ahead of it, and neither
  is a request without a body.
- `read` is the longest gap between response bytes, not the whole download. It
  starts once the request with its body is sent, and again whenever the server
  takes more of its body that the socket still holds. Then `ReadTimeout` is raised. After a
  request with a body that can be up to a quarter of the timeout later, see below.
  A request without a body that had to wait for its turn on a shared HTTP/2
  connection gets the whole time from then on.
- If the server answers before it has taken the whole body, each stall until the
  body is sent may last for the longer one of the two. Then `ReadTimeout` is raised.
  If one of them is off, there is no limit.

The server, or a proxy in between, takes something when its system acknowledges it.
That happens in steps, for example whenever a part of the receive buffer has become
free (up to 256 KiB on macOS). For a server that needs almost as long as the timeout
for one step, set a longer one. A server's system also goes on for a moment after
the server itself has stopped reading: such a stall is noticed that much later, and
up to a quarter of the timeout more.

After such a stall an HTTP/2 connection gets no new requests: they go to a new one.
Responses that are still arriving on it go on, and it keeps its place in
`max_connections` until they have ended. Requests that still wait for their turn on it
move to another connection. One whose head is already in the socket isn't sent again, as
it may have arrived, and neither is one with an iterator as `content=` that has begun: they
stay, each with its own timeouts. The shortest `read` or `write` timeout of the requests that the
server has something to take for decides when it is a stall. That also holds after you have given up
such a request: by `total`, by cancelling it or by closing its streamed response. So a timeout
shorter than the way to the server and back costs an HTTP/2 connection.

Neither of the two runs while you are the slow one: while the client waits for the
next chunk of an iterator passed as `content=`, or while your code doesn't read a
streamed response. Only `total` does.

`None` or `0` turns `read` and `write` off. `None` also turns off the other phases, and
so does anything over a year. `total`
(off by default) is one deadline for the whole request: waiting for a
connection, connecting, connect retries, redirects and auth round trips, the
upload and the response body, streamed bodies included (a `stream()` body
that has not fully arrived by the deadline raises when read). It raises
`TotalTimeout`, a `TimeoutException`, in the sync and the async client alike,
also for a mocked (intercepted) request: the async client cancels a slow mock,
the sync client cannot interrupt one and raises once it returns. It does not
apply to WebSocket handshakes. `timeout=5` sets every phase to 5 s and leaves
`total` off.

`pool` bounds the wait for a connection: a request that no connection
attempt serves within `pool` seconds fails with `PoolTimeout`. Once an
attempt serves it, `connect` bounds the rest of the wait instead
(`ConnectTimeout`), name lookup included; `connect=0` has expired already
and fails the request at once. Requests for one origin may share an
attempt, for example with HTTP/2; each still fails at its own connect timeout,
counted from when an attempt started serving it, and the attempt goes on for
the others. A failed attempt fails only a request that was already waiting
when it started.

When `Limits(max_connections=)` is reached, requests wait for a slot in the
order they were queued, across origins: a slot freed by a failed or closed
connection, or an idle connection (which is then closed), goes to the origin
whose request has waited longest, before newer requests of the origin that
freed it. That holds for all I/O threads together, see
[Waiting for a connection](client-connection-limit).

When a server advertises HTTP/3 (`Alt-Svc`), the client connects over HTTP/3 in
the background and uses its TCP connection meanwhile. That connection counts
towards `max_connections` and `max_connections_per_host`: at a limit it takes the
slot of an idle connection to the same server, and without one the client tries
again with a later request. A request that needs the slot gets it at once, and
the background attempt ends; the next one waits a second, and longer each time
this happens. With a limit of 1 the client moves to
HTTP/3 only after its TCP connection has closed, for example when
`keepalive_expiry` is over. Limits are split between the I/O threads
(`pool_shards`), and what counts here is the share of one thread.

Without a connection to a server that has advertised HTTP/3, the client tries
HTTP/3 first, for at most 2 seconds and half of the time that `connect` leaves. If the
server has several addresses, they share that time equally. A request that joins with a shorter `connect`
shortens the attempt for all that wait for it.
If nobody answers, the request goes over TCP, and the client ignores the
advertisement for 5 minutes.

If the total deadline expires during the first native connection attempt,
`TotalTimeout.__cause__` is `None`. If it expires during a native retry
or its backoff, the last `ConnectError` is available as `__cause__`.

Migrating from aiohttp: `ClientTimeout(total=N)` leaves every other phase
unlimited, while `Timeout(total=N)` keeps the phase defaults above (a server
silent for 30 s fails with `ReadTimeout` first). For the same behaviour, turn
the phases off: `ClientTimeout(total=600, sock_connect=15)` becomes
`Timeout(total=600, connect=15, read=None, write=None, pool=None)`.

## Mutual TLS

Supply your CA bundle and the client certificate and key for your service.

```python
from wirehawk.client import SyncClient

# Sync, connection-pooled, mutual TLS
with SyncClient(base_url="https://internal.example", verify="ca.pem", cert=("client.pem", "client.key")) as c:
    c.post("/items", json={"name": "x"})
```

`verify=` takes the path of a CA file (a string or `Path`), `True` or `False`, on
both clients and `ConnectionPool`. It changes the TLS settings of `config=` or
`tls=`, whichever the client uses:

| `verify=` | Certificate verification | CA file |
|---|---|---|
| a path | On, also if the settings turn it off | This one |
| `True` | On | As in the settings |
| `False` | Off | Kept, but not used |

The other settings, such as `check_hostname`, `use_system_store` and
`pinned_sha256`, stay as they are. An empty path, such as from an unset
environment variable, raises `ValueError`, and any other value `TypeError`.

The path is used as given, without trimming spaces. A string or `Path` ends up
unchanged in `config.tls.ca_file`. Any other path object (`os.PathLike[str]`,
including your own subclass of `Path`) is asked for its path once, when the client
or pool is created, and is stored as that string.

A CA, certificate or key file that can't be used raises `TLSError` on the first
request. So does any path in `TLSConfig` that contains a NUL byte, in a server
when it starts, even if the setting isn't used otherwise.

A TLS handshake that fails raises `TLSError` too, and the message gives the cause.
It says `certificate verify failed: <reason>` only if verification is on and the
server's certificate did not pass, for example because it is self-signed or for
another name. For anything else, such as a connection reset or an alert from the
server, it names that instead, whatever `verify=` is. This is the same with both
clients. Over HTTP/3, too, only a certificate that did not pass is reported as one,
but a server that refuses the handshake closes the QUIC connection, which raises
`ProtocolError` with its reason.

(tls-key-log)=
### TLS key log

To decrypt captured traffic with a tool such as Wireshark, set
`TLSConfig.keylog_file`. The secrets of every TLS session, HTTP/3 included, are
appended to that file. It is off by default. Use it for debugging only: whoever
reads the file can decrypt the traffic. It works the same with `SyncClient`,
`AsyncClient` and the `TLSConfig` of a server listener.

```python
from wirehawk.client import SyncClient
from wirehawk.tls import TLSConfig

# mkdir -m 700 ~/tls-debug
with SyncClient(tls=TLSConfig(keylog_file="/home/me/tls-debug/keys.log")) as c:
    c.get("https://example.com/")
```

Put the file in a folder that only you can access, and delete it afterwards. A
new file is created with mode 0600; the umask can only restrict that further. An
existing one is appended to. It must be a regular file that belongs to the user
of the process, has no other hard links and gives neither group nor others any
access (`chmod 600 keys.log`). A symbolic link, directory, FIFO or device is
refused. Wirehawk never changes the permissions of an existing file or truncates
it.

Some file systems report group or other access even when Wirehawk requests
mode 0600, or a different owner for a file it has just created. Wirehawk
refuses the file before writing any secrets. A newly created file can remain
empty on disk. Wirehawk leaves it in place because the path could already
refer to a different file. Choose a private directory on a file system that
enforces owner-only access.

A file that is refused or can't be opened raises `TLSError`: in a client on the
first request, in a server when it starts or reloads its certificates. The file
stays open as long as its TLS settings are in use, so a file moved or deleted
meanwhile still gets the secrets. A failed write, such as on a full disk, doesn't
affect the connection.

Closing a client ends its log even if you keep a closed WebSocket or an
exception's traceback. With a shared `ConnectionPool`, logging ends when you
call `pool.close()`. Closing a single borrower leaves the pool running. The
file closes as soon as any line already being written is finished. A handshake
in progress at close may go unlogged.

After `fork()`, the child inherits a write-only file descriptor for any open
log. Closing the child's copy of the client or pool normally releases it.
If another thread was writing a line during the fork, the descriptor can stay
open until the child releases the TLS context. If the fork happened while
that thread was creating a context, the pool may not yet know about the
descriptor. In either case the child can retain the descriptor until it exits
or calls `exec`. To avoid inheriting log files, start TLS logging after the fork.

## Async requests, downloads and WebSockets

See [WebSockets](websockets.md) for receive timeouts, heartbeat settings and close codes.

Both forms stream bodies, follow redirects, answer auth challenges and open
WebSockets with the same calls.

::::{tab-set}

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.client import ClientConfig, DigestAuth, HTTPMethod, SyncClient

with SyncClient(config=ClientConfig(http3=True)) as c:
    r = c.get("https://example.com", auth=DigestAuth("user", "pw"))
    with c.stream(HTTPMethod.GET, "https://example.com/big") as r:
        for chunk in r.iter_bytes():
            ...
    with c.websocket("wss://example.com/ws") as ws:
        ws.send_text("hi")
        print(ws.receive_text())
```

:::

:::{tab-item} Async
:sync: async

```python
from wirehawk.client import AsyncClient, ClientConfig, DigestAuth, HTTPMethod

# Works on asyncio and uvloop event loops
async with AsyncClient(config=ClientConfig(http3=True)) as c:
    r = await c.get("https://example.com", auth=DigestAuth("user", "pw"))
    async with c.stream(HTTPMethod.GET, "https://example.com/big") as r:
        async for chunk in r.iter_bytes():
            ...
    async with await c.websocket("wss://example.com/ws") as ws:
        await ws.send_text("hi")
        print(await ws.receive_text())
```

:::
::::

`auth=` also takes a function that signs the request, or adds a token. It gets the request and
returns it. `AsyncClient` awaits an `async def` one, and `Timeout.total` includes the wait. `SyncClient` needs a
plain `def` and refuses an `async def` with a `TypeError`. Write it like your code, and
[don't mix the two](callback-forms):

::::{tab-set}

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.client import Request, SyncClient


def with_token(request: Request) -> Request:
    request.headers["Authorization"] = f"Bearer {tokens.current()}"  # yours
    return request


with SyncClient(auth=with_token) as c:
    r = c.get("https://api.example.com/items")
```

:::

:::{tab-item} Async
:sync: async

```python
from wirehawk.client import AsyncClient, Request


async def with_token(request: Request) -> Request:
    request.headers["Authorization"] = f"Bearer {await tokens.current()}"  # yours
    return request


async with AsyncClient(auth=with_token) as c:
    r = await c.get("https://api.example.com/items")
```

:::
::::

It gets a copy of the request and is called again, with a new copy, for a redirect within the origin.
A redirect to another origin is sent without it: nothing that the function added or changed goes there. The same
holds for an `Auth` subclass of your own.

Custom `Auth` subclasses serve both forms: `auth_flow()` is a plain
generator that receives a `SyncResponse` or an `AsyncResponse` (typed as
`Response`) and only looks at its status and headers.

Features: HTTP/2 via ALPN, HTTP/3 via Alt-Svc (or forced), Happy Eyeballs,
HTTP CONNECT and SOCKS5 proxies (`HTTP(S)_PROXY`/`NO_PROXY`), Basic/Bearer/Digest
auth, cookie jar, redirects that drop credentials across origins, gzip/deflate/br/zstd
decoding with size limits, multipart uploads, timeouts and retries, and an
[outbound address filter with DNS pinning](destinations.md), and
[Unix domain sockets](client-unix-socket).

## Request and response bodies

Pass an iterable of bytes to `content=` to stream an upload. An
`AsyncClient` also accepts an async iterable. To upload a binary file,
pass it directly to `content=`. This works with file wrappers whose
synchronous `read(size)` returns bytes. Text-mode files raise `TypeError`
before connecting. Both clients read from the file's current position
and leave the file open. Use `ClientConfig(file_chunk_size=512 * 1024)`
to read up to 512 KiB per chunk. The default is 1 MiB. The size is a
positive integer in bytes and applies only to file uploads. Iterables
supply their own chunks. Smaller chunks reduce buffer memory per active
upload. The sync client reads directly.
The async [file reader](file-streaming)
uses io_uring on supported Linux systems and executor reads for the
async fallback. Cancellation, timeouts and early responses
wait for the outstanding read to finish so the caller can safely close or
reuse the file. A blocking pipe can therefore delay return past the total
timeout. For live input, prefer an async generator.

```python
with open("recording.wav", "rb") as audio:
    response = client.post(url, content=audio)
```

A server may answer before it has read the whole body, for example with 413 or
401, and close the connection. The client then returns that answer, also if
sending the rest failed. It raises `ConnectionClosedError` only if no complete
answer arrived.

With an async client, use `await client.post(url, content=audio)` inside
the same file context. For other synchronous iterables, the async client
calls `next()` on the event loop. Use an async generator for slow sources.

For live audio, use `await client.post(url, content=audio_chunks())` with
an async generator that yields bytes. The client waits for each write before
pulling another chunk. Empty chunks are ignored. HTTP/3 waits for the
peer to acknowledge each chunk, so use larger chunks when throughput
matters. Set `Timeout.total` to bound time spent waiting for an async
producer between chunks.

HTTP/1.1 uses chunked transfer encoding and HTTP/2 and HTTP/3 use DATA
frames. If you set `Content-Length`, the stream must produce exactly that
many bytes or the request raises `InvalidRequestError`. Streams are single
use. A redirect or authentication challenge that requires replay raises
`InvalidRequestError`. [`fresh_connection=True`](#keep-alive) avoids losing one to a
pooled connection that the server is closing. Connect retries are allowed until iteration starts.
Producer exceptions abort the upload and propagate to the caller. When
a mock intercepts the request, it buffers the stream for body matching.
Auth flows and hooks should treat a streamed `Request.content` as opaque.
If a signature requires the complete body, pass buffered bytes instead.

When combining a streamed upload with `client.stream()`, the client waits
for the upload to finish or the peer to complete its response before
returning the response. Avoid protocols that require both sides to drain
large bodies simultaneously. They can stall when receive buffers fill.

Strings, bytes, forms, JSON and multipart files are buffered. Response
bodies can be streamed with `stream()` and read with `read()` or the
`iter_*()` methods (awaited / `async for` on an `AsyncResponse`).

On HTTP/1.x, `response.reason_phrase` uses the peer's reason phrase with
control characters removed and a limit of 256 characters. An empty phrase
and HTTP/2 or HTTP/3 responses use the standard phrase for the status.

## Forking

`fork()`: clients (and the module-level `wirehawk.get()` & co.) keep
working in a forked child; their connections are rebuilt there. Objects that
were open in the parent at the time of the fork (a streamed response whose
body was not read yet, a WebSocket) belong to the parent's I/O threads and
are unusable in the child: do not touch them there; close them in the
parent. A server that runs in the parent is not running in the child, see
[the server guide](server.md).
