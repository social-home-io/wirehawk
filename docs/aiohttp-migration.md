# Migrating from aiohttp

Start with the server routes. Most paths, HTTP verbs, JSON responses and
status exceptions carry over directly. Change the middleware registration
and WebSocket handshake, then port outgoing requests separately. The client
buffers responses by default and has its own pooling and timeout options.

Keep `async def` handlers and use `AsyncRequest`, or write a plain `def`
handler taking a `SyncRequest`. In the default `AUTO` mode you can mix both
in one application. Blocking handlers run on worker threads. Check any
shared state for thread safety before moving a handler there.

Across wirehawk, use the `Async*` class with `await`, `async with` and
`async for`, or the `Sync*` class with ordinary calls, `with` and `for`.
The plain name (such as `Request` or `Client`) is the common base for code
that handles either form. Shared types such as `Application` and the server's
`Response` need no prefix.

## Server

The wirehawk examples below use `from wirehawk import HTTPMethod`.

The left column uses [aiohttp 3.x web](https://docs.aiohttp.org/en/stable/web_reference.html).
Import the replacements from `wirehawk.web`.

| aiohttp | wirehawk | Porting notes |
| --- | --- | --- |
| `web.Application()` | `Application()` | Pass server settings through `config=ServerConfig(...)`. |
| `app.router.add_get(path, handler)` | `app.add_route(HTTPMethod.GET, path, handler)` | Or decorate the handler with `@app.get(path)`. Keep `{name}` and `{name:regex}` captures. |
| `routes = web.RouteTableDef()`, `@routes.get(path)` | `routes = RouteTableDef()`, `@routes.get(path)` | Keep `app.add_routes(routes)`. There is no module-level `web.get` route factory. |
| `web.Request` | `AsyncRequest` / `SyncRequest` | The handler determines the form. |
| `web.Response`, `web.json_response` | `Response`, `json_response` | Keep `text=` for text, `body=` for bytes and `status=` for the HTTP status. |
| `web.StreamResponse` | `AsyncStreamResponse` / `SyncStreamResponse` | Use these for `prepare(request)`, `write(data)` and `write_eof()`. For an iterable body return `StreamResponse(content=chunks)`. |
| `web.FileResponse(path)` | `FileResponse(path)` | Return it directly. Only the explicit streaming classes have `prepare()`. |
| `resp.set_cookie(...)`, `resp.del_cookie(...)` | Same | Both take `secure=`, `httponly=` and `samesite=`. `set_cookie()` defaults to `samesite="Lax"`. |
| `resp.cookies["sid"]["max-age"]` | `resp.cookies["sid"].max_age` | Read-only mapping of name to `SetCookie`; change cookies with `set_cookie()` and `del_cookie()`. |
| `raise web.HTTPNotFound(text="missing")` | `raise HTTPNotFound(text="missing")` | Common 4xx, 5xx and redirect exceptions keep their names. For success use a response, e.g. `Response(status=204)`. |
| `@web.middleware` | `Application(middlewares=[check])` | Drop the decorator. Use an async callable in `AUTO`, even around `def` handlers. Use a blocking callable in `THREADED`. Class bases are `AsyncMiddleware` and `SyncMiddleware`. |
| `aiohttp_cors.setup(app, defaults=...)` | `Application(cors=CORSConfig(...))` | Or `cors=` on a single route. Preflight requests need no `OPTIONS` route. See [CORS](cors.md). |
| `web.View` | `AsyncView` / `SyncView` | Register with `app.add_view(path, Item)` or `@app.view(path)`. Methods use `self.request`. See [views](views.md). |
| `app.router.add_static(prefix, directory)` | `app.add_static(prefix, directory)` | Directory requests look for `index.html` by default. Hidden files and symlink following are off by default. Compressed files next to the originals are only used with [`precompressed`](precompressed-files). |
| SSE via writes to a `text/event-stream` response | `EventSourceResponse(events)` | Yield strings or `ServerSentEvent(data, event="update")` from an iterable or async iterable. |

### Request data

The examples here use async handlers. In a blocking handler omit `await`
and iterate with `for`. See [request bodies and state](requests.md).

| aiohttp | wirehawk | Porting notes |
| --- | --- | --- |
| `request.match_info["id"]` | Same | Captures are strings. An encoded slash (`%2F`) is part of its segment, so `{id}` may hold a `/`. |
| `request.query["tag"]`, `request.query.getall("tag")` | `request.query["tag"]`, `request.query_all("tag")` | The dictionary holds the first value. The method returns all values or an empty list. |
| `request.raw_path`, `request.path_qs` | `request.path_qs` | Path and query as sent. `request.raw_path` is the path only. |
| `request.remote` | `request.remote_address.host` | Behind a reverse proxy, set `ServerConfig(trusted_proxies=...)` and use [`request.client_ip`](behind-a-reverse-proxy). |
| `request.url.origin()` | `request.public_origin` | A string. Behind a reverse proxy that ends TLS, configure the [public origin](public-origin): `request.scheme` and `request.host` are those of the connection. |
| `request.cookies.get("sid")` | Same | Read individual cookies by name. |
| `await request.read()`, `await request.text()`, `await request.json()` | Same | These buffer the body. Use `request.iter_chunks()` for streaming. |
| `await request.post()` | `form = await request.post()` | Returns `FormData`. Use `form.getall(name)` for repeats. An `UploadedFile` holds bytes in `.data`. |
| `await request.multipart()` | `reader = await request.multipart()` | Use `async for part in reader` to handle large uploads incrementally. |

### Running and stopping the application

| aiohttp | wirehawk | Porting notes |
| --- | --- | --- |
| `web.run_app(app)` | `run_app(app)` or `app.run()` | Listens where `ServerConfig.listen` says, by default on `127.0.0.1:8080`. `run_app(app, host=..., port=...)` changes the address only. |
| `AppRunner` and `TCPSite` | `server = AsyncServer(app)` / `SyncServer(app)` | One object owns binding and lifecycle. Call `await server.start()`, then put `await server.stop()` in a `finally` block. Omit both awaits for sync. |
| `UnixSite(runner, path)` | `await server.start_unix_listener(UnixListenConfig(path=path))` on the started server | Returns the [`Listener`](unix-listeners) that `request.listener` is for its requests. The mode is `0o600` unless set; `stop_unix_listener()` stops it alone. Omit the awaits for sync. |
| `loop.connect_accepted_socket(runner.server, sock)`, a custom transport for the server's protocol | `listener = await server.start_adopted_listener(AdoptedListenConfig(name=...))`, then `await server.adopt_connection(listener, sock, remote_address=ip)` | For connections that the application accepted or bridges itself, see [adopted connections](adopted-listeners). The server owns the socket once the call returns. The peer address is declared, not read from the socket, and TLS is ended by the server with `AdoptedListenConfig(tls=...)` in place of `ssl=`. Omit the awaits for sync. |
| `runner.server()` as the protocol of a transport of your own (`protocol.connection_made(transport)`, `data_received()`) | `stream = await server.adopt_stream(listener, remote_address=ip)`, then `stream.connection_made(transport)` | For bytes that are in the process already, such as a tunnel's channel: an [adopted stream](adopted-streams) is an `asyncio.Protocol` with the same callbacks, connected to your transport in the same way and served on your event loop. The peer address is declared here too. Blocking code gets `SyncServer.adopt_stream()`, whose stream has `read()` and `write()`. |
| `TCPSite(runner, "::", port)` | `ListenConfig(host="::", port=port, ipv6_only=True)` | Without `ipv6_only`, `"::"` also takes IPv4 connections. For IPv6 and IPv4 use `host=""`, like `host=None` in aiohttp. |
| `web.run_app(app, handler_cancellation=True)`, `AppRunner(app, handler_cancellation=True)` | `ServerConfig(client_disconnect=ClientDisconnect.CANCEL)` | Off by default in both. Cancels `async def` handlers; a `def` handler polls `request.disconnected`, and doesn't start if its client left before. A half-closed HTTP/1.1 connection counts as a disconnect in both. See [client disconnects](client-disconnects). |
| `request.transport is None` to see whether the client left | `request.disconnected` | Both request forms; watched from the first read of the property. |
| `OSError` when a port is taken | Same | `wirehawk.BindError` is an `OSError` with `errno` set. |
| `app[key]`, `web.AppKey("db", Database)` | `app[key]`, `AppKey("db", Database)` | Reuse the same key object. `app.state` exposes the underlying mapping. |
| `app.on_startup.append(open_db)` | Same | Hooks take the app and may be async or plain functions. |
| `app.on_shutdown`, `app.on_cleanup` | Same lists of callbacks | When `on_shutdown` runs, the listeners are closed and the grace period counts: requests still finish meanwhile. Cleanup runs in reverse registration order. |
| `app.on_response_prepare.append(hook)` | Same | Use `hook(request, response)` for headers that must also reach prepared streams and static files. |
| `app.cleanup_ctx` | No direct equivalent | Split acquisition and release across startup and cleanup. Track which resources opened successfully and unwind partial setup on failure. |

See the [server guide](server.md) for listen settings, execution modes and
which native errors bypass response hooks.

## WebSockets

Both ends use `AsyncWebSocket` or `SyncWebSocket`. The table shows async
calls. In blocking code omit `await` and use `for` and `with`.

| aiohttp | wirehawk | Porting notes |
| --- | --- | --- |
| `ws = web.WebSocketResponse()`, `await ws.prepare(request)` | `ws = await request.websocket()` | Register with `@app.websocket(path)`. The upgrade is the response. Return `None` when done. |
| `await ws.receive()` | Same | Returns a `WSMessage`. Only one receiver at a time. |
| `receive_str()`, `receive_bytes()`, `receive_json()` | `receive_text()`, `receive_bytes()`, `receive_json()` | Await each call. Typed receives raise `wirehawk.WebSocketClosed` on closure. |
| `send_str(s)`, `send_bytes(b)`, `send_json(obj)` | `send_text(s)`, `send_bytes(b)`, `send_json(obj)` | Await each send. |
| `WSMsgType`, `WSMessage` | Import both from `wirehawk.websocket` | Compare `msg.type` with `WSMsgType.TEXT` or `BINARY`. Read `msg.data`, or `msg.close_code` and `msg.reason` for a close. |
| `WSCloseCode.OK`, `await ws.close(code=1000, message=b"bye")` | `wirehawk.websocket.CloseCode.NORMAL`, `await ws.close(code=1000, reason="bye")` | The reason accepts text or UTF-8 bytes. |
| `async for msg in ws` | Same | Stops on `CLOSE`, `CLOSING`, `CLOSED` or `ERROR`. Inspect `ws.exception()` and `ws.close_code` afterward. |
| `heartbeat=`, `autoping=` | `config=WebSocketConfig(ping_interval=20, ping_timeout=20)` | These are the defaults in seconds. `ping_interval=None` disables periodic pings. Incoming pings are answered automatically. There is no `autoping=False` switch. |

See [WebSockets](websockets.md) for message limits, concurrent sends and close handling.

## Client

Replace [aiohttp.ClientSession](https://docs.aiohttp.org/en/stable/client_reference.html)
with `wirehawk.client.AsyncClient` or `SyncClient`. Keep one client open
across requests to reuse connections. For a buffered request, replace
`async with session.get(url) as resp:` with `resp = await client.get(url)`.
For a streamed request, keep a response context manager.

```python
from wirehawk.client import AsyncClient, SyncClient


async def fetch(url):
    async with AsyncClient() as client:
        resp = await client.get(url)
        resp.raise_for_status()
        return resp.json()


def fetch_sync(url):
    with SyncClient() as client:
        resp = client.get(url)
        resp.raise_for_status()
        return resp.json()
```

| aiohttp | wirehawk | Porting notes |
| --- | --- | --- |
| `await session.close()` | `await client.close()` / `client.close()` | The client context manager does this for you. |
| `resp.status` | `resp.status_code` | Server responses still use `.status`. |
| `resp.cookies["sid"].value`, `morsel["httponly"]` | `resp.cookies["sid"].value`, `cookie.http_only` | Attributes are typed fields: `secure`, `http_only`, `same_site`, `max_age`, `expires`, `path`, `domain`. |
| `await resp.read()`, `await resp.text()`, `await resp.json()` | `resp.content`, `resp.text`, `resp.json()` | All three are synchronous for buffered bodies, even with `AsyncClient`. |
| `async for chunk in resp.content.iter_chunked(n)` | `async with client.stream(HTTPMethod.GET, url) as resp:` then `async for chunk in resp.iter_bytes():` | No size argument. Also available are `iter_text()` and `iter_lines()`. For sync use `with` and `for`. |
| `await resp.read()` on a stream | `await resp.read()` / `resp.read()` | Buffer the stream before accessing `.content`, `.text` or `.json()`. |
| `resp.raise_for_status()`, `ClientResponseError` | `resp.raise_for_status()`, `wirehawk.HTTPStatusError` | Call explicitly for 4xx/5xx. There is no session-wide `raise_for_status=` option. |
| `ClientError`, connection and timeout exceptions | `wirehawk.WirehawkError`, `wirehawk.TransportError`, `wirehawk.TimeoutException` | Update catch clauses. Specific failures include `wirehawk.ConnectTimeout` and `wirehawk.ReadTimeout`. |
| `async with session.ws_connect(url) as ws:` | `async with await client.websocket(url) as ws:` | The extra `await` opens the socket. Blocking form is `with client.websocket(url) as ws:`. |

### Connection settings

Pass these options to either client. The configuration classes below are
exported by `wirehawk.client`.

| aiohttp | wirehawk | Porting notes |
| --- | --- | --- |
| `ClientTimeout(total=600, sock_connect=15)` | `timeout=Timeout(total=600, connect=15, read=None, write=None, pool=None)` | The connect budget includes DNS. Pool waits have their own timeout. |
| `TCPConnector(limit=100, limit_per_host=8)` | `limits=Limits(max_connections=100, max_connections_per_host=8)` | Each client owns its pool by default. A WebSocket counts during its handshake only, not while it is open; `max_websockets=` limits the open ones. |
| `connector=connector, connector_owner=False` | `pool=pool` | {ref}`Share a ConnectionPool <shared-connection-pool>` across sync and async clients. Call `pool.close()` when all clients are done. |
| `TCPConnector(force_close=True)` | `limits=Limits(keepalive=False)` | Disables connection reuse. For one request: `fresh_connection=True`. |
| `UnixConnector(path="/run/api.sock")` | `unix_path="/run/api.sock"` | Every connection goes to the [Unix domain socket](client-unix-socket); URLs stay `http://host/...`. Unlike aiohttp, a redirect to another host is refused rather than sent to the socket, and proxies of the environment are not used. |
| `TCPConnector(resolver=...)` | `resolver=NativeResolver()` or a callable `resolver(host, port)` | Return addresses in preference order. Only the async client accepts an async callable. |
| `ttl_dns_cache=`, `connector.clear_dns_cache(host, port)` | `dns_cache_ttl=`, `client.clear_dns_cache(host)` | Clear by host alone, or omit the argument to clear all. This is a synchronous call on both clients. |
| `ssl=` with a custom CA | `verify="ca.pem"` or `tls=TLSConfig(...)` | Move trust settings to the client. An aiohttp `ssl.SSLContext` cannot be passed through directly. |

Two settings deserve a second look before deploying.

- `Timeout(total=600)` retains the default phase limits (10 seconds for
  connect and 30 each for read, write and pool). A quiet connection can
  time out well before 600 seconds. See [client timeouts](client.md).
- The built-in DNS cache applies to system and native lookups with
  `address_filter`. Its TTL defaults to 10 seconds and either `0` or `None`
  disables it. Without the filter, those lookups happen on new connections
  and are uncached. Custom callable resolvers manage their own cache.
  See [destination checks and DNS](destinations.md).

## Testing

Import helpers from `wirehawk.testing`. The [pytest fixtures](testing.md)
manage teardown. Use a real test client for the WebSocket handshake.

| aiohttp.test_utils or pytest-aiohttp | Async | Blocking |
| --- | --- | --- |
| `await aiohttp_client(app)` | `await wirehawk_async_client(app)` | `wirehawk_sync_client(app)` |
| `await aiohttp_server(app)` | `await wirehawk_async_server(app)` | `wirehawk_sync_server(app)` |
| `TestServer(app)` | `AsyncTestServer(app)` | `SyncTestServer(app)` |
| `TestClient(server)` | `AsyncTestClient(server)` | `SyncTestClient(server)` |
| `make_mocked_request("GET", "/")` | `make_mocked_async_request(HTTPMethod.GET, "/")` | `make_mocked_sync_request(HTTPMethod.GET, "/")` |

Both mocked request factories are ordinary functions. Pair a test client
with a server of the same form, regardless of how the handlers are written.

## Worked example

The aiohttp example uses `AppKey` (3.9 or later). Both apps load a greeting
at startup, require an `X-User` header, serve JSON at
`/hello/Ada` and echo one text message at `/echo`. Switch tabs to compare
the same steps. Pass either application to its framework's `web.run_app(app)`.

::::{tab-set}
:::{tab-item} aiohttp

```python
from aiohttp import web

greeting = web.AppKey("greeting", str)


async def startup(app):
    app[greeting] = "Hello"


@web.middleware
async def require_user(request, handler):
    if not request.headers.get("X-User"):
        raise web.HTTPUnauthorized()
    return await handler(request)


app = web.Application(middlewares=[require_user])
app.on_startup.append(startup)
routes = web.RouteTableDef()


@routes.get("/hello/{name}")
async def hello(request):
    return web.json_response({app[greeting]: request.match_info["name"]})


@routes.get("/echo")
async def echo(request):
    ws = web.WebSocketResponse()
    await ws.prepare(request)
    await ws.send_str(await ws.receive_str())
    return ws


app.add_routes(routes)
```

:::
:::{tab-item} wirehawk

```python
from wirehawk import web

greeting = web.AppKey("greeting", str)


async def startup(app):
    app[greeting] = "Hello"


async def require_user(request, handler):
    if not request.headers.get("X-User"):
        raise web.HTTPUnauthorized()
    return await handler(request)


app = web.Application(middlewares=[require_user])
app.on_startup.append(startup)


@app.get("/hello/{name}")
async def hello(request: web.AsyncRequest):
    return web.json_response({app[greeting]: request.match_info["name"]})


@app.websocket("/echo")
async def echo(request: web.AsyncRequest):
    ws = await request.websocket()
    await ws.send_text(await ws.receive_text())
```

:::
::::

To make just the JSON handler blocking, change its signature to
`def hello(request: web.SyncRequest):`. Leave its body, the async
middleware and the WebSocket handler unchanged in `AUTO` mode.

## Gotchas to test in your port

- Replace `app.get(key, default)` with `app.state.get(key, default)`.
  In wirehawk, `app.get` registers a GET route.
- Exercise repeated query keys and multi-file forms. Query repeats use
  `request.query_all(name)`, while form repeats use `form.getall(name)`.
- Check headers on streamed responses. Middleware that changes headers
  after `await handler(request)` can be too late once the handler has called
  `prepare()`. Use `on_response_prepare` for those headers.
- Keep the WebSocket handler alive while the connection is in use.
  Returning closes an open socket with code 1000. A returned HTTP response
  after the upgrade is ignored.
- Check long-running handlers on disconnect. As in aiohttp by default, a client
  disconnect does not cancel the handler unless you ask for it. See
  [client disconnects](client-disconnects).
