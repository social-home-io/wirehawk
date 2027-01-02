# ASGI applications

`wirehawk.asgi` runs applications written for [ASGI](https://asgi.readthedocs.io/), such as those of
FastAPI, Starlette, Django and Quart, on the wirehawk server: over HTTP/1.1, HTTP/2 and HTTP/3, with WebSockets, next to
wirehawk's own handlers, with its TLS, limits, logging and access rules.

```bash
pip install "wirehawk[asgi]"
```

```python
from fastapi import FastAPI

from wirehawk.asgi import mount_asgi
from wirehawk.web import Application

api = FastAPI()


@api.get("/hello/{name}")
async def hello(name: str) -> dict[str, str]:
    return {"hello": name}


app = Application()
mount_asgi(app, api)
app.run()
```

Everything else about the server is configured as for any [application](server.md). Without ASGI
applications nothing of this package is loaded.

## Only an ASGI application

To serve one application and nothing else, no Python is needed:

```bash
wirehawk-asgi shop.main:app --port 8000
```

`python -m wirehawk.asgi` is the same. `wirehawk-asgi --help` lists the options:

| Option | Default | Meaning |
|---|---|---|
| `--factory` | | `module:name` is a function that returns the application |
| `--host`, `--port` | `127.0.0.1`, `8000` | The address to listen on |
| `--tls-cert`, `--tls-key` | | HTTPS, with HTTP/2; `--http3` adds HTTP/3 |
| `--workers` | `1` | Processes that share the port. More than one need a fixed `--port` |
| `--trusted-proxy` | | A reverse proxy, as address or network, whose `X-Forwarded-For`, `-Proto` and `-Host` are believed; can be repeated. **No proxy is trusted by default**, not even one on this machine. The proxy has to set or remove all three: a value that is not valid is answered with 400 |
| `--root-path`, `--lifespan` | | [See below](asgi-settings) |
| `--loop` | `auto` | `asyncio`, `uvloop`, or uvloop if it is installed: `pip install "wirehawk-asgi[uvloop]"` |
| `--hardened` | | [`HardenedServerConfig`](security-profile.md). Browsers then can't open WebSockets: for these list your origins in Python, with `run_asgi()` and `WebSocketConfig(allowed_origins=...)` |
| `--no-access-log`, `--log-level` | `info` | What is logged, to the standard error output. From `warning` on, the access log and the address it listens on are left out |

A production server behind a proxy on the same machine:

```bash
wirehawk-asgi shop.main:app --workers 4 --trusted-proxy 127.0.0.1 --hardened
```

`run_asgi()` does the same from Python, with every setting of the server:

```python
from wirehawk.asgi import run_asgi
from wirehawk.web import HardenedServerConfig, ListenConfig, ServerLimits, WorkersConfig

run_asgi(
    "shop.main:app",
    server_config=HardenedServerConfig(
        listen=[ListenConfig(host="0.0.0.0", port=8000)],
        limits=ServerLimits(max_body_size=20 * 1024 * 1024, max_connections_per_client=100),
        workers=WorkersConfig(processes=4),
    ),
)
```

It blocks until SIGINT or SIGTERM. Given the name of the application, each worker process imports it for itself, so that no
thread, lock or database connection is shared between them. The command line always does that. Before the workers start,
one more process imports it, and calls the factory, to find a mistake: the start then fails with an `AppNotFoundError`
(a wrong name) or an `AppImportError` (an error of the application, which is printed), and not in every worker. So a factory runs
once more than there are workers: leave work with effects elsewhere, such as a migration, to the lifespan. From asyncio code,
mount the application and use an [`AsyncServer`](server.md).

The current directory comes first in the module search path, as with `python -m`, so don't start the server in a
directory others can write to.

There is no option that restarts the server when a file changes. Options for a Unix domain socket are missing as
well: start a server in Python and call `start_unix_listener()`.

## Mounting

`mount_asgi(app, asgi_app, path="/", *, config=None, **options)` serves `asgi_app` under `path`:

```python
from wirehawk.asgi import mount_asgi
from wirehawk.web import Application, AsyncRequest, HardenedServerConfig, Response

app = Application(config=HardenedServerConfig(trusted_proxies=["192.0.2.10"], forwarded_origin=True))


@app.get("/health")
async def health(request: AsyncRequest) -> Response:
    return Response(text="ok")


mount_asgi(app, django_app, "/admin", networks=["10.0.0.0/8"])
mount_asgi(app, api, max_body_size=20 * 1024 * 1024)
```

- Routes registered before a mount win over it. A mount takes every method, and every path under its own.
- The path is not taken off: the application gets it in `path` and in `root_path`, as ASGI says, and
  the frameworks route by the rest.
- An encoded slash (`%2F`) is [no separator](server.md) for wirehawk's routes, but applications see the decoded path, where
  it is one. A request whose decoded path belongs to another route or mount is answered with 404: with the
  mounts of the example, `/admin%2Fusers` never reaches `api`. Other paths with an encoded slash reach the
  application, unless [`strict_paths`](strict-paths) is on, as in the `HardenedServerConfig` of the example: then each of them is a 404.
- `options` are those of any route, such as `max_body_size`, `body_read_timeout`, `write_timeout`,
  `networks`, `cors` and `auth_policy`. They hold for all requests of the mount.
- The middlewares of `app` are around the application. They see its response when it has returned, too
  late to change it. An `on_response_prepare` hook can.

(asgi-settings)=
## Settings

`ASGIConfig` has what belongs to ASGI:

| Setting | Default | Meaning |
|---|---|---|
| `root_path` | `""` | The prefix that a reverse proxy takes off, such as `"/shop"` if it passes `/shop/cart` on as `/cart`. The application gets it back in `path` and `root_path`. The path of a mount is no part of it. |
| `lifespan` | `Lifespan.AUTO` | `AUTO`: the application is told that the server starts and stops, and one that doesn't know that protocol is served without. `ON`: it has to know it, otherwise the server doesn't start. `OFF`: it isn't told. |

With `AUTO`, an application that raises during its startup is served as well, since that is how many say that they don't
know the protocol. The log has the error at level `INFO`. If yours has a lifespan, `ON` turns such an error into a start that fails.

The application's startup is an `on_startup` hook and its shutdown an `on_cleanup` hook, after the last
request. If it reports that its startup failed, the server doesn't start. With several worker processes each of them has its own.
An application that is mounted under several paths has one lifespan for all of them, so each mount needs the same `lifespan`. `stop()` waits for the application's
answer to the shutdown without a limit, as for any `on_cleanup` hook.

## What the application sees

- **`client`** is the peer, or behind `ServerConfig.trusted_proxies` the client they name (with port 0, which
  they don't). On a Unix domain socket without a proxy it is `None`. Headers such as `X-Forwarded-For` of anyone else are
  passed on and change nothing.
- **`scheme`** is `https` for a TLS connection. Behind a proxy it follows `ServerConfig.public_origin`, or with
  `forwarded_origin` the proxy's `X-Forwarded-Proto`. Without one of them an application behind a TLS proxy builds `http` links.
- **`headers`** are lower-case, in the order they came. HTTP/2 and HTTP/3 requests have a `host` as well.
  Headers that a middleware of `app` changed or removed in `request.headers` are changed for the application too.
- **`server`** is the address and port at which the connection arrived, on a Unix domain socket its path and `None`,
  and `None` on an [adopted connection](adopted-listeners) and where the system doesn't tell it (HTTP/3 on a listener for
  all interfaces, except on Linux). An IPv4 address has its usual form, also on a `"::"` listener.
- **`state`** is a copy of what the lifespan put there.

Other extensions than [`websocket.http.response`](asgi-websockets), such as trailers or `pathsend`, are not offered.

(asgi-websockets)=
## WebSockets

WebSockets work over HTTP/1.1, HTTP/2 and HTTP/3. Their limits, keepalive, compression and allowed origins are those of
[`ServerConfig.websocket`](websockets.md): with `HardenedServerConfig` browsers get a 403 until you list an origin.

- An application that closes before it accepts refuses the handshake: a 403. With the `websocket.http.response` extension it
  sends a response of its own, such as a 401.
- The server refuses an origin or a handshake by its own rules when the application accepts. The application is then told
  `websocket.disconnect`, and the client gets the server's answer.
- A subprotocol that the client didn't offer is not sent. Choose it with `subprotocol`: a `sec-websocket-protocol`, `-accept`
  or `-extensions` among the headers is a `ValueError`.
- Answer with a 4xx or 5xx status in `websocket.http.response`. Over HTTP/2 and HTTP/3 a 2xx tells the client that the WebSocket is open.
- Sending after the end raises an `OSError`. One that leaves the application is no error in the log.
- An application that returns closes the WebSocket with code 1000, and one that raises with 1011. The codes 1005, 1006 and
  1015 can't be sent: to close with 1005 sends 1000, with the others 1011.

## Requests that end early

An application is told `http.disconnect` when its client leaves, when its response is complete, and when the server
refuses the rest of the request's body: because it is larger than `max_body_size` (the client gets a 413) or stops
coming (a 408). What the application sends then is dropped, and an error that it raises then is no error in the log.
If the first part of the body is as long as `Content-Length` says, the client has the whole response with it. An application that
then waits for `http.disconnect` before it sends its last, empty part is not told that the client left.

With [`ClientDisconnect.CANCEL`](client-disconnects) the application is cancelled when its client leaves.
Most expect to be told instead, so the default, `CONTINUE`, suits them.

Work that an application does after its response, such as Starlette's background tasks, goes on
[as in any handler](respond): the client has its response, and `stop()` waits for the work up to `shutdown_grace`.

## Execution mode

An ASGI application needs an event loop: in `ExecutionMode.THREADED` the server refuses to start with a `TypeError`. A
`SyncServer` and `app.run()` are fine, since they run one. There is no sync form of `mount_asgi()`, as ASGI
applications are `async` by definition. Plain functions in FastAPI, Starlette and Django run in threads of these frameworks, not
in those of `execution.handler_threads`.
