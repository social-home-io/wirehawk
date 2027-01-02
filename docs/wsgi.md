# WSGI applications

`wirehawk.wsgi` runs applications written for WSGI ([PEP 3333](https://peps.python.org/pep-3333/)), such as those of
Flask, Django, Pyramid and Bottle, on the wirehawk server: over HTTP/1.1, HTTP/2 and HTTP/3, next to wirehawk's own
handlers, with its TLS, limits, logging and access rules.

```bash
pip install "wirehawk[wsgi]"
```

```python
from flask import Flask

from wirehawk.web import Application
from wirehawk.wsgi import mount_wsgi

shop = Flask(__name__)


@shop.get("/hello/<name>")
def hello(name: str) -> dict[str, str]:
    return {"hello": name}


app = Application()
mount_wsgi(app, shop)
app.run()
```

Everything else about the server is configured as for any [application](server.md). Without WSGI applications nothing of
this package is loaded. For ASGI applications there is [`wirehawk.asgi`](asgi.md).

## Only a WSGI application

To serve one application and nothing else, no Python is needed:

```bash
wirehawk-wsgi shop.main:app --port 8000
```

`python -m wirehawk.wsgi` is the same. `wirehawk-wsgi --help` lists the options:

| Option | Default | Meaning |
|---|---|---|
| `--factory` | | `module:name` is a function that returns the application |
| `--host`, `--port` | `127.0.0.1`, `8000` | The address to listen on |
| `--tls-cert`, `--tls-key` | | HTTPS, with HTTP/2; `--http3` adds HTTP/3 |
| `--workers` | `1` | Processes that share the port. More than one need a fixed `--port` |
| `--threads` | `0` | How many requests a process handles at a time ([see below](wsgi-threads)). `0`: 4 more than it has CPUs, at most 32 |
| `--trusted-proxy` | | A reverse proxy, as address or network, whose `X-Forwarded-For` and `X-Forwarded-Proto` are believed; can be repeated. **No proxy is trusted by default**, not even one on this machine. The proxy has to set or remove both, and `X-Forwarded-Host`: a value that is not valid is answered with 400. It has to pass the `Host` header on, which the application gets as it is |
| `--script-name` | | [See below](wsgi-settings) |
| `--hardened` | | [`HardenedServerConfig`](security-profile.md) |
| `--access-log` | | A line per request, to the standard error output. Off by default, other than with `wirehawk-asgi`, as it takes time from a fast application |
| `--log-level` | `info` | From `warning` on, the access log and the address it listens on are left out |

A production server behind a proxy on the same machine:

```bash
wirehawk-wsgi shop.main:app --workers 4 --threads 8 --trusted-proxy 127.0.0.1 --hardened
```

`run_wsgi()` does the same from Python, with every setting of the server:

```python
from wirehawk.web import ExecutionConfig, ExecutionMode, HardenedServerConfig, ListenConfig, ServerLimits, WorkersConfig
from wirehawk.wsgi import run_wsgi

run_wsgi(
    "shop.main:app",
    server_config=HardenedServerConfig(
        listen=[ListenConfig(host="0.0.0.0", port=8000)],
        execution=ExecutionConfig(mode=ExecutionMode.THREADED, handler_threads=8),
        limits=ServerLimits(max_body_size=20 * 1024 * 1024, max_connections_per_client=100),
        workers=WorkersConfig(processes=4),
    ),
)
```

It blocks until SIGINT or SIGTERM. Without a `server_config` it uses `ExecutionMode.THREADED`, as the command line always does. In a
`server_config` of your own set that as above: its default is `ExecutionMode.AUTO`.

Given the name of the application, each worker process imports it for itself, so that no thread, lock or database connection is
shared between them. The command line always does that. Before the workers start, one more process imports it, and calls the
factory, to find a mistake: the start then fails with an `AppNotFoundError` (a wrong name) or an `AppImportError` (an error of
the application, which is printed), and not in every worker. So a factory runs once more than there are workers: leave work with
effects elsewhere, such as a migration, out of it.

The current directory comes first in the module search path, as with `python -m`, so don't start the server in a
directory others can write to.

There is no option that restarts the server when a file changes. Options for a Unix domain socket are missing as
well: start a server in Python and call `start_unix_listener()`.

## Mounting

`mount_wsgi(app, wsgi_app, path="/", *, config=None, **options)` serves `wsgi_app` under `path`. A WSGI application can share
a server with `async def` handlers, WebSockets and ASGI applications, for example to move from one to the other step by step:

```python
from wirehawk.web import Application, AsyncRequest, HardenedServerConfig, Response
from wirehawk.wsgi import mount_wsgi

app = Application(config=HardenedServerConfig(trusted_proxies=["192.0.2.10"], forwarded_origin=True))


@app.get("/health")
async def health(request: AsyncRequest) -> Response:
    return Response(text="ok")


mount_wsgi(app, django_app, "/admin", networks=["10.0.0.0/8"])
mount_wsgi(app, shop, max_body_size=20 * 1024 * 1024)
```

- Routes registered before a mount win over it, and routes for one fixed path, such as `/health`, always do. A mount takes
  every method, and every path under its own.
- The application gets the path of the mount in `SCRIPT_NAME`, and only the rest in `PATH_INFO`.
- An encoded slash (`%2F`) is no separator for wirehawk's routes, but applications see the decoded path, where it is one. A
  request whose decoded path belongs to another route or mount is answered with 404: with the mounts of the example,
  `/admin%2Fusers` never reaches `shop`. The same goes for `//admin/users`, as many frameworks take several slashes for one.
  Other paths with such slashes reach the application, unless [`strict_paths`](strict-paths) is on. An application that
  rewrites paths in more ways than these has to guard what it serves itself.
- `options` are those of any route, such as `max_body_size`, `body_read_timeout`, `write_timeout`,
  `networks`, `cors` and `auth_policy`. They hold for all requests of the mount.
- The middlewares of `app` are around the application. They see its response when it has been sent, which is
  too late to change it. An `on_response_prepare` hook can.

(wsgi-settings)=
## Settings

`WSGIConfig` has what belongs to WSGI:

| Setting | Default | Meaning |
|---|---|---|
| `script_name` | `""` | The prefix that a reverse proxy takes off, such as `"/shop"` if it passes `/shop/cart` on as `/cart`. The application gets it in front of its `SCRIPT_NAME`, for the links that it makes. The path of a mount is no part of it. |

(wsgi-threads)=
## Threads and execution mode

The application runs in the threads for `def` handlers, `ExecutionConfig.handler_threads`. So it has to be thread-safe, as
Flask, Django and most others are. If yours isn't, set one thread and use more processes.

Each thread serves one request at a time and waits with it for the database, other services and, while it sends a
stream, for the client. Python code itself runs in one thread of a process at a time. So:

- an application that mostly waits needs as many threads as it has requests at a time;
- an application that mostly computes is fastest with few threads, and uses more CPUs with more `processes`.

Both execution modes serve WSGI applications. `ExecutionMode.THREADED` has no event loop, which leaves more time for the
application: the faster that is, the more it gains. In the default mode, `ExecutionMode.AUTO`, `async def` handlers and
WebSockets can use asyncio next to the application. There is no async form of `mount_wsgi()`, as WSGI applications block by
definition. From asyncio code, mount the application and use an [`AsyncServer`](server.md).

The server sends a complete response straight from the core if nothing has to look at the request or the response before. These
settings cost a WSGI application some of its speed, as each request then needs an object for them: middlewares,
`on_response_prepare` and other hooks, the access log, logins, rate limits, CORS, `security_headers`, `strict_paths`,
`ClientDisconnect.CANCEL`, trusted proxies, `public_origin`, and the route options `networks` and `body=BodyDelivery.COMPLETE`. `HardenedServerConfig` has several of them. With a framework the difference is a small part of its own time.

## What the application sees

- **`REMOTE_ADDR`** is the peer, or behind `ServerConfig.trusted_proxies` the client they name. On a Unix domain
  socket without a proxy it is missing, and so is `REMOTE_PORT`.
- **`HTTP_HOST`**, `SERVER_NAME` and `SERVER_PORT` come from the `Host` header. `X-Forwarded-Host` and `public_origin` don't
  change them, so a proxy has to pass `Host` on.
- **`wsgi.url_scheme`** is `https` for a TLS connection. Behind a proxy it follows `ServerConfig.public_origin`, or with
  `forwarded_origin` the proxy's `X-Forwarded-Proto`. Without one of them an application behind a TLS proxy builds `http` links.
- **`HTTP_*`** are the headers. HTTP/2 and HTTP/3 requests have a `HTTP_HOST` as well. Several of the same name are joined
  with a comma, cookies with `; `. Those that a middleware of `app` changed or removed in `request.headers` are changed here
  too. Left out are `Proxy`, and names with an underscore: with `X_User` a client could pretend to be a proxy that sets `X-User`.
- **`PATH_INFO`** is decoded, so `/a%2Fb` can't be told from `/a/b`. `REQUEST_URI` has the path and query as they were sent.
- **`wsgi.input`** ends with the body (`wsgi.input_terminated` is true), so reading more than `CONTENT_LENGTH` is safe. It
  takes the body from the network as the application reads it. A chunked body has no `CONTENT_LENGTH`, and
  some frameworks, Django for one, then see none. With the route option `body=BodyDelivery.COMPLETE` the server collects it first
  and gives its length. Use only the methods of PEP 3333: the file is another one if the body isn't here yet, or with other
  settings, and can't `seek()` then.
- **`wsgi.file_wrapper`** sends a file in blocks.
- **`wsgi.errors`** is the standard error output.

[`request.cgi_variables()`](cgi-variables) gives the same variables to your own gateway.

## Responses

- Each piece is sent before the application is asked for the next one, and a slow client slows it down. `write()` works as well.
- The application isn't asked for more than its `Content-Length`. What it does after the last piece belongs into `close()`, or
  into the `finally` of a generator.
- `close()` is called after the last piece has been handed to the connection: the client doesn't wait for it. It is also called
  when the client has left, and then a stream ends at its next piece.
- A response in a list or a tuple gets a `Content-Length`. So does an empty one.
- If the application sends more than its `Content-Length`, the rest is dropped; if it sends less, the client gets a 500, or a
  broken connection once the head is out. Both are errors in the log.
- A head that isn't valid, such as one with a line break in a header or a status below 200, is a 500.
- A request body over `max_body_size` is answered with a 413, and one that stops coming with a 408. If the application is
  reading it then, it gets an `OSError`; whatever it answers to that, the client gets the 413 or 408. The server waits for
  a small body, up to `ServerLimits.inline_body_limit`, before it calls the application: if that stops coming, it closes the
  connection after `ServerTimeouts.body_read`.

WebSockets and responses to an `Upgrade` are not part of WSGI: such a request reaches the application as an ordinary one.
