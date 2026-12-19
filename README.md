# wirehawk

Fast HTTP for Python: an aiohttp-style **server** and a requests-style
**client**, both with sync *and* async APIs, over **HTTP/1.1, HTTP/2 and
HTTP/3**, with **WebSockets** and **mutual TLS**. The protocol engine is
C++20 (Asio, AWS-LC, llhttp, nghttp2, ngtcp2/nghttp3) bound with nanobind;
the Python layer is plain, typed, dataclass-configured OOP.

```bash
pip install wirehawk            # client
pip install "wirehawk[server]"  # client + server
pip install wirehawk-server     # server only
pip install pytest-wirehawk     # pytest fixtures and client mocking
```

Python 3.12+ · Linux (x86_64, aarch64, glibc and musl), macOS (arm64), Windows (x64, arm64).
Wheels are built per CPython version (3.12, 3.13, 3.14); free-threaded
builds are not shipped yet.

## Client

```python
import wirehawk

r = wirehawk.get("https://example.com/api", params={"q": "hawk"})
r.raise_for_status()
print(r.http_version, r.json())
```

```python
from wirehawk.client import AsyncClient, Client, ClientConfig, DigestAuth, HTTPVersion

# Sync, connection-pooled, mutual TLS
with Client(base_url="https://internal.example", verify="ca.pem", cert=("client.pem", "client.key")) as c:
    c.post("/items", json={"name": "x"})

# Async (works on asyncio and uvloop event loops)
async with AsyncClient(config=ClientConfig(http3=True)) as c:
    r = await c.get("https://example.com", auth=DigestAuth("user", "pw"))
    async with c.stream("GET", "https://example.com/big") as r:
        async for chunk in r.aiter_bytes():
            ...
    async with await c.websocket("wss://example.com/ws") as ws:
        await ws.send_text("hi")
        print(await ws.receive_text())
```

Features: HTTP/2 via ALPN, HTTP/3 via Alt-Svc (or forced), Happy Eyeballs,
HTTP CONNECT and SOCKS5 proxies (`HTTP(S)_PROXY`/`NO_PROXY`), Basic/Bearer/Digest
auth, cookie jar, redirects that drop credentials across origins, gzip/deflate/br/zstd
decoding with size limits, multipart uploads, timeouts and retries.

## Server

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
    sock = await request.websocket(protocols=["chat"])
    async for msg in sock:
        await sock.send_text(msg.data)


app.run()
```

Everything is configurable through dataclasses:

```python
from wirehawk.web import (
    ClientAuth,
    CompressionConfig,
    ExecutionConfig,
    ExecutionMode,
    LimitsConfig,
    ListenConfig,
    ServerConfig,
    TimeoutsConfig,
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
    limits=LimitsConfig(max_body_size=16 * 1024 * 1024, max_connections=10_000),
    timeouts=TimeoutsConfig(keepalive=30, request_header=10),
    execution=ExecutionConfig(mode=ExecutionMode.AUTO, handler_threads=32),
    workers=WorkersConfig(processes=4),  # SO_REUSEPORT worker processes
    compression=CompressionConfig(enabled=True),
)
Application(config=config).run()
```

Execution modes: `AUTO` (asyncio loop; `async def` handlers on the loop, plain
`def` handlers on native worker threads) or `THREADED` (no event loop, lowest
overhead for blocking code).

Also included: routing with `{param}` / `{param:regex}`, middlewares,
`StreamResponse`, `FileResponse` (ETag, Last-Modified, Range), safe static
files, Server-Sent Events, multipart forms, cookies, lifecycle hooks and
graceful shutdown.

Shared application state lives in `app.state` (a plain `dict`); `app["db"]`
is a shortcut for `app.state["db"]`. `Application` is not a mapping:
`app.get(path)` is always the GET route decorator.

## Testing

`pytest-wirehawk` is a pytest plugin (fixtures register automatically) for
testing servers, like `pytest-aiohttp`, and for mocking the client without
network, like `respx` / `pytest-httpx`. Install it with
`pip install pytest-wirehawk` (or `"wirehawk[server,testing]"`); see
[pytest-plugin/README.md](https://github.com/social-home-io/wirehawk/blob/main/pytest-plugin/README.md).

```python
async def test_hello(wirehawk_client):  # pytest-asyncio
    client = await wirehawk_client(app)  # app on 127.0.0.1:<free port>
    r = await client.get("/hello/hawk")
    assert r.text == "hello hawk"


def test_hello_sync(wirehawk_sync_client):
    assert wirehawk_sync_client(app).get("/hello/hawk").status_code == 200


def test_api_call(wirehawk_mock):
    wirehawk_mock.get("https://api.example/users", json=[{"id": 1}])
    assert wirehawk.get("https://api.example/users").json() == [{"id": 1}]
```

## Safe defaults

Defaults are chosen for internet-facing use; every limit is a config field.

* **Server:** request smuggling defences (no CL+TE, obs-fold, bare CR/LF,
  non-`chunked` transfer codings, HTTP/0.9, `Upgrade` with a body); trailers
  never merge into request headers; Host / `:authority` syntax checked and
  `request.secure` taken from the transport; header, body-read, h2c-sniff,
  write and keep-alive timeouts; HTTP/2 rapid-reset, CONTINUATION and
  SETTINGS flood limits; `max_connections` counts handshakes in progress.
* **WebSocket:** per-message and per-connection inbound byte caps
  (`max_message_size`, `max_queue_bytes`), optional `max_decompressed_ratio`,
  a `write_timeout`, and at most one pending pong.
* **Client:** credentials and cookies never follow a redirect to another
  origin; request method, target and host are validated for every protocol;
  decompressed bodies are capped by `Limits.max_decompressed_body`
  (256 MiB by default); the cookie jar refuses registry domains, `__Secure-` /
  `__Host-` misuse and insecure overwrites of `Secure` cookies.

## Performance

Measured on one 16-core Linux machine, CPython 3.14 with uvloop, hello-world
handlers over HTTP/1.1 keep-alive. Reproduce with `benchmarks/`.

| Server (1 process, wrk, 1000 connections) | req/s | idle RSS | peak RSS |
|---|---|---|---|
| aiohttp | 34–41k | 45 MiB | 52 MiB |
| wirehawk, `async def` handler | 150–200k | 30 MiB | 39 MiB |
| wirehawk, `def` handler (threaded mode) | 150–190k | 29 MiB | ~40 MiB |

| Client (64 concurrent / sequential) | async req/s | sync req/s | peak RSS |
|---|---|---|---|
| aiohttp | 25–29k | | 44 MiB |
| requests | | 3.9–4.3k | 32 MiB |
| httpx | | 5.2k | 33 MiB |
| wirehawk | 60k | 20–21k | 31–38 MiB |

HTTP/2 (native engine, h2load, 4 I/O threads): ~1.2M req/s.

## Packages

| Distribution | Contents |
|---|---|
| `wirehawk-core` | native engine, TLS, shared types (`wirehawk`) |
| `wirehawk-client` | `wirehawk.client` |
| `wirehawk-server` | `wirehawk.web` |
| `wirehawk` | core + client; `wirehawk[server]` adds the server |
| `pytest-wirehawk` | `wirehawk.testing`: pytest fixtures, test server/client, client mocking |

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ./core -e ./client -e ./server -e ./pytest-plugin pytest pytest-asyncio
pytest
```

Native options (CMake, `core/`): `WIREHAWK_SANITIZE` (ASan/UBSan),
`WIREHAWK_NATIVE_TESTS`, `WIREHAWK_FUZZ`. Set `WIREHAWK_DEPS_CACHE` to a
directory to keep downloaded dependency archives between builds.

## License

Apache-2.0. Bundled third-party code: see `core/THIRD_PARTY_NOTICES.md`.
