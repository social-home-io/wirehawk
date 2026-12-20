# HTTP client

## Send a request

```python
import wirehawk

url = "http://127.0.0.1:8080/hello/Ada"
r = wirehawk.get(url)
r.raise_for_status()
print(r.http_version, r.json())
```

This example uses the [local server](index.md). For URLs supplied by users, see [Destination filtering](destinations.md).

## Reuse connections

Keep one client open across requests to the same server. The context manager
closes the connection pool when the block ends.

::::{tab-set}

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.client import Client

base = "http://127.0.0.1:8080"
with Client(base_url=base) as client:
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

## Mutual TLS

Supply your CA bundle and the client certificate and key for your service.

```python
from wirehawk.client import Client

# Sync, connection-pooled, mutual TLS
with Client(base_url="https://internal.example", verify="ca.pem", cert=("client.pem", "client.key")) as c:
    c.post("/items", json={"name": "x"})
```

## Async requests, downloads and WebSockets

See [WebSockets](websockets.md) for receive timeouts, heartbeat settings and close codes.

Inside an async function, use `AsyncClient` with your own endpoints.

```python
from wirehawk.client import AsyncClient, ClientConfig, DigestAuth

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
decoding with size limits, multipart uploads, timeouts and retries, and an
[outbound address filter with DNS pinning](destinations.md).

## Request and response bodies

Request bodies (`content=`, `data=`, `json=`, `files=`) are built in memory
and sent from one buffer: there is no streaming upload yet, so a large file
needs its size in RAM once (file objects are read completely). Response
bodies can be streamed with `stream()`.

## Forking

`fork()`: clients (and the module-level `wirehawk.get()` & co.) keep
working in a forked child; their connections are rebuilt there. Objects that
were open in the parent at the time of the fork (a streamed response whose
body was not read yet, a WebSocket, a running server) belong to the parent's
I/O threads and are unusable in the child: do not touch them there; close
them in the parent.
