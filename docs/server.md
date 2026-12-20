# HTTP server

## Routes and WebSockets

See [WebSockets](websockets.md) for receive timeouts, heartbeat settings and close codes.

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
    sock = await request.websocket(subprotocols=["chat"])
    async for msg in sock:
        if isinstance(msg.data, str):  # TEXT; BINARY messages carry bytes
            await sock.send_text(msg.data)


app.run()
```

Also included: routing with `{param}` / `{param:regex}`, middlewares,
`StreamResponse`, `FileResponse` (ETag, Last-Modified, Range), safe static
files, Server-Sent Events, multipart forms, cookies, lifecycle hooks and
graceful shutdown.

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

Execution modes: `AUTO` (asyncio loop; `async def` handlers on the loop, plain
`def` handlers on native worker threads) or `THREADED` (no event loop, lowest
overhead for blocking code).

See [request limits and state](requests.md), [class-based views](views.md) and [access logging](logging.md).
