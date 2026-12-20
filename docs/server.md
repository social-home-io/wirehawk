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

## HTTP exceptions

Handlers raise `HTTPException` subclasses named as in aiohttp
(`HTTPNotFound`, `HTTPBadGateway`, `HTTPGatewayTimeout`, ... for the common
4xx/5xx statuses under `HTTPClientError` / `HTTPServerError`, plus the
redirects); keyword arguments are `text=`, `body=`,
`headers=`, `content_type=` and `reason=`. As in aiohttp,
`HTTPRequestEntityTooLarge(max_size, actual_size)` answers
`Maximum request body size {max_size} exceeded, actual body size {actual_size}`
(both sizes, int or float, are optional).

## Client disconnects

A client that disconnects does not cancel its handler (aiohttp's
`handler_cancellation=False`): when an HTTP/1.1 or HTTP/2 connection closes
or an HTTP/2 stream is reset, an `async def` handler keeps running (it gets
no `CancelledError`) and a `def` handler is not interrupted. Both run to
completion and their response is discarded; only server shutdown cancels
handlers. There is no disconnect event: a handler notices when writing a
streamed response (`StreamResponse.write()`) or reading the request body
raises `ConnectionClosedError`. A generator or async generator passed as
`StreamResponse(content=...)` stops at the first failed write and is closed
right away, so its `finally` blocks run.
