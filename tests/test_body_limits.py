"""Per-route and per-request request body caps (``max_body_size``), over HTTP/1.1, HTTP/2 and HTTP/3."""

from __future__ import annotations

import contextlib
import socket
from typing import Any

import pytest
from wirehawk.client import AsyncClient, Client, ClientConfig, HTTPVersion
from wirehawk.web import (
    Application,
    ExecutionMode,
    Request,
    Response,
    RouteTableDef,
    ServerLimits,
    SyncRequest,
)
from wirehawk.web.exceptions import HTTPRequestEntityTooLarge
from wirehawk.web.middleware import AsyncHandler

LIMITS = ServerLimits(max_body_size=1000, inline_body_limit=512)


def make_app(events: list[str] | None = None) -> Application:
    events = events if events is not None else []

    async def cap(request: Request, handler: AsyncHandler) -> Any:
        if "x-cap" in request.headers:
            request.set_max_body_size(int(request.headers["x-cap"]))
        return await handler(request)

    app = Application(middlewares=[cap])

    @app.post("/default")
    async def default(request: Request) -> Response:
        return Response(text=f"{request.max_body_size} {len(await request.read())}")

    @app.post("/upload", max_body_size=100_000)
    async def upload(request: Request) -> Response:
        size = 0
        async for chunk in request.iter_chunks():
            size += len(chunk)
        return Response(text=f"{request.max_body_size} {size}")

    @app.post("/tiny", max_body_size=10)
    async def tiny(request: Request) -> Response:
        return Response(text=f"{request.max_body_size} {len(await request.read())}")

    @app.post("/free", max_body_size=0)
    async def free(request: Request) -> Response:
        return Response(text=f"{request.max_body_size} {len(await request.read())}")

    @app.post("/ignore")
    async def ignore(request: Request) -> Response:
        events.append("ignore")
        return Response(text="not read")

    @app.post("/late", max_body_size=100_000)
    async def late(request: Request) -> Response:
        await request.read()
        try:
            request.set_max_body_size(1)
        except RuntimeError:
            return Response(text="refused")
        return Response(text="changed")

    return app


def client_config(version: HTTPVersion, pki: Any) -> ClientConfig:
    if version is HTTPVersion.HTTP_3:
        return ClientConfig(trust_env=False, tls=pki.client_tls(), http3=True, http_version=version)
    return ClientConfig(trust_env=False, http_version=version)


def serve_for(serve: Any, version: HTTPVersion, pki: Any, app: Application, **config: Any) -> Any:
    if version is HTTPVersion.HTTP_3:
        return serve(app, tls=pki.server_tls(), http3=True, limits=LIMITS, **config)
    return serve(app, limits=LIMITS, **config)


def base_url(srv: Any, version: HTTPVersion) -> str:
    return srv.url(host="localhost") if version is HTTPVersion.HTTP_3 else srv.url()


VERSION_IDS = {HTTPVersion.HTTP_1_1: "h1", HTTPVersion.HTTP_2: "h2", HTTPVersion.HTTP_3: "h3"}
VERSIONS = list(VERSION_IDS)


@pytest.mark.parametrize("version", VERSIONS, ids=["h1", "h2", "h3"])
async def test_route_caps(serve, pki, version: HTTPVersion) -> None:
    with serve_for(serve, version, pki, make_app()) as srv:
        async with AsyncClient(config=client_config(version, pki), base_url=base_url(srv, version)) as c:

            async def post(path: str, size: int, **kw: Any) -> tuple[int, str]:
                r = await c.post(path, content=b"x" * size, **kw)
                assert r.http_version == {"h1": "HTTP/1.1", "h2": "HTTP/2", "h3": "HTTP/3"}[VERSION_IDS[version]]
                return r.status_code, r.text

            # The server-wide cap, inline (<= 512) and streamed bodies.
            assert await post("/default", 500) == (200, "1000 500")
            assert await post("/default", 1000) == (200, "1000 1000")
            assert (await post("/default", 1001))[0] == 413
            # A route raises it: bodies past the server cap are held back, not refused.
            assert await post("/upload", 50_000) == (200, "100000 50000")
            assert await post("/upload", 100_000) == (200, "100000 100000")
            assert (await post("/upload", 100_001))[0] == 413
            # A route lowers it, inline bodies included.
            assert await post("/tiny", 10) == (200, "10 10")
            assert (await post("/tiny", 11))[0] == 413
            assert (await post("/tiny", 600))[0] == 413
            # 0: unlimited.
            assert await post("/free", 2_000_000) == (200, "0 2000000")
            # A middleware sets it per request, both ways.
            assert await post("/default", 3000, headers={"x-cap": "5000"}) == (200, "5000 3000")
            assert (await post("/upload", 50, headers={"x-cap": "20"}))[0] == 413
            assert await post("/tiny", 400, headers={"x-cap": "0"}) == (200, "0 400")
            # Unrouted requests: the server-wide cap, then 404.
            assert (await post("/nope", 2000))[0] == 413
            assert (await post("/nope", 20))[0] == 404
            # Unread bodies are not capped; the connection survives everything above.
            assert await post("/ignore", 5000) == (200, "not read")
            assert await post("/late", 10) == (200, "refused")
            assert await post("/default", 10) == (200, "1000 10")


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_route_caps_sync_handlers(serve, mode: ExecutionMode) -> None:
    """Plain handlers (worker threads, threaded mode) and RouteTableDef routes get the route's cap."""
    routes = RouteTableDef()

    @routes.post("/upload", max_body_size=100_000)
    def upload(request: SyncRequest) -> Response:
        return Response(text=f"{request.max_body_size} {len(request.read())}")

    @routes.put("/tiny", max_body_size=10)
    def tiny(request: SyncRequest) -> Response:
        size = sum(len(c) for c in request.iter_chunks())
        return Response(text=str(size))

    @routes.post("/default")
    def default(request: SyncRequest) -> Response:
        if "x-cap" in request.headers:
            request.set_max_body_size(int(request.headers["x-cap"]))
        return Response(text=str(len(request.read())))

    app = Application()
    app.add_routes(routes)
    with serve(app, limits=LIMITS, mode=mode) as srv, Client(config=ClientConfig(trust_env=False)) as c:
        url = srv.url()
        assert c.post(url + "/upload", content=b"x" * 50_000).text == "100000 50000"
        assert c.post(url + "/upload", content=b"x" * 100_001).status_code == 413
        assert c.put(url + "/tiny", content=b"x" * 10).text == "10"
        assert c.put(url + "/tiny", content=b"x" * 11).status_code == 413
        assert c.post(url + "/default", content=b"x" * 2000).status_code == 413
        assert c.post(url + "/default", content=b"x" * 2000, headers={"x-cap": "3000"}).text == "2000"
        assert c.post(url + "/nope", content=b"x" * 2000).status_code == 413


# ------------------------------------------------------------------ raw HTTP/1.1


def _port(srv: Any) -> int:
    return int(srv.url().rsplit(":", 1)[1])


def _recv_response(sock: socket.socket, timeout: float = 5) -> bytes:
    """One response (Content-Length framed), or what arrived before EOF/timeout."""
    sock.settimeout(timeout)
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(65536)
        if not chunk:
            return data
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    length = 0
    for line in head.split(b"\r\n")[1:]:
        k, _, v = line.partition(b":")
        if k.strip().lower() == b"content-length":
            length = int(v)
    while len(rest) < length:
        chunk = sock.recv(65536)
        if not chunk:
            break
        rest += chunk
    return head + b"\r\n\r\n" + rest


def _closed(sock: socket.socket, timeout: float = 5) -> bool:
    sock.settimeout(timeout)
    try:
        return sock.recv(1) == b""
    except ConnectionError:
        return True


def _chunked(body: bytes, size: int = 300) -> bytes:
    out = b""
    for i in range(0, len(body), size):
        part = body[i : i + size]
        out += f"{len(part):x}\r\n".encode() + part + b"\r\n"
    return out + b"0\r\n\r\n"


@pytest.mark.parametrize(
    ("path", "headers", "size", "status", "text"),
    [
        ("/default", "", 1000, 200, b"1000 1000"),
        ("/default", "", 1001, 413, b""),
        ("/upload", "", 60_000, 200, b"100000 60000"),
        ("/upload", "", 100_001, 413, b""),
        ("/tiny", "", 11, 413, b""),
        ("/free", "", 300_000, 200, b"0 300000"),
        ("/default", "x-cap: 4000\r\n", 3000, 200, b"4000 3000"),
        ("/upload", "x-cap: 10\r\n", 11, 413, b""),
    ],
)
def test_http1_chunked(serve, path: str, headers: str, size: int, status: int, text: bytes) -> None:
    """A chunked body has no declared length: the cap applies to the bytes as they stream in."""
    with serve(make_app(), limits=LIMITS) as srv, socket.create_connection(("127.0.0.1", _port(srv))) as s:
        head = f"POST {path} HTTP/1.1\r\nHost: x\r\n{headers}Transfer-Encoding: chunked\r\n\r\n"
        s.sendall(head.encode())
        with contextlib.suppress(ConnectionError):  # refused mid-upload
            s.sendall(_chunked(b"y" * size))
        out = _recv_response(s)
        assert out.startswith(f"HTTP/1.1 {status} ".encode()), out[:200]
        if status == 200:
            assert out.endswith(b"\r\n\r\n" + text)
            s.sendall(b"GET /nope HTTP/1.1\r\nHost: x\r\n\r\n")  # still keep-alive
            assert _recv_response(s).startswith(b"HTTP/1.1 404 ")
        else:
            assert b"connection: close" in out.lower()
            assert _closed(s)


@pytest.mark.parametrize(
    ("path", "headers", "size", "status"),
    [
        ("/upload", "", 100_001, 413),  # over the route's raised cap
        ("/tiny", "", 11, 413),  # over the route's lowered cap
        ("/default", "", 1001, 413),
        ("/upload", "x-cap: 10\r\n", 11, 413),  # over the middleware's cap
        ("/upload", "", 60_000, 100),  # admitted: 100 Continue, then the body
        ("/default", "x-cap: 4000\r\n", 3000, 100),
    ],
)
def test_http1_declared_length_decided_before_reading(serve, path: str, headers: str, size: int, status: int) -> None:
    """With Expect: 100-continue nothing is sent before the head is answered: an
    oversized declared length gets its 413 (and the connection closes) without
    a byte of the body; an admitted one gets 100 Continue first."""
    with serve(make_app(), limits=LIMITS) as srv, socket.create_connection(("127.0.0.1", _port(srv))) as s:
        head = f"POST {path} HTTP/1.1\r\nHost: x\r\n{headers}Content-Length: {size}\r\nExpect: 100-continue\r\n\r\n"
        s.sendall(head.encode())
        s.settimeout(5)
        first = s.recv(65536)
        if status == 413:
            assert first.startswith(b"HTTP/1.1 413 "), first[:200]
            assert b"connection: close" in first.lower()
            assert _closed(s)
            return
        assert first == b"HTTP/1.1 100 Continue\r\n\r\n", first[:200]
        s.sendall(b"y" * size)
        out = _recv_response(s)
        assert out.startswith(b"HTTP/1.1 200 "), out[:200]
        assert out.endswith(f" {size}".encode())


def test_http1_held_body_not_read_by_handler(serve) -> None:
    """A body over the server cap that the handler never reads: the handler
    runs, the body is never read, the connection closes after the response."""
    events: list[str] = []
    with serve(make_app(events), limits=LIMITS) as srv, socket.create_connection(("127.0.0.1", _port(srv))) as s:
        s.sendall(b"POST /ignore HTTP/1.1\r\nHost: x\r\nContent-Length: 50000\r\n\r\n")
        out = _recv_response(s)
        assert out.startswith(b"HTTP/1.1 200 ") and out.endswith(b"not read")
        assert b"connection: close" in out.lower()
        assert _closed(s)
    assert events == ["ignore"]


# ------------------------------------------------------------------ raw HTTP/2


h2 = pytest.importorskip("h2")


def _h2_post(port: int, path: str, chunks: list[bytes], headers: list[tuple[str, str]] = ()) -> tuple[int, bytes]:  # type: ignore[assignment]
    """POST over h2c without a content-length; returns (status, body) or (-1, b"") on a reset."""
    import h2.config
    import h2.connection
    import h2.events

    conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True))
    conn.initiate_connection()
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(conn.data_to_send())
        sid = conn.get_next_available_stream_id()
        conn.send_headers(
            sid,
            [(":method", "POST"), (":scheme", "http"), (":authority", "localhost"), (":path", path), *headers],
        )
        status, body, done = -1, b"", False
        pending = list(chunks)
        while not done:
            while pending and conn.local_flow_control_window(sid) >= len(pending[0]):
                conn.send_data(sid, pending.pop(0), end_stream=not pending)
            s.sendall(conn.data_to_send())
            data = s.recv(65536)
            if not data:
                break
            for ev in conn.receive_data(data):
                if isinstance(ev, h2.events.ResponseReceived):
                    status = int(dict(ev.headers)[b":status"])
                elif isinstance(ev, h2.events.DataReceived):
                    body += ev.data
                    conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                elif isinstance(ev, (h2.events.StreamEnded, h2.events.StreamReset)):
                    done = True
            s.sendall(conn.data_to_send())
        return status, body


@pytest.mark.parametrize(
    ("path", "headers", "size", "status", "text"),
    [
        ("/default", [], 1000, 200, b"1000 1000"),
        ("/default", [], 1001, 413, None),
        ("/upload", [], 60_000, 200, b"100000 60000"),
        ("/upload", [], 100_001, 413, None),
        ("/tiny", [], 11, 413, None),
        ("/default", [("x-cap", "4000")], 3000, 200, b"4000 3000"),
    ],
)
def test_http2_streamed_without_length(serve, path, headers, size: int, status: int, text: bytes | None) -> None:
    with serve(make_app(), limits=LIMITS) as srv:
        body = b"y" * size
        chunks = [body[i : i + 4096] for i in range(0, len(body), 4096)]
        got, data = _h2_post(_port(srv), path, chunks, headers)
        assert got == status
        if text is not None:
            assert data == text


# ------------------------------------------------------------------ API


def test_route_cap_validation() -> None:
    app = Application()

    async def h(request: Request) -> Response:
        return Response()

    with pytest.raises(ValueError, match="max_body_size"):
        app.post("/a", max_body_size=-1)
    with pytest.raises(TypeError, match="max_body_size"):
        app.post("/a", max_body_size=True)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="max_body_size"):
        app.add_route("POST", "/a", h, max_body_size=1.5)  # type: ignore[arg-type]
    route = app.add_route("POST", "/b", h, max_body_size=5)
    assert route.max_body_size == 5
    assert app.add_route("POST", "/c", h).max_body_size is None


async def test_set_max_body_size_validation(serve) -> None:
    app = Application()
    seen: list[str] = []

    @app.post("/")
    async def h(request: Request) -> Response:
        for bad in (-1, "10", None):
            try:
                request.set_max_body_size(bad)  # type: ignore[arg-type]
            except (TypeError, ValueError) as exc:
                seen.append(type(exc).__name__)
        try:
            await request.read()
        except HTTPRequestEntityTooLarge:
            seen.append("413")
            raise
        return Response()

    with serve(app, limits=LIMITS) as srv:
        async with AsyncClient(config=ClientConfig(trust_env=False)) as c:
            assert (await c.post(srv.url() + "/", content=b"x" * 2000)).status_code == 413
    assert seen == ["ValueError", "TypeError", "TypeError", "413"]
