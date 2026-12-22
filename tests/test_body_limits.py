"""Per-route and per-request request body caps (``max_body_size``), over HTTP/1.1, HTTP/2 and HTTP/3."""

from __future__ import annotations

import asyncio
import contextlib
import socket
import ssl
import threading
import time
from typing import Any
from unittest.mock import patch

import pytest
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncStreamResponse,
    AsyncView,
    ExecutionMode,
    HTTP2Config,
    Response,
    RouteTableDef,
    ServerLimits,
    StreamResponse,
    SyncRequest,
    SyncStreamResponse,
    SyncView,
    json_response,
)
from wirehawk.web._channel import AsyncChannel, SyncChannel
from wirehawk.web.exceptions import HTTPRequestEntityTooLarge
from wirehawk.web.middleware import AsyncHandler, SyncHandler
from wirehawk.web.streams import BodyReader

LIMITS = ServerLimits(max_body_size=1000, inline_body_limit=512)


def make_app(events: list[str] | None = None) -> Application:
    events = events if events is not None else []

    async def cap(request: AsyncRequest, handler: AsyncHandler) -> Any:
        if "x-cap" in request.headers:
            request.set_max_body_size(int(request.headers["x-cap"]))
        return await handler(request)

    app = Application(middlewares=[cap])

    @app.post("/default")
    async def default(request: AsyncRequest) -> Response:
        return Response(text=f"{request.max_body_size} {len(await request.read())}")

    @app.post("/upload", max_body_size=100_000)
    async def upload(request: AsyncRequest) -> Response:
        size = 0
        async for chunk in request.iter_chunks():
            size += len(chunk)
        return Response(text=f"{request.max_body_size} {size}")

    @app.post("/tiny", max_body_size=10)
    async def tiny(request: AsyncRequest) -> Response:
        return Response(text=f"{request.max_body_size} {len(await request.read())}")

    @app.post("/free", max_body_size=0)
    async def free(request: AsyncRequest) -> Response:
        return Response(text=f"{request.max_body_size} {len(await request.read())}")

    @app.post("/ignore")
    async def ignore(request: AsyncRequest) -> Response:
        events.append("ignore")
        return Response(text="not read")

    @app.get("/record")
    async def record(request: AsyncRequest) -> Response:
        events.append("get")
        return Response(text="recorded")

    @app.post("/twice", max_body_size=10)
    async def twice(request: AsyncRequest) -> Response:
        for _ in range(2):
            try:
                await request.read()
            except HTTPRequestEntityTooLarge:
                events.append("413")
        return Response(text="answered", status=413)

    @app.post("/started", max_body_size=10)
    async def started(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        await resp.write(b"started\n")
        try:
            await request.read()
        except HTTPRequestEntityTooLarge:
            events.append("413")
            await resp.write(b"too large\n")
        await resp.write_eof()
        return resp

    @app.post("/first")
    async def first(request: AsyncRequest) -> Response:
        async for chunk in request.iter_chunks():  # answers mid-upload
            return Response(text=str(len(chunk)))
        return Response(text="empty")

    @app.post("/late", max_body_size=100_000)
    async def late(request: AsyncRequest) -> Response:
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


class BodyView(AsyncView):
    async def post(self) -> Response:
        return Response(text=str(len(await self.request.read())))


class SyncBodyView(SyncView):
    def post(self) -> Response:
        return Response(text=str(len(self.request.read())))


VIEW_APIS = pytest.mark.parametrize("api", ["app.add_view", "router.add_view", "app.view", "routes.view"])


def register_view(app: Application, api: str, path: str, view: type[AsyncView] | type[SyncView], **kwargs: Any) -> None:
    if api == "app.add_view":
        app.add_view(path, view, **kwargs)
    elif api == "router.add_view":
        app.router.add_view(path, view, **kwargs)
    elif api == "app.view":
        app.view(path, **kwargs)(view)
    else:
        assert api == "routes.view"
        routes = RouteTableDef()
        routes.view(path, **kwargs)(view)
        app.add_routes(routes)


@VIEW_APIS
@pytest.mark.parametrize(
    ("view", "mode"),
    [(BodyView, ExecutionMode.AUTO), (SyncBodyView, ExecutionMode.AUTO), (SyncBodyView, ExecutionMode.THREADED)],
    ids=["async", "sync-auto", "sync-threaded"],
)
def test_view_body_limits(serve, api: str, view: type[AsyncView] | type[SyncView], mode: ExecutionMode) -> None:
    app = Application()
    register_view(app, api, "/tiny", view, max_body_size=10)
    register_view(app, api, "/raised", view, max_body_size=2000)
    register_view(app, api, "/unlimited", view, max_body_size=0)
    register_view(app, api, "/default", view)

    with serve(app, limits=LIMITS, mode=mode) as srv, SyncClient(config=ClientConfig(trust_env=False)) as c:
        for path, cap in [("/tiny", 10), ("/raised", 2000), ("/default", LIMITS.max_body_size)]:
            response = c.post(srv.url() + path, content=b"x" * cap)
            assert (response.status_code, response.text) == (200, str(cap))
            assert c.post(srv.url() + path, content=b"x" * (cap + 1)).status_code == 413
        response = c.post(srv.url() + "/unlimited", content=b"x" * 5000)
        assert (response.status_code, response.text) == (200, "5000")


@VIEW_APIS
@pytest.mark.parametrize("view", [BodyView, SyncBodyView])
@pytest.mark.parametrize("bad, error", [(-1, ValueError), (True, TypeError), (1.5, TypeError), (2**63, ValueError)])
def test_invalid_view_body_limit(
    api: str, view: type[AsyncView] | type[SyncView], bad: object, error: type[Exception]
) -> None:
    with pytest.raises(error, match="max_body_size"):
        register_view(Application(), api, "/bad", view, max_body_size=bad)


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
    with serve(app, limits=LIMITS, mode=mode) as srv, SyncClient(config=ClientConfig(trust_env=False)) as c:
        url = srv.url()
        assert c.post(url + "/upload", content=b"x" * 50_000).text == "100000 50000"
        assert c.post(url + "/upload", content=b"x" * 100_001).status_code == 413
        assert c.put(url + "/tiny", content=b"x" * 10).text == "10"
        assert c.put(url + "/tiny", content=b"x" * 11).status_code == 413
        assert c.post(url + "/default", content=b"x" * 2000).status_code == 413
        assert c.post(url + "/default", content=b"x" * 2000, headers={"x-cap": "3000"}).text == "2000"
        assert c.post(url + "/nope", content=b"x" * 2000).status_code == 413


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_sync_request_parity(serve, mode: ExecutionMode) -> None:
    """SyncRequest: the same max_body_size / set_max_body_size API, errors and
    413 behaviour as AsyncRequest, behind an async (AUTO) or blocking (THREADED)
    middleware."""
    seen: list[str] = []

    def cap_sync(request: SyncRequest, handler: SyncHandler) -> Any:
        if "x-cap" in request.headers:
            request.set_max_body_size(int(request.headers["x-cap"]))
        return handler(request)

    async def cap_async(request: AsyncRequest, handler: AsyncHandler) -> Any:
        if "x-cap" in request.headers:
            request.set_max_body_size(int(request.headers["x-cap"]))
        return await handler(request)

    app = Application(middlewares=[cap_async if mode is ExecutionMode.AUTO else cap_sync])

    @app.post("/default")
    def default(request: SyncRequest) -> Response:
        return Response(text=f"{request.max_body_size} {len(request.read())}")

    @app.post("/twice", max_body_size=10)
    def twice(request: SyncRequest) -> Response:
        for _ in range(2):
            try:
                request.read()
            except HTTPRequestEntityTooLarge:
                seen.append("413")
        return Response(text="answered", status=413)

    @app.post("/late", max_body_size=100_000)
    def late(request: SyncRequest) -> Response:
        for bad in (-1, 2**63, "10"):
            try:
                request.set_max_body_size(bad)  # type: ignore[arg-type]
            except (TypeError, ValueError) as exc:
                seen.append(type(exc).__name__)
        request.read()
        try:
            request.set_max_body_size(1)
        except RuntimeError:
            return Response(text="refused")
        return Response(text="changed")

    with serve(app, limits=LIMITS, mode=mode) as srv, SyncClient(config=ClientConfig(trust_env=False)) as c:
        url = srv.url()
        assert c.post(url + "/default", content=b"x" * 1000).text == "1000 1000"
        assert c.post(url + "/default", content=b"x" * 1001).status_code == 413
        assert c.post(url + "/default", content=b"x" * 3000, headers={"x-cap": "4000"}).text == "4000 3000"
        assert c.post(url + "/default", content=b"x" * 20, headers={"x-cap": "10"}).status_code == 413
        assert c.post(url + "/default", content=b"x" * 5000, headers={"x-cap": "0"}).text == "0 5000"
        assert c.post(url + "/twice", content=b"x" * 11).text == "answered"
        assert c.post(url + "/late", content=b"x" * 10).text == "refused"
        assert c.post(url + "/nope", content=b"x" * 2000).status_code == 413
        with socket.create_connection(("127.0.0.1", _port(srv))) as s:  # chunked, past the middleware's cap
            s.sendall(b"POST /default HTTP/1.1\r\nHost: x\r\nx-cap: 2000\r\nTransfer-Encoding: chunked\r\n\r\n")
            with contextlib.suppress(ConnectionError):
                s.sendall(_chunked(b"y" * 3000))
            out = _recv_response(s)
            assert out.startswith(b"HTTP/1.1 413 ") and b"connection: close" in out.lower()
    assert seen == ["413", "413", "ValueError", "ValueError", "TypeError"]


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
    """The server closes once the client is done (it lingers, draining unread input, until then)."""
    sock.settimeout(timeout)
    try:
        sock.shutdown(socket.SHUT_WR)
        data = sock.recv(65536)
        assert not data, f"bytes after a Connection: close response: {data[:200]!r}"
    except ConnectionError:
        pass  # a reset after the complete response
    return True


def _tls_client_context(pki: Any) -> ssl.SSLContext:
    """A raw Python ssl client context trusting the test CA (TLS 1.2 or newer)."""
    ctx = ssl.create_default_context(cafile=str(pki.ca))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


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
    ("path", "headers", "size", "outcome"),
    [
        # Held (declared length over the server-wide cap of 1000): decided before the go-ahead.
        ("/upload", "", 100_001, "413"),  # over the route's raised cap
        ("/default", "", 1001, "413"),
        ("/upload", "x-cap: 10\r\n", 2000, "413"),  # over the middleware's cap
        ("/upload", "", 60_000, "200"),  # admitted: 100 Continue on the first read
        ("/default", "x-cap: 4000\r\n", 3000, "200"),
        # Small (inline): 100 Continue at once, as without caps; a lowered cap answers once it reads the body.
        ("/default", "", 500, "200"),
        ("/tiny", "", 11, "100-413"),
        ("/upload", "x-cap: 10\r\n", 11, "100-413"),
    ],
)
def test_http1_expect_continue(serve, path: str, headers: str, size: int, outcome: str) -> None:
    with serve(make_app(), limits=LIMITS) as srv, socket.create_connection(("127.0.0.1", _port(srv))) as s:
        head = f"POST {path} HTTP/1.1\r\nHost: x\r\n{headers}Content-Length: {size}\r\nExpect: 100-continue\r\n\r\n"
        s.sendall(head.encode())
        s.settimeout(5)
        first = s.recv(65536)
        if outcome == "413":  # without a byte of the body sent
            assert first.startswith(b"HTTP/1.1 413 "), first[:200]
            assert b"connection: close" in first.lower()
            assert _closed(s)
            return
        assert first == b"HTTP/1.1 100 Continue\r\n\r\n", first[:200]
        s.sendall(b"y" * size)
        out = _recv_response(s)
        if outcome == "100-413":
            assert out.startswith(b"HTTP/1.1 413 "), out[:200]
            assert b"connection: close" in out.lower()
            assert _closed(s)
            return
        assert out.startswith(b"HTTP/1.1 200 "), out[:200]
        assert out.endswith(f" {size}".encode())
        s.sendall(b"GET /record HTTP/1.1\r\nHost: x\r\n\r\n")  # still keep-alive
        assert _recv_response(s).endswith(b"recorded")


def _response_complete(data: bytes) -> bool:
    """``data`` holds at least one complete response (Content-Length or chunked)."""
    while data.startswith(b"HTTP/1.1 1"):  # interim responses (100 Continue)
        data = data.partition(b"\r\n\r\n")[2]
    head, sep, rest = data.partition(b"\r\n\r\n")
    if not sep:
        return False
    fields = head.lower()
    if b"transfer-encoding: chunked" in fields:
        return b"0\r\n\r\n" in rest
    for line in fields.split(b"\r\n")[1:]:
        k, _, v = line.partition(b":")
        if k.strip() == b"content-length":
            return len(rest) >= int(v)
    return True


def _recv_all(sock: socket.socket, timeout: float = 5) -> bytes:
    """Everything the server sends until it closes (fails on a hang). Like a
    real client, this one closes its side once it has a complete response.
    A reset is tolerated only after a complete response arrived."""
    sock.settimeout(timeout)
    out = b""
    shut = False
    try:
        while chunk := sock.recv(65536):
            out += chunk
            if not shut and _response_complete(out):
                sock.shutdown(socket.SHUT_WR)
                shut = True
    except ConnectionResetError:
        assert _response_complete(out), f"reset before a complete response: {out[:200]!r}"
    return out


GET_RECORD = b"GET /record HTTP/1.1\r\nHost: x\r\n\r\n"


@pytest.mark.parametrize(
    "request_bytes",
    [
        b"POST /ignore HTTP/1.1\r\nHost: x\r\nContent-Length: 100000\r\n\r\n" + b"y" * 100_000,  # unread
        b"POST /default HTTP/1.1\r\nHost: x\r\nContent-Length: 100000\r\n\r\n" + b"y" * 100_000,  # 413
        b"POST /tiny HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n" + b"y" * 100 + GET_RECORD * 3000,
        b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 18446744073709551615\r\n\r\n" + b"y" * 100_000,
    ],
    ids=["unread-held", "413-held", "413-inline-pipelined-over-64KiB", "413-int64"],
)
def test_http1_lingering_close_keeps_the_response(serve, request_bytes: bytes) -> None:
    """Closing with unread input would make the kernel reset the connection,
    which can destroy the response before the client reads it (macOS drops
    it): the server half-closes and drains instead, until the client closes."""
    with serve(make_app(), limits=LIMITS) as srv, socket.create_connection(("127.0.0.1", _port(srv))) as s:
        with contextlib.suppress(ConnectionError):
            s.sendall(request_bytes)
        time.sleep(0.3)  # the response and the close (a reset, without lingering) have happened by now
        s.settimeout(5)
        out = b""
        while not _response_complete(out):
            chunk = s.recv(65536)  # no reset: the server waits for the client
            assert chunk, out[:200]
            out += chunk
        assert b"connection: close" in out.lower()
        s.shutdown(socket.SHUT_WR)
        assert s.recv(65536) == b""  # then it closes


@pytest.mark.parametrize("version", ["HTTP/1.1", "HTTP/1.0"])
def test_http1_lingering_close_over_tls_sends_close_notify(serve, pki, version: str) -> None:
    """Over TLS the lingering close sends close_notify before the FIN: a
    close-delimited HTTP/1.0 response can be told from a truncated one."""
    ctx = _tls_client_context(pki)
    with (
        serve(make_app(), limits=LIMITS, tls=pki.server_tls()) as srv,
        socket.create_connection(("127.0.0.1", _port(srv))) as raw,
        ctx.wrap_socket(raw, server_hostname="localhost", suppress_ragged_eofs=False) as s,
    ):
        s.sendall(f"POST /ignore {version}\r\nHost: x\r\nContent-Length: 50000\r\n\r\n".encode() + b"y" * 1000)
        s.settimeout(5)
        out = b""
        while chunk := s.recv(65536):  # SSLEOFError on an EOF without close_notify
            out += chunk
    assert out.startswith(f"{version} 200 ".encode()) and out.endswith(b"not read"), out[:200]


@pytest.mark.parametrize("tls", [False, True], ids=["tcp", "tls"])
def test_http1_lingering_close_with_a_read_in_flight(serve, pki, tls: bool) -> None:
    """The handler answers mid-upload and the client stalls, a socket read
    still in flight: the close (close_notify over TLS, then FIN) must not
    wait for that read, nor for the 2 s drain bound."""
    with (
        serve(make_app(), limits=LIMITS, tls=pki.server_tls() if tls else None) as srv,
        socket.create_connection(("127.0.0.1", _port(srv))) as raw,
    ):
        s = raw
        if tls:
            ctx = _tls_client_context(pki)
            s = ctx.wrap_socket(raw, server_hostname="localhost", suppress_ragged_eofs=False)
        # 900 bytes declared (streamed: over the 512 B inline limit), 600 sent, then nothing.
        s.sendall(b"POST /first HTTP/1.1\r\nHost: x\r\nContent-Length: 900\r\n\r\n" + b"y" * 600)
        s.settimeout(5)
        out = b""
        while not _response_complete(out):
            chunk = s.recv(65536)
            assert chunk, out[:200]
            out += chunk
        start = time.monotonic()
        assert out.startswith(b"HTTP/1.1 200 ") and b"connection: close" in out.lower(), out[:200]
        assert s.recv(65536) == b""  # SSLEOFError without close_notify
        assert time.monotonic() - start < 0.5
        if tls:
            s.close()


def test_http1_lingering_connection_does_not_delay_stop(serve) -> None:
    """Server shutdown ends a drain at once instead of waiting it out."""
    srv = serve(make_app(), limits=LIMITS)
    srv.__enter__()
    try:
        s = socket.create_connection(("127.0.0.1", _port(srv)))
        s.sendall(b"POST /ignore HTTP/1.1\r\nHost: x\r\nContent-Length: 5000\r\n\r\n")
        assert _recv_response(s).startswith(b"HTTP/1.1 200 ")
        assert srv.server.connection_count == 1  # lingering: the client has not closed
    finally:
        start = time.monotonic()
        srv.__exit__(None, None, None)
        elapsed = time.monotonic() - start
    s.close()
    assert elapsed < 1.0


def test_http1_close_during_stop_does_not_linger(serve) -> None:
    """The same when the response, and so the drain, comes after stop() began."""
    app = Application()
    running = threading.Event()

    @app.post("/slow")
    async def slow(request: AsyncRequest) -> Response:
        running.set()
        await asyncio.sleep(0.3)
        return Response(text="late")

    srv = serve(app, limits=LIMITS)
    srv.__enter__()
    with socket.create_connection(("127.0.0.1", _port(srv))) as s:
        try:
            s.sendall(b"POST /slow HTTP/1.1\r\nHost: x\r\nContent-Length: 5000\r\n\r\n")
            assert running.wait(5)
        finally:
            start = time.monotonic()
            srv.__exit__(None, None, None)
            elapsed = time.monotonic() - start
        assert _recv_response(s).endswith(b"late")
    assert elapsed < 1.5


def test_http1_lingering_close_is_bounded(serve) -> None:
    """A client that never closes, or keeps sending, cannot hold the
    connection: the drain stops after 2 s or 256 KiB."""
    with serve(make_app(), limits=LIMITS) as srv:
        with socket.create_connection(("127.0.0.1", _port(srv))) as s:  # silent, never closes
            s.sendall(b"POST /ignore HTTP/1.1\r\nHost: x\r\nContent-Length: 5000\r\n\r\n")
            assert _recv_response(s).startswith(b"HTTP/1.1 200 ")
            assert s.recv(65536) == b""  # the server half-closed at once
            start = time.monotonic()
            while srv.server.connection_count and time.monotonic() - start < 10:
                time.sleep(0.05)
            assert srv.server.connection_count == 0
            # Dropped by the 2 s bound. It starts over once if the kernel still
            # held some of the response when the drain began.
            assert 1.5 < time.monotonic() - start < 6
        with socket.create_connection(("127.0.0.1", _port(srv))) as s:  # keeps sending
            s.sendall(b"POST /ignore HTTP/1.1\r\nHost: x\r\nContent-Length: 100000000\r\n\r\n")
            assert _recv_response(s).startswith(b"HTTP/1.1 200 ")
            start = time.monotonic()
            s.settimeout(10)
            sent = 0
            with contextlib.suppress(ConnectionError, TimeoutError):
                while sent < 8 * 1024 * 1024:
                    sent += s.send(b"y" * 65536)
            assert sent < 8 * 1024 * 1024  # stopped by the close, not by the end of the loop
            assert time.monotonic() - start < 1.5


def test_http1_held_body_with_pipelined_request(serve) -> None:
    """A held body the handler does not read, a request pipelined behind it in
    the same packet: one response with Connection: close, the trailing bytes
    (the body and the pipelined request) are never parsed."""
    events: list[str] = []
    with serve(make_app(events), limits=LIMITS) as srv, socket.create_connection(("127.0.0.1", _port(srv))) as s:
        s.sendall(b"POST /ignore HTTP/1.1\r\nHost: x\r\nContent-Length: 5000\r\n\r\n" + GET_RECORD)
        out = _recv_all(s)
    assert out.count(b"HTTP/1.1 ") == 1, out
    assert out.startswith(b"HTTP/1.1 200 ") and b"connection: close" in out.lower()
    assert events == ["ignore"]


def test_http1_held_expect_body_sent_anyway(serve) -> None:
    """Expect: 100-continue, but the body (and a pipelined request) sent at
    once; the handler does not read: no 100, one 200 with close, the
    pipelined request is never dispatched."""
    events: list[str] = []
    with serve(make_app(events), limits=LIMITS) as srv, socket.create_connection(("127.0.0.1", _port(srv))) as s:
        head = b"POST /ignore HTTP/1.1\r\nHost: x\r\nContent-Length: 5000\r\nExpect: 100-continue\r\n\r\n"
        s.sendall(head + b"y" * 5000 + GET_RECORD)
        out = _recv_all(s)
    assert out.startswith(b"HTTP/1.1 200 "), out[:200]
    assert b"100 Continue" not in out and out.count(b"HTTP/1.1 ") == 1
    assert b"connection: close" in out.lower()
    assert events == ["ignore"]


def test_http1_expect_chunked_over_lowered_cap(serve) -> None:
    """Expect: 100-continue with a chunked body (sent anyway, a request
    pipelined behind it) over a lowered route cap: no 100, 413 and close,
    the pipelined request is never dispatched."""
    events: list[str] = []
    with serve(make_app(events), limits=LIMITS) as srv, socket.create_connection(("127.0.0.1", _port(srv))) as s:
        head = b"POST /tiny HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n"
        s.sendall(head + _chunked(b"y" * 100) + GET_RECORD)
        out = _recv_all(s)
    assert out.startswith(b"HTTP/1.1 413 "), out[:200]
    assert b"100 Continue" not in out and out.count(b"HTTP/1.1 ") == 1
    assert b"connection: close" in out.lower()
    assert "get" not in events


def test_http1_expect_inline_body_over_lowered_cap_with_pipelined_request(serve) -> None:
    """An inline Expect body over a lowered route cap: 100 Continue, then 413
    and close once it is read; the request pipelined behind the body is never
    dispatched."""
    events: list[str] = []
    with serve(make_app(events), limits=LIMITS) as srv, socket.create_connection(("127.0.0.1", _port(srv))) as s:
        s.sendall(b"POST /tiny HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\nExpect: 100-continue\r\n\r\n")
        s.settimeout(5)
        assert s.recv(65536) == b"HTTP/1.1 100 Continue\r\n\r\n"
        s.sendall(b"y" * 100 + GET_RECORD)
        out = _recv_all(s)
    assert out.startswith(b"HTTP/1.1 413 ") and out.count(b"HTTP/1.1 ") == 1, out[:200]
    assert b"connection: close" in out.lower()
    assert "get" not in events


@pytest.mark.parametrize("size", [100, 2000], ids=["inline", "held"])
def test_http1_over_cap_after_response_started(serve, size: int) -> None:
    """The response is already under way: the reader gets
    HTTPRequestEntityTooLarge, the chunked response completes, then the
    connection closes (no hang)."""
    events: list[str] = []
    with serve(make_app(events), limits=LIMITS) as srv, socket.create_connection(("127.0.0.1", _port(srv))) as s:
        s.sendall(f"POST /started HTTP/1.1\r\nHost: x\r\nContent-Length: {size}\r\n\r\n".encode() + b"y" * size)
        out = _recv_all(s)
    assert out.startswith(b"HTTP/1.1 200 "), out[:200]
    assert b"transfer-encoding: chunked" in out.lower()
    # Held: the head already says close. Inline: it went out as keep-alive,
    # but the server closes after the rejected body all the same (_recv_all hit EOF).
    assert (b"connection: close" in out.lower()) == (size > 1000)
    assert b"started\n" in out and b"too large\n" in out and out.endswith(b"0\r\n\r\n")
    assert events == ["413"]


def test_http1_inline_body_over_lowered_cap_with_pipelined_request(serve) -> None:
    """An inline body over a lowered route cap: every read raises, the
    handler's answer goes out and the connection closes; the pipelined request is never dispatched."""
    events: list[str] = []
    with serve(make_app(events), limits=LIMITS) as srv, socket.create_connection(("127.0.0.1", _port(srv))) as s:
        s.sendall(b"POST /twice HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n" + b"y" * 100 + GET_RECORD)
        out = _recv_all(s)
    assert out.startswith(b"HTTP/1.1 413 ") and out.count(b"HTTP/1.1 ") == 1, out
    assert b"connection: close" in out.lower() and out.endswith(b"answered")
    assert events == ["413", "413"]


def test_http1_keep_alive_after_admitted_held_body(serve) -> None:
    with serve(make_app(), limits=LIMITS) as srv, socket.create_connection(("127.0.0.1", _port(srv))) as s:
        for _ in range(2):
            s.sendall(b"POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 5000\r\n\r\n" + b"y" * 5000)
            out = _recv_response(s)
            assert out.startswith(b"HTTP/1.1 200 ") and out.endswith(b"100000 5000"), out[:200]
            assert b"connection: close" not in out.lower()
        s.sendall(GET_RECORD)
        assert _recv_response(s).endswith(b"recorded")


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


def _h2_post(
    port: int,
    path: str,
    chunks: list[bytes],
    headers: list[tuple[str, str]] = (),  # type: ignore[assignment]
    resets: list[int] | None = None,
) -> tuple[int, bytes]:
    """POST over h2c without a content-length; returns (status, body), status -1
    if no response head came; a stream reset's error code goes to ``resets``."""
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
                elif isinstance(ev, h2.events.StreamReset):
                    if resets is not None:
                        resets.append(int(ev.error_code))
                    done = True
                elif isinstance(ev, h2.events.StreamEnded):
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


def test_http2_over_cap_after_response_started(serve) -> None:
    """The response is already under way: the stream is reset with CANCEL."""
    events: list[str] = []
    with serve(make_app(events), limits=LIMITS) as srv:
        resets: list[int] = []
        status, data = _h2_post(_port(srv), "/started", [b"y" * 4096] * 4, resets=resets)
    assert status == 200 and data.startswith(b"started\n")
    assert resets == [0x8]  # CANCEL
    assert events == ["413"]


# ------------------------------------------------------------------ API


def test_route_cap_validation() -> None:
    app = Application()

    async def h(request: AsyncRequest) -> Response:
        return Response()

    with pytest.raises(ValueError, match="max_body_size"):
        app.post("/a", max_body_size=-1)
    with pytest.raises(TypeError, match="max_body_size"):
        app.post("/a", max_body_size=True)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="max_body_size"):
        app.add_route("POST", "/a", h, max_body_size=1.5)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="max_body_size"):
        app.post("/a", max_body_size=2**63)
    with pytest.raises(ValueError, match="max_body_size"):
        app.add_route("POST", "/a", h, max_body_size=2**70)
    assert app.add_route("POST", "/big", h, max_body_size=2**63 - 1).max_body_size == 2**63 - 1
    route = app.add_route("POST", "/b", h, max_body_size=5)
    assert route.max_body_size == 5
    assert app.add_route("POST", "/c", h).max_body_size is None


async def test_set_max_body_size_validation(serve) -> None:
    app = Application()
    seen: list[str] = []

    @app.post("/")
    async def h(request: AsyncRequest) -> Response:
        for bad in (-1, 2**63, "10", None):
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
    assert seen == ["ValueError", "ValueError", "TypeError", "TypeError", "413"]


@pytest.mark.parametrize("sync", [False, True], ids=["async", "sync"])
@pytest.mark.parametrize("multipart", [False, True], ids=["stream", "multipart"])
@pytest.mark.parametrize(
    ("chunked", "route_cap", "override", "status"),
    [(True, 699, None, 413), (True, 800, 699, 413), (False, 800, 300, 413), (True, 600, 700, 200)],
)
def test_stream_body_caps(
    serve, sync: bool, multipart: bool, chunked: bool, route_cap: int, override: int | None, status: int
) -> None:
    """Count the whole upload including multipart framing. A rejected read stays rejected."""
    app = Application()
    errors: list[int] = []

    async def upload(request: AsyncRequest) -> Response:
        if override is not None:
            request.set_max_body_size(override)
        try:
            if multipart:
                reader = await request.multipart()
                async for part in reader:
                    await part.read()
            else:
                await request.content.read()
        except HTTPRequestEntityTooLarge:
            errors.append(413)
            try:
                await request.content.readany()
            except HTTPRequestEntityTooLarge:
                errors.append(413)
        return Response(text="done", status=413 if errors else 200)

    def sync_upload(request: SyncRequest) -> Response:
        if override is not None:
            request.set_max_body_size(override)
        try:
            if multipart:
                for part in request.multipart():
                    part.read()
            else:
                request.content.read()
        except HTTPRequestEntityTooLarge:
            errors.append(413)
            try:
                request.content.readany()
            except HTTPRequestEntityTooLarge:
                errors.append(413)
        return Response(text="done", status=413 if errors else 200)

    app.post("/", max_body_size=route_cap)(sync_upload if sync else upload)
    body = b"--b\r\n\r\n" + b"x" * 684 + b"\r\n--b--\r\n"
    assert len(body) == 700
    head = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Type: multipart/form-data; boundary=b\r\n"
    head += b"Transfer-Encoding: chunked\r\n\r\n" if chunked else b"Content-Length: 700\r\n\r\n"
    with serve(app, limits=LIMITS) as srv, socket.create_connection(("127.0.0.1", _port(srv))) as sock:
        sock.sendall(head + (_chunked(body) if chunked else body))
        out = _recv_response(sock)
        assert out.startswith(f"HTTP/1.1 {status} ".encode()), out[:200]
    assert errors == ([413, 413] if status == 413 else [])


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_inspect_before_raising_cap(serve, mode: ExecutionMode) -> None:
    def inspect(request: AsyncRequest | SyncRequest) -> None:
        assert request.can_read_body and request.body_exists and not request.content.at_eof()
        request.set_max_body_size(2000)

    async def cap(request: AsyncRequest, handler: AsyncHandler) -> Any:
        inspect(request)
        return await handler(request)

    def sync_cap(request: SyncRequest, handler: SyncHandler) -> Any:
        inspect(request)
        return handler(request)

    async def echo(request: AsyncRequest) -> Response:
        return Response(body=await request.read())

    def sync_echo(request: SyncRequest) -> Response:
        return Response(body=request.read())

    threaded = mode is ExecutionMode.THREADED
    app = Application(middlewares=[sync_cap if threaded else cap])
    app.post("/", max_body_size=100)(sync_echo if threaded else echo)
    with serve(app, limits=LIMITS, mode=mode) as srv, SyncClient(config=ClientConfig(trust_env=False)) as client:
        for size in (200, 1500):  # inline, then held above the server cap
            body = b"x" * size
            response = client.post(srv.url() + "/", content=body)
            assert response.status_code == 200 and response.content == body


@pytest.mark.parametrize(
    ("sync", "mode"), [(False, ExecutionMode.AUTO), (True, ExecutionMode.AUTO), (True, ExecutionMode.THREADED)]
)
@pytest.mark.parametrize("exact", [False, True], ids=["read", "readexactly"])
def test_partial_read_then_413(serve, monkeypatch, sync: bool, mode: ExecutionMode, exact: bool) -> None:
    """Reject mid-collection. Later reads must neither replay the prefix nor retry the transport."""
    collected = threading.Event()
    done = threading.Event()
    prefix = bytearray()
    take = BodyReader._take

    def observe(reader: BodyReader, n: int) -> bytes:
        data = take(reader, n)
        prefix.extend(data)
        if len(prefix) == 500:
            collected.set()
        return data

    monkeypatch.setattr(BodyReader, "_take", observe)
    errors: list[int] = []
    state: list[tuple[int, bool, int]] = []

    async def upload(request: AsyncRequest) -> Response:
        stream = request.content
        try:
            await (stream.readexactly(5000) if exact else stream.read())
        except HTTPRequestEntityTooLarge:
            errors.append(413)
        with patch.object(AsyncChannel, "read", return_value=b"") as retry:
            for read in (stream.readany, stream.read, request.read):
                try:
                    await read()
                except HTTPRequestEntityTooLarge:
                    errors.append(413)
        state.append((stream._available(), request.can_read_body, retry.call_count))
        done.set()
        return Response(text="done", status=413)

    def sync_upload(request: SyncRequest) -> Response:
        stream = request.content
        try:
            if exact:
                stream.readexactly(5000)
            else:
                stream.read()
        except HTTPRequestEntityTooLarge:
            errors.append(413)
        with patch.object(SyncChannel, "read", return_value=b"") as retry:
            for read in (stream.readany, stream.read, request.read):
                try:
                    read()
                except HTTPRequestEntityTooLarge:
                    errors.append(413)
        state.append((stream._available(), request.can_read_body, retry.call_count))
        done.set()
        return Response(text="done", status=413)

    app = Application()
    app.post("/")(sync_upload if sync else upload)
    with serve(app, limits=LIMITS, mode=mode) as srv, socket.create_connection(("127.0.0.1", _port(srv))) as sock:
        sock.sendall(b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n1f4\r\n" + b"a" * 500 + b"\r\n")
        assert collected.wait(5)
        assert prefix == b"a" * 500
        sock.sendall(_chunked(b"b" * 1000))
        assert _recv_response(sock).startswith(b"HTTP/1.1 413 ")
        assert done.wait(5)
    assert errors == [413] * 4
    assert state == [(0, False, 0)]


@pytest.mark.parametrize(
    ("sync", "mode"), [(False, ExecutionMode.AUTO), (True, ExecutionMode.AUTO), (True, ExecutionMode.THREADED)]
)
@pytest.mark.parametrize("version", VERSIONS, ids=["h1", "h2", "h3"])
def test_empty_body_before_read(serve, pki, sync, mode, version):
    app = Application()

    def check(request):
        # Dispatch may race the parser consuming the chunk terminator.
        if request.headers.get("Transfer-Encoding") == "chunked":
            deadline = time.monotonic() + 2
            while not request.content.at_eof() and time.monotonic() < deadline:
                time.sleep(0.001)
        eof = request.content.at_eof()
        request.set_max_body_size(42)
        return Response(text=str(eof and not request.can_read_body))

    async def async_check(request: AsyncRequest) -> Response:
        return check(request)

    app.route("*", "/")(check if sync else async_check)
    with serve_for(serve, version, pki, app, mode=mode) as srv:
        with SyncClient(config=client_config(version, pki), base_url=base_url(srv, version)) as client:
            # A GET ends on the headers. Also check explicit zero length.
            assert client.get("/").text == "True"
            assert client.post("/", content=b"", headers={"Content-Length": "0"}).text == "True"
        if version == HTTPVersion.HTTP_1_1:
            with socket.create_connection(("127.0.0.1", _port(srv)), timeout=5) as sock:
                sock.sendall(
                    b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"
                )
                assert b"".join(iter(lambda: sock.recv(4096), b"")).endswith(b"True")


# ------------------------------------------------------------------ the handler's own answer


FORMS = pytest.mark.parametrize(
    ("sync", "mode"),
    [(False, ExecutionMode.AUTO), (True, ExecutionMode.AUTO), (True, ExecutionMode.THREADED)],
    ids=["async", "sync", "threaded"],
)


def answering_app(sync: bool) -> tuple[Application, list[int]]:
    """/json and /stream answer an oversized body themselves; the hooks' statuses are recorded."""
    app = Application()
    hooks: list[int] = []

    def hook(request: Any, response: StreamResponse) -> None:
        hooks.append(response.status)
        response.headers["Access-Control-Allow-Origin"] = request.headers.get("origin", "none")

    app.on_response_prepare.append(hook)

    if sync:

        @app.post("/json", max_body_size=1000)
        def json_sync(request: SyncRequest) -> Response:
            try:
                return Response(text=str(len(request.read())))
            except HTTPRequestEntityTooLarge:
                return json_response({"error": "TOO_LARGE"}, status=413)

        @app.post("/stream", max_body_size=1000)
        def stream_sync(request: SyncRequest) -> StreamResponse:
            with pytest.raises(HTTPRequestEntityTooLarge):
                request.read()
            resp = SyncStreamResponse(status=422)
            resp.prepare(request)
            for _ in range(3):
                resp.write(b"z" * 100_000)
            with pytest.raises(HTTPRequestEntityTooLarge):  # a later read does not disturb the response
                request.read()
            resp.write_eof()
            return resp

    else:

        @app.post("/json", max_body_size=1000)
        async def json_async(request: AsyncRequest) -> Response:
            try:
                return Response(text=str(len(await request.read())))
            except HTTPRequestEntityTooLarge:
                return json_response({"error": "TOO_LARGE"}, status=413)

        @app.post("/stream", max_body_size=1000)
        async def stream_async(request: AsyncRequest) -> StreamResponse:
            with pytest.raises(HTTPRequestEntityTooLarge):
                await request.read()
            resp = AsyncStreamResponse(status=422)
            await resp.prepare(request)
            for _ in range(3):
                await resp.write(b"z" * 100_000)
            with pytest.raises(HTTPRequestEntityTooLarge):
                await request.read()
            await resp.write_eof()
            return resp

    return app, hooks


@FORMS
@pytest.mark.parametrize("declared", [True, False], ids=["length", "no-length"])
@pytest.mark.parametrize("version", VERSIONS, ids=["h1", "h2", "h3"])
def test_handler_answers_an_oversized_body(serve, pki, version, declared, sync, mode) -> None:
    app, hooks = answering_app(sync)
    limits = ServerLimits(max_body_size=1000, inline_body_limit=2000)  # 1500 bytes arrive inline
    tls = {"tls": pki.server_tls(), "http3": True} if version is HTTPVersion.HTTP_3 else {}
    with serve(app, limits=limits, mode=mode, **tls) as srv, SyncClient(config=client_config(version, pki)) as c:
        url = base_url(srv, version)
        for size in (1500, 100_000):
            body = b"x" * size

            def content(body: bytes = body) -> Any:
                return body if declared else iter([body[:700], body[700:]])

            r = c.post(url + "/json", content=content(), headers={"Origin": "https://app.example"}, timeout=5)
            assert (r.status_code, r.json()) == (413, {"error": "TOO_LARGE"})
            assert r.headers["access-control-allow-origin"] == "https://app.example"
            r = c.post(url + "/stream", content=content(), timeout=5)
            assert (r.status_code, r.content) == (422, b"z" * 300_000)
            r = c.post(url + "/json", content=b"x" * 10, timeout=5)
            assert (r.status_code, r.text) == (200, "10")
    assert hooks == [413, 422, 200] * 2


@FORMS
@pytest.mark.parametrize("chunked", [False, True], ids=["length", "chunked"])
def test_http1_closes_after_the_handlers_answer(serve, sync, mode, chunked: bool) -> None:
    """The rest of the body, and what is pipelined behind it, is never read as a request."""
    app, hooks = answering_app(sync)
    body = b"y" * 1500
    framing = b"Transfer-Encoding: chunked\r\n\r\n" + _chunked(body)
    if not chunked:
        framing = b"Content-Length: 1500\r\n\r\n" + body
    request = b"POST /json HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\n" + framing
    with (
        serve(app, limits=LIMITS, mode=mode) as srv,
        socket.create_connection(("127.0.0.1", _port(srv))) as s,
    ):
        s.sendall(request + b"POST /json HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")
        out = _recv_all(s)
    assert out.count(b"HTTP/1.1 ") - out.count(b"100 Continue") == 1, out
    assert b"HTTP/1.1 413 " in out and out.endswith(b'"TOO_LARGE"}')
    assert b"connection: close" in out.lower()
    assert hooks == [413]


def waiting_app() -> tuple[Application, threading.Event, asyncio.Event]:
    """/wait answers an oversized body once released; /echo reads its body."""
    app = Application()
    rejected, release = threading.Event(), asyncio.Event()

    @app.post("/wait", max_body_size=1000)
    async def wait(request: AsyncRequest) -> Response:
        try:
            await request.read()
        except HTTPRequestEntityTooLarge:
            rejected.set()
            await asyncio.wait_for(release.wait(), 5)  # a failed test must not hang the server's stop
            return Response(text="mine", status=413)
        return Response(text="unexpected")

    @app.post("/echo", max_body_size=0)
    async def echo(request: AsyncRequest) -> Response:
        if request.query.get("release"):
            release.set()
        return Response(text=str(len(await request.read())))

    return app, rejected, release


def test_http2_no_stream_credit_while_the_handler_answers(serve) -> None:
    """A client cannot go on uploading to a handler that is slow to answer,
    and the bytes it did send do not take the connection's window."""
    import h2.config
    import h2.connection
    import h2.events

    app, rejected, _ = waiting_app()
    conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True))
    conn.initiate_connection()
    ended: dict[int, bytes] = {}
    data: dict[int, bytes] = {}
    resets: dict[int, int] = {}

    def head(path: str) -> int:
        sid = conn.get_next_available_stream_id()
        conn.send_headers(sid, [(":method", "POST"), (":scheme", "http"), (":authority", "x"), (":path", path)])
        return sid

    def pump(s: socket.socket) -> bool:
        """Send what is queued and handle what arrives; False if nothing arrived for a while."""
        s.sendall(conn.data_to_send())
        try:
            received = s.recv(65536)
        except TimeoutError:
            return False
        assert received
        for ev in conn.receive_data(received):
            if isinstance(ev, h2.events.DataReceived):
                data[ev.stream_id] = data.get(ev.stream_id, b"") + ev.data
            elif isinstance(ev, h2.events.StreamEnded):
                ended[ev.stream_id] = data.get(ev.stream_id, b"")
            elif isinstance(ev, h2.events.StreamReset):
                resets[ev.stream_id] = int(ev.error_code)
        s.sendall(conn.data_to_send())
        return True

    with (
        serve(app, limits=LIMITS, http2=HTTP2Config(initial_window_size=65_535, connection_window_size=100_000)) as srv,
        socket.create_connection(("127.0.0.1", _port(srv)), timeout=0.3) as s,
    ):
        while pump(s):  # settings
            pass
        sid = head("/wait")
        # Until the handler reads, no cap applies and the server returns credit.
        sent = 2000
        conn.send_data(sid, b"y" * sent)
        pump(s)
        assert rejected.wait(5)
        while True:  # as much as the server admits
            while n := min(conn.local_flow_control_window(sid), 16_384):
                conn.send_data(sid, b"y" * n)
                sent += n
            if not pump(s):
                break
        assert sent == 65_535  # the stream's window, once
        assert sid not in ended
        other = head("/echo?release=1")
        left = 300_000  # more than the connection window
        while other not in ended:
            while left and (n := min(conn.local_flow_control_window(other), 16_384, left)):
                left -= n
                conn.send_data(other, b"y" * n, end_stream=not left)
            pump(s)
        while sid not in resets:
            pump(s)
    assert ended == {other: b"300000", sid: b"mine"}
    assert resets == {sid: 0}  # NO_ERROR: the rest of the upload is not wanted
