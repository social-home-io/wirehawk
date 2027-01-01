"""WebSockets: server handshake validation and the shared Async/Sync WebSocket session API."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import socket
import struct
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from wirehawk import ConnectionClosedError, WebSocketClosed, WebSocketError
from wirehawk.client import AsyncClient, ClientConfig, SyncClient
from wirehawk.web import (
    Application,
    AsyncRequest,
    CrossSiteConfig,
    ExecutionMode,
    Response,
    ServerConfig,
    ServerTimeouts,
    SyncRequest,
    WebSocketConfig,
    WSMsgType,
)

CFG = ClientConfig(trust_env=False)
KEY = "dGhlIHNhbXBsZSBub25jZQ=="  # RFC 6455 sample key
ACCEPT = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="


def raw_request(port: int, data: bytes) -> bytes:
    """Send ``data`` and return the response head (up to the blank line)."""
    with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
        s.sendall(data)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
    return buf


def handshake(path: str = "/hs", *, extra: str = "", key: str | None = KEY, version: str = "13", method="GET") -> bytes:
    lines = [f"{method} {path} HTTP/1.1", "Host: x", "Upgrade: websocket", "Connection: Upgrade"]
    if key is not None:
        lines.append(f"Sec-WebSocket-Key: {key}")
    if version:
        lines.append(f"Sec-WebSocket-Version: {version}")
    return ("\r\n".join(lines) + "\r\n" + extra + "\r\n").encode()


def hs_app() -> Application:
    app = Application()

    @app.websocket("/hs")
    async def hs(request: AsyncRequest) -> None:
        cfg = WebSocketConfig(compression=request.query.get("deflate") == "1")
        ws = await request.websocket(subprotocols=["v2", "v1"], config=cfg, headers={"X-Extra": "yes"})
        await ws.close()

    @app.route("*", "/any-ws")
    async def any_ws(request: AsyncRequest) -> None:
        await request.websocket()

    @app.get("/sync-hs")
    def sync_hs(request: SyncRequest) -> None:
        ws = request.websocket(subprotocols=["only"])
        ws.close()

    return app


# ------------------------------------------------------------------ handshake
@pytest.mark.parametrize(
    ("request_bytes", "status", "needle"),
    [
        (handshake(), b"101", f"Sec-WebSocket-Accept: {ACCEPT}".encode()),
        (handshake(extra="Sec-WebSocket-Protocol: v0, v1\r\n"), b"101", b"Sec-WebSocket-Protocol: v1"),
        (handshake(extra="Sec-WebSocket-Protocol: v1\r\nSec-WebSocket-Protocol: v2\r\n"), b"101", b"Protocol: v2"),
        (handshake(), b"101", b"X-Extra: yes"),
        (handshake(key="short"), b"400", b"invalid Sec-WebSocket-Key"),
        (handshake(key=None), b"400", b"invalid Sec-WebSocket-Key"),
        (handshake(extra=f"Sec-WebSocket-Key: {KEY}\r\n"), b"400", b"invalid Sec-WebSocket-Key"),  # duplicated
        (handshake(version="8"), b"400", b"Sec-WebSocket-Version: 13"),
        (handshake(version=""), b"400", b"unsupported WebSocket version"),
        (handshake("/any-ws", method="POST"), b"400", b"not a WebSocket upgrade request"),
    ],
)
def test_handshake_validation(serve, request_bytes, status, needle):
    with serve(hs_app()) as srv:
        head = raw_request(srv.server.addresses[0].port, request_bytes)
    assert head.startswith(b"HTTP/1.1 " + status), head
    assert needle in head, head


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
@pytest.mark.parametrize(
    ("data", "message"),
    [
        (handshake(key="short"), b"invalid Sec-WebSocket-Key"),
        (handshake(version="8"), b"unsupported WebSocket version"),
    ],
)
def test_sync_handshake_error_page(serve, mode, data, message):
    from http.client import HTTPResponse

    app = Application()

    @app.websocket("/hs")
    def accept(request: SyncRequest) -> None:
        request.websocket()

    with serve(app, mode=mode) as srv:
        with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5) as sock:
            sock.sendall(data)
            with HTTPResponse(sock) as response:
                response.begin()
                assert response.status == 400
                assert message in response.read()


def origin_app() -> Application:
    app = Application()

    @app.websocket("/ws")
    async def ws(request: AsyncRequest) -> None:
        sock = await request.websocket()
        await sock.close()

    return app


@pytest.mark.parametrize(
    ("extra", "status"),
    [
        ("", b"101"),  # no Origin: a non-browser client
        ("Origin: https://app.example\r\n", b"101"),
        ("Origin: HTTPS://App.Example\r\n", b"101"),  # case-insensitive
        ("Origin: http://localhost:8080\r\n", b"101"),
        ("Origin: https://evil.example\r\n", b"403"),
        ("Origin: https://app.example:444\r\n", b"403"),
        ("Origin: https://app.example:443\r\n", b"101"),  # the default port
        ("Origin: https://other.example\r\n", b"101"),  # configured with :443
        ("Origin: http://localhost:80\r\n", b"101"),  # configured without :80
        ("Origin: http://localhost:8080:80\r\n", b"403"),
        ("Origin: http://app.example\r\n", b"403"),
        ("Origin: null\r\n", b"403"),
        ("Origin: https://app.example\r\nOrigin: https://evil.example\r\n", b"403"),
    ],
)
def test_handshake_allowed_origins(serve, extra, status):
    config = WebSocketConfig(
        allowed_origins=[
            "https://app.example",
            "http://LOCALHOST:8080",
            "https://other.example:443",
            "http://localhost",
        ]
    )
    with serve(origin_app(), websocket=config) as srv:
        head = raw_request(srv.server.addresses[0].port, handshake("/ws", extra=extra))
    assert head.split(b" ")[1] == status, head
    if status == b"403":
        assert b"Sec-WebSocket-Accept" not in head


def test_handshake_origin_not_checked_by_default(serve):
    with serve(origin_app()) as srv:
        head = raw_request(srv.server.addresses[0].port, handshake("/ws", extra="Origin: https://evil.example\r\n"))
    assert head.startswith(b"HTTP/1.1 101")


LIMITS = {"max_message_size": 64 << 20}


@pytest.mark.parametrize(
    ("own", "status"),
    [
        (None, b"403"),
        (WebSocketConfig(**LIMITS), b"403"),  # raises a limit and nothing else
        (WebSocketConfig(allowed_origins={"https://other.example"}), b"101"),
        (WebSocketConfig(allowed_origins={"https://third.example"}), b"403"),
        (WebSocketConfig(allowed_origins=[]), b"403"),
        (WebSocketConfig(allowed_origins={"*"}), b"101"),
    ],
    ids=["default", "limits", "own", "another", "nobody", "everybody"],
)
@pytest.mark.parametrize("path", ["/async", "/sync", "/sync threaded"])
def test_the_applications_origins_apply_to_a_config_without(serve, path, own, status):
    path, _, threaded = path.partition(" ")
    app = Application()

    if not threaded:

        @app.websocket("/async")
        async def ws(request: AsyncRequest) -> None:
            await (await request.websocket(config=own)).close()

    @app.websocket("/sync")
    def sync_ws(request: SyncRequest) -> None:
        request.websocket(config=own).close()

    mode = ExecutionMode.THREADED if threaded else ExecutionMode.AUTO
    with serve(app, mode=mode, websocket=WebSocketConfig(allowed_origins={"https://app.example"})) as srv:
        port = srv.server.addresses[0].port
        head = raw_request(port, handshake(path, extra="Origin: https://other.example\r\n"))
        assert head.split(b" ")[1] == status, head
        head = raw_request(port, handshake(path))
        assert head.split(b" ")[1] == b"101"
        over_h2 = _h2_open("websocket", path, origin="https://other.example")
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(over_h2)
            block = next(payload for kind, stream, payload in _h2_frames(s) if stream == 1 and kind == 1)
        # :status comes first: 200 is an entry of HPACK's static table, 403 a literal with the name of entry 8.
        assert block.startswith(b"\x88" if status == b"101" else b"\x48\x03403"), block


def test_every_origin():
    cfg = WebSocketConfig(allowed_origins={"*", "https://a.example"})
    assert cfg.origin_allowed("https://b.example") and cfg.origin_allowed("null") and cfg.origin_allowed(None)


def test_allowed_origins_validation():
    cfg = WebSocketConfig(allowed_origins=(" https://A.example ", "null", "http://[::1]:8000"))
    assert cfg.allowed_origins == frozenset({"https://a.example", "null", "http://[::1]:8000"})
    assert cfg.origin_allowed(None) and cfg.origin_allowed("https://a.EXAMPLE")
    assert not cfg.origin_allowed("https://b.example")
    ports = WebSocketConfig(allowed_origins=["https://a.example:443", "wss://w.example", "ws://w.example:80"])
    assert ports.allowed_origins == frozenset({"https://a.example", "wss://w.example", "ws://w.example"})
    assert ports.origin_allowed("https://a.example") and ports.origin_allowed("HTTPS://A.example:443")
    assert ports.origin_allowed("wss://w.example:443") and ports.origin_allowed("ws://w.example:80")
    assert not ports.origin_allowed("http://a.example:443") and not ports.origin_allowed("https://a.example:80")
    v6 = WebSocketConfig(allowed_origins=["http://[::1]:80", "http://[::1]:8080"])
    assert v6.allowed_origins == frozenset({"http://[::1]", "http://[::1]:8080"})
    assert WebSocketConfig().origin_allowed("https://anything.example")
    assert WebSocketConfig(allowed_origins=[" * "]).origin_allowed("https://anything.example")
    with pytest.raises(ValueError, match="patterns are not supported"):
        WebSocketConfig(allowed_origins=["https://*.a.example"])
    for bad in ("a.example", "https://a.example/path", "https://u@a.example", "**", "https://*"):
        with pytest.raises(ValueError, match="invalid origin"):
            WebSocketConfig(allowed_origins=[bad])
    with pytest.raises(TypeError, match="must be a collection of strings, not str"):
        WebSocketConfig(allowed_origins="https://a.example")


def test_handshake_without_connection_upgrade(serve):
    with serve(hs_app()) as srv:
        port = srv.server.addresses[0].port
        req = handshake().replace(b"Connection: Upgrade", b"Connection: keep-alive, Upgrade-ish")
        head = raw_request(port, req)
    # Without "Connection: upgrade" the request is a plain GET as far as HTTP/1.1 goes.
    assert head.startswith(b"HTTP/1.1 400"), head


def test_handshake_subprotocol_absent_when_no_overlap(serve):
    with serve(hs_app()) as srv:
        head = raw_request(srv.server.addresses[0].port, handshake(extra="Sec-WebSocket-Protocol: v9\r\n"))
    assert head.startswith(b"HTTP/1.1 101") and b"Sec-WebSocket-Protocol" not in head


@pytest.mark.parametrize(("query", "negotiated"), [("?deflate=1", True), ("", False)])
def test_handshake_deflate_follows_handler_config(serve, query, negotiated):
    ext = "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n"
    with serve(hs_app()) as srv:
        head = raw_request(srv.server.addresses[0].port, handshake("/hs" + query, extra=ext))
    assert head.startswith(b"HTTP/1.1 101")
    assert (b"permessage-deflate" in head) is negotiated


def test_sync_handler_handshake_and_is_websocket(serve):
    app = hs_app()
    seen: list[bool] = []

    @app.get("/probe")
    def probe(request: SyncRequest) -> None:
        seen.append(request.is_websocket)
        request.websocket().close()

    with serve(app) as srv, SyncClient(config=CFG) as c:
        base = srv.url().replace("http", "ws")
        with c.websocket(base + "/sync-hs", subprotocols=["x", "only"]) as ws:
            assert ws.subprotocol == "only"
            assert ws.receive().type is WSMsgType.CLOSE
        with c.websocket(base + "/probe") as ws:
            assert ws.receive().close_code == 1000
    assert seen == [True]


# ------------------------------------------------------------------ session API
def session_app(events: list) -> Application:
    app = Application()

    @app.websocket("/a")
    async def a(request: AsyncRequest) -> None:
        async with await request.websocket() as ws:
            obj = await ws.receive_json()  # text JSON
            await ws.send_json(obj)
            await ws.send_json(obj, binary=True)
            events.append(("a-bin-json", await ws.receive_json()))  # binary JSON
            await ws.send_bytes(bytearray(b"ba"))
            await ws.send_bytes(memoryview(b"mv"))
            try:
                await ws.receive_text()  # a binary frame arrives
            except WebSocketError as exc:
                await ws.send_text(str(exc))
            try:
                await ws.receive_bytes()  # a text frame arrives
            except WebSocketError as exc:
                await ws.send_text(str(exc))
            await ws.ping(b"p")
            async for msg in ws:  # iterate until the client's close frame
                await ws.send_text(f"echo:{msg.data}")
            events.append(("a-closed", ws.closed, ws.close_code))
            again = await ws.receive()  # CLOSE was delivered: CLOSED from now on
            events.append(("a-again", again.type, again.close_code, again.reason))
            try:
                await ws.send_text("late")
            except WebSocketClosed as exc:
                events.append(("a-late", exc.code))
            try:
                await ws.receive_json()
            except WebSocketClosed as exc:
                events.append(("a-json-after-close", exc.code))
        # __aexit__ -> close() on an already closed socket is a no-op

    @app.websocket("/s")
    def s(request: SyncRequest) -> None:
        with request.websocket() as ws:
            obj = ws.receive_json()
            ws.send_json(obj)
            ws.send_json(obj, binary=True)
            events.append(("s-bin-json", ws.receive_json()))
            ws.send_bytes(bytearray(b"ba"))
            ws.send_bytes(memoryview(b"mv"))
            try:
                ws.receive_text()
            except WebSocketError as exc:
                ws.send_text(str(exc))
            try:
                ws.receive_bytes()
            except WebSocketError as exc:
                ws.send_text(str(exc))
            ws.ping(b"p")
            for msg in ws:
                ws.send_text(f"echo:{msg.data}")
            events.append(("s-closed", ws.closed, ws.close_code))
            again = ws.receive()
            events.append(("s-again", again.type, again.close_code, again.reason))
            try:
                ws.send_text("late")
            except WebSocketClosed as exc:
                events.append(("s-late", exc.code))
            try:
                ws.receive_json()
            except WebSocketClosed as exc:
                events.append(("s-json-after-close", exc.code))

    return app


def _expected_events(side: str) -> list:
    return [
        (f"{side}-bin-json", [1, 2]),
        (f"{side}-closed", True, 4001),
        (f"{side}-again", WSMsgType.CLOSED, 4001, "done"),
        (f"{side}-late", 4001),
        (f"{side}-json-after-close", 4001),
    ]


@pytest.mark.parametrize("side", ["a", "s"])
def test_session_api_sync_client(serve, side):
    events: list = []
    with serve(session_app(events)) as srv, SyncClient(config=CFG) as c:
        ws = c.websocket(srv.url().replace("http", "ws") + f"/{side}")
        with ws:
            assert not ws.closed and ws.close_code is None
            ws.send_json({"k": "v"})
            assert ws.receive_json() == {"k": "v"}
            msg = ws.receive()
            assert msg.type is WSMsgType.BINARY and msg.json() == {"k": "v"}
            ws.send_json([1, 2], binary=True)
            assert ws.receive_bytes() == b"ba"
            assert ws.receive_bytes() == b"mv"
            ws.send_bytes(b"\x00")
            assert ws.receive_text() == "expected TEXT message, got BINARY"
            ws.send_text("t")
            assert ws.receive_text() == "expected BINARY message, got TEXT"
            ws.ping()
            ws.send_text("it")
            assert ws.receive_text() == "echo:it"
            ws.close(4001, "done")
            assert ws.closed
            ws.close()  # already closed: no-op
            with pytest.raises(WebSocketClosed):
                ws.send_text("late")
    assert events == _expected_events(side)


@pytest.mark.parametrize("side", ["a", "s"])
async def test_session_api_async_client(serve, side):
    events: list = []
    with serve(session_app(events)) as srv:
        async with AsyncClient(config=CFG) as c:
            async with await c.websocket(srv.url().replace("http", "ws") + f"/{side}") as ws:
                await ws.send_json({"k": "v"})
                assert await ws.receive_json() == {"k": "v"}
                assert await ws.receive_json() == {"k": "v"}  # binary JSON is accepted too
                await ws.send_json([1, 2], binary=True)
                assert await ws.receive_bytes() == b"ba"
                assert await ws.receive_bytes() == b"mv"
                await ws.send_bytes(bytearray(b"\x00"))
                assert await ws.receive_text() == "expected TEXT message, got BINARY"
                await ws.send_text("t")
                assert await ws.receive_text() == "expected BINARY message, got TEXT"
                await ws.ping(b"x")
                await ws.send_text("it")
                assert await ws.receive_text() == "echo:it"
                await ws.close(4001, "done")
                assert ws.closed and ws.close_code == 4001
                await ws.close()  # no-op
                assert (await ws.receive()).type is WSMsgType.CLOSED  # close() consumed the CLOSE
                with pytest.raises(WebSocketClosed) as info:
                    await ws.send_bytes(b"late")
                assert info.value.code == 4001
    assert events == _expected_events(side)


def server_close_app() -> Application:
    app = Application()

    @app.websocket("/close")
    async def close(request: AsyncRequest) -> None:
        ws = await request.websocket()
        await ws.receive()
        await ws.close(4002, "server bye")

    return app


async def test_receive_helpers_raise_on_server_close(serve):
    with serve(server_close_app()) as srv:
        url = srv.url().replace("http", "ws") + "/close"
        async with AsyncClient(config=CFG) as c:
            for helper in ("receive_text", "receive_bytes", "receive_json"):
                ws = await c.websocket(url)
                await ws.send_text("go")
                with pytest.raises(WebSocketClosed) as info:
                    await getattr(ws, helper)()
                assert (info.value.code, ws.close_code) == (4002, 4002)
                await ws.close()
        with SyncClient(config=CFG) as sc:
            ws = sc.websocket(url)
            ws.send_text("go")
            with pytest.raises(WebSocketClosed):
                ws.receive_json()
            assert [m.type for m in ws] == []  # iteration ends immediately once closed
            ws.close()


def abort_app() -> Application:
    app = Application()

    @app.websocket("/abort")
    async def abort(request: AsyncRequest) -> None:
        ws = await request.websocket()
        await ws.receive()
        ws.abort()

    @app.websocket("/sync-abort")
    def sync_abort(request: SyncRequest) -> None:
        ws = request.websocket()
        ws.receive()
        ws.abort()

    return app


@pytest.mark.parametrize("path", ["/abort", "/sync-abort"])
async def test_peer_abort_surfaces_as_error(serve, path):
    with serve(abort_app()) as srv:
        url = srv.url().replace("http", "ws") + path
        async with AsyncClient(config=CFG) as c:
            ws = await c.websocket(url)
            await ws.send_text("go")
            msg = await ws.receive()
            assert msg.type in (WSMsgType.ERROR, WSMsgType.CLOSE)
            if msg.type is WSMsgType.ERROR:
                with pytest.raises(WebSocketError):
                    ws._expect(msg, WSMsgType.TEXT)
            assert [m async for m in ws] == []
            await ws.close()  # returns promptly on a dead connection
        with SyncClient(config=CFG) as sc:
            ws = sc.websocket(url)
            ws.send_text("go")
            assert list(ws) == []
            ws.close()


def test_client_abort(serve):
    with serve(server_close_app()) as srv, SyncClient(config=CFG) as c:
        ws = c.websocket(srv.url().replace("http", "ws") + "/close")
        ws.abort()
        assert ws.receive().type in (WSMsgType.ERROR, WSMsgType.CLOSE)  # the local abort ends the session
        assert ws.closed


def test_large_compressed_echo_roundtrip(serve):
    app = Application()

    @app.websocket("/echo")
    def echo(request: SyncRequest) -> None:
        with request.websocket() as ws:
            for msg in ws:
                ws.send_bytes(msg.data if isinstance(msg.data, bytes) else msg.data.encode())

    payload = base64.b64encode(os.urandom(64 * 1024))
    with serve(app) as srv, SyncClient(config=CFG) as c:
        with c.websocket(srv.url().replace("http", "ws") + "/echo") as ws:
            assert "permessage-deflate" in ws.extensions
            ws.send_bytes(payload)
            assert ws.receive_bytes() == payload


# ------------------------------------------------------------------ RFC 8441 extended CONNECT (h2c, raw frames)
def _h2_frame(ftype: int, flags: int, stream: int, payload: bytes = b"") -> bytes:
    return struct.pack(">I", len(payload))[1:] + bytes([ftype, flags]) + struct.pack(">I", stream) + payload


def _hpack_literal(name: str, value: str) -> bytes:
    """Literal header field without indexing, new name, no Huffman (RFC 7541 6.2.2)."""
    n, v = name.encode(), value.encode()
    assert len(n) < 127 and len(v) < 127
    return b"\x00" + bytes([len(n)]) + n + bytes([len(v)]) + v


def _h2_open(protocol: str, path: str = "/h2ws", origin: str | None = None) -> bytes:
    """The client's first bytes: preface, SETTINGS and an extended CONNECT on stream 1."""
    block = b"".join(
        _hpack_literal(k, v)
        for k, v in (
            (":method", "CONNECT"),
            (":protocol", protocol),
            (":scheme", "http"),
            (":path", path),
            (":authority", "x"),
            ("sec-websocket-version", "13"),
            *([("origin", origin)] if origin else []),
        )
    )
    preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    return preface + _h2_frame(4, 0, 0) + _h2_frame(1, 0x4, 1, block)  # SETTINGS, HEADERS(END_HEADERS)


def _h2_frames(s: socket.socket) -> Iterator[tuple[int, int, bytes]]:
    """(type, stream, payload) of each frame the server sends."""
    buf = b""
    while chunk := s.recv(1 << 20):
        buf += chunk
        while len(buf) >= 9 and len(buf) >= (end := 9 + int.from_bytes(buf[:3], "big")):
            yield buf[3], int.from_bytes(buf[5:9], "big") & 0x7FFFFFFF, buf[9:end]
            buf = buf[end:]


def _h2_connect(port: int, protocol: str, origin: str = "") -> tuple[bytes, bytes]:
    """Send an extended CONNECT on stream 1; return (response header block, first DATA payload)."""
    headers = data = None
    with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
        s.sendall(_h2_open(protocol, origin=origin))
        buf = b""
        while data is None:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
            while len(buf) >= 9 and len(buf) >= 9 + int.from_bytes(buf[:3], "big"):
                length = int.from_bytes(buf[:3], "big")
                ftype, stream, payload = buf[3], int.from_bytes(buf[5:9], "big") & 0x7FFFFFFF, buf[9 : 9 + length]
                buf = buf[9 + length :]
                if stream == 1 and ftype == 1:
                    headers = payload
                elif stream == 1 and ftype == 0 and data is None:
                    data = payload
    assert headers is not None and data is not None
    return headers, data


def test_extended_connect_websocket_over_h2c(serve):
    app = Application()
    seen: list[tuple] = []

    @app.websocket("/h2ws")
    async def h2ws(request: AsyncRequest) -> None:
        seen.append((request.method, request.http_version, request.is_websocket))
        ws = await request.websocket(headers={"x-extra": "1"})
        await ws.send_text("hi")
        await ws.close()

    with serve(app) as srv:
        port = srv.server.addresses[0].port
        headers, data = _h2_connect(port, "websocket")
        assert headers[0] == 0x88  # HPACK static index 8 -> ":status: 200" (no 101, no accept key)
        assert data == b"\x81\x02hi"  # unmasked server text frame inside the DATA frame
        headers, data = _h2_connect(port, "chat")
        assert headers[0] == 0x8C  # HPACK static index 12 -> ":status: 400"
        assert data == b"not a WebSocket CONNECT request"
    assert seen == [("CONNECT", "HTTP/2", True), ("CONNECT", "HTTP/2", False)]


def test_the_cross_site_check_leaves_a_handshake_over_h2c_to_the_websocket(serve):
    """It is a CONNECT there, but a GET over HTTP/1.1: both have only the check of their Origin."""
    app = Application(cross_site=CrossSiteConfig())

    @app.websocket("/h2ws")
    async def h2ws(request: AsyncRequest) -> None:
        await (await request.websocket()).send_text("hi")

    with serve(app) as srv:
        headers, data = _h2_connect(srv.server.addresses[0].port, "websocket", "https://evil.example")
    assert (headers[0], data) == (0x88, b"\x81\x02hi")


@pytest.mark.parametrize(("allowed", "answer"), [("x", b"\x81\x02hi"), ("app.example", b"host not allowed\n")])
def test_allowed_hosts_are_checked_for_a_handshake_over_h2c(serve, allowed: str, answer: bytes):
    app = Application(config=ServerConfig(allowed_hosts=[allowed]))

    @app.websocket("/h2ws")
    async def h2ws(request: AsyncRequest) -> None:
        await (await request.websocket()).send_text("hi")

    with serve(app) as srv:  # the :authority is "x"
        assert _h2_connect(srv.server.addresses[0].port, "websocket")[1] == answer


def test_stalled_websocket_over_h2c_has_the_servers_write_timeout(serve):
    """WebSocketConfig.write_timeout doesn't turn off ServerTimeouts.write, which guards the HTTP/2 stream."""
    app = Application()
    ended = threading.Event()

    @app.websocket("/h2ws")
    async def h2ws(request: AsyncRequest) -> None:
        config = WebSocketConfig(write_timeout=None, ping_interval=None, compression=False)
        ws = await request.websocket(config=config)
        with pytest.raises(ConnectionClosedError):
            await ws.send_bytes(bytes(1024 * 1024))
        ended.set()

    with serve(app, timeouts=ServerTimeouts(write=0.5)) as srv:
        with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5) as s:
            s.sendall(_h2_open("websocket"))  # and no WINDOW_UPDATE: 64 KiB fit
            assert ended.wait(8)


def _deadline_app(sync: bool, size: int, failed: Callable[[Any, list[Any], float], None]) -> Application:
    """/h2ws sends two messages at once, with a short WebSocket write timeout; /ping answers."""
    app = Application()
    config = WebSocketConfig(write_timeout=0.5, ping_interval=None, compression=False)
    data = bytes(size)

    async def ws_async(request: AsyncRequest) -> None:
        ws = await request.websocket(config=config)
        start = time.monotonic()
        errors = await asyncio.gather(ws.send_bytes(data), ws.send_bytes(b"queued"), return_exceptions=True)
        failed(ws, errors, time.monotonic() - start)

    def ws_sync(request: SyncRequest) -> None:
        ws = request.websocket(config=config)
        start = time.monotonic()
        with ThreadPoolExecutor(2) as pool:
            sends = [pool.submit(ws.send_bytes, data)]
            time.sleep(0.1)  # the big message goes first
            sends.append(pool.submit(ws.send_bytes, b"queued"))
            errors = [f.exception() for f in sends]
        failed(ws, errors, time.monotonic() - start)

    app.websocket("/h2ws")(ws_sync if sync else ws_async)
    app.get("/ping")(lambda request: Response(text="pong"))
    return app


@pytest.mark.timeout(30)
@pytest.mark.parametrize("stalled", ["stream", "connection"])
@pytest.mark.parametrize("sync", [False, True], ids=["async", "sync"])
def test_websocket_write_timeout_over_h2c_ends_only_its_stream(serve, sync, stalled):
    """The WebSocket's own deadline, far below the server's: the sends fail when it is over,
    whether or not the reset gets out, and the connection's other streams go on."""
    ended = threading.Event()
    seen: list[Any] = []

    def failed(ws: Any, errors: list[Any], after: float) -> None:
        seen.extend([[type(e) for e in errors], ws.close_code, ws.close_reason, after < 3])
        ended.set()

    # A stream stalls at its 64 KiB window, a connection whose client reads nothing in the socket's buffers.
    app = _deadline_app(sync, 1024 * 1024 if stalled == "stream" else 32 * 1024 * 1024, failed)
    window = (1 << 30).to_bytes(4, "big")
    get = b"".join(
        _hpack_literal(k, v)
        for k, v in ((":method", "GET"), (":scheme", "http"), (":path", "/ping"), (":authority", "x"))
    )
    with serve(app, timeouts=ServerTimeouts(write=60)) as srv:
        with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5) as s:
            s.sendall(_h2_open("websocket") + _h2_frame(8, 0, 0, window))
            if stalled == "connection":
                s.sendall(_h2_frame(8, 0, 1, window))
            assert ended.wait(5), "a send still waits after the WebSocket's write timeout"
            assert seen == [[ConnectionClosedError] * 2, 1006, "write timeout", True]
            s.sendall(_h2_frame(1, 0x5, 3, get))  # HEADERS(END_HEADERS, END_STREAM)
            reset, answer = False, b""
            for ftype, stream, payload in _h2_frames(s):
                assert ftype != 7, "GOAWAY"
                reset |= (ftype, stream) == (3, 1)
                if (ftype, stream) == (0, 3):
                    answer += payload
                if reset and answer:
                    break
            assert (reset, answer) == (True, b"pong")


# ------------------------------------------------ concurrent receive() (the only native ERROR message)
class SilentPeer:
    """A raw WebSocket 'server' that completes the handshake and then never sends anything."""

    def __init__(self) -> None:
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        conn, _ = self.sock.accept()
        with conn:
            buf = b""
            while b"\r\n\r\n" not in buf:
                buf += conn.recv(4096)
            key = next(
                line.split(b":", 1)[1].strip()
                for line in buf.split(b"\r\n")
                if line.lower().startswith(b"sec-websocket-key")
            )
            accept = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
            conn.sendall(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n"
            )
            try:
                while conn.recv(4096):
                    pass
            except OSError:
                pass

    def close(self) -> None:
        self.sock.close()
        self.thread.join(2)


async def test_concurrent_receive_is_an_error_and_close_wakes_the_receiver():
    peer = SilentPeer()
    cfg = ClientConfig(trust_env=False, websocket=WebSocketConfig(compression=False, close_timeout=0.2))
    try:
        async with AsyncClient(config=cfg) as c:
            ws = await c.websocket(f"ws://127.0.0.1:{peer.port}/")
            loop = asyncio.get_running_loop()
            # eager_start runs each call up to its native receive() before the next one starts.
            first = asyncio.Task(ws.receive_text(), loop=loop, eager_start=True)
            second = asyncio.Task(ws.receive_text(), loop=loop, eager_start=True)
            with pytest.raises(WebSocketError, match="concurrent receive"):
                await second
            # close(): the pending receive answers CLOSING; the drain waits for the
            # silent peer's close frame only up to close_timeout.
            await asyncio.wait_for(ws.close(1000), 5)
            with pytest.raises(WebSocketClosed) as info:
                await first
            assert info.value.code == 1000
            # The silent peer never sent a close frame: 1006 (RFC 6455 7.1.5).
            assert ws.closed and (ws.close_code, ws.close_reason) == (1006, "close handshake timeout")
            assert isinstance(ws.exception(), WebSocketError)
    finally:
        peer.close()


# ------------------------------------------------------------------ headers of the acceptance
@pytest.mark.parametrize("form", ["async", "def", "threaded"])
def test_the_acceptance_can_repeat_a_header(serve, form):
    """Pairs and ``Headers`` keep every value, as in a response: two cookies need it."""
    app = Application()
    given = {"/pairs": [("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")], "/mapping": {"Set-Cookie": "a=1"}, "/none": None}

    async def handler(request: AsyncRequest) -> Any:
        return await request.websocket(headers=given[request.path])

    def sync_handler(request: SyncRequest) -> Any:
        return request.websocket(headers=given[request.path])

    for path in given:
        app.get(path)(handler if form == "async" else sync_handler)
    mode = ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO
    with serve(app, mode=mode) as srv:
        for path, count in (("/pairs", 2), ("/mapping", 1), ("/none", 0)):
            with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5) as s:
                s.sendall(
                    f"GET {path} HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n".encode()
                    + b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
                )
                head = s.recv(65536).partition(b"\r\n\r\n")[0]
            assert head.startswith(b"HTTP/1.1 101 ")
            assert head.count(b"Set-Cookie: ") == count
