"""A complete response sent on an exchange whose response already started aborts the exchange.

Regression: a streaming response was prepared (headers and part of the body
sent), then a middleware or error handler returned a complete ``Response``
(a 504 from a ``wait_for`` timeout middleware, a 500 page, ...). The send was
ignored without a word: the access log recorded the replacement's status while
the client waited forever on the unterminated 200. Now the exchange is aborted
(HTTP/1.1: connection closed; HTTP/2 and HTTP/3: stream reset) and the access
log says ``aborted``.
"""

from __future__ import annotations

import asyncio
import logging
import socket
import time
from collections.abc import Awaitable, Callable
from pathlib import Path

import h2.errors
import pytest
from test_request_abort import H2Conn, access_lines, http1_ok, wait_for
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion
from wirehawk.exceptions import WirehawkError
from wirehawk.web import (
    AccessLogConfig,
    Application,
    AsyncRequest,
    AsyncStreamResponse,
    EventSourceResponse,
    ExecutionMode,
    FileResponse,
    Request,
    Response,
    StreamResponse,
    SyncRequest,
    SyncStreamResponse,
    format_access_log,
)

PARTIAL = b"x" * 10
DECLARED = 1000
#: Replacement responses a middleware / handler may return once the stream started.
KINDS = ("response", "file", "file-large", "sse", "stream")


def replacement(kind: str, path: Path) -> StreamResponse:
    if kind == "response":
        return Response(status=504, text="gateway timeout")
    if kind == "file":
        return FileResponse(path / "small.txt", status=503)
    if kind == "file-large":
        return FileResponse(path / "large.bin", status=503)
    if kind == "sse":
        return EventSourceResponse(["late"], status=503)
    return StreamResponse(status=503, content=[b"late"])


def files(path: Path) -> Path:
    (path / "small.txt").write_bytes(b"small")
    (path / "large.bin").write_bytes(b"L" * (FileResponse.INLINE_LIMIT + 1))
    return path


async def _astream(request: AsyncRequest) -> AsyncStreamResponse:
    resp = AsyncStreamResponse(headers={"Content-Length": str(DECLARED)})
    await resp.prepare(request)
    await resp.write(PARTIAL)
    return resp


def _sstream(request: SyncRequest) -> SyncStreamResponse:
    resp = SyncStreamResponse(headers={"Content-Length": str(DECLARED)})
    resp.prepare(request)
    resp.write(PARTIAL)
    return resp


def async_app(path: Path) -> Application:
    """Async mode: async middlewares around async and sync handlers."""

    async def mw(request: AsyncRequest, handler: Callable[[AsyncRequest], Awaitable[object]]) -> object:
        kind = request.query.get("kind", "response")
        if request.path.startswith("/timeout"):
            try:  # a common timeout middleware
                return await asyncio.wait_for(handler(request), 0.2)
            except TimeoutError:
                return replacement(kind, path)
        if request.path.startswith("/error"):
            try:  # an error page middleware
                return await handler(request)
            except RuntimeError:
                return replacement(kind, path)
        if request.path.startswith("/replace"):
            await handler(request)
            return replacement(kind, path)
        return await handler(request)

    app = Application(middlewares=[mw])

    @app.get("/timeout")
    async def timeout(request: AsyncRequest) -> StreamResponse:
        resp = await _astream(request)
        await asyncio.sleep(30)
        return resp

    @app.get("/timeout-sync")
    def timeout_sync(request: SyncRequest) -> StreamResponse:
        resp = _sstream(request)
        time.sleep(0.6)  # a worker thread cannot be cancelled: the middleware's timeout fires first
        return resp

    @app.get("/error")
    async def error(request: AsyncRequest) -> StreamResponse:
        await _astream(request)
        raise RuntimeError("mid-stream failure")

    @app.get("/error-sync")
    def error_sync(request: SyncRequest) -> StreamResponse:
        _sstream(request)
        raise RuntimeError("mid-stream failure")

    @app.get("/replace")
    async def replace(request: AsyncRequest) -> StreamResponse:
        return await _astream(request)

    @app.get("/replace-sync")
    def replace_sync(request: SyncRequest) -> StreamResponse:
        return _sstream(request)

    @app.get("/direct")
    async def direct(request: AsyncRequest) -> StreamResponse:
        await _astream(request)
        return replacement(request.query.get("kind", "response"), path)

    @app.get("/direct-sync")
    def direct_sync(request: SyncRequest) -> StreamResponse:
        _sstream(request)
        return replacement(request.query.get("kind", "response"), path)

    @app.get("/ok")
    async def ok(request: AsyncRequest) -> Response:
        return Response(text="ok")

    return app


def threaded_app(path: Path) -> Application:
    """Threaded mode: blocking middlewares around sync handlers."""

    def mw(request: SyncRequest, handler: Callable[[SyncRequest], object]) -> object:
        kind = request.query.get("kind", "response")
        if request.path.startswith("/error"):
            try:
                return handler(request)
            except RuntimeError:
                return replacement(kind, path)
        if request.path.startswith("/replace"):
            handler(request)
            return replacement(kind, path)
        return handler(request)

    app = Application(middlewares=[mw])

    @app.get("/error-sync")
    def error_sync(request: SyncRequest) -> StreamResponse:
        _sstream(request)
        raise RuntimeError("mid-stream failure")

    @app.get("/replace-sync")
    def replace_sync(request: SyncRequest) -> StreamResponse:
        return _sstream(request)

    @app.get("/direct-sync")
    def direct_sync(request: SyncRequest) -> StreamResponse:
        _sstream(request)
        return replacement(request.query.get("kind", "response"), path)

    @app.get("/ok")
    def ok(request: SyncRequest) -> Response:
        return Response(text="ok")

    return app


ASYNC_PATHS = [
    "/timeout",
    "/timeout-sync",
    "/error",
    "/error-sync",
    "/replace",
    "/replace-sync",
    "/direct",
    "/direct-sync",
]
THREADED_PATHS = ["/error-sync", "/replace-sync", "/direct-sync"]


def http1_get(port: int, target: str) -> tuple[str, bytes]:
    """GET on a keep-alive connection; how it ended ("closed", "reset" or "hang") and what arrived."""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(f"GET {target} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        out = b""
        try:
            while d := s.recv(65536):
                out += d
        except ConnectionResetError:
            return "reset", out
        except TimeoutError:
            return "hang", out
        return "closed", out


# ------------------------------------------------------------------ HTTP/1.1
@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_http1_complete_response_after_start_closes_the_connection(serve, caplog, tmp_path, mode, kind):
    seen: list[tuple[str, StreamResponse | None, bool]] = []

    def formatter(request: Request, response: StreamResponse | None, duration: float) -> str:
        if request.path != "/ok":
            seen.append((request.path, response, request.aborted))
        return format_access_log(request, response, duration)

    path = files(tmp_path)
    app = async_app(path) if mode is ExecutionMode.AUTO else threaded_app(path)
    paths = ASYNC_PATHS if mode is ExecutionMode.AUTO else THREADED_PATHS
    cfg = AccessLogConfig(enabled=True, formatter=formatter)
    with caplog.at_level(logging.INFO), serve(app, mode=mode, access_log=cfg) as srv:
        port = srv.server.addresses[0].port
        for p in paths:
            end, out = http1_get(port, f"{p}?kind={kind}")
            assert end in ("closed", "reset"), (p, end, out)
            head, _, body = out.partition(b"\r\n\r\n")
            assert head.startswith(b"HTTP/1.1 200 "), (p, out)
            assert f"content-length: {DECLARED}".encode() in head.lower(), p
            assert body == PARTIAL, (p, body)  # nothing of the replacement
        assert http1_ok(port, "/ok").endswith(b"\r\n\r\nok")
        wait_for(lambda: len(access_lines(caplog)) >= len(paths) + 1)
    assert sorted(seen) == [(p, None, True) for p in sorted(paths)]
    lines = access_lines(caplog)
    for p in paths:
        assert any(f'"GET {p} HTTP/1.1" aborted ' in line for line in lines), (p, lines)
    assert not any(" 503 " in line or " 504 " in line for line in lines), lines
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING] == []


def test_default_access_log_line_says_aborted(serve, caplog, tmp_path):
    app = async_app(files(tmp_path))
    with caplog.at_level(logging.INFO), serve(app, access_log=AccessLogConfig(enabled=True)) as srv:
        end, _ = http1_get(srv.server.addresses[0].port, "/timeout")
        assert end in ("closed", "reset")
        wait_for(lambda: len(access_lines(caplog)) >= 1)
    lines = access_lines(caplog)
    assert len(lines) == 1 and '"GET /timeout HTTP/1.1" aborted ' in lines[0], lines


# ------------------------------------------------------------------ HTTP/2
@pytest.mark.parametrize("kind", KINDS)
def test_http2_complete_response_after_start_resets_the_stream(serve, caplog, tmp_path, kind):
    with (
        caplog.at_level(logging.INFO),
        serve(async_app(files(tmp_path)), access_log=AccessLogConfig(enabled=True)) as srv,
    ):
        c = H2Conn(srv.server.addresses[0].port)
        try:
            for p in ASYNC_PATHS:
                sid = c.get(f"{p}?kind={kind}")
                c.until(lambda sid=sid: c.reset(sid) is not None or c.ended(sid))  # 5 s socket timeout
                reset = c.reset(sid)
                assert reset is not None and reset.error_code == h2.errors.ErrorCodes.INTERNAL_ERROR, p
                data = b"".join(e.data for e in c.stream_events(sid) if isinstance(e, h2.events.DataReceived))
                assert data == PARTIAL, (p, data)
            sid = c.get("/ok")  # the connection is still usable
            c.until(lambda: c.ended(sid))
            assert c.goaway() is None and not c.closed
        finally:
            c.close()
        wait_for(lambda: len(access_lines(caplog)) >= len(ASYNC_PATHS) + 1)
    lines = access_lines(caplog)
    for p in ASYNC_PATHS:
        assert any(f'"GET {p} HTTP/2" aborted ' in line for line in lines), (p, lines)
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING] == []


# ------------------------------------------------------------------ HTTP/3
async def test_http3_complete_response_after_start_resets_the_stream(serve, pki, tmp_path):
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=True, http_version=HTTPVersion.HTTP_3)
    with serve(async_app(files(tmp_path)), tls=pki.server_tls(), http3=True) as srv:
        base = srv.url(host="localhost")
        async with AsyncClient(config=cfg) as c:
            for p in ASYNC_PATHS:
                async with c.stream("GET", base + p) as r:
                    assert r.status_code == 200 and r.http_version == "HTTP/3"
                    with pytest.raises(WirehawkError):
                        await asyncio.wait_for(r.read(), 10)  # a hang fails as TimeoutError
            r = await c.get(base + "/ok")
            assert r.text == "ok" and r.http_version == "HTTP/3"
