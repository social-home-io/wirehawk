"""A body read that times out: the handler can still answer, and an uncaught ReadTimeout is a quiet 408."""

from __future__ import annotations

import asyncio
import logging
import socket
import time
from typing import Any

import pytest
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion
from wirehawk.exceptions import ReadTimeout
from wirehawk.web import (
    AccessLogConfig,
    Application,
    AsyncMiddleware,
    AsyncRequest,
    AsyncStreamResponse,
    ExecutionMode,
    Response,
    ServerLimits,
    ServerTimeouts,
    StreamResponse,
    SyncMiddleware,
    SyncRequest,
    SyncStreamResponse,
    json_response,
)

FORMS = pytest.mark.parametrize(
    ("sync", "mode"),
    [(False, ExecutionMode.AUTO), (True, ExecutionMode.AUTO), (True, ExecutionMode.THREADED)],
    ids=["async", "sync", "threaded"],
)
VERSIONS = pytest.mark.parametrize(
    "version", [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2, HTTPVersion.HTTP_3], ids=["h1", "h2", "h3"]
)
MIDDLEWARE = pytest.mark.parametrize("middleware", [False, True], ids=["direct", "middleware"])
CONFIG: dict[str, Any] = {
    "limits": ServerLimits(inline_body_limit=0),
    "timeouts": ServerTimeouts(body_read=0.3),
    "access_log": AccessLogConfig(enabled=True),
}


class PassAsync(AsyncMiddleware):
    async def __call__(self, request, handler):
        return await handler(request)


class PassSync(SyncMiddleware):
    def __call__(self, request, handler):
        return handler(request)


def make_app(sync: bool, mode: ExecutionMode, *, middleware: bool = False) -> tuple[Application, list[int]]:
    """The application and the statuses its on_response_prepare hook saw."""
    threaded = mode is ExecutionMode.THREADED
    app = Application(middlewares=[PassSync() if threaded else PassAsync()] if middleware else [])
    hooks: list[int] = []
    app.on_response_prepare.append(lambda request, response: hooks.append(response.status))

    if sync:

        @app.post("/caught")
        def s_caught(request: SyncRequest) -> Response:
            try:
                request.read()
            except ReadTimeout:
                with pytest.raises(ReadTimeout):  # it stays failed
                    request.read()
                return json_response({"error": "timeout"}, status=408)
            return Response(text="read")

        @app.post("/uncaught")
        def s_uncaught(request: SyncRequest) -> Response:
            return Response(body=request.read())

        @app.post("/form")
        def s_form(request: SyncRequest) -> Response:
            return Response(text=str(request.post()))

        @app.post("/aborted")
        def s_aborted(request: SyncRequest) -> Response:
            try:
                return Response(body=request.read())
            except ReadTimeout:
                request.abort()
                raise

        @app.post("/started")
        def s_started(request: SyncRequest) -> StreamResponse:
            resp = SyncStreamResponse()
            resp.prepare(request)
            try:
                request.read()
            except ReadTimeout:
                if "raise" in request.query:
                    raise
                resp.write(b"timeout")
            resp.write_eof()
            return resp

        @app.post("/outgoing")
        def s_outgoing(request: SyncRequest) -> Response:
            try:
                request.read()
            except ReadTimeout:
                raise ReadTimeout("another connection") from None
            return Response()

    else:

        @app.post("/caught")
        async def a_caught(request: AsyncRequest) -> Response:
            try:
                await request.read()
            except ReadTimeout:
                with pytest.raises(ReadTimeout):
                    await request.read()
                return json_response({"error": "timeout"}, status=408)
            return Response(text="read")

        @app.post("/uncaught")
        async def a_uncaught(request: AsyncRequest) -> Response:
            return Response(body=await request.read())

        @app.post("/form")
        async def a_form(request: AsyncRequest) -> Response:
            return Response(text=str(await request.post()))

        @app.post("/aborted")
        async def a_aborted(request: AsyncRequest) -> Response:
            try:
                return Response(body=await request.read())
            except ReadTimeout:
                request.abort()
                raise

        @app.post("/started")
        async def a_started(request: AsyncRequest) -> StreamResponse:
            resp = AsyncStreamResponse()
            await resp.prepare(request)
            try:
                await request.read()
            except ReadTimeout:
                if "raise" in request.query:
                    raise
                await resp.write(b"timeout")
            await resp.write_eof()
            return resp

        @app.post("/outgoing")
        async def a_outgoing(request: AsyncRequest) -> Response:
            try:
                await request.read()
            except ReadTimeout:
                raise ReadTimeout("another connection") from None
            return Response()

        @app.post("/group")
        async def a_group(request: AsyncRequest) -> Response:
            async with asyncio.TaskGroup() as tasks:
                tasks.create_task(request.read())
            return Response()

        @app.post("/mixed")
        async def a_mixed(request: AsyncRequest) -> Response:
            try:
                await request.read()
            except ReadTimeout as exc:
                raise ExceptionGroup("two", [exc, ValueError("a bug")]) from None
            return Response()

    return app, hooks


def stalled_post(srv: Any, path: str, body: bytes = b"abc", head: str = "", late: bytes = b"") -> bytes:
    """Send a part of the declared 10 bytes, then ``late`` once an answer arrives; all the server sends until EOF."""
    a = srv.server.addresses[0]
    out = b""
    with socket.create_connection((a.host, a.port), timeout=5) as s:
        s.sendall(f"POST {path} HTTP/1.1\r\nHost: x\r\n{head}Content-Length: 10\r\n\r\n".encode() + body)
        while chunk := s.recv(65536):
            out += chunk
            if late:
                s.sendall(late)
                late = b""
    return out


def access_line(caplog: pytest.LogCaptureFixture) -> str:
    deadline = time.monotonic() + 8
    while not (lines := [r.getMessage() for r in list(caplog.records) if r.name == "wirehawk.access"]):
        assert time.monotonic() < deadline
        time.sleep(0.01)
    (line,) = lines
    return line


def errors(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [r for r in caplog.records if r.levelno >= logging.WARNING]


@FORMS
@MIDDLEWARE
@pytest.mark.parametrize("path", ["/caught", "/uncaught", "/form"])
def test_http1_answer(serve, caplog, sync, mode, middleware, path) -> None:
    """The 408 arrives, the connection closes, and the late body and what follows it are never a request."""
    app, hooks = make_app(sync, mode, middleware=middleware)
    head = "Content-Type: application/x-www-form-urlencoded\r\n"
    late = b"defghijPOST /caught HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n"
    with caplog.at_level(logging.INFO), serve(app, mode=mode, **CONFIG) as srv:
        out = stalled_post(srv, path, head=head, late=late)
        line = access_line(caplog)
    assert out.startswith(b"HTTP/1.1 408 Request Timeout\r\n") and out.count(b"HTTP/1.1 ") == 1, out
    assert b"connection: close" in out.lower()
    assert out.endswith(b'{"error":"timeout"}' if path == "/caught" else b"408: Request Timeout"), out
    assert hooks == [408]
    assert " 408 " in line
    assert errors(caplog) == []


@FORMS
@VERSIONS
@pytest.mark.parametrize("path", ["/caught", "/uncaught"])
async def test_every_version(serve, pki, caplog, version, sync, mode, path) -> None:
    app, hooks = make_app(sync, mode)
    h3 = version is HTTPVersion.HTTP_3
    tls = {"tls": pki.server_tls(), "http3": True} if h3 else {}
    client = ClientConfig(trust_env=False, http_version=version, tls=pki.client_tls(), http3=h3)
    done = asyncio.Event()

    async def body() -> Any:
        yield b"abc"
        await done.wait()

    with caplog.at_level(logging.INFO), serve(app, mode=mode, **CONFIG, **tls) as srv:
        async with AsyncClient(config=client, base_url=srv.url(host="localhost") if h3 else srv.url()) as c:
            r = await c.post(path, content=body(), timeout=5)
            done.set()
            assert r.status_code == 408
            assert (await c.post("/caught", content=b"x", timeout=5)).text == "read"
    assert hooks == [408, 200]
    assert errors(caplog) == []


@FORMS
@pytest.mark.parametrize("fails", [False, True], ids=["finishes", "raises"])
def test_http1_response_already_started(serve, caplog, sync, mode, fails) -> None:
    """The handler can finish its response; if it lets the timeout pass, the response is cut off without a traceback."""
    app, hooks = make_app(sync, mode)
    with caplog.at_level(logging.INFO), serve(app, mode=mode, **CONFIG) as srv:
        out = stalled_post(srv, "/started?raise" if fails else "/started")
        line = access_line(caplog)
    assert out.startswith(b"HTTP/1.1 200 ")
    assert out.endswith(b"\r\n7\r\ntimeout\r\n0\r\n\r\n") is not fails
    assert (" aborted " in line) is fails
    assert hooks == [200]
    assert errors(caplog) == []


@FORMS
def test_aborted_by_the_handler(serve, caplog, sync, mode) -> None:
    app, _ = make_app(sync, mode)
    with caplog.at_level(logging.INFO), serve(app, mode=mode, **CONFIG) as srv:
        assert stalled_post(srv, "/aborted") == b""
        assert " aborted " in access_line(caplog)
    assert errors(caplog) == []


@FORMS
@MIDDLEWARE
def test_another_read_timeout_stays_an_error(serve, caplog, sync, mode, middleware) -> None:
    app, _ = make_app(sync, mode, middleware=middleware)
    with caplog.at_level(logging.INFO), serve(app, mode=mode, **CONFIG) as srv:
        assert stalled_post(srv, "/outgoing").startswith(b"HTTP/1.1 500 ")
    (record,) = errors(caplog)
    assert record.getMessage() == "Error handling POST /outgoing" and record.exc_info


@pytest.mark.parametrize(("path", "status"), [("/group", 408), ("/mixed", 500)])
def test_exception_groups(serve, caplog, path, status) -> None:
    app, _ = make_app(False, ExecutionMode.AUTO)
    with caplog.at_level(logging.INFO), serve(app, **CONFIG) as srv:
        assert stalled_post(srv, path).startswith(f"HTTP/1.1 {status} ".encode())
    assert len(errors(caplog)) == (status == 500)
