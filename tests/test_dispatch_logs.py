"""What the server logs when a handler fails or its client goes away."""

from __future__ import annotations

import asyncio
import logging
import socket
import time

import h2.config
import h2.connection
import pytest
from wirehawk import ConnectionClosedError
from wirehawk.client import ClientConfig, SyncClient
from wirehawk.web import (
    AccessLogConfig,
    Application,
    AsyncMiddleware,
    AsyncRequest,
    AsyncStreamResponse,
    ExecutionMode,
    Response,
    StreamResponse,
    SyncMiddleware,
    SyncRequest,
    SyncStreamResponse,
)

CFG = ClientConfig(trust_env=False)
SIDES = [("a", ExecutionMode.AUTO), ("s", ExecutionMode.AUTO), ("s", ExecutionMode.THREADED)]
SIDE_IDS = ["async", "sync", "threaded"]
BODY = 10_000_000  # more than the server takes before it calls the handler


class PassAsync(AsyncMiddleware):
    async def __call__(self, request, handler):
        return await handler(request)


class PassSync(SyncMiddleware):
    def __call__(self, request, handler):
        return handler(request)


def make_app(mode: ExecutionMode, *, middleware: bool = False) -> Application:
    threaded = mode is ExecutionMode.THREADED
    app = Application(middlewares=[PassSync() if threaded else PassAsync()] if middleware else [])

    @app.post("/s/read/{token}")
    def s_read(request: SyncRequest) -> Response:
        return Response(body=request.read())

    @app.post("/s/write/{token}")
    def s_write(request: SyncRequest) -> StreamResponse:
        resp = SyncStreamResponse()
        resp.prepare(request)
        while True:
            resp.write(b"x" * 65536)

    @app.post("/s/outbound/{token}")
    def s_outbound(request: SyncRequest) -> Response:
        raise ConnectionClosedError("another connection")

    @app.post("/s/late/{token}")
    def s_late(request: SyncRequest) -> StreamResponse:
        resp = SyncStreamResponse()
        resp.prepare(request)
        resp.write_eof()
        request.read()
        return resp

    if threaded:
        return app

    @app.post("/a/read/{token}")
    async def a_read(request: AsyncRequest) -> Response:
        return Response(body=await request.read())

    @app.post("/a/write/{token}")
    async def a_write(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        while True:
            await resp.write(b"x" * 65536)

    @app.post("/a/outbound/{token}")
    async def a_outbound(request: AsyncRequest) -> Response:
        raise ConnectionClosedError("another connection")

    @app.post("/a/late/{token}")
    async def a_late(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        await resp.write_eof()
        await request.read()
        return resp

    @app.post("/a/group/{token}")
    async def a_group(request: AsyncRequest) -> Response:
        async with asyncio.TaskGroup() as tasks:
            tasks.create_task(request.read())
        return Response()

    @app.post("/a/mixed/{token}")
    async def a_mixed(request: AsyncRequest) -> Response:
        try:
            await request.read()
        except ConnectionClosedError as exc:
            raise ExceptionGroup("two", [exc, ValueError("a bug")]) from None
        return Response()

    @app.post("/a/timeout/{token}")
    async def a_timeout(request: AsyncRequest) -> Response:
        try:
            await asyncio.wait_for(request.content.readany(), 0.05)
        except TimeoutError:
            return Response(status=408)
        return Response(text="read")

    return app


def wait_for_access_lines(caplog: pytest.LogCaptureFixture, count: int) -> list[str]:
    deadline = time.monotonic() + 8
    while True:
        lines = [r.getMessage() for r in list(caplog.records) if r.name == "wirehawk.access"]
        if len(lines) >= count:
            return lines
        assert time.monotonic() < deadline, lines
        time.sleep(0.01)


def web_records(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [r for r in caplog.records if r.name == "wirehawk.web" and "listening on" not in r.getMessage()]


def upload(srv, path: str, sent: bytes = b"abc") -> socket.socket:
    a = srv.server.addresses[0]
    s = socket.create_connection((a.host, a.port), timeout=5)
    s.sendall(f"POST {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {BODY}\r\n\r\n".encode() + sent)
    return s


@pytest.mark.parametrize("middleware", [False, True], ids=["direct", "middleware"])
@pytest.mark.parametrize("what", ["read", "write"])
@pytest.mark.parametrize(("side", "mode"), SIDES, ids=SIDE_IDS)
def test_client_that_left_is_no_error(serve, caplog, side, mode, what, middleware):
    access = AccessLogConfig(enabled=True)
    with (
        caplog.at_level(logging.DEBUG),
        serve(make_app(mode, middleware=middleware), mode=mode, access_log=access) as srv,
    ):
        with upload(srv, f"/{side}/{what}/secret") as s:
            if what == "write":
                s.recv(100)
        (line,) = wait_for_access_lines(caplog, 1)
    assert " aborted " in line
    (record,) = web_records(caplog)
    assert record.levelno == logging.DEBUG and record.exc_info is None
    assert record.getMessage().startswith(f"Aborted POST /{side}/{what}/{{token}}: ")


@pytest.mark.parametrize(("side", "mode"), SIDES, ids=SIDE_IDS)
def test_http2_stream_resets_are_no_errors(serve, caplog, side, mode):
    count = 20
    with (
        caplog.at_level(logging.INFO),
        serve(make_app(mode), mode=mode, access_log=AccessLogConfig(enabled=True)) as srv,
    ):
        a = srv.server.addresses[0]
        conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
        conn.initiate_connection()
        with socket.create_connection((a.host, a.port), timeout=5) as s:
            headers = [(":method", "POST"), (":path", f"/{side}/read/x"), (":scheme", "http"), (":authority", "x")]
            for i in range(count):
                stream = 1 + 2 * i
                conn.send_headers(stream, [*headers, ("content-length", str(BODY))])
                conn.send_data(stream, b"abc")
                s.sendall(conn.data_to_send())
                time.sleep(0.005)
                conn.reset_stream(stream)
                s.sendall(conn.data_to_send())
            time.sleep(0.1)
            r = SyncClient(config=CFG).post(srv.url() + f"/{side}/read/x", content=b"ok")
            assert r.content == b"ok"
    assert web_records(caplog) == []


@pytest.mark.parametrize("middleware", [False, True], ids=["direct", "middleware"])
@pytest.mark.parametrize(("side", "mode"), SIDES, ids=SIDE_IDS)
def test_other_closed_connections_stay_errors(serve, caplog, side, mode, middleware):
    """The error of another connection, and a body read after the response, are the handler's own."""
    with caplog.at_level(logging.DEBUG), serve(make_app(mode, middleware=middleware), mode=mode) as srv:
        with SyncClient(config=CFG) as c:
            assert c.post(f"{srv.url()}/{side}/outbound/secret").status_code == 500
        with upload(srv, f"/{side}/late/secret") as s:
            while s.recv(4096):
                pass
        deadline = time.monotonic() + 8
        while len(web_records(caplog)) < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
    records = web_records(caplog)
    assert [r.getMessage() for r in records] == [
        f"Error handling POST /{side}/outbound/{{token}}",
        f"Error handling POST /{side}/late/{{token}}",
    ]
    assert all(r.levelno == logging.ERROR and r.exc_info for r in records)


@pytest.mark.parametrize(("what", "errors"), [("group", 0), ("mixed", 1)])
def test_exception_groups(serve, caplog, what, errors):
    with (
        caplog.at_level(logging.DEBUG),
        serve(make_app(ExecutionMode.AUTO), access_log=AccessLogConfig(enabled=True)) as srv,
    ):
        upload(srv, f"/a/{what}/secret").close()
        wait_for_access_lines(caplog, 1)
        records = web_records(caplog)
    assert [r.levelno for r in records].count(logging.ERROR) == errors
    assert len(records) == 1 and f"/a/{what}/{{token}}" in records[0].getMessage()


def test_cancelled_body_read_leaves_no_unretrieved_error(serve, caplog):
    with (
        caplog.at_level(logging.DEBUG),
        serve(make_app(ExecutionMode.AUTO)) as srv,
        upload(srv, "/a/timeout/x", b"") as s,
    ):
        assert s.recv(4096).startswith(b"HTTP/1.1 408")
        while s.recv(4096):
            pass
    assert "never retrieved" not in caplog.text and web_records(caplog) == []


class Fails(AsyncMiddleware):
    async def __call__(self, request, handler):
        raise RuntimeError("middleware")


def test_error_log_names_the_route_not_the_path(serve, caplog, tmp_path):
    app = Application(middlewares=[Fails()])
    app.add_static("/files", tmp_path)

    @app.get("/join/{token}")
    async def join(request: AsyncRequest) -> None:
        return None

    with caplog.at_level(logging.DEBUG, logger="wirehawk.web"), serve(app) as srv, SyncClient(config=CFG) as c:
        for path in ("/join/secret", "/files/secret", "/typo/secret"):
            assert c.get(srv.url() + path).status_code == 500
    assert [r.getMessage() for r in web_records(caplog)] == [
        "Error handling GET /join/{token}",
        "Error handling GET /files/{tail}",
        "Error handling GET (no route)",
    ]
    assert "secret" not in caplog.text


def test_missing_response_error_names_the_route(serve, caplog):
    app = Application()

    @app.get("/join/{token}")
    async def join(request: AsyncRequest) -> None:
        return None

    with caplog.at_level(logging.DEBUG, logger="wirehawk.web"), serve(app) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/join/secret").status_code == 500
    assert "handler for GET /join/{token} returned None" in caplog.text
    assert "secret" not in caplog.text
