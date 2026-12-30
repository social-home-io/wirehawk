"""With ``ClientDisconnect.CANCEL``, a ``def`` handler whose client left while it waited for a thread doesn't start."""

from __future__ import annotations

import asyncio
import logging
import socket
import threading
import time
from collections.abc import Callable, Iterator
from typing import Any

import h2.config
import h2.connection
import pytest
from wirehawk.web import (
    AccessLogConfig,
    Application,
    AsyncRequest,
    AuthConfig,
    BodyDelivery,
    ClientDisconnect,
    ExecutionMode,
    Request,
    RequestKey,
    Response,
    ServerConfig,
    ServerState,
    ServerTimeouts,
    SyncRequest,
)

USER = RequestKey("user", str)
CANCEL = ClientDisconnect.CANCEL
CONTINUE = ClientDisconnect.CONTINUE
MODES = pytest.mark.parametrize("mode", list(ExecutionMode), ids=["auto", "threaded"])


class Work:
    """``/block`` keeps the only thread until ``go``; ``/work/{name}`` waits behind it."""

    def __init__(self, what: ClientDisconnect, mode: ExecutionMode, wrapped: bool, grace: float = 0.2) -> None:
        self.go = threading.Event()
        self.blocked = threading.Event()
        self.ran: list[str] = []
        self.seen: list[str] = []  # by the middleware
        middlewares: list[Any] = []
        if wrapped:
            middlewares = [self._async_middleware if mode is ExecutionMode.AUTO else self._sync_middleware]
        self.app = app = Application(
            config=ServerConfig(
                client_disconnect=what,
                access_log=AccessLogConfig(enabled=True),
                timeouts=ServerTimeouts(shutdown_grace=grace),
            ),
            middlewares=middlewares,
        )

        login = AuthConfig(principal=USER, verify=self._verify, challenges=["Basic"])

        @app.get("/block")
        @app.get("/block-login", auth=login)
        def block(request: SyncRequest) -> Response:
            self.blocked.set()
            self.go.wait(20)
            return Response(text="block")

        def work(request: SyncRequest) -> Response:
            self.ran.append(request.match_info["name"])
            return Response(text="work")

        app.get("/work/{name}")(work)
        app.post("/complete/{name}", body=BodyDelivery.COMPLETE)(work)
        app.get("/login/{name}", auth=login)(work)
        app.post("/upload/{name}", auth=login, body=BodyDelivery.COMPLETE)(work)

    def _verify(self, request: Request, *_: Any) -> str:
        self.seen.append("login")
        return "user"

    async def _async_middleware(self, request: AsyncRequest, handler: Callable[..., Any]) -> Any:
        try:
            return await handler(request)
        except asyncio.CancelledError as exc:
            self.seen.append(f"cancelled: {exc}")
            await asyncio.sleep(0)  # a cleanup may wait
            self.seen.append("clean")
            raise

    def _sync_middleware(self, request: SyncRequest, handler: Callable[..., Any]) -> Any:
        self.seen.append(request.path)
        return handler(request)


def _request(path: str, body: bytes = b"") -> bytes:
    method = b"POST" if path.startswith(("/complete", "/upload")) else b"GET"
    return b"%s %s HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n%s" % (method, path.encode(), len(body), body)


def _connect(srv: Any) -> socket.socket:
    return socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=10)


def _get(srv: Any, path: str) -> bytes:
    with _connect(srv) as s:
        s.sendall(_request(path))
        return s.recv(65536)


def _wait(condition: Callable[[], bool], seconds: float = 5) -> None:
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline
        time.sleep(0.005)


def _queued(srv: Any) -> int:
    status = srv.server.status()
    pools = status.handler_threads, status.awaited_handler_threads  # the second one only outside threaded mode
    return sum(pool.queued for pool in pools if pool is not None)


def _io_thread_is_done(srv: Any) -> None:
    """The I/O thread (there is one) has seen what happened before: it answers this by itself."""
    for _ in range(2):
        with _connect(srv) as s:
            s.sendall(b"bad\r\n\r\n")
            assert b" 400 " in s.recv(65536)


@pytest.fixture
def lines(caplog: pytest.LogCaptureFixture) -> Iterator[Callable[[str], list[str]]]:
    caplog.set_level(logging.DEBUG)

    def of(logger: str) -> list[str]:
        return [r.getMessage() for r in caplog.records if r.name == logger]

    yield of
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING] == []


def _leave_in_the_queue(srv: Any, work: Work, paths: list[str]) -> socket.socket:
    """The connection of ``/block``, which keeps the thread. The clients of ``paths`` came after it and left."""
    first = _connect(srv)
    # In AUTO mode a login has threads of its own, with the handler after it.
    first.sendall(_request("/block-login" if paths[0].startswith("/login") else "/block"))
    assert work.blocked.wait(5)
    waiting = [_connect(srv) for _ in paths]
    for s, path in zip(waiting, paths, strict=True):
        s.sendall(_request(path))
    _wait(lambda: _queued(srv) == len(paths))
    for s in waiting:
        s.close()
    _io_thread_is_done(srv)
    return first


@MODES
@pytest.mark.parametrize("wrapped", [False, True], ids=["plain", "middleware"])
@pytest.mark.parametrize("path", ["work", "complete", "login"])
def test_skipped_with_cancel(serve: Any, lines: Any, mode: ExecutionMode, wrapped: bool, path: str) -> None:
    work = Work(CANCEL, mode, wrapped)
    with serve(work.app, mode=mode, handler_threads=1, io_threads=1) as srv:
        with _leave_in_the_queue(srv, work, [f"/{path}/{i}" for i in range(5)]) as first:
            work.go.set()
            assert b"block" in first.recv(65536)
        assert b"200 OK" in _get(srv, f"/{path}/last")
        _wait(lambda: len(lines("wirehawk.access")) == 7)
    assert work.ran == ["last"]
    assert work.seen.count("login") == 2 * (path == "login")
    if wrapped and mode is ExecutionMode.AUTO:
        assert work.seen.count("cancelled: client disconnected") == work.seen.count("clean") == 5
    elif wrapped:
        block = "/block-login" if path == "login" else "/block"
        assert [s for s in work.seen if s != "login"] == [block, f"/{path}/last"]
    method = "POST" if path == "complete" else "GET"
    said = [line for line in lines("wirehawk.web") if line.startswith("Cancelled")]
    assert said == [f"Cancelled {method} /{path}/{{name}}: client disconnected"] * 5
    assert sum("aborted" in line for line in lines("wirehawk.access")) == 5


@MODES
@pytest.mark.parametrize("wrapped", [False, True], ids=["plain", "middleware"])
def test_all_run_with_continue(serve: Any, lines: Any, mode: ExecutionMode, wrapped: bool) -> None:
    work = Work(CONTINUE, mode, wrapped)
    with serve(work.app, mode=mode, handler_threads=1, io_threads=1) as srv:
        with _leave_in_the_queue(srv, work, [f"/work/{i}" for i in range(5)]):
            work.go.set()
            _get(srv, "/work/last")
    assert sorted(work.ran) == ["0", "1", "2", "3", "4", "last"]
    assert not [line for line in lines("wirehawk.web") if line.startswith("Cancelled")]


@MODES
def test_streams_are_told_apart(serve: Any, lines: Any, mode: ExecutionMode) -> None:
    """An HTTP/2 client that resets a stream has not left with the others."""
    work = Work(CANCEL, mode, wrapped=False)
    with serve(work.app, mode=mode, handler_threads=1, io_threads=1) as srv, _connect(srv) as s:
        conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
        conn.initiate_connection()
        for stream, path in ((1, "/block"), (3, "/work/reset"), (5, "/work/stays")):
            head = [(":method", "GET"), (":path", path), (":scheme", "http"), (":authority", "x")]
            conn.send_headers(stream, head, end_stream=True)
        s.sendall(conn.data_to_send())
        _wait(lambda: work.blocked.is_set() and _queued(srv) == 2)
        conn.reset_stream(3)
        conn.ping(b"01234567")
        s.sendall(conn.data_to_send())
        pong = False
        while not pong:  # the server has read the reset
            pong = any(type(event).__name__ == "PingAckReceived" for event in conn.receive_data(s.recv(65536)))
        work.go.set()
        _wait(lambda: len(lines("wirehawk.access")) == 3)
    assert work.ran == ["stays"]


@MODES
@pytest.mark.parametrize("wrapped", [False, True], ids=["plain", "middleware"])
def test_after_a_body_that_was_awaited(serve: Any, lines: Any, mode: ExecutionMode, wrapped: bool) -> None:
    """The login is over, the thread was given back until the body is there, and then the client leaves."""
    if wrapped and mode is ExecutionMode.THREADED:
        pytest.skip("the middleware's thread waits for the body: there is no second wait for a thread")
    work = Work(CANCEL, mode, wrapped)
    request = _request("/upload/0", b"x" * 600_000)  # more than arrives with the request
    with serve(work.app, mode=mode, handler_threads=1, io_threads=1) as srv:
        with _connect(srv) as first, _connect(srv) as upload:
            upload.sendall(request[:300_000])
            _wait(lambda: work.seen == ["login"])
            first.sendall(_request("/block-login"))
            assert work.blocked.wait(5)
            assert _queued(srv) == 0
            upload.sendall(request[300_000:])
            _wait(lambda: _queued(srv) == 1)
            upload.close()
            _io_thread_is_done(srv)
            work.go.set()
            assert b"block" in first.recv(65536)
        _wait(lambda: len(lines("wirehawk.access")) == 2)
    assert work.ran == []
    assert "Cancelled POST /upload/{name}: client disconnected" in lines("wirehawk.web")


@MODES
def test_a_client_that_closes_its_sending_side_has_left(serve: Any, lines: Any, mode: ExecutionMode) -> None:
    """It can't be told from one that is gone; see "What counts as a disconnect" in the docs."""
    work = Work(CANCEL, mode, wrapped=False)
    with serve(work.app, mode=mode, handler_threads=1, io_threads=1) as srv:
        with _connect(srv) as first, _connect(srv) as half:
            first.sendall(_request("/block"))
            assert work.blocked.wait(5)
            half.sendall(_request("/work/0"))
            half.shutdown(socket.SHUT_WR)
            _wait(lambda: _queued(srv) == 1)
            _io_thread_is_done(srv)
            work.go.set()
            assert half.recv(65536) == b""
    assert work.ran == []


@MODES
@pytest.mark.parametrize("wrapped", [False, True], ids=["plain", "middleware"])
def test_while_the_server_stops(serve: Any, lines: Any, mode: ExecutionMode, wrapped: bool) -> None:
    """Behind async middlewares it still runs: the shutdown alone cancels those, once."""
    work = Work(CANCEL, mode, wrapped, grace=5.0)
    with serve(work.app, mode=mode, handler_threads=1, io_threads=1) as srv:
        with _connect(srv) as first:
            first.sendall(_request("/block"))
            assert work.blocked.wait(5)
            with _connect(srv) as s:
                s.sendall(_request("/work/0"))
                _wait(lambda: _queued(srv) == 1)
                stopper = threading.Thread(target=srv.server.stop)
                stopper.start()
                _wait(lambda: srv.server.status().state is ServerState.STOPPING)
                time.sleep(0.2)  # until it waits for the handlers
            time.sleep(0.3)  # until it has seen the client leave: it accepts none that could tell
            work.go.set()
            stopper.join(20)
            assert not stopper.is_alive()
    behind_async = wrapped and mode is ExecutionMode.AUTO
    assert work.ran == (["0"] if behind_async else [])
    assert not [seen for seen in work.seen if seen.startswith("cancelled")]
