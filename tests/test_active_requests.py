"""``ActiveRequests``: a logout ends what the session still has open."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import re
import socket
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from test_body_limits import VERSIONS, base_url, client_config, serve_for
from test_cov_web_websocket import _h2_frames, _h2_open
from test_http3_hardening import h3_port, h3_server, open_websocket, peer
from test_proxy_response import FORMS, passing
from wirehawk import ConnectionClosedError, WebSocketClosed, WirehawkError
from wirehawk.client import AsyncClient, ClientConfig, SyncClient
from wirehawk.testing import make_mocked_async_request, make_mocked_sync_request
from wirehawk.web import (
    AccessLogConfig,
    ActiveRequests,
    Application,
    AsyncRequest,
    AsyncStreamResponse,
    ClientDisconnect,
    ExecutionMode,
    FileResponse,
    ProxyResponse,
    Response,
    ServerConfig,
    ServerLimits,
    SyncRequest,
    SyncStreamResponse,
    WebSocketConfig,
)
from wirehawk.web.active import ActiveRequest
from wirehawk.websocket import WSMessage, WSMsgType

HOLD = 5.0  # how long a handler works unless something stops it
SOON = 3.0  # within this, close() has reached everybody
QUIET = WebSocketConfig(ping_interval=None, close_timeout=2)


class Probe:
    def __init__(self) -> None:
        self.active = ActiveRequests()
        self.entered = threading.Semaphore(0)
        self.left = threading.Semaphore(0)
        self.go = threading.Event()  # what waits for it with ?wait=1
        self.notes: list[Any] = []

    def wait_entered(self) -> None:
        assert self.entered.acquire(timeout=5)

    def wait_left(self) -> None:
        assert self.left.acquire(timeout=SOON), "the handler was not told"

    def forgotten(self, key: str = "s") -> bool:
        deadline = time.monotonic() + SOON
        while self.active._requests and time.monotonic() < deadline:
            time.sleep(0.01)
        return not self.active._requests and self.active.count(key) == 0


@pytest.fixture
def probe() -> Probe:
    return Probe()


@pytest.fixture(params=FORMS)
def form(request: pytest.FixtureRequest) -> str:
    return str(request.param)


def make_app(probe: Probe, form: str, what: ClientDisconnect = ClientDisconnect.CONTINUE, **more: Any) -> Application:
    """``/poll``, ``/stream``, ``/ws``, ``/logout`` in one form. Requests name their session in ``x-session``."""
    app = Application(config=ServerConfig(client_disconnect=what, access_log=AccessLogConfig(enabled=True), **more))
    if form == "behind":
        app.middlewares.append(passing)
    active = probe.active

    def begin(request: AsyncRequest | SyncRequest) -> None:
        active.add(request, request.headers.get("x-session", "s"), "everybody")

    if form == "async":

        @app.get("/poll")
        async def poll(request: AsyncRequest) -> Response:
            begin(request)
            assert not request.disconnected
            probe.entered.release()
            deadline = time.monotonic() + HOLD
            while not request.disconnected and time.monotonic() < deadline:
                await asyncio.sleep(0.01)
            probe.notes.append(request.disconnected)
            probe.left.release()
            return Response(text="done")

        @app.get("/stream")
        async def stream(request: AsyncRequest) -> AsyncStreamResponse:
            begin(request)
            response = AsyncStreamResponse()
            await response.prepare(request)
            await response.write(b"first")
            probe.entered.release()
            try:
                deadline = time.monotonic() + HOLD
                while time.monotonic() < deadline:
                    await asyncio.sleep(0.01)
                    await response.write(b".")
            except ConnectionClosedError:
                probe.notes.append("closed")
                raise
            finally:
                probe.left.release()
            return response

        @app.websocket("/ws")
        async def ws(request: AsyncRequest) -> None:
            begin(request)
            ws = await request.websocket(config=QUIET)
            await ws.send_text("hi")
            probe.entered.release()
            if request.query.get("wait"):
                await asyncio.to_thread(probe.go.wait, HOLD)
            try:
                while (msg := await ws.receive()).type is WSMsgType.TEXT:
                    await ws.send_text(str(msg.data))
                probe.notes.append(msg)
            finally:
                probe.left.release()

        @app.post("/logout")
        async def logout(request: AsyncRequest) -> Response:
            begin(request)
            return Response(text=str(active.close(request.headers.get("x-session", "s"), keep=request)))

        @app.get("/after-login")
        async def after_login(request: AsyncRequest) -> None:
            ws = await request.websocket(config=QUIET)
            active.add(request, await ws.receive_text())
            await ws.send_text("welcome")
            probe.notes.append(await ws.receive())
            probe.left.release()

    else:

        @app.get("/poll")
        def poll_sync(request: SyncRequest) -> Response:
            begin(request)
            assert not request.disconnected
            probe.entered.release()
            deadline = time.monotonic() + HOLD
            while not request.disconnected and time.monotonic() < deadline:
                time.sleep(0.01)
            probe.notes.append(request.disconnected)
            probe.left.release()
            return Response(text="done")

        @app.get("/stream")
        def stream_sync(request: SyncRequest) -> SyncStreamResponse:
            begin(request)
            response = SyncStreamResponse()
            response.prepare(request)
            response.write(b"first")
            probe.entered.release()
            try:
                deadline = time.monotonic() + HOLD
                while time.monotonic() < deadline:
                    time.sleep(0.01)
                    response.write(b".")
            except ConnectionClosedError:
                probe.notes.append("closed")
                raise
            finally:
                probe.left.release()
            return response

        @app.websocket("/ws")
        def ws_sync(request: SyncRequest) -> None:
            begin(request)
            ws = request.websocket(config=QUIET)
            ws.send_text("hi")
            probe.entered.release()
            if request.query.get("wait"):
                probe.go.wait(HOLD)
            try:
                while (msg := ws.receive()).type is WSMsgType.TEXT:
                    ws.send_text(str(msg.data))
                probe.notes.append(msg)
            finally:
                probe.left.release()

        @app.post("/logout")
        def logout_sync(request: SyncRequest) -> Response:
            begin(request)
            return Response(text=str(active.close(request.headers.get("x-session", "s"), keep=request)))

        @app.get("/after-login")
        def after_login_sync(request: SyncRequest) -> None:
            ws = request.websocket(config=QUIET)
            active.add(request, ws.receive_text())
            ws.send_text("welcome")
            probe.notes.append(ws.receive())
            probe.left.release()

    return app


def mode_of(form: str) -> ExecutionMode:
    return ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO


@pytest.fixture
def pool() -> Iterator[ThreadPoolExecutor]:
    with ThreadPoolExecutor(8) as pool:
        yield pool


def problems(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [f"{r.name}: {r.getMessage()}" for r in caplog.records if r.levelno >= logging.WARNING]


# ------------------------------------------------------------ requests
@pytest.mark.parametrize("version", VERSIONS, ids=["h1", "h2", "h3"])
def test_a_logout_ends_the_sessions_requests_and_no_others(serve, pki, caplog, probe, form, version, pool):
    caplog.set_level(logging.INFO, "wirehawk.access")
    app = make_app(probe, form)
    with (
        serve_for(serve, version, pki, app, mode=mode_of(form), handler_threads=8) as srv,
        SyncClient(config=client_config(version, pki), base_url=base_url(srv, version)) as c,
    ):

        def fetch(path: str, session: str) -> tuple[int, bytes] | str:
            try:
                r = c.get(path, headers={"x-session": session})
                return r.status_code, r.content
            except WirehawkError as exc:
                return type(exc).__name__

        mine = [pool.submit(fetch, path, "a") for path in ("/poll", "/stream")]
        other = pool.submit(fetch, "/poll", "b")  # over HTTP/2 and HTTP/3 on the same connection
        for _ in range(3):
            probe.wait_entered()
        assert probe.active.count("a") == 2
        assert probe.active.count("everybody") == 3
        r = c.post("/logout", headers={"x-session": "a"})
        assert (r.status_code, r.text) == (200, "2")
        for _ in range(2):
            probe.wait_left()
        assert [isinstance(f.result(5), str) for f in mine] == [True, True]
        assert sorted(probe.notes, key=str) == [True, "closed"]
        assert not other.done()
        assert probe.active.count("b") == 1
        assert probe.active.close("b") == 1
        assert isinstance(other.result(5), str)
        assert probe.forgotten()
    assert problems(caplog) == []
    lines = [r.getMessage() for r in caplog.records if r.name == "wirehawk.access"]
    assert sum("/stream HTTP" in line and " aborted " in line for line in lines) == 1


def test_a_request_that_is_over_is_forgotten(serve, probe, form):
    with serve(make_app(probe, form), mode=mode_of(form)) as srv, SyncClient(base_url=srv.url()) as c:
        assert c.post("/logout").text == "0"  # nothing but itself, which is kept
        assert probe.forgotten()
        assert probe.active.close("s", "everybody") == 0
        assert c.post("/logout").text == "0"  # the connection is still good


def test_a_cancelled_handler_knows_why(serve, caplog, probe):
    caplog.set_level(logging.DEBUG, "wirehawk.web")
    app = make_app(probe, "async", ClientDisconnect.CANCEL)

    @app.get("/sleep")
    async def sleep(request: AsyncRequest) -> Response:
        probe.active.add(request, "s")
        probe.entered.release()
        try:
            await asyncio.sleep(HOLD)
        except asyncio.CancelledError as exc:
            probe.notes.append(exc.args)
            raise
        finally:
            probe.left.release()
        return Response()

    @app.post("/read")
    async def read(request: AsyncRequest) -> Response:
        probe.active.add(request, "s")
        probe.entered.release()
        try:
            await request.read()
        except ConnectionClosedError:
            probe.notes.append("read failed")
            raise
        finally:
            probe.left.release()
        return Response()

    with serve(app, limits=ServerLimits(inline_body_limit=0)) as srv:
        a = srv.server.addresses[0]
        for head in (b"GET /sleep HTTP/1.1\r\n", b"POST /read HTTP/1.1\r\nContent-Length: 9\r\n"):
            with socket.create_connection((a.host, a.port), timeout=5) as s:
                s.sendall(head + b"Host: x\r\n\r\n")
                probe.wait_entered()
                assert probe.active.close("s") == 1
                assert s.recv(100) == b""
                probe.wait_left()
        assert probe.forgotten()
    assert probe.notes == [("ended by the application",), "read failed"]
    assert "Cancelled GET /sleep: ended by the application" in [r.getMessage() for r in caplog.records]
    assert problems(caplog) == []


@pytest.mark.parametrize("version", VERSIONS, ids=["h1", "h2", "h3"])
@pytest.mark.parametrize("path", ["file", "proxied", "content"])
def test_a_download_under_way_stops(serve, pki, caplog, tmp_path, probe, form, version, path):
    """Also where Wirehawk sends the body and no code of the application runs."""
    size = 64 * 1024 * 1024
    big = tmp_path / "big"
    with big.open("wb") as f:
        f.truncate(size)
    up = Application()

    @up.get("/")
    def file(request: SyncRequest) -> FileResponse:
        return FileResponse(big)

    app = Application()
    if form == "behind":
        app.middlewares.append(passing)
    outgoing: Any = (AsyncClient if form == "async" else SyncClient)(config=ClientConfig(trust_env=False))

    def respond(request: Any, url: str) -> Any:
        probe.active.add(request, "s")
        if path == "file":
            return FileResponse(big)
        if path == "proxied":
            return ProxyResponse(outgoing, url)
        return SyncStreamResponse(content=(bytes(65536) for _ in range(size // 65536)))

    with serve(up) as upstream:
        url = upstream.url()
        if form == "async":

            @app.get("/")
            async def download(request: AsyncRequest) -> Any:
                if path == "content":
                    probe.active.add(request, "s")

                    async def chunks():
                        for _ in range(size // 65536):
                            yield bytes(65536)

                    return AsyncStreamResponse(content=chunks())
                return respond(request, url)

        else:

            @app.get("/")
            def download_sync(request: SyncRequest) -> Any:
                return respond(request, url)

        with (
            serve_for(serve, version, pki, app, mode=mode_of(form)) as srv,
            SyncClient(config=client_config(version, pki), base_url=base_url(srv, version)) as c,
            c.stream("GET", "/") as r,
        ):
            got = 0
            with pytest.raises(WirehawkError):
                for chunk in r.iter_bytes():
                    if not got:
                        assert probe.active.close("s") == 1
                    got += len(chunk)
            assert got < size
            assert probe.forgotten()
        if form != "async":
            outgoing.close()
    assert problems(caplog) == []


# ------------------------------------------------------------ WebSockets
def test_a_websocket_is_closed_with_the_code(serve, caplog, probe, form):
    with (
        serve(make_app(probe, form), mode=mode_of(form)) as srv,
        SyncClient() as c,
        c.websocket(srv.url() + "/ws") as ws,
    ):
        assert ws.receive_text() == "hi"
        assert probe.active.close("s", code=4401, reason="logged out") == 1
        assert ws.receive() == WSMessage(WSMsgType.CLOSE, None, 4401, "logged out")
        probe.wait_left()
        assert probe.notes == [WSMessage(WSMsgType.CLOSE, None, 4401, "logged out")]
        assert probe.forgotten()
    assert problems(caplog) == []


def test_the_default_code_is_a_policy_violation(serve, probe):
    with serve(make_app(probe, "async")) as srv, SyncClient() as c, c.websocket(srv.url() + "/ws") as ws:
        ws.receive_text()
        probe.active.close("s")
        with pytest.raises(WebSocketClosed) as closed:
            ws.receive_text()
        assert closed.value.code == 1008


def test_no_message_of_an_ended_session_is_handled(serve, probe, form):
    """Neither one that waits, nor one that comes while the client doesn't answer the close frame."""
    with serve(make_app(probe, form), mode=mode_of(form)) as srv:
        a = srv.server.addresses[0]
        with socket.create_connection((a.host, a.port), timeout=5) as s:
            s.sendall(
                b"GET /ws?wait=1 HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            )
            probe.wait_entered()
            frame = b"\x81\x82\0\0\0\0no"
            s.sendall(frame * 3)
            time.sleep(0.1)  # they are in the inbox
            assert probe.active.close("s") == 1
            s.sendall(frame * 3)
            probe.go.set()  # now it receives
            probe.wait_left()
            data = b""
            while chunk := s.recv(65536):  # ends after the close timeout
                data += chunk
    assert probe.notes == [WSMessage(WSMsgType.CLOSE, None, 1008, "")]
    assert data.endswith(b"\x81\x02hi\x88\x02\x03\xf0")


@pytest.mark.parametrize("form", ["async", "sync"])
def test_no_message_is_handed_out_once_close_has_returned(serve, probe, form):
    """The client's flood keeps the I/O thread busy, and the handler takes messages that are there already."""
    app = Application()
    ended = threading.Event()
    late: list[WSMessage] = []

    def note(before: bool, msg: WSMessage) -> bool:
        if before and msg.type is WSMsgType.TEXT:
            late.append(msg)
        return msg.type is WSMsgType.TEXT

    if form == "async":

        @app.websocket("/")
        async def handler(request: AsyncRequest) -> None:
            ws = await request.websocket(config=QUIET)
            probe.active.add(request, "s")
            probe.entered.release()
            while True:
                before = ended.is_set()
                if not note(before, await ws.receive()):
                    break
            probe.left.release()

    else:

        @app.websocket("/")
        def handler_sync(request: SyncRequest) -> None:
            ws = request.websocket(config=QUIET)
            probe.active.add(request, "s")
            probe.entered.release()
            while True:
                before = ended.is_set()
                if not note(before, ws.receive()):
                    break
            probe.left.release()

    with serve(app) as srv:
        a = srv.server.addresses[0]
        for _ in range(60):
            ended.clear()
            with socket.create_connection((a.host, a.port), timeout=5) as s:
                s.sendall(
                    b"GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                    b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
                )
                probe.wait_entered()
                s.settimeout(0.02)
                flood = b"\x81\x81\0\0\0\0x" * 20_000
                with contextlib.suppress(OSError):
                    s.sendall(flood)
                assert probe.active.close("s") == 1
                ended.set()
                with contextlib.suppress(OSError):
                    s.sendall(flood)
                probe.wait_left()
    assert late == []


@pytest.mark.parametrize("form", ["async", "sync"])
def test_a_message_kept_from_a_receive_that_timed_out_is_dropped(serve, probe, form):
    app = Application()

    if form == "async":

        @app.websocket("/")
        async def handler(request: AsyncRequest) -> None:
            ws = await request.websocket(config=QUIET)
            probe.active.add(request, "s")
            with contextlib.suppress(TimeoutError):
                await ws.receive(timeout=0.05)
            probe.entered.release()
            await asyncio.to_thread(probe.go.wait, HOLD)
            probe.notes.append((await ws.receive()).type)

    else:

        @app.websocket("/")
        def handler_sync(request: SyncRequest) -> None:
            ws = request.websocket(config=QUIET)
            probe.active.add(request, "s")
            with contextlib.suppress(TimeoutError):
                ws.receive(timeout=0.05)
            probe.entered.release()
            probe.go.wait(HOLD)
            probe.notes.append(ws.receive().type)

    with serve(app) as srv, SyncClient() as c, c.websocket(srv.url()) as ws:
        probe.wait_entered()
        ws.send_text("delete everything")
        time.sleep(0.1)
        assert probe.active.close("s") == 1
        probe.go.set()
        assert probe.forgotten()
    assert probe.notes == [WSMsgType.CLOSE]


def test_added_with_the_request_of_a_middleware_after_the_accept(serve, probe):
    """The handler's blocking view accepted; the async request that it belongs to is added."""
    outer: list[AsyncRequest] = []

    async def stash(request: AsyncRequest, handler: Any) -> Any:
        outer.append(request)
        try:
            return await handler(request)
        finally:
            outer.clear()

    app = Application(middlewares=[stash])

    @app.websocket("/")
    def handler(request: SyncRequest) -> None:
        ws = request.websocket(config=QUIET)
        probe.active.add(outer[0], ws.receive_text())
        ws.send_text("welcome")
        probe.notes.append(ws.receive().type)
        probe.left.release()

    with serve(app) as srv, SyncClient() as c, c.websocket(srv.url()) as ws:
        ws.send_text("token")
        assert ws.receive_text() == "welcome"
        assert probe.active.close("token") == 1
        assert ws.receive() == WSMessage(WSMsgType.CLOSE, None, 1008, "")
        probe.wait_left()
    assert probe.notes == [WSMsgType.CLOSE]


def test_one_that_cannot_be_ended_keeps_nobody_else(monkeypatch):
    active = ActiveRequests()
    requests = [make_mocked_sync_request("GET", "/") for _ in range(3)]
    for request in requests:
        active.add(request, "s")
    end = type(requests[0]._channel.exchange).end
    failing = [requests[0]._channel.exchange]

    def no_memory(self: Any) -> None:
        if self in failing:
            raise MemoryError
        end(self)

    monkeypatch.setattr(type(requests[0]._channel.exchange), "end", no_memory)
    with pytest.raises(MemoryError):
        active.close("s")
    assert [r.disconnected for r in requests] == [False, True, True]
    failing.clear()
    assert active.close("s") == 1  # it can be tried again
    assert requests[0].disconnected


def test_a_full_inbox_does_not_hold_the_end_back(serve, probe):
    app = Application()
    small = WebSocketConfig(ping_interval=None, close_timeout=10, max_queue=2)

    @app.websocket("/")
    async def handler(request: AsyncRequest) -> None:
        ws = await request.websocket(config=small)
        probe.active.add(request, "s")
        await ws.send_text("hi")
        await asyncio.to_thread(probe.go.wait, HOLD)
        probe.notes.append((await ws.receive()).type)

    with serve(app) as srv, SyncClient() as c, c.websocket(srv.url()) as ws:
        ws.receive_text()
        for _ in range(20):
            ws.send_text("x")
        time.sleep(0.1)
        start = time.monotonic()
        probe.active.close("s")
        assert ws.receive().close_code == 1008
        ws.close()
        probe.go.set()
        assert probe.forgotten()
        assert time.monotonic() - start < 5  # the server has read the client's close frame
    assert probe.notes == [WSMsgType.CLOSE]


def test_added_after_the_login_message(serve, probe, form):
    with (
        serve(make_app(probe, form), mode=mode_of(form)) as srv,
        SyncClient() as c,
        c.websocket(srv.url() + "/after-login") as ws,
    ):
        ws.send_text("token")
        assert ws.receive_text() == "welcome"
        assert probe.active.close("token") == 1
        assert ws.receive().close_code == 1008
        probe.wait_left()
        assert probe.notes[0].type is WSMsgType.CLOSE


def test_ended_before_the_accept(serve, caplog, probe, form):
    app = Application()
    if form == "behind":
        app.middlewares.append(passing)

    def ended(request: Any) -> None:
        probe.active.add(request, "s")
        assert probe.active.close("s") == 1

    if form == "async":

        @app.websocket("/")
        async def ws(request: AsyncRequest) -> None:
            ended(request)
            await request.websocket()

    else:

        @app.websocket("/")
        def ws_sync(request: SyncRequest) -> None:
            ended(request)
            request.websocket()

    with serve(app, mode=mode_of(form)) as srv, SyncClient() as c:
        with pytest.raises(WirehawkError):
            c.websocket(srv.url())
        assert probe.forgotten()
    assert problems(caplog) == []


@pytest.fixture
def ends_the_accept(probe, monkeypatch) -> None:
    """close() comes when the connection is a WebSocket already, but the handler's side doesn't know yet."""
    accepted = ActiveRequest.accepted

    def late(self: ActiveRequest, native: Any) -> None:
        assert probe.active.close("s", code=4000) == 1
        time.sleep(0.05)  # whatever the I/O thread makes of it
        accepted(self, native)

    monkeypatch.setattr(ActiveRequest, "accepted", late)


@pytest.mark.usefixtures("ends_the_accept")
def test_ended_while_it_is_accepted(serve, caplog, probe, form):
    with serve(make_quiet_app(probe, form), mode=mode_of(form)) as srv:
        with SyncClient() as c, c.websocket(srv.url()) as ws:
            assert ws.receive() == WSMessage(WSMsgType.CLOSE, None, 4000, "")
        a = srv.server.addresses[0]
        with socket.create_connection((a.host, a.port), timeout=5) as s:
            s.sendall(_h2_open("websocket", "/"))
            data = b""
            for kind, stream, payload in _h2_frames(s):
                assert kind != 3, "RST_STREAM"
                if (kind, stream) == (0, 1):
                    data += payload
                    if len(data) >= 4:
                        break
            assert data == b"\x88\x02\x0f\xa0"
        assert probe.forgotten()
    assert [n.type for n in probe.notes] == [WSMsgType.CLOSE] * 2
    assert problems(caplog) == []


@pytest.mark.usefixtures("ends_the_accept")
async def test_ended_while_it_is_accepted_over_http3(serve, pki, caplog, probe):
    with h3_server(serve, make_quiet_app(probe, "async"), pki) as srv:
        async with peer(h3_port(srv), str(pki.ca)) as p:
            sid = await open_websocket(p, "/")
            await asyncio.to_thread(probe.wait_left)
            deadline = time.monotonic() + SOON
            while not p._s(sid)["data"] and time.monotonic() < deadline:
                await asyncio.sleep(0.01)
            assert bytes(p._s(sid)["data"]) == b"\x88\x02\x0f\xa0"
    assert problems(caplog) == []


def make_quiet_app(probe: Probe, form: str) -> Application:
    """A WebSocket whose handler only receives."""
    app = Application()
    if form == "behind":
        app.middlewares.append(passing)
    if form == "async":

        @app.websocket("/")
        async def handler(request: AsyncRequest) -> None:
            probe.active.add(request, "s")
            ws = await request.websocket(config=QUIET)
            probe.notes.append(await ws.receive())
            probe.left.release()

    else:

        @app.websocket("/")
        def handler_sync(request: SyncRequest) -> None:
            probe.active.add(request, "s")
            ws = request.websocket(config=QUIET)
            probe.notes.append(ws.receive())
            probe.left.release()

    return app


@pytest.mark.parametrize("form", ["async", "sync"])
def test_a_handler_that_polls_is_told_at_once(serve, probe, form):
    """CLOSE isn't lost with a receive() that gives up just then, although the client never answers the close frame."""
    app = Application()
    config = WebSocketConfig(ping_interval=None, close_timeout=1)

    if form == "async":

        @app.websocket("/")
        async def handler(request: AsyncRequest) -> None:
            ws = await request.websocket(config=config)
            probe.active.add(request, "s")
            probe.entered.release()
            while True:
                with contextlib.suppress(TimeoutError):
                    if (await ws.receive(timeout=0.002)).type is WSMsgType.CLOSE:
                        break
            probe.left.release()

    else:

        @app.websocket("/")
        def handler_sync(request: SyncRequest) -> None:
            ws = request.websocket(config=config)
            probe.active.add(request, "s")
            probe.entered.release()
            while True:
                with contextlib.suppress(TimeoutError):
                    if ws.receive(timeout=0.002).type is WSMsgType.CLOSE:
                        break
            probe.left.release()

    until = time.monotonic() + 5  # 400 connections take that long on a slow machine
    with serve(app) as srv:
        a = srv.server.addresses[0]
        for n in range(400):
            if time.monotonic() > until:
                break
            with socket.create_connection((a.host, a.port), timeout=5) as s:
                s.sendall(
                    b"GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                    b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
                )
                probe.wait_entered()
                time.sleep(0.004 + n % 40 / 20_000)  # at any moment of a receive()
                start = time.monotonic()
                assert probe.active.close("s") == 1
                probe.wait_left()
                took = time.monotonic() - start
                assert took < 0.9, f"connection {n}"  # with a lost CLOSE it takes the close_timeout


def test_over_http2_only_the_stream_ends(serve, probe, form):
    with serve(make_app(probe, form), mode=mode_of(form)) as srv:
        a = srv.server.addresses[0]
        with socket.create_connection((a.host, a.port), timeout=5) as s:
            s.sendall(_h2_open("websocket", "/ws"))
            probe.wait_entered()
            assert probe.active.close("s", code=4401) == 1
            data = b""
            for kind, stream, payload in _h2_frames(s):
                assert kind != 7, "GOAWAY"
                if (kind, stream) == (0, 1):
                    data += payload
                if data.endswith(b"\x88\x02\x11\x31"):
                    break
            assert data == b"\x81\x02hi\x88\x02\x11\x31"
        probe.wait_left()
        assert probe.forgotten()


async def test_over_http3(serve, pki, probe):
    with h3_server(serve, make_app(probe, "async"), pki) as srv:
        async with peer(h3_port(srv), str(pki.ca)) as p:
            sid = await open_websocket(p, "/ws")
            await asyncio.to_thread(probe.wait_entered)
            assert probe.active.close("s", code=4401) == 1
            deadline = time.monotonic() + SOON
            while not bytes(p._s(sid)["data"]).endswith(b"\x88\x02\x11\x31") and time.monotonic() < deadline:
                await asyncio.sleep(0.01)
            assert bytes(p._s(sid)["data"]) == b"\x81\x02hi\x88\x02\x11\x31"
            await asyncio.to_thread(probe.wait_left)


def test_a_proxied_websocket_is_closed_on_both_sides(serve, caplog, probe, form):
    up = Application()
    told: list[WSMessage] = []
    over = threading.Event()

    @up.websocket("/")
    async def upstream(request: AsyncRequest) -> None:
        ws = await request.websocket(config=QUIET)
        while (msg := await ws.receive()).type is WSMsgType.TEXT:
            await ws.send_text(str(msg.data))
        told.append(msg)
        over.set()

    app = Application()
    if form == "behind":
        app.middlewares.append(passing)
    outgoing: Any = (AsyncClient if form == "async" else SyncClient)(config=ClientConfig(trust_env=False))
    with serve(up) as target:

        def respond(request: Any) -> ProxyResponse:
            probe.active.add(request, "s")
            return ProxyResponse(outgoing, target.url(), websocket=QUIET)

        if form == "async":

            @app.get("/")
            async def proxy(request: AsyncRequest) -> ProxyResponse:
                return respond(request)

        else:

            @app.get("/")
            def proxy_sync(request: SyncRequest) -> ProxyResponse:
                return respond(request)

        with serve(app, mode=mode_of(form)) as srv, SyncClient() as c, c.websocket(srv.url(), config=QUIET) as ws:
            ws.send_text("hello")
            assert ws.receive_text() == "hello"
            assert probe.active.close("s", code=4401, reason="logged out") == 1
            assert ws.receive() == WSMessage(WSMsgType.CLOSE, None, 4401, "logged out")
            assert over.wait(SOON)
            assert probe.forgotten()
        if form != "async":
            outgoing.close()
    assert told == [WSMessage(WSMsgType.CLOSE, None, 4401, "logged out")]
    assert problems(caplog) == []


# ------------------------------------------------------------ the object
@pytest.mark.parametrize("make", [make_mocked_async_request, make_mocked_sync_request])
def test_a_mocked_request(make: Callable[..., Any]) -> None:
    active = ActiveRequests()
    first, second = make("GET", "/"), make("GET", "/")
    active.add(first, "s", "user")
    active.add(first, "s")  # again
    active.add(second, "s")
    assert (active.count("s"), active.count("user"), active.count("nobody")) == (2, 1, 0)
    assert active.close("s", "user", keep=second) == 1
    assert (first.disconnected, second.disconnected) == (True, False)
    assert active.close("s", keep=make("GET", "/")) == 1  # one that is in no table; the first is ended already
    assert active.close("nobody") == 0


async def test_writes_of_an_ended_mocked_request_fail() -> None:
    active = ActiveRequests()
    request = make_mocked_async_request("GET", "/")
    response = AsyncStreamResponse()
    await response.prepare(request)
    active.add(request, "s")
    active.close("s")
    with pytest.raises(ConnectionClosedError):
        await response.write(b"x")


def test_what_is_refused() -> None:
    active = ActiveRequests()
    request = make_mocked_sync_request("GET", "/")
    with pytest.raises(TypeError, match="at least one key"):
        active.add(request)
    with pytest.raises(TypeError, match="at least one key"):
        active.close()
    with pytest.raises(ValueError, match="None is no key"):
        active.add(request, "s", None)
    with pytest.raises(TypeError, match="unhashable"):
        active.add(request, "s", [])  # type: ignore[arg-type]
    assert active.count("s") == 0
    active.add(request, "s")
    with pytest.raises(ValueError, match="close code"):
        active.close("s", code=1006)
    with pytest.raises(ValueError, match="123"):
        active.close("s", reason="x" * 124)
    assert not request.disconnected


def test_a_request_added_once_it_is_over(serve, probe):
    app = Application()
    kept: list[SyncRequest] = []

    @app.get("/")
    def handler(request: SyncRequest) -> Response:
        kept.append(request)
        return Response()

    with serve(app) as srv, SyncClient() as c:
        c.get(srv.url())
        deadline = time.monotonic() + SOON
        while not kept[0]._channel.released and time.monotonic() < deadline:
            time.sleep(0.01)
        probe.active.add(kept.pop(), "s")
        assert probe.active.count("s") == 0


def test_many_threads(serve, probe, pool):
    """Requests come and go while others end them: nothing is left in the table."""
    with serve(make_app(probe, "async")) as srv, SyncClient() as c:
        stop = time.monotonic() + 2

        def ask(n: int) -> int:
            asked = 0
            while time.monotonic() < stop:
                try:
                    c.post(srv.url() + "/logout", headers={"x-session": str(n)})
                    c.get(srv.url() + "/poll", headers={"x-session": str(n)})
                except WirehawkError:
                    asked += 1
            return asked

        def end() -> int:
            ended = 0
            while time.monotonic() < stop + 0.2:
                ended += probe.active.close("0", "1", "2", "3", "everybody")
                time.sleep(0.0005)
            return ended

        asking = [pool.submit(ask, n) for n in range(4)]
        ending = [pool.submit(end) for _ in range(2)]
        assert sum(f.result(20) for f in asking) > 10
        assert sum(f.result(20) for f in ending) > 10
        assert probe.forgotten()


@pytest.mark.parametrize("form", ["Async", "Sync"])
def test_the_example_of_the_docs(serve, form):
    text = (Path(__file__).resolve().parent.parent / "docs" / "authentication.md").read_text(encoding="utf-8")
    section = text.split("(ending-sessions)=")[1]
    source = next(code for code in re.findall(r"```python\n(.*?)```", section, re.S) if f"{form}Request" in code)
    names: dict[str, Any] = {}
    exec(source, names)
    app: Application = names["app"]
    names["sessions"].update(one="ann", two="ann")

    @app.websocket("/ws")
    def ws(request: SyncRequest) -> None:
        ws = request.websocket(config=QUIET)
        ws.send_text(request[names["USER"]])
        ws.receive()

    with serve(app) as srv, SyncClient() as c:
        one, two = ({"Cookie": f"session={s}"} for s in ("one", "two"))
        with (
            c.websocket(srv.url() + "/ws", headers=one) as first,
            c.websocket(srv.url() + "/ws", headers=two) as second,
        ):
            assert (first.receive_text(), second.receive_text()) == ("ann", "ann")
            assert c.post(srv.url() + "/logout", headers=one).status_code == 204
            assert first.receive() == WSMessage(WSMsgType.CLOSE, None, 1008, "logged out")
            with pytest.raises(TimeoutError):
                second.receive(timeout=0.1)
            assert c.post(srv.url() + "/logout", headers=one).status_code == 401
            assert c.post(srv.url() + "/logout").status_code == 401
