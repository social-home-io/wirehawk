"""A handler learns that its client went away.

``ServerConfig(client_disconnect=ClientDisconnect.CANCEL)`` cancels the task of
an ``async def`` handler (aiohttp's ``handler_cancellation=True``), and
``Request.disconnected`` tells a handler of either form, in either execution
mode. The default stays as ``test_handler_disconnect.py`` describes it: nobody
is cancelled.
"""

from __future__ import annotations

import asyncio
import contextlib
import gc
import logging
import socket
import ssl
import tempfile
import threading
import time
import weakref
from collections.abc import AsyncIterator, Callable, Iterator
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import h2.config
import h2.connection
import h2.events
import h2.settings
import pytest
from wirehawk import _core
from wirehawk._runtime.bridge import LoopBridge
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient
from wirehawk.exceptions import ConnectionClosedError, ReadTimeout
from wirehawk.testing import make_mocked_async_request, make_mocked_sync_request
from wirehawk.web import (
    AccessLogConfig,
    AdoptedListenConfig,
    Application,
    AsyncRequest,
    AsyncServer,
    AsyncStreamResponse,
    ClientDisconnect,
    EventSourceResponse,
    ExecutionMode,
    FileResponse,
    HardenedServerConfig,
    HTTPRequestEntityTooLarge,
    ListenConfig,
    ProxyResponse,
    Request,
    Response,
    ServerConfig,
    ServerLimits,
    ServerTimeouts,
    StreamResponse,
    SyncRequest,
    UnixListenConfig,
)
from wirehawk.web._channel import AsyncChannel

HOLD = 4.0  # how long a handler works unless something stops it
SOON = 2.0  # within this, a disconnect has reached the handler
CANCEL = ClientDisconnect.CANCEL
CONTINUE = ClientDisconnect.CONTINUE


class Mark:
    """Lives in ``request.state``: gone when the request is."""


class Probe:
    """What the handlers saw."""

    def __init__(self) -> None:
        self.entered = threading.Event()
        self.cancelled = threading.Event()
        self.finished = threading.Event()  # the handler returned normally
        self.left = threading.Event()  # the handler is over, however
        self.saw_disconnect = threading.Event()  # Request.disconnected turned True
        self.cleanup: list[str] = []
        self.first_answer: bool | None = None
        self.marks: list[weakref.ref[Mark]] = []
        self.cancel_message: object = None
        self.entries = 0


def config(what: ClientDisconnect, **more: Any) -> ServerConfig:
    return ServerConfig(
        client_disconnect=what,
        access_log=AccessLogConfig(enabled=True),
        timeouts=ServerTimeouts(shutdown_grace=0.2),
        **more,
    )


def make_app(probe: Probe, what: ClientDisconnect, mode: ExecutionMode = ExecutionMode.AUTO) -> Application:
    """``/async*`` (unless THREADED) and ``/sync*`` handlers that work for HOLD seconds."""
    app = Application(config=config(what))

    async def waiting(request: AsyncRequest) -> Response:
        probe.entries += 1
        request.state["mark"] = mark = Mark()
        probe.marks.append(weakref.ref(mark))
        del mark
        probe.first_answer = request.disconnected if what is CONTINUE else None
        probe.entered.set()
        try:
            await asyncio.sleep(HOLD)
        except asyncio.CancelledError as exc:
            probe.cancel_message = exc.args[0] if exc.args else None
            probe.cancelled.set()
            raise
        finally:
            probe.cleanup.append("handler")
            probe.left.set()
        probe.finished.set()
        return Response(text="done")

    async def polling(request: AsyncRequest) -> Response:
        probe.first_answer = request.disconnected
        probe.entered.set()
        try:
            deadline = time.monotonic() + HOLD
            while time.monotonic() < deadline:
                if request.disconnected:
                    probe.saw_disconnect.set()
                    break
                await asyncio.sleep(0.01)
        except asyncio.CancelledError:
            probe.cancelled.set()
            raise
        finally:
            probe.left.set()
        probe.finished.set()
        return Response(text="done")

    @app.route("*", "/sync")
    def sync_polling(request: SyncRequest) -> Response:
        probe.first_answer = request.disconnected
        probe.entered.set()
        try:
            deadline = time.monotonic() + HOLD
            while time.monotonic() < deadline:
                if request.disconnected:
                    probe.saw_disconnect.set()
                    break
                time.sleep(0.01)
        finally:
            probe.left.set()
        probe.finished.set()
        return Response(text="done")

    if mode is not ExecutionMode.THREADED:
        app.add_route("*", "/async", waiting)
        app.add_route("*", "/async-poll", polling)
    return app


# ------------------------------------------------------------ the clients
@dataclass(frozen=True)
class Peer:
    """How a client leaves: ``run(srv, pki, path, probe)`` returns once it has."""

    run: Callable[..., None]
    tls: bool = False
    http3: bool = False


def _addr(srv) -> tuple[str, int]:
    a = srv.server.addresses[0]
    return a.host, a.port


def _tls_context(pki, alpn: list[str]) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=str(pki.ca))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_alpn_protocols(alpn)
    return ctx


def _connect(srv, pki, tls: bool, alpn: str) -> socket.socket:
    s = socket.create_connection(_addr(srv), timeout=5)
    if tls:
        s = _tls_context(pki, [alpn]).wrap_socket(s, server_hostname="localhost")
        assert s.selected_alpn_protocol() == alpn
    return s


def _reset(s: socket.socket) -> None:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")


def _h1_request(path: str, extra: str = "") -> bytes:
    return f"GET {path} HTTP/1.1\r\nHost: x\r\n{extra}\r\n".encode()


def _h1(leave: Callable[[socket.socket, Probe], None], tls: bool = False) -> Peer:
    def run(srv, pki, path: str, probe: Probe) -> None:
        s = _connect(srv, pki, tls, "http/1.1")
        try:
            s.sendall(_h1_request(path))
            assert probe.entered.wait(5)
            leave(s, probe)
        finally:
            s.close()

    return Peer(run, tls)


def _close(s: socket.socket, probe: Probe) -> None:
    pass  # the caller closes: FIN (TLS: without close_notify)


def _rst(s: socket.socket, probe: Probe) -> None:
    _reset(s)


def _half_close(s: socket.socket, probe: Probe) -> None:
    s.shutdown(socket.SHUT_WR)  # still reading the response
    assert probe.left.wait(HOLD + 5)


def _close_notify(s: socket.socket, probe: Probe) -> None:
    assert isinstance(s, ssl.SSLSocket)
    with contextlib.suppress(OSError):
        s.unwrap()  # close_notify, and the TCP connection stays
    assert probe.left.wait(HOLD + 5)


def _h2_open(srv, pki, path: str, tls: bool) -> tuple[socket.socket, h2.connection.H2Connection]:
    s = _connect(srv, pki, tls, "h2")
    conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
    conn.initiate_connection()
    scheme = "https" if tls else "http"
    head = [(":method", "GET"), (":path", path), (":scheme", scheme), (":authority", "x")]
    conn.send_headers(1, head, end_stream=True)
    s.sendall(conn.data_to_send())
    return s, conn


def _h2(reset_stream: bool, tls: bool = False) -> Peer:
    def run(srv, pki, path: str, probe: Probe) -> None:
        s, conn = _h2_open(srv, pki, path, tls)
        with s:
            assert probe.entered.wait(5)
            if reset_stream:  # the connection stays until the handler is over
                conn.reset_stream(1)
                s.sendall(conn.data_to_send())
                assert probe.left.wait(HOLD + 5)

    return Peer(run, tls)


def _h3(reset_stream: bool) -> Peer:
    def run(srv, pki, path: str, probe: Probe) -> None:
        async def go() -> None:
            cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=True, http_version=HTTPVersion.HTTP_3)
            client = AsyncClient(config=cfg)
            request = asyncio.ensure_future(client.get(srv.url(host="localhost") + path))
            try:
                assert await asyncio.to_thread(probe.entered.wait, 5)
                if reset_stream:  # the connection stays until the handler is over
                    request.cancel()
                    assert await asyncio.to_thread(probe.left.wait, HOLD + 5)
            finally:
                await client.close()  # CONNECTION_CLOSE
                request.cancel()
                with contextlib.suppress(BaseException):
                    await request

        asyncio.run(go())

    return Peer(run, tls=True, http3=True)


PEERS: dict[str, Peer] = {
    "h1-close": _h1(_close),
    "h1-reset": _h1(_rst),
    "h1-half-close": _h1(_half_close),
    "h1-tls-close": _h1(_close, tls=True),
    "h1-tls-close-notify": _h1(_close_notify, tls=True),
    "h2-reset-stream": _h2(reset_stream=True),
    "h2-close": _h2(reset_stream=False),
    "h2-tls-reset-stream": _h2(reset_stream=True, tls=True),
    "h2-tls-close": _h2(reset_stream=False, tls=True),
    "h3-reset-stream": _h3(reset_stream=True),
    "h3-close": _h3(reset_stream=False),
}


def start(serve, pki, app: Application, peer: Peer | None = None, mode: ExecutionMode = ExecutionMode.AUTO):
    tls = pki.server_tls() if peer is not None and peer.tls else None
    return serve(app, tls=tls, http3=peer is not None and peer.http3, mode=mode)


def dispatcher(srv):
    return srv.server._dispatcher


def settled(srv) -> bool:
    """No handler task is left, and nothing waits to be cancelled."""
    d = dispatcher(srv)
    deadline = time.monotonic() + 5
    left = lambda: d.tasks or d.cancellable.tasks or d.cancellable.ended  # noqa: E731
    while left() and time.monotonic() < deadline:
        time.sleep(0.01)
    return not left()


def access_lines(caplog) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.name == "wirehawk.access"]


def statuses(caplog) -> list[str]:
    """What the access log has where the status is: a number, or ``aborted``."""
    return [line.split('"')[2].split()[0] for line in access_lines(caplog)]


def web_lines(caplog) -> list[str]:
    """What the server logged about requests, apart from the access log."""
    return [r.getMessage() for r in caplog.records if r.name == "wirehawk.web" and "listening on" not in r.getMessage()]


def problems(caplog) -> list[str]:
    """Warnings and errors, including asyncio's "Task exception was never retrieved"."""
    return [f"{r.name}: {r.getMessage()}" for r in caplog.records if r.levelno >= logging.WARNING]


def wait_for(condition: Callable[[], bool], seconds: float = 5) -> bool:
    deadline = time.monotonic() + seconds
    while not condition() and time.monotonic() < deadline:
        time.sleep(0.01)
    return condition()


# ------------------------------------------------------------ configuration
def test_default_and_values():
    assert ServerConfig().client_disconnect is ClientDisconnect.CONTINUE
    # Whether to cancel depends on the handlers: the hardened profile leaves it to the application.
    assert HardenedServerConfig().client_disconnect is ClientDisconnect.CONTINUE
    assert HardenedServerConfig(client_disconnect=CANCEL).client_disconnect is CANCEL
    assert [m.value for m in ClientDisconnect] == ["continue", "cancel"]
    assert type(ClientDisconnect.CANCEL) is ClientDisconnect


@pytest.mark.parametrize("value", [True, "cancel", None, 1])
def test_only_a_member_is_accepted(value):
    with pytest.raises(TypeError, match="client_disconnect must be a ClientDisconnect"):
        ServerConfig(client_disconnect=value)


def test_cancel_is_allowed_with_def_handlers_and_in_threaded_mode(serve, pki):
    # A server-wide setting: an application with both kinds, or only blocking ones, starts.
    probe = Probe()
    for mode in ExecutionMode:
        with start(serve, pki, make_app(probe, CANCEL, mode), mode=mode) as srv:
            assert (getattr(dispatcher(srv), "gone", None) is not None) is (mode is ExecutionMode.AUTO)


# ------------------------------------------------------------ cancellation
@pytest.mark.parametrize("peer", PEERS)
def test_async_handler_is_cancelled(serve, pki, caplog, peer):
    caplog.set_level(logging.DEBUG)
    probe = Probe()
    with start(serve, pki, make_app(probe, CANCEL), PEERS[peer]) as srv:
        began = time.monotonic()
        PEERS[peer].run(srv, pki, "/async", probe)
        assert probe.cancelled.wait(SOON), "the handler was not cancelled"
        assert time.monotonic() - began < HOLD
        assert probe.left.wait(1)
        assert settled(srv)
    assert not probe.finished.is_set()
    assert probe.cleanup == ["handler"]
    assert probe.cancel_message == "client disconnected"
    assert statuses(caplog) == ["aborted"]
    told = [r for r in caplog.records if r.name == "wirehawk.web" and "client disconnected" in r.getMessage()]
    line = "Cancelled GET /async: client disconnected"
    assert [(r.levelno, r.getMessage()) for r in told] == [(logging.DEBUG, line)]
    assert problems(caplog) == []


@pytest.mark.parametrize("peer", PEERS)
def test_default_does_not_cancel_but_tells(serve, pki, caplog, peer):
    probe = Probe()
    with start(serve, pki, make_app(probe, CONTINUE), PEERS[peer]) as srv:
        PEERS[peer].run(srv, pki, "/async-poll", probe)
        assert probe.saw_disconnect.wait(SOON), "Request.disconnected stayed False"
        assert probe.finished.wait(1)
        assert settled(srv)
    assert probe.first_answer is False
    assert not probe.cancelled.is_set()
    assert problems(caplog) == []


@pytest.mark.parametrize("what", [CANCEL, CONTINUE], ids=["cancel", "continue"])
@pytest.mark.parametrize("mode", list(ExecutionMode), ids=["auto", "threaded"])
@pytest.mark.parametrize("peer", PEERS)
def test_def_handler_is_never_interrupted_but_told(serve, pki, caplog, peer, mode, what):
    probe = Probe()
    with start(serve, pki, make_app(probe, what, mode), PEERS[peer], mode) as srv:
        PEERS[peer].run(srv, pki, "/sync", probe)
        assert probe.saw_disconnect.wait(SOON), "Request.disconnected stayed False"
        assert probe.finished.wait(1), "the handler did not run to its end"
        if mode is ExecutionMode.AUTO:
            assert settled(srv)
    assert probe.first_answer is False
    assert problems(caplog) == []


@pytest.fixture
def sock_dir() -> Iterator[Path]:
    """A short directory: a socket path has room for about 100 bytes only, and macOS has long temporary ones."""
    with tempfile.TemporaryDirectory(prefix="wh-", ignore_cleanup_errors=True) as path:
        yield Path(path)


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="needs Unix domain sockets")
@pytest.mark.parametrize("path", ["/async", "/sync"])
def test_unix_listener(serve, pki, sock_dir, path):
    probe = Probe()
    with start(serve, pki, make_app(probe, CANCEL)) as srv:
        where = str(sock_dir / "s")
        srv.server.start_unix_listener(UnixListenConfig(path=where))
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.connect(where)
            s.sendall(_h1_request(path))
            assert probe.entered.wait(5)
        assert (probe.cancelled if path == "/async" else probe.saw_disconnect).wait(SOON)
        assert probe.left.wait(1)
        assert settled(srv)


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="needs Unix domain sockets")
def test_connection_closed_by_the_server_counts(serve, pki, sock_dir, caplog):
    """Stopping a listener closes its connections after the grace: their handlers have nobody to answer."""
    caplog.set_level(logging.DEBUG)
    probe = Probe()
    with start(serve, pki, make_app(probe, CANCEL)) as srv:
        where = str(sock_dir / "s")
        listener = srv.server.start_unix_listener(UnixListenConfig(path=where))
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.connect(where)
            s.sendall(_h1_request("/async"))
            assert probe.entered.wait(5)
            srv.server.stop_unix_listener(listener, grace=0.05)  # the client is still there
            assert probe.cancelled.wait(SOON)
        assert settled(srv)
    # Not the client's doing, and the log does not blame it.
    assert probe.cancel_message == "listener stopped"
    assert "Cancelled GET /async: listener stopped" in web_lines(caplog)
    assert statuses(caplog) == ["aborted"]
    assert problems(caplog) == []


@pytest.mark.skipif(not hasattr(socket, "socketpair"), reason="needs socket.socketpair()")
@pytest.mark.parametrize(
    ("stop", "cause"), [(False, "client disconnected"), (True, "listener stopped")], ids=["client", "listener"]
)
def test_adopted_listener(serve, pki, stop, cause):
    """A connection that the application handed over ends like any other, for either reason."""
    probe = Probe()
    with start(serve, pki, make_app(probe, CANCEL)) as srv:
        listener = srv.server.start_adopted_listener(AdoptedListenConfig(name="cloud"))
        mine, theirs = socket.socketpair()
        with mine:
            srv.server.adopt_connection(listener, theirs, remote_address="203.0.113.7")
            mine.sendall(_h1_request("/async"))
            assert probe.entered.wait(5)
            if stop:
                srv.server.stop_adopted_listener(listener, grace=0.05)
            else:
                mine.close()
            assert probe.cancelled.wait(SOON)
        assert probe.cancel_message == cause
        assert settled(srv)


@pytest.mark.parametrize(
    ("end", "cause"),
    [("close", "client disconnected"), ("eof", "client disconnected"), ("stop", "listener stopped")],
)
def test_sync_adopted_stream(serve, pki, end, cause):
    """The same without a socket: the application tells what its peer did."""
    probe = Probe()
    with start(serve, pki, make_app(probe, CANCEL)) as srv:
        listener = srv.server.start_adopted_listener(AdoptedListenConfig(name="cloud"))
        with srv.server.adopt_stream(listener, remote_address="203.0.113.7") as stream:
            stream.write(_h1_request("/async"))
            assert probe.entered.wait(5)
            if end == "close":
                stream.close()
            elif end == "eof":
                stream.write_eof()
            else:
                srv.server.stop_adopted_listener(listener, grace=0.05)
            assert probe.cancelled.wait(SOON)
        assert probe.cancel_message == cause
        assert settled(srv)


@pytest.mark.parametrize("entered", [True, False], ids=["running", "not-started"])
@pytest.mark.parametrize(
    ("end", "cause"),
    [("lost", "client disconnected"), ("eof", "client disconnected"), ("stop", "listener stopped")],
)
def test_async_adopted_stream(end, cause, entered):
    """Handler and connection share one thread here, also if the peer leaves before the handler began."""
    probe = Probe()

    async def main() -> None:
        listen = (ListenConfig(host="127.0.0.1", port=0),)
        server = AsyncServer(make_app(probe, CANCEL), config(CANCEL, listen=listen))
        await server.start()
        try:
            listener = await server.start_adopted_listener(AdoptedListenConfig(name="cloud"))
            stream = await server.adopt_stream(listener, remote_address="203.0.113.7")
            stream.connection_made(_Discard())
            stream.data_received(_h1_request("/async"))
            if entered:
                await _set(probe.entered)
            if end == "lost":
                stream.connection_lost(None)
            elif end == "eof":
                stream.eof_received()
            else:
                await server.stop_adopted_listener(listener, grace=0.0)
            await _set(probe.cancelled) if entered else await asyncio.sleep(0.3)
            assert not server._dispatcher.tasks
            assert not server._dispatcher.cancellable.tasks
            stream.connection_lost(None)
        finally:
            await server.stop()

    asyncio.run(main())
    assert not probe.finished.is_set()
    assert probe.cancelled.is_set() == probe.entered.is_set()
    if entered:
        assert probe.cancel_message == cause


class _Discard(asyncio.Transport):
    """A peer that takes everything."""

    def write(self, data: bytes) -> None:  # type: ignore[override]
        pass

    def pause_reading(self) -> None:
        pass

    def resume_reading(self) -> None:
        pass

    def close(self) -> None:
        pass

    def abort(self) -> None:
        pass


async def _set(event: threading.Event) -> None:
    async with asyncio.timeout(SOON):
        while not event.is_set():
            await asyncio.sleep(0.005)


def test_request_without_a_route_is_not_cancelled(serve, pki, caplog):
    # Only middlewares run for it: nothing of the application's waits for long, and they end by themselves.
    probe = Probe()

    async def slow(request: AsyncRequest, handler: Callable[..., Any]) -> Any:
        probe.entered.set()
        try:
            await asyncio.sleep(0.3)
            return await handler(request)
        except asyncio.CancelledError:
            probe.cancelled.set()
            raise
        finally:
            probe.left.set()

    app = Application(config=config(CANCEL), middlewares=[slow])

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        return Response(text="index")

    with start(serve, pki, app) as srv:
        PEERS["h1-close"].run(srv, pki, "/nowhere", probe)
        assert probe.left.wait(SOON)
        assert settled(srv)
    assert not probe.cancelled.is_set()
    assert problems(caplog) == []


def test_async_handler_can_poll_under_cancel_as_well(serve, pki):
    # Both at once: the task is cancelled, and whoever shields itself still sees the flag.
    probe = Probe()
    app = Application(config=config(CANCEL))
    seen: list[bool] = []

    @app.get("/")
    async def shielded(request: AsyncRequest) -> Response:
        async def work() -> None:
            await asyncio.sleep(0.3)
            seen.append(request.disconnected)
            probe.finished.set()

        job = asyncio.ensure_future(work())
        probe.entered.set()
        try:
            await asyncio.shield(job)
        except asyncio.CancelledError:
            probe.cancelled.set()
            await job  # finish what was begun, then go
            raise
        return Response(text="done")

    with start(serve, pki, app) as srv:
        PEERS["h1-close"].run(srv, pki, "/", probe)
        assert probe.cancelled.wait(SOON)
        assert probe.finished.wait(SOON)
        assert settled(srv)
    assert seen == [True]


# ------------------------------------------------------------ what counts as gone
@pytest.mark.parametrize("path", ["/async-poll", "/sync"])
@pytest.mark.parametrize("mode", list(ExecutionMode), ids=["auto", "threaded"])
def test_a_client_that_stays_is_not_reported(serve, pki, path, mode):
    if mode is ExecutionMode.THREADED and path != "/sync":
        pytest.skip("no async handlers in threaded mode")
    probe = Probe()
    app = Application(config=config(CONTINUE))
    kept: list[Request] = []

    def body(request: Request) -> Response:
        kept.append(request)
        probe.first_answer = request.disconnected
        return Response(text="done")

    if path == "/sync":

        @app.get(path)
        def sync_handler(request: SyncRequest) -> Response:
            time.sleep(0.2)
            assert not request.disconnected
            return body(request)

    else:

        @app.get(path)
        async def async_handler(request: AsyncRequest) -> Response:
            await asyncio.sleep(0.2)
            assert not request.disconnected
            return body(request)

    with start(serve, pki, app, mode=mode) as srv:
        with socket.create_connection(_addr(srv), timeout=5) as s:
            for _ in range(2):  # keep-alive: the watch must not break the next request
                s.sendall(_h1_request(path))
                assert b"done" in s.recv(65536)
        time.sleep(0.2)
        # The connection is closed now, after complete responses: no news.
        assert [r.disconnected for r in kept] == [False, False]
    assert [r.disconnected for r in kept] == [False, False]


@pytest.mark.parametrize("version", ["h1", "h2"])
def test_cancel_leaves_answered_requests_alone(serve, pki, caplog, version):
    """Handlers that suspend are watched; their normal end costs no cancellation and no log line."""
    caplog.set_level(logging.DEBUG)
    probe = Probe()
    app = Application(config=config(CANCEL))
    done: list[str] = []

    @app.get("/")
    async def handler(request: AsyncRequest) -> Response:
        try:
            await asyncio.sleep(0.01)
        except asyncio.CancelledError:
            probe.cancelled.set()
            raise
        done.append(request.path)
        return Response(text="done")

    async def go(url: str) -> None:
        cfg = ClientConfig(
            trust_env=False, http_version=HTTPVersion.HTTP_2 if version == "h2" else HTTPVersion.HTTP_1_1
        )
        async with AsyncClient(config=cfg) as c:
            for _ in range(20):
                assert (await c.get(url)).text == "done"
            results = await asyncio.gather(*(c.get(url) for _ in range(20)))
            assert [r.text for r in results] == ["done"] * 20

    with start(serve, pki, app) as srv:
        asyncio.run(go(srv.url() + "/"))
        assert settled(srv)
    assert len(done) == 40
    assert not probe.cancelled.is_set()
    assert not [r for r in caplog.records if "disconnected" in r.getMessage()]
    assert statuses(caplog) == ["200"] * 40
    assert problems(caplog) == []


def test_handler_that_finishes_at_once_is_not_watched(serve, pki, monkeypatch):
    # The common small request pays nothing: its task is done before anything is registered.
    app = Application(config=config(CANCEL))
    watched: list[object] = []

    @app.get("/")
    async def handler(request: AsyncRequest) -> Response:
        return Response(text="done")

    with start(serve, pki, app) as srv:
        d = dispatcher(srv)
        monkeypatch.setattr(d, "_watch", lambda request, task: watched.append(request))
        with socket.create_connection(_addr(srv), timeout=5) as s:
            s.sendall(_h1_request("/"))
            assert b"done" in s.recv(65536)
    assert watched == []


@pytest.mark.parametrize("what", [CANCEL, CONTINUE], ids=["cancel", "continue"])
def test_response_complete_then_client_leaves(serve, pki, what):
    """After ``write_eof()`` the handler owes nothing: it is not cancelled and not told."""
    probe = Probe()
    app = Application(config=config(what))
    answers: list[bool] = []

    @app.get("/")
    async def handler(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        await resp.write(b"all")
        await resp.write_eof()
        probe.entered.set()
        try:
            for _ in range(30):
                answers.append(request.disconnected)
                await asyncio.sleep(0.02)
        except asyncio.CancelledError:
            probe.cancelled.set()
            raise
        probe.finished.set()
        return resp

    with start(serve, pki, app) as srv:
        with socket.create_connection(_addr(srv), timeout=5) as s:
            s.sendall(_h1_request("/"))
            assert probe.entered.wait(5)
        assert probe.finished.wait(5)
        assert settled(srv)
    assert not probe.cancelled.is_set()
    assert not any(answers)


def test_aborted_request_is_not_reported(serve, pki):
    probe = Probe()
    app = Application(config=config(CANCEL))
    answers: list[bool] = []

    @app.get("/")
    async def handler(request: AsyncRequest) -> Response:
        await asyncio.sleep(0)
        request.abort()
        try:
            for _ in range(20):
                answers.append(request.disconnected)
                await asyncio.sleep(0.02)
        except asyncio.CancelledError:
            probe.cancelled.set()
            raise
        probe.finished.set()
        return Response(text="ignored")

    with start(serve, pki, app) as srv:
        with socket.create_connection(_addr(srv), timeout=5) as s:
            s.sendall(_h1_request("/"))
            assert s.recv(100) == b""  # dropped
        assert probe.finished.wait(5)
    assert not probe.cancelled.is_set()
    assert not any(answers)


# ------------------------------------------------------------ what the server ends itself
# A timeout or a limit is the server's doing: what the handler gets and what the log says names it,
# with CANCEL as with CONTINUE. The read or write that waited fails by itself in both.
SHORT = 0.5  # ServerTimeouts.write and body_read here
WRITE_TIMEOUT = "response write timeout"
BODY_TIMEOUT = "request body read timeout"
MEGABYTE = b"x" * (1024 * 1024)


class Got:
    """What ended the wait of one handler."""

    def __init__(self) -> None:
        self.entered = threading.Event()
        self.over = threading.Event()
        self.error: BaseException | None = None
        self.cancelling = -1  # of the handler's task when the error came
        self.told: bool | None = None  # Request.disconnected when the handler caught the error
        self.finished = False  # the handler went on to its end after that

    def failed(self, exc: BaseException) -> None:
        task = asyncio.current_task()
        assert task is not None
        self.error, self.cancelling = exc, task.cancelling()


def timeout_app(what: ClientDisconnect, got: dict[str, Got]) -> Application:
    timeouts = ServerTimeouts(write=SHORT, body_read=SHORT, shutdown_grace=0.2)
    app = Application(config=replace(config(what), timeouts=timeouts))

    def watched(path: str, method: str = "GET", **options: Any) -> Callable[..., Any]:
        """Register ``handler(request)``, and note what ended it."""

        def register(handler: Callable[[AsyncRequest], Any]) -> None:
            got[path] = mine = Got()

            async def wrapped(request: AsyncRequest) -> Any:
                mine.entered.set()
                try:
                    return await handler(request)
                except BaseException as exc:
                    mine.failed(exc)
                    raise
                finally:
                    mine.over.set()

            app.add_route(method, path, wrapped, **options)

        return register

    async def write(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        for _ in range(64):  # more than the buffers between here and a client that stopped reading hold
            await resp.write(MEGABYTE)
        return resp

    watched("/write")(write)

    @watched("/write-and-go-on")
    async def write_and_go_on(request: AsyncRequest) -> Response:
        assert not request.disconnected  # watches from here on, with CONTINUE too
        try:
            await write(request)
        except ConnectionClosedError as exc:
            mine = got["/write-and-go-on"]
            mine.failed(exc)
            mine.told = request.disconnected
            await asyncio.sleep(0.5)  # longer than the client takes to confirm the end of the stream
            mine.finished = True
        return Response()

    @watched("/write-in-a-task")
    async def write_in_a_task(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)

        async def feed() -> None:
            for _ in range(64):
                await resp.write(MEGABYTE)

        async with asyncio.TaskGroup() as group:
            group.create_task(feed())
        return resp

    @watched("/wait")
    async def wait(request: AsyncRequest) -> Response:
        await asyncio.sleep(3)  # longer than the timeout takes
        return Response(text="late")

    @watched("/read", "POST")
    async def read(request: AsyncRequest) -> Response:
        return Response(text=str(len(await request.read())))

    @watched("/read-patiently", "POST", body_read_timeout=30)
    async def read_patiently(request: AsyncRequest) -> Response:
        return Response(text=str(len(await request.read())))

    @watched("/small-upload", "POST", max_body_size=10)
    async def small_upload(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        await resp.write(b"started")
        await request.read()  # more than allowed, and too late for a 413
        return resp

    @watched("/large-head")
    async def large_head(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse(headers={"x-large": "a" * (128 * 1024)})  # more than HTTP/2 can send
        await resp.prepare(request)
        return resp

    @watched("/read-and-answer", "POST")
    async def read_and_answer(request: AsyncRequest) -> Response:
        try:
            await request.read()
        except ReadTimeout:
            return Response(status=422, text="too slow")
        return Response(text="read")

    return app


def _h1_upload(path: str) -> bytes:
    """The head and the first part of a body that never ends."""
    head = f"POST {path} HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
    return head.encode() + b"3e8\r\n" + b"a" * 1000 + b"\r\n"


def _h2_client(srv, requests: list[tuple[str, str]], *, window: int | None = None, rcvbuf: int | None = None):
    """An HTTP/2 connection with one stream per (method, path): 1, 3, ... A POST sends 1000 bytes and no end."""
    s = socket.socket()
    if rcvbuf is not None:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    s.settimeout(5)
    s.connect(_addr(srv))
    conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
    conn.initiate_connection()
    if window is not None:  # flow control never holds the server back: only the socket does
        conn.update_settings({h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: window})
        conn.increment_flow_control_window(window - 65535)
    for n, (method, path) in enumerate(requests):
        head = [(":method", method), (":path", path), (":scheme", "http"), (":authority", "x")]
        conn.send_headers(2 * n + 1, head, end_stream=method == "GET")
        if method != "GET":
            conn.send_data(2 * n + 1, b"a" * 1000)
    s.sendall(conn.data_to_send())
    return s, conn


def _h2_status(s: socket.socket, conn: h2.connection.H2Connection, seconds: float = 5) -> str | None:
    """The status of the first response, taking no body (the stream's window is never reopened)."""
    deadline = time.monotonic() + seconds
    s.settimeout(0.1)
    while time.monotonic() < deadline:
        try:
            data = s.recv(65536)
        except TimeoutError:
            continue
        except OSError:
            return None
        if not data:
            return None
        for event in conn.receive_data(data):
            if isinstance(event, h2.events.ResponseReceived):
                return dict(event.headers)[b":status"].decode()
        s.sendall(conn.data_to_send())
    return None


def stop_reading(serve, pki, app: Application, version: str, path: str, over: threading.Event) -> None:
    """GET ``path``, take the head of the response and nothing of its body until the handler is ``over``."""
    h3 = version == "h3"
    with serve(app, tls=pki.server_tls() if h3 else None, http3=h3) as srv:
        if version == "h1":
            with socket.create_connection(_addr(srv), timeout=5) as s:
                s.sendall(_h1_request(path))
                assert s.recv(1000).startswith(b"HTTP/1.1 200")
                assert over.wait(5)
        elif version == "h2":
            s, conn = _h2_client(srv, [("GET", path)])
            with s:
                assert _h2_status(s, conn) == "200"
                assert over.wait(5)  # the stream's window stays closed
        else:
            cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=True, http_version=HTTPVersion.HTTP_3)
            with SyncClient(config=cfg) as client, client.stream("GET", srv.url(host="localhost") + path) as resp:
                assert resp.status_code == 200
                assert over.wait(5)
        assert settled(srv)


@pytest.mark.parametrize("version", ["h1", "h2", "h3"])
@pytest.mark.parametrize("what", [CONTINUE, CANCEL], ids=["continue", "cancel"])
def test_write_timeout_fails_the_awaited_write(serve, pki, caplog, what, version):
    """No CancelledError beats the error of the write: the handler and the log get the cause."""
    caplog.set_level(logging.DEBUG)
    got: dict[str, Got] = {}
    app = timeout_app(what, got)
    stop_reading(serve, pki, app, version, "/write", got["/write"].over)
    mine = got["/write"]
    assert type(mine.error) is ConnectionClosedError
    assert str(mine.error) == WRITE_TIMEOUT
    assert mine.cancelling == 0
    assert web_lines(caplog) == [f"Aborted GET /write: {WRITE_TIMEOUT}"]
    assert statuses(caplog) == ["aborted"]
    assert problems(caplog) == []


@pytest.mark.parametrize("version", ["h1", "h2", "h3"])
@pytest.mark.parametrize("what", [CONTINUE, CANCEL], ids=["continue", "cancel"])
def test_handler_that_catches_the_write_timeout_goes_on(serve, pki, caplog, what, version):
    """It knows by then that the client is lost, and nothing cancels it later."""
    caplog.set_level(logging.DEBUG)
    got: dict[str, Got] = {}
    app = timeout_app(what, got)
    mine = got["/write-and-go-on"]
    stop_reading(serve, pki, app, version, "/write-and-go-on", mine.over)
    assert type(mine.error) is ConnectionClosedError, repr(mine.error)
    assert str(mine.error) == WRITE_TIMEOUT
    assert mine.told is True
    assert mine.finished
    assert mine.cancelling == 0
    assert not [m for m in web_lines(caplog) if m.startswith("Cancelled")]
    assert statuses(caplog) == ["aborted"]
    assert problems(caplog) == []


def test_write_timeout_cancels_a_handler_whose_task_awaits_something_else(serve, pki, caplog):
    """Here another task writes: the handler's own is cancelled, with the cause, and ends that task."""
    caplog.set_level(logging.DEBUG)
    got: dict[str, Got] = {}
    with serve(timeout_app(CANCEL, got)) as srv:
        with socket.create_connection(_addr(srv), timeout=5) as s:
            s.sendall(_h1_request("/write-in-a-task"))
            assert s.recv(1000).startswith(b"HTTP/1.1 200")
            assert got["/write-in-a-task"].over.wait(5)
        assert settled(srv)
    mine = got["/write-in-a-task"]
    assert type(mine.error) is asyncio.CancelledError
    assert mine.error.args == (WRITE_TIMEOUT,)
    assert web_lines(caplog) == [f"Cancelled GET /write-in-a-task: {WRITE_TIMEOUT}"]
    assert statuses(caplog) == ["aborted"]
    assert problems(caplog) == []


def test_loss_without_a_known_cause_blames_nobody(serve, pki, caplog):
    """The server ends an HTTP/2 connection for a protocol error: "connection closed", not "client disconnected"."""
    caplog.set_level(logging.DEBUG)
    probe = Probe()
    with start(serve, pki, make_app(probe, CANCEL)) as srv:
        s, _ = _h2_open(srv, pki, "/async", tls=False)
        with s:
            assert probe.entered.wait(5)
            s.sendall(b"\x00\x00\x04\x08\x00\x00\x00\x00\x00" + bytes(4))  # WINDOW_UPDATE by 0: PROTOCOL_ERROR
            assert probe.cancelled.wait(SOON)
            assert settled(srv)
    assert probe.cancel_message == "connection closed"
    assert web_lines(caplog) == ["Cancelled GET /async: connection closed"]
    assert statuses(caplog) == ["aborted"]
    assert problems(caplog) == []


@pytest.mark.parametrize("what", [CONTINUE, CANCEL], ids=["continue", "cancel"])
def test_write_timeout_of_the_connection(serve, pki, caplog, what):
    """An HTTP/2 client that stops reading the socket: every stream ends, whatever its handler awaits.

    The write and the body read fail by themselves. A handler that awaits
    something else is cancelled under CANCEL, with the cause, and is not told
    under CONTINUE.
    """
    caplog.set_level(logging.DEBUG)
    got: dict[str, Got] = {}
    with serve(timeout_app(what, got)) as srv:
        requests = [("GET", "/wait"), ("POST", "/read-patiently"), ("GET", "/write")]
        s, _ = _h2_client(srv, requests, window=2**31 - 1, rcvbuf=4096)
        with s:
            assert all(got[path].over.wait(8) for _, path in requests)  # nothing is read meanwhile
        assert settled(srv)
    for path in ("/write", "/read-patiently"):
        assert type(got[path].error) is ConnectionClosedError, path
        assert str(got[path].error) == WRITE_TIMEOUT
        assert got[path].cancelling == 0
    aborted = [f"Aborted GET /write: {WRITE_TIMEOUT}", f"Aborted POST /read-patiently: {WRITE_TIMEOUT}"]
    waiting = got["/wait"]
    if what is CANCEL:
        assert type(waiting.error) is asyncio.CancelledError
        assert waiting.error.args == (WRITE_TIMEOUT,)
        assert sorted(web_lines(caplog)) == sorted([*aborted, f"Cancelled GET /wait: {WRITE_TIMEOUT}"])
    else:
        assert waiting.error is None  # it worked to its end, for nobody
        assert sorted(web_lines(caplog)) == sorted(aborted)
    assert statuses(caplog) == ["aborted"] * 3
    assert problems(caplog) == []


@pytest.mark.parametrize(
    ("path", "error", "line"),
    [
        ("/small-upload", HTTPRequestEntityTooLarge, None),
        ("/large-head", ConnectionClosedError, "Aborted GET /large-head: stream reset (INTERNAL_ERROR)"),
    ],
)
@pytest.mark.parametrize("what", [CONTINUE, CANCEL], ids=["continue", "cancel"])
def test_stream_that_the_server_resets_fails_the_awaited_operation(serve, pki, caplog, what, path, error, line):
    """HTTP/2: a body over its limit after the response began, and a response head that can't be sent."""
    caplog.set_level(logging.DEBUG)
    got: dict[str, Got] = {}
    with serve(timeout_app(what, got)) as srv:
        s, conn = _h2_client(srv, [("POST" if path == "/small-upload" else "GET", path)])
        with s:
            _h2_status(s, conn, 1)
            assert got[path].over.wait(5)
            assert settled(srv)
    mine = got[path]
    assert type(mine.error) is error, repr(mine.error)
    assert mine.cancelling == 0
    assert not [m for m in web_lines(caplog) if m.startswith("Cancelled")]
    if line is not None:
        assert web_lines(caplog) == [line]
    assert statuses(caplog) == ["aborted"]
    assert problems(caplog) == []


@pytest.mark.parametrize("path", ["/read", "/read-and-answer"])
@pytest.mark.parametrize("version", ["h1", "h2"])
@pytest.mark.parametrize("what", [CONTINUE, CANCEL], ids=["continue", "cancel"])
def test_body_read_timeout_is_the_handlers_to_answer(serve, pki, caplog, what, version, path):
    """The connection stays: the read fails, and the client gets the handler's answer or a 408."""
    caplog.set_level(logging.DEBUG)
    got: dict[str, Got] = {}
    status = "408" if path == "/read" else "422"
    with serve(timeout_app(what, got)) as srv:
        if version == "h1":
            with socket.create_connection(_addr(srv), timeout=5) as s:
                s.sendall(_h1_upload(path))
                assert s.recv(1000).startswith(f"HTTP/1.1 {status}".encode())
        else:
            s, conn = _h2_client(srv, [("POST", path)])
            with s:
                assert _h2_status(s, conn) == status
        assert got[path].over.wait(5)
        assert settled(srv)
    mine = got[path]
    if path == "/read":
        assert type(mine.error) is ReadTimeout
        assert str(mine.error) == BODY_TIMEOUT
        assert mine.cancelling == 0
    else:
        assert mine.error is None
    assert web_lines(caplog) == []
    assert statuses(caplog) == [status]
    assert problems(caplog) == []


# ------------------------------------------------------------ HTTP/1.1 request bodies and pipelining
def _upload_app(probe: Probe, what: ClientDisconnect, read: int) -> Application:
    app = Application(config=config(what, limits=ServerLimits(body_high_water=64 * 1024)))

    @app.post("/async")
    async def upload(request: AsyncRequest) -> Response:
        got = 0
        while got < read:
            got += len(await request.content.read(read - got))
        probe.entered.set()
        try:
            await asyncio.sleep(HOLD)
        except asyncio.CancelledError:
            probe.cancelled.set()
            raise
        finally:
            probe.left.set()
        probe.finished.set()
        return Response(text="done")

    @app.post("/sync")
    def upload_sync(request: SyncRequest) -> Response:
        got = 0
        while got < read:
            got += len(request.content.read(read - got))
        probe.first_answer = request.disconnected
        probe.entered.set()
        deadline = time.monotonic() + HOLD
        while time.monotonic() < deadline:
            if request.disconnected:
                probe.saw_disconnect.set()
                break
            time.sleep(0.01)
        probe.left.set()
        probe.finished.set()
        return Response(text="done")

    return app


BODIES = {
    # name: (declared length, bytes sent, bytes the handler reads, extra header)
    "unread": (1_000_000, 10_000, 0, ""),
    "partly-read": (1_000_000, 230_000, 200_000, ""),  # less is left unread than body_high_water
    "complete-streamed": (500_000, 500_000, 500_000, ""),
    "complete-inline": (1000, 1000, 1000, ""),
    "expect-continue-unsent": (1_000_000, 0, 0, "Expect: 100-continue\r\n"),
}


@pytest.mark.parametrize("body", BODIES)
@pytest.mark.parametrize("path", ["/async", "/sync"])
def test_http1_close_during_and_after_the_body(serve, pki, body, path):
    declared, sent, read, extra = BODIES[body]
    probe = Probe()
    with start(serve, pki, _upload_app(probe, CANCEL, read)) as srv:
        with socket.create_connection(_addr(srv), timeout=5) as s:
            head = f"POST {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {declared}\r\n{extra}\r\n"
            s.sendall(head.encode() + b"x" * sent)
            assert probe.entered.wait(5)
        if path == "/async":
            assert probe.cancelled.wait(SOON), "the handler was not cancelled"
        else:
            assert probe.saw_disconnect.wait(SOON), "Request.disconnected stayed False"
            assert probe.first_answer is False
        assert settled(srv)


@pytest.mark.parametrize("path", ["/async", "/sync"])
def test_http1_upload_that_nobody_reads_hides_the_close(serve, pki, path):
    """The documented limit: with more of the body waiting than ``body_high_water``, nothing is read
    from the connection (backpressure), so its end is not seen before the handler reads."""
    probe = Probe()
    with start(serve, pki, _upload_app(probe, CANCEL, read=0)) as srv:
        with socket.create_connection(_addr(srv), timeout=5) as s:
            s.sendall(f"POST {path} HTTP/1.1\r\nHost: x\r\nContent-Length: 4000000\r\n\r\n".encode())
            assert probe.entered.wait(5)
            with contextlib.suppress(OSError):
                s.settimeout(0.5)
                s.sendall(b"x" * 3_000_000)  # more than the server takes
            time.sleep(0.3)
        assert not probe.left.wait(1.0)
        assert not probe.cancelled.is_set()
        assert not probe.saw_disconnect.is_set()


@pytest.mark.parametrize("path", ["/async", "/sync"])
def test_http1_pipelined_bytes_hide_the_close(serve, pki, path):
    """The documented limit: bytes after the request are the next request's. They wait unparsed, and
    nothing is read behind them, so the close that follows is not seen."""
    probe = Probe()
    with start(serve, pki, make_app(probe, CANCEL)) as srv:
        with socket.create_connection(_addr(srv), timeout=5) as s:
            s.sendall(_h1_request(path))
            assert probe.entered.wait(5)
            time.sleep(0.2)  # watched by now
            s.sendall(_h1_request(path))
            time.sleep(0.2)
        assert not probe.left.wait(1.0)
        assert not probe.cancelled.is_set()
        assert not probe.saw_disconnect.is_set()
        assert probe.entries <= 1  # the second request is not started meanwhile


def test_http1_pipelined_request_is_answered_after_a_watched_one(serve, pki):
    # The read that watches takes the next request's bytes: it is parsed and answered in its turn.
    app = Application(config=config(CANCEL))

    @app.get("/slow")
    async def slow(request: AsyncRequest) -> Response:
        await asyncio.sleep(0.3)
        return Response(text="slow")

    @app.get("/fast")
    async def fast(request: AsyncRequest) -> Response:
        return Response(text="fast")

    with start(serve, pki, app) as srv, socket.create_connection(_addr(srv), timeout=5) as s:
        s.sendall(_h1_request("/slow"))
        time.sleep(0.1)
        s.sendall(_h1_request("/fast") + _h1_request("/slow", "Connection: close\r\n"))
        data = b""
        while chunk := s.recv(65536):
            data += chunk
    bodies = [part.rsplit(b"\r\n\r\n", 1)[-1] for part in data.split(b"HTTP/1.1 200")[1:]]
    assert bodies == [b"slow", b"fast", b"slow"]


# ------------------------------------------------------------ middlewares, cleanup, suppression, background tasks
def test_middlewares_and_context_managers_unwind(serve, pki, caplog):
    probe = Probe()
    order: list[str] = []

    @contextlib.asynccontextmanager
    async def resource(name: str) -> AsyncIterator[None]:
        try:
            yield
        finally:
            await asyncio.sleep(0)  # cleanup may await
            order.append(name)

    async def outer(request: AsyncRequest, handler: Callable[..., Any]) -> Any:
        async with resource("outer"):
            return await handler(request)

    async def inner(request: AsyncRequest, handler: Callable[..., Any]) -> Any:
        try:
            return await handler(request)
        except asyncio.CancelledError:
            order.append("inner saw CancelledError")
            raise

    app = Application(config=config(CANCEL), middlewares=[outer, inner])

    @app.get("/")
    async def handler(request: AsyncRequest) -> Response:
        async with resource("handler"):
            probe.entered.set()
            await asyncio.sleep(HOLD)
        return Response(text="done")

    with start(serve, pki, app) as srv:
        PEERS["h1-close"].run(srv, pki, "/", probe)
        assert wait_for(lambda: len(order) == 3, SOON), order
        assert settled(srv)
    assert order == ["handler", "inner saw CancelledError", "outer"]
    assert problems(caplog) == []


def test_def_handler_behind_async_middlewares_is_not_cancelled(serve, pki, caplog):
    # Cancelling the middlewares would run their cleanup while the handler still works in its thread.
    probe = Probe()
    order: list[str] = []

    async def middleware(request: AsyncRequest, handler: Callable[..., Any]) -> Any:
        try:
            return await handler(request)
        except asyncio.CancelledError:
            order.append("cancelled")
            raise
        finally:
            order.append("middleware done")

    app = Application(config=config(CANCEL), middlewares=[middleware])

    @app.get("/")
    def handler(request: SyncRequest) -> Response:
        probe.entered.set()
        deadline = time.monotonic() + HOLD
        while not request.disconnected and time.monotonic() < deadline:
            time.sleep(0.01)
        time.sleep(0.2)
        order.append("handler done")
        return Response(text="done")

    with start(serve, pki, app) as srv:
        PEERS["h1-close"].run(srv, pki, "/", probe)
        assert wait_for(lambda: len(order) == 2, SOON + 1), order
        assert settled(srv)
    assert order == ["handler done", "middleware done"]
    assert problems(caplog) == []


def test_handler_that_suppresses_the_cancellation(serve, pki, caplog):
    """It is cancelled once. What it returns then has nobody to go to, and that is no error."""
    caplog.set_level(logging.DEBUG)
    probe = Probe()
    app = Application(config=config(CANCEL))

    @app.get("/")
    async def stubborn(request: AsyncRequest) -> Response:
        probe.entered.set()
        try:
            await asyncio.sleep(HOLD)
        except asyncio.CancelledError:
            probe.cancelled.set()
        await asyncio.sleep(0.3)  # not cancelled a second time
        probe.finished.set()
        return Response(text="too late")

    with start(serve, pki, app) as srv:
        PEERS["h1-close"].run(srv, pki, "/", probe)
        assert probe.cancelled.wait(SOON)
        assert probe.finished.wait(SOON)
        assert settled(srv)
    assert problems(caplog) == []
    assert len(access_lines(caplog)) == 1


def test_background_tasks_are_not_touched(serve, pki):
    probe = Probe()
    app = Application(config=config(CANCEL))
    background: list[asyncio.Task[None]] = []
    result: list[str] = []

    async def job() -> None:
        try:
            await asyncio.sleep(0.5)
            result.append("ran")
        except asyncio.CancelledError:
            result.append("cancelled")
            raise

    @app.get("/")
    async def handler(request: AsyncRequest) -> Response:
        background.append(asyncio.ensure_future(job()))
        probe.entered.set()
        try:
            await asyncio.sleep(HOLD)
        finally:
            probe.left.set()
        return Response(text="done")

    with start(serve, pki, app) as srv:
        PEERS["h1-close"].run(srv, pki, "/", probe)
        assert probe.left.wait(SOON)
        assert wait_for(lambda: bool(result), SOON)
    assert result == ["ran"]


def test_shutdown_cancellation_is_not_called_a_disconnect(serve, pki, caplog):
    caplog.set_level(logging.DEBUG)
    probe = Probe()
    with start(serve, pki, make_app(probe, CANCEL)) as srv, socket.create_connection(_addr(srv), timeout=5) as s:
        s.sendall(_h1_request("/async"))
        assert probe.entered.wait(5)
        srv.server.stop()  # the client is still there
        assert probe.cancelled.is_set()
    assert probe.cancel_message != "client disconnected"
    assert not [r for r in caplog.records if "Cancelled" in r.getMessage()]
    assert statuses(caplog) == ["aborted"]
    assert problems(caplog) == []


@pytest.mark.parametrize("leaves", [False, True], ids=["client-stays", "client-leaves-in-the-grace"])
def test_shutdown_cancels_once_and_lets_the_handler_clean_up(serve, pki, caplog, leaves):
    """The server closing the connection at the end of the grace is no second cancellation.

    A second one would land in the handler's cleanup and cut it short. While
    the server stops, only the shutdown cancels.
    """
    caplog.set_level(logging.DEBUG)
    probe = Probe()
    app = make_app(probe, CANCEL)
    cancellations: list[str] = []
    cleaned = threading.Event()

    @app.get("/careful")
    async def careful(request: AsyncRequest) -> Response:
        probe.entered.set()
        try:
            await asyncio.sleep(HOLD)
        except asyncio.CancelledError:
            cancellations.append("first")
            try:
                await asyncio.sleep(0.3)  # cleanup that waits: a second cancellation would end it
            except asyncio.CancelledError:
                cancellations.append("second")
                raise
            cleaned.set()
            raise
        return Response(text="never")

    with start(serve, pki, app) as srv, socket.create_connection(_addr(srv), timeout=5) as s:
        s.sendall(_h1_request("/careful"))
        assert probe.entered.wait(5)
        if leaves:
            stopper = threading.Thread(target=srv.server.stop)
            stopper.start()
            time.sleep(0.05)  # in the grace period (0.2 s)
            _reset(s)
            s.close()
            stopper.join(30)
            assert not stopper.is_alive()
        else:
            srv.server.stop()
        assert cleaned.is_set()
    assert cancellations == ["first"]
    assert not [r for r in caplog.records if "Cancelled" in r.getMessage()]
    assert statuses(caplog) == ["aborted"]
    assert problems(caplog) == []


def test_request_is_released_without_the_garbage_collector(serve, pki):
    """Neither the watch nor the cancellation keeps the request (and its native exchange) in a cycle."""
    probe = Probe()
    app = make_app(probe, CANCEL)

    @app.get("/answered")
    async def answered(request: AsyncRequest) -> Response:
        request.state["mark"] = mark = Mark()
        probe.marks.append(weakref.ref(mark))
        del mark
        await asyncio.sleep(0.05)  # watched
        return Response(text="done")

    with start(serve, pki, app) as srv:
        gc.collect()
        gc.disable()
        try:
            PEERS["h1-close"].run(srv, pki, "/async", probe)
            assert probe.cancelled.wait(SOON)
            with socket.create_connection(_addr(srv), timeout=5) as s:
                s.sendall(_h1_request("/answered"))
                assert b"done" in s.recv(65536)
            assert settled(srv)
            assert len(probe.marks) == 2
            assert wait_for(lambda: probe.marks[0]() is None, 2), "the cancelled request is still referenced"
            assert wait_for(lambda: probe.marks[1]() is None, 2), "the answered request is still referenced"
        finally:
            gc.enable()


# ------------------------------------------------------------ responses under way
def _stream_app(probe: Probe, what: ClientDisconnect, tmp_path) -> Application:
    app = Application(config=config(what))
    big = tmp_path / "big.bin"
    big.write_bytes(b"x" * (64 * 1024 * 1024))

    @app.get("/stream")
    async def stream(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        await resp.write(b"first")
        probe.entered.set()
        try:
            await asyncio.sleep(HOLD)  # between two writes
            await resp.write(b"second")
        except asyncio.CancelledError:
            probe.cancelled.set()
            raise
        finally:
            probe.left.set()
        return resp

    async def events() -> AsyncIterator[str]:
        try:
            yield "first"
            probe.entered.set()
            await asyncio.sleep(HOLD)
            yield "second"
        except asyncio.CancelledError:
            probe.cancelled.set()
            raise
        finally:
            probe.left.set()

    @app.get("/sse")
    async def sse(request: AsyncRequest) -> StreamResponse:
        return EventSourceResponse(events())

    async def chunks() -> AsyncIterator[bytes]:
        try:
            yield b"first"
            probe.entered.set()
            await asyncio.sleep(HOLD)
            yield b"second"
        except asyncio.CancelledError:
            probe.cancelled.set()
            raise
        finally:
            probe.left.set()

    @app.get("/generator")
    async def generator(request: AsyncRequest) -> StreamResponse:
        return StreamResponse(content=chunks())

    @app.get("/file")
    async def file(request: AsyncRequest) -> StreamResponse:
        await asyncio.sleep(0)  # watched
        probe.entered.set()
        return FileResponse(big)

    return app


@pytest.mark.parametrize("path", ["/stream", "/sse", "/generator"])
@pytest.mark.parametrize("peer", ["h1-close", "h2-reset-stream", "h3-reset-stream"])
def test_streaming_handler_is_cancelled_between_writes(serve, pki, caplog, tmp_path, path, peer):
    """It need not wait for a write to fail: the wait between two events ends at once."""
    caplog.set_level(logging.DEBUG)
    probe = Probe()
    with start(serve, pki, _stream_app(probe, CANCEL, tmp_path), PEERS[peer]) as srv:
        began = time.monotonic()
        PEERS[peer].run(srv, pki, path, probe)
        assert probe.cancelled.wait(SOON), "the stream was not cancelled"
        assert probe.left.wait(1)
        assert time.monotonic() - began < HOLD
        assert settled(srv)
    assert problems(caplog) == []
    assert statuses(caplog) == ["aborted"]


@pytest.mark.parametrize("what", [CANCEL, CONTINUE], ids=["cancel", "continue"])
def test_file_response_cut_off_by_the_client(serve, pki, caplog, tmp_path, what):
    """A file is handed over as a whole: its failed write ends the request, as without cancellation."""
    caplog.set_level(logging.DEBUG)
    probe = Probe()
    with start(serve, pki, _stream_app(probe, what, tmp_path)) as srv:
        with socket.create_connection(_addr(srv), timeout=5) as s:
            s.sendall(_h1_request("/file"))
            assert probe.entered.wait(5)
            assert s.recv(1000)
            _reset(s)
        assert settled(srv)
    assert problems(caplog) == []
    assert len(access_lines(caplog)) == 1


@pytest.mark.parametrize("what", [CANCEL, CONTINUE], ids=["cancel", "continue"])
def test_proxied_response_stops_with_its_client(serve, pki, caplog, what):
    probe = Probe()
    upstream = Application()
    upstream_left = threading.Event()

    @upstream.get("/")
    async def slow(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        await resp.write(b"first")
        probe.entered.set()
        try:
            for _ in range(int(HOLD / 0.05)):
                await asyncio.sleep(0.05)
                await resp.write(b"more")
        except Exception:
            upstream_left.set()
            raise
        return resp

    with serve(upstream) as up:
        app = Application(config=config(what))
        clients: list[AsyncClient] = []

        @app.get("/")
        async def proxy(request: AsyncRequest) -> StreamResponse:
            if not clients:
                clients.append(AsyncClient(config=ClientConfig(trust_env=False)))
            return ProxyResponse(clients[0], up.url() + "/")

        with start(serve, pki, app) as srv:
            with socket.create_connection(_addr(srv), timeout=5) as s:
                s.sendall(_h1_request("/"))
                assert probe.entered.wait(5)
                assert s.recv(1000)
            assert upstream_left.wait(SOON), "the upstream request went on"
            assert settled(srv)
    assert [m for m in problems(caplog) if "upstream" not in m] == []


# ------------------------------------------------------------ WebSockets
@pytest.mark.parametrize("what", [CANCEL, CONTINUE], ids=["cancel", "continue"])
def test_websocket_reports_its_own_end(serve, pki, caplog, what):
    """After the upgrade the session tells the handler: no cancellation, and ``disconnected`` stays False."""
    probe = Probe()
    app = Application(config=config(what))
    seen: list[object] = []

    @app.websocket("/ws")
    async def ws_handler(request: AsyncRequest) -> None:
        await asyncio.sleep(0.05)  # watched before the upgrade
        ws = await request.websocket()
        probe.entered.set()
        try:
            async for message in ws:
                seen.append(message.data)
            seen.append(request.disconnected)
            await asyncio.sleep(0.2)
            seen.append(request.disconnected)
        except asyncio.CancelledError:
            probe.cancelled.set()
            raise
        probe.finished.set()

    async def go(url: str) -> None:
        async with AsyncClient(config=ClientConfig(trust_env=False)) as c:
            ws = await c.websocket(url)
            await ws.send_text("hello")
            assert await asyncio.to_thread(probe.entered.wait, 5)
            await asyncio.sleep(0.1)
            ws.abort()  # the connection drops without a close frame

    with start(serve, pki, app) as srv:
        asyncio.run(go(srv.url().replace("http", "ws") + "/ws"))
        assert probe.finished.wait(SOON)
        assert settled(srv)
    assert not probe.cancelled.is_set()
    assert seen == ["hello", False, False]


def test_websocket_handler_is_cancelled_before_the_upgrade(serve, pki):
    probe = Probe()
    app = Application(config=config(CANCEL))

    @app.websocket("/ws")
    async def ws_handler(request: AsyncRequest) -> None:
        probe.entered.set()
        try:
            await asyncio.sleep(HOLD)  # deciding whether to accept
        except asyncio.CancelledError:
            probe.cancelled.set()
            raise
        await request.websocket()

    with start(serve, pki, app) as srv:
        with socket.create_connection(_addr(srv), timeout=5) as s:
            s.sendall(
                _h1_request(
                    "/ws",
                    "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
                )
            )
            assert probe.entered.wait(5)
        assert probe.cancelled.wait(SOON)
        assert settled(srv)


# ------------------------------------------------------------ races
@pytest.mark.parametrize("peer", ["h1", "h2"])
def test_disconnects_racing_with_answers(serve, pki, caplog, peer):
    """Clients that leave just as the handler answers: every task ends, one way or the other."""
    caplog.set_level(logging.DEBUG)
    app = Application(config=config(CANCEL))
    outcomes = {"done": 0, "cancelled": 0}
    entered = threading.Semaphore(0)

    @app.get("/{delay}")
    async def handler(request: AsyncRequest) -> Response:
        entered.release()
        try:
            await asyncio.sleep(int(request.match_info["delay"]) / 10000)
        except asyncio.CancelledError:
            outcomes["cancelled"] += 1
            raise
        outcomes["done"] += 1
        return Response(text="done")

    rounds = 150
    with start(serve, pki, app) as srv:
        for i in range(rounds):
            delay = i % 15  # 0 .. 1.4 ms
            if peer == "h1":
                s = socket.create_connection(_addr(srv), timeout=5)
                s.sendall(_h1_request(f"/{delay}"))
            else:
                s, _ = _h2_open(srv, pki, f"/{delay}", tls=False)
            assert entered.acquire(timeout=5)
            time.sleep((i % 7) / 5000)  # 0 .. 1.2 ms
            if i % 2:
                _reset(s)
            s.close()
        assert settled(srv)
        assert wait_for(lambda: sum(outcomes.values()) == rounds)
        # The server still answers.
        with socket.create_connection(_addr(srv), timeout=5) as s:
            s.sendall(_h1_request("/0"))
            assert b"done" in s.recv(65536)
    assert sum(outcomes.values()) == rounds + 1
    assert problems(caplog) == []
    assert len(access_lines(caplog)) == rounds + 1


@pytest.mark.parametrize("mode", list(ExecutionMode), ids=["auto", "threaded"])
def test_polling_races_with_the_end_of_the_exchange(serve, pki, caplog, mode):
    """Threads that ask while the exchange ends, and after: no error, and never True for a complete answer."""
    app = Application(config=config(CONTINUE))
    wrong: list[str] = []
    threads: list[threading.Thread] = []

    @app.get("/")
    def handler(request: SyncRequest) -> Response:
        def ask() -> None:
            for _ in range(200):
                if request.disconnected:
                    wrong.append("reported")
                    return

        thread = threading.Thread(target=ask)
        threads.append(thread)
        thread.start()
        return Response(text="done")

    with start(serve, pki, app, mode=mode) as srv, socket.create_connection(_addr(srv), timeout=5) as s:
        for _ in range(50):
            s.sendall(_h1_request("/"))
            assert b"done" in s.recv(65536)
        for thread in threads:
            thread.join()
    assert wrong == []
    assert problems(caplog) == []


def test_many_watched_requests_on_one_http2_connection(serve, pki, caplog):
    """Streams are told apart: resetting some cancels exactly their handlers."""
    app = Application(config=config(CANCEL))
    outcomes: dict[str, str] = {}
    entered = threading.Semaphore(0)

    @app.get("/{name}")
    async def handler(request: AsyncRequest) -> Response:
        name = request.match_info["name"]
        entered.release()
        try:
            await asyncio.sleep(0.6)
        except asyncio.CancelledError:
            outcomes[name] = "cancelled"
            raise
        outcomes[name] = "done"
        return Response(text=name)

    with start(serve, pki, app) as srv:
        s = socket.create_connection(_addr(srv), timeout=5)
        conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
        conn.initiate_connection()
        ids = list(range(1, 41, 2))
        for sid in ids:
            head = [(":method", "GET"), (":path", f"/{sid}"), (":scheme", "http"), (":authority", "x")]
            conn.send_headers(sid, head, end_stream=True)
        s.sendall(conn.data_to_send())
        for _ in ids:
            assert entered.acquire(timeout=5)
        for sid in ids[::2]:
            conn.reset_stream(sid)
        s.sendall(conn.data_to_send())
        assert wait_for(lambda: len(outcomes) == len(ids), 5)
        s.close()
        assert settled(srv)
    assert outcomes == {str(sid): "cancelled" if i % 2 == 0 else "done" for i, sid in enumerate(ids)}
    assert problems(caplog) == []


# ------------------------------------------------------------ both request classes have it
def test_property_is_on_the_base_class():
    assert isinstance(Request.__dict__["disconnected"], property)
    assert "disconnected" not in AsyncRequest.__dict__
    assert "disconnected" not in SyncRequest.__dict__


def test_native_hook_needs_the_loop_bridge():
    """Worker threads have no loop to call the hook on: the engine refuses the combination."""
    engine = _core.new_engine(1)
    try:
        hook = _core.DisconnectHook(_core.Bridge(), lambda ex: None)
        with pytest.raises(ValueError, match="on_disconnect requires a bridge"):
            _core.Server(engine, ServerConfig().to_native(), lambda ex: None, None, on_disconnect=hook)
    finally:
        engine.stop()


# ------------------------------------------------------------ Request.wait_disconnected()
def waiting_app(probe: Probe, what: ClientDisconnect, mode: ExecutionMode = ExecutionMode.AUTO) -> Application:
    """Handlers that wait for the client's leaving, and for nothing else."""
    app = Application(config=config(what))

    async def wait_async(request: AsyncRequest) -> Response:
        probe.entered.set()
        try:
            if await request.wait_disconnected(timeout=HOLD):
                assert request.disconnected
                probe.saw_disconnect.set()
        finally:
            probe.left.set()
        return Response(text="done")

    @app.route("*", "/sync")
    def wait_sync(request: SyncRequest) -> Response:
        probe.entered.set()
        try:
            if request.wait_disconnected(timeout=HOLD):
                assert request.disconnected
                probe.saw_disconnect.set()
        finally:
            probe.left.set()
        return Response(text="done")

    if mode is not ExecutionMode.THREADED:
        app.add_route("*", "/async", wait_async)
    return app


@pytest.mark.parametrize("peer", PEERS)
def test_async_handler_waits_for_the_disconnect(serve, pki, caplog, peer):
    probe = Probe()
    with start(serve, pki, waiting_app(probe, CONTINUE), PEERS[peer]) as srv:
        PEERS[peer].run(srv, pki, "/async", probe)
        assert probe.saw_disconnect.wait(SOON), "the wait did not end"
        assert settled(srv)
    assert problems(caplog) == []


@pytest.mark.parametrize("what", [CANCEL, CONTINUE], ids=["cancel", "continue"])
@pytest.mark.parametrize("mode", list(ExecutionMode), ids=["auto", "threaded"])
@pytest.mark.parametrize("peer", PEERS)
def test_def_handler_waits_for_the_disconnect(serve, pki, caplog, peer, mode, what):
    probe = Probe()
    with start(serve, pki, waiting_app(probe, what, mode), PEERS[peer], mode) as srv:
        PEERS[peer].run(srv, pki, "/sync", probe)
        assert probe.saw_disconnect.wait(SOON), "the wait did not end"
    assert problems(caplog) == []


def test_waiting_does_not_take_the_cancellation_away(serve, pki, caplog):
    # Both watch the exchange: the server's hook for CANCEL, and a task of the handler.
    probe = Probe()
    app = Application(config=config(CANCEL))
    seen: list[bool] = []
    told = threading.Event()

    async def watch(request: AsyncRequest) -> None:
        seen.append(await request.wait_disconnected())
        told.set()

    @app.get("/async")
    async def handler(request: AsyncRequest) -> Response:
        task = asyncio.create_task(watch(request))
        await asyncio.sleep(0)
        probe.entered.set()
        try:
            await asyncio.sleep(HOLD)
        except asyncio.CancelledError:
            probe.cancelled.set()
            raise
        finally:
            probe.left.set()
            await asyncio.wait([task], timeout=1)
        return Response()

    with start(serve, pki, app) as srv:
        PEERS["h1-close"].run(srv, pki, "/async", probe)
        assert probe.cancelled.wait(SOON)
        assert told.wait(SOON)
    assert seen == [True]


class End:
    """How a handler is done with its response."""

    RESPOND, STREAM, ABORT = "respond", "stream", "abort"


@pytest.mark.parametrize("how", [End.RESPOND, End.STREAM, End.ABORT])
@pytest.mark.parametrize("watch_first", [True, False], ids=["before", "after"])
def test_async_wait_ends_with_the_response(serve, how, watch_first):
    """It doesn't wait on for the end of a connection that stays open."""
    app = Application()
    answers: list[bool] = []
    waits: list[asyncio.Task[bool]] = []
    told = threading.Event()

    def done(task: asyncio.Task[bool]) -> None:
        answers.append(task.result())
        told.set()

    def watch(request: AsyncRequest) -> None:
        waits.append(asyncio.create_task(request.wait_disconnected()))
        waits[0].add_done_callback(done)

    @app.get("/")
    async def handler(request: AsyncRequest) -> StreamResponse:
        if watch_first:
            watch(request)
            await asyncio.sleep(0)
        if how == End.ABORT:
            request.abort()
            result: StreamResponse = Response()
        elif how == End.STREAM:
            result = AsyncStreamResponse()
            await result.prepare(request)
            await result.write("x")
            await result.write_eof()
        else:
            result = Response(text="x")
        if not watch_first:
            asyncio.get_running_loop().call_later(0.05, watch, request)
        return result

    with serve(app) as srv, socket.create_connection(_addr(srv), timeout=5) as s:
        s.sendall(_h1_request("/"))
        assert told.wait(SOON), "the wait went on"
        assert answers == [False]


@pytest.mark.parametrize("mode", list(ExecutionMode), ids=["auto", "threaded"])
def test_sync_wait_ends_with_the_response(serve, mode):
    app = Application()
    answers: list[bool] = []
    threads: list[threading.Thread] = []

    @app.get("/")
    def handler(request: SyncRequest) -> Response:
        threads.extend(
            threading.Thread(target=lambda: answers.append(request.wait_disconnected()), daemon=True) for _ in range(3)
        )
        for thread in threads:
            thread.start()
        time.sleep(0.05)
        return Response(text="x")

    with serve(app, mode=mode) as srv, socket.create_connection(_addr(srv), timeout=5) as s:
        s.sendall(_h1_request("/"))
        assert s.recv(100).startswith(b"HTTP/1.1 200")
        for thread in threads:
            thread.join(SOON)
        assert answers == [False] * 3


def test_wait_ends_when_a_websocket_is_accepted(serve):
    app = Application()
    answers: list[bool] = []

    @app.get("/")
    async def handler(request: AsyncRequest):
        task = asyncio.create_task(request.wait_disconnected())
        await asyncio.sleep(0)
        ws = await request.websocket()
        answers.append(await asyncio.wait_for(task, SOON))
        await ws.close()
        return ws

    with serve(app) as srv, SyncClient(config=ClientConfig(trust_env=False)) as client:
        with client.websocket(srv.url() + "/") as ws:
            assert ws.receive().close_code == 1000
    assert answers == [False]


def test_waits_that_give_up_disturb_no_other(serve):
    app = Application()
    answers: list[object] = []

    @app.get("/")
    async def handler(request: AsyncRequest) -> Response:
        gone = 0
        began = time.monotonic()
        answers.append(await request.wait_disconnected(timeout=0.05))
        answers.append(0.04 < time.monotonic() - began < 2)
        for _ in range(20):
            gone += await request.wait_disconnected(timeout=0.001)
        gave_up = asyncio.create_task(request.wait_disconnected())
        stays = asyncio.create_task(request.wait_disconnected(timeout=0.1))
        await asyncio.sleep(0.01)
        gave_up.cancel()
        answers.append((await asyncio.gather(gave_up, stays, return_exceptions=True))[1])
        answers.append((gave_up.cancelled(), gone))
        return Response(text="ok")

    @app.get("/sync")
    def blocking(request: SyncRequest) -> Response:
        began = time.monotonic()
        answers.append(request.wait_disconnected(timeout=0.05))
        answers.append(0.04 < time.monotonic() - began < 2)
        return Response(text="ok")

    with serve(app) as srv, SyncClient(config=ClientConfig(trust_env=False)) as client:
        assert client.get(srv.url() + "/").text == "ok"
        assert answers == [False, True, False, (True, 0)]
        answers.clear()
        assert client.get(srv.url() + "/sync").text == "ok"
        assert answers == [False, True]


@pytest.mark.parametrize("timeout", [0, -1, float("nan"), float("inf"), True, "1"])
def test_wait_checks_its_timeout(timeout):
    wrong = TypeError if isinstance(timeout, (bool, str)) else ValueError
    with pytest.raises(wrong, match="timeout must be a"):
        make_mocked_sync_request("GET", "/").wait_disconnected(timeout)
    with pytest.raises(wrong, match="timeout must be a"):
        asyncio.run(make_mocked_async_request("GET", "/").wait_disconnected(timeout))


@pytest.mark.parametrize("gone", [True, False])
def test_mocked_requests_answer_at_once(gone):
    assert make_mocked_sync_request("GET", "/", disconnected=gone).wait_disconnected() is gone
    assert asyncio.run(make_mocked_async_request("GET", "/", disconnected=gone).wait_disconnected()) is gone


def test_server_stop_ends_the_wait(serve):
    """What the server ends itself leaves nobody to answer either."""
    app = Application(config=config(CONTINUE))
    probe = Probe()
    answers: list[bool] = []

    @app.get("/")
    def handler(request: SyncRequest) -> Response:
        probe.entered.set()
        answers.append(request.wait_disconnected())
        probe.left.set()
        return Response()

    with serve(app) as srv:
        s = socket.create_connection(_addr(srv), timeout=5)
        s.sendall(_h1_request("/"))
        assert probe.entered.wait(5)
    assert probe.left.wait(SOON)
    assert answers == [True]
    s.close()


@pytest.mark.parametrize("kind", ["async", "def"])
def test_a_wait_sees_the_client_leave_during_a_proxied_response(serve, kind):
    """As ``disconnected`` does: the relay drops the exchange then, which is no answer of the application's."""
    seen: list[tuple[bool, bool]] = []
    told, more = threading.Event(), threading.Event()
    clients: list[AsyncClient | SyncClient] = []
    upstream, app = Application(), Application()

    @upstream.get("/")
    def endless(_request: SyncRequest) -> StreamResponse:
        def chunks():
            yield b"first"
            more.wait(10)
            yield b"last"

        return StreamResponse(content=chunks())

    if kind == "async":
        tasks: list[asyncio.Task[None]] = []

        async def watch(request: AsyncRequest) -> None:
            left = await request.wait_disconnected(timeout=10)
            seen.append((left, request.disconnected))
            told.set()

        @app.get("/")
        async def handler(request: AsyncRequest) -> ProxyResponse:
            clients.append(AsyncClient())
            tasks.append(asyncio.create_task(watch(request)))
            await asyncio.sleep(0)
            return ProxyResponse(clients[0], up.url() + "/")

    else:

        @app.get("/")
        def sync_handler(request: SyncRequest) -> ProxyResponse:
            def watch() -> None:
                left = request.wait_disconnected(timeout=10)
                seen.append((left, request.disconnected))
                told.set()

            clients.append(SyncClient())
            threading.Thread(target=watch).start()
            return ProxyResponse(clients[0], up.url() + "/")

    with serve(upstream) as up, serve(app) as srv:
        with socket.create_connection(_addr(srv), timeout=10) as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            data = b""
            while b"first" not in data:
                data += s.recv(4096)
        assert told.wait(5)
        more.set()
    assert seen == [(True, True)]


async def test_a_wait_that_could_not_begin_leaves_nothing_to_wait_for() -> None:
    """The next call asks the engine again: nobody would ever end the wait of the first."""

    class Engine:
        calls = 0

        def wait_disconnected(self, _bridge: Any, future: asyncio.Future[bool]) -> None:
            self.calls += 1
            if self.calls == 1:
                raise MemoryError
            future.set_result(True)

    engine: Any = Engine()
    channel = AsyncChannel(engine, LoopBridge(asyncio.get_running_loop()))
    with pytest.raises(MemoryError):
        await channel.wait_disconnected(HOLD)
    assert await channel.wait_disconnected(HOLD) is True
