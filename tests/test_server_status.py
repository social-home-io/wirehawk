"""``Server.status()``: what a running server and its native core are doing."""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import json
import os
import socket
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from wirehawk import __version__, _core
from wirehawk.client import AsyncClient, ClientConfig, SyncClient
from wirehawk.testing import make_mocked_sync_request
from wirehawk.web import (
    AdoptedListenConfig,
    Application,
    AsyncRequest,
    AsyncServer,
    ExecutionConfig,
    ExecutionMode,
    IoThreadScaling,
    ListenConfig,
    ListenerKind,
    Request,
    Response,
    Server,
    ServerConfig,
    ServerLimits,
    ServerState,
    ServerStatus,
    SyncRequest,
    SyncServer,
    UnixListenConfig,
    config,
)

AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
modes = pytest.mark.parametrize("mode", [AUTO, THREADED])


@pytest.fixture
def client():
    with SyncClient(config=ClientConfig(trust_env=False)) as c:
        yield c


def eventually(check: Callable[[], bool]) -> None:
    end = time.monotonic() + 5
    while not check():
        assert time.monotonic() < end
        time.sleep(0.005)


def port_of(srv: Any) -> int:
    return srv.server.addresses[0].port


def server_config(mode: ExecutionMode = AUTO, limits: ServerLimits | None = None, **execution: Any) -> ServerConfig:
    return ServerConfig(
        listen=(ListenConfig(host="127.0.0.1", port=0),),
        execution=ExecutionConfig(mode=mode, **execution),
        limits=limits or ServerLimits(),
    )


# ------------------------------------------------------------------ the states
def check_stopped(status: ServerStatus) -> None:
    assert status.state is ServerState.STOPPED
    assert (status.uptime, status.listeners) == (None, ())
    assert (status.connections.open, status.connections.admitted, status.websockets.open) == (0, 0, 0)
    assert (status.io_threads.configured, status.io_threads.active) == (3, 0)
    assert (status.handler_threads.threads, status.handler_threads.busy, status.handler_threads.queued) == (5, 0, 0)


@modes
def test_the_life_of_a_sync_server(mode) -> None:
    seen: list[ServerStatus] = []
    app = Application()
    app.on_startup.append(lambda app: seen.append(server.status()))
    app.on_shutdown.append(lambda app: seen.append(server.status()))
    server = SyncServer(app, server_config(mode, io_threads=3, handler_threads=5))
    check_stopped(server.status())
    for _ in range(2):
        server.start()
        try:
            status = server.status()
            assert status.state is ServerState.RUNNING and type(status.state) is ServerState
            assert status.mode is mode
            assert status.pid == os.getpid()
            assert status.uptime is not None and 0 <= status.uptime < 5
        finally:
            server.stop()
        check_stopped(server.status())
    assert [status.state for status in seen] == [ServerState.STARTING, ServerState.STOPPING] * 2


@modes
async def test_the_life_of_an_async_server(mode) -> None:
    server = AsyncServer(Application(), server_config(mode, io_threads=3, handler_threads=5))
    check_stopped(server.status())
    await server.start()
    try:
        assert server.status().state is ServerState.RUNNING
    finally:
        await server.stop()
    check_stopped(server.status())


# ------------------------------------------------------------------ while it stops
def held(status: ServerStatus) -> tuple[int, int, int]:
    pool = status.awaited_handler_threads or status.handler_threads
    return status.connections.open, status.websockets.open, pool.busy


@contextlib.contextmanager
def silent_websocket(port: int) -> Iterator[socket.socket]:
    """A client that doesn't answer the close frame of the server: only its leaving ends the WebSocket."""
    with socket.create_connection(("127.0.0.1", port)) as sock:
        sock.sendall(
            b"GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
            b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        )
        assert b" 101 " in sock.recv(4096)
        yield sock


def stopping_app(gate: Gate, mode: ExecutionMode, seen: list[ServerStatus]) -> Application:
    """``/`` holds a thread, ``/ws`` a WebSocket; the hooks note the status."""

    async def middleware(request: AsyncRequest, handler: Any) -> Any:
        return await handler(request)

    async def awaiting(request: AsyncRequest) -> None:
        await (await request.websocket()).receive()

    def blocking(request: SyncRequest) -> None:
        request.websocket().receive()

    app = Application(middlewares=[middleware] if mode is AUTO else [])
    app.add_route("GET", "/", gate)
    app.websocket("/ws")(blocking if mode is THREADED else awaiting)
    app.on_shutdown.append(lambda app: seen.append(app["server"].status()))
    app.on_cleanup.append(lambda app: seen.append(app["server"].status()))
    return app


def stop_while_something_runs(server: Server, gate: Gate, seen: list[ServerStatus], stop: Callable[[], Any]) -> None:
    """Blocks: a request and a WebSocket run when ``stop`` begins, then the WebSocket ends, then the request."""
    port = server.addresses[0].port
    with SyncClient(config=ClientConfig(trust_env=False)) as client, ThreadPoolExecutor(1) as pool:
        try:
            with silent_websocket(port):
                asked = pool.submit(client.get, f"http://127.0.0.1:{port}/")
                eventually(lambda: held(server.status())[:2] == (2, 1) and held(server.status())[2] >= 1)
                stop()
                eventually(lambda: server.status().state is ServerState.STOPPING)
                status = server.status()
                assert held(status)[:2] == (2, 1)
                assert (server.running, server.connection_count, server.websocket_count) == (False, 2, 1)
                assert (status.connections.admitted, status.connections.limit) == (2, 10_000)
                assert (status.uptime, status.listeners) == (None, ())
                assert status.io_threads.active > 0
                assert status.handler_threads.threads == 3
                eventually(lambda: len(seen) == 1)  # the shutdown hook has looked
            eventually(lambda: held(server.status()) == (1, 0, 1))
            assert server.status().state is ServerState.STOPPING
        finally:
            gate.opened.set()
        assert asked.result().text == "ok"


def check_seen(seen: list[ServerStatus]) -> None:
    """By the shutdown hook, which runs first, and by the cleanup hook, which runs last."""
    assert [(status.state, held(status)) for status in seen[1:]] == [(ServerState.STOPPING, (0, 0, 0))]
    assert (seen[0].state, held(seen[0])[:2]) == (ServerState.STOPPING, (2, 1))
    seen.clear()


@modes
def test_a_sync_server_that_stops_shows_what_still_runs(mode) -> None:
    gate, seen = Gate(), list[ServerStatus]()
    app = stopping_app(gate, mode, seen)
    server = app["server"] = SyncServer(app, server_config(mode, handler_threads=3))
    for _ in range(2):  # a second run is like the first
        gate.opened.clear()
        server.start()
        stopping = threading.Thread(target=server.stop)
        try:
            stop_while_something_runs(server, gate, seen, stopping.start)
        finally:
            server.stop()
        stopping.join()
        check_idle(server)
        check_seen(seen)


@modes
async def test_an_async_server_that_stops_shows_what_still_runs(mode) -> None:
    gate, seen = Gate(), list[ServerStatus]()
    app = stopping_app(gate, mode, seen)
    server = app["server"] = AsyncServer(app, server_config(mode, handler_threads=3))
    await server.start()
    loop = asyncio.get_running_loop()
    stopping: list[Any] = []

    def stop() -> None:
        stopping.append(asyncio.run_coroutine_threadsafe(server.stop(), loop))

    try:  # on a thread: it looks while the loop is at the stop
        await asyncio.to_thread(stop_while_something_runs, server, gate, seen, stop)
    finally:
        await server.stop()
    await asyncio.wrap_future(stopping[0])
    check_idle(server)
    check_seen(seen)


def check_idle(server: Server) -> None:
    status = server.status()
    assert (status.state, held(status), status.io_threads.active) == (ServerState.STOPPED, (0, 0, 0), 0)
    assert (server.connection_count, server.websocket_count) == (0, 0)


@modes
def test_a_stop_whose_hook_fails_leaves_nothing_behind(mode) -> None:
    def fail(app: Application) -> None:
        raise ValueError("no")

    app = Application()
    app.on_cleanup.append(fail)
    server = SyncServer(app, server_config(mode))
    server.start()
    with pytest.raises(ValueError, match="no"):
        server.stop()
    check_idle(server)


def test_a_stop_that_a_closed_loop_cuts_short_leaves_nothing_behind() -> None:
    """The next start gives up the first run; the figures are then those of the second one."""
    entered = threading.Event()

    async def shutdown(app: Application) -> None:
        if not entered.is_set():
            entered.set()
            await asyncio.sleep(60)

    app = Application()
    app.on_shutdown.append(shutdown)
    server = AsyncServer(app, server_config())

    loop = asyncio.new_event_loop()
    loop.run_until_complete(server.start())
    stopping = loop.create_task(server.stop())
    loop.run_until_complete(asyncio.sleep(0.05))
    assert entered.is_set() and server.status().state is ServerState.STOPPING
    loop.close()

    async def again() -> None:
        await server.start()
        assert server.status().state is ServerState.RUNNING
        await server.stop()

    asyncio.run(again())
    check_idle(server)
    del stopping


# ------------------------------------------------------------------ the figures
@pytest.fixture
def short_path() -> Iterator[Path]:
    """For a socket file: tmp_path is too long for one on macOS."""
    with tempfile.TemporaryDirectory(prefix="wh-") as directory:
        yield Path(directory)


@modes
def test_listeners(serve, mode, short_path: Path) -> None:
    path = str(short_path / "s")
    with serve(Application(), mode=mode) as srv:
        server: SyncServer | AsyncServer = srv.server
        (ip,) = server.status().listeners
        assert (ip.kind, ip.address, ip.http3) == (ListenerKind.IP, srv.url(), False)
        if isinstance(server, SyncServer):
            unix = server.start_unix_listener(UnixListenConfig(path=path))
            adopted = server.start_adopted_listener(AdoptedListenConfig(name="tunnel"))
            assert [(x.kind, x.address) for x in server.status().listeners[1:]] == [
                (ListenerKind.UNIX, f"unix:{path}"),
                (ListenerKind.ADOPTED, "adopted:tunnel"),
            ]
            server.stop_unix_listener(unix)
            server.stop_adopted_listener(adopted)
            assert server.status().listeners == (ip,)


@modes
def test_connections_and_websockets(serve, client, mode) -> None:
    app = Application()

    async def awaiting(request: AsyncRequest) -> None:
        await (await request.websocket()).receive()

    def blocking(request: SyncRequest) -> None:
        request.websocket().receive()

    app.websocket("/ws")(blocking if mode is THREADED else awaiting)
    with serve(app, mode=mode, limits=ServerLimits(max_connections=7, max_websockets=2)) as srv:
        status = srv.server.status
        assert (status().connections.limit, status().websockets.limit) == (7, 2)
        with socket.create_connection(("127.0.0.1", port_of(srv))) as sock:
            eventually(lambda: status().connections.admitted == 1)
            assert status().connections.open == 0  # it has sent nothing yet
            sock.sendall(b"GET / HTTP/1.1\r\n")
            eventually(lambda: status().connections.open == 1)
            ws = client.websocket(srv.url() + "/ws")
            eventually(lambda: status().websockets.open == 1)
            now = status().connections
            assert (now.open, now.admitted) == (2, 2)
            ws.close()
        eventually(lambda: status().websockets.open == 0 and status().connections.admitted == 0)
        assert status().connections.open == 0


def test_without_limits(serve) -> None:
    with serve(Application(), limits=ServerLimits(max_connections=0, max_websockets=0)) as srv:
        with socket.create_connection(("127.0.0.1", port_of(srv))) as sock:
            sock.sendall(b"GET / HTTP/1.1\r\n")
            eventually(lambda: srv.server.status().connections.open == 1)
            status = srv.server.status()
        assert (status.connections.limit, status.connections.admitted) == (None, None)
        assert status.websockets.limit is None


class Gate:
    """A ``def`` handler that holds its thread until it is opened."""

    def __init__(self) -> None:
        self.opened = threading.Event()

    def __call__(self, request: Request) -> Response:
        assert self.opened.wait(8)
        return Response(text="ok")


@pytest.mark.parametrize("kind", ["auto", "auto-behind-a-middleware", "threaded"])
def test_threads_that_handlers_hold(serve, kind) -> None:
    async def middleware(request: AsyncRequest, handler: Any) -> Any:
        return await handler(request)

    behind, mode = kind == "auto-behind-a-middleware", THREADED if kind == "threaded" else AUTO
    gate = Gate()
    app = Application(middlewares=[middleware] if behind else [])
    app.add_route("GET", "/", gate)
    with (
        serve(app, mode=mode, handler_threads=2) as srv,
        SyncClient(config=ClientConfig(trust_env=False)) as client,
        ThreadPoolExecutor(5) as pool,
    ):

        def figures() -> list[tuple[int, int, int] | None]:
            status = srv.server.status()
            pools = (status.handler_threads, status.awaited_handler_threads)
            return [None if p is None else (p.threads, p.busy, p.queued) for p in pools]

        idle, full = (2, 0, 0), (2, 2, 3)
        other = None if mode is THREADED else idle
        assert figures() == [idle, other]
        try:
            asked = [pool.submit(client.get, srv.url() + "/") for _ in range(5)]
            eventually(lambda: figures() == ([idle, full] if behind else [full, other]))
        finally:
            gate.opened.set()
        assert [a.result().text for a in asked] == ["ok"] * 5
        eventually(lambda: figures() == [idle, other])


async def test_a_handler_that_runs_on_after_its_task_is_cancelled_counts() -> None:
    """Its thread is still held, which is what somebody who looks for blocked threads has to see."""
    gate = Gate()

    async def middleware(request: AsyncRequest, handler: Any) -> Any:
        return await handler(request)

    app = Application(middlewares=[middleware])
    app.add_route("GET", "/", gate)
    server = AsyncServer(app, server_config(handler_threads=2))
    await server.start()

    def busy() -> int:
        threads = server.status().awaited_handler_threads
        assert threads is not None
        return threads.busy

    async def until(count: int) -> None:
        async with asyncio.timeout(5):
            while busy() != count:
                await asyncio.sleep(0.005)

    try:
        with socket.create_connection(("127.0.0.1", server.addresses[0].port)) as sock:
            sock.sendall(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
            await until(1)
        await asyncio.sleep(0.05)
        assert busy() == 1
        gate.opened.set()
        await until(0)
    finally:
        gate.opened.set()
        await server.stop()


@pytest.mark.skipif(not _core.can_scale(), reason="I/O threads scale on Linux only")
@pytest.mark.parametrize(("scaling", "active"), [(IoThreadScaling.ADAPTIVE, 2), (IoThreadScaling.FIXED, 4)])
def test_io_threads(monkeypatch, scaling, active) -> None:
    monkeypatch.setattr(config, "usable_cpus", lambda: 16)
    server = SyncServer(Application(), server_config(io_threads=4, io_scaling=scaling))
    server.start()
    try:
        threads = server.status().io_threads
    finally:
        server.stop()
    assert (threads.configured, threads.active, threads.grown, threads.shrunk) == (4, active, 0, 0)
    assert threads.scaling is scaling


def test_scaling_that_has_no_choice_is_fixed(monkeypatch) -> None:
    monkeypatch.setattr(_core, "can_scale", lambda: False)
    server = SyncServer(Application(), server_config(io_threads=4))
    assert server.status().io_threads.scaling is IoThreadScaling.FIXED


def test_the_libraries() -> None:
    core = SyncServer(Application()).status().core
    assert core.wirehawk == __version__
    assert core.tls == _core.tls_library
    assert core.http2.startswith("nghttp2/") and core.http3.startswith("nghttp3/") and core.quic.startswith("ngtcp2/")


# ------------------------------------------------------------------ JSON and types
def test_json() -> None:
    status = SyncServer(Application(), server_config(io_threads=1)).status()
    text = status.to_json()
    assert text.endswith("}\n") and text == status.to_json()
    data = json.loads(text)
    assert list(data) == [field.name for field in dataclasses.fields(ServerStatus)]
    assert (data["state"], data["mode"], data["uptime"]) == ("stopped", "auto", None)
    assert data["connections"] == {"open": 0, "admitted": 0, "limit": 10_000, "accept_failures": 0}
    assert data["websockets"] == {"open": 0, "limit": None}
    assert data["io_threads"] == {"configured": 1, "active": 0, "grown": 0, "shrunk": 0, "scaling": "fixed"}
    assert set(data["core"]) == {"wirehawk", "tls", "http2", "http3", "quic"}
    with pytest.raises(dataclasses.FrozenInstanceError):
        status.pid = 1  # type: ignore[misc]


def test_json_of_a_running_server(serve) -> None:
    with serve(Application()) as srv:
        data = json.loads(srv.server.status().to_json())
        assert data["listeners"] == [{"kind": "ip", "address": srv.url(), "http3": False}]
        assert isinstance(data["uptime"], float)


# ------------------------------------------------------------------ from a handler
def show(request: Request) -> Response:
    return Response(text=request.server.status().to_json(), content_type="application/json")


@pytest.mark.parametrize("kind", ["async", "sync", "threaded", "sync-behind-a-middleware"])
def test_in_a_handler(serve, client, kind) -> None:
    async def awaiting(request: AsyncRequest) -> Response:
        return show(request)

    def blocking(request: SyncRequest) -> Response:
        return show(request)

    async def middleware(request: AsyncRequest, handler: Any) -> Any:
        assert request.server.running
        return await handler(request)

    app = Application(middlewares=[middleware] if "middleware" in kind else [])
    app.add_route("GET", "/", awaiting if kind == "async" else blocking)
    with serve(app, mode=THREADED if kind == "threaded" else AUTO) as srv:
        data = client.get(srv.url() + "/").json()
        assert (data["state"], data["connections"]["open"]) == ("running", 1)
        pool = {"sync": "handler_threads", "threaded": "handler_threads"}.get(kind, "awaited_handler_threads")
        assert data[pool]["busy"] == (kind != "async")


def test_two_servers_of_one_application(serve, client) -> None:
    """Each request knows its own."""
    app = Application()
    app.add_route("GET", "/", lambda request: Response(text=str(request.server.addresses[0].port)))
    with serve(app) as one, serve(app) as two:
        assert [client.get(srv.url() + "/").text for srv in (one, two)] == [str(port_of(one)), str(port_of(two))]


def test_a_request_without_a_server() -> None:
    with pytest.raises(RuntimeError, match="no server"):
        _ = make_mocked_sync_request("GET", "/").server


def test_a_request_that_outlives_its_server(serve, client) -> None:
    kept: list[Request] = []

    def keep(request: SyncRequest) -> Response:
        kept.append(request)
        return Response()

    app = Application()
    app.add_route("GET", "/", keep)
    server = SyncServer(app, server_config())
    server.start()
    client.get(f"http://127.0.0.1:{server.addresses[0].port}/")
    server.stop()
    assert kept[0].server is server
    assert kept[0].server.status().state is ServerState.STOPPED


async def test_the_async_client_reads_it(serve) -> None:
    app = Application()

    @app.get("/")
    async def status(request: AsyncRequest) -> Response:
        return show(request)

    with serve(app) as srv:
        async with AsyncClient(config=ClientConfig(trust_env=False)) as client:
            assert (await client.get(srv.url() + "/")).json()["pid"] == os.getpid()


@modes
def test_many_threads_ask_while_it_serves_and_stops(mode) -> None:
    app = Application()
    app.add_route("GET", "/", lambda request: Response(text="ok"))
    server = SyncServer(app, server_config(mode))
    done = threading.Event()

    def ask() -> set[ServerState]:
        seen = set()
        while not done.is_set():
            status = server.status()
            seen.add(status.state)
            assert status.connections.open >= 0 and status.handler_threads.busy <= status.handler_threads.threads
            time.sleep(0.0005)  # or these threads keep the server from Python's lock
        return seen

    with ThreadPoolExecutor(4) as pool:
        asking = [pool.submit(ask) for _ in range(4)]
        try:
            for _ in range(3):
                server.start()
                with SyncClient(config=ClientConfig(trust_env=False)) as client:
                    for _ in range(50):
                        client.get(f"http://127.0.0.1:{server.addresses[0].port}/")
                server.stop()
        finally:
            done.set()
        assert ServerState.RUNNING in set().union(*(a.result() for a in asking))
