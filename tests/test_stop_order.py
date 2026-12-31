"""``stop()``: the listeners close and the grace period begins before the ``on_shutdown`` hooks run."""

from __future__ import annotations

import asyncio
import socket
import threading
import time
from collections.abc import Callable
from typing import Any

import pytest
from wirehawk.web import (
    Application,
    AsyncServer,
    ExecutionConfig,
    ExecutionMode,
    ListenConfig,
    Response,
    ServerConfig,
    ServerState,
    ServerTimeouts,
    StreamResponse,
    SyncRequest,
    SyncServer,
)
from wirehawk.web.server import _LoopThread

modes = pytest.mark.parametrize("mode", list(ExecutionMode))
forms = pytest.mark.parametrize("form", ["async", "sync"])
REQUEST = b"GET %s HTTP/1.1\r\nHost: a\r\n\r\n"


def eventually(check: Callable[[], bool], timeout: float = 5) -> bool:
    end = time.monotonic() + timeout
    while not check():
        if time.monotonic() >= end:
            return False
        time.sleep(0.005)
    return True


def run(form: str, app: Application, mode: ExecutionMode, grace: float, use: Callable[[int], Any]) -> float:
    """Start a server, call ``use(port)`` and stop it. Returns the seconds of the stop, raises what it raises."""
    config = ServerConfig(
        listen=(ListenConfig(host="127.0.0.1", port=0),),
        execution=ExecutionConfig(mode=mode, io_threads=1, handler_threads=2),
        timeouts=ServerTimeouts(shutdown_grace=grace),
    )
    if form == "sync":
        server = SyncServer(app, config)
        server.start()
        try:
            use(server.addresses[0].port)
        finally:
            begin = time.monotonic()
            server.stop()
        return time.monotonic() - begin

    async def main() -> float:
        server = AsyncServer(app, config)
        await server.start()
        try:
            await asyncio.to_thread(use, server.addresses[0].port)
        finally:
            begin = time.monotonic()
            await server.stop()
        return time.monotonic() - begin

    return asyncio.run(main())


def refused(port: int) -> bool:
    try:
        socket.create_connection(("127.0.0.1", port), 2).close()
    except ConnectionRefusedError:
        return True
    except OSError:  # reset: the listener closes at this moment
        return False
    return False


@modes
@forms
def test_no_new_connections_while_the_shutdown_hooks_run(form, mode) -> None:
    ports: list[int] = []
    seen: list[bool] = []
    app = Application()
    app.on_shutdown.append(lambda app: seen.append(eventually(lambda: refused(ports[0]), 2)))
    run(form, app, mode, 5, ports.append)
    assert seen == [True]


@modes
@forms
def test_an_idle_connection_ends_while_the_shutdown_hooks_run(form, mode) -> None:
    app = Application()
    app.add_route("GET", "/", lambda request: Response(text="ok"))
    clients: list[socket.socket] = []
    seen: list[bytes] = []

    def connect(port: int) -> None:
        sock = socket.create_connection(("127.0.0.1", port), 2)
        clients.append(sock)
        sock.sendall(REQUEST % b"/")
        assert sock.recv(4096).startswith(b"HTTP/1.1 200")

    app.on_shutdown.append(lambda app: seen.append(clients[0].recv(10)))
    try:
        run(form, app, mode, 5, connect)
    finally:
        clients[0].close()
    assert seen == [b""]


@modes
@forms
def test_a_request_goes_on_during_the_hooks_and_can_be_ended_by_them(form, mode) -> None:
    """What a hook sets lets the handler finish, and its response still arrives."""
    begun, told = threading.Event(), threading.Event()
    app = Application()

    def handler(request: SyncRequest) -> Response:
        begun.set()
        return Response(text=f"told={told.wait(8)}")

    app.add_route("GET", "/", handler)
    clients: list[socket.socket] = []

    def ask(port: int) -> None:
        clients.append(socket.create_connection(("127.0.0.1", port), 8))
        clients[0].sendall(REQUEST % b"/")
        assert begun.wait(5)

    app.on_shutdown.append(lambda app: told.set())
    try:
        assert run(form, app, mode, 8, ask) < 4
        assert b"told=True" in clients[0].recv(4096)
    finally:
        clients[0].close()


@modes
@forms
@pytest.mark.parametrize("fails", [False, True])
def test_the_grace_period_counts_from_the_start_of_the_stop(form, mode, fails) -> None:
    """A response that never ends is cut off while the hook still runs; the cleanup hooks run after that."""
    calls: list[str] = []
    clients: list[socket.socket] = []
    closed: list[bool] = []
    app = Application()

    def rest() -> Any:
        while True:
            yield b"x"
            time.sleep(0.02)

    app.add_route("GET", "/", lambda request: StreamResponse(content=rest()))

    def ask(port: int) -> None:
        clients.append(socket.create_connection(("127.0.0.1", port), 5))
        clients[0].sendall(REQUEST % b"/")
        assert clients[0].recv(4096).startswith(b"HTTP/1.1 200")
        calls.append("asked")

    def gone() -> bool:
        try:
            return clients[0].recv(4096) == b""
        except ConnectionResetError:
            return True

    def shutdown(app: Application) -> None:
        closed.append(eventually(gone, 3))
        calls.append("shutdown")
        if fails:
            raise ValueError("no")

    app.on_shutdown.append(shutdown)
    app.on_cleanup.append(lambda app: calls.append("cleanup"))
    try:
        if fails:
            with pytest.raises(ValueError, match="no"):
                run(form, app, mode, 0.3, ask)
        else:
            assert run(form, app, mode, 0.3, ask) < 2.5
    finally:
        clients[0].close()
    assert (closed, calls) == ([True], ["asked", "shutdown", "cleanup"])


def test_an_interrupted_stop_of_a_threaded_server_still_ends_it(monkeypatch) -> None:
    """Ctrl-C while the shutdown hooks run: requests get the rest of the grace period, and the cleanup hooks run."""
    begun, calls = threading.Event(), list[str]()
    run_hooks = _LoopThread.run

    def interrupted(self: _LoopThread, hooks: Any, timeout: float | None = None) -> None:
        if hooks.__name__ != "shutdown":  # the coroutine function in Server._stop_threaded()
            return run_hooks(self, hooks, timeout)
        asyncio.run_coroutine_threadsafe(hooks(), self.loop)
        assert begun.wait(5)
        raise KeyboardInterrupt

    async def shutdown(app: Application) -> None:
        begun.set()
        await asyncio.sleep(60)

    def handler(request: SyncRequest) -> Response:
        assert begun.wait(5)
        time.sleep(0.2)
        calls.append("handled")
        return Response(text="done")

    app = Application()
    app.add_route("GET", "/", handler)
    app.on_shutdown.append(shutdown)
    app.on_cleanup.append(lambda app: calls.append("cleanup"))
    listen = (ListenConfig(host="127.0.0.1", port=0),)
    server = SyncServer(app, ServerConfig(listen=listen, execution=ExecutionConfig(mode=ExecutionMode.THREADED)))
    server.start()
    port = server.addresses[0].port
    monkeypatch.setattr(_LoopThread, "run", interrupted)
    with socket.create_connection(("127.0.0.1", port), 5) as sock:
        sock.sendall(REQUEST % b"/")
        assert eventually(lambda: server.status().handler_threads.busy == 1)
        with pytest.raises(KeyboardInterrupt):
            server.stop()
        assert b"done" in sock.recv(4096)
    assert calls == ["handled", "cleanup"]
    assert server.status().state is ServerState.STOPPED and refused(port)
