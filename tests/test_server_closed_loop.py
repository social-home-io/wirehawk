"""The event loop of a running ``AsyncServer`` is closed without ``stop()``."""

from __future__ import annotations

import asyncio
import contextlib
import gc
import logging
import socket
import threading
import time
import weakref
from collections.abc import Awaitable, Callable, Iterator
from types import MethodType

import pytest
from wirehawk._runtime.bridge import LoopBridge
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncServer,
    ClientDisconnect,
    ExecutionConfig,
    ExecutionMode,
    ListenConfig,
    Response,
    ServerConfig,
)

GET = b"GET /%s HTTP/1.1\r\nHost: a\r\n\r\n"


def until(done: Callable[[], bool]) -> None:
    deadline = time.monotonic() + 8
    while not done():
        assert time.monotonic() < deadline
        time.sleep(0.01)


def ends(peer: socket.socket) -> bool:
    """The server closed the connection without an answer."""
    with contextlib.suppress(ConnectionResetError):
        return peer.recv(100) == b""
    return True


class Site:
    def __init__(self, **config: object) -> None:
        self.hooks: list[str] = []
        self.began = threading.Event()
        app = Application(runtime_routes=True)  # one server at a time
        app.on_shutdown.append(self.shutdown)
        app.on_cleanup.append(self.cleanup)

        @app.get("/")
        async def index(request: AsyncRequest) -> Response:
            return Response(text="ok")

        @app.get("/waits")
        async def waits(request: AsyncRequest) -> Response:
            self.began.set()
            await asyncio.Event().wait()
            raise AssertionError

        @app.websocket("/ws")
        async def ws(request: AsyncRequest) -> None:
            async with await request.websocket() as sock:
                self.began.set()
                await sock.receive()

        self.server = AsyncServer(
            app,
            ServerConfig(listen=[ListenConfig(host="127.0.0.1", port=0)], **config),  # type: ignore[arg-type]
        )
        self.loop = asyncio.new_event_loop()
        self.loop.set_exception_handler(lambda *_: None)  # tasks that were left alone
        self.loop.run_until_complete(self.server.start())
        self.address = ("127.0.0.1", self.server.addresses[0].port)

    async def shutdown(self, app: Application) -> None:
        self.hooks.append("shutdown")

    async def cleanup(self, app: Application) -> None:
        self.hooks.append("cleanup")

    def connect(self) -> socket.socket:
        return socket.create_connection(self.address, 5)

    def refuses(self) -> bool:
        try:
            self.connect().close()
        except ConnectionRefusedError:
            return True
        return False

    async def serves(self) -> bool:
        reader, writer = await asyncio.open_connection("127.0.0.1", self.server.addresses[0].port)
        writer.write(GET % b"")
        answer = await reader.readline()
        writer.close()
        return b"200" in answer


@pytest.fixture
def warnings(caplog: pytest.LogCaptureFixture) -> Iterator[Callable[[], int]]:
    caplog.set_level(logging.WARNING, "wirehawk.web")
    yield lambda: sum("was closed without" in record.message for record in caplog.records)


async def uses_a_bridge() -> None:
    LoopBridge.current()


@pytest.mark.parametrize("disconnect", list(ClientDisconnect))
def test_it_ends_when_another_loop_is_used(disconnect: ClientDisconnect, warnings: Callable[[], int]) -> None:
    site = Site(client_disconnect=disconnect)
    server, loop = site.server, site.loop
    with site.connect() as idle, site.connect() as waits, site.connect() as queued:
        idle.sendall(GET % b"")
        assert b"200" in loop.run_until_complete(asyncio.to_thread(idle.recv, 1000))
        waits.sendall(GET % b"waits")
        loop.run_until_complete(asyncio.to_thread(site.began.wait, 5))
        queued.sendall(GET % b"")
        loop.close()
        assert server.running
        asyncio.run(uses_a_bridge())
        assert not server.running and warnings() == 1
        assert ends(idle) and ends(waits) and ends(queued)
    until(site.refuses)
    asyncio.run(server.stop())  # nothing left to do
    assert warnings() == 1 and site.hooks == []
    kept = weakref.ref(server), weakref.ref(loop)
    del site, server, loop
    until(collected(*kept))


def test_the_disconnect_hook_is_let_go(warnings: Callable[[], int]) -> None:
    """The clients go once the queue of the loop is closed, and handlers that wait never go on."""
    site = Site(client_disconnect=ClientDisconnect.CANCEL)
    dispatcher = site.server._dispatcher
    cancellable = dispatcher.cancellable  # type: ignore[union-attr]
    with site.connect() as waits:
        waits.sendall(GET % b"waits")
        site.loop.run_until_complete(asyncio.to_thread(site.began.wait, 5))
        site.loop.close()
        asyncio.run(uses_a_bridge())
        assert ends(waits)
    del site, dispatcher

    def held() -> bool:
        gc.collect()
        return any(isinstance(x, MethodType) for x in gc.get_referrers(cancellable))

    until(lambda: not held())


def test_stop_in_another_loop_ends_it(warnings: Callable[[], int]) -> None:
    site = Site()
    site.loop.close()
    asyncio.run(site.server.stop())
    assert not site.server.running and warnings() == 1
    assert site.refuses()  # at once
    assert site.hooks == []


@pytest.mark.parametrize("serve_forever", [False, True])
def test_it_starts_again_in_another_loop(serve_forever: bool, warnings: Callable[[], int]) -> None:
    site = Site()
    server = site.server
    site.loop.close()

    async def main() -> None:
        if serve_forever:
            task = asyncio.create_task(server.serve_forever())
            while server.addresses[0].port == site.address[1] or not server.running:
                await asyncio.sleep(0.01)
            assert await site.serves()
            server.request_stop()
            await task
        else:
            await server.start()
            assert await site.serves()
            await server.stop()

    asyncio.run(asyncio.wait_for(main(), 20))
    assert warnings() == 1 and site.hooks == ["shutdown", "cleanup"]  # of the second run


def collected(*kept: weakref.ref[object]) -> Callable[[], bool]:
    def gone() -> bool:
        gc.collect()
        return all(ref() is None for ref in kept)

    return gone


async def times_out(waits: Awaitable[object]) -> bool:
    try:
        await asyncio.wait_for(waits, 0.3)
    except TimeoutError:
        return True
    return False


@pytest.mark.parametrize("hangs_in", ["hook", "grace period"])
def test_a_stop_that_the_closed_loop_left_unfinished(hangs_in: str, warnings: Callable[[], int]) -> None:
    """The server ends all the same, and what is left of that ``stop()`` does nothing to the next run."""
    site = Site()
    server, loop = site.server, site.loop
    release: list[asyncio.Event] = []

    async def hangs(app: Application) -> None:
        if hangs_in == "hook" and asyncio.get_running_loop() is site.loop:
            release.append(asyncio.Event())
            await release[0].wait()

    server.app.on_shutdown.append(hangs)
    with site.connect() as peer:
        peer.sendall(GET % b"waits")
        loop.run_until_complete(asyncio.to_thread(site.began.wait, 5))

        async def begins() -> weakref.ref[object]:
            stop = asyncio.ensure_future(server.stop())
            while not (release if hangs_in == "hook" else "shutdown" in site.hooks):
                await asyncio.sleep(0)
            return weakref.ref(stop)

        stop = loop.run_until_complete(begins())
        loop.close()

        async def main() -> None:
            await server.start()
            try:
                assert warnings() == 1
                serving = asyncio.ensure_future(server.serve_forever())
                await asyncio.sleep(0)
                site.hooks.clear()
                release.clear()
                while stop() is not None:
                    gc.collect()  # on the thread of the new loop
                    await asyncio.sleep(0.01)
                assert await times_out(asyncio.shield(serving))
                assert server.running and site.hooks == [] and await site.serves()
                assert server.app.router._check is not None
            finally:
                server.request_stop()
            await serving

        asyncio.run(asyncio.wait_for(main(), 8))
        assert ends(peer)
    assert site.hooks == ["shutdown", "cleanup"]
    old = weakref.ref(loop)
    del loop
    site.loop = asyncio.new_event_loop()
    site.loop.close()
    until(collected(old))  # although the server is kept


def test_a_serve_forever_that_the_closed_loop_left() -> None:
    site = Site()
    server, loop = site.server, site.loop

    async def begins() -> weakref.ref[object]:
        serving = asyncio.ensure_future(server.serve_forever())
        await asyncio.sleep(0)
        return weakref.ref(serving)

    old = loop.run_until_complete(begins())
    loop.close()
    del loop, site.loop

    async def main() -> None:
        serving = asyncio.ensure_future(server.serve_forever())
        while old() is not None:
            gc.collect()
            await asyncio.sleep(0.01)
        assert await times_out(asyncio.shield(serving))
        assert await site.serves()
        server.request_stop()
        await serving

    asyncio.run(asyncio.wait_for(main(), 8))
    assert site.hooks == ["shutdown", "cleanup"]


def test_a_websocket_that_waits_is_let_go() -> None:
    site = Site()
    with site.connect() as peer:
        peer.sendall(
            b"GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        )
        site.loop.run_until_complete(asyncio.to_thread(site.began.wait, 5))
        site.loop.run_until_complete(asyncio.sleep(0.05))  # it waits
        site.loop.close()
        asyncio.run(uses_a_bridge())
        while peer.recv(100):
            pass
    kept = weakref.ref(site.server), weakref.ref(site.loop)
    del site
    until(collected(*kept))


def test_no_thread_to_end_it(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    """Nothing is taken apart then, and ``stop()`` can still end it."""
    site = Site()
    site.loop.close()

    def fails(thread: threading.Thread) -> None:
        raise RuntimeError("can't start new thread")

    with monkeypatch.context() as patch:
        patch.setattr(threading.Thread, "start", fails)
        asyncio.run(uses_a_bridge())
    assert site.server.running
    assert [r.message for r in caplog.records if "cannot end" in r.message]
    asyncio.run(site.server.stop())
    assert not site.server.running and site.refuses()


def test_a_server_that_was_stopped_hears_nothing(warnings: Callable[[], int]) -> None:
    site = Site()
    site.loop.run_until_complete(site.server.stop())
    site.loop.close()
    asyncio.run(uses_a_bridge())
    assert warnings() == 0 and site.hooks == ["shutdown", "cleanup"]


def test_threaded_mode_goes_on(warnings: Callable[[], int]) -> None:
    """There the server doesn't use the loop that started it."""
    app = Application()
    app.get("/")(lambda request: Response(text="ok"))
    config = ServerConfig(
        listen=[ListenConfig(host="127.0.0.1", port=0)], execution=ExecutionConfig(mode=ExecutionMode.THREADED)
    )
    server = AsyncServer(app, config)
    asyncio.run(server.start())
    asyncio.run(uses_a_bridge())
    assert server.running and warnings() == 0
    with socket.create_connection(("127.0.0.1", server.addresses[0].port), 5) as peer:
        peer.sendall(GET % b"")
        assert b"200" in peer.recv(100)
    asyncio.run(server.stop())
    assert not server.running


def test_one_that_cannot_end_does_not_hinder_the_new_loop(caplog: pytest.LogCaptureFixture) -> None:
    class Broken:
        def _loop_closed(self, bridge: LoopBridge) -> None:
            raise RuntimeError("broken")

    broken = Broken()
    loop = asyncio.new_event_loop()  # held, as a server holds its loop
    LoopBridge.for_loop(loop).users.add(broken)
    loop.close()
    asyncio.run(uses_a_bridge())
    assert [r.message for r in caplog.records if "cannot end" in r.message]
