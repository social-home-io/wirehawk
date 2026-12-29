"""The event loop of a running ``AsyncServer`` is closed without ``stop()``."""

from __future__ import annotations

import asyncio
import contextlib
import gc
import logging
import signal
import socket
import threading
import time
import weakref
from collections.abc import Awaitable, Callable, Iterator
from contextvars import ContextVar
from dataclasses import replace
from types import MethodType

import pytest
from wirehawk._runtime.bridge import LoopBridge
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncServer,
    AuthConfig,
    ClientDisconnect,
    ExecutionConfig,
    ExecutionMode,
    ListenConfig,
    RefusalConfig,
    Refusals,
    RequestKey,
    Response,
    SecurityEvent,
    ServerConfig,
    ServerTimeouts,
    SyncRequest,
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


@pytest.mark.parametrize("hangs_in", ["shutdown hook", "grace period", "cleanup hook"])
def test_a_stop_that_the_closed_loop_left_unfinished(hangs_in: str, warnings: Callable[[], int]) -> None:
    """The server ends all the same, and what is left of that ``stop()`` does nothing to the next run."""
    site = Site()
    server, loop = site.server, site.loop
    release: list[asyncio.Event] = []

    async def hangs(app: Application) -> None:
        if asyncio.get_running_loop() is site.loop:
            release.append(asyncio.Event())
            await release[0].wait()

    if hangs_in == "shutdown hook":
        server.app.on_shutdown.append(hangs)
    elif hangs_in == "cleanup hook":
        server.app.on_cleanup.append(hangs)
        server.config = replace(server.config, timeouts=ServerTimeouts(shutdown_grace=0))
    with site.connect() as peer:
        peer.sendall(GET % b"waits")
        loop.run_until_complete(asyncio.to_thread(site.began.wait, 5))

        async def begins() -> weakref.ref[object]:
            stop = asyncio.ensure_future(server.stop())
            while not ("shutdown" in site.hooks if hangs_in == "grace period" else release):
                await asyncio.sleep(0.001)
            return weakref.ref(stop)

        stop = loop.run_until_complete(begins())
        loop.close()

        async def main() -> None:
            await server.start()
            try:
                assert warnings() == 1 and not server._stopping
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


def test_the_next_stop_goes_on_as_the_last_one_is_collected() -> None:
    """Its hooks may still call ``stop()``, which does nothing."""
    site = Site()
    server, loop = site.server, site.loop
    stops: list[weakref.ref[object]] = []
    waiting: list[asyncio.Event] = []

    async def hook(app: Application) -> None:
        if not waiting:
            waiting.append(asyncio.Event())
            await waiting[0].wait()
        waiting.append(asyncio.Event())
        waiting[0] = waiting[1]  # lets go of the first run
        while stops[0]() is not None:
            gc.collect()
            await asyncio.sleep(0.01)
        await server.stop()
        site.hooks.append("stop() returned")

    server.app.on_shutdown.append(hook)

    async def begins() -> None:
        stop = asyncio.ensure_future(server.stop())
        stops.append(weakref.ref(stop))
        while not waiting:
            await asyncio.sleep(0)

    loop.run_until_complete(begins())
    loop.close()
    site.hooks.clear()

    async def main() -> None:
        await server.start()
        await server.stop()

    asyncio.run(asyncio.wait_for(main(), 8))
    assert site.hooks == ["shutdown", "stop() returned", "cleanup"]


def test_a_server_that_is_kept_does_not_keep_the_loop() -> None:
    site = Site()
    server, loop = site.server, site.loop

    async def begins() -> None:
        asyncio.ensure_future(server.serve_forever())  # noqa: RUF006
        await asyncio.sleep(0)

    loop.run_until_complete(begins())
    loop.close()
    asyncio.run(uses_a_bridge())
    old = weakref.ref(loop)
    del loop, site.loop
    until(collected(old))
    assert not server.running


@pytest.mark.skipif(not hasattr(asyncio.SelectorEventLoop, "add_signal_handler"), reason="needs signal handlers")
def test_the_next_run_keeps_its_signal_handlers() -> None:
    site = Site()
    server, loop = site.server, site.loop
    before = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}

    async def begins() -> weakref.ref[object]:
        running = asyncio.ensure_future(server.run())
        await asyncio.sleep(0)
        return weakref.ref(running)

    async def main() -> None:
        running = asyncio.ensure_future(server.run())
        while not server.running or server._stop_loop is not asyncio.get_running_loop():
            await asyncio.sleep(0.01)
        installed = {sig: signal.getsignal(sig) for sig in before}
        assert all(installed[sig] != before[sig] for sig in (signal.SIGINT, signal.SIGTERM))
        while old() is not None:
            gc.collect()
            await asyncio.sleep(0.01)
        assert {sig: signal.getsignal(sig) for sig in before} == installed
        signal.raise_signal(signal.SIGTERM)
        await running

    try:
        old = loop.run_until_complete(begins())
        loop.close()
        del loop, site.loop
        asyncio.run(asyncio.wait_for(main(), 8))
        assert site.hooks == ["shutdown", "cleanup"]
    finally:
        for sig, handler in before.items():
            signal.signal(sig, handler)


@pytest.mark.parametrize("fails", [False, True], ids=["startup", "undo"])
@pytest.mark.parametrize("next_call", ["start", "stop"])
@pytest.mark.parametrize("collected_first", [False, True], ids=["", "collected first"])
def test_a_start_that_the_closed_loop_left(
    fails: bool,
    next_call: str,
    collected_first: bool,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The loop is closed in a startup hook, or in a shutdown hook after one that failed."""
    hooks: list[str] = []
    waiting: list[asyncio.Event] = []
    first = asyncio.new_event_loop()
    first.set_exception_handler(lambda *_: None)

    async def hangs() -> None:
        if asyncio.get_running_loop() is first:
            waiting.append(asyncio.Event())
            await waiting[0].wait()

    async def startup(app: Application) -> None:
        hooks.append("startup")
        if fails and asyncio.get_running_loop() is first:
            raise ValueError
        await hangs()
        if not waiting:  # the next start of this server, while the first is collected
            while old() is not None:
                gc.collect()
                await asyncio.sleep(0.01)
            assert server._starting or app.router._check != server._check_routes  # (that of the other server)

    async def shutdown(app: Application) -> None:
        hooks.append("shutdown")
        await hangs()

    app = Application(runtime_routes=True)
    app.on_startup.append(startup)
    app.on_shutdown.append(shutdown)
    server = AsyncServer(app, ServerConfig(listen=[ListenConfig(host="127.0.0.1", port=0)]))

    async def begins() -> weakref.ref[object]:
        start = asyncio.ensure_future(server.start())
        while not waiting:
            await asyncio.sleep(0)
        return weakref.ref(start)

    old = first.run_until_complete(begins())
    with pytest.raises(RuntimeError, match="already"):
        asyncio.run(server.start())  # the first may still go on
    first.close()
    hooks.clear()

    async def main() -> None:
        if collected_first:  # at the worst moment: it is no longer held, and still has its claims
            waiting.clear()
            end_if_lost = server._end_if_lost

            async def collects() -> None:
                gc.collect()
                assert old() is None
                await end_if_lost()

            monkeypatch.setattr(server, "_end_if_lost", collects)
        if next_call == "stop":
            await server.stop()  # another server may serve the application now
            other = AsyncServer(app, server.config)
            await other.start()
            await other.stop()
            hooks.clear()
        waiting.clear()
        await server.start()
        assert server.running and hooks == ["startup"]
        assert app.router._check == server._check_routes
        await server.stop()

    asyncio.run(asyncio.wait_for(main(), 8))
    assert hooks == ["startup", "shutdown"]
    assert sum("closed before" in r.message for r in caplog.records) == 1


def test_a_threaded_start_that_the_closed_loop_left() -> None:
    """It goes on in its thread."""
    entered, go = threading.Event(), threading.Event()
    app = Application()

    @app.on_startup.append
    def hook(app: Application) -> None:
        entered.set()
        go.wait(5)

    config = ServerConfig(
        listen=[ListenConfig(host="127.0.0.1", port=0)], execution=ExecutionConfig(mode=ExecutionMode.THREADED)
    )
    server = AsyncServer(app, config)
    loop = asyncio.new_event_loop()
    loop.set_exception_handler(lambda *_: None)

    async def begins() -> None:
        asyncio.ensure_future(server.start())  # noqa: RUF006
        while not entered.is_set():
            await asyncio.sleep(0.001)

    loop.run_until_complete(begins())
    loop.close()
    with pytest.raises(RuntimeError, match="already started"):
        asyncio.run(server.start())
    go.set()
    until(lambda: server.running and not server._starting)

    async def again() -> None:
        await server.stop()
        await server.start()
        await server.stop()

    asyncio.run(again())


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


def test_a_report_of_refusals_that_waits() -> None:
    """The loop is closed while the stop waits for ``on_refusals``: no hook runs after that, and nothing is reported."""
    called: list[int] = []
    hooks: list[str] = []

    async def on_refusals(refusals: tuple[Refusals, ...]) -> None:
        called.append(sum(r.count for r in refusals))
        if len(called) == 1:
            await asyncio.Event().wait()

    async def cleanup(app: Application) -> None:
        hooks.append("cleanup")

    app = Application(refusals=RefusalConfig(on_refusals=on_refusals, interval=3600))
    app.on_cleanup.append(cleanup)
    server = AsyncServer(app, ServerConfig(listen=[ListenConfig(host="127.0.0.1", port=0)]))

    def refused() -> None:
        with socket.create_connection(("127.0.0.1", server.addresses[0].port), 5) as peer:
            peer.sendall(b"nonsense\r\n\r\n")
            assert peer.recv(100).startswith(b"HTTP/1.1 400 ")

    async def first() -> weakref.ref[asyncio.Task[None]]:
        await server.start()
        await asyncio.to_thread(refused)
        stop = asyncio.create_task(server.stop())
        while not called:
            await asyncio.sleep(0.01)
        return weakref.ref(stop)

    loop = asyncio.new_event_loop()
    loop.set_exception_handler(lambda *_: None)
    left = loop.run_until_complete(first())
    loop.run_until_complete(loop.shutdown_default_executor())
    loop.close()
    del loop

    async def second() -> None:
        await server.start()
        gc.collect()
        assert left() is None  # what the closed loop left of the first stop ran its last steps
        assert hooks == []
        await asyncio.to_thread(refused)
        await server.stop()

    asyncio.run(second())
    assert called == [1, 1] and hooks == ["cleanup"]


def test_security_events_that_wait() -> None:
    """The loop is closed while the stop waits for ``on_security_event``: nothing of it is left for the next run."""
    called: list[int] = []
    hooks: list[str] = []

    async def on_security_event(event: SecurityEvent) -> None:
        called.append(1)
        if len(called) == 1:
            await asyncio.Event().wait()

    async def cleanup(app: Application) -> None:
        hooks.append("cleanup")

    app = Application(on_security_event=on_security_event, networks=["192.0.2.0/24"])
    app.on_cleanup.append(cleanup)
    server = AsyncServer(app, ServerConfig(listen=[ListenConfig(host="127.0.0.1", port=0)]))

    def refused() -> None:
        with socket.create_connection(("127.0.0.1", server.addresses[0].port), 5) as peer:
            peer.sendall(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
            assert peer.recv(100).startswith(b"HTTP/1.1 403 ")

    async def first() -> weakref.ref[asyncio.Task[None]]:
        await server.start()
        await asyncio.to_thread(refused)
        await asyncio.to_thread(refused)
        stop = asyncio.create_task(server.stop())
        while server._reports is not None and not called:
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.2)  # the stop waits for the call
        assert not stop.done()
        return weakref.ref(stop)

    loop = asyncio.new_event_loop()
    loop.set_exception_handler(lambda *_: None)
    left = loop.run_until_complete(first())
    loop.run_until_complete(loop.shutdown_default_executor())
    loop.close()
    del loop

    async def second() -> None:
        await server.start()
        gc.collect()
        assert left() is None
        assert hooks == [] and called == [1]
        await asyncio.to_thread(refused)
        await server.stop()

    asyncio.run(second())
    assert called == [1, 1] and hooks == ["cleanup"]


def test_a_login_that_the_closed_loop_left_sets_nothing_elsewhere() -> None:
    """Its request is collected some time later, in whatever code runs then: maybe that of another user."""
    tenant: ContextVar[str] = ContextVar("tenant", default="none")
    entered, go_on = threading.Event(), threading.Event()

    def verify(request: SyncRequest) -> str:
        tenant.set("ann's")
        entered.set()
        assert go_on.wait(20)
        return "ann"

    app = Application(auth=AuthConfig(principal=RequestKey("user", str), verify=verify, challenges=["Test"]))

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        raise AssertionError

    server = AsyncServer(app, ServerConfig(listen=[ListenConfig(host="127.0.0.1", port=0)]))
    loop = asyncio.new_event_loop()
    loop.set_exception_handler(lambda *_: None)
    loop.run_until_complete(server.start())
    seen: list[str] = []

    async def others() -> None:
        tasks = weakref.WeakSet(server._dispatcher.tasks)  # type: ignore[union-attr]
        assert len(tasks) == 1
        LoopBridge.current()  # finds the closed loop, and lets go of its requests
        go_on.set()  # until it is over, the login holds its request
        for _ in range(500):
            gc.collect()
            if not tasks:
                break
            await asyncio.sleep(0.01)
        assert not tasks
        seen.append(tenant.get())

    try:
        with socket.create_connection(("127.0.0.1", server.addresses[0].port), 5) as peer:
            peer.sendall(GET % b"")
            loop.run_until_complete(asyncio.to_thread(entered.wait, 5))
            loop.close()
            del loop
            asyncio.run(others())
    finally:
        go_on.set()
    assert seen == ["none"]
