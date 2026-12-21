"""AsyncServer and SyncServer: both forms in both execution modes (start/stop, serve_forever, run, signals)."""

from __future__ import annotations

import asyncio
import http.client
import os
import signal
import threading
import time
from collections.abc import Callable

import pytest
from wirehawk.client import AsyncClient, SyncClient
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncServer,
    ExecutionConfig,
    ExecutionMode,
    ListenConfig,
    Response,
    Server,
    ServerConfig,
    SyncRequest,
    SyncServer,
    WorkersConfig,
)

DEADLINE = 10.0
MODES = [ExecutionMode.AUTO, ExecutionMode.THREADED]


def config(mode: ExecutionMode, **kw: object) -> ServerConfig:
    return ServerConfig(
        listen=(ListenConfig(host="127.0.0.1", port=0),),
        execution=ExecutionConfig(mode=mode, io_threads=1, handler_threads=2),
        **kw,  # type: ignore[arg-type]
    )


def make_app(mode: ExecutionMode) -> tuple[Application, list[str]]:
    """An app with a handler of the kind ``mode`` serves, and its lifecycle hooks (sync and async ones)."""
    app = Application()
    if mode is ExecutionMode.THREADED:

        @app.get("/")
        def index(request: SyncRequest) -> Response:
            return Response(text="ok")

    else:

        @app.get("/")
        async def aindex(request: AsyncRequest) -> Response:
            return Response(text="ok")

        @app.get("/sync")
        def sindex(request: SyncRequest) -> Response:
            return Response(text="sync ok")

    calls: list[str] = []

    async def astartup(_app: Application) -> None:
        calls.append("startup")

    app.on_startup.append(astartup)
    app.on_shutdown.append(lambda _app: calls.append("shutdown"))

    async def acleanup(_app: Application) -> None:
        calls.append("cleanup")

    app.on_cleanup.append(acleanup)
    return app, calls


def get(port: int, path: str = "/") -> tuple[int, bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=DEADLINE)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def refused(port: int) -> bool:
    try:
        get(port)
    except OSError:
        return True
    return False


def wait_for(cond: Callable[[], bool], what: str) -> None:
    end = time.monotonic() + DEADLINE
    while not cond():
        if time.monotonic() > end:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(0.01)


# ---------------------------------------------------------------- the base
def test_server_base_cannot_be_instantiated() -> None:
    with pytest.raises(TypeError, match=r"Server is the common base.*AsyncServer.*SyncServer"):
        Server(Application())


def test_both_forms_are_servers() -> None:
    app = Application()
    for cls in (AsyncServer, SyncServer):
        server = cls(app, config(ExecutionMode.AUTO))
        assert isinstance(server, Server)
        assert not server.running and server.addresses == [] and server.connection_count == 0
    assert not issubclass(AsyncServer, SyncServer) and not issubclass(SyncServer, AsyncServer)


def test_application_server_factories() -> None:
    app = Application()
    cfg = config(ExecutionMode.THREADED)
    a, s = app.make_async_server(cfg), app.make_sync_server(cfg)
    assert type(a) is AsyncServer and type(s) is SyncServer
    assert a.app is app and s.config is cfg and app.config is cfg


# ---------------------------------------------------------------- SyncServer
@pytest.mark.parametrize("mode", MODES)
def test_sync_server_start_stop(mode: ExecutionMode) -> None:
    app, calls = make_app(mode)
    server = SyncServer(app, config(mode))
    server.start()
    try:
        assert server.running and server.mode is mode
        port = server.addresses[0].port
        with SyncClient() as client:
            r = client.get(f"http://127.0.0.1:{port}/")
            assert (r.status_code, r.text) == (200, "ok")
            if mode is ExecutionMode.AUTO:  # a def handler next to the async one
                assert client.get(f"http://127.0.0.1:{port}/sync").text == "sync ok"
        assert calls == ["startup"]
        with pytest.raises(RuntimeError, match="already started"):
            server.start()
    finally:
        server.stop()
    assert not server.running
    assert calls == ["startup", "shutdown", "cleanup"]
    assert refused(port)
    server.stop()  # idempotent
    assert calls == ["startup", "shutdown", "cleanup"]


@pytest.mark.parametrize("mode", MODES)
def test_sync_server_can_restart(mode: ExecutionMode) -> None:
    app, calls = make_app(mode)
    server = SyncServer(app, config(mode))
    for _ in range(2):
        server.start()
        assert get(server.addresses[0].port) == (200, b"ok")
        server.stop()
    assert calls == ["startup", "shutdown", "cleanup"] * 2


@pytest.mark.parametrize("mode", MODES)
def test_sync_server_serve_forever_and_request_stop(mode: ExecutionMode) -> None:
    app, calls = make_app(mode)
    server = SyncServer(app, config(mode))
    errors: list[BaseException] = []

    def main() -> None:
        try:
            server.serve_forever()
        except BaseException as exc:  # pragma: no cover - reported below
            errors.append(exc)

    t = threading.Thread(target=main, daemon=True)
    t.start()
    wait_for(lambda: server.running, "serve_forever start")
    assert get(server.addresses[0].port) == (200, b"ok")
    server.request_stop()
    t.join(DEADLINE)
    assert not t.is_alive() and not errors
    assert not server.running
    assert calls == ["startup", "shutdown", "cleanup"]


@pytest.mark.parametrize("mode", MODES)
def test_sync_server_serve_forever_honours_an_earlier_request_stop(mode: ExecutionMode) -> None:
    app, calls = make_app(mode)
    server = SyncServer(app, config(mode))
    server.request_stop()
    server.serve_forever()  # starts, sees the request, stops
    assert calls == ["startup", "shutdown", "cleanup"]


@pytest.mark.parametrize("mode", MODES)
def test_sync_server_start_failure_runs_cleanup(mode: ExecutionMode) -> None:
    app, calls = make_app(mode)

    def fail(_app: Application) -> None:
        raise RuntimeError("startup failed")

    app.on_startup.append(fail)
    server = SyncServer(app, config(mode))
    with pytest.raises(RuntimeError, match="startup failed"):
        server.start()
    assert not server.running and server._loop_thread is None
    assert calls == ["startup", "shutdown", "cleanup"]


def test_sync_server_auto_runs_async_handlers_on_its_own_loop_thread() -> None:
    app = Application()
    seen: list[threading.Thread] = []

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        seen.append(threading.current_thread())
        return Response(text="ok")

    server = SyncServer(app, config(ExecutionMode.AUTO))
    server.start()
    try:
        assert get(server.addresses[0].port) == (200, b"ok")
    finally:
        server.stop()
    assert seen and seen[0] is not threading.current_thread()
    assert seen[0].name == "wirehawk-loop"


@pytest.mark.skipif(threading.current_thread() is not threading.main_thread(), reason="needs the main thread")
@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
@pytest.mark.parametrize("mode", MODES)
def test_sync_server_run_stops_on_signal(sig: int, mode: ExecutionMode) -> None:
    app, calls = make_app(mode)
    before = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
    server = SyncServer(app, config(mode))
    errors: list[BaseException] = []

    def killer() -> None:
        try:
            wait_for(lambda: server.running, "run() start")
            assert get(server.addresses[0].port) == (200, b"ok")
        except BaseException as exc:  # pragma: no cover - reported below
            errors.append(exc)
            server.request_stop()
            return
        os.kill(os.getpid(), sig)

    t = threading.Thread(target=killer, daemon=True)
    t.start()
    server.run()
    t.join(DEADLINE)
    assert not errors
    assert not server.running
    assert calls == ["startup", "shutdown", "cleanup"]
    assert {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)} == before


# ---------------------------------------------------------------- AsyncServer
@pytest.mark.parametrize("mode", MODES)
async def test_async_server_start_stop(mode: ExecutionMode) -> None:
    app, calls = make_app(mode)
    server = AsyncServer(app, config(mode))
    await server.start()
    try:
        assert server.running and server.mode is mode
        port = server.addresses[0].port
        async with AsyncClient() as client:
            r = await client.get(f"http://127.0.0.1:{port}/")
            assert (r.status_code, r.text) == (200, "ok")
            if mode is ExecutionMode.AUTO:
                assert (await client.get(f"http://127.0.0.1:{port}/sync")).text == "sync ok"
        assert calls == ["startup"]
        with pytest.raises(RuntimeError, match="already started"):
            await server.start()
    finally:
        await server.stop()
    assert not server.running
    assert calls == ["startup", "shutdown", "cleanup"]
    assert await asyncio.to_thread(refused, port)
    await server.stop()  # idempotent
    assert calls == ["startup", "shutdown", "cleanup"]


@pytest.mark.parametrize("mode", MODES)
async def test_async_server_serve_forever_and_request_stop(mode: ExecutionMode) -> None:
    app, calls = make_app(mode)
    server = AsyncServer(app, config(mode))
    task = asyncio.create_task(server.serve_forever())
    while not server.running:
        await asyncio.sleep(0.01)
    assert await asyncio.to_thread(get, server.addresses[0].port) == (200, b"ok")
    await asyncio.to_thread(server.request_stop)  # from another thread
    await asyncio.wait_for(task, DEADLINE)
    assert not server.running
    assert calls == ["startup", "shutdown", "cleanup"]


@pytest.mark.parametrize("mode", MODES)
async def test_async_server_serve_forever_cancellation_stops(mode: ExecutionMode) -> None:
    app, calls = make_app(mode)
    server = AsyncServer(app, config(mode))
    await server.start()
    task = asyncio.create_task(server.serve_forever())
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert not server.running
    assert calls == ["startup", "shutdown", "cleanup"]


async def test_async_server_threaded_keeps_the_calling_loop_free() -> None:
    """THREADED mode: the lifecycle hooks run on the server's hook loop thread, not on the caller's loop."""
    app, _ = make_app(ExecutionMode.THREADED)
    hook_loops: list[asyncio.AbstractEventLoop] = []

    async def startup(_app: Application) -> None:
        hook_loops.append(asyncio.get_running_loop())

    app.on_startup.append(startup)
    server = AsyncServer(app, config(ExecutionMode.THREADED))
    ticks = 0

    async def ticker() -> None:
        nonlocal ticks
        while True:
            ticks += 1
            await asyncio.sleep(0)

    tick_task = asyncio.create_task(ticker())
    try:
        await server.start()
        await server.stop()
    finally:
        tick_task.cancel()
    assert hook_loops and hook_loops[0] is not asyncio.get_running_loop()
    assert ticks > 0  # the loop ran while the blocking steps ran in a worker thread


async def test_async_server_threaded_start_cancelled_leaves_nothing_running() -> None:
    app, calls = make_app(ExecutionMode.THREADED)
    entered, release = threading.Event(), threading.Event()

    def slow_startup(_app: Application) -> None:
        entered.set()
        release.wait(DEADLINE)

    app.on_startup.append(slow_startup)
    server = AsyncServer(app, config(ExecutionMode.THREADED))
    task = asyncio.create_task(server.start())
    assert await asyncio.to_thread(entered.wait, DEADLINE)
    task.cancel()
    await asyncio.sleep(0.05)
    assert not task.done()  # the blocking start cannot be interrupted: it is waited for
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, DEADLINE)
    assert not server.running
    assert calls == ["startup", "shutdown", "cleanup"]


async def test_async_server_threaded_start_failure_after_cancel_is_not_undone_twice() -> None:
    app, calls = make_app(ExecutionMode.THREADED)
    entered, release = threading.Event(), threading.Event()

    def failing_startup(_app: Application) -> None:
        entered.set()
        release.wait(DEADLINE)
        raise RuntimeError("startup failed")

    app.on_startup.append(failing_startup)
    server = AsyncServer(app, config(ExecutionMode.THREADED))
    task = asyncio.create_task(server.start())
    assert await asyncio.to_thread(entered.wait, DEADLINE)
    task.cancel()
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, DEADLINE)
    assert not server.running
    assert calls == ["startup", "shutdown", "cleanup"]


async def test_async_server_threaded_stop_cancelled_still_stops() -> None:
    app, calls = make_app(ExecutionMode.THREADED)
    server = AsyncServer(app, config(ExecutionMode.THREADED))
    await server.start()
    task = asyncio.create_task(server.stop())
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert not server.running
    assert calls == ["startup", "shutdown", "cleanup"]


@pytest.mark.skipif(threading.current_thread() is not threading.main_thread(), reason="needs the main thread")
@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
@pytest.mark.parametrize("mode", MODES)
async def test_async_server_run_stops_on_signal(sig: int, mode: ExecutionMode) -> None:
    app, calls = make_app(mode)
    server = AsyncServer(app, config(mode))
    task = asyncio.create_task(server.run())
    while not server.running:
        await asyncio.sleep(0.01)
    assert await asyncio.to_thread(get, server.addresses[0].port) == (200, b"ok")
    os.kill(os.getpid(), sig)
    await asyncio.wait_for(task, DEADLINE)
    assert not server.running
    assert calls == ["startup", "shutdown", "cleanup"]
    loop = asyncio.get_running_loop()
    assert not loop.remove_signal_handler(sig)  # run() removed its handlers


async def test_async_server_run_outside_the_main_thread_has_no_signal_handlers() -> None:
    app, calls = make_app(ExecutionMode.AUTO)
    result: list[BaseException | None] = []
    server = AsyncServer(app, config(ExecutionMode.AUTO))

    def main() -> None:
        try:
            asyncio.run(server.run())
            result.append(None)
        except BaseException as exc:  # pragma: no cover - reported below
            result.append(exc)

    t = threading.Thread(target=main, daemon=True)
    t.start()
    await asyncio.to_thread(wait_for, lambda: server.running, "run() start")
    server.request_stop()
    await asyncio.to_thread(t.join, DEADLINE)
    assert result == [None]
    assert calls == ["startup", "shutdown", "cleanup"]


async def test_async_server_run_refuses_worker_processes() -> None:
    app, calls = make_app(ExecutionMode.AUTO)
    cfg = ServerConfig(listen=(ListenConfig(host="127.0.0.1", port=1),), workers=WorkersConfig(processes=2))
    server = AsyncServer(app, cfg)  # port 1 is never bound: run() refuses first
    with pytest.raises(TypeError, match=r"SyncServer\(app\)\.run\(\) or app\.run\(\)"):
        await server.run()
    assert not server.running and calls == []


# ---------------------------------------------------------------- mode mismatches name the alternative
@pytest.mark.parametrize("cls", [AsyncServer, SyncServer])
async def test_mode_mismatch_errors_name_the_alternative(cls: type[AsyncServer] | type[SyncServer]) -> None:
    async_app, _ = make_app(ExecutionMode.AUTO)
    server = cls(async_app, config(ExecutionMode.THREADED))
    with pytest.raises(TypeError, match=r"async: GET /.*use ExecutionMode\.AUTO"):
        await _start(server)

    async def amw(request: AsyncRequest, handler: Callable[..., object]) -> object:
        return await handler(request)  # type: ignore[misc]

    def smw(request: SyncRequest, handler: Callable[..., object]) -> object:
        return handler(request)

    threaded_app, _ = make_app(ExecutionMode.THREADED)
    threaded_app.middlewares.append(amw)
    with pytest.raises(TypeError, match=r"blocking middlewares.*AsyncMiddleware needs ExecutionMode\.AUTO"):
        await _start(cls(threaded_app, config(ExecutionMode.THREADED)))

    auto_app, _ = make_app(ExecutionMode.AUTO)
    auto_app.middlewares.append(smw)
    with pytest.raises(TypeError, match=r"async middlewares.*SyncMiddleware needs ExecutionMode\.THREADED"):
        await _start(cls(auto_app, config(ExecutionMode.AUTO)))


async def _start(server: Server) -> None:
    if isinstance(server, AsyncServer):
        await server.start()
    else:
        assert isinstance(server, SyncServer)
        await asyncio.to_thread(server.start)


# ---------------------------------------------------------------- concurrent lifecycle calls
@pytest.mark.parametrize("mode", MODES)
def test_sync_server_concurrent_stops(mode: ExecutionMode) -> None:
    app, calls = make_app(mode)
    server = SyncServer(app, config(mode))
    server.start()
    barrier = threading.Barrier(3)
    errors: list[BaseException] = []

    def stop() -> None:
        try:
            barrier.wait(DEADLINE)
            server.stop()
        except BaseException as exc:  # pragma: no cover - reported below
            errors.append(exc)

    threads = [threading.Thread(target=stop, daemon=True) for _ in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(DEADLINE)
    assert not any(t.is_alive() for t in threads), "a concurrent stop() hung"
    assert not errors and not server.running
    assert calls == ["startup", "shutdown", "cleanup"]


@pytest.mark.parametrize("mode", MODES)
async def test_async_server_concurrent_stops(mode: ExecutionMode) -> None:
    app, calls = make_app(mode)
    server = AsyncServer(app, config(mode))
    await server.start()
    await asyncio.wait_for(asyncio.gather(server.stop(), server.stop(), server.stop()), DEADLINE)
    assert not server.running
    assert calls == ["startup", "shutdown", "cleanup"]


@pytest.mark.parametrize("mode", MODES)
async def test_async_server_concurrent_starts_start_once(mode: ExecutionMode) -> None:
    app, calls = make_app(mode)
    server = AsyncServer(app, config(mode))
    results = await asyncio.gather(server.start(), server.start(), return_exceptions=True)
    try:
        errors = [r for r in results if isinstance(r, BaseException)]
        assert len(errors) == 1 and isinstance(errors[0], RuntimeError)
        assert "already started" in str(errors[0])
        assert server.running and calls == ["startup"]
    finally:
        await server.stop()
    assert calls == ["startup", "shutdown", "cleanup"]


@pytest.mark.parametrize("mode", MODES)
def test_sync_server_concurrent_starts_start_once(mode: ExecutionMode) -> None:
    app, calls = make_app(mode)
    server = SyncServer(app, config(mode))
    barrier = threading.Barrier(2)
    outcomes: list[BaseException | None] = []

    def start() -> None:
        barrier.wait(DEADLINE)
        try:
            server.start()
            outcomes.append(None)
        except BaseException as exc:
            outcomes.append(exc)

    threads = [threading.Thread(target=start, daemon=True) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(DEADLINE)
    try:
        assert outcomes.count(None) == 1
        (error,) = [o for o in outcomes if o is not None]
        assert isinstance(error, RuntimeError) and "already started" in str(error)
        assert calls == ["startup"]
    finally:
        server.stop()
    assert calls == ["startup", "shutdown", "cleanup"]
