"""AsyncServer and SyncServer: both forms in both execution modes (start/stop, serve_forever, run, signals)."""

from __future__ import annotations

import asyncio
import contextlib
import http.client
import os
import signal
import threading
import time
from collections.abc import Callable, Iterator
from typing import Any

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


# ---------------------------------------------------------------- run() on the calling thread
MAIN_ONLY = pytest.mark.skipif(
    threading.current_thread() is not threading.main_thread(), reason="needs the main thread"
)


def _hook_probe(app: Application, seen: dict[str, object]) -> None:
    """A startup hook that records its thread, uses loop signal handlers, then raises SIGTERM."""

    async def startup(_app: Application) -> None:
        seen["thread"] = threading.current_thread()
        loop = asyncio.get_running_loop()
        loop.add_signal_handler(signal.SIGHUP, lambda: None)  # needs the main thread's loop
        loop.remove_signal_handler(signal.SIGHUP)
        seen["signals"] = True
        loop.call_later(0.1, os.kill, os.getpid(), signal.SIGTERM)

    app.on_startup.append(startup)


@MAIN_ONLY
@pytest.mark.parametrize("entry", ["app.run", "run_app", "SyncServer.run"])
def test_blocking_run_in_auto_mode_runs_the_loop_on_the_calling_thread(entry: str) -> None:
    from wirehawk.web import run_app

    app, calls = make_app(ExecutionMode.AUTO)
    seen: dict[str, object] = {}
    _hook_probe(app, seen)
    cfg = config(ExecutionMode.AUTO)
    before = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    if entry == "app.run":
        app.run(cfg)
    elif entry == "run_app":
        run_app(app, config=cfg)
    else:
        SyncServer(app, cfg).run()
    assert seen == {"thread": threading.main_thread(), "signals": True}
    assert calls == ["startup", "shutdown", "cleanup"]
    assert {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)} == before


@pytest.mark.parametrize("mode", MODES)
def test_sync_server_stop_from_another_thread_ends_run(mode: ExecutionMode) -> None:
    app, calls = make_app(mode)
    server = SyncServer(app, config(mode))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    wait_for(lambda: server.running, "run() start")
    stopper = threading.Thread(target=server.stop, daemon=True)
    stopper.start()
    stopper.join(DEADLINE)
    t.join(DEADLINE)
    assert not stopper.is_alive() and not t.is_alive(), "stop() or run() hung"
    assert not server.running
    assert calls == ["startup", "shutdown", "cleanup"]


# ---------------------------------------------------------------- stop() from the server's own code
def bounded[T](fn: Callable[[], T], what: str) -> T:
    """Run ``fn`` in a daemon thread; a hang fails the test instead of hanging it."""
    result: list[T] = []
    error: list[BaseException] = []

    def target() -> None:
        try:
            result.append(fn())
        except BaseException as exc:
            error.append(exc)

    t = threading.Thread(target=target, daemon=True)
    t.start()
    t.join(DEADLINE)
    assert not t.is_alive(), f"{what} hung"
    if error:
        raise error[0]
    return result[0]


REQUEST_STOP_HINT = r"request_stop\(\)"


@pytest.mark.parametrize("kind", ["async", "def", "def behind a middleware"])
def test_sync_server_stop_from_a_handler_raises(kind: str) -> None:
    """AUTO mode: an async handler (loop thread) or def handler (worker or executor thread) cannot wait for the stop."""
    app = Application()
    if kind == "def behind a middleware":  # the def handler runs on the executor, not the worker pool

        async def passthrough(request: AsyncRequest, handler: Callable[[AsyncRequest], Any]) -> Any:
            return await handler(request)

        app.middlewares.append(passthrough)
    server = SyncServer(app, config(ExecutionMode.AUTO))

    def attempt() -> str:
        try:
            server.stop()
        except RuntimeError as exc:
            return str(exc)
        return "stopped"  # pragma: no cover - the regression this test catches

    if kind == "async":

        @app.get("/stop")
        async def astop(request: AsyncRequest) -> Response:
            return Response(text=attempt())

    else:

        @app.get("/stop")
        def sstop(request: SyncRequest) -> Response:
            return Response(text=attempt())

    server.start()
    try:
        status, body = bounded(lambda: get(server.addresses[0].port, "/stop"), "stop() from a handler")
        assert status == 200
        assert b"request_stop()" in body
        assert server.running
    finally:
        bounded(server.stop, "stop() after the handler")
    assert not server.running


def test_sync_server_stop_from_a_threaded_def_handler_raises() -> None:
    """THREADED mode: stop() from a native worker thread raised std::terminate before (out of a join)."""
    app = Application()
    server = SyncServer(app, config(ExecutionMode.THREADED))

    @app.get("/stop")
    def sstop(request: SyncRequest) -> Response:
        try:
            server.stop()
        except RuntimeError as exc:
            return Response(text=str(exc))
        return Response(text="stopped")  # pragma: no cover - the regression this test catches

    server.start()
    try:
        status, body = bounded(lambda: get(server.addresses[0].port, "/stop"), "stop() from a handler")
        assert (status, b"request_stop()" in body) == (200, True)
    finally:
        bounded(server.stop, "stop() after the handler")


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("hook", ["on_shutdown", "on_cleanup"])
def test_sync_server_stop_from_a_shutdown_hook_is_a_no_op(mode: ExecutionMode, hook: str) -> None:
    app, calls = make_app(mode)
    server = SyncServer(app, config(mode))
    getattr(app, hook).append(lambda _app: (server.stop(), calls.append("nested stop returned")))
    server.start()
    bounded(server.stop, f"stop() with a stop() in {hook}")
    assert not server.running
    assert "nested stop returned" in calls
    assert calls[0] == "startup" and calls[-1] in ("cleanup", "nested stop returned")
    server.start()  # the lifecycle lock was released
    bounded(server.stop, "the next stop()")


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("method", ["stop", "start"])
def test_sync_server_start_or_stop_from_a_startup_hook_raises(mode: ExecutionMode, method: str) -> None:
    app, calls = make_app(mode)
    server = SyncServer(app, config(mode))
    armed = [True]

    def startup(_app: Application) -> None:
        if armed.pop() if armed else False:
            getattr(server, method)()

    app.on_startup.append(startup)
    with pytest.raises(RuntimeError, match=REQUEST_STOP_HINT if method == "stop" else "own"):
        bounded(server.start, f"{method}() from a startup hook")
    assert not server.running
    assert calls == ["startup", "shutdown", "cleanup"]
    bounded(server.start, "the next start()")
    bounded(server.stop, "the next stop()")


@MAIN_ONLY
@pytest.mark.parametrize("mode", MODES)
def test_sync_server_run_with_a_stopping_shutdown_hook_ends_on_sigterm(mode: ExecutionMode) -> None:
    app, calls = make_app(mode)
    server = SyncServer(app, config(mode))
    app.on_shutdown.append(lambda _app: server.stop())
    threading.Thread(
        target=lambda: (wait_for(lambda: server.running, "run() start"), os.kill(os.getpid(), signal.SIGTERM)),
        daemon=True,
    ).start()
    watchdog = threading.Timer(DEADLINE, server.request_stop)  # never fires unless run() hangs
    watchdog.start()
    try:
        server.run()
    finally:
        watchdog.cancel()
    assert not server.running
    assert calls == ["startup", "shutdown", "cleanup"]


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("hook", ["on_shutdown", "on_cleanup"])
async def test_async_server_stop_from_a_shutdown_hook_is_a_no_op(mode: ExecutionMode, hook: str) -> None:
    app, calls = make_app(mode)
    server = AsyncServer(app, config(mode))

    async def nested(_app: Application) -> None:
        await server.stop()
        calls.append("nested stop returned")

    getattr(app, hook).append(nested)
    await server.start()
    await asyncio.wait_for(server.stop(), DEADLINE)
    assert not server.running and "nested stop returned" in calls
    await server.start()
    await asyncio.wait_for(server.stop(), DEADLINE)


@pytest.mark.parametrize("mode", MODES)
async def test_async_server_stop_from_a_startup_hook_raises(mode: ExecutionMode) -> None:
    app, calls = make_app(mode)
    server = AsyncServer(app, config(mode))

    async def startup(_app: Application) -> None:
        await server.stop()

    app.on_startup.append(startup)
    with pytest.raises(RuntimeError, match=REQUEST_STOP_HINT):
        await asyncio.wait_for(server.start(), DEADLINE)
    assert not server.running
    assert calls == ["startup", "shutdown", "cleanup"]


# ---------------------------------------------------------------- AsyncServer.run() restores signals
def _custom_handler(signum: int, frame: object) -> None:  # pragma: no cover - never delivered
    pass


@MAIN_ONLY
@pytest.mark.parametrize("mode", MODES)
async def test_async_server_run_restores_signal_dispositions(mode: ExecutionMode) -> None:
    original = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, _custom_handler)
    try:
        app, _calls = make_app(mode)
        server = AsyncServer(app, config(mode))
        task = asyncio.create_task(server.run())
        while not server.running:
            await asyncio.sleep(0.01)
        os.kill(os.getpid(), signal.SIGTERM)
        await asyncio.wait_for(task, DEADLINE)
        assert signal.getsignal(signal.SIGINT) is signal.SIG_IGN
        assert signal.getsignal(signal.SIGTERM) is _custom_handler
    finally:
        for sig, handler in original.items():
            signal.signal(sig, handler)


@MAIN_ONLY
async def test_async_server_run_restores_an_existing_loop_signal_handler() -> None:
    loop = asyncio.get_running_loop()
    hits: list[int] = []
    loop.add_signal_handler(signal.SIGTERM, hits.append, 1)
    try:
        app, _calls = make_app(ExecutionMode.AUTO)
        server = AsyncServer(app, config(ExecutionMode.AUTO))
        loop.call_later(0.2, server.request_stop)
        await asyncio.wait_for(server.run(), DEADLINE)
        os.kill(os.getpid(), signal.SIGTERM)
        for _ in range(100):
            if hits:
                break
            await asyncio.sleep(0.01)
        assert hits == [1]
    finally:
        loop.remove_signal_handler(signal.SIGTERM)


# ---------------------------------------------------------------- AsyncServer start/stop ordering
def _slow_shutdown(app: Application, seconds: float) -> None:
    async def slow(_app: Application) -> None:
        await asyncio.sleep(seconds)

    app.on_shutdown.append(slow)


@pytest.mark.parametrize("mode", MODES)
async def test_async_server_start_waits_for_a_stop_in_progress(mode: ExecutionMode) -> None:
    app, calls = make_app(mode)
    _slow_shutdown(app, 0.3)
    server = AsyncServer(app, config(mode))
    await server.start()
    stopping = asyncio.create_task(server.stop())
    await asyncio.sleep(0.05)
    await asyncio.wait_for(server.start(), DEADLINE)
    try:
        assert stopping.done()
        assert calls == ["startup", "shutdown", "cleanup", "startup"]
        assert server.running
        path = "/" if mode is ExecutionMode.THREADED else "/sync"  # a def handler: the worker pool is alive
        assert (await asyncio.to_thread(get, server.addresses[0].port, path))[0] == 200
    finally:
        await server.stop()


@pytest.mark.parametrize("mode", MODES)
async def test_async_server_second_stop_waits_for_the_first(mode: ExecutionMode) -> None:
    app, calls = make_app(mode)
    _slow_shutdown(app, 0.3)
    server = AsyncServer(app, config(mode))
    await server.start()
    first = asyncio.create_task(server.stop())
    await asyncio.sleep(0.05)
    await asyncio.wait_for(server.stop(), DEADLINE)
    assert calls == ["startup", "shutdown", "cleanup"]  # finished, not just begun
    await first


async def test_async_server_threaded_start_cancelled_twice_leaves_nothing_running() -> None:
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
    task.cancel()
    await asyncio.sleep(0.05)
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, DEADLINE)
    assert not server.running
    assert calls == ["startup", "shutdown", "cleanup"]


async def test_async_server_threaded_start_cancelled_again_during_the_undo() -> None:
    app, calls = make_app(ExecutionMode.THREADED)
    entered, release = threading.Event(), threading.Event()
    undoing, finish_undo = threading.Event(), threading.Event()

    def slow_startup(_app: Application) -> None:
        entered.set()
        release.wait(DEADLINE)

    def slow_shutdown(_app: Application) -> None:
        undoing.set()
        finish_undo.wait(DEADLINE)

    app.on_startup.append(slow_startup)
    app.on_shutdown.append(slow_shutdown)
    server = AsyncServer(app, config(ExecutionMode.THREADED))
    task = asyncio.create_task(server.start())
    assert await asyncio.to_thread(entered.wait, DEADLINE)
    task.cancel()
    release.set()
    assert await asyncio.to_thread(undoing.wait, DEADLINE)
    task.cancel()
    await asyncio.sleep(0.05)
    finish_undo.set()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, DEADLINE)
    assert not server.running
    assert calls == ["startup", "shutdown", "cleanup"]  # the undo finished before start() returned


@pytest.mark.parametrize("eager", [True, False])
async def test_async_server_stop_from_its_own_async_handler_raises(eager: bool) -> None:
    app = Application()
    server = AsyncServer(app, config(ExecutionMode.AUTO))
    other = AsyncServer(Application(), config(ExecutionMode.AUTO))

    @app.get("/stop")
    async def astop(request: AsyncRequest) -> Response:
        if not eager:
            await asyncio.sleep(0)  # the handler task is past its eager first step
        try:
            await server.stop()
        except RuntimeError as exc:
            return Response(text=str(exc))
        return Response(text="stopped")  # pragma: no cover - the regression this test catches

    @app.get("/stop-other")
    async def aother(request: AsyncRequest) -> Response:
        await other.stop()  # another server's stop() is fine from here
        return Response(text="other stopped")

    await server.start()
    await other.start()
    try:
        status, body = await asyncio.wait_for(asyncio.to_thread(get, server.addresses[0].port, "/stop"), DEADLINE)
        assert status == 200 and b"request_stop()" in body
        assert server.running
        assert await asyncio.wait_for(asyncio.to_thread(get, server.addresses[0].port, "/stop-other"), DEADLINE) == (
            200,
            b"other stopped",
        )
        assert not other.running
    finally:
        await asyncio.wait_for(server.stop(), DEADLINE)
        await other.stop()


def test_loop_thread_run_raises_a_timeout_error_of_the_hooks_themselves() -> None:
    from wirehawk.web.server import _LoopThread

    async def hooks() -> None:
        raise TimeoutError("from the hook")

    loop_thread = _LoopThread()
    try:
        with pytest.raises(TimeoutError, match="from the hook"):
            loop_thread.run(hooks, timeout=DEADLINE)
    finally:
        loop_thread.close()


async def test_async_server_threaded_cancelled_start_logs_a_failing_undo(caplog: pytest.LogCaptureFixture) -> None:
    app, calls = make_app(ExecutionMode.THREADED)
    entered, release = threading.Event(), threading.Event()

    def slow_startup(_app: Application) -> None:
        entered.set()
        release.wait(DEADLINE)

    def failing_shutdown(_app: Application) -> None:
        raise RuntimeError("shutdown failed")

    app.on_startup.append(slow_startup)
    app.on_shutdown.append(failing_shutdown)
    server = AsyncServer(app, config(ExecutionMode.THREADED))
    task = asyncio.create_task(server.start())
    assert await asyncio.to_thread(entered.wait, DEADLINE)
    task.cancel()
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, DEADLINE)
    assert not server.running
    assert calls == ["startup", "shutdown", "cleanup"]
    assert "error undoing a cancelled server start" in caplog.text


# ---------------------------------------------------------------- AUTO run() and a stop() from another thread
def _slow_stop_app(mode: ExecutionMode) -> tuple[Application, list[str]]:
    app, calls = make_app(mode)

    async def slow_shutdown(_app: Application) -> None:
        await asyncio.sleep(0.6)

    app.on_shutdown.append(slow_shutdown)
    return app, calls


@pytest.mark.parametrize("mode", MODES)
def test_run_with_a_stop_request_during_a_foreign_stop(mode: ExecutionMode) -> None:
    app, calls = _slow_stop_app(mode)
    server = SyncServer(app, config(mode))
    runner = threading.Thread(target=server.run, daemon=True)
    runner.start()
    wait_for(lambda: server.running, "run() start")
    threading.Timer(0.2, server.request_stop).start()  # arrives while the stop() below runs
    bounded(server.stop, "stop() from another thread")
    runner.join(DEADLINE)
    assert not runner.is_alive(), "run() hung"
    assert not server.running
    assert calls == ["startup", "shutdown", "cleanup"]


_SIGNAL_DURING_FOREIGN_STOP = """
import asyncio, os, signal, sys, threading, time
from wirehawk.web import Application, AsyncRequest, ExecutionConfig, ExecutionMode, ListenConfig, Response
from wirehawk.web import ServerConfig, SyncServer
mode = ExecutionMode(sys.argv[1])
app = Application()
calls = []
if mode is ExecutionMode.AUTO:
    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        return Response(text="ok")
async def slow_shutdown(_app):
    calls.append("shutdown")
    await asyncio.sleep(0.6)
app.on_shutdown.append(slow_shutdown)
app.on_cleanup.append(lambda _app: calls.append("cleanup"))
server = SyncServer(app, ServerConfig(listen=(ListenConfig(host="127.0.0.1", port=0),),
                                      execution=ExecutionConfig(mode=mode, io_threads=1, handler_threads=2)))
def other():
    while not server.running:
        time.sleep(0.01)
    threading.Timer(0.2, os.kill, (os.getpid(), signal.SIGTERM)).start()
    server.stop()
    calls.append("stop returned")
threading.Thread(target=other, daemon=True).start()
server.run()
time.sleep(0.1)
print(calls)
"""


@pytest.mark.parametrize("mode", MODES)
def test_run_with_a_signal_during_a_foreign_stop(mode: ExecutionMode) -> None:
    import subprocess
    import sys

    proc = subprocess.run(
        [sys.executable, "-c", _SIGNAL_DURING_FOREIGN_STOP, mode.value],
        capture_output=True,
        text=True,
        timeout=DEADLINE,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "['shutdown', 'cleanup', 'stop returned']"


def test_run_honours_a_stop_request_made_while_its_loop_is_created() -> None:
    app, calls = make_app(ExecutionMode.AUTO)
    servers: list[SyncServer] = []

    def loop_factory() -> asyncio.AbstractEventLoop:
        servers[0].request_stop()  # before run() has its stop event
        return asyncio.new_event_loop()

    cfg = ServerConfig(
        listen=(ListenConfig(host="127.0.0.1", port=0),),
        execution=ExecutionConfig(mode=ExecutionMode.AUTO, io_threads=1, loop_factory=loop_factory),
    )
    server = SyncServer(app, cfg)
    servers.append(server)
    bounded(server.run, "run()")
    assert not server.running
    assert calls == ["startup", "shutdown", "cleanup"]


def test_signal_handlers_skip_a_previous_handler_not_installed_from_python() -> None:
    from wirehawk.web.server import _SignalHandlers

    handlers = _SignalHandlers(lambda: None)
    handlers._previous = {signal.SIGTERM: None}  # what signal.signal() returns for such a handler
    before = signal.getsignal(signal.SIGTERM)
    handlers.__exit__(None, None, None)  # raised TypeError before
    assert signal.getsignal(signal.SIGTERM) is before


def test_foreign_stop_racing_the_end_of_run_leaves_no_stale_stop_request() -> None:
    # Regression: a foreign stop() hands the stop to an AUTO run() outside the lifecycle lock.
    # When run() had meanwhile stopped for another reason (a signal, request_stop()), the
    # hand-off used to set the server's stop request after the fact: it stayed set, and a
    # later serve_forever() on the same server stopped right after starting.
    app, calls = make_app(ExecutionMode.AUTO)
    server = SyncServer(app, config(ExecutionMode.AUTO))
    runner = threading.Thread(target=server.run, daemon=True)
    lifecycle = server._lifecycle
    raced: list[bool] = []

    @contextlib.contextmanager
    def racing_lifecycle() -> Iterator[None]:
        with lifecycle():
            yield
        if threading.current_thread() is not runner and not raced:
            # The foreign stop() saw run() serving and released the lock: run() now
            # stops for another reason and returns before stop() hands the stop over.
            raced.append(True)
            server.request_stop()
            runner.join(DEADLINE)

    server._lifecycle = racing_lifecycle  # type: ignore[method-assign]
    runner.start()
    wait_for(lambda: server.running, "run() start")
    bounded(server.stop, "stop() from another thread")
    assert raced == [True]
    assert not runner.is_alive(), "run() hung"
    assert not server.running
    assert not server._stop_requested

    forever = threading.Thread(target=server.serve_forever, daemon=True)
    forever.start()
    try:
        wait_for(lambda: server.running, "serve_forever() start")
        assert get(server.addresses[0].port) == (200, b"ok")
        assert forever.is_alive() and server.running  # did not stop on a stale request
    finally:
        bounded(server.stop, "stop()")
        forever.join(DEADLINE)
    assert not forever.is_alive()
    assert calls == ["startup", "shutdown", "cleanup"] * 2
