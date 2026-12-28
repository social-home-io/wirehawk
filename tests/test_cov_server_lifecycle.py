"""Server lifecycle: async/threaded start and stop, blocking run(), signals, graceful shutdown, bind errors."""

from __future__ import annotations

import asyncio
import http.client
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import replace

import pytest
import wirehawk.web.server as server_module
from wirehawk._runtime.bridge import LoopBridge
from wirehawk.exceptions import WirehawkError
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncServer,
    BoundAddress,
    ExecutionConfig,
    ExecutionMode,
    ListenConfig,
    Request,
    Response,
    ServerConfig,
    ServerTimeouts,
    SyncRequest,
    SyncServer,
    run_app,
)
from wirehawk.web._channel import AsyncChannel, SyncChannel

DEADLINE = 4.0


# ---------------------------------------------------------------- helpers
def wait_for(cond: Callable[[], bool], timeout: float = DEADLINE, what: str = "condition") -> None:
    end = time.monotonic() + timeout
    while not cond():
        if time.monotonic() > end:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(0.01)


def get(port: int, path: str = "/", host: str = "127.0.0.1", timeout: float = DEADLINE) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def config(
    *listen: ListenConfig,
    mode: ExecutionMode = ExecutionMode.AUTO,
    loop_factory: Callable[[], asyncio.AbstractEventLoop] | None = None,
    **kw: object,
) -> ServerConfig:
    return ServerConfig(
        listen=listen or (ListenConfig(host="127.0.0.1", port=0),),
        execution=ExecutionConfig(mode=mode, io_threads=1, handler_threads=2, loop_factory=loop_factory),
        **kw,  # type: ignore[arg-type]
    )


def async_app() -> Application:
    app = Application()

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        return Response(text="ok")

    return app


def sync_app() -> Application:
    app = Application()

    @app.get("/")
    def index(request: SyncRequest) -> Response:
        return Response(text="ok")

    return app


def hooks(app: Application) -> list[str]:
    calls: list[str] = []
    app.on_startup.append(lambda _app: calls.append("startup"))
    app.on_shutdown.append(lambda _app: calls.append("shutdown"))
    app.on_cleanup.append(lambda _app: calls.append("cleanup"))
    return calls


def occupied_port() -> socket.socket:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen()
    return s


class RunThread:
    """Runs the blocking ``SyncServer.run()`` in a background thread."""

    def __init__(self, server: SyncServer, target: Callable[[], None] | None = None) -> None:
        self.server = server
        self.error: BaseException | None = None
        self._target = target or server.run
        self.thread = threading.Thread(target=self._main, daemon=True)

    def _main(self) -> None:
        try:
            self._target()
        except BaseException as exc:
            self.error = exc

    def __enter__(self) -> RunThread:
        self.thread.start()
        wait_for(lambda: self.server.running or not self.thread.is_alive(), what="server start")
        return self

    def stop(self, timeout: float = DEADLINE) -> bool:
        # request_stop() is remembered even before serve_forever() runs; retrying is harmless.
        end = time.monotonic() + timeout
        while self.thread.is_alive() and time.monotonic() < end:
            self.server.request_stop()
            self.thread.join(0.05)
        return not self.thread.is_alive()

    def __exit__(self, *exc: object) -> None:
        assert self.stop(), "server thread did not stop"
        if self.error is not None and exc[0] is None:
            raise self.error


# ---------------------------------------------------------------- properties / validation
def test_bound_address_url() -> None:
    assert BoundAddress("127.0.0.1", 80, scheme="http").url == "http://127.0.0.1:80"
    assert BoundAddress("::1", 443, scheme="https", http3=True).url == "https://[::1]:443"


def test_initial_state_and_config_override() -> None:
    app = async_app()
    cfg = config()
    server = SyncServer(app, cfg)
    assert app.config is cfg
    assert not server.running
    assert server.connection_count == 0
    assert server.addresses == []
    assert server.mode is ExecutionMode.AUTO
    assert SyncServer(app, config(mode=ExecutionMode.THREADED)).mode is ExecutionMode.THREADED
    # without explicit config the app's config is used
    assert SyncServer(app).config is app.config
    server.request_stop()  # nothing running: no-op


async def test_validation_errors() -> None:
    app = sync_app()

    async def amw(request, handler):
        return await handler(request)

    def smw(request, handler):
        return handler(request)

    app.middlewares.append(amw)
    with pytest.raises(TypeError, match="blocking middlewares"):
        await AsyncServer(app, config(mode=ExecutionMode.THREADED)).start()

    app2 = async_app()
    app2.middlewares.append(smw)
    with pytest.raises(TypeError, match="async middlewares"):
        await AsyncServer(app2, config()).start()

    with pytest.raises(TypeError, match=r"use ExecutionMode\.AUTO"):
        await AsyncServer(async_app(), config(mode=ExecutionMode.THREADED)).start()


async def test_start_without_routes_warns(caplog: pytest.LogCaptureFixture) -> None:
    server = AsyncServer(Application(), config())
    with caplog.at_level("WARNING", logger="wirehawk.web"):
        await server.start()
    try:
        assert "without routes" in caplog.text
        status, _ = await asyncio.to_thread(get, server.addresses[0].port)
        assert status == 404
    finally:
        await server.stop()


# ---------------------------------------------------------------- async lifecycle
async def test_async_start_stop_multiple_addresses() -> None:
    app = async_app()
    calls = hooks(app)
    server = AsyncServer(
        app,
        config(ListenConfig(host="127.0.0.1", port=0), ListenConfig(host="::1", port=0)),
    )
    await server.start()
    try:
        assert server.running
        assert calls == ["startup"]
        assert [a.host for a in server.addresses] == ["127.0.0.1", "::1"]
        assert all(a.port > 0 and a.scheme == "http" and not a.http3 for a in server.addresses)
        assert server.addresses[1].url == f"http://[::1]:{server.addresses[1].port}"
        for addr in server.addresses:
            assert await asyncio.to_thread(get, addr.port, "/", addr.host) == (200, b"ok")
        with pytest.raises(RuntimeError, match="already started"):
            await server.start()
    finally:
        await server.stop()
    assert not server.running
    assert calls == ["startup", "shutdown", "cleanup"]
    await server.stop()  # second stop is a no-op
    assert calls == ["startup", "shutdown", "cleanup"]


async def test_connection_count_tracks_open_connections() -> None:
    server = AsyncServer(async_app(), config())
    await server.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", server.addresses[0].port, timeout=DEADLINE)

        def one() -> int:
            conn.request("GET", "/")
            r = conn.getresponse()
            r.read()
            return r.status

        assert await asyncio.to_thread(one) == 200
        deadline = time.monotonic() + DEADLINE
        while server.connection_count < 1 and time.monotonic() < deadline:
            await asyncio.sleep(0.01)
        assert server.connection_count >= 1
        conn.close()
    finally:
        await server.stop()
    assert server.connection_count == 0


async def test_bind_failure_cleans_up_and_allows_retry() -> None:
    blocker = occupied_port()
    port = blocker.getsockname()[1]
    server = AsyncServer(async_app(), config(ListenConfig(host="127.0.0.1", port=port)))
    try:
        with pytest.raises(WirehawkError, match=r"Address (already )?in use"):  # glibc vs musl strerror
            await server.start()
        assert not server.running
        assert server.connection_count == 0
    finally:
        blocker.close()
    await server.stop()  # never started: no-op


async def test_bind_failure_on_second_address() -> None:
    blocker = occupied_port()
    port = blocker.getsockname()[1]
    server = AsyncServer(
        async_app(),
        config(ListenConfig(host="127.0.0.1", port=0), ListenConfig(host="127.0.0.1", port=port)),
    )
    try:
        with pytest.raises(WirehawkError):
            await server.start()
        assert not server.running
        assert len(server.addresses) == 1  # the first listener was bound before the failure
    finally:
        blocker.close()


async def test_bind_failure_runs_cleanup_hooks() -> None:
    app = async_app()
    calls = hooks(app)
    blocker = occupied_port()
    try:
        with pytest.raises(WirehawkError):
            await AsyncServer(app, config(ListenConfig(host="127.0.0.1", port=blocker.getsockname()[1]))).start()
    finally:
        blocker.close()
    assert calls == ["startup", "shutdown", "cleanup"]


def test_threaded_bind_failure_runs_cleanup_hooks() -> None:
    app = sync_app()
    calls = hooks(app)
    blocker = occupied_port()
    try:
        server = SyncServer(
            app, config(ListenConfig(host="127.0.0.1", port=blocker.getsockname()[1]), mode=ExecutionMode.THREADED)
        )
        with pytest.raises(WirehawkError):
            server.start()
    finally:
        blocker.close()
    assert calls == ["startup", "shutdown", "cleanup"]


async def test_bind_failure_hook_errors_do_not_mask_the_bind_error(caplog: pytest.LogCaptureFixture) -> None:
    app = async_app()
    calls = hooks(app)

    def bad_shutdown(_app: Application) -> None:
        raise RuntimeError("shutdown hook failed")

    app.on_shutdown.insert(0, bad_shutdown)
    blocker = occupied_port()
    try:
        with pytest.raises(WirehawkError):
            await AsyncServer(app, config(ListenConfig(host="127.0.0.1", port=blocker.getsockname()[1]))).start()
    finally:
        blocker.close()
    assert calls == ["startup", "shutdown", "cleanup"]
    assert "after a failed server start" in caplog.text


async def test_serve_forever_and_request_stop() -> None:
    app = async_app()
    calls = hooks(app)
    server = AsyncServer(app, config())
    task = asyncio.create_task(server.serve_forever())
    deadline = time.monotonic() + DEADLINE
    while server._stop_event is None and time.monotonic() < deadline:
        await asyncio.sleep(0.01)
    assert server.running
    assert await asyncio.to_thread(get, server.addresses[0].port) == (200, b"ok")
    # thread-safe stop request from another thread
    await asyncio.to_thread(server.request_stop)
    await asyncio.wait_for(task, DEADLINE)
    assert not server.running
    assert calls == ["startup", "shutdown", "cleanup"]


async def test_serve_forever_cancellation_stops_server() -> None:
    server = AsyncServer(async_app(), config())
    await server.start()  # serve_forever() reuses an already started server
    task = asyncio.create_task(server.serve_forever())
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, DEADLINE)
    assert not server.running


# ---------------------------------------------------------------- graceful shutdown
def _slow_app(entered: threading.Event, release: float) -> Application:
    app = Application()

    @app.get("/slow")
    async def slow(request: AsyncRequest) -> Response:
        entered.set()
        await asyncio.sleep(release)
        return Response(text="done")

    @app.get("/slow-sync")
    def slow_sync(request: SyncRequest) -> Response:
        entered.set()
        time.sleep(release)
        return Response(text="done-sync")

    return app


@pytest.mark.parametrize(("path", "body"), [("/slow", b"done"), ("/slow-sync", b"done-sync")])
async def test_graceful_shutdown_lets_inflight_requests_finish(path: str, body: bytes) -> None:
    entered = threading.Event()
    server = AsyncServer(_slow_app(entered, 0.3), config(timeouts=ServerTimeouts(shutdown_grace=3.0)))
    await server.start()
    port = server.addresses[0].port
    req = asyncio.create_task(asyncio.to_thread(get, port, path))
    try:
        assert await asyncio.to_thread(entered.wait, DEADLINE)
    finally:
        await server.stop()
    assert await asyncio.wait_for(req, DEADLINE) == (200, body)
    # the listener is closed after stop()
    with pytest.raises(OSError):
        await asyncio.to_thread(get, port, "/", "127.0.0.1", 1.0)


async def test_zero_shutdown_grace_drops_inflight_requests() -> None:
    entered = threading.Event()
    server = AsyncServer(_slow_app(entered, 60.0), config(timeouts=ServerTimeouts(shutdown_grace=0)))
    await server.start()
    req = asyncio.create_task(asyncio.to_thread(get, server.addresses[0].port, "/slow"))
    try:
        assert await asyncio.to_thread(entered.wait, DEADLINE)
    finally:
        t0 = time.monotonic()
        await server.stop()
    # with no grace the handler is cancelled right away (not after its 60 s; the bound is CI-generous)
    assert time.monotonic() - t0 < 30
    with pytest.raises((OSError, http.client.HTTPException)):
        await asyncio.wait_for(req, DEADLINE)


async def test_stop_cancels_handlers_after_grace_then_runs_cleanup() -> None:
    entered = threading.Event()
    events: list[str] = []
    app = Application()

    @app.get("/forever")
    async def forever(request: AsyncRequest) -> Response:
        entered.set()
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            await asyncio.sleep(0.05)  # some unwinding work
            events.append("handler cancelled")
            raise
        return Response(text="never")

    app.on_shutdown.append(lambda _app: events.append("shutdown"))
    app.on_cleanup.append(lambda _app: events.append("cleanup"))
    server = AsyncServer(app, config(timeouts=ServerTimeouts(shutdown_grace=0.3)))
    await server.start()
    port = server.addresses[0].port
    req = asyncio.create_task(asyncio.to_thread(get, port, "/forever"))
    assert await asyncio.to_thread(entered.wait, DEADLINE)
    t0 = time.monotonic()
    await server.stop()
    elapsed = time.monotonic() - t0
    # waited the 0.3 s grace period (lower bound), not the handler's 60 s (CI-generous upper bound)
    assert 0.25 <= elapsed < 30, elapsed
    assert events == ["shutdown", "handler cancelled", "cleanup"]
    assert not server._dispatcher.tasks  # type: ignore[union-attr]
    with pytest.raises((OSError, http.client.HTTPException)):
        await asyncio.wait_for(req, DEADLINE)


async def test_stop_closes_listeners_before_shutdown_hooks() -> None:
    app = async_app()
    refused: list[bool] = []
    server = AsyncServer(app, config())

    async def probe(_app: Application) -> None:
        try:
            await asyncio.to_thread(get, port, "/", "127.0.0.1", 1.0)
            refused.append(False)
        except OSError:
            refused.append(True)

    app.on_shutdown.append(probe)
    await server.start()
    port = server.addresses[0].port
    await server.stop()
    assert refused == [True]


@pytest.mark.parametrize("failing", ["shutdown", "cleanup"])
async def test_stop_always_stops_native_server_when_a_hook_raises(failing: str) -> None:
    app = async_app()
    calls: list[str] = []

    def hook(name: str) -> Callable[[Application], None]:
        def run(_app: Application) -> None:
            calls.append(name)
            if name == failing:
                raise RuntimeError(f"{name} hook failed")

        return run

    app.on_shutdown.append(hook("shutdown"))
    app.on_cleanup.append(hook("cleanup"))
    server = AsyncServer(app, config())
    await server.start()
    port = server.addresses[0].port
    with pytest.raises(RuntimeError, match=f"{failing} hook failed"):
        await server.stop()
    assert calls == ["shutdown", "cleanup"]
    assert not server.running
    with pytest.raises(OSError):
        await asyncio.to_thread(get, port, "/", "127.0.0.1", 1.0)


def test_threaded_stop_runs_cleanup_when_shutdown_hook_raises() -> None:
    app = sync_app()
    calls: list[str] = []

    def bad(_app: Application) -> None:
        calls.append("shutdown")
        raise RuntimeError("boom")

    app.on_shutdown.append(bad)
    app.on_cleanup.append(lambda _app: calls.append("cleanup"))
    server = SyncServer(app, config(mode=ExecutionMode.THREADED))
    server.start()
    port = server.addresses[0].port
    with pytest.raises(RuntimeError, match="boom"):
        server.stop()
    assert calls == ["shutdown", "cleanup"]
    with pytest.raises(OSError):
        get(port, "/", "127.0.0.1", 1.0)


# ---------------------------------------------------------------- threaded lifecycle
def test_threaded_start_stop() -> None:
    app = sync_app()
    calls = hooks(app)
    server = SyncServer(app, config(mode=ExecutionMode.THREADED))
    server.start()
    try:
        assert server.running
        assert get(server.addresses[0].port) == (200, b"ok")
        with pytest.raises(RuntimeError, match="already started"):
            server.start()
    finally:
        server.stop()
    assert not server.running
    assert calls == ["startup", "shutdown", "cleanup"]
    server.stop()  # no-op
    assert calls == ["startup", "shutdown", "cleanup"]


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
async def test_sync_server_lifecycle_from_inside_a_running_loop(mode: ExecutionMode) -> None:
    # hooks run on the server's own loop thread even when the calling thread already runs a loop
    app = sync_app()
    calls = hooks(app)
    server = SyncServer(app, config(mode=mode))
    server.start()
    try:
        assert await asyncio.to_thread(get, server.addresses[0].port) == (200, b"ok")
    finally:
        server.stop()
    assert calls == ["startup", "shutdown", "cleanup"]


def test_threaded_bind_failure() -> None:
    blocker = occupied_port()
    try:
        server = SyncServer(
            sync_app(),
            config(ListenConfig(host="127.0.0.1", port=blocker.getsockname()[1]), mode=ExecutionMode.THREADED),
        )
        with pytest.raises(WirehawkError, match=r"Address (already )?in use"):  # glibc vs musl strerror
            server.start()
        assert not server.running
    finally:
        blocker.close()


# ---------------------------------------------------------------- blocking run() in a thread
def test_run_async_in_thread_and_request_stop() -> None:
    app = async_app()
    calls = hooks(app)
    server = SyncServer(app, config())
    with RunThread(server) as rt:
        assert server.running, rt.error
        assert get(server.addresses[0].port) == (200, b"ok")
    assert not server.running
    assert calls == ["startup", "shutdown", "cleanup"]


def test_run_threaded_in_thread_and_request_stop(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server_module, "_STOP_POLL", 0.02)
    app = sync_app()
    calls = hooks(app)
    server = SyncServer(app, config(mode=ExecutionMode.THREADED))
    with RunThread(server) as rt:
        assert server.running, rt.error
        assert get(server.addresses[0].port) == (200, b"ok")
        time.sleep(0.2)  # outlive several poll intervals of the blocking wait loop
        assert server.running
    assert not server.running
    assert calls == ["startup", "shutdown", "cleanup"]


def test_run_with_loop_factory() -> None:
    created: list[asyncio.AbstractEventLoop] = []

    def factory() -> asyncio.AbstractEventLoop:
        loop = asyncio.SelectorEventLoop()
        created.append(loop)
        return loop

    app = Application()
    seen: list[asyncio.AbstractEventLoop] = []

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        seen.append(asyncio.get_running_loop())
        return Response(text="ok")

    server = SyncServer(app, config(loop_factory=factory))
    with RunThread(server):
        assert get(server.addresses[0].port) == (200, b"ok")
    assert len(created) == 1
    assert seen == created
    assert created[0].is_closed()


def test_run_propagates_bind_failure() -> None:
    blocker = occupied_port()
    try:
        server = SyncServer(async_app(), config(ListenConfig(host="127.0.0.1", port=blocker.getsockname()[1])))
        rt = RunThread(server)
        rt.thread.start()
        rt.thread.join(DEADLINE)
        assert not rt.thread.is_alive()
        assert isinstance(rt.error, WirehawkError)
        assert not server.running
    finally:
        blocker.close()


def test_request_stop_during_startup_is_honoured() -> None:
    app = async_app()
    server = SyncServer(app, config())
    app.on_startup.append(lambda _app: server.request_stop())
    rt = RunThread(server)
    rt.thread.start()
    try:
        rt.thread.join(2.0)
        hung = rt.thread.is_alive()
    finally:
        assert rt.stop()
    assert not hung, "run() kept serving after a stop was requested during startup"


def test_threaded_request_stop_during_startup_is_honoured() -> None:
    app = sync_app()
    server = SyncServer(app, config(mode=ExecutionMode.THREADED))
    app.on_startup.append(lambda _app: server.request_stop())
    rt = RunThread(server)
    rt.thread.start()
    try:
        rt.thread.join(2.0)
        hung = rt.thread.is_alive()
    finally:
        assert rt.stop()
    assert not hung, "run() kept serving after a stop was requested during startup"


async def test_request_stop_before_serve_forever() -> None:
    server = AsyncServer(async_app(), config())
    server.request_stop()
    await asyncio.wait_for(server.serve_forever(), DEADLINE)
    assert not server.running
    # the request was consumed: a new serve cycle runs until asked again
    task = asyncio.create_task(server.serve_forever())
    await asyncio.sleep(0.1)
    assert server.running
    server.request_stop()
    await asyncio.wait_for(task, DEADLINE)


# ---------------------------------------------------------------- blocking run() in the main thread with signals
def _kill_when_running(server: SyncServer, sig: int, errors: list[BaseException]) -> threading.Thread:
    def main() -> None:
        try:
            wait_for(lambda: server.running, what="server start")
            assert get(server.addresses[0].port) == (200, b"ok")
        except BaseException as exc:
            errors.append(exc)
            server.request_stop()
            return
        os.kill(os.getpid(), sig)

    t = threading.Thread(target=main, daemon=True)
    t.start()
    return t


@pytest.mark.skipif(threading.current_thread() is not threading.main_thread(), reason="needs the main thread")
@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_run_stops_on_signal_in_main_thread(sig: int, mode: ExecutionMode) -> None:
    app = sync_app() if mode is ExecutionMode.THREADED else async_app()
    calls = hooks(app)
    before = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
    server = SyncServer(app, config(mode=mode))
    errors: list[BaseException] = []
    helper = _kill_when_running(server, sig, errors)
    server.run()
    helper.join(DEADLINE)
    assert not errors
    assert not server.running
    assert calls == ["startup", "shutdown", "cleanup"]
    # handlers are restored afterwards
    assert {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)} == before


@pytest.mark.skipif(threading.current_thread() is not threading.main_thread(), reason="needs the main thread")
def test_run_app_convenience_wrapper() -> None:
    app = async_app()
    calls = hooks(app)
    seen: list[SyncServer] = []
    orig_init = SyncServer.__init__

    def spy(self: SyncServer, *a: object, **kw: object) -> None:
        orig_init(self, *a, **kw)  # type: ignore[arg-type]
        seen.append(self)

    mp = pytest.MonkeyPatch()
    mp.setattr(SyncServer, "__init__", spy)
    errors: list[BaseException] = []
    try:
        app.config = replace(app.config, execution=ExecutionConfig(io_threads=1, handler_threads=2))

        def killer() -> None:
            try:
                wait_for(lambda: bool(seen) and seen[0].running, what="run_app start")
                srv = seen[0]
                assert srv.config.listen[0].host == "127.0.0.1"
                assert srv.config.listen[0].port == 0
                assert get(srv.addresses[0].port) == (200, b"ok")
            except BaseException as exc:
                errors.append(exc)
                if seen:
                    seen[0].request_stop()
                return
            os.kill(os.getpid(), signal.SIGTERM)

        t = threading.Thread(target=killer, daemon=True)
        t.start()
        run_app(app, host="127.0.0.1", port=0)
        t.join(DEADLINE)
    finally:
        mp.undo()
    assert not errors
    assert calls == ["startup", "shutdown", "cleanup"]


def test_run_app_with_explicit_config() -> None:
    app = async_app()
    cfg = config()
    seen: list[SyncServer] = []
    orig_run = SyncServer.run

    def run(self: SyncServer) -> None:
        seen.append(self)
        orig_run(self)

    mp = pytest.MonkeyPatch()
    mp.setattr(SyncServer, "run", run)
    try:
        rt = RunThread(SyncServer(app, cfg), target=lambda: run_app(app, config=cfg))
        rt.thread.start()
        wait_for(lambda: bool(seen) and seen[0].running, what="run_app start")
        rt.server = seen[0]
        assert seen[0].config is cfg
        assert get(seen[0].addresses[0].port) == (200, b"ok")
        assert rt.stop()
    finally:
        mp.undo()
    assert rt.error is None


def test_app_run_uses_make_sync_server() -> None:
    app = async_app()
    server = app.make_sync_server(config())
    assert isinstance(server, SyncServer)
    assert server.app is app


# ---------------------------------------------------------------- channel aborts (response already started)
_ABORT_SCRIPT = r"""
import socket, sys
from wirehawk.web import (Application, AsyncServer, ExecutionConfig, ExecutionMode, ListenConfig, ServerConfig,
                          StreamResponse, SyncServer)

mode = ExecutionMode(sys.argv[1])
app = Application()

def gen():
    yield b"partial"
    raise RuntimeError("boom in body")

@app.get("/sync-fail")
def sync_fail(request):
    return StreamResponse(content=gen())

cfg = ServerConfig(listen=(ListenConfig(host="127.0.0.1", port=0),),
                   execution=ExecutionConfig(mode=mode, io_threads=1, handler_threads=2))
server = (SyncServer if mode is ExecutionMode.THREADED else AsyncServer)(app, cfg)

def fetch():
    with socket.create_connection(("127.0.0.1", server.addresses[0].port), timeout=4) as s:
        s.sendall(b"GET /sync-fail HTTP/1.1\r\nHost: x\r\n\r\n")
        data = b""
        while True:
            try:
                chunk = s.recv(65536)
            except ConnectionResetError:
                break
            if not chunk:
                break
            data += chunk
    assert data.startswith(b"HTTP/1.1 200"), data
    assert not data.endswith(b"0\r\n\r\n"), data

if mode is ExecutionMode.THREADED:
    server.start()
    fetch()
    server.stop()
else:
    import asyncio

    async def main():
        await server.start()
        await asyncio.to_thread(fetch)
        await server.stop()

    asyncio.run(main())
print("OK")
"""


@pytest.mark.parametrize("mode", ["threaded", "auto"])
def test_handler_error_after_head_drops_connection(mode: str) -> None:
    proc = subprocess.run(
        [sys.executable, "-c", _ABORT_SCRIPT, mode], check=False, capture_output=True, text=True, timeout=DEADLINE + 6
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert proc.stdout.strip() == "OK"


# Interpreter exit with live native threads: servers never stopped, a sync
# handler still running, requests in flight and the main thread holding the
# GIL while I/O threads need it. On CPython 3.12/3.13 a native thread that
# takes the GIL after finalization started is pthread_exit()ed (an abort
# when it unwinds through a noexcept frame); 3.14 blocks it forever. The
# _core atexit hook must stop every engine and worker pool first.
_EXIT_SCRIPT = r"""
import atexit, socket, sys, threading, time

def late_hook():
    # Registered before wirehawk is imported, so it runs after the _core
    # exit hook: native objects must now fail cleanly instead of starting
    # threads or blocking forever.
    from wirehawk import _core
    try:
        _core.new_engine(1)
    except Exception as e:
        print("late:", type(e).__name__)

atexit.register(late_hook)

from wirehawk.web import (Application, ExecutionConfig, ExecutionMode, ListenConfig, Response, ServerConfig,
                          StreamResponse, SyncServer)

app = Application()
entered = threading.Event()

@app.get("/slow")
def slow(request):
    time.sleep(0.3)
    return Response(body=b"slow")

@app.post("/upload")
def upload(request):
    entered.set()
    return Response(body=request.read())  # the body never arrives: blocked at exit

def gen():
    yield b"partial"
    raise RuntimeError("boom in body")

@app.get("/fail")
def fail(request):
    return StreamResponse(content=gen())

def serve():
    cfg = ServerConfig(listen=(ListenConfig(host="127.0.0.1", port=0),),
                       execution=ExecutionConfig(mode=ExecutionMode.THREADED, io_threads=2, handler_threads=2))
    server = SyncServer(app, cfg)
    server.start()
    return server

servers = [serve() for _ in range(2)]
socks = []
for srv in servers:
    for head in ("GET /slow", "GET /fail", "POST /upload", "GET /fail"):
        s = socket.create_connection(("127.0.0.1", srv.addresses[0].port), timeout=4)
        # The upload body (above the inline limit, so the handler starts) never comes.
        length = b"\r\nContent-Length: 10000000" if head.startswith("POST") else b""
        s.sendall(head.encode() + b" HTTP/1.1\r\nHost: x" + length + b"\r\n\r\n")
        socks.append(s)
assert entered.wait(4)
for s in socks[1::2]:
    s.recv(1)  # /fail: the response is under way
# Keep the GIL busy while the I/O threads deliver and drop references.
n = 0
for _ in range(200_000):
    n += 1
print("OK", flush=True)
"""


@pytest.mark.parametrize("_attempt", range(3))
def test_exit_with_live_native_threads(_attempt: int) -> None:
    start = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-c", _EXIT_SCRIPT], check=False, capture_output=True, text=True, timeout=DEADLINE + 4
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert proc.stdout.split() == ["OK", "late:", "ConnectionClosedError"], proc.stdout
    assert time.monotonic() - start < DEADLINE + 4


# stop() from an atexit handler that runs after _core's, which stopped the I/O
# threads: nobody is left to close the sockets or finish a connection. It must
# not hang; in most cases it raises, as asyncio.to_thread() no longer works.
_LATE_STOP_SCRIPT = r"""
import atexit
import sys

form, mode, connected = sys.argv[1:]


@atexit.register  # before the import of wirehawk: called after its handler
def late():
    try:
        stop()
    except Exception as e:
        print("late:", type(e).__name__, flush=True)
    else:
        print("late: stopped", flush=True)


import asyncio
import socket
import time

from wirehawk.web import Application, AsyncServer, ExecutionConfig, ExecutionMode, ServerConfig, SyncServer
from wirehawk.web import ListenConfig

config = ServerConfig(
    listen=[ListenConfig(host="127.0.0.1", port=0)], execution=ExecutionConfig(mode=ExecutionMode(mode))
)
if form == "async":
    loop = asyncio.new_event_loop()
    server = AsyncServer(Application(), config)
    loop.run_until_complete(server.start())

    def stop():
        loop.run_until_complete(server.stop())
else:
    server = SyncServer(Application(), config)
    server.start()
    stop = server.stop
if connected == "True":
    sock = socket.create_connection(("127.0.0.1", server.addresses[0].port), timeout=4)
    sock.sendall(b"GET / HTTP/1.1\r\n")
    while not server.connection_count:
        time.sleep(0.01)
print("OK", flush=True)
"""


@pytest.mark.parametrize("connected", [False, True], ids=["idle", "connected"])
@pytest.mark.parametrize("mode", list(ExecutionMode), ids=lambda m: m.value)
@pytest.mark.parametrize("form", ["async", "sync"])
def test_stop_after_the_exit_hook_returns(form: str, mode: ExecutionMode, connected: bool) -> None:
    proc = subprocess.run(
        [sys.executable, "-c", _LATE_STOP_SCRIPT, form, mode.value, str(connected)],
        check=False,
        capture_output=True,
        text=True,
        timeout=DEADLINE,
    )
    assert proc.stdout.startswith("OK\nlate: "), (proc.stdout, proc.stderr[-2000:])


class _FakeExchange:
    response_claimed = False

    def __init__(self) -> None:
        self.aborted = 0

    def abort(self, connection: bool = False) -> None:
        self.aborted += 1


async def test_channels_forward_abort_to_the_exchange() -> None:
    # Unit-level check of the channel wrappers.
    ex = _FakeExchange()
    bridge = LoopBridge.current()
    ach = AsyncChannel(ex, bridge)  # type: ignore[arg-type]
    assert ach.exchange is ex and not ach.started and ach.is_async
    ach.abort()
    sch = SyncChannel(ex)  # type: ignore[arg-type]
    assert sch.exchange is ex and not sch.started and not sch.is_async
    sch.abort()
    assert ex.aborted == 2


# ---------------------------------------------------------------- shutdown vs. held handlers
def ws_upgrade(port: int) -> socket.socket:
    s = socket.create_connection(("127.0.0.1", port), timeout=DEADLINE)
    s.sendall(
        b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = s.recv(4096)
        assert chunk, "connection closed during the handshake"
        head += chunk
    assert head.startswith(b"HTTP/1.1 101")
    return s


def test_threaded_stop_releases_handler_blocked_on_websocket() -> None:
    """A THREADED SyncServer.stop() reaches upgraded HTTP/1.1 connections: a blocked receive() returns."""
    app = Application()
    receiving = threading.Event()
    seen: list[str] = []

    @app.websocket("/ws")
    def ws_handler(request: SyncRequest) -> object:
        ws = request.websocket()
        receiving.set()
        seen.append(ws.receive().type.name)  # the peer never sends anything
        return ws

    server = SyncServer(app, config(mode=ExecutionMode.THREADED, timeouts=ServerTimeouts(shutdown_grace=0.5)))
    server.start()
    sock = ws_upgrade(server.addresses[0].port)
    try:
        assert receiving.wait(DEADLINE)
        stopper = threading.Thread(target=server.stop, daemon=True)
        stopper.start()
        stopper.join(DEADLINE)
        assert not stopper.is_alive(), "stop() blocked on a handler waiting for a WebSocket message"
        assert seen == ["CLOSE"]
        assert sock.recv(2)[:1] == b"\x88"  # the server's close frame (1001 Going Away)
    finally:
        sock.close()


def test_informational_status_is_rejected() -> None:
    """1xx statuses cannot be sent as a response: the handler fails instead of the client hanging."""
    app = Application()

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        return Response(status=103)

    server = SyncServer(app, config())
    with RunThread(server):
        try:
            status: int | None = get(server.addresses[0].port)[0]
        except http.client.RemoteDisconnected:  # the respond() call itself raised: dropped
            status = None
        assert status in (500, None)


def test_sync_handler_finishing_after_stop() -> None:
    """A plain handler still running when the server (and its engine) is gone fails cleanly."""
    app = Application()
    started, release, finished = threading.Event(), threading.Event(), threading.Event()

    @app.get("/slow")
    def slow(request: SyncRequest) -> Response:
        started.set()
        release.wait(DEADLINE)  # held until stop() closed the connection, however slow that is
        finished.set()
        return Response(text="late")  # answered after stop(): the exchange is closed

    server = SyncServer(app, config(timeouts=ServerTimeouts(shutdown_grace=0.1)))
    outcome: list[object] = []

    def call(port: int) -> None:
        try:
            outcome.append(get(port, "/slow"))
        except OSError as exc:  # the connection was closed at the end of the grace period
            outcome.append(exc)
        finally:
            release.set()  # only now let the handler answer, against the released engine

    with RunThread(server):
        client = threading.Thread(target=call, args=(server.addresses[0].port,))
        client.start()
        assert started.wait(DEADLINE)
    del server
    assert finished.wait(DEADLINE)
    client.join(DEADLINE)
    assert len(outcome) == 1 and isinstance(outcome[0], OSError)


# ---------------------------------------------------------------- failing startup hooks, hook loop, fatal errors
def _failing_startup(app: Application, calls: list[str]) -> None:
    async def boom(_app: Application) -> None:
        calls.append("boom")
        raise RuntimeError("startup failed")

    app.on_startup.append(boom)


async def test_failing_startup_hook_runs_cleanup() -> None:
    app = async_app()
    calls = hooks(app)  # the first startup hook succeeds ...
    _failing_startup(app, calls)  # ... the second fails
    server = AsyncServer(app, config())
    with pytest.raises(RuntimeError, match="startup failed"):
        await server.start()
    assert calls == ["startup", "boom", "shutdown", "cleanup"]
    assert not server.running


def test_threaded_failing_startup_hook_runs_cleanup() -> None:
    app = sync_app()
    calls = hooks(app)
    _failing_startup(app, calls)
    server = SyncServer(app, config(mode=ExecutionMode.THREADED))
    with pytest.raises(RuntimeError, match="startup failed"):
        server.start()
    assert calls == ["startup", "boom", "shutdown", "cleanup"]
    assert not server.running and server._loop_thread is None


def test_threaded_hooks_share_one_event_loop() -> None:
    """Resources made by startup hooks (bound to their loop) stay usable until cleanup."""
    app = sync_app()
    seen: dict[str, object] = {}

    async def startup(app: Application) -> None:
        seen["startup"] = asyncio.get_running_loop()
        app["ticker"] = asyncio.get_running_loop().create_task(asyncio.sleep(3600))

    async def shutdown(app: Application) -> None:
        seen["shutdown"] = asyncio.get_running_loop()
        assert not app["ticker"].done()  # still running between the phases

    async def cleanup(app: Application) -> None:
        seen["cleanup"] = asyncio.get_running_loop()
        app["ticker"].cancel()

    app.on_startup.append(startup)
    app.on_shutdown.append(shutdown)
    app.on_cleanup.append(cleanup)
    server = SyncServer(app, config(mode=ExecutionMode.THREADED))
    server.start()
    server.stop()
    assert seen["startup"] is seen["shutdown"] is seen["cleanup"]
    loop = seen["startup"]
    assert isinstance(loop, asyncio.AbstractEventLoop) and loop.is_closed()


def test_hook_loop_cancels_leftover_tasks_on_close() -> None:
    from wirehawk.web.server import _LoopThread

    hook_loop = _LoopThread()
    cancelled: list[bool] = []

    async def leave_task() -> None:
        async def forever() -> None:
            try:
                await asyncio.sleep(3600)
            except asyncio.CancelledError:
                cancelled.append(True)
                raise

        asyncio.get_running_loop().create_task(forever())
        await asyncio.sleep(0)

    hook_loop.run(leave_task)
    hook_loop.close()
    assert cancelled == [True]


class _ScriptedExchange:
    """Just enough of a native exchange for the dispatchers."""

    response_claimed = False

    method = "GET"
    target = "/"
    headers: list[tuple[str, str]] = []  # noqa: RUF012 - read-only in these tests

    def __init__(self) -> None:
        self.aborted = 0
        self.responses: list[int] = []

    def respond(self, status: int, headers: object, body: object, write_timeout: float | None = None) -> bool:
        self.responses.append(status)
        return True

    def abort(self, connection: bool = False) -> None:
        self.aborted += 1


def _raising_app(exc: BaseException, *, sync: bool) -> Application:
    app = Application()
    if sync:

        @app.get("/")
        def handler(request: SyncRequest) -> Response:
            raise exc

    else:

        @app.get("/")
        async def ahandler(request: AsyncRequest) -> Response:
            raise exc

    return app


@pytest.mark.parametrize("exc", [KeyboardInterrupt(), SystemExit(3)], ids=["KeyboardInterrupt", "SystemExit"])
def test_threaded_dispatch_reraises_fatal_exceptions(exc: BaseException) -> None:
    from wirehawk.web._dispatch import ThreadedDispatcher

    ex = _ScriptedExchange()
    with pytest.raises(type(exc)):
        ThreadedDispatcher(_raising_app(exc, sync=True))(ex)  # type: ignore[arg-type]
    assert ex.aborted == 1 and ex.responses == []  # dropped, not a 500
    ok = _ScriptedExchange()
    ThreadedDispatcher(_raising_app(ValueError("bug"), sync=True))(ok)  # type: ignore[arg-type]
    assert ok.responses == [500] and ok.aborted == 0


@pytest.mark.parametrize("kind", [KeyboardInterrupt, SystemExit])
async def test_async_dispatch_reraises_fatal_exceptions(kind: type[BaseException]) -> None:
    from concurrent.futures import ThreadPoolExecutor

    exc = kind()  # not a parameter: its traceback would keep the pool alive until exit

    from wirehawk import _core
    from wirehawk.web._dispatch import AsyncDispatcher
    from wirehawk.web.routing import MatchInfo

    app = _raising_app(exc, sync=False)
    bridge = LoopBridge.current()
    workers = _core.WorkerPool(1)
    with ThreadPoolExecutor(1) as executor:
        dispatcher = AsyncDispatcher(app, bridge, executor, workers)
        ex = _ScriptedExchange()
        request = AsyncRequest(AsyncChannel(ex, bridge), app, MatchInfo())  # type: ignore[arg-type]
        route = next(iter(app.router))
        with pytest.raises(type(exc)):
            await dispatcher._run(request, route.handler)
        assert ex.aborted == 1 and ex.responses == []
        sync_ex = _ScriptedExchange()
        sync_app_ = _raising_app(exc, sync=True)
        sreq = AsyncRequest(AsyncChannel(sync_ex, bridge), sync_app_, MatchInfo())  # type: ignore[arg-type]
        with pytest.raises(type(exc)):
            dispatcher._run_sync(sreq, next(iter(sync_app_.router)))
        assert sync_ex.aborted == 1 and sync_ex.responses == []
    workers.stop()


class _DisconnectedExchange(_ScriptedExchange):
    def respond(self, status: int, headers: object, body: object, write_timeout: float | None = None) -> bool:
        super().respond(status, headers, body)
        raise BrokenPipeError


@pytest.mark.parametrize("sync", [True, False])
async def test_dispatch_aborts_if_error_page_cannot_be_sent(sync: bool) -> None:
    from unittest.mock import Mock

    from wirehawk.web._dispatch import AsyncDispatcher, ThreadedDispatcher
    from wirehawk.web.routing import MatchInfo

    app = _raising_app(ValueError("bug"), sync=sync)
    ex = _DisconnectedExchange()
    if sync:
        ThreadedDispatcher(app)(ex)  # type: ignore[arg-type]
    else:
        bridge = LoopBridge.current()
        dispatcher = AsyncDispatcher(app, bridge, Mock(), Mock())
        request = AsyncRequest(AsyncChannel(ex, bridge), app, MatchInfo())  # type: ignore[arg-type]
        await dispatcher._run(request, next(iter(app.router)).handler)
    assert ex.responses == [500]
    assert ex.aborted == 1


@pytest.mark.parametrize("sync", [True, False])
@pytest.mark.parametrize("failure", [BrokenPipeError, asyncio.CancelledError, SystemExit])
async def test_dispatch_aborts_websocket_on_failure(sync: bool, failure: type[BaseException]) -> None:
    from contextlib import nullcontext
    from unittest.mock import Mock

    from wirehawk.web._dispatch import AsyncDispatcher, ThreadedDispatcher
    from wirehawk.web.routing import MatchInfo
    from wirehawk.websocket import AsyncWebSocket, CloseCode, SyncWebSocket

    app = Application()
    ex = _ScriptedExchange()
    ws = Mock(spec=SyncWebSocket if sync else AsyncWebSocket, closed=False)
    ws.close.side_effect = failure

    def accept(request: Request) -> None:
        request._websocket = ws
        if failure is SystemExit:
            raise SystemExit

    expected = nullcontext() if failure is BrokenPipeError else pytest.raises(failure)
    if sync:
        app.get("/")(accept)
        dispatcher = ThreadedDispatcher(app)
        with expected:
            dispatcher(ex)  # type: ignore[arg-type]
    else:

        async def handler(request: AsyncRequest) -> None:
            accept(request)

        bridge = LoopBridge.current()
        request = AsyncRequest(AsyncChannel(ex, bridge), app, MatchInfo())  # type: ignore[arg-type]
        dispatch = AsyncDispatcher(app, bridge, Mock(), Mock())
        with expected:
            await dispatch._run(request, handler)

    if failure is SystemExit:
        ws.close.assert_not_called()
    else:
        ws.close.assert_called_once_with(CloseCode.NORMAL)
    ws.abort.assert_called_once_with()
    assert ex.responses == []
    assert ex.aborted == int(failure is not BrokenPipeError)


async def test_cancel_during_error_prepare_aborts_and_releases() -> None:
    from unittest.mock import Mock

    from wirehawk.web import HTTPForbidden
    from wirehawk.web._dispatch import AsyncDispatcher
    from wirehawk.web.routing import MatchInfo

    entered = asyncio.Event()
    app = _raising_app(HTTPForbidden(), sync=False)

    async def hook(request, response):
        entered.set()
        await asyncio.Future()

    app.on_response_prepare.append(hook)
    bridge = LoopBridge.current()
    dispatcher = AsyncDispatcher(app, bridge, Mock(), Mock())
    dispatcher.access_log = Mock()
    seen = []
    dispatcher.access_formatter = lambda req, resp, elapsed: seen.append((req.aborted, resp))
    ex = _ScriptedExchange()
    request = AsyncRequest(AsyncChannel(ex, bridge), app, MatchInfo())  # type: ignore[arg-type]
    async with asyncio.timeout(5):
        task = asyncio.create_task(dispatcher._run(request, next(iter(app.router)).handler))
        await entered.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert ex.aborted == 1 and ex.responses == []
    assert request._channel.prepare_state is request._channel.response is None
    assert seen == [(True, None)]


@pytest.mark.parametrize("kind", ["async", "sync", "threaded"])
@pytest.mark.parametrize("cancel", [True, False])
async def test_interrupted_error_hook(kind, cancel, caplog):
    import logging
    from contextlib import nullcontext
    from unittest.mock import Mock

    from wirehawk.web import HTTPForbidden
    from wirehawk.web._dispatch import AsyncDispatcher, ThreadedDispatcher
    from wirehawk.web.routing import MatchInfo

    class Interrupted(BaseException):
        pass

    app = _raising_app(HTTPForbidden(), sync=kind != "async")
    requests = []

    async def hook(request, response):
        requests.append(request)
        raise asyncio.CancelledError if cancel else Interrupted

    app.on_response_prepare.append(hook)
    bridge = LoopBridge.current()
    dispatcher = (
        ThreadedDispatcher(app, asyncio.get_running_loop())
        if kind == "threaded"
        else AsyncDispatcher(app, bridge, Mock(), Mock())
    )
    dispatcher.access_log = Mock()
    seen = []
    dispatcher.access_formatter = lambda req, resp, elapsed: seen.append((req.aborted, resp))
    ex = _ScriptedExchange()
    route = next(iter(app.router))
    expected = pytest.raises(asyncio.CancelledError if cancel else Interrupted)
    async with asyncio.timeout(5):
        with nullcontext() if cancel and kind != "async" else expected:
            if kind == "threaded":
                await asyncio.to_thread(dispatcher, ex)
            else:
                request = AsyncRequest(AsyncChannel(ex, bridge), app, MatchInfo())
                if kind == "sync":
                    await asyncio.to_thread(dispatcher._run_sync, request, route)
                else:
                    await dispatcher._run(request, route.handler)
    assert ex.aborted == 1 and ex.responses == []
    assert requests[0]._channel.released
    assert seen == [(True, None)]
    assert not [record for record in caplog.records if record.levelno >= logging.ERROR]
