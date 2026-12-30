"""``ExecutionConfig.io_scaling`` and ``Server.io_threads``: how many I/O threads serve connections.

When a thread is added and when one goes is tested natively (``test_scaling.cpp``, ``test_carrier.cpp``).
"""

from __future__ import annotations

import pytest
from wirehawk import _core
from wirehawk._runtime.engine import EngineProvider
from wirehawk.client import AsyncClient, ClientConfig, SyncClient
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncServer,
    ExecutionConfig,
    ExecutionMode,
    HardenedServerConfig,
    IoThreadScaling,
    IoThreadStats,
    ListenConfig,
    Response,
    ServerConfig,
    StreamResponse,
    SyncRequest,
    SyncServer,
    WorkersConfig,
    config,
)
from wirehawk.web.middleware import AsyncHandler

ADAPTIVE, FIXED = IoThreadScaling.ADAPTIVE, IoThreadScaling.FIXED
needs_scaling = pytest.mark.skipif(not _core.can_scale(), reason="I/O threads scale on Linux only")


def make_app() -> Application:
    app = Application()

    @app.get("/async")
    async def coroutine(request: AsyncRequest) -> Response:
        return Response(text="ok")

    @app.get("/sync")
    def function(request: SyncRequest) -> Response:
        return Response(text="ok")

    return app


def server_config(**execution: object) -> ServerConfig:
    return ServerConfig(listen=(ListenConfig(host="127.0.0.1", port=0),), execution=ExecutionConfig(**execution))


# ---------------------------------------------------------------- the option
def test_adaptive_is_the_default() -> None:
    assert ExecutionConfig().io_scaling is ADAPTIVE
    assert HardenedServerConfig().execution.io_scaling is ADAPTIVE


@pytest.mark.parametrize("value", ["fixed", None, True])
def test_only_a_member_is_taken(value: object) -> None:
    with pytest.raises(TypeError, match=r"IoThreadScaling\.ADAPTIVE or IoThreadScaling\.FIXED"):
        ExecutionConfig(io_scaling=value)


@pytest.mark.parametrize("value", [-1, 1025])
def test_the_number_of_threads_is_checked(value: int) -> None:
    with pytest.raises(ValueError, match="io_threads"):
        ExecutionConfig(io_threads=value)


@pytest.mark.parametrize(
    ("threads", "cpus", "processes", "expected"),
    [
        (4, 16, 1, (2, 4)),
        (8, 16, 1, (2, 8)),
        (8, 4, 1, (2, 4)),  # never more than the CPUs
        (8, 16, 4, (2, 4)),  # which the worker processes share
        (4, 16, 16, (1, 1)),
        (4, 2, 1, (1, 2)),
        (4, 1, 1, (1, 1)),
        (4, 1, 8, (1, 1)),
        (2, 2, 1, (1, 2)),
        (2, 16, 1, None),  # nothing to choose
        (1, 16, 1, None),
    ],
)
def test_the_range(monkeypatch: pytest.MonkeyPatch, threads: int, cpus: int, processes: int, expected: object) -> None:
    monkeypatch.setattr(config, "_usable_cpus", lambda: cpus)
    monkeypatch.setattr(_core, "can_scale", lambda: True)
    assert ExecutionConfig(io_threads=threads)._io_scale(processes) == expected
    assert ExecutionConfig(io_threads=threads, io_scaling=FIXED)._io_scale(processes) is None


def test_other_systems_have_fixed_threads(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_core, "can_scale", lambda: False)
    assert ExecutionConfig(io_threads=8)._io_scale(1) is None


# ---------------------------------------------------------------- the server
@pytest.fixture
def many_cpus(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "_usable_cpus", lambda: 16)


@needs_scaling
@pytest.mark.parametrize("mode", list(ExecutionMode))
@pytest.mark.parametrize(("scaling", "active"), [(ADAPTIVE, 2), (FIXED, 4)])
def test_a_sync_server(many_cpus: None, mode: ExecutionMode, scaling: IoThreadScaling, active: int) -> None:
    app = make_app()
    if mode is ExecutionMode.THREADED:
        app = Application()
        app.add_route("GET", "/sync", lambda request: Response(text="ok"))
    server = SyncServer(app, server_config(mode=mode, io_threads=4, io_scaling=scaling))
    assert server.io_threads == IoThreadStats()
    for _ in range(2):  # each start has threads of its own
        server.start()
        try:
            with SyncClient(config=ClientConfig(trust_env=False)) as client:
                url = f"http://127.0.0.1:{server.addresses[0].port}/sync"
                assert [client.get(url).text for _ in range(20)] == ["ok"] * 20
            assert server.io_threads == IoThreadStats(active=active)
        finally:
            server.stop()
        assert server.io_threads == IoThreadStats()


@needs_scaling
@pytest.mark.parametrize(("scaling", "active"), [(ADAPTIVE, 2), (FIXED, 4)])
async def test_an_async_server(many_cpus: None, scaling: IoThreadScaling, active: int) -> None:
    server = AsyncServer(make_app(), server_config(io_threads=4, io_scaling=scaling))
    assert server.io_threads == IoThreadStats()
    for _ in range(2):
        await server.start()
        try:
            async with AsyncClient(config=ClientConfig(trust_env=False)) as client:
                url = f"http://127.0.0.1:{server.addresses[0].port}/"
                for path in ("async", "sync"):
                    assert [(await client.get(url + path)).text for _ in range(20)] == ["ok"] * 20
            assert server.io_threads == IoThreadStats(active=active)
        finally:
            await server.stop()
        assert server.io_threads == IoThreadStats()


@pytest.fixture
def engines(many_cpus: None, monkeypatch: pytest.MonkeyPatch) -> list[_core.Engine]:
    """Those that servers make from now on."""
    made: list[_core.Engine] = []
    make = EngineProvider.dedicated
    monkeypatch.setattr(EngineProvider, "dedicated", lambda *args: made.append(make(*args)) or made[-1])
    return made


def app_with_async_middleware() -> Application:
    async def through(request: AsyncRequest, handler: AsyncHandler) -> StreamResponse:
        return await handler(request)

    app = make_app()
    app.middlewares.append(through)
    return app


# Plain handlers behind async middlewares have threads of their own. With the three of the pool and the
# loop's, 4 threads run Python code before the first of them starts, and 7 at most.
@needs_scaling
async def test_the_threads_behind_async_middlewares_count_in_an_async_server(engines: list[_core.Engine]) -> None:
    server = AsyncServer(app_with_async_middleware(), server_config(io_threads=4, handler_threads=3))
    await server.start()
    try:
        async with AsyncClient(config=ClientConfig(trust_env=False)) as client:
            url = f"http://127.0.0.1:{server.addresses[0].port}/"
            assert (await client.get(url + "async")).text == "ok"
            assert engines[0].python_threads == 4
            assert (await client.get(url + "sync")).text == "ok"
            assert 5 <= engines[0].python_threads <= 7
    finally:
        await server.stop()


@needs_scaling
def test_the_threads_behind_async_middlewares_count_in_a_sync_server(engines: list[_core.Engine]) -> None:
    server = SyncServer(app_with_async_middleware(), server_config(io_threads=4, handler_threads=3))
    server.start()
    try:
        with SyncClient(config=ClientConfig(trust_env=False)) as client:
            url = f"http://127.0.0.1:{server.addresses[0].port}/"
            assert client.get(url + "async").text == "ok"
            assert engines[0].python_threads == 4
            assert client.get(url + "sync").text == "ok"
            assert 5 <= engines[0].python_threads <= 7
    finally:
        server.stop()


def test_the_worker_processes_share_the_cpus(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[tuple[int, tuple[int, int] | None]] = []
    monkeypatch.setattr(EngineProvider, "dedicated", lambda threads, scale=None: asked.append((threads, scale)))
    monkeypatch.setattr(config, "_usable_cpus", lambda: 12)
    monkeypatch.setattr(_core, "can_scale", lambda: True)
    cfg = ServerConfig(execution=ExecutionConfig(io_threads=8), workers=WorkersConfig(processes=4))
    SyncServer(Application(), cfg)._engine()
    assert asked == [(8, (2, 3))]


# ---------------------------------------------------------------- the engine
def test_an_engine() -> None:
    fixed = EngineProvider.dedicated(3)
    assert (fixed.threads, fixed.serving) == (3, (3, 0, 0))
    fixed.count_python(None, this_thread=True)  # nothing to it
    assert fixed.python_threads == 0
    scaled = EngineProvider.dedicated(4, (1, 3))
    assert (scaled.threads, scaled.serving) == (4, (1 if _core.can_scale() else 4, 0, 0))
    pool = _core.WorkerPool(2)
    for workers in (None, pool):
        for this_thread in (False, True):
            scaled.count_python(workers, this_thread=this_thread)
    pool.stop()
    scaled.stop()
    fixed.stop()
