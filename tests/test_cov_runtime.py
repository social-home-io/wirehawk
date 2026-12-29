"""The native-completion bridge (LoopBridge) and engine provider."""

from __future__ import annotations

import asyncio
import gc
import http.client
import os
import select
import threading
import time
import weakref
from collections.abc import Callable
from types import FunctionType
from typing import Any

import pytest
from wirehawk import _core
from wirehawk._runtime import bridge as bridge_mod
from wirehawk._runtime import engine as engine_mod
from wirehawk._runtime.bridge import LoopBridge
from wirehawk._runtime.engine import EngineProvider
from wirehawk.client import AsyncClient
from wirehawk.testing import SyncTestServer
from wirehawk.web import Application, AsyncRequest, AsyncServer, ExecutionConfig, ListenConfig, Response, ServerConfig

DEADLINE = 4.0


async def _ok(request: AsyncRequest) -> Response:
    return Response(text="ok")


# ---------------------------------------------------------------- engine
def test_dedicated_engine_needs_a_thread() -> None:
    with pytest.raises(ValueError, match="at least one I/O thread"):
        EngineProvider.dedicated(0)
    assert EngineProvider.dedicated(1) is not None


def test_shared_engine_is_cached_per_process(monkeypatch: pytest.MonkeyPatch) -> None:
    a = EngineProvider.shared()
    assert EngineProvider.shared() is a
    assert 1 <= EngineProvider.default_threads() <= 4
    # In a fork() child the parent's engine is abandoned (kept, never
    # stopped) and a fresh one is created on first use.
    monkeypatch.setattr(engine_mod, "_fork_hooks", [])
    monkeypatch.setattr(engine_mod, "_abandoned", [])
    EngineProvider._after_fork_in_child()
    assert engine_mod._abandoned == [a]
    b = EngineProvider.shared()
    assert b is not a


# ---------------------------------------------------------------- registry / close
async def test_for_loop_caches_per_loop_and_close_is_idempotent() -> None:
    loop = asyncio.get_running_loop()
    b = LoopBridge.current()
    assert LoopBridge.for_loop(loop) is b
    assert b.loop is loop and not b.closed
    assert b.native.fd >= 0
    b.close()
    assert b.closed
    b.close()  # idempotent
    # a closed bridge is replaced by a fresh one
    b2 = LoopBridge.current()
    assert b2 is not b and not b2.closed
    b2.close()


def test_bridge_on_a_closed_loop() -> None:
    loop = asyncio.new_event_loop()
    b = LoopBridge.for_loop(loop)
    loop.close()
    assert b.closed  # loop closed => bridge reports closed
    b.close()  # must not try to touch the closed loop's reader
    assert b._closed
    # a closed loop gets a fresh bridge on request (it cannot add a reader any more)
    with pytest.raises(RuntimeError):
        LoopBridge.for_loop(loop)


def test_registry_does_not_keep_closed_loops_alive() -> None:
    loop = asyncio.new_event_loop()
    LoopBridge.for_loop(loop)
    ref = weakref.ref(loop)
    loop.close()
    del loop
    gc.collect()
    assert ref() is None


def test_a_closed_loop_with_a_result_that_it_never_took() -> None:
    """The queued result holds the future, and that the loop: the next loop's bridge lets go of them."""

    async def leaves(url: str) -> None:
        call = asyncio.ensure_future(client.get(url))
        await asyncio.sleep(0)
        assert select.select([LoopBridge.current().native.fd], [], [], DEADLINE)[0]
        assert not call.done()
        raise KeyboardInterrupt  # in the same step: the loop never takes it

    async def uses(url: str) -> None:
        async with client:
            assert (await client.get(url)).text == "ok"

    app = Application()
    app.get("/")(_ok)
    with SyncTestServer(app) as srv:
        client = AsyncClient(trust_env=False)
        loop = asyncio.new_event_loop()
        loop.set_exception_handler(lambda *_: None)  # (a task that was left alone)
        with pytest.raises(KeyboardInterrupt):
            loop.run_until_complete(leaves(str(srv.url("/"))))
        native, gone = LoopBridge.for_loop(loop).native, weakref.ref(loop)
        loop.close()
        del loop
        asyncio.run(uses(str(srv.url("/"))))
        assert native.fd == -1
        gc.collect()
        assert gone() is None


def test_close_releases_fd() -> None:
    loop = asyncio.new_event_loop()
    try:
        b = LoopBridge.for_loop(loop)
        assert b.native.fd >= 0
        b.close()
        assert b.native.fd == -1
    finally:
        loop.close()


# ---------------------------------------------------------------- fake native bridge
class FakeNative:
    """Stands in for _core.Bridge to drive the fallback paths deterministically."""

    fd = -1

    def __init__(self) -> None:
        self.drained = 0
        self.closed = False
        self.signal: Callable[[], None] | None = None

    def drain(self) -> None:
        self.drained += 1

    def set_signal(self, fn: Callable[[], None]) -> None:
        self.signal = fn

    def close(self) -> None:
        self.closed = True

    def share(self) -> object:
        return object()


class FakeNativeWithFd(FakeNative):
    fd = 1234


class NoReaderLoop(asyncio.SelectorEventLoop):
    """A loop without add_reader support (like the Windows proactor loop)."""

    def add_reader(self, *args: Any, **kw: Any) -> None:
        raise NotImplementedError


class Unweakrefable:
    """A loop-like object without weakref support."""

    __slots__ = ("_closed", "calls")

    def __init__(self) -> None:
        self._closed = False
        self.calls: list[Callable[[], None]] = []

    def is_closed(self) -> bool:
        return self._closed

    def add_reader(self, fd: int, cb: Callable[[], None]) -> None:
        raise NotImplementedError

    def call_soon_threadsafe(self, cb: Callable[[], None]) -> None:
        if self._closed:
            raise RuntimeError("Event loop is closed")
        self.calls.append(cb)


@pytest.fixture
def fake_core(monkeypatch: pytest.MonkeyPatch) -> type[FakeNative]:
    monkeypatch.setattr(bridge_mod._core, "Bridge", FakeNative)
    return FakeNative


def test_fallback_signal_without_fd(fake_core: type[FakeNative]) -> None:
    loop = asyncio.new_event_loop()
    try:
        b = LoopBridge(loop)
        native = b.native
        assert isinstance(native, FakeNative)
        assert native.signal is not None and not b._reader
        # the signal schedules a drain on the loop thread
        native.signal()
        loop.run_until_complete(asyncio.sleep(0))
        assert native.drained == 1
    finally:
        loop.close()
    # after the loop closed, a late completion signal is swallowed
    native.signal()
    assert native.drained == 1
    b.close()  # no reader: nothing to remove
    assert native.closed and native.drained == 1  # what the loop never took is not run elsewhere


def test_closing_the_bridge_of_an_open_loop_drains(fake_core: type[FakeNative]) -> None:
    loop = asyncio.new_event_loop()
    try:
        b = LoopBridge(loop)
        native = b.native
        b.close()
        assert isinstance(native, FakeNative)
        assert native.closed and native.drained == 1
        assert b.native is not native  # an operation that still runs is all that holds it
    finally:
        loop.close()


def test_fallback_signal_when_add_reader_unsupported(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bridge_mod._core, "Bridge", FakeNativeWithFd)
    loop = NoReaderLoop()
    try:
        b = LoopBridge(loop)
        assert not b._reader and b.native.signal is not None
        b.close()  # no reader registered => remove_reader is not called
    finally:
        loop.close()


def test_for_loop_with_unweakrefable_loop(fake_core: type[FakeNative]) -> None:
    loop = Unweakrefable()
    try:
        b = LoopBridge.for_loop(loop)  # type: ignore[arg-type]
        assert LoopBridge.for_loop(loop) is b  # type: ignore[arg-type]
        assert LoopBridge._fallback[id(loop)] is b
        b.native.signal()
        assert loop.calls == [b.native.drain]
        # closed bridges are replaced in the fallback table too
        b.close()
        b2 = LoopBridge.for_loop(loop)  # type: ignore[arg-type]
        assert b2 is not b
        assert LoopBridge._fallback[id(loop)] is b2
        loop._closed = True
        b2.native.signal()  # RuntimeError from the closed loop is swallowed
        assert len(loop.calls) == 1
    finally:
        LoopBridge._fallback.pop(id(loop), None)


def test_for_loop_fallback_ignores_stale_id(fake_core: type[FakeNative]) -> None:
    loop = Unweakrefable()
    other = Unweakrefable()
    try:
        # a stale entry for a different object that happened to have the same id
        LoopBridge._fallback[id(loop)] = LoopBridge(other)  # type: ignore[arg-type]
        b = LoopBridge.for_loop(loop)  # type: ignore[arg-type]
        assert b.loop is loop
    finally:
        LoopBridge._fallback.pop(id(loop), None)


def test_close_tolerates_remove_reader_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    loop = asyncio.new_event_loop()
    try:
        b = LoopBridge(loop)
        assert b._reader

        def boom(fd: int) -> bool:
            raise ValueError("bad fd")

        monkeypatch.setattr(loop, "remove_reader", boom)
        b.close()
        assert b.closed
    finally:
        monkeypatch.undo()
        loop.close()


@pytest.mark.parametrize("factory", [asyncio.SelectorEventLoop, NoReaderLoop], ids=["reader", "signal"])
def test_bridge_held_elsewhere_does_not_keep_loop_alive(factory: Callable[[], asyncio.AbstractEventLoop]) -> None:
    loop = factory()
    bridge = LoopBridge.for_loop(loop)  # e.g. cached by a client or server
    fd = bridge.native.fd
    ref = weakref.ref(loop)
    loop.close()
    del loop
    gc.collect()
    assert ref() is None
    assert bridge.closed
    assert bridge.native.fd == -1  # the wakeup fd was released with the loop
    if fd >= 0:
        with pytest.raises(OSError):
            os.fstat(fd)
    with pytest.raises(RuntimeError, match="garbage-collected"):
        _ = bridge.loop
    bridge.close()  # still safe


# ---------------------------------------------------------------- real completions through the bridge
def _app() -> Application:
    app = Application()

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        return Response(text="ok")

    @app.post("/echo")
    async def echo(request: AsyncRequest) -> Response:
        return Response(body=await request.read())

    @app.get("/sync")
    def sync(request: Any) -> Response:
        return Response(text="sync")

    return app


def _serve_on(loop_factory: Callable[[], asyncio.AbstractEventLoop], body: Callable[[int], Any]) -> list[Any]:
    """Run a server on a fresh loop made by ``loop_factory`` and call ``body(port)`` from a thread."""
    results: list[Any] = []
    cfg = ServerConfig(
        listen=(ListenConfig(host="127.0.0.1", port=0),),
        execution=ExecutionConfig(io_threads=2, handler_threads=4),
    )

    async def main() -> None:
        server = AsyncServer(_app(), cfg)
        await server.start()
        try:
            assert server._bridge is not None
            results.append(server._bridge)
            results.append(await asyncio.wait_for(asyncio.to_thread(body, server.addresses[0].port), DEADLINE))
        finally:
            await server.stop()

    with asyncio.Runner(loop_factory=loop_factory) as runner:
        runner.run(main())
    return results


def _requests(port: int, n: int = 20, size: int = 64 * 1024) -> list[tuple[int, int]]:
    payload = os.urandom(size)
    out: list[tuple[int, int]] = []
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=DEADLINE)
    try:
        for i in range(n):
            path, method, data = [("/", "GET", None), ("/echo", "POST", payload), ("/sync", "GET", None)][i % 3]
            conn.request(method, path, body=data)
            r = conn.getresponse()
            got = r.read()
            assert got == (payload if data else (b"ok" if path == "/" else b"sync"))
            out.append((r.status, len(got)))
    finally:
        conn.close()
    return out


def test_completions_via_fd_reader() -> None:
    bridge, results = _serve_on(asyncio.SelectorEventLoop, _requests)
    assert bridge._reader
    assert all(status == 200 for status, _ in results)


def test_completions_via_threadsafe_signal_without_add_reader() -> None:
    bridge, results = _serve_on(NoReaderLoop, _requests)
    assert not bridge._reader  # completions arrived through call_soon_threadsafe
    assert all(status == 200 for status, _ in results)


def _concurrent(port: int, workers: int = 16, per_worker: int = 5) -> int:
    errors: list[BaseException] = []
    done = []

    def run() -> None:
        try:
            done.append(len(_requests(port, per_worker, 8 * 1024)))
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=run) for _ in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(DEADLINE)
    assert not errors, errors[0]
    return sum(done)


@pytest.mark.parametrize("factory", [asyncio.SelectorEventLoop, NoReaderLoop], ids=["reader", "signal"])
def test_batch_draining_under_concurrency(factory: Callable[[], asyncio.AbstractEventLoop]) -> None:
    _, total = _serve_on(factory, _concurrent)
    assert total == 16 * 5


def test_bridge_native_type() -> None:
    b = _core.Bridge()
    assert isinstance(b.fd, int)
    b.drain()  # nothing pending: no-op
    b.close()


@pytest.mark.parametrize("how", ["close", "collect"])
def test_bridge_without_reader_releases_its_native_queue(how: str) -> None:
    """The wakeup function refers to the native bridge that owns it: closing must break the cycle."""
    loop = NoReaderLoop()
    bridge = LoopBridge(loop)
    loop_ref = bridge._loop_ref

    def signals() -> int:
        gc.collect()
        return sum(
            any(cell.cell_contents is loop_ref for cell in f.__closure__ or ())
            for f in gc.get_objects()
            if isinstance(f, FunctionType) and f.__name__ == "signal"
        )

    assert signals() == 1
    if how == "close":
        bridge.close()
    loop.close()
    del loop, bridge
    assert signals() == 0


def test_native_bridge_drops_replaced_and_closed_signals() -> None:
    def make() -> Callable[[], None]:
        return lambda: None

    b = _core.Bridge()
    first, second = make(), make()
    refs = [weakref.ref(first), weakref.ref(second)]
    b.set_signal(first)
    b.set_signal(second)
    del first
    assert refs[0]() is None
    b.close()
    del second
    assert refs[1]() is None
    late = make()
    refs.append(weakref.ref(late))
    b.set_signal(late)  # closed: not kept
    del late
    assert refs[2]() is None


def test_late_signal_after_loop_collection(fake_core: type[FakeNative]) -> None:
    loop = asyncio.new_event_loop()
    bridge = LoopBridge(loop)
    native = bridge.native
    assert isinstance(native, FakeNative) and native.signal is not None
    loop.close()
    del loop
    gc.collect()
    assert bridge._loop_ref() is None
    drained = native.drained
    native.signal()
    assert native.drained == drained


def test_fallback_registry_drops_closed_loops(fake_core: type[FakeNative]) -> None:
    old, new = Unweakrefable(), Unweakrefable()
    native = LoopBridge.for_loop(old).native  # type: ignore[arg-type]
    old._closed = True
    fresh = LoopBridge.for_loop(new)  # type: ignore[arg-type]
    try:
        assert id(old) not in LoopBridge._fallback
        assert isinstance(native, FakeNative)
        assert native.closed and native.drained == 0
        assert not fresh.closed
    finally:
        fresh.close()


async def test_clients_rebuild_pools_after_fork(monkeypatch: pytest.MonkeyPatch) -> None:
    from wirehawk.client import AsyncClient, ClientConfig, SyncClient, _base, _dns, _pool
    from wirehawk.client.api import DefaultClient
    from wirehawk.http import URL

    # Simulate the child hooks with isolated registries so other clients and loops are untouched.
    monkeypatch.setattr(_base, "_clients", weakref.WeakSet())
    monkeypatch.setattr(_pool, "_pools", weakref.WeakSet())
    monkeypatch.setattr(engine_mod, "_abandoned", [])
    monkeypatch.setattr(EngineProvider, "_shared", None)
    monkeypatch.setattr(EngineProvider, "_lock", threading.Lock())
    monkeypatch.setattr(LoopBridge, "_registry", weakref.WeakKeyDictionary())
    monkeypatch.setattr(LoopBridge, "_fallback", {})
    monkeypatch.setattr(LoopBridge, "_lock", threading.Lock())
    monkeypatch.setattr(DefaultClient, "_lock", threading.Lock())
    resolver = _dns.SystemResolver()
    hooks = [
        resolver.after_fork if hook == _dns.system_resolver.after_fork else hook for hook in engine_mod._fork_hooks
    ]
    monkeypatch.setattr(engine_mod, "_fork_hooks", hooks)
    url = URL.parse("http://localhost/")
    with SyncClient(config=ClientConfig(trust_env=False)) as sync:
        async with AsyncClient(config=ClientConfig(io_threads=1, trust_env=False)) as asynchronous:
            clients = (sync, asynchronous)
            pools = [client._pool_for(url) for client in clients]
            bridge = LoopBridge.current()
            asynchronous._bridge = bridge
            lock = DefaultClient._lock
            condition = resolver._cond
            EngineProvider._after_fork_in_child()
            assert DefaultClient._lock is not lock
            assert resolver._cond is not condition
            assert asynchronous._bridge is None
            assert LoopBridge.current() is not bridge
            for client, pool in zip(clients, pools, strict=True):
                assert client._pool._engine is None and not client._pool._groups
                assert client._pool_for(url) is not pool
            bridge.close()
            LoopBridge.current().close()


def test_a_closed_bridge_has_delivered_all_that_waited(tmp_path) -> None:
    """Also what is queued while it delivers, for longer than one drain() takes."""
    (tmp_path / "file").write_bytes(b"x")
    loop = asyncio.new_event_loop()
    workers = _core.FileWorkers(1)
    bridge = LoopBridge(loop)
    delivered: list[int] = []

    class Slow:
        """A future whose result starts the next operation, which is over before it returns."""

        def done(self) -> bool:
            return False

        def set_result(self, result: object) -> None:
            delivered.append(len(delivered))
            if len(delivered) < 4:
                find()
                assert select.select([bridge_fd], [], [], DEADLINE)[0]
                time.sleep(0.001)

    def find() -> None:
        workers.find_file(bytes(tmp_path), b"file", None, 0, native, Slow())

    native, bridge_fd = bridge.native, bridge.native.fd
    try:
        find()
        assert select.select([bridge_fd], [], [], DEADLINE)[0]
        bridge.close()
        assert delivered == [0, 1, 2, 3]
    finally:
        loop.close()
