"""``AsyncBanPersistence`` and ``SyncBanPersistence``: a ``BanList`` that survives a restart."""

from __future__ import annotations

import asyncio
import logging
import math
import sqlite3
import threading
import time
from collections.abc import Callable, Iterable
from contextlib import closing
from ipaddress import IPv4Network, IPv6Network, ip_network
from pathlib import Path
from typing import Any

import pytest
from wirehawk.client import ClientConfig, SyncClient
from wirehawk.web import (
    Application,
    AsyncBanMiddleware,
    AsyncBanPersistence,
    AsyncBanStore,
    AsyncRequest,
    BanList,
    BanPersistence,
    BanStore,
    ExecutionMode,
    Response,
    SyncBanMiddleware,
    SyncBanPersistence,
    SyncBanStore,
    SyncRequest,
    throttle_store,
)

CFG = ClientConfig(trust_env=False)
A, B, C = (ip_network(f"203.0.113.{i}/32") for i in (1, 2, 3))
Network = IPv4Network | IPv6Network


class Clock:
    def __init__(self, now: float) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


class Backend:
    """What both stores share: the saved bans, the calls, and ways to fail or hang."""

    def __init__(self) -> None:
        self.saved: dict[Any, Any] = {}
        self.calls: list[tuple[str, str]] = []
        self.fails: Callable[[str, Any], bool] = lambda op, network: False
        self.error: BaseException = OSError("store is down")
        self.gate = threading.Event()  # cleared: the operations hang
        self.gate.set()
        self.entered = threading.Event()

    def load(self) -> Iterable[tuple[Any, Any]]:
        self.check("load", None)
        return list(self.saved.items())

    def save(self, network: Network, expires_at: float) -> None:
        self.check("save", network)
        self.saved[str(network)] = expires_at

    def delete(self, network: Network) -> None:
        self.check("delete", network)
        self.saved.pop(str(network), None)

    def check(self, op: str, network: Any) -> None:
        self.calls.append((op, str(network)))
        if self.fails(op, network):
            raise self.error


class AsyncStore(AsyncBanStore):
    def __init__(self, backend: Backend) -> None:
        self.backend = backend

    async def pause(self) -> None:
        self.backend.entered.set()
        while not self.backend.gate.is_set():
            await asyncio.sleep(0.002)

    async def load(self) -> Iterable[tuple[str | Network, float]]:
        await self.pause()
        return self.backend.load()

    async def save(self, network: Network, expires_at: float) -> None:
        await self.pause()
        self.backend.save(network, expires_at)

    async def delete(self, network: Network) -> None:
        await self.pause()
        self.backend.delete(network)


class SyncStore(SyncBanStore):
    def __init__(self, backend: Backend) -> None:
        self.backend = backend

    def pause(self) -> None:
        self.backend.entered.set()
        self.backend.gate.wait()

    def load(self) -> Iterable[tuple[str | Network, float]]:
        self.pause()
        return self.backend.load()

    def save(self, network: Network, expires_at: float) -> None:
        self.pause()
        self.backend.save(network, expires_at)

    def delete(self, network: Network) -> None:
        self.pause()
        self.backend.delete(network)


class Process:
    """One run of an application: its list and the persistence, in either form, driven from asyncio."""

    def __init__(self, form: str, backend: Backend, wall: Clock, **options: Any) -> None:
        # A new process has a new monotonic clock, unrelated to the last one.
        self.mono = Clock(wall.now % 977)
        self.wall = wall
        self.bans = BanList(clock=self.mono, **options)
        self.form = form
        self.persistence: AsyncBanPersistence | SyncBanPersistence
        if form == "async":
            self.persistence = AsyncBanPersistence(self.bans, AsyncStore(backend), clock=wall)
        else:
            self.persistence = SyncBanPersistence(self.bans, SyncStore(backend), clock=wall)

    async def start(self) -> None:
        if isinstance(self.persistence, AsyncBanPersistence):
            await self.persistence.start()
        else:
            await asyncio.to_thread(self.persistence.start)

    async def stop(self, **kwargs: Any) -> None:
        if isinstance(self.persistence, AsyncBanPersistence):
            await self.persistence.stop(**kwargs)
        else:
            await asyncio.to_thread(self.persistence.stop, **kwargs)

    def sleep(self, seconds: float) -> None:
        self.mono.now += seconds
        self.wall.now += seconds


async def until(condition: Callable[[], bool]) -> None:
    async with asyncio.timeout(5):
        while not condition():
            await asyncio.sleep(0.002)


@pytest.fixture(params=["async", "sync"])
def form(request: pytest.FixtureRequest) -> str:
    return str(request.param)


@pytest.fixture
def backend() -> Iterable[Backend]:
    backend = Backend()
    yield backend
    backend.gate.set()  # let a hanging thread go


@pytest.fixture
def wall() -> Clock:
    return Clock(1_800_000_000.0)


@pytest.fixture
def fast_retries(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(throttle_store, "_FIRST_RETRY", 0.01)
    monkeypatch.setattr(throttle_store, "_LAST_RETRY", 0.02)


# ---------------------------------------------------------------- restart
async def test_bans_survive_a_restart(form: str, backend: Backend, wall: Clock) -> None:
    first = Process(form, backend, wall, strikes=2, duration=100)
    await first.start()
    first.bans.strike(A)
    assert first.bans.strike(A)
    first.bans.ban("2001:db8::/48", 1000)
    first.bans.ban(B, math.inf)
    await first.stop()
    assert backend.saved == {
        str(A): wall.now + 100,
        "2001:db8::/48": wall.now + 1000,
        str(B): math.inf,
    }

    wall.now += 40  # down for a while: the ban runs on
    second = Process(form, backend, wall)
    await second.start()
    assert second.bans.active() == {A: 60, IPv6Network("2001:db8::/48"): 960, B: math.inf}
    assert second.persistence.unsaved == 0
    second.sleep(60)
    assert not second.bans.is_banned(A) and second.bans.is_banned("2001:db8::1")
    await second.stop()
    assert [call for call in backend.calls if call[0] != "load"] == [
        ("save", str(A)),
        ("save", "2001:db8::/48"),
        ("save", str(B)),
    ]  # what was loaded is not written again


async def test_expired_bans_are_not_restored(form: str, backend: Backend, wall: Clock) -> None:
    backend.saved = {str(A): wall.now - 1, str(B): wall.now, str(C): wall.now + 0.5}
    process = Process(form, backend, wall)
    await process.start()
    assert process.bans.active() == {C: 0.5}
    await process.stop()
    assert backend.calls == [("load", "None")]  # another worker may have banned them again: not ours to delete


async def test_unban_survives_a_restart(form: str, backend: Backend, wall: Clock) -> None:
    backend.saved = {str(A): math.inf, str(B): math.inf}
    process = Process(form, backend, wall)
    await process.start()
    assert process.bans.unban(A)
    assert not process.bans.unban(C)  # unknown here, but maybe not in a shared store
    await process.stop()
    assert backend.saved == {str(B): math.inf}
    assert ("delete", str(C)) in backend.calls

    process = Process(form, backend, wall)
    await process.start()
    assert process.bans.active() == {B: math.inf}
    await process.stop()


async def test_changes_before_and_during_the_load_win(form: str, backend: Backend, wall: Clock) -> None:
    backend.saved = {str(A): math.inf, str(B): math.inf, str(C): math.inf}
    process = Process(form, backend, wall)
    process.bans.ban(A, 10)
    backend.gate.clear()
    start = asyncio.create_task(process.start())
    await until(backend.entered.is_set)
    process.bans.unban(B)
    backend.gate.set()
    await start
    assert process.bans.active() == {A: 10, C: math.inf}
    await process.stop()
    assert backend.saved == {str(A): wall.now + 10, str(C): math.inf}


async def test_bans_from_before_the_persistence_are_saved(backend: Backend, wall: Clock) -> None:
    bans = BanList()
    bans.ban(A, math.inf)
    persistence = AsyncBanPersistence(bans, AsyncStore(backend), clock=wall)
    assert persistence.bans is bans and persistence.unsaved == 1
    await persistence.start()
    await persistence.stop()
    assert backend.saved == {str(A): math.inf}


async def test_start_again_after_stop(form: str, backend: Backend, wall: Clock) -> None:
    process = Process(form, backend, wall)
    await process.stop()  # not running: nothing to do
    await process.start()
    with pytest.raises(RuntimeError, match="running"):
        await process.start()
    await process.stop()
    process.bans.ban(A, 10)  # kept for the next start
    assert process.persistence.unsaved == 1
    await process.start()
    await until(lambda: process.persistence.unsaved == 0)
    await process.stop()
    assert backend.saved == {str(A): wall.now + 10}


async def test_a_loaded_ban_beyond_max_bans(form: str, backend: Backend, wall: Clock) -> None:
    backend.saved = {str(A): wall.now + 30, str(B): wall.now + 10, str(C): wall.now + 20}
    process = Process(form, backend, wall, max_bans=2)
    await process.start()
    assert process.bans.active() == {A: 30, C: 20}
    await process.stop()


async def test_invalid_entries_are_skipped(form: str, backend: Backend, wall: Clock, caplog) -> None:
    backend.saved = {
        "example.org": math.inf,
        7: math.inf,
        str(A): math.nan,
        str(B): "soon",
        str(C): math.inf,
    }
    process = Process(form, backend, wall)
    with caplog.at_level(logging.WARNING, "wirehawk.web"):
        await process.start()
    assert process.bans.active() == {C: math.inf}
    assert len(caplog.records) == 4 and "example.org" in caplog.text
    await process.stop()


# ---------------------------------------------------------------- failures
async def test_a_failed_load_fails_the_start(form: str, backend: Backend, wall: Clock) -> None:
    backend.saved = {str(A): math.inf}
    backend.fails = lambda op, network: op == "load"
    process = Process(form, backend, wall)
    with pytest.raises(OSError, match="store is down"):
        await process.start()
    process.bans.ban(B, math.inf)  # the list works without its store
    assert process.bans.is_banned(B)
    await process.stop()
    backend.fails = lambda op, network: False
    await process.start()
    await process.stop()
    assert process.bans.active() == {A: math.inf, B: math.inf} and set(backend.saved) == {str(A), str(B)}


@pytest.mark.usefixtures("fast_retries")
async def test_failed_writes_are_retried(form: str, backend: Backend, wall: Clock, caplog) -> None:
    process = Process(form, backend, wall)
    await process.start()
    backend.fails = lambda op, network: True
    with caplog.at_level(logging.INFO, "wirehawk.web"):
        process.bans.ban(A, 10)
        process.bans.ban(B, 10)
        await until(lambda: len(backend.calls) > 6)
        assert process.bans.is_banned(A) and process.persistence.unsaved == 2
        process.bans.unban(A)  # only the latest state is written
        process.bans.ban(B, 500)
        assert process.persistence.unsaved == 2
        backend.fails = lambda op, network: False
        await until(lambda: process.persistence.unsaved == 0)
        await until(lambda: len(caplog.records) == 2)
    assert backend.saved == {str(B): wall.now + 500}
    # One message for the outage and one for its end, not one per attempt.
    assert [r.levelno for r in caplog.records] == [logging.ERROR, logging.INFO]
    assert "store is down" in caplog.text
    await process.stop()


@pytest.mark.usefixtures("fast_retries")
async def test_one_failing_entry_does_not_hold_up_the_others(form: str, backend: Backend, wall: Clock) -> None:
    backend.fails = lambda op, network: network == A
    process = Process(form, backend, wall)
    await process.start()
    for network in (A, B, C):
        process.bans.ban(network)
    await until(lambda: set(backend.saved) == {str(B), str(C)})
    assert process.persistence.unsaved == 1
    await process.stop()


async def test_a_change_that_is_dropped_during_an_attempt(form: str, backend: Backend, wall: Clock) -> None:
    process = Process(form, backend, wall)

    def drop(op: str, network: Any) -> bool:
        if network == A:
            process.persistence._pending.pop(B, None)  # while A is written, as _record() does in a long outage
        return False

    process.bans.ban(A)
    process.bans.ban(B)
    backend.fails = drop
    await process.start()
    await process.stop()
    assert process.persistence.unsaved == 0 and set(backend.saved) == {str(A)}


def test_retries_back_off(backend: Backend) -> None:
    persistence = SyncBanPersistence(BanList(), SyncStore(backend))
    error = OSError()
    assert [persistence._failed(A, error, False) for _ in range(8)] == [1, 2, 4, 8, 16, 32, 60, 60]
    assert persistence._failed(A, error, True) == 1  # others got through


async def test_stop_tries_once_more_and_reports_the_rest(
    form: str, backend: Backend, wall: Clock, caplog, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(throttle_store, "_FIRST_RETRY", 60)
    backend.fails = lambda op, network: op != "load"
    process = Process(form, backend, wall)
    await process.start()
    process.bans.ban(A)
    await until(lambda: len(backend.calls) == 2)
    await process.stop()  # doesn't sit out the wait for the next attempt, or the 10 s of a test are over
    assert len(backend.calls) == 3 and process.persistence.unsaved == 1
    assert "1 change" in caplog.records[-1].getMessage()


async def test_stop_does_not_wait_for_a_store_that_hangs(form: str, backend: Backend, wall: Clock) -> None:
    process = Process(form, backend, wall)
    await process.start()
    backend.gate.clear()
    process.bans.ban(A)
    began = time.monotonic()
    await process.stop(timeout=0.05)
    assert time.monotonic() - began < 2
    assert process.persistence.unsaved == 1 and not backend.saved
    if form == "sync":
        with pytest.raises(RuntimeError, match="running"):  # a blocked thread can't be cancelled
            await process.start()
        backend.gate.set()
        await until(lambda: process.persistence.unsaved == 0)
        await process.stop()
    backend.gate.set()
    await process.start()
    await process.stop()
    assert set(backend.saved) == {str(A)}


async def test_a_cancelled_stop_ends_the_writer(backend: Backend, wall: Clock) -> None:
    process = Process("async", backend, wall)
    await process.start()
    backend.gate.clear()
    process.bans.ban(A)
    stop = asyncio.create_task(process.stop())
    await asyncio.sleep(0.01)
    stop.cancel()
    with pytest.raises(asyncio.CancelledError):
        await stop
    assert not [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]


@pytest.mark.usefixtures("fast_retries")
async def test_a_store_that_raises_cancelled_error_is_retried(backend: Backend, wall: Clock) -> None:
    """A driver's own task was cancelled, not the writer."""
    process = Process("async", backend, wall)
    await process.start()
    backend.error = asyncio.CancelledError()
    backend.fails = lambda op, network: True
    process.bans.ban(A)
    await until(lambda: len(backend.calls) > 2)
    backend.fails = lambda op, network: False
    await until(lambda: process.persistence.unsaved == 0)
    await process.stop()


# ---------------------------------------------------------------- nothing waits for the store
async def test_a_hanging_store_blocks_nobody(form: str, backend: Backend, wall: Clock) -> None:
    process = Process(form, backend, wall, strikes=1)
    await process.start()
    backend.gate.clear()
    backend.entered.clear()
    process.bans.ban(A)
    await until(backend.entered.is_set)
    began = time.monotonic()
    assert process.bans.strike(B)
    process.bans.ban(A, 20)  # while the older state is being written
    process.bans.ban(C)
    process.bans.unban(C)
    assert process.bans.is_banned(A) and not process.bans.is_banned(C)
    await asyncio.sleep(0)
    assert time.monotonic() - began < 1
    assert not backend.saved
    backend.gate.set()
    await until(lambda: process.persistence.unsaved == 0)
    assert backend.saved == {str(A): wall.now + 20, str(B): wall.now + 3600}
    await process.stop()


async def test_strikes_from_other_threads(form: str, backend: Backend, wall: Clock) -> None:
    process = Process(form, backend, wall, strikes=1)
    await process.start()
    clients = [ip_network(f"198.51.100.{i}/32") for i in range(200)]
    await asyncio.gather(*(asyncio.to_thread(process.bans.strike, client) for client in clients))
    await until(lambda: process.persistence.unsaved == 0)
    assert set(backend.saved) == set(map(str, clients))
    await process.stop()


def test_a_ban_after_the_loop_is_gone(backend: Backend) -> None:
    bans = BanList()
    persistence = AsyncBanPersistence(bans, AsyncStore(backend))
    loop = asyncio.new_event_loop()
    loop.run_until_complete(persistence.start())
    for task in asyncio.all_tasks(loop):
        task.cancel()
        loop.run_until_complete(asyncio.wait({task}))
    loop.close()
    bans.ban(A)
    assert bans.is_banned(A) and persistence.unsaved == 1


def test_an_outage_uses_bounded_memory(backend: Backend) -> None:
    bans = BanList(max_bans=10)
    persistence = SyncBanPersistence(bans, SyncStore(backend))
    bans.unban(A)
    for i in range(2000):
        bans.ban(f"198.51.{i // 250}.{i % 250}", 1000 + i)
    assert persistence.unsaved < 100
    assert set(bans.active()) | {A} <= set(persistence._pending)  # the bans in force and the unban stay


# ---------------------------------------------------------------- arguments
def test_the_bases_have_no_form(backend: Backend) -> None:
    with pytest.raises(TypeError, match=r"AsyncBanStore.*SyncBanStore"):
        BanStore()
    with pytest.raises(TypeError, match=r"AsyncBanPersistence.*SyncBanPersistence"):
        BanPersistence(BanList(), SyncStore(backend))


def test_arguments(backend: Backend) -> None:
    bans = BanList()
    with pytest.raises(TypeError, match="SyncBanPersistence"):
        AsyncBanPersistence(bans, SyncStore(backend))  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="AsyncBanPersistence"):
        SyncBanPersistence(bans, AsyncStore(backend))  # type: ignore[arg-type]
    SyncBanPersistence(bans, SyncStore(backend))
    with pytest.raises(ValueError, match="already"):
        AsyncBanPersistence(bans, AsyncStore(backend))


# ---------------------------------------------------------------- in a server
class SQLiteBans(SyncBanStore):
    """The example in docs/protection.md."""

    def __init__(self, path: str | Path) -> None:
        self.path = path
        with closing(self.connect()) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS bans (network TEXT PRIMARY KEY, expires_at REAL NOT NULL)")

    def connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=2)

    def load(self) -> list[tuple[str, float]]:
        with closing(self.connect()) as db, db:
            db.execute("DELETE FROM bans WHERE expires_at <= ?", (time.time(),))
            return db.execute("SELECT network, expires_at FROM bans").fetchall()

    def save(self, network: Network, expires_at: float) -> None:
        with closing(self.connect()) as db, db:
            db.execute("INSERT OR REPLACE INTO bans VALUES (?, ?)", (str(network), expires_at))

    def delete(self, network: Network) -> None:
        with closing(self.connect()) as db, db:
            db.execute("DELETE FROM bans WHERE network = ?", (str(network),))


class AsyncSQLiteBans(AsyncBanStore):
    def __init__(self, path: Path) -> None:
        self.store = SQLiteBans(path)

    async def load(self) -> list[tuple[str, float]]:
        return await asyncio.to_thread(self.store.load)

    async def save(self, network: Network, expires_at: float) -> None:
        await asyncio.to_thread(self.store.save, network, expires_at)

    async def delete(self, network: Network) -> None:
        await asyncio.to_thread(self.store.delete, network)


def make_app(mode: ExecutionMode, form: str, path: Path) -> tuple[Application, BanList]:
    bans = BanList(strikes=2, exempt=())
    app = Application()
    if form == "async":
        saver = AsyncBanPersistence(bans, AsyncSQLiteBans(path))

        async def load_bans(app: Application) -> None:
            await saver.start()

        async def save_bans(app: Application) -> None:
            await saver.stop()

        app.on_startup.append(load_bans)
        app.on_cleanup.append(save_bans)
    else:
        sync_saver = SyncBanPersistence(bans, SQLiteBans(path))

        def sync_load_bans(app: Application) -> None:
            sync_saver.start()

        def sync_save_bans(app: Application) -> None:
            sync_saver.stop()

        app.on_startup.append(sync_load_bans)
        app.on_cleanup.append(sync_save_bans)

    if mode is ExecutionMode.AUTO:
        app.middlewares.append(AsyncBanMiddleware(bans))

        @app.get("/fail")
        async def fail(request: AsyncRequest) -> Response:
            return Response(text=str(bans.strike(request.client_network)))
    else:
        app.middlewares.append(SyncBanMiddleware(bans))

        @app.get("/fail")
        def sync_fail(request: SyncRequest) -> Response:
            return Response(text=str(bans.strike(request.client_network)))

    return app, bans


@pytest.mark.parametrize("mode", ExecutionMode)
def test_a_server_restart(serve, mode: ExecutionMode, form: str, tmp_path: Path) -> None:
    path = tmp_path / "bans.db"
    app, _ = make_app(mode, form, path)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as client:
        answers = [client.get(srv.url() + "/fail") for _ in range(3)]
        assert [(r.status_code, r.text) for r in answers[:2]] == [(200, "False"), (200, "True")]
        assert answers[2].status_code == 403
    app, bans = make_app(mode, form, path)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as client:
        assert client.get(srv.url() + "/fail").status_code == 403
        assert bans.unban("127.0.0.1")
    app, bans = make_app(mode, form, path)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as client:
        assert client.get(srv.url() + "/fail").status_code == 200


def test_the_sqlite_store_keeps_bans_for_ever(tmp_path: Path) -> None:
    store = SQLiteBans(tmp_path / "bans.db")
    store.save(ip_network("2001:db8::/64"), math.inf)
    store.save(A, time.time() - 1)
    assert store.load() == [("2001:db8::/64", math.inf)]
