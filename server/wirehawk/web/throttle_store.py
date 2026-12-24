"""Bans that survive a restart: the stores an application implements, and what keeps them up to date."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import math
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable
from ipaddress import IPv4Network, IPv6Network
from typing import Any, Final, Self, TypeAlias

from .throttle import BanList, _client

__all__ = [
    "AsyncBanPersistence",
    "AsyncBanStore",
    "BanPersistence",
    "BanStore",
    "SyncBanPersistence",
    "SyncBanStore",
]

log = logging.getLogger("wirehawk.web")

_Network: TypeAlias = IPv4Network | IPv6Network

#: Seconds until a failed write is tried again. It doubles from the first to the last.
_FIRST_RETRY = 1.0
_LAST_RETRY = 60.0

_SAVED: Final = object()  # there is nothing to write for a network


class BanStore:
    """The common base of :class:`AsyncBanStore` and :class:`SyncBanStore`."""

    __slots__ = ()

    def __new__(cls, *args: Any, **kwargs: Any) -> Self:
        if cls is BanStore:
            raise TypeError(
                "BanStore is the common base of the two forms; subclass AsyncBanStore "
                "(async def methods) or SyncBanStore (def methods)"
            )
        return super().__new__(cls)


class AsyncBanStore(BanStore, ABC):
    """Where :class:`AsyncBanPersistence` keeps bans: subclass it for your database.

    ``expires_at`` is in seconds since the epoch, as ``time.time()`` returns
    them, or ``math.inf`` for a ban without an end. Each method may be called
    again with the same arguments after a failure. Raise any exception for one.
    """

    __slots__ = ()

    @abstractmethod
    async def load(self) -> Iterable[tuple[str | IPv4Network | IPv6Network, float]]:
        """All bans, as pairs of the network and ``expires_at``. Expired ones are ignored."""

    @abstractmethod
    async def save(self, network: IPv4Network | IPv6Network, expires_at: float) -> None:
        """Add the ban of ``network``, or replace it.

        Nothing is called when a ban expires, so drop expired ones here or in :meth:`load`.
        """

    @abstractmethod
    async def delete(self, network: IPv4Network | IPv6Network) -> None:
        """Remove the ban of exactly this ``network``, if there is one."""


class SyncBanStore(BanStore, ABC):
    """Where :class:`SyncBanPersistence` keeps bans: subclass it for your database.

    ``expires_at`` is in seconds since the epoch, as ``time.time()`` returns
    them, or ``math.inf`` for a ban without an end. Each method may be called
    again with the same arguments after a failure. Raise any exception for one.

    :meth:`load` runs in the thread that calls :meth:`SyncBanPersistence.start`,
    the other methods in a thread of their own.
    """

    __slots__ = ()

    @abstractmethod
    def load(self) -> Iterable[tuple[str | IPv4Network | IPv6Network, float]]:
        """All bans, as pairs of the network and ``expires_at``. Expired ones are ignored."""

    @abstractmethod
    def save(self, network: IPv4Network | IPv6Network, expires_at: float) -> None:
        """Add the ban of ``network``, or replace it.

        Nothing is called when a ban expires, so drop expired ones here or in :meth:`load`.
        """

    @abstractmethod
    def delete(self, network: IPv4Network | IPv6Network) -> None:
        """Remove the ban of exactly this ``network``, if there is one."""


class BanPersistence:
    """The common base of :class:`AsyncBanPersistence` and :class:`SyncBanPersistence`."""

    __slots__ = ("_clock", "_delay", "_pending", "_prune_at", "_running", "_wake", "bans")

    def __new__(cls, *args: Any, **kwargs: Any) -> Self:
        if cls is BanPersistence:
            raise TypeError(
                "BanPersistence is the common base of the two forms; use AsyncBanPersistence "
                "with an AsyncBanStore or SyncBanPersistence with a SyncBanStore"
            )
        return super().__new__(cls)

    def __init__(self, bans: BanList, clock: Callable[[], float]) -> None:
        self.bans = bans
        self._clock = clock
        #: What the store doesn't have yet: when the ban of a network ends, None for no ban.
        #: Only the latest state of each. Guarded by the lock of the list, as the bans are.
        self._pending: dict[_Network, float | None] = {}
        self._prune_at = 2 * bans.max_bans + 64
        self._wake: Callable[[], None] | None = None  # tells the writer; never blocks
        self._running = False
        self._delay = 0.0  # until the next attempt, 0: the last one worked
        with bans._lock:
            if bans._journal is not None:
                raise ValueError("this BanList already has a persistence")
            now = bans._clock()
            bans._purge(now)
            for network, end in bans._bans.items():
                self._record(network, end - now)
            bans._journal = self._record

    @property
    def unsaved(self) -> int:
        """How many changes the store doesn't have yet. It stays above 0 while the store fails."""
        return len(self._pending)

    def _record(self, network: _Network, duration: float | None) -> None:
        """Called by the list for each ban, and with ``None`` for each unban. The caller holds its lock."""
        self._pending[network] = None if duration is None else self._clock() + duration
        if len(self._pending) > self._prune_at:  # a long outage: bans that are over need no saving
            bans = self.bans._bans
            self._pending = {n: end for n, end in self._pending.items() if end is None or n in bans}
            self._prune_at = 2 * max(len(self._pending), self.bans.max_bans) + 64
        if self._wake is not None:
            self._wake()

    def _begin(self) -> None:
        if self._running:
            raise RuntimeError(f"{type(self).__name__} is already running")
        self._running = True

    def _restore(self, entries: Iterable[tuple[str | IPv4Network | IPv6Network, float]]) -> None:
        now = self._clock()
        loaded: list[tuple[_Network, float]] = []
        for value, expires_at in entries:
            try:
                network = _client(value)
                left = expires_at - now
                if math.isnan(left):
                    raise ValueError("expires_at is NaN")
            except (TypeError, ValueError) as error:
                log.warning("ignored a stored ban of %r until %r: %s", value, expires_at, error)
                continue
            if left > 0:
                loaded.append((network, left))
        bans = self.bans
        with bans._lock:
            start = bans._clock()
            for network, left in loaded:
                if network not in self._pending:  # else it was banned or unbanned here since
                    bans._add(network, start + left, start)

    def _due(self) -> list[_Network]:
        with self.bans._lock:
            return list(self._pending)

    def _change(self, network: _Network) -> Any:
        """What to write for ``network``: when its ban ends, ``None`` to delete it, or ``_SAVED``."""
        with self.bans._lock:
            return self._pending.get(network, _SAVED)

    def _written(self, network: _Network, change: float | None) -> None:
        with self.bans._lock:
            if self._pending.get(network, _SAVED) == change:  # else it changed again meanwhile
                del self._pending[network]

    def _failed(self, network: _Network, error: BaseException, progress: bool) -> float:
        """The seconds until the next attempt. ``progress``: other changes were written before this one."""
        with self.bans._lock:
            if network in self._pending:  # last in the next attempt: it may be the only one that fails
                self._pending[network] = self._pending.pop(network)
        if not self._delay:
            log.error("cannot save bans, trying again until it works: %r", error, exc_info=error)
        self._delay = min(self._delay * 2, _LAST_RETRY) if self._delay and not progress else _FIRST_RETRY
        return self._delay

    def _succeeded(self) -> float:
        if self._delay:
            self._delay = 0.0
            log.info("bans are saved again")
        return 0.0

    def _ended(self) -> None:
        self._delay = 0.0
        if unsaved := self.unsaved:
            log.error("stopped with %d change%s to the bans not saved", unsaved, "" if unsaved == 1 else "s")


class AsyncBanPersistence(BanPersistence):
    """Keeps the bans of a :class:`BanList` in an :class:`AsyncBanStore`, so that a restart doesn't end them.

    :meth:`start` loads them, usually in an ``on_startup`` hook. From then on a
    task writes each ban and unban to the store. The list itself never waits for
    the store and works on while that fails: writes are repeated until they
    succeed. Call :meth:`stop` in an ``on_cleanup`` hook.

    Strikes are not stored. ``clock`` is the wall clock ``expires_at`` refers to.
    """

    __slots__ = ("_changed", "_stopping", "_store", "_task")

    def __init__(self, bans: BanList, store: AsyncBanStore, *, clock: Callable[[], float] = time.time) -> None:
        if not isinstance(store, AsyncBanStore):
            raise TypeError(
                f"store must be an AsyncBanStore, not {type(store).__name__}; use SyncBanPersistence for a SyncBanStore"
            )
        super().__init__(bans, clock)
        self._store = store
        self._task: asyncio.Task[None] | None = None
        self._changed = asyncio.Event()
        self._stopping = asyncio.Event()

    async def start(self) -> None:
        """Load the bans and begin to save changes.

        An exception of :meth:`AsyncBanStore.load` is raised. The list can be used without
        its store then, and ``start()`` may be called again.
        """
        self._begin()
        try:
            self._restore(await self._store.load())
        except BaseException:
            self._running = False
            raise
        loop = asyncio.get_running_loop()
        self._changed = changed = asyncio.Event()
        self._stopping = asyncio.Event()

        def wake() -> None:
            with contextlib.suppress(RuntimeError):  # the loop is closed: the change stays unsaved
                loop.call_soon_threadsafe(changed.set)

        self._wake = wake
        changed.set()  # there may be changes from before
        self._task = loop.create_task(self._run(), name="wirehawk-ban-persistence")

    async def stop(self, timeout: float = 5.0) -> None:
        """Write what is left, for up to ``timeout`` seconds and without repeating a failed write.

        Does nothing if it isn't running. Call it on the event loop of :meth:`start`.
        """
        task = self._task
        if task is None:
            return
        self._stopping.set()
        self._changed.set()
        try:
            await asyncio.wait({task}, timeout=timeout)
        finally:
            if not task.done():
                task.cancel()
                await asyncio.wait({task})
            if self._task is task:  # else another stop() was faster
                self._task = self._wake = None
                self._running = False
                self._ended()

    async def _run(self) -> None:
        while True:
            await self._changed.wait()
            self._changed.clear()
            last = self._stopping.is_set()
            delay = await self._write()
            if last:
                return
            if delay:
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(self._stopping.wait(), delay)
                self._changed.set()

    async def _write(self) -> float:
        """Write all changes. Returns the seconds until the next attempt if one failed, else 0."""
        progress = False
        for network in self._due():
            change = self._change(network)
            if change is _SAVED:
                continue
            try:
                if change is None:
                    await self._store.delete(network)
                else:
                    await self._store.save(network, change)
            except (Exception, asyncio.CancelledError) as error:
                task = asyncio.current_task()
                if isinstance(error, asyncio.CancelledError) and task is not None and task.cancelling():
                    raise  # by stop(), not something the store waited for
                return self._failed(network, error, progress)
            self._written(network, change)
            progress = True
        return self._succeeded()


class SyncBanPersistence(BanPersistence):
    """Keeps the bans of a :class:`BanList` in a :class:`SyncBanStore`, so that a restart doesn't end them.

    :meth:`start` loads them, usually in an ``on_startup`` hook. From then on a
    thread writes each ban and unban to the store. The list itself never waits
    for the store and works on while that fails: writes are repeated until they
    succeed. Call :meth:`stop` in an ``on_cleanup`` hook.

    Strikes are not stored. ``clock`` is the wall clock ``expires_at`` refers to.
    """

    __slots__ = ("_changed", "_stopping", "_store", "_thread")

    def __init__(self, bans: BanList, store: SyncBanStore, *, clock: Callable[[], float] = time.time) -> None:
        if not isinstance(store, SyncBanStore):
            raise TypeError(
                f"store must be a SyncBanStore, not {type(store).__name__}; "
                "use AsyncBanPersistence for an AsyncBanStore"
            )
        super().__init__(bans, clock)
        self._store = store
        self._thread: threading.Thread | None = None
        self._changed = threading.Event()
        self._stopping = threading.Event()

    def start(self) -> None:
        """Load the bans and begin to save changes.

        An exception of :meth:`SyncBanStore.load` is raised. The list can be used without
        its store then, and ``start()`` may be called again.
        """
        self._begin()
        try:
            self._restore(self._store.load())
        except BaseException:
            self._running = False
            raise
        self._stopping.clear()
        self._wake = self._changed.set
        self._changed.set()  # there may be changes from before
        # A daemon: a store that hangs must not keep the process from ending.
        self._thread = threading.Thread(target=self._run, name="wirehawk-ban-persistence", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        """Write what is left, for up to ``timeout`` seconds and without repeating a failed write.

        Does nothing if it isn't running. A write that hangs can't be cancelled: until it
        returns, :meth:`start` raises ``RuntimeError`` and ``stop()`` may be called again.
        """
        thread = self._thread
        if thread is None:
            return
        self._stopping.set()
        self._changed.set()
        thread.join(timeout)
        if not thread.is_alive() and self._thread is thread:
            self._thread = self._wake = None
            self._running = False
        self._ended()

    def _run(self) -> None:
        while True:
            self._changed.wait()
            self._changed.clear()
            last = self._stopping.is_set()
            delay = self._write()
            if last:
                return
            if delay:
                self._stopping.wait(delay)
                self._changed.set()

    def _write(self) -> float:
        """Write all changes. Returns the seconds until the next attempt if one failed, else 0."""
        progress = False
        for network in self._due():
            change = self._change(network)
            if change is _SAVED:
                continue
            try:
                if change is None:
                    self._store.delete(network)
                else:
                    self._store.save(network, change)
            except Exception as error:
                return self._failed(network, error, progress)
            self._written(network, change)
            progress = True
        return self._succeeded()
