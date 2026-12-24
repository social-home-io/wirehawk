"""The system resolver used for address vetting: a few shared lookup threads, and per-client answer caches.

With ``address_filter`` (and no ``resolver``) every request needs its host's
addresses before it may use even a pooled connection, so lookups must be
cheap and must not queue behind each other:

* each client caches answers per host name (:class:`DNSCache`,
  ``ClientConfig.dns_cache_ttl`` seconds, at most :data:`MAX_ENTRIES`
  names). Only the *answer* is cached: the filter still runs on every
  request, and every request is still pinned to what it allowed. The cache
  belongs to one client: its TTL and ``clear_dns_cache()`` affect no other;
* concurrent lookups of one name share one ``getaddrinfo`` call (across
  clients: the lookup threads are process-wide);
* lookups run on up to :data:`MAX_WORKERS` daemon threads, so a name that
  takes long to resolve (or never answers) holds one thread, not every
  other request. Threads idle for :data:`IDLE_TIMEOUT` seconds exit;
* a lookup nobody waits for any more (its callers timed out or were
  cancelled) is dropped before it starts, so abandoned names cannot starve
  later ones; at most :data:`MAX_PENDING` lookups wait for a thread, beyond
  that a new name fails at once with :class:`~wirehawk.ConnectError`.

``getaddrinfo`` itself cannot be interrupted: a caller gives up after its
connect timeout, a lookup already running finishes in the background.
Failures are not cached (only shared while in flight).
"""

from __future__ import annotations

import asyncio
import contextlib
import socket
import threading
import time
from collections import deque
from collections.abc import Callable

from wirehawk._runtime import on_fork_child
from wirehawk.exceptions import ConnectError

from .addresses import MAX_ADDRESSES, IPAddress, normalize_address

__all__ = [
    "IDLE_TIMEOUT",
    "MAX_ENTRIES",
    "DNSCache",
    "MAX_PENDING",
    "MAX_WORKERS",
    "Pending",
    "SystemResolver",
    "system_resolver",
]

#: Host names cached at most, per client.
MAX_ENTRIES = 1024
#: Lookups running at the same time at most (one thread each).
MAX_WORKERS = 16
#: Lookups waiting for a free thread at most.
MAX_PENDING = 256
#: Seconds an idle lookup thread waits for work before it exits.
IDLE_TIMEOUT = 30.0

Answer = tuple[IPAddress, ...]


def _getaddrinfo(host: str) -> Answer:
    # AI_ADDRCONFIG, like the native connect's own lookups.
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM, flags=socket.AI_ADDRCONFIG)
    out: dict[IPAddress, None] = {}
    for info in infos:
        try:
            out[normalize_address(str(info[4][0]))] = None
        except ValueError:
            continue
        if len(out) >= MAX_ADDRESSES:
            break
    if not out:
        raise socket.gaierror(socket.EAI_NONAME, "no addresses")
    return tuple(out)


class _Lookup:
    """One name being resolved (shared by its waiters). Mutable fields under the resolver lock."""

    __slots__ = ("answer", "callbacks", "done", "error", "key", "started", "started_ns", "waiters")

    def __init__(self, key: str) -> None:
        self.key = key
        self.waiters = 0
        self.started = False
        #: ``time.monotonic_ns()`` when ``getaddrinfo`` was called (0 until then).
        self.started_ns = 0
        self.done = threading.Event()
        self.answer: Answer | None = None
        self.error: BaseException | None = None
        self.callbacks: list[Callable[[], None]] = []

    def result(self) -> Answer:
        if self.error is not None:
            raise self.error
        assert self.answer is not None
        return self.answer


class Pending:
    """A caller's claim on a lookup in flight: wait for it once (sync or async), which releases the claim."""

    __slots__ = ("_lookup", "_resolver")

    def __init__(self, resolver: SystemResolver, lookup: _Lookup) -> None:
        self._resolver = resolver
        self._lookup = lookup

    @property
    def started_ns(self) -> int:
        """``time.monotonic_ns()`` when the (possibly joined) lookup started: pass it to :meth:`DNSCache.put`."""
        return self._lookup.started_ns

    def wait(self, timeout: float) -> Answer:
        """Block for the answer; ``TimeoutError`` after ``timeout`` seconds."""
        try:
            if not self._lookup.done.wait(timeout):
                raise TimeoutError(f"timed out resolving {self._lookup.key}")
            return self._lookup.result()
        finally:
            self._resolver._release(self._lookup, None)

    async def wait_async(self, timeout: float) -> Answer:
        """Await the answer; ``TimeoutError`` after ``timeout`` seconds. Cancellation releases the claim at once."""
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[None] = loop.create_future()

        def wake() -> None:  # on a lookup thread
            with contextlib.suppress(RuntimeError):  # a closed loop: nobody waits any more
                loop.call_soon_threadsafe(_set_done, fut)

        registered = self._resolver._subscribe(self._lookup, wake)
        try:
            if registered:
                async with asyncio.timeout(timeout):
                    await fut
            return self._lookup.result()
        finally:
            self._resolver._release(self._lookup, wake)


def _set_done(fut: asyncio.Future[None]) -> None:
    if not fut.done():
        fut.set_result(None)


class SystemResolver:
    """Cached, shared, concurrent ``getaddrinfo`` (see the module docstring)."""

    __slots__ = ("_busy", "_cond", "_inflight", "_lookup", "_pending", "_threads")

    def __init__(self, lookup: Callable[[str], Answer] = _getaddrinfo) -> None:
        self._lookup = lookup
        self._reset()

    def _reset(self) -> None:
        self._cond = threading.Condition(threading.Lock())
        self._inflight: dict[str, _Lookup] = {}
        self._pending: deque[_Lookup] = deque()
        self._threads = 0
        self._busy = 0

    def lookup(self, host: str) -> Pending:
        """A :class:`Pending` claim on the (possibly shared) lookup of ``host``.

        Raises :class:`~wirehawk.ConnectError` when too many lookups already wait for a thread.
        """
        key = host.lower()
        with self._cond:
            lk = self._inflight.get(key)
            if lk is None:
                if len(self._pending) >= MAX_PENDING:
                    raise ConnectError(f"cannot resolve {host}: too many DNS lookups pending")
                lk = self._inflight[key] = _Lookup(key)
                self._pending.append(lk)
                if self._threads - self._busy < len(self._pending) and self._threads < MAX_WORKERS:
                    self._threads += 1
                    threading.Thread(target=self._work, name="wirehawk-dns", daemon=True).start()
                else:
                    self._cond.notify()
            lk.waiters += 1
            return Pending(self, lk)

    def _subscribe(self, lk: _Lookup, callback: Callable[[], None]) -> bool:
        """Call ``callback`` (from a lookup thread) when ``lk`` completes; ``False`` if it already has."""
        with self._cond:
            if lk.done.is_set():
                return False
            lk.callbacks.append(callback)
            return True

    def _release(self, lk: _Lookup, callback: Callable[[], None] | None) -> None:
        with self._cond:
            if callback is not None and callback in lk.callbacks:
                lk.callbacks.remove(callback)
            lk.waiters -= 1
            if lk.waiters == 0 and lk.done.is_set():  # no longer shared: nobody can join it
                lk.error = None  # its traceback holds the frames that hold the lookup
            if lk.waiters == 0 and not lk.started and not lk.done.is_set():
                # Nobody waits for it and it has not started: drop it, so an
                # abandoned name never takes a thread from a live one.
                with contextlib.suppress(ValueError):
                    self._pending.remove(lk)
                if self._inflight.get(lk.key) is lk:
                    del self._inflight[lk.key]

    def _work(self) -> None:
        cond = self._cond
        while True:
            with cond:
                while not self._pending:
                    if not cond.wait(IDLE_TIMEOUT) and not self._pending:
                        if cond is self._cond:  # not a stale thread from before a fork
                            self._threads -= 1
                        return
                lk = self._pending.popleft()
                lk.started = True
                lk.started_ns = time.monotonic_ns()
                self._busy += 1
            answer: Answer | None = None
            error: BaseException | None = None
            try:
                answer = self._lookup(lk.key)
            except BaseException as exc:
                error = exc
            with cond:
                self._busy -= 1
                if self._inflight.get(lk.key) is lk:
                    del self._inflight[lk.key]
                lk.answer, lk.error = answer, error
                lk.done.set()
                callbacks, lk.callbacks = lk.callbacks, []
            for cb in callbacks:
                cb()
            del lk, answer, error  # not kept until the next lookup: the error's traceback holds its callers

    def after_fork(self) -> None:
        """In a fork() child: the parent's lookup threads, and the lookups they ran, are gone."""
        self._reset()


class DNSCache:
    """One client's answers of the system resolver: ``ttl`` seconds each (``None`` / 0: no caching). Thread-safe."""

    __slots__ = ("_cleared_ns", "_entries", "_lock", "ttl")

    def __init__(self, ttl: float | None) -> None:
        self.ttl = ttl or 0.0
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[float, Answer]] = {}
        self._cleared_ns = 0

    @staticmethod
    def key(host: str) -> str:
        return host.strip("[]").lower()

    def get(self, host: str) -> Answer | None:
        if self.ttl <= 0:
            return None
        key = self.key(host)
        with self._lock:
            hit = self._entries.get(key)
            if hit is None:
                return None
            if hit[0] > time.monotonic():
                return hit[1]
            del self._entries[key]
            return None

    def put(self, host: str, answer: Answer, started_ns: int) -> None:
        """Cache ``answer`` from a lookup started at ``started_ns`` (``time.monotonic_ns()``).

        An answer from a lookup that started at or before the last :meth:`clear`
        (of any host) is not stored, even when this caller only joined it after
        the clear: a clear means "resolve again".
        """
        if self.ttl <= 0:
            return
        with self._lock:
            if started_ns <= self._cleared_ns:
                return
            entries = self._entries
            if len(entries) >= MAX_ENTRIES:
                now = time.monotonic()
                for k in [k for k, (expires, _) in entries.items() if expires <= now]:
                    del entries[k]
                while len(entries) >= MAX_ENTRIES:
                    del entries[next(iter(entries))]  # oldest first
            entries[self.key(host)] = (time.monotonic() + self.ttl, answer)

    def clear(self, host: str | None = None) -> None:
        """Forget ``host``'s answer, or every answer."""
        with self._lock:
            self._cleared_ns = time.monotonic_ns()
            if host is None:
                self._entries.clear()
            else:
                self._entries.pop(self.key(host), None)

    def __len__(self) -> int:
        return len(self._entries)


#: Shared by every client of the process.
system_resolver = SystemResolver()
on_fork_child(system_resolver.after_fork)
