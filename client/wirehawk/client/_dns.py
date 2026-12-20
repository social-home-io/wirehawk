"""The system resolver used for address vetting: a few lookup threads and a short-lived answer cache.

With ``address_filter`` (and no ``resolver``) every request needs its host's
addresses before it may use even a pooled connection, so lookups must be
cheap and must not queue behind each other:

* answers are cached per host name for :data:`TTL` seconds (at most
  :data:`MAX_ENTRIES` names). Only the *answer* is cached: the filter still
  runs on every request, and every request is still pinned to what it
  allowed;
* concurrent lookups of one name share one ``getaddrinfo`` call;
* lookups run on up to :data:`MAX_WORKERS` daemon threads, so a name that
  takes long to resolve (or never answers) holds one thread, not every
  other request. ``getaddrinfo`` cannot be interrupted: a caller gives up
  after its connect timeout, the lookup finishes in the background.

Failures are not cached (only de-duplicated while in flight).
"""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future
from queue import SimpleQueue

from wirehawk._runtime import on_fork_child

from .addresses import MAX_ADDRESSES, IPAddress, normalize_address

__all__ = ["MAX_ENTRIES", "MAX_WORKERS", "TTL", "SystemResolver", "system_resolver"]

#: Seconds an answer is reused.
TTL = 10.0
#: Host names cached at most.
MAX_ENTRIES = 1024
#: Lookups running at the same time at most (one thread each).
MAX_WORKERS = 16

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


class SystemResolver:
    """Cached, de-duplicated, concurrent ``getaddrinfo`` (see the module docstring)."""

    __slots__ = ("_cache", "_idle", "_inflight", "_lock", "_lookup", "_queue", "_threads")

    def __init__(self, lookup: Callable[[str], Answer] = _getaddrinfo) -> None:
        self._lookup = lookup
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[float, Answer]] = {}
        self._inflight: dict[str, Future[Answer]] = {}
        self._queue: SimpleQueue[tuple[str, Future[Answer]]] = SimpleQueue()
        self._threads = 0
        self._idle = 0

    def lookup(self, host: str) -> Answer | Future[Answer]:
        """The cached answer for ``host``, else a future of the (possibly shared) lookup."""
        key = host.lower()
        now = time.monotonic()
        with self._lock:
            hit = self._cache.get(key)
            if hit is not None:
                if hit[0] > now:
                    return hit[1]
                del self._cache[key]
            fut = self._inflight.get(key)
            if fut is not None:
                return fut
            fut = Future()
            self._inflight[key] = fut
            self._queue.put((key, fut))
            if self._idle:
                self._idle -= 1  # an idle thread takes it
            elif self._threads < MAX_WORKERS:
                self._threads += 1
                threading.Thread(target=self._work, args=(self._queue,), name="wirehawk-dns", daemon=True).start()
            # else: queued for the next thread that becomes free
            return fut

    def _work(self, queue: SimpleQueue[tuple[str, Future[Answer]]]) -> None:
        while True:
            key, fut = queue.get()
            try:
                answer = self._lookup(key)
            except BaseException as exc:
                with self._lock:
                    self._inflight.pop(key, None)
                    self._idle += 1
                fut.set_exception(exc)
            else:
                with self._lock:
                    self._inflight.pop(key, None)
                    self._store(key, answer)
                    self._idle += 1
                fut.set_result(answer)

    def _store(self, key: str, answer: Answer) -> None:
        cache = self._cache
        if len(cache) >= MAX_ENTRIES:
            now = time.monotonic()
            for k in [k for k, (expires, _) in cache.items() if expires <= now]:
                del cache[k]
            while len(cache) >= MAX_ENTRIES:
                del cache[next(iter(cache))]  # oldest first
        cache[key] = (time.monotonic() + TTL, answer)

    def clear(self) -> None:
        """Forget every cached answer (lookups in flight still complete)."""
        with self._lock:
            self._cache.clear()

    def after_fork(self) -> None:
        """In a fork() child: the parent's lookup threads, and the futures they would complete, are gone."""
        self._lock = threading.Lock()
        self._inflight = {}
        self._queue = SimpleQueue()
        self._threads = 0
        self._idle = 0


#: Shared by every client of the process.
system_resolver = SystemResolver()
on_fork_child(system_resolver.after_fork)
