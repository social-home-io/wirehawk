"""Delivers native completions to an asyncio event loop."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import threading
import weakref
from collections.abc import Callable
from typing import Any, ClassVar, Protocol

from .. import _core
from .engine import abandon_after_fork, on_fork_child

__all__ = ["LoopBridge", "wait_kept"]

log = logging.getLogger("wirehawk")

_LoopRef = Callable[[], asyncio.AbstractEventLoop | None]


class _StrongRef:
    """``weakref.ref``-alike for loop types that do not support weak references."""

    __slots__ = ("_obj",)

    def __init__(self, obj: asyncio.AbstractEventLoop) -> None:
        self._obj = obj

    def __call__(self) -> asyncio.AbstractEventLoop:
        return self._obj


async def wait_kept[T](fut: asyncio.Future[T]) -> T:
    """The result of a native operation's future, which outlives a cancelled caller.

    Like ``asyncio.shield()``: cancelling the caller (``wait_for()``, ...)
    leaves ``fut`` pending for the next call to pick up. But an error that
    arrives when no caller waits any more is not logged as never retrieved.
    """
    if not fut.done():
        waiter: asyncio.Future[None] = fut.get_loop().create_future()

        def wake(_: asyncio.Future[T]) -> None:
            if not waiter.done():
                waiter.set_result(None)

        fut.add_done_callback(wake)
        try:
            await waiter
        except asyncio.CancelledError:
            if fut.done():
                _mark_retrieved(fut)
            else:
                fut.remove_done_callback(_mark_retrieved)  # once, however often a caller gives up
                fut.add_done_callback(_mark_retrieved)
            raise
        finally:
            fut.remove_done_callback(wake)
    try:
        return fut.result()
    finally:
        del fut  # it holds the error, whose traceback holds this frame


def _mark_retrieved(fut: asyncio.Future[Any]) -> None:
    if not fut.cancelled():
        fut.exception()


def _release_native(native: _core.Bridge) -> None:
    """Finalizer for a garbage-collected loop: free the bridge's wakeup fd.

    Must not reference the loop (or the bridge, which would keep it alive).
    """
    with contextlib.suppress(Exception):
        native.close()


class LoopUser(Protocol):
    """What runs on an event loop until it is told to stop (a server)."""

    def _loop_closed(self, bridge: LoopBridge) -> None:
        """The loop was closed without that. Called once the bridge is closed, on any thread, maybe that of
        another loop: must not block."""


class LoopBridge:
    """One native completion queue attached to one event loop.

    I/O threads push completions into the queue and wake the loop through a
    file descriptor (``loop.add_reader``). Loops without ``add_reader``
    support (Windows proactor) are woken with ``call_soon_threadsafe``.
    Completions are processed in batches, one Python call per wakeup.

    The bridge refers to its loop weakly, so neither the registry nor a
    client or server holding the bridge keeps a finished loop alive. When the
    loop is garbage-collected, its bridge's native queue (and wakeup fd) is
    closed; that of a closed loop also when the next loop gets a bridge.
    """

    _registry: ClassVar[weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, LoopBridge]] = weakref.WeakKeyDictionary()
    #: Bridges of loops without weakref support, keyed by ``id(loop)``.
    #: Entries are removed when the bridge is closed or its loop found closed.
    _fallback: ClassVar[dict[int, LoopBridge]] = {}
    _lock: ClassVar[threading.Lock] = threading.Lock()

    __slots__ = ("__weakref__", "_closed", "_finalizer", "_loop_ref", "_reader", "_shared", "native", "users")

    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        loop_ref: _LoopRef
        try:
            loop_ref = weakref.ref(loop)
        except TypeError:  # loop type without weakref support
            loop_ref = _StrongRef(loop)
        self._loop_ref = loop_ref
        self.native = _core.Bridge()
        # The native reference that every operation of this loop shares. Without it each call
        # would own one and give it back on an I/O thread, which has to take the GIL for that.
        self._shared = self.native.share()
        #: Those to tell if the loop is found closed.
        self.users: weakref.WeakSet[LoopUser] = weakref.WeakSet()
        self._closed = False
        self._reader = False
        self._finalizer: weakref.finalize[[_core.Bridge], asyncio.AbstractEventLoop] | None = None
        fd = self.native.fd
        if fd >= 0:
            try:
                loop.add_reader(fd, self.native.drain)
                self._reader = True
            except NotImplementedError:
                self._reader = False
        if not self._reader:
            drain = self.native.drain

            def signal() -> None:
                target = loop_ref()
                if target is None:
                    return
                try:  # noqa: SIM105
                    target.call_soon_threadsafe(drain)
                except RuntimeError:  # loop closed (hot path: no contextlib)
                    pass

            self.native.set_signal(signal)
        if isinstance(loop_ref, weakref.ref):
            self._finalizer = weakref.finalize(loop, _release_native, self.native)
            self._finalizer.atexit = False

    @property
    def loop(self) -> asyncio.AbstractEventLoop:
        loop = self._loop_ref()
        if loop is None:
            raise RuntimeError("the bridge's event loop was garbage-collected")
        return loop

    @property
    def closed(self) -> bool:
        if self._closed:
            return True
        loop = self._loop_ref()
        return loop is None or loop.is_closed()

    @classmethod
    def current(cls) -> LoopBridge:
        """The bridge for the running loop (created on first use)."""
        return cls.for_loop(asyncio.get_running_loop())

    @classmethod
    def for_loop(cls, loop: asyncio.AbstractEventLoop) -> LoopBridge:
        stale: list[LoopBridge] = []
        try:
            with cls._lock:
                try:
                    bridge = cls._registry.get(loop)
                    weak = True
                except TypeError:  # loop type without weakref support
                    weak = False
                    bridge = cls._fallback.get(id(loop))
                    if bridge is not None and bridge._loop_ref() is not loop:
                        bridge = None  # stale entry for an object that reused the id
                if bridge is not None:
                    if not bridge._closed and not loop.is_closed():
                        return bridge
                    stale.append(bridge)
                stale.extend(cls._pop_closed())
                bridge = cls(loop)
                if weak:
                    cls._registry[loop] = bridge
                else:
                    cls._fallback[id(loop)] = bridge
                return bridge
        finally:
            # Closing destroys callbacks, which can run any code: never under the class lock.
            for old in stale:
                old.close()

    @classmethod
    def _pop_closed(cls) -> list[LoopBridge]:
        """The bridges of closed loops. A result that such a loop never took holds its future, and with
        it the loop: without this, it would never be garbage-collected, nor what waits for the result."""
        closed: list[LoopBridge] = []
        for loop, bridge in list(cls._registry.items()):
            if loop.is_closed():
                closed.append(bridge)
                del cls._registry[loop]
        for key, bridge in list(cls._fallback.items()):
            if bridge.closed:
                closed.append(bridge)
                del cls._fallback[key]
        return closed

    def close(self) -> None:
        """Stop delivering completions: remove the reader, close the fd.

        What waits is delivered if the loop is still open. If it is closed, that is dropped: this may be
        another thread, which must not run a server's handlers or whatever else the loop was to do.
        """
        if self._closed:
            return
        self._closed = True
        if self._finalizer is not None:
            self._finalizer.detach()
            self._finalizer = None
        loop = self._loop_ref()
        lost = loop is None or loop.is_closed()
        native = self.native
        try:
            if loop is not None and not lost:
                if self._reader:
                    with contextlib.suppress(RuntimeError, ValueError):
                        loop.remove_reader(native.fd)
                while native.drain():  # one call leaves what comes after its time to the loop
                    pass
        finally:
            with contextlib.suppress(Exception):
                native.close()
            # The result of an operation that still runs goes to the queue of `native`, and holds the
            # loop, which may hold this bridge. So only such operations keep `native`: it ends with the last.
            self._shared = None
            self.native = _core.Bridge()
            self.native.close()
            if isinstance(self._loop_ref, _StrongRef):
                with self._lock:
                    key = id(loop)
                    if self._fallback.get(key) is self:
                        del self._fallback[key]
        if lost:
            for user in tuple(self.users):
                try:
                    user._loop_closed(self)
                except Exception:  # the caller only wants a bridge for its own loop
                    log.exception("cannot end %r, whose event loop was closed", user)


def _reset_bridges_after_fork() -> None:
    """fork() child: completions of the parent's operations never arrive; start over."""
    abandon_after_fork(dict(LoopBridge._registry), LoopBridge._fallback)
    LoopBridge._registry = weakref.WeakKeyDictionary()
    LoopBridge._fallback = {}
    LoopBridge._lock = threading.Lock()


on_fork_child(_reset_bridges_after_fork)
