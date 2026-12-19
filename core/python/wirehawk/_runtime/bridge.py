"""Delivers native completions to an asyncio event loop."""

from __future__ import annotations

import asyncio
import contextlib
import threading
import weakref
from typing import ClassVar

from .. import _core

__all__ = ["LoopBridge"]


class LoopBridge:
    """One native completion queue attached to one event loop.

    I/O threads push completions into the queue and wake the loop through a
    file descriptor (``loop.add_reader``). Loops without ``add_reader``
    support (Windows proactor) are woken with ``call_soon_threadsafe``.
    Completions are processed in batches, one Python call per wakeup.
    """

    _registry: ClassVar[weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, LoopBridge]] = weakref.WeakKeyDictionary()
    _fallback: ClassVar[dict[int, tuple[asyncio.AbstractEventLoop, LoopBridge]]] = {}
    _lock: ClassVar[threading.Lock] = threading.Lock()

    __slots__ = ("__weakref__", "_closed", "_reader", "loop", "native")

    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self.loop = loop
        self.native = _core.Bridge()
        self._closed = False
        self._reader = False
        fd = self.native.fd
        if fd >= 0:
            try:
                loop.add_reader(fd, self.native.drain)
                self._reader = True
            except NotImplementedError:
                self._reader = False
        if not self._reader:
            drain = self.native.drain
            call = loop.call_soon_threadsafe

            def signal() -> None:
                try:  # noqa: SIM105
                    call(drain)
                except RuntimeError:  # loop closed (hot path: no contextlib)
                    pass

            self.native.set_signal(signal)

    @property
    def closed(self) -> bool:
        return self._closed or self.loop.is_closed()

    @classmethod
    def current(cls) -> LoopBridge:
        """The bridge for the running loop (created on first use)."""
        return cls.for_loop(asyncio.get_running_loop())

    @classmethod
    def for_loop(cls, loop: asyncio.AbstractEventLoop) -> LoopBridge:
        with cls._lock:
            try:
                bridge = cls._registry.get(loop)
            except TypeError:  # loop type without weakref support
                entry = cls._fallback.get(id(loop))
                bridge = entry[1] if entry and entry[0] is loop else None
            if bridge is not None and not bridge._closed and not loop.is_closed():
                return bridge
            bridge = cls(loop)
            try:
                cls._registry[loop] = bridge
            except TypeError:
                cls._fallback[id(loop)] = (loop, bridge)
            return bridge

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._reader and not self.loop.is_closed():
            with contextlib.suppress(RuntimeError, ValueError):
                self.loop.remove_reader(self.native.fd)
        self.native.drain()
