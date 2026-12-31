"""Native I/O engine lifecycle."""

from __future__ import annotations

import os
import threading
from collections.abc import Callable
from typing import ClassVar

from .. import _core
from .cpus import usable_cpus

__all__ = ["EngineProvider", "abandon_after_fork", "on_fork_child"]

#: Native objects inherited from the parent by a fork() child. Their I/O
#: threads do not exist in the child and their locks may be held forever:
#: they are kept alive (never stopped, joined or destroyed) until exit.
_abandoned: list[object] = []
_fork_hooks: list[Callable[[], None]] = []


def abandon_after_fork(*objs: object) -> None:
    """Keep ``objs`` (bound to the parent's I/O threads) alive forever in a fork() child."""
    _abandoned.extend(o for o in objs if o is not None)


def on_fork_child(fn: Callable[[], None]) -> Callable[[], None]:
    """Register ``fn`` to run in a fork() child, after the shared engine was reset."""
    _fork_hooks.append(fn)
    return fn


class EngineProvider:
    """Hands out native I/O engines.

    The shared engine is created lazily and reused by every client; servers
    usually create a dedicated engine sized to their configuration. In a
    fork() child a new shared engine is created on first use.
    """

    _lock: ClassVar[threading.Lock] = threading.Lock()
    _shared: ClassVar[_core.Engine | None] = None

    @classmethod
    def shared(cls) -> _core.Engine:
        with cls._lock:
            if cls._shared is None:
                cls._shared = _core.new_engine(cls.default_threads())
            return cls._shared

    @staticmethod
    def default_threads() -> int:
        return min(4, usable_cpus())

    @staticmethod
    def dedicated(threads: int, scale: tuple[int, int] | None = None) -> _core.Engine:
        """``threads`` event loops with a thread each; ``scale``: with this many threads for all, by the load."""
        if threads < 1:
            raise ValueError("an engine needs at least one I/O thread")
        return _core.new_engine(threads, *(scale or ()))

    @classmethod
    def _after_fork_in_child(cls) -> None:
        # The lock may have been held by another thread of the parent.
        cls._lock = threading.Lock()
        abandon_after_fork(cls._shared)
        cls._shared = None
        for fn in _fork_hooks:
            fn()


os.register_at_fork(after_in_child=EngineProvider._after_fork_in_child)
