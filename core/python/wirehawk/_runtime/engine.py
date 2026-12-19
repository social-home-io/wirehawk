"""Native I/O engine lifecycle."""

from __future__ import annotations

import os
import threading
from typing import ClassVar

from .. import _core

__all__ = ["EngineProvider"]


class EngineProvider:
    """Hands out native I/O engines.

    The shared engine is created lazily and reused by every client; servers
    usually create a dedicated engine sized to their configuration.
    """

    _lock: ClassVar[threading.Lock] = threading.Lock()
    _shared: ClassVar[_core.Engine | None] = None
    _pid: ClassVar[int] = 0

    @classmethod
    def shared(cls) -> _core.Engine:
        with cls._lock:
            # Engines own threads, which do not survive fork(): recreate.
            if cls._shared is None or cls._pid != os.getpid():
                cls._shared = _core.new_engine(cls.default_threads())
                cls._pid = os.getpid()
            return cls._shared

    @staticmethod
    def default_threads() -> int:
        return max(1, min(4, os.cpu_count() or 1))

    @staticmethod
    def dedicated(threads: int) -> _core.Engine:
        if threads < 1:
            raise ValueError("an engine needs at least one I/O thread")
        return _core.new_engine(threads)
