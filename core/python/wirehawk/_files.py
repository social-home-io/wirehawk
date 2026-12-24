"""Bounded file reads for streamed request and response bodies."""

from __future__ import annotations

import asyncio
import inspect
import io
import os
import stat
import sys
from collections.abc import Callable
from typing import Any
from weakref import WeakValueDictionary

from . import _core

DEFAULT_FILE_CHUNK_SIZE = 1024 * 1024


def validate_chunk_size(size: int, name: str = "chunk_size") -> None:
    if isinstance(size, bool) or not isinstance(size, int) or not 0 < size <= sys.maxsize:
        raise ValueError(f"{name} must be a positive integer no larger than {sys.maxsize}")


def is_file(source: object) -> bool:
    read = getattr(source, "read", None)
    if not callable(read) or inspect.iscoroutinefunction(read):
        return False
    if isinstance(source, io.TextIOBase) or getattr(source, "encoding", None) is not None:
        raise TypeError("open the upload file in binary mode ('rb')")
    return True


class FileReader:
    """The caller owns the file. Only bypass plain unmodified regular-file reads."""

    __slots__ = ("_file", "_offset", "_read", "_size", "ring")

    def __init__(self, file: Any) -> None:
        self._read: Callable[[int], bytes | None] = file.read
        self.ring: _Queue | None = None

    def _fallback(self, size: int) -> bytes:
        chunk = self._read(size)
        if chunk is None:
            raise BlockingIOError("non-blocking file is not ready")
        return chunk


class SyncFileReader(FileReader):
    __slots__ = ()

    def read(self, size: int) -> bytes:
        return self._fallback(size)


async def _wait[T](pending: asyncio.Future[T]) -> T:
    try:
        return await asyncio.shield(pending)
    except asyncio.CancelledError:
        # Caller-owned files can be closed or reused immediately on return.
        drained = asyncio.gather(pending, return_exceptions=True)
        while not drained.done():
            try:
                await asyncio.shield(drained)
            except asyncio.CancelledError:
                continue
        raise
    finally:
        del pending  # it holds the error, whose traceback holds this frame


class _Queue:
    """Dispatch completions only on the owning event loop."""

    __slots__ = ("__weakref__", "busy", "fd", "loop", "pending", "ring")

    def __init__(self, ring: _core.FileRing) -> None:
        self.loop = asyncio.get_running_loop()
        self.ring = ring
        self.fd = ring.fd
        self.busy = False
        self.pending: dict[int, asyncio.Future[bytes | None]] = {}

    def _drain(self) -> None:
        while self.pending and (slot := self.ring.front()) >= 0:
            future = self.pending.pop(slot)
            if not self.pending:
                self.loop.remove_reader(self.fd)
            try:
                data = self.ring.finish()
            except Exception as exc:
                future.set_exception(exc)
            else:
                future.set_result(data)
            del future  # it holds the error, whose traceback holds this frame

    async def completion(self, slot: int) -> bytes | None:
        if self.ring.front() == slot:
            return self.ring.finish()
        if not self.pending:
            try:
                self.loop.add_reader(self.fd, self._drain)
            except (NotImplementedError, OSError):
                # Without an fd watch only one thread may reap this queue.
                self.busy = True
                try:
                    return await _wait(self.loop.run_in_executor(None, self.ring.finish))
                finally:
                    self.busy = False
        future: asyncio.Future[bytes | None] = self.loop.create_future()
        self.pending[slot] = future
        try:
            return await _wait(future)
        finally:
            del future


_queues: WeakValueDictionary[asyncio.AbstractEventLoop, _Queue] = WeakValueDictionary()


def _ring() -> _Queue | None:
    loop = asyncio.get_running_loop()
    queue = _queues.get(loop)
    if queue is None or queue.ring.fd < 0:
        ring = _core.FileRing()
        if ring.fd < 0:
            return None
        queue = _queues[loop] = _Queue(ring)
    return queue


class AsyncFileReader(FileReader):
    __slots__ = ("_eligible",)

    def __init__(self, file: Any) -> None:
        super().__init__(file)
        self._eligible = False
        self._file: io.FileIO | io.BufferedReader
        if sys.platform != "linux" or not inspect.isbuiltin(self._read):
            return
        if not (type(file) is io.FileIO or (type(file) is io.BufferedReader and type(file.raw) is io.FileIO)):
            return
        if not file.readable() or not file.seekable():
            return
        info = os.fstat(file.fileno())
        if stat.S_ISREG(info.st_mode):
            self._size = info.st_size
            self._file = file
            self._eligible = True

    def _submit(self, size: int) -> int:
        if self._eligible and (
            self.ring is None or self.ring.ring.fd < 0 or self.ring.loop is not asyncio.get_running_loop()
        ):
            self.ring = _ring()
            self._eligible = self.ring is not None
        if self.ring is not None and not self.ring.busy:
            self._offset = self._file.tell()
            fd = self._file.fileno()
            # Size is only an allocation hint. Refresh near EOF for growing
            # files and still issue a read for virtual files reporting zero.
            if self._offset + size > self._size:
                self._size = os.fstat(fd).st_size
                if self._size:
                    size = min(size, max(1, self._size - self._offset))
            if 0 < size <= 16 * 1024 * 1024:
                return self.ring.ring.submit(fd, self._offset, size)
        return -1

    def _complete(self, data: bytes | None) -> bytes | None:
        if data is None:
            self._eligible = False
            self.ring = None
        else:
            self._file.seek(self._offset + len(data))
        return data

    async def read(self, size: int) -> bytes:
        if (slot := self._submit(size)) >= 0:
            assert self.ring is not None
            data = self._complete(await self.ring.completion(slot))
            if data is not None:
                return data
        return await _wait(asyncio.get_running_loop().run_in_executor(None, self._fallback, size))
