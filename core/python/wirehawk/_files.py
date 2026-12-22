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


def _ring() -> _core.FileRing | None:
    ring = _core.FileRing()
    return ring if ring.fd >= 0 else None


class FileReader:
    """The caller owns the file. Only bypass plain unmodified regular-file reads."""

    __slots__ = ("_file", "_offset", "_read", "_size", "ring")

    def __init__(self, file: Any) -> None:
        self._read: Callable[[int], bytes | None] = file.read
        self.ring: _core.FileRing | None = None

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
        await asyncio.gather(pending, return_exceptions=True)
        raise


async def _completion(ring: _core.FileRing) -> bytes | None:
    if ring.ready():
        return ring.finish()
    loop = asyncio.get_running_loop()
    ready = asyncio.Event()
    fd = ring.fd
    try:
        loop.add_reader(fd, ready.set)
    except (NotImplementedError, OSError):
        return await _wait(loop.run_in_executor(None, ring.finish))
    try:
        try:
            await ready.wait()
        finally:
            # A failed drain can close the ring and make its fd reusable.
            loop.remove_reader(fd)
    except asyncio.CancelledError:
        await asyncio.gather(loop.run_in_executor(None, ring.finish), return_exceptions=True)
        raise
    return ring.finish()


class AsyncFileReader(FileReader):
    __slots__ = ()

    def __init__(self, file: Any) -> None:
        super().__init__(file)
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
            self.ring = _ring()

    def _submit(self, size: int) -> bool:
        if self.ring is not None:
            self._offset = self._file.tell()
            fd = self._file.fileno()
            # Size is only an allocation hint. Refresh near EOF for growing
            # files and still issue a read for virtual files reporting zero.
            if self._offset + size > self._size:
                self._size = os.fstat(fd).st_size
                if self._size:
                    size = min(size, max(1, self._size - self._offset))
            if 0 < size <= 16 * 1024 * 1024 and self.ring.submit(fd, self._offset, size):
                return True
            self.ring = None
        return False

    def _complete(self, data: bytes | None) -> bytes | None:
        if data is None:
            self.ring = None
        else:
            self._file.seek(self._offset + len(data))
        return data

    async def read(self, size: int) -> bytes:
        if self._submit(size):
            assert self.ring is not None
            data = self._complete(await _completion(self.ring))
            if data is not None:
                return data
        return await _wait(asyncio.get_running_loop().run_in_executor(None, self._fallback, size))
