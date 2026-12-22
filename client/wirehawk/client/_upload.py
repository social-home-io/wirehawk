"""One-shot request bodies, driven by native transport demand."""

from __future__ import annotations

import asyncio
import inspect
import io
import time
from collections.abc import AsyncGenerator, AsyncIterable, Callable, Generator, Iterable
from dataclasses import dataclass, field
from typing import TypeAlias

from wirehawk import _core
from wirehawk._runtime import LoopBridge
from wirehawk.exceptions import InvalidRequestError, TotalTimeout
from wirehawk.http import Headers

_FILE_CHUNK = 256 * 1024
_FileRead: TypeAlias = Callable[[int], bytes | None]


def _read_file(read: _FileRead) -> bytes:
    chunk = read(_FILE_CHUNK)
    if chunk is None:
        raise BlockingIOError("non-blocking file is not ready")
    return chunk


async def _read_file_async(read: _FileRead) -> bytes:
    pending = asyncio.get_running_loop().run_in_executor(None, _read_file, read)
    try:
        return await asyncio.shield(pending)
    except asyncio.CancelledError:
        # The caller may close or reposition its file as soon as we return.
        # Wait for the one outstanding read to leave the executor first.
        await asyncio.gather(pending, return_exceptions=True)
        raise


Content: TypeAlias = bytes | str | Iterable[bytes] | AsyncIterable[bytes]


@dataclass(slots=True)
class UploadBody:
    source: Iterable[bytes] | AsyncIterable[bytes]
    used: bool = False
    started: bool = False
    remaining: int | None = None
    _read: _FileRead | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        # File wrappers such as NamedTemporaryFile need not inherit IOBase.
        # Preserve async iteration for sources with a coroutine read method.
        read = getattr(self.source, "read", None)
        if callable(read) and not inspect.iscoroutinefunction(read):
            if isinstance(self.source, io.TextIOBase) or getattr(self.source, "encoding", None) is not None:
                raise TypeError("open the upload file in binary mode ('rb')")
            self._read = read

    def prepare(self, headers: Headers) -> None:
        if self.used:
            raise InvalidRequestError("cannot replay a streamed request body")
        lengths = headers.get_all("content-length")
        self.remaining = None
        if lengths:
            value = lengths[0]
            if len(lengths) != 1 or not value.isascii() or not value.isdecimal() or len(value) > 19:
                raise InvalidRequestError("invalid Content-Length for streamed request")
            self.remaining = int(value)
        self.used = True

    def check(self, data: bytes) -> bytes:
        if not isinstance(data, bytes):
            raise TypeError("request body chunks must be bytes")
        if self.remaining is not None:
            self.remaining -= len(data)
            if self.remaining < 0:
                raise InvalidRequestError("stream exceeds Content-Length")
        return data

    def finish(self) -> None:
        if self.remaining:
            raise InvalidRequestError("stream shorter than Content-Length")

    def check_sync(self) -> None:
        if self._read is None and not isinstance(self.source, Iterable):
            raise TypeError("SyncClient needs an iterable of bytes, use AsyncClient for async iterables")

    def chunks(self) -> Generator[bytes]:
        self.started = True
        if self._read is not None:
            while chunk := _read_file(self._read):
                yield self.check(chunk)
            self.finish()
            return
        assert isinstance(self.source, Iterable)
        iterator = iter(self.source)
        try:
            for chunk in iterator:
                if self.check(chunk):
                    yield chunk
            self.finish()
        finally:
            if (close := getattr(iterator, "close", None)) is not None:
                close()

    async def async_chunks(self) -> AsyncGenerator[bytes]:
        if self._read is not None:
            self.started = True
            while chunk := await _read_file_async(self._read):
                yield self.check(chunk)
            self.finish()
        elif isinstance(self.source, AsyncIterable):
            self.started = True
            iterator = aiter(self.source)
            try:
                async for chunk in iterator:
                    if self.check(chunk):
                        yield chunk
                self.finish()
            finally:
                if (aclose := getattr(iterator, "aclose", None)) is not None:
                    await aclose()
        else:
            chunks = self.chunks()
            try:
                for chunk in chunks:
                    yield chunk
            finally:
                chunks.close()

    async def produce(self, upload: _core.Upload, bridge: LoopBridge) -> None:
        chunks = self.async_chunks()
        try:
            await self._feed(upload, bridge, chunks)
        finally:
            await chunks.aclose()

    async def _feed(self, upload: _core.Upload, bridge: LoopBridge, chunks: AsyncGenerator[bytes]) -> None:
        while True:
            ready: asyncio.Future[bool] = bridge.loop.create_future()
            upload.wait(bridge.native, ready)
            if not await ready:
                # An HTTP/1 peer can answer immediately after the declared
                # length. Still check for a trailing chunk on this iterator.
                if self.remaining == 0:
                    await anext(chunks, None)
                return
            data = await anext(chunks, b"")
            upload.feed(data)
            if not data:
                return

    async def exchange(
        self, upload: _core.Upload, bridge: LoopBridge, response: asyncio.Future[_core.Response], deadline: float | None
    ) -> _core.Response:
        producer = asyncio.create_task(self.produce(upload, bridge))
        try:
            await asyncio.wait((producer, response), return_when=asyncio.FIRST_COMPLETED)
            if producer.done():
                producer.result()
            result = await response
            if not producer.done() and self.remaining == 0:
                try:
                    async with asyncio.timeout(None if deadline is None else deadline - time.monotonic()) as timeout:
                        await producer
                except TimeoutError:
                    if timeout.expired():
                        raise TotalTimeout("total timeout") from None
                    raise
            return result
        finally:
            if not producer.done():
                producer.cancel()
                await asyncio.gather(producer, return_exceptions=True)
            if not response.done():
                response.cancel()
            elif not response.cancelled():
                response.exception()
