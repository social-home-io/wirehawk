"""One-shot request bodies, driven by native transport demand."""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncGenerator, AsyncIterable, Generator, Iterable
from dataclasses import dataclass, field
from typing import TypeAlias

from wirehawk import _core
from wirehawk._files import DEFAULT_FILE_CHUNK_SIZE, AsyncFileReader, SyncFileReader, is_file
from wirehawk._runtime import LoopBridge
from wirehawk.exceptions import InvalidRequestError, TotalTimeout
from wirehawk.http import Headers

Content: TypeAlias = bytes | str | Iterable[bytes] | AsyncIterable[bytes]


@dataclass(slots=True)
class UploadBody:
    source: Iterable[bytes] | AsyncIterable[bytes]
    used: bool = False
    started: bool = False
    remaining: int | None = None
    _chunk_size: int = field(default=DEFAULT_FILE_CHUNK_SIZE, init=False, repr=False)
    _file: bool = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._file = is_file(self.source)

    def prepare(self, headers: Headers, chunk_size: int) -> None:
        self._chunk_size = chunk_size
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
        if not self._file and not isinstance(self.source, Iterable):
            raise TypeError("SyncClient needs an iterable of bytes, use AsyncClient for async iterables")

    def chunks(self) -> Generator[bytes]:
        self.started = True
        if self._file:
            reader = SyncFileReader(self.source)
            while chunk := reader.read(self._chunk_size):
                yield self.check(chunk)
                del chunk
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
        if self._file:
            self.started = True
            reader = AsyncFileReader(self.source)
            while chunk := await reader.read(self._chunk_size):
                yield self.check(chunk)
                del chunk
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
            try:
                more = await ready
            finally:
                del ready  # it holds the error, whose traceback holds this frame
            if not more:
                # An HTTP/1 peer can answer immediately after the declared
                # length. Still check for a trailing chunk on this iterator.
                if self.remaining == 0:
                    await anext(chunks, None)
                return
            data = await anext(chunks, b"")
            upload.feed(data)
            if not data:
                return
            del data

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
            try:
                if not producer.done():
                    producer.cancel()
                    await asyncio.gather(producer, return_exceptions=True)
            finally:  # also if this is cancelled once more
                if not response.done():
                    response.cancel()
                elif not response.cancelled():
                    response.exception()
                del producer, response  # they hold the error, whose traceback holds this frame
