"""Request body stream readers: ``request.content`` for async and blocking handlers."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Iterator

from wirehawk.exceptions import PayloadTooLargeError

from ._channel import AsyncChannel, SyncChannel
from .exceptions import HTTPRequestEntityTooLarge

__all__ = ["AsyncBodyReader", "BodyReader", "SyncBodyReader"]


class BodyReader:
    """The common base of :class:`AsyncBodyReader` and :class:`SyncBodyReader` (``request.content``).

    It holds the form-neutral part: :attr:`body_exists`, :meth:`at_eof` and
    the unread body bytes. The reads are awaited on ``AsyncBodyReader`` and
    block on ``SyncBodyReader``, so they live only there. Use ``BodyReader``
    in annotations that accept either form; it cannot be instantiated.

    Holds at most the chunk the last read took from the connection (or the
    inline body) plus what a cancelled or failed read gave back: the next
    read starts there, so no byte is lost or delivered twice.
    """

    __slots__ = ("_buf", "_eof", "_exists", "_left", "_pos", "_primed", "_rejected")

    _channel: AsyncChannel | SyncChannel | None

    def __init__(self) -> None:
        if type(self) is BodyReader:
            raise TypeError(
                "BodyReader is the common base of the two body reader forms; request.content is an "
                "AsyncBodyReader in async def handlers and a SyncBodyReader in def handlers"
            )
        self._buf = b""
        self._pos = 0
        self._primed = False
        self._rejected = False
        self._eof = False  # the connection has no more body bytes for us
        self._exists = False
        #: Streamed bytes still to come per Content-Length (-1: unknown): lets
        #: at_eof() say so once they arrived, before the read that sees the end.
        self._left = -1

    def _exchange_head(self) -> tuple[bytes, bool, int]:
        """``(inline body, body complete, Content-Length or -1)``; overridden by the channel readers."""
        return b"", True, -1

    def _prime(self) -> None:
        """Take the inline body (no I/O): the first chunk of every reader."""
        # The native exchange commits the effective cap at first access.
        # Once rejected, even bytes collected before the 413 are off limits.
        if self._rejected:
            raise HTTPRequestEntityTooLarge()
        if self._primed:
            return
        try:
            first, complete, length = self._exchange_head()
        except PayloadTooLargeError as exc:
            self._rejected = True
            raise HTTPRequestEntityTooLarge() from exc
        self._primed = True
        self._buf, self._pos = first, 0
        self._eof = complete
        if not complete and length >= 0:
            self._left = max(length - len(first), 0)
        # A body still streaming may yet turn out empty (chunked, no
        # Content-Length): it exists, as in aiohttp.
        self._exists = bool(first) or not complete

    def _continue(self, other: BodyReader) -> None:
        """Go on where ``other``, the reader of the request's other form, stopped. Neither may be reading."""
        self._primed, self._rejected, self._eof = other._primed, other._rejected, other._eof
        self._buf, self._pos = other._buf, other._pos
        self._exists, self._left = other._exists, other._left

    @property
    def body_exists(self) -> bool:
        """The request has a body (a non-empty inline body, or one still streaming)."""
        if self._primed:
            return self._exists
        if self._channel is None:
            return False
        # An open stream may still deliver bytes. Completed bodies, including
        # length-less HTTP/2 and HTTP/3 uploads, are available inline.
        ex = self._channel.exchange
        return not ex.body_complete or ex.has_inline_body

    def at_eof(self) -> bool:
        """No more bytes are readable, including after a body cap rejection.

        With a ``Content-Length``, ``True`` as soon as that many bytes were
        read. An empty stream is at EOF as soon as its end arrives.
        """
        if self._rejected:
            return True
        if not self._primed:
            if self._channel is None:
                return True
            ex = self._channel.exchange
            if ex.body_complete:
                return not ex.has_inline_body
            return ex.content_length == 0 or ex.empty_stream
        return (self._eof or self._left == 0) and self._pos >= len(self._buf)

    def _available(self) -> int:
        return len(self._buf) - self._pos

    def _take(self, n: int) -> bytes:
        """Up to ``n`` buffered bytes (all of them if ``n < 0``)."""
        buf, pos = self._buf, self._pos
        if n < 0 or n >= len(buf) - pos:
            self._buf, self._pos = b"", 0
            return buf[pos:] if pos else buf
        self._pos = pos + n
        return buf[pos : pos + n]

    def _unread(self, data: bytes) -> None:
        """Put bytes back in front of the buffer (a read that did not complete)."""
        if data:
            self._buf = data + self._buf[self._pos :]
            self._pos = 0

    def _store(self, chunk: bytes) -> bool:
        """Keep a chunk read from the connection; ``False`` (end of body) for ``b""``."""
        if not chunk:
            self._eof = True
            return False
        self._buf, self._pos = chunk, 0
        if self._left > 0:
            self._left = max(self._left - len(chunk), 0)
        return True

    @staticmethod
    def _check_size(n: int) -> None:
        if n <= 0:
            raise ValueError("chunk size must be positive")


class AsyncBodyReader(BodyReader):
    """The request body as a byte stream (``request.content``), aiohttp ``StreamReader``-like.

    Cancel-safe: a read cancelled while waiting for the peer (for example by
    ``asyncio.wait_for`` as a slow-sender guard) loses no data; bytes a
    cancelled ``readexactly`` / ``read()`` had collected are put back, so the
    next read returns them. Reads are bounded by ``request.max_body_size``
    like :meth:`AsyncRequest.read`. One reader per request; it is shared with
    :meth:`AsyncRequest.read`, :meth:`AsyncRequest.iter_chunks` and
    :meth:`AsyncRequest.multipart`, which continue where it stopped.
    """

    __slots__ = ("_channel",)

    def __init__(self, channel: AsyncChannel | None) -> None:
        super().__init__()
        self._channel: AsyncChannel | None = channel

    @classmethod
    def _buffered(cls, data: bytes) -> AsyncBodyReader:
        """A reader over bytes already read (``request.read()`` cached them)."""
        r = cls(None)
        r._primed, r._buf, r._eof, r._exists = True, data, True, bool(data)
        return r

    def _exchange_head(self) -> tuple[bytes, bool, int]:
        if self._channel is None:
            return b"", True, -1
        ex = self._channel.exchange
        complete = ex.body_complete  # asked first: a collected body may arrive in between
        return ex.take_body(), complete, ex.content_length

    async def _fill(self) -> bool:
        """Make sure bytes are buffered; ``False`` at the end of the body."""
        self._prime()
        if self._pos < len(self._buf):
            return True
        if self._eof or self._channel is None:
            return False
        # AsyncChannel.read is shielded: a cancelled wait keeps the chunk for
        # the next call, and nothing here changes state before it returns.
        try:
            return self._store(await self._channel.read())
        except PayloadTooLargeError as exc:
            self._rejected = True
            raise HTTPRequestEntityTooLarge() from exc

    async def readany(self) -> bytes:
        """The next available bytes (whatever arrived; at least one), ``b""`` at the end."""
        if not await self._fill():
            return b""
        return self._take(-1)

    async def read(self, n: int = -1) -> bytes:
        """Up to ``n`` bytes (fewer if less is available now), ``b""`` at the end; ``n < 0``: the rest."""
        if n < 0:
            return await self._collect(-1)
        if n == 0 or not await self._fill():
            return b""
        return self._take(n)

    async def readexactly(self, n: int) -> bytes:
        """Exactly ``n`` bytes; :class:`asyncio.IncompleteReadError` (``.partial``) if the body ends first."""
        if n < 0:
            raise ValueError("readexactly size can not be less than zero")
        data = await self._collect(n)
        if len(data) < n:
            raise asyncio.IncompleteReadError(data, n)
        return data

    async def iter_chunked(self, n: int) -> AsyncIterator[bytes]:
        """Yield ``n``-byte chunks (the last one may be shorter)."""
        self._check_size(n)
        while chunk := await self._collect(n):
            yield chunk

    async def iter_any(self) -> AsyncIterator[bytes]:
        """Yield the bytes as they arrive (see :meth:`readany`)."""
        while chunk := await self.readany():
            yield chunk

    async def _collect(self, n: int) -> bytes:
        """``n`` bytes or fewer at the end of the body (``n < 0``: all of it); cancel-safe."""
        if not await self._fill():
            return b""
        if n >= 0 and self._available() >= n:  # fast path: one slice of the buffer
            return self._take(n)
        parts: list[bytes] = [self._take(n)]
        got = len(parts[0])
        try:
            while (n < 0 or got < n) and await self._fill():
                chunk = self._take(n - got if n >= 0 else -1)
                parts.append(chunk)
                got += len(chunk)
        except BaseException:
            if not self._rejected:
                self._unread(b"".join(parts))  # cancelled or failed: nothing is lost
            raise
        return parts[0] if len(parts) == 1 else b"".join(parts)


class SyncBodyReader(BodyReader):
    """The request body as a blocking byte stream (``request.content`` in ``def`` handlers).

    Same methods as :class:`AsyncBodyReader`, without ``await``; ``readexactly``
    raises :class:`asyncio.IncompleteReadError` too.
    """

    __slots__ = ("_channel",)

    def __init__(self, channel: SyncChannel | None) -> None:
        super().__init__()
        self._channel: SyncChannel | None = channel

    @classmethod
    def _buffered(cls, data: bytes) -> SyncBodyReader:
        r = cls(None)
        r._primed, r._buf, r._eof, r._exists = True, data, True, bool(data)
        return r

    def _exchange_head(self) -> tuple[bytes, bool, int]:
        if self._channel is None:
            return b"", True, -1
        ex = self._channel.exchange
        complete = ex.body_complete  # asked first: a collected body may arrive in between
        return ex.take_body(), complete, ex.content_length

    def _fill(self) -> bool:
        self._prime()
        if self._pos < len(self._buf):
            return True
        if self._eof or self._channel is None:
            return False
        try:
            return self._store(self._channel.read())
        except PayloadTooLargeError as exc:
            self._rejected = True
            raise HTTPRequestEntityTooLarge() from exc

    def readany(self) -> bytes:
        if not self._fill():
            return b""
        return self._take(-1)

    def read(self, n: int = -1) -> bytes:
        if n < 0:
            return self._collect(-1)
        if n == 0 or not self._fill():
            return b""
        return self._take(n)

    def readexactly(self, n: int) -> bytes:
        if n < 0:
            raise ValueError("readexactly size can not be less than zero")
        data = self._collect(n)
        if len(data) < n:
            raise asyncio.IncompleteReadError(data, n)
        return data

    def iter_chunked(self, n: int) -> Iterator[bytes]:
        self._check_size(n)
        while chunk := self._collect(n):
            yield chunk

    def iter_any(self) -> Iterator[bytes]:
        while chunk := self.readany():
            yield chunk

    def _collect(self, n: int) -> bytes:
        if not self._fill():
            return b""
        if n >= 0 and self._available() >= n:
            return self._take(n)
        parts: list[bytes] = [self._take(n)]
        got = len(parts[0])
        try:
            while (n < 0 or got < n) and self._fill():
                chunk = self._take(n - got if n >= 0 else -1)
                parts.append(chunk)
                got += len(chunk)
        except BaseException:
            if not self._rejected:
                self._unread(b"".join(parts))
            raise
        return parts[0] if len(parts) == 1 else b"".join(parts)
