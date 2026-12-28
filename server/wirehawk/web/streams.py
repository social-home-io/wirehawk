"""Request body stream readers: ``request.content`` for async and blocking handlers."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Iterator

from wirehawk.exceptions import PayloadTooLargeError

from ._channel import AsyncChannel, SyncChannel
from .exceptions import HTTPRequestEntityTooLarge

__all__ = ["AsyncBodyReader", "BodyReader", "SyncBodyReader"]


class BodyPosition:
    """How far a request body was read, and the bytes taken from the connection but not read yet.

    The readers of the two forms of one request share it: ``async def`` and
    ``def`` code read on where the other stopped.
    """

    __slots__ = ("buf", "eof", "exists", "left", "pos", "primed", "rejected", "taken")

    def __init__(self) -> None:
        self.buf = b""
        self.pos = 0
        self.primed = False
        self.rejected = False
        self.eof = False  # the connection has no more body bytes for us
        self.exists = False
        #: Streamed bytes still to come per Content-Length (-1: unknown): lets
        #: at_eof() say so once they arrived, before the read that sees the end.
        self.left = -1
        self.taken = 0  # bytes that reads returned


class BodyReader:
    """The common base of :class:`AsyncBodyReader` and :class:`SyncBodyReader` (``request.content``).

    It holds the form-neutral part: :attr:`body_exists`, :meth:`at_eof` and
    the unread body bytes. The reads are awaited on ``AsyncBodyReader`` and
    block on ``SyncBodyReader``, so they live only there. Use ``BodyReader``
    in annotations that accept either form; it cannot be instantiated.

    Holds (in its ``BodyPosition``) at most the chunk the last read took from the connection (or the
    inline body) plus what a cancelled or failed read gave back: the next
    read starts there, so no byte is lost or delivered twice.
    """

    __slots__ = ("_at",)

    _channel: AsyncChannel | SyncChannel | None

    def __init__(self, at: BodyPosition | None = None) -> None:
        if type(self) is BodyReader:
            raise TypeError(
                "BodyReader is the common base of the two body reader forms; request.content is an "
                "AsyncBodyReader in async def handlers and a SyncBodyReader in def handlers"
            )
        self._at = BodyPosition() if at is None else at

    def _exchange_head(self) -> tuple[bytes, bool, int]:
        """``(inline body, body complete, Content-Length or -1)``; overridden by the channel readers."""
        return b"", True, -1

    def _prime(self) -> None:
        """Take the inline body (no I/O): the first chunk of every reader."""
        # The native exchange commits the effective cap at first access.
        # Once rejected, even bytes collected before the 413 are off limits.
        if self._at.rejected:
            raise HTTPRequestEntityTooLarge()
        if self._at.primed:
            return
        try:
            first, complete, length = self._exchange_head()
        except PayloadTooLargeError as exc:
            self._at.rejected = True
            raise HTTPRequestEntityTooLarge() from exc
        self._at.primed = True
        self._at.buf, self._at.pos = first, 0
        self._at.eof = complete
        if not complete and length >= 0:
            self._at.left = max(length - len(first), 0)
        # A body still streaming may yet turn out empty (chunked, no
        # Content-Length): it exists, as in aiohttp.
        self._at.exists = bool(first) or not complete

    @property
    def body_exists(self) -> bool:
        """The request has a body (a non-empty inline body, or one still streaming)."""
        if self._at.primed:
            return self._at.exists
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
        if self._at.rejected:
            return True
        if not self._at.primed:
            if self._channel is None:
                return True
            ex = self._channel.exchange
            if ex.body_complete:
                return not ex.has_inline_body
            return ex.content_length == 0 or ex.empty_stream
        return (self._at.eof or self._at.left == 0) and self._at.pos >= len(self._at.buf)

    def _available(self) -> int:
        return len(self._at.buf) - self._at.pos

    def _take(self, n: int) -> bytes:
        """Up to ``n`` buffered bytes (all of them if ``n < 0``)."""
        buf, pos = self._at.buf, self._at.pos
        if n < 0 or n >= len(buf) - pos:
            self._at.taken += len(buf) - pos
            self._at.buf, self._at.pos = b"", 0
            return buf[pos:] if pos else buf
        self._at.taken += n
        self._at.pos = pos + n
        return buf[pos : pos + n]

    def _unread(self, data: bytes) -> None:
        """Put bytes back in front of the buffer (a read that did not complete)."""
        if data:
            self._at.taken -= len(data)
            self._at.buf = data + self._at.buf[self._at.pos :]
            self._at.pos = 0

    def _store(self, chunk: bytes) -> bool:
        """Keep a chunk read from the connection; ``False`` (end of body) for ``b""``."""
        if not chunk:
            self._at.eof = True
            return False
        self._at.buf, self._at.pos = chunk, 0
        if self._at.left > 0:
            self._at.left = max(self._at.left - len(chunk), 0)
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

    def __init__(self, channel: AsyncChannel | None, at: BodyPosition | None = None) -> None:
        super().__init__(at)
        self._channel: AsyncChannel | None = channel

    @classmethod
    def _buffered(cls, data: bytes) -> AsyncBodyReader:
        """A reader over bytes already read (``request.read()`` cached them)."""
        r = cls(None)
        r._at.primed, r._at.buf, r._at.eof, r._at.exists = True, data, True, bool(data)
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
        if self._at.pos < len(self._at.buf):
            return True
        if self._at.eof or self._channel is None:
            return False
        # AsyncChannel.read is shielded: a cancelled wait keeps the chunk for
        # the next call, and nothing here changes state before it returns.
        try:
            return self._store(await self._channel.read())
        except PayloadTooLargeError as exc:
            self._at.rejected = True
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
            if not self._at.rejected:
                self._unread(b"".join(parts))  # cancelled or failed: nothing is lost
            raise
        return parts[0] if len(parts) == 1 else b"".join(parts)


class SyncBodyReader(BodyReader):
    """The request body as a blocking byte stream (``request.content`` in ``def`` handlers).

    Same methods as :class:`AsyncBodyReader`, without ``await``; ``readexactly``
    raises :class:`asyncio.IncompleteReadError` too.
    """

    __slots__ = ("_channel",)

    def __init__(self, channel: SyncChannel | None, at: BodyPosition | None = None) -> None:
        super().__init__(at)
        self._channel: SyncChannel | None = channel

    @classmethod
    def _buffered(cls, data: bytes) -> SyncBodyReader:
        r = cls(None)
        r._at.primed, r._at.buf, r._at.eof, r._at.exists = True, data, True, bool(data)
        return r

    def _exchange_head(self) -> tuple[bytes, bool, int]:
        if self._channel is None:
            return b"", True, -1
        ex = self._channel.exchange
        complete = ex.body_complete  # asked first: a collected body may arrive in between
        return ex.take_body(), complete, ex.content_length

    def _fill(self) -> bool:
        self._prime()
        if self._at.pos < len(self._at.buf):
            return True
        if self._at.eof or self._channel is None:
            return False
        try:
            return self._store(self._channel.read())
        except PayloadTooLargeError as exc:
            self._at.rejected = True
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
            if not self._at.rejected:
                self._unread(b"".join(parts))
            raise
        return parts[0] if len(parts) == 1 else b"".join(parts)
