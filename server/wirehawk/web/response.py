"""Outgoing responses."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import mimetypes
import os
from collections.abc import AsyncIterable, AsyncIterator, Callable, Iterable, Iterator
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import format_datetime, parsedate_to_datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO

from wirehawk.http import Headers, HeadersInput, reason_phrase
from wirehawk.http.cookies import SameSite, SetCookie
from wirehawk.json import JSONCodec, default_codec

from .exceptions import HTTPNotFound, HTTPRequestRangeNotSatisfiable

if TYPE_CHECKING:
    from ._channel import AsyncChannel
    from ._prepare import ResponsePrepare
    from .request import BaseRequest, Request, SyncRequest

__all__ = [
    "ByteRange",
    "EventSourceResponse",
    "FileResponse",
    "Response",
    "ServerSentEvent",
    "StreamResponse",
    "RangeNotSatisfiableError",
    "json_response",
]

BodyChunks = Iterable[bytes | str] | AsyncIterable[bytes | str]

#: The JSON codec of the application handling the current request
#: (``ServerConfig.json``); set by the dispatcher, read by :func:`json_response`.
request_json_codec: ContextVar[JSONCodec] = ContextVar("wirehawk_request_json_codec", default=default_codec)

# Where the on_response_prepare step of a response is, per exchange (the
# channel's ``prepare_state``): a Response object may be shared and sent by
# many requests, each running the hooks once.
_HOOKS_RUNNING = 1  # running, or failed: the response must not be sent
_HOOKS_DONE = 2


async def _close_iterable(content: object) -> None:
    """Close a generator body that may have been left part-way (other iterables are the caller's)."""
    if inspect.isasyncgen(content):
        await content.aclose()
    elif inspect.isgenerator(content):
        content.close()


class StreamResponse:
    """A response whose body is sent in pieces.

    ``content_type`` (in every response class) sets ``Content-Type`` unless
    ``headers`` already has one: an explicit header wins.

    Either pass ``content`` (an iterable or async iterable of chunks, usable
    from sync and async handlers) or drive it manually, in async handlers::

        resp = StreamResponse()
        await resp.prepare(request)
        await resp.write(b"...")
        await resp.write_eof()

    and with the blocking form in sync handlers::

        resp = StreamResponse()
        resp.prepare_sync(request)
        resp.write_sync(b"...")
        resp.write_eof_sync()
    """

    __slots__ = ("_channel", "_content", "_cookies", "_eof", "_prepared", "_reason", "headers", "status")

    def __init__(
        self,
        *,
        status: int = 200,
        reason: str | None = None,
        headers: HeadersInput = None,
        content_type: str | None = None,
        content: BodyChunks | None = None,
    ) -> None:
        self.status = status
        #: An explicit reason phrase; ``None``: the standard phrase of the current status.
        self._reason = reason or None
        self.headers = Headers(headers)
        if content_type and "content-type" not in self.headers:
            self.headers["Content-Type"] = content_type
        #: Cookies to set, by (name, domain, path): setting one again replaces it.
        self._cookies: dict[tuple[str, str, str], SetCookie] | None = None
        self._content = content
        self._channel: Any = None
        self._prepared = False
        self._eof = False

    # ------------------------------------------------------------ metadata
    @property
    def content_type(self) -> str | None:
        return self.headers.get("content-type")

    @content_type.setter
    def content_type(self, value: str) -> None:
        self.headers["Content-Type"] = value

    @property
    def reason(self) -> str:
        """The reason phrase: as set, else the standard phrase of :attr:`status` (follows status changes)."""
        return self._reason if self._reason is not None else reason_phrase(self.status)

    @reason.setter
    def reason(self, value: str | None) -> None:
        self._reason = value or None

    @property
    def prepared(self) -> bool:
        return self._prepared

    def set_cookie(
        self,
        name: str,
        value: str,
        *,
        max_age: int | None = None,
        expires: datetime | None = None,
        path: str = "/",
        domain: str | None = None,
        secure: bool = False,
        httponly: bool = False,
        samesite: SameSite | None = "Lax",
        partitioned: bool = False,
    ) -> None:
        """Add a ``Set-Cookie`` header (RFC 6265 4.1).

        Raises ``ValueError`` for a name that is not a token, a value outside
        cookie-octets (no implicit quoting: encode such values first, e.g.
        with base64url), ``SameSite=None`` or ``partitioned`` without
        ``secure``, and invalid ``path`` / ``domain`` values.
        """
        cookie = SetCookie(
            name=name,
            value=value,
            expires=expires,
            max_age=max_age,
            domain=domain or None,
            path=path,
            secure=secure,
            http_only=httponly,
            same_site=samesite,
            partitioned=partitioned,
        )
        cookie.header_value()  # validate now, where the caller can see the error
        if self._cookies is None:
            self._cookies = {}
        self._cookies[(name, domain or "", path)] = cookie

    def del_cookie(self, name: str, *, path: str = "/", domain: str | None = None) -> None:
        self.set_cookie(
            name, "", max_age=0, path=path, domain=domain, expires=datetime(1970, 1, 1, tzinfo=UTC), samesite=None
        )

    def wire_headers(self) -> list[tuple[str, str]]:
        items = self.headers.multi_items()
        if self._reason is not None and self._reason != reason_phrase(self.status):
            # Custom HTTP/1 reason phrase; the core drops it for HTTP/2 and HTTP/3.
            items.append((":reason", self._reason))
        if self._cookies:
            items.extend(("Set-Cookie", c.header_value()) for c in self._cookies.values())
        return items

    # ------------------------------------------------------------ on_response_prepare
    def _hooks_failed(self, request: BaseRequest) -> bool:
        """Whether this request's on_response_prepare step failed on this response."""
        return request._channel.prepare_state == (self, _HOOKS_RUNNING)

    def _enter_hooks(self, request: BaseRequest) -> bool:
        """Whether the prepare step still has to run for this request (raises if it failed or is running)."""
        ch = request._channel
        state = ch.prepare_state
        if state is not None and state[0] is self:
            if state[1] == _HOOKS_DONE:
                return False
            raise RuntimeError("response not sendable: an on_response_prepare hook failed or is still running")
        ch.prepare_state = (self, _HOOKS_RUNNING)  # stays so if a hook raises
        return True

    async def _prepare_async(self, prep: ResponsePrepare, request: Request) -> None:
        if not request._channel.aborted and self._enter_hooks(request):
            await prep.run_async(request, self)
            request._channel.prepare_state = (self, _HOOKS_DONE)

    def _prepare_sync(self, prep: ResponsePrepare, request: SyncRequest) -> None:
        if not request._channel.aborted and self._enter_hooks(request):
            prep.run_sync(request, self)
            request._channel.prepare_state = (self, _HOOKS_DONE)

    # ------------------------------------------------------------ manual streaming
    # The async form (prepare / write / write_eof) for async handlers, the
    # blocking form (*_sync) for plain ones; both behave the same. A response
    # prepared by a sync handler behind async middlewares may be continued in
    # the async form on the event loop (the dispatcher finishes it there).
    async def prepare(self, request: Request) -> None:
        """Send the status line and headers (after the ``on_response_prepare`` hooks ran)."""
        if not request._channel.is_async:
            raise TypeError("StreamResponse.prepare() needs an async Request; use prepare_sync() in sync handlers")
        if self._prepared:
            return
        prep = request.app._response_prepare
        if prep is not None:
            await self._prepare_async(prep, request)
        self._channel = request._channel
        self._prepared = True
        await self._channel.start(self.status, self.wire_headers())

    async def write(self, data: bytes | str) -> None:
        if not self._prepared:
            raise RuntimeError("call prepare() before write()")
        if self._eof:
            raise RuntimeError("response already finished")
        ch = self._channel if self._channel.is_async else self._async_channel("write")
        if data:
            await ch.write(data.encode() if isinstance(data, str) else data)

    async def write_eof(self, trailers: HeadersInput = None) -> None:
        if self._eof:
            return
        if not self._prepared:
            raise RuntimeError("call prepare() before write_eof()")
        ch = self._channel if self._channel.is_async else self._async_channel("write_eof")
        self._eof = True
        await ch.finish(Headers(trailers).multi_items() if trailers else None)

    def prepare_sync(self, request: SyncRequest) -> None:
        """Blocking :meth:`prepare` for ``def`` handlers: send the status line and headers."""
        if request._channel.is_async:
            raise TypeError("StreamResponse.prepare_sync() needs a SyncRequest; use await prepare() in async handlers")
        if self._prepared:
            return
        prep = request.app._response_prepare
        if prep is not None:
            self._prepare_sync(prep, request)
        self._channel = request._channel
        self._prepared = True
        self._channel.start(self.status, self.wire_headers())

    def write_sync(self, data: bytes | str) -> None:
        """Blocking :meth:`write`: returns once the chunk was handed over (waits while the peer is slow)."""
        if not self._prepared:
            raise RuntimeError("call prepare_sync() before write_sync()")
        if self._eof:
            raise RuntimeError("response already finished")
        ch = self._channel
        if ch.is_async:
            raise TypeError("StreamResponse.write_sync() on a response prepared with prepare(); use await write()")
        if data:
            ch.write(data.encode() if isinstance(data, str) else data)

    def write_eof_sync(self, trailers: HeadersInput = None) -> None:
        """Blocking :meth:`write_eof`: finish the body (with optional trailers)."""
        if self._eof:
            return
        if not self._prepared:
            raise RuntimeError("call prepare_sync() before write_eof_sync()")
        ch = self._channel
        if ch.is_async:
            raise TypeError(
                "StreamResponse.write_eof_sync() on a response prepared with prepare(); use await write_eof()"
            )
        self._eof = True
        ch.finish(Headers(trailers).multi_items() if trailers else None)

    def _async_channel(self, method: str) -> AsyncChannel:
        """The async channel to continue a stream prepared with :meth:`prepare_sync` on.

        That is the async request's channel when the sync handler ran behind
        async middlewares and this runs on its event loop; otherwise there is
        no async form of this exchange.
        """
        parent: AsyncChannel | None = self._channel._parent
        if parent is not None and asyncio.get_running_loop() is parent._loop:
            self._channel = parent
            return parent
        raise TypeError(f"StreamResponse.{method}() on a response prepared with prepare_sync(); use {method}_sync()")

    # ------------------------------------------------------------ dispatcher hooks
    async def send_async(self, request: Request) -> None:
        if self._eof:
            return
        content = self._content
        try:
            await self.prepare(request)
            if isinstance(content, AsyncIterable):
                async for chunk in content:
                    await self.write(chunk)
            elif content is not None:
                for chunk in content:
                    await self.write(chunk)
        finally:
            # A failed write (the client went away) stops the iteration: close
            # a generator now so its cleanup runs, not whenever it is collected.
            await _close_iterable(content)
        await self.write_eof()

    def send_sync(self, request: SyncRequest) -> None:
        if self._eof:
            return
        content = self._content
        if isinstance(content, AsyncIterable):
            raise TypeError("async iterable content needs an async handler")
        try:
            self.prepare_sync(request)
            for chunk in content or ():
                self.write_sync(chunk)
        finally:
            if inspect.isgenerator(content):  # run its cleanup now (see send_async)
                content.close()
        self.write_eof_sync()

    def __repr__(self) -> str:
        return f"<{type(self).__name__} {self.status} {self.reason}>"


class Response(StreamResponse):
    """A response with a complete body."""

    __slots__ = ("body",)

    def __init__(
        self,
        *,
        body: bytes | bytearray | memoryview | None = None,
        text: str | None = None,
        status: int = 200,
        reason: str | None = None,
        headers: HeadersInput = None,
        content_type: str | None = None,
        charset: str | None = None,
    ) -> None:
        if body is not None and text is not None:
            raise ValueError("pass either body or text, not both")
        super().__init__(status=status, reason=reason, headers=headers)
        if text is not None:
            charset = charset or "utf-8"
            body = text.encode(charset)
            content_type = content_type or "text/plain"
        if content_type and "content-type" not in self.headers:
            if charset and "charset=" not in content_type:
                content_type = f"{content_type}; charset={charset}"
            self.headers["Content-Type"] = content_type
        self.body: bytes | bytearray | memoryview = body if body is not None else b""

    @property
    def text(self) -> str:
        return bytes(self.body).decode("utf-8", errors="replace")

    def _respond(self, request: BaseRequest) -> None:
        self._prepared = self._eof = True
        request._channel.respond(self.status, self.wire_headers(), self.body)

    async def send_async(self, request: Request) -> None:
        prep = request.app._response_prepare
        if prep is not None:
            await self._prepare_async(prep, request)
        self._respond(request)

    def send_sync(self, request: SyncRequest) -> None:
        prep = request.app._response_prepare
        if prep is not None:
            self._prepare_sync(prep, request)
        self._respond(request)


def json_response(
    data: Any, *, status: int = 200, headers: HeadersInput = None, codec: JSONCodec | None = None
) -> Response:
    """``Response`` with a JSON body.

    ``codec`` defaults to the application's ``ServerConfig.json`` when called
    while a request is handled, otherwise to the default (nbjson) codec.
    """
    body = (codec or request_json_codec.get()).dumps(data)
    return Response(body=body, status=status, headers=headers, content_type="application/json")


@dataclass(frozen=True, slots=True)
class ServerSentEvent:
    data: str
    event: str | None = None
    id: str | None = None
    retry: int | None = None

    def encode(self) -> bytes:
        lines: list[str] = []
        for name, value in (("event", self.event), ("id", self.id)):
            if value is not None:
                if any(c in value for c in "\r\n\0"):
                    raise ValueError(f"SSE {name} must not contain newlines")
                lines.append(f"{name}: {value}")
        if self.retry is not None:
            lines.append(f"retry: {int(self.retry)}")
        lines.extend(f"data: {line}" for line in self.data.splitlines() or [""])
        return ("\n".join(lines) + "\n\n").encode()


class EventSourceResponse(StreamResponse):
    """Server-Sent Events (``text/event-stream``) from an iterable of events or strings."""

    __slots__ = ()

    def __init__(
        self,
        events: Iterable[ServerSentEvent | str] | AsyncIterable[ServerSentEvent | str],
        *,
        status: int = 200,
        headers: HeadersInput = None,
    ) -> None:
        super().__init__(status=status, headers=headers, content_type="text/event-stream", content=self._encode(events))
        self.headers.setdefault("Cache-Control", "no-cache")

    @staticmethod
    def _encode(events: Iterable[ServerSentEvent | str] | AsyncIterable[ServerSentEvent | str]) -> BodyChunks:
        def one(ev: ServerSentEvent | str) -> bytes:
            return (ev if isinstance(ev, ServerSentEvent) else ServerSentEvent(str(ev))).encode()

        # The wrappers close a generator source when they are closed (the
        # client went away and the write failed), so its cleanup runs now
        # even if the application still holds a reference to it.
        if isinstance(events, AsyncIterable):
            source = events

            async def agen() -> AsyncIterator[bytes]:
                try:
                    async for ev in source:
                        yield one(ev)
                finally:
                    await _close_iterable(source)

            return agen()
        sync_source = events

        def gen() -> Iterator[bytes]:
            try:
                for ev in sync_source:
                    yield one(ev)
            finally:
                if inspect.isgenerator(sync_source):
                    sync_source.close()

        return gen()


@dataclass(frozen=True, slots=True)
class _FilePlan:
    """What to send for a file request after conditional/range evaluation (headers are set on the response)."""

    status: int
    offset: int = 0
    length: int = 0


class FileResponse(StreamResponse):
    """Send a file with Last-Modified/ETag validation and single-range support."""

    __slots__ = ("chunk_size", "path")

    INLINE_LIMIT = 256 * 1024  # smaller files are sent in a single respond()

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        chunk_size: int = 256 * 1024,
        status: int = 200,
        headers: HeadersInput = None,
        content_type: str | None = None,
    ) -> None:
        super().__init__(status=status, headers=headers, content_type=content_type)
        self.path = Path(path)
        self.chunk_size = chunk_size

    def _plan(self, request: BaseRequest) -> _FilePlan:
        try:
            st = self.path.stat()
        except OSError as exc:
            raise HTTPNotFound() from exc
        if not self.path.is_file():
            raise HTTPNotFound()
        size = st.st_size
        mtime = datetime.fromtimestamp(int(st.st_mtime), UTC)
        etag = f'"{st.st_mtime_ns:x}-{size:x}"'
        if "content-type" not in self.headers:
            ctype, enc = mimetypes.guess_type(self.path.name)
            # A compressed file (foo.json.gz) is served as the archive it is:
            # with Content-Encoding the client would transparently unpack it
            # and save / interpret the content under the .gz name.
            self.headers["Content-Type"] = (
                _ARCHIVE_TYPES.get(enc, "application/octet-stream") if enc else ctype or "application/octet-stream"
            )
        self.headers.setdefault("Last-Modified", format_datetime(mtime, usegmt=True))
        self.headers.setdefault("ETag", etag)
        self.headers.setdefault("Accept-Ranges", "bytes")

        rh = request.headers
        inm = rh.get("if-none-match")
        if inm is not None:
            if inm.strip() == "*" or etag in (t.strip().removeprefix("W/") for t in inm.split(",")):
                return _FilePlan(304)
        elif (ims := rh.get("if-modified-since")) is not None:
            try:
                if mtime <= parsedate_to_datetime(ims):
                    return _FilePlan(304)
            except (TypeError, ValueError):
                pass

        rng = rh.get("range")
        if rng and self.status == 200 and _if_range_ok(rh.get("if-range"), etag, mtime):
            try:
                byte_range = ByteRange.parse(rng, size)
            except RangeNotSatisfiableError:
                self.headers["Content-Range"] = f"bytes */{size}"
                raise HTTPRequestRangeNotSatisfiable(headers=self.wire_headers()) from None
            if byte_range is not None:
                self.headers["Content-Range"] = f"bytes {byte_range.start}-{byte_range.end}/{size}"
                return self._sized(206, byte_range.start, byte_range.length)
        return self._sized(self.status, 0, size)

    def _sized(self, status: int, offset: int, length: int) -> _FilePlan:
        self.headers["Content-Length"] = str(length)
        return _FilePlan(status, offset, length)

    def _read(self, offset: int, length: int) -> bytes:
        with self.path.open("rb") as f:
            f.seek(offset)
            return f.read(length)

    async def send_async(self, request: Request) -> None:
        # File system calls (stat, open, read) run in the default executor:
        # on a slow or network file system they would stall the event loop.
        loop = asyncio.get_running_loop()
        plan = await loop.run_in_executor(None, self._plan, request)
        self.status = plan.status
        prep = request.app._response_prepare
        if prep is not None:  # the hooks see the final metadata (type, ETag, length, range)
            await self._prepare_async(prep, request)
        status, headers = self.status, self.wire_headers()
        ch = request._channel
        self._prepared = self._eof = True
        if status == 304 or request.method == "HEAD":
            ch.respond(status, headers, None)
            return
        if plan.length <= self.INLINE_LIMIT:
            data = await loop.run_in_executor(None, self._read, plan.offset, plan.length)
            ch.respond(status, headers, data)
            return
        await ch.start(status, headers)
        file = _ExecutorFile(loop, self.path)
        try:
            await file.open(plan.offset)
            remaining = plan.length
            while remaining > 0:
                chunk = await file.read(min(self.chunk_size, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                await ch.write(chunk)
        except BaseException:
            file.close_soon()  # cancelled or failed: never wait here
            raise
        await file.aclose()
        await ch.finish(None)

    def send_sync(self, request: SyncRequest) -> None:
        plan = self._plan(request)
        self.status = plan.status
        prep = request.app._response_prepare
        if prep is not None:  # the hooks see the final metadata (type, ETag, length, range)
            self._prepare_sync(prep, request)
        status, headers = self.status, self.wire_headers()
        ch = request._channel
        self._prepared = self._eof = True
        if status == 304 or request.method == "HEAD":
            ch.respond(status, headers, None)
            return
        if plan.length <= self.INLINE_LIMIT:
            ch.respond(status, headers, self._read(plan.offset, plan.length))
            return
        ch.start(status, headers)
        with self.path.open("rb") as f:
            f.seek(plan.offset)
            remaining = plan.length
            while remaining > 0 and (chunk := f.read(min(self.chunk_size, remaining))):
                remaining -= len(chunk)
                ch.write(chunk)
        ch.finish(None)


def _close_quietly(f: BinaryIO) -> None:
    with contextlib.suppress(OSError):
        f.close()


class _ExecutorFile:
    """A file read from the event loop, its I/O running in the default executor.

    Operations run one at a time and are not abandoned when the awaiting task
    is cancelled: the file is closed after the running open or read returned
    (in the executor), so a cancelled open does not leak the file until
    garbage collection and close never races a read.
    """

    __slots__ = ("_file", "_loop", "_path", "_pending")

    def __init__(self, loop: asyncio.AbstractEventLoop, path: Path) -> None:
        self._loop = loop
        self._path = path
        self._file: BinaryIO | None = None
        self._pending: asyncio.Future[Any] | None = None  # the operation running in the executor

    def _open(self, offset: int) -> None:
        # Runs in the executor: the file is recorded even if the awaiting task
        # was cancelled meanwhile, so close_soon() still closes it.
        f = self._file = self._path.open("rb")
        f.seek(offset)

    def _read(self, n: int) -> bytes:
        assert self._file is not None
        return self._file.read(n)

    async def _run(self, fn: Callable[[int], Any], arg: int) -> Any:
        fut = self._pending = self._loop.run_in_executor(None, fn, arg)
        result = await asyncio.shield(fut)  # cancelling us must not detach the running operation
        self._pending = None
        return result

    async def open(self, offset: int) -> None:
        await self._run(self._open, offset)

    async def read(self, n: int) -> bytes:
        chunk: bytes = await self._run(self._read, n)
        return chunk

    async def aclose(self) -> None:
        f, self._file = self._file, None
        if f is not None:
            # Shielded: cancelling the caller while the close waits in the
            # executor queue must not drop it (the file would leak until GC).
            await asyncio.shield(self._loop.run_in_executor(None, _close_quietly, f))

    def close_soon(self) -> None:
        """Close the file once no operation runs; never blocks the loop."""
        pending = self._pending
        if pending is not None and not pending.done():
            pending.add_done_callback(self._close_after)
        else:
            self._close_after(None)

    def _close_after(self, _done: asyncio.Future[Any] | None) -> None:
        f, self._file = self._file, None
        if f is None:
            return
        try:
            self._loop.run_in_executor(None, _close_quietly, f)
        except RuntimeError:  # the loop or its executor is shutting down
            _close_quietly(f)


#: Media types of compressed files (mimetypes' "encodings" of .gz, .bz2, ...).
_ARCHIVE_TYPES = {
    "gzip": "application/gzip",
    "bzip2": "application/x-bzip2",
    "xz": "application/x-xz",
    "br": "application/x-brotli",
    "compress": "application/x-compress",
}


def _if_range_ok(value: str | None, etag: str, mtime: datetime) -> bool:
    if value is None:
        return True
    value = value.strip()
    if value.startswith('"'):
        return value == etag
    try:
        return parsedate_to_datetime(value) >= mtime
    except (TypeError, ValueError):
        return False


class RangeNotSatisfiableError(ValueError):
    """A ``Range`` header that no byte of the file satisfies (answered with 416)."""


@dataclass(frozen=True, slots=True)
class ByteRange:
    """One inclusive byte range of a representation (``Range: bytes=start-end``)."""

    start: int
    end: int  # inclusive

    @property
    def length(self) -> int:
        return self.end - self.start + 1

    @classmethod
    def parse(cls, value: str, size: int) -> ByteRange | None:
        """The single range ``value`` selects from ``size`` bytes.

        ``None`` means "ignore the header and send everything" (other units,
        multiple ranges, malformed specs); raises :class:`RangeNotSatisfiableError`
        when the range lies outside the content.
        """
        unit, _, spec = value.partition("=")
        if unit.strip().lower() != "bytes" or "," in spec:
            return None  # unsupported/multi-range: send the full file
        first, sep, last = spec.strip().partition("-")
        if not sep:
            return None
        try:
            start = int(first) if first else None
            end = int(last) if last else None
        except ValueError:
            return None
        if start is None:  # suffix range: the last `end` bytes
            if end is None:
                return None  # "bytes=-": malformed
            if end <= 0:
                raise RangeNotSatisfiableError(value)
            if size == 0:
                return None  # nothing to slice: send the (empty) full body
            return cls(max(0, size - end), size - 1)
        if start >= size or start < 0:
            raise RangeNotSatisfiableError(value)
        if end is None:
            end = size - 1
        if end < start:
            return None
        return cls(start, min(end, size - 1))
