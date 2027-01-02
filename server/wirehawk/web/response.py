"""Outgoing responses."""

from __future__ import annotations

import asyncio
import contextlib
import copy
import functools
import inspect
import io
import mimetypes
import os
import re
import stat
from collections.abc import AsyncIterable, AsyncIterator, Callable, Iterable, Iterator, Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import format_datetime, parsedate_to_datetime
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, BinaryIO

from wirehawk import _core
from wirehawk._files import AsyncFileReader, SyncFileReader, validate_chunk_size
from wirehawk.exceptions import ConnectionClosedError, InvalidRequestError, WirehawkError
from wirehawk.http import Headers, HeadersInput, reason_phrase
from wirehawk.http.charset import text_codec
from wirehawk.http.cookies import SameSite, SetCookie
from wirehawk.json import JSONCodec, default_codec

from ._fields import check_timeout, valid_field_value
from .cors import cors_policy
from .exceptions import HTTPNotFound, HTTPPreconditionFailed, HTTPRequestRangeNotSatisfiable
from .multipart import _parse_content_type

if TYPE_CHECKING:
    from ._channel import AsyncChannel, HeaderList, SyncChannel
    from ._prepare import ResponsePrepare
    from .request import AsyncRequest, Request, SyncRequest

__all__ = [
    "AsyncStreamResponse",
    "ByteRange",
    "EventSourceResponse",
    "FileResponse",
    "Response",
    "ServerSentEvent",
    "StreamResponse",
    "SyncStreamResponse",
    "RangeNotSatisfiableError",
    "json_response",
]

BodyChunks = Iterable[bytes | str] | AsyncIterable[bytes | str]
CodedBody = tuple[str, bytes]  # a body that was compressed for one request, after its coding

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
    """The base of every response: what does not depend on the handler's form.

    Status, reason, headers, cookies and an optional ``content`` body (an
    iterable, or an async iterable for async handlers). Return one from a sync
    or an async handler and the server sends it. Streaming a body by hand
    takes the subclass of the handler's form: :class:`AsyncStreamResponse`
    (``await``) or :class:`SyncStreamResponse` (blocking). This is the type to
    use in annotations that accept any response (handlers, middlewares, hooks).

    ``content_type`` (in every response class) sets ``Content-Type`` unless
    ``headers`` already has one: an explicit header wins.
    """

    __slots__ = (
        "_ahead",
        "_channel",
        "_content",
        "_cookies",
        "_eof",
        "_prepared",
        "_reason",
        "_write_timeout",
        "headers",
        "status",
    )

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
        if headers is None:  # the usual case: nothing to copy or to look through
            self.headers = Headers._from_list([("Content-Type", str(content_type))] if content_type else [])
        else:
            self.headers = Headers(headers)
            if content_type and "content-type" not in self.headers:
                self.headers.add("Content-Type", content_type)
        #: Cookies to set, by (name, domain, path): setting one again replaces it.
        self._cookies: dict[tuple[str, str, str], SetCookie] | None = None
        self._content = content
        self._channel: Any = None
        self._prepared = False
        self._eof = False
        self._ahead = False  # write() may hand over chunks without a wait
        self._write_timeout: float | None = None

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

    @property
    def cookies(self) -> Mapping[str, SetCookie]:
        """The cookies set on this response so far, by name (read-only).

        Those of :meth:`set_cookie`, :meth:`del_cookie` (``max_age=0``) and
        ``Set-Cookie`` fields in :attr:`headers`. Of several cookies with one
        name (another path or domain) the last one sent counts. One set after
        ``prepare()`` is listed but not sent. Each access takes a new snapshot.
        """
        cookies = {c.name: c for c in map(SetCookie.parse, self.headers.get_all("set-cookie")) if c is not None}
        if self._cookies:
            cookies.update((c.name, c) for c in self._cookies.values())
        return MappingProxyType(cookies)

    @property
    def write_timeout(self) -> float | None:
        """Seconds the client may take none of this response before the server drops it.

        ``None`` (the default): the route's ``write_timeout``, else the
        server's ``ServerTimeouts.write``. It bounds a stall, not the whole
        response: progress starts it again. Set it before the response is
        prepared (:class:`RuntimeError` afterwards).
        """
        return self._write_timeout

    @write_timeout.setter
    def write_timeout(self, seconds: float | None) -> None:
        if self._prepared:
            raise RuntimeError("write_timeout must be set before the response is prepared")
        self._write_timeout = None if seconds is None else check_timeout("write_timeout", seconds)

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
        key = (name, domain or "", path)
        self._cookies.pop(key, None)  # the cookie set last comes last
        self._cookies[key] = cookie

    def del_cookie(
        self,
        name: str,
        *,
        path: str = "/",
        domain: str | None = None,
        secure: bool = False,
        httponly: bool = False,
        samesite: SameSite | None = None,
        partitioned: bool = False,
    ) -> None:
        """Add a ``Set-Cookie`` header that makes the client drop the cookie.

        ``path``, ``domain`` and ``partitioned`` select the cookie, so pass
        the values it was set with. Browsers ignore the header for a
        ``__Secure-`` or ``__Host-`` cookie without ``secure``. Raises
        ``ValueError`` like :meth:`set_cookie`.
        """
        self.set_cookie(
            name,
            "",
            max_age=0,
            expires=datetime(1970, 1, 1, tzinfo=UTC),
            path=path,
            domain=domain,
            secure=secure,
            httponly=httponly,
            samesite=samesite,
            partitioned=partitioned,
        )

    def _wire_headers(self) -> list[tuple[str, str]]:
        items = self.headers.multi_items()
        if self._reason is not None and self._reason != reason_phrase(self.status):
            # Custom HTTP/1 reason phrase; the core drops it for HTTP/2 and HTTP/3.
            items.append((":reason", self._reason))
        if self._cookies:
            items.extend(("Set-Cookie", c.header_value()) for c in self._cookies.values())
        return items

    def _head(self, request: Request, coding: str | None = None) -> list[tuple[str, str]]:
        """The headers to send as the answer to ``request``: with security and CORS policies applied.

        ``coding``: how the body was compressed for this request. They are not stored on the response,
        which other requests may share.
        """
        items = self._wire_headers()
        if coding is not None:
            vary = ", ".join([v for k, v in items if k.lower() == "vary"])
            items = [item for item in items if item[0].lower() != "vary"]
            items.append(("Content-Encoding", coding))
            items.append(("Vary", f"{vary}, Accept-Encoding" if vary else "Accept-Encoding"))
        preset = request._config.security_headers
        if preset is not None:
            items += preset._missing(items, tls=preset.hsts is not None and request.secure)
        cors = cors_policy(request)
        return items if cors is None else cors._apply(request, items)

    # ------------------------------------------------------------ on_response_prepare
    def _hooks_failed(self, request: Request) -> bool:
        """Whether this request's on_response_prepare step failed on this response."""
        return request._channel.prepare_state == (self, _HOOKS_RUNNING)

    @staticmethod
    def _check_released(request: Request) -> None:
        # A worker can outlive its middleware. Check after recording state too:
        # release may have raced a blocking start or a suspended hook.
        ch = request._channel
        if ch.released:
            ch.prepare_state = ch.response = None
            raise ConnectionClosedError("connection closed")

    def _enter_hooks(self, request: Request, again: bool) -> bool:
        """Whether the hooks still have to run for this request (raises if they failed or are running).

        ``again``: they do for each copy that is made of the response. There is a second one if the head of
        the first was refused as invalid, and the handler repaired the response.
        """
        ch = request._channel
        state = ch.prepare_state
        if state is not None and state[0] is self:
            if state[1] == _HOOKS_DONE and not again:
                return False
            if state[1] != _HOOKS_DONE:
                raise RuntimeError("response not sendable: an on_response_prepare hook failed or is still running")
        ch.prepare_state = (self, _HOOKS_RUNNING)  # stays so if a hook raises
        self._check_released(request)
        return True

    async def _arun_hooks(
        self, prep: ResponsePrepare, request: AsyncRequest, sent: StreamResponse | None = None
    ) -> CodedBody | None:
        """Run the hooks on ``sent``, the copy of this response for the request (if it makes one).

        Returns the body if it was compressed for the request."""
        if request._channel.aborted:
            return None
        if not self._enter_hooks(request, sent is not None):
            return prep.compress(request, self)
        coded = await prep.run_async(request, self if sent is None else sent)
        request._channel.prepare_state = (self, _HOOKS_DONE)
        self._check_released(request)
        return coded

    def _run_hooks(
        self, prep: ResponsePrepare, request: SyncRequest, sent: StreamResponse | None = None
    ) -> CodedBody | None:
        """As :meth:`_arun_hooks`."""
        if request._channel.aborted:
            return None
        if not self._enter_hooks(request, sent is not None):
            return prep.compress(request, self)
        coded = prep.run_sync(request, self if sent is None else sent)
        request._channel.prepare_state = (self, _HOOKS_DONE)
        self._check_released(request)
        return coded

    # ------------------------------------------------------------ starting the response
    async def _start_async(self, request: AsyncRequest, *, send: bool = False) -> bool:
        """Run the prepare step, then send the status line and headers (async request).

        ``send``: the server sends a returned response, which another one may
        have started meanwhile (while the hooks ran): ``False`` if so (see
        :meth:`_abort_started`). An explicit ``prepare()`` raises on refusal.
        """
        prep = request._prepare
        if prep is not None:
            await self._arun_hooks(prep, request)
        if send and self._abort_started(request):
            return False
        ch = self._channel = request._channel
        self._prepared = True
        # write(): one chunk too many for the length is the error of that call, not of a later one.
        self._ahead = "content-length" not in self.headers
        try:
            head = self._head(request)
            self._claiming(ch)
            accepted = await ch.start(self.status, head, self._write_timeout)
        except WirehawkError:  # some are a ValueError as well
            raise
        except (TypeError, ValueError):  # an invalid head: nothing was sent
            self._prepared = False
            if ch.responding is self:
                ch.claiming = False
            raise
        if not accepted:
            if not send:
                raise InvalidRequestError("response already started")
            self._lost(request)
            return False
        ch.response = self
        if not send:
            self._check_released(request)
        return True

    def _start_sync(self, request: SyncRequest, *, send: bool = False) -> bool:
        """Blocking :meth:`_start_async`."""
        prep = request._prepare
        if prep is not None:
            self._run_hooks(prep, request)
        if send and self._abort_started(request):
            return False
        ch = self._channel = request._channel
        self._prepared = True
        # write(): one chunk too many for the length is the error of that call, not of a later one.
        self._ahead = "content-length" not in self.headers
        try:
            head = self._head(request)
            self._claiming(ch)
            accepted = ch.start(self.status, head, self._write_timeout)
        except WirehawkError:  # some are a ValueError as well
            raise
        except (TypeError, ValueError):  # an invalid head: nothing was sent
            self._prepared = False
            if ch.responding is self:
                ch.claiming = False
            raise
        if not accepted:
            if not send:
                raise InvalidRequestError("response already started")
            self._lost(request)
            return False
        ch.response = self
        if not send:
            self._check_released(request)
        return True

    def _abort_started(self, request: Request) -> bool:
        """Whether another response already started on this exchange; it is then given up (:meth:`_lost`).

        Its head (and maybe part of its body) is out, so this one cannot be
        sent any more, and silently dropping it would leave the client waiting
        for the rest of the other one (e.g. a middleware returning a 504 after
        the handler prepared a stream). Like :meth:`Request.abort`: the
        connection (HTTP/1.x) or stream (HTTP/2, HTTP/3) is reset and the
        access log shows ``aborted``. If the other response was complete
        already, nothing is aborted and the access log shows that one.
        ``request.respond()`` can tell its caller, so there the other one goes on.

        The send paths check this at the start and again right before the
        head goes out, with no ``await`` in between: a stream may start while
        hooks, a file plan or a file read are awaited.
        """
        if self._prepared or not request._channel.started:
            return False
        self._lost(request)
        return True

    def _claiming(self, channel: AsyncChannel | SyncChannel) -> None:
        """Right before the head goes out and something is awaited: a ``respond()`` that fails from here on aborts."""
        if channel.responding is self:
            channel.claiming = True

    def _lost(self, request: Request) -> None:
        """Another response has the exchange: see :meth:`_abort_started`."""
        channel = request._channel
        if channel.responding is self:
            channel.responding = None  # respond() raises
        elif not channel.finished and not channel.aborted:
            request.abort()

    def _hand_over(self, request: Request, status: int, headers: list[tuple[str, str]], body: Any) -> None:
        """The complete response to the engine. A worker may have been faster since the last look."""
        if not request._channel.respond(status, headers, body, self._write_timeout):
            self._lost(request)

    # ------------------------------------------------------------ closing a body
    async def _aclose_content(self) -> None:
        """Close a generator body that may have been left part-way (other iterables are the caller's)."""
        await _close_iterable(self._content)

    def _close_content(self) -> None:
        if inspect.isgenerator(self._content):
            self._content.close()

    # ------------------------------------------------------------ dispatcher hooks
    async def _send_async(self, request: AsyncRequest) -> None:
        """Send (or finish) the response a handler returned, on the event loop."""
        if self._eof:
            return
        content = self._content
        try:
            if self._abort_started(request):
                return  # (the body is closed below, never sent)
            if not self._prepared and not await self._start_async(request, send=True):
                return
            ch = self._channel
            if not ch.is_async:
                # Prepared by a sync handler behind async middlewares: finish it
                # on the loop through the async channel of the same exchange.
                ch = ch._parent
                if ch is None:
                    raise TypeError(f"{type(self).__name__} prepared with a SyncRequest cannot be sent asynchronously")
            # The channel takes a few chunks ahead: each wait costs a trip to the connection's thread.
            if isinstance(content, AsyncIterable):
                async for chunk in content:
                    if chunk:
                        data = chunk.encode() if isinstance(chunk, str) else chunk
                        if not ch.write_ahead(data):
                            await ch.write(data)
            elif content is not None:
                for chunk in content:
                    if chunk:
                        data = chunk.encode() if isinstance(chunk, str) else chunk
                        if not ch.write_ahead(data):
                            await ch.write(data)
        finally:
            # A failed write (the client went away) or start stops the
            # iteration: close a generator now so its cleanup runs, not
            # whenever it is collected.
            await self._aclose_content()
        self._eof = True
        await ch.finish(None)

    def _send_sync(self, request: SyncRequest) -> None:
        """Send (or finish) the response a handler returned, from a worker thread."""
        if self._eof:
            return
        content = self._content
        if isinstance(content, AsyncIterable):
            raise TypeError("async iterable content needs an async handler")
        try:
            if self._abort_started(request):
                return  # (the body is closed below, never sent)
            if not self._prepared and not self._start_sync(request, send=True):
                return
            ch = self._channel
            if ch.is_async:
                raise TypeError(f"{type(self).__name__} prepared with an AsyncRequest cannot be sent synchronously")
            for chunk in content or ():
                if chunk:
                    data = chunk.encode() if isinstance(chunk, str) else chunk
                    if not ch.write_ahead(data):
                        ch.write(data)
        finally:
            self._close_content()  # run its cleanup now (see _send_async)
        self._eof = True
        ch.finish(None)

    def __repr__(self) -> str:
        return f"<{type(self).__name__} {self.status} {self.reason}>"


class AsyncStreamResponse(StreamResponse):
    """A response whose body is sent in pieces, by an ``async def`` handler.

    Either pass ``content`` (an iterable or async iterable of chunks) or
    drive it manually::

        resp = AsyncStreamResponse()
        await resp.prepare(request)
        await resp.write(b"...")
        await resp.write_eof()

    Sync handlers use :class:`SyncStreamResponse`, which has the same methods,
    blocking. Any response can be returned from either kind of handler.
    """

    __slots__ = ()

    async def prepare(self, request: AsyncRequest) -> None:
        """Send the status line and headers (after the ``on_response_prepare`` hooks ran)."""
        if not request._channel.is_async:
            raise TypeError(
                f"{type(self).__name__}.prepare() needs an AsyncRequest; use SyncStreamResponse in sync handlers"
            )
        self._check_released(request)
        if not self._prepared:
            await self._start_async(request)

    async def write(self, data: bytes | str) -> None:
        """Send a chunk, at once and after those before it.

        It waits while the client is slow to read. Like chunks of ``content=``,
        a few small ones in quick succession are taken without a wait: if one
        of those fails because the client is gone, a later ``write()`` or
        ``write_eof()`` raises the :class:`ConnectionClosedError`. With a
        ``Content-Length`` every chunk is waited for.
        """
        if not self._prepared:
            raise RuntimeError("call prepare() before write()")
        if self._eof:
            raise RuntimeError("response already finished")
        if data:
            chunk = data.encode() if isinstance(data, str) else data
            if not (self._ahead and self._channel.write_ahead(chunk)):
                await self._channel.write(chunk)

    async def write_eof(self, trailers: HeadersInput = None) -> None:
        if self._eof:
            return
        if not self._prepared:
            raise RuntimeError("call prepare() before write_eof()")
        fields = Headers(trailers).multi_items() if trailers else None
        self._eof = True
        try:
            await self._channel.finish(fields)
        except WirehawkError:  # some are a ValueError as well: the response is over
            raise
        except (TypeError, ValueError):  # invalid trailers: nothing was sent
            self._eof = False
            raise


class SyncStreamResponse(StreamResponse):
    """A response whose body is sent in pieces, by a plain ``def`` handler: the blocking :class:`AsyncStreamResponse`.

    Same arguments, methods and errors, in both execution modes::

        resp = SyncStreamResponse()
        resp.prepare(request)
        resp.write(b"...")  # waits while the client is slow
        resp.write_eof()
    """

    __slots__ = ()

    def prepare(self, request: SyncRequest) -> None:
        """Send the status line and headers (after the ``on_response_prepare`` hooks ran)."""
        if request._channel.is_async:
            raise TypeError(
                f"{type(self).__name__}.prepare() needs a SyncRequest; use AsyncStreamResponse in async handlers"
            )
        self._check_released(request)
        if not self._prepared:
            self._start_sync(request)

    def write(self, data: bytes | str) -> None:
        """Send a chunk (see :meth:`AsyncStreamResponse.write`); blocks while the client is slow to read."""
        if not self._prepared:
            raise RuntimeError("call prepare() before write()")
        if self._eof:
            raise RuntimeError("response already finished")
        if data:
            chunk = data.encode() if isinstance(data, str) else data
            if not (self._ahead and self._channel.write_ahead(chunk)):
                self._channel.write(chunk)

    def write_eof(self, trailers: HeadersInput = None) -> None:
        if self._eof:
            return
        if not self._prepared:
            raise RuntimeError("call prepare() before write_eof()")
        fields = Headers(trailers).multi_items() if trailers else None
        self._eof = True
        try:
            self._channel.finish(fields)
        except WirehawkError:
            raise
        except (TypeError, ValueError):
            self._eof = False
            raise


class Response(StreamResponse):
    """A response with a complete body."""

    __slots__ = ("_compressed", "_from_http_exception", "body")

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
        if text is not None:
            charset = charset or "utf-8"
            body = text.encode(charset)
            content_type = content_type or "text/plain"
        if content_type and charset and "charset=" not in content_type:
            content_type = f"{content_type}; charset={charset}"
        super().__init__(status=status, reason=reason, headers=headers, content_type=content_type)
        self._from_http_exception = False
        #: The body that was compressed, and the results by coding and level (see ``ResponseCompressor``).
        self._compressed: tuple[bytes, dict[tuple[str, int], bytes]] | None = None
        self.body: bytes | bytearray | memoryview = body if body is not None else b""

    @property
    def text(self) -> str:
        """The body as text, by the charset of ``Content-Type``; UTF-8 without a usable one."""
        content_type = self.headers.get("content-type")
        label = _parse_content_type(content_type)[1].get("charset") if content_type else None
        return bytes(self.body).decode(text_codec(label) or "utf-8", errors="replace")

    def _respond(self, request: Request, coded: CodedBody | None = None) -> None:
        if self._abort_started(request):  # again: a stream may have started while the hooks ran
            return
        self._prepared = self._eof = True
        coding, body = (None, self.body) if coded is None else coded
        if not request._channel.respond(self.status, self._head(request, coding), body, self._write_timeout):
            self._lost(request)  # a worker was faster since the last look
        elif coded is not None:
            request._channel.sent = coded

    def _as_sent(self, coded: CodedBody) -> Response:
        """The response as a client got it, for the access log."""
        sent = copy.copy(self)
        sent.headers = self.headers.copy()
        coding, sent.body = coded
        vary = ", ".join(sent.headers.get_all("vary"))
        sent.headers["Content-Encoding"] = coding
        sent.headers["Vary"] = f"{vary}, Accept-Encoding" if vary else "Accept-Encoding"
        return sent

    async def _send_async(self, request: AsyncRequest) -> None:
        if self._abort_started(request):
            return
        prep = request._prepare
        self._respond(request, None if prep is None else await self._arun_hooks(prep, request))

    def _send_sync(self, request: SyncRequest) -> None:
        if self._abort_started(request):
            return
        prep = request._prepare
        self._respond(request, None if prep is None else self._run_hooks(prep, request))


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
        # Only CRLF, LF and CR end a line of an event stream; str.splitlines() knows more, such as U+2028.
        data = self.data
        if "\r" in data:
            data = data.replace("\r\n", "\n").replace("\r", "\n")
        lines.extend(f"data: {line}" for line in data.split("\n"))
        return ("\n".join(lines) + "\n\n").encode()


class EventSourceResponse(StreamResponse):
    """Server-Sent Events (``text/event-stream``) from an iterable of events or strings."""

    __slots__ = ("_events",)

    def __init__(
        self,
        events: Iterable[ServerSentEvent | str] | AsyncIterable[ServerSentEvent | str],
        *,
        status: int = 200,
        headers: HeadersInput = None,
    ) -> None:
        super().__init__(status=status, headers=headers, content_type="text/event-stream", content=self._encode(events))
        self.headers.setdefault("Cache-Control", "no-cache")
        self._events = events

    # Closing the encoding wrapper closes the source only once the wrapper
    # started: close the source itself too (e.g. the start failed first).
    async def _aclose_content(self) -> None:
        await _close_iterable(self._content)
        await _close_iterable(self._events)

    def _close_content(self) -> None:
        super()._close_content()
        if inspect.isgenerator(self._events):
            self._events.close()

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


_FileStat = os.stat_result | _core.FoundFile


@dataclass(slots=True)  # not frozen: that makes each field of each response several times as expensive
class _FilePlan:
    """What to send for a file request after conditional/range evaluation (headers are set on the response)."""

    status: int
    offset: int = 0
    length: int = 0  # of the body
    #: The body if several ranges are sent: what goes before each part, its offset and its length; and ...
    parts: tuple[tuple[bytes, int, int], ...] = ()
    end: bytes = b""  #: ... what goes after the last one.


class FileResponse(StreamResponse):
    """Send a file, or the ranges of it that a client asks for, with Last-Modified/ETag validation."""

    __slots__ = ("_below", "_coded", "_known", "_own", "chunk_size", "path")

    INLINE_LIMIT = 256 * 1024  # smaller files are sent in a single respond()
    MAX_RANGES = 32  # a request for more gets the whole file: each one takes a read of its own

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        chunk_size: int | None = None,
        status: int = 200,
        headers: HeadersInput = None,
        content_type: str | None = None,
    ) -> None:
        super().__init__(status=status, headers=headers, content_type=content_type)
        self.path = Path(path)
        if chunk_size is not None:
            validate_chunk_size(chunk_size)
        self.chunk_size = chunk_size
        #: For the next send: which ``path``, and what StaticFiles found there (see ``_read_ahead()``).
        self._known: tuple[Path, _core.FoundFile] | None = None
        #: Which ``path`` StaticFiles found, and the directory that it must not leave, nor follow a symlink in.
        self._below: tuple[Path, Path] | None = None
        #: The ``ETag`` and ``Last-Modified`` of the file at the last look at it. Any others are the handler's.
        self._own: tuple[str, str] | None = None
        #: Which ``path`` is a file that StaticFiles found next to the one asked for: its coding and the original name.
        self._coded: tuple[Path, str, str] | None = None

    def _copy(self) -> FileResponse:
        """What one request is answered with: requests may share this response, also at the same time.

        The plan, the headers of the file and the hooks only change the copy. It takes over what
        StaticFiles found, which counts for one send.
        """
        cls = type(self)
        if cls is FileResponse:
            sent = cls.__new__(cls)
            sent.status = self.status
            sent._reason = self._reason
            sent._content = sent._channel = None
            sent._ahead = False
            sent._write_timeout = self._write_timeout
            sent.path = self.path
            sent.chunk_size = self.chunk_size
            sent._below = self._below
            sent._coded = self._coded
            sent._own = None
        else:  # with what a subclass added
            sent = copy.copy(self)
        sent._prepared = sent._eof = False
        sent.headers = self.headers.copy()
        sent._cookies = None if self._cookies is None else dict(self._cookies)
        sent._known, self._known = self._known, None
        return sent

    @classmethod
    def _read_ahead(cls, request: Request, chunk_size: int | None) -> int:
        """How large a file may be that :class:`StaticFiles` reads right away; it opens a larger one (-1: neither).

        If that is all it takes to answer the request, the response is sent without file system calls
        on the way, with the file as it was then. Middlewares may still change the response before that, so
        nothing else is decided in advance.
        """
        rh = request.headers
        if (
            request.method != "GET"
            or rh.get("if-none-match") is not None  # most likely a 304
            or rh.get("if-modified-since") is not None
        ):
            return -1
        return min(cls.INLINE_LIMIT, chunk_size or request._config.file_chunk_size)

    def _names(self) -> tuple[bytes, bytes] | None:
        """The directory and the path below it, for a file that only the native code may look up again."""
        if (below := self._below) is None or below[0] is not self.path:  # (another path was set since)
            return None
        root = os.fsencode(below[1])
        return root, os.fsencode(below[0])[len(root) :]  # a slash at the beginning does no harm

    def _stat(self) -> _FileStat:
        if (names := self._names()) is not None:
            if (found := _core.find_file(*names, None, -1)) is None:
                raise HTTPNotFound()
            found.close()  # only its metadata counts
            return found
        try:
            st = os.stat(self.path)
        except OSError as exc:
            raise HTTPNotFound() from exc
        if not stat.S_ISREG(st.st_mode):
            raise HTTPNotFound()
        return st

    def _open(self, known: tuple[Path, _core.FoundFile] | None = None) -> int:
        """A descriptor of the file. Its metadata and content come from there: the path may lead to another one soon.

        ``known``: what StaticFiles found, without opening it."""
        if (below := self._below) is not None and below[0] is self.path:
            if known is not None and known[0] is self.path:
                fd = known[1].open()  # still in the directory where it was found
            else:
                names = self._names()
                assert names is not None
                fd = _core.open_file(*names)
            if fd is None:
                raise HTTPNotFound()
            return fd
        try:
            return os.open(self.path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)  # a pipe would block
        except OSError:
            self._stat()  # there is no such file
            return os.open(self.path, os.O_RDONLY | os.O_CLOEXEC)  # raises why, or waits for the end of a lease

    def _set_validators(self, st: _FileStat) -> tuple[str, str]:
        """Set the ``ETag`` and ``Last-Modified`` of the file, unless the handler set its own; returns what is sent."""
        mtime = st.st_mtime_ns
        etag, modified = f'"{mtime:x}-{st.st_size:x}"', _http_date(mtime // 10**9)
        if (coded := self._coded) is not None and coded[0] is self.path:
            etag = f'{etag[:-1]}-{coded[1]}"'  # the original may have the same time and size
        headers, own = self.headers, self._own
        self._own = etag, modified
        if own is not None:  # the file was replaced since the first look
            for name, value in (("ETag", own[0]), ("Last-Modified", own[1])):
                if headers.get(name) == value:
                    del headers[name]
        return headers.setdefault("ETag", etag), headers.setdefault("Last-Modified", modified)

    def _precondition(self, request: Request, etag: str, modified: str) -> int | None:
        """304 or 412 if that is the answer to a conditional request (RFC 9110, 13.2.2)."""
        if not 200 <= self.status < 300 or request.method not in ("GET", "HEAD"):
            return None  # an error page; or the handler did its work already
        rh = request.headers
        if (value := rh.get("if-match")) is not None:
            if not _matches(value, etag, weak=False):
                return 412
        elif (value := rh.get("if-unmodified-since")) is not None and _newer(modified, value):
            return 412
        if (value := rh.get("if-none-match")) is not None:
            return 304 if _matches(value, etag, weak=True) else None
        if (value := rh.get("if-modified-since")) is not None and _newer(modified, value) is False:
            return 304
        return None

    def _error_headers(self) -> HeaderList:
        """The headers for an error instead of the file: without what describes the file, or how long to keep it."""
        return [
            (k, "no-store" if k.lower() == "cache-control" else v)
            for k, v in self._wire_headers()
            if k.lower() not in _FILE_HEADERS
        ]

    def _describe(self) -> None:
        """Set the headers of the file that don't depend on its state."""
        headers, name = self.headers, self.path.name
        if (coded := self._coded) is not None and coded[0] is self.path:
            _, headers["Content-Encoding"], name = coded
        if "content-type" not in headers:
            ctype, enc = _guess_type(name)
            # A compressed file (foo.json.gz) is served as the archive it is:
            # with Content-Encoding the client would transparently unpack it
            # and save / interpret the content under the .gz name.
            headers["Content-Type"] = (
                _ARCHIVE_TYPES.get(enc, "application/octet-stream") if enc else ctype or "application/octet-stream"
            )
        headers.setdefault("Accept-Ranges", "bytes")

    def _unchanged(self, request: Request, st: _FileStat) -> _FilePlan | None:
        """The plan if ``st`` of a regular file is all it takes, for a 304."""
        if self._precondition(request, *self._set_validators(st)) != 304:
            return None
        self._describe()
        return _FilePlan(304)

    def _plan(self, request: Request, st: _FileStat) -> _FilePlan:
        if not stat.S_ISREG(st.st_mode):
            raise HTTPNotFound()
        size, headers = st.st_size, self.headers
        self._describe()
        etag, modified = self._set_validators(st)
        condition = self._precondition(request, etag, modified)
        if condition == 304:
            return _FilePlan(304)
        if condition is not None:
            raise HTTPPreconditionFailed(headers=self._error_headers())
        rh = request.headers
        if (
            request.method == "GET"
            and self.status == 200
            and (rng := rh.get("range"))
            and _if_range_ok(rh.get("if-range"), etag, modified)
        ):
            several: tuple[ByteRange, ...] | None = None
            try:
                if "," in rng:
                    several = ByteRange.parse_set(rng, size, self.MAX_RANGES)
                    byte_range = several[0] if several is not None else None
                else:
                    byte_range = ByteRange.parse(rng, size)
            except RangeNotSatisfiableError:
                error = [*self._error_headers(), ("Content-Range", f"bytes */{size}")]
                raise HTTPRequestRangeNotSatisfiable(headers=error) from None
            if several is not None and len(several) > 1:
                if (plan := self._multipart(several, size)) is not None:
                    return plan
            elif byte_range is not None:
                headers["Content-Range"] = f"bytes {byte_range.start}-{byte_range.end}/{size}"
                return self._sized(206, byte_range.start, byte_range.length)
        return self._sized(self.status, 0, size)

    def _multipart(self, ranges: tuple[ByteRange, ...], size: int) -> _FilePlan | None:
        """The plan for several ranges (RFC 9110, 14.6); ``None`` if the file can't be sent like that."""
        headers = self.headers
        content_type = headers["Content-Type"]
        # A Content-Encoding stays on the response, as for one range: the parts are of the coded file.
        if not valid_field_value(content_type, ascii_only=True):
            return None
        boundary = os.urandom(16).hex()
        parts: list[tuple[bytes, int, int]] = []
        end = f"\r\n--{boundary}--\r\n".encode("ascii")
        length = len(end)
        before = ""
        for part in ranges:
            head = (
                f"{before}--{boundary}\r\nContent-Type: {content_type}\r\n"
                f"Content-Range: bytes {part.start}-{part.end}/{size}\r\n\r\n"
            ).encode("ascii")
            parts.append((head, part.start, part.length))
            length += len(head) + part.length
            before = "\r\n"
        headers["Content-Type"] = f"multipart/byteranges; boundary={boundary}"
        headers["Content-Length"] = str(length)
        return _FilePlan(206, ranges[0].start, length, tuple(parts), end)

    def _sized(self, status: int, offset: int, length: int) -> _FilePlan:
        self.headers["Content-Length"] = str(length)
        return _FilePlan(status, offset, length)

    @staticmethod
    def _read(fd: int, offset: int, length: int) -> bytes:
        data = os.pread(fd, length, offset)
        while len(data) < length and (more := os.pread(fd, length - len(data), offset + len(data))):
            data += more
        return data

    @staticmethod
    def _gather(plan: _FilePlan, read: Callable[[int, int], bytes]) -> bytes:
        """The small body with several ranges; ``read`` takes an offset and a length."""
        body = b""
        for head, offset, length in plan.parts:
            data = read(offset, length)
            body += head + data
            if len(data) < length:
                return body  # truncated meanwhile: no other part may take its place
        return body + plan.end

    def _claim(self, request: Request, sent: FileResponse) -> bool:
        """Right before the head goes out: ``False`` if another response started meanwhile (the plan,
        the hooks or the read were awaited) and the exchange was aborted for it."""
        if self._abort_started(request):
            return False
        self._prepared = self._eof = sent._prepared = sent._eof = True
        self._claiming(request._channel)
        return True

    def _chunk_size(self, request: Request) -> int:
        return self.chunk_size or request._config.file_chunk_size

    def _at_hand(
        self, request: Request
    ) -> tuple[_FilePlan, bytes | _core.Content | None, _core.FoundFile | None] | None:
        """The plan and its body, or the open file, from what StaticFiles found; ``None`` if that isn't all it takes.

        Never a part of it: the file may be another one by the time it is opened, so whoever opens it plans
        anew. It counts once: a response that is sent again looks at the file again.
        """
        known, self._known = self._known, None
        if known is None:
            return None
        if known[0] is not self.path:  # (another path was set since)
            known[1].close()
            return None
        st = known[1]
        content = st.content
        if content is not None:
            plan = self._plan(request, st)
            if plan.parts:
                part = content.part
                return plan, self._gather(plan, lambda offset, length: bytes(part(offset, length))), None
            if plan.status == 206:
                content = content.part(plan.offset, plan.length)
            return plan, None if plan.status == 304 else content, None
        # What is open is closed here if it isn't handed on: a traceback that somebody keeps would hold it.
        keep = False
        try:
            if request.method == "HEAD":
                return self._plan(request, st), None, None
            if not st.is_open:  # a conditional request, or an async handler asked for the file
                unchanged = self._unchanged(request, st)
                keep = unchanged is None  # for the caller, who opens the file
                return None if unchanged is None else (unchanged, None, None)
            plan = self._plan(request, st)
            keep = True
            return plan, None, st
        finally:
            if not keep:
                st.close()

    @staticmethod
    def _range(
        plan: _FilePlan, file: _core.FoundFile | _ExecutorFile | BinaryIO | None, chunk_size: int
    ) -> _core.FileRange:
        """The body for the connection. It takes the file over that StaticFiles found, and duplicates another one."""
        assert file is not None
        if isinstance(file, _core.FoundFile):
            body = file.range(plan.offset, plan.length, chunk_size)
        else:
            body = _core.FileRange(file.fileno(), plan.offset, plan.length, chunk_size)
        if plan.parts:
            body.split(plan.parts, plan.end)
        return body

    @staticmethod
    def _reader(fd: int, offset: int) -> BinaryIO:
        """Takes the open file ``fd`` over, to read it here."""
        try:
            os.lseek(fd, offset, os.SEEK_SET)
            raw = io.FileIO(fd)
        except BaseException:
            os.close(fd)
            raise
        return io.BufferedReader(raw)  # closes it on an error

    @classmethod
    def _open_found(cls, found: _core.FoundFile, offset: int) -> BinaryIO:
        """The open file that StaticFiles found, to read it here."""
        fd = found.detach()
        assert fd is not None
        return cls._reader(fd, offset)

    def _prepare_file(
        self, request: Request, known: tuple[Path, _core.FoundFile] | None = None
    ) -> tuple[_FilePlan, bytes | None, BinaryIO | None]:
        """The plan with its small body read, or with the file opened at its offset (one trip to a worker thread).

        ``known``: what StaticFiles found, if a conditional request needs the file after all."""
        if request.method == "HEAD":
            return self._plan(request, self._stat()), None, None
        rh = request.headers
        if (
            known is None
            and (rh.get("if-none-match") is not None or rh.get("if-modified-since") is not None)
            and (unchanged := self._unchanged(request, self._stat())) is not None  # without opening the file
        ):
            return unchanged, None, None
        fd = self._open(known)
        try:
            plan = self._plan(request, os.fstat(fd))
            large = plan.length > min(self.INLINE_LIMIT, self._chunk_size(request))
            if large or plan.status == 304:
                data = None
            elif plan.parts:
                data = self._gather(plan, functools.partial(self._read, fd))
            else:
                data = self._read(fd, plan.offset, plan.length)
        except BaseException:
            os.close(fd)
            raise
        if large:
            return plan, None, self._reader(fd, plan.offset)
        os.close(fd)
        return plan, data, None

    @staticmethod
    def _sent_by_connection(ch: AsyncChannel | SyncChannel, status: int, headers: HeaderList, length: int) -> bool:
        """Whether the connection can send the file itself.

        Not when an on_response_prepare hook changed the framing: the
        ordinary stream then applies its rules for such a response.
        """
        if not ch.can_send_file or status in {204, 304}:
            return False
        framing = [(k.lower(), v) for k, v in headers if k.lower() in {"content-length", "transfer-encoding"}]
        return framing == [("content-length", str(length))]

    @staticmethod
    async def _copy_async(ch: AsyncChannel, file: _ExecutorFile, length: int, chunk_size: int) -> bool:
        """Send the next ``length`` bytes of the file; ``False`` if it has less."""
        while length > 0:
            chunk = await file.read(min(chunk_size, length))
            if not chunk:
                return False
            length -= len(chunk)
            await ch.write(chunk)
            del chunk
        return True

    @staticmethod
    def _copy_sync(ch: SyncChannel, reader: SyncFileReader, length: int, chunk_size: int) -> bool:
        """As :meth:`_copy_async`."""
        while length > 0:
            chunk = reader.read(min(chunk_size, length))
            if not chunk:
                return False
            length -= len(chunk)
            ch.write(chunk)
            del chunk
        return True

    async def _send_async(self, request: AsyncRequest) -> None:
        if self._abort_started(request):
            return
        sent = self._copy()
        data: bytes | _core.Content | None
        file: _ExecutorFile | None = None
        found: _core.FoundFile | None = None
        first = sent._known
        if (known := sent._at_hand(request)) is not None:
            plan, data, found = known
        else:
            # File system calls (stat, open, read) run in the default executor:
            # on a slow or network file system they would stall the event loop.
            loop = asyncio.get_running_loop()

            def prepare() -> tuple[_FilePlan, bytes | None, _ExecutorFile | None]:
                plan, data, opened = sent._prepare_file(request, first)
                return plan, data, _ExecutorFile(loop, opened) if opened is not None else None

            try:
                preparing = loop.run_in_executor(None, prepare)
            except BaseException:
                _close_known(first)
                raise
            try:
                plan, data, file = await asyncio.shield(preparing)
            except asyncio.CancelledError:
                preparing.add_done_callback(functools.partial(_discard_prepared, first))
                raise
            except BaseException:
                _close_known(first)
                raise
            finally:
                del preparing  # it holds the error, whose traceback holds this frame
        try:
            sent.status = plan.status
            prep = request._prepare
            if prep is not None:  # the hooks see the final metadata (type, ETag, length, range)
                await self._arun_hooks(prep, request, sent)
            status, headers = sent.status, sent._head(request)
            ch = request._channel
            if not self._claim(request, sent):
                return
            if (file is None and found is None) or status == 304:
                if plan.status == 206 and data is not None and len(data) < plan.length:
                    request.abort()  # truncated meanwhile: it is not what Content-Range says
                    return
                if not ch.respond(status, headers, None if status == 304 else data, sent._write_timeout):
                    self._lost(request)  # a worker was faster since the last look
                else:
                    ch.sent = sent
                return
            chunk_size = sent._chunk_size(request)
            if self._sent_by_connection(ch, status, headers, plan.length):
                body = self._range(plan, found or file, chunk_size)
                if file is not None:
                    file.close_now()  # the connection has its own descriptor
                if not await ch.respond_file(status, headers, body, sent._write_timeout):
                    self._lost(request)
                else:
                    ch.sent = sent
                return
            if found is not None:
                file = _ExecutorFile(asyncio.get_running_loop(), self._open_found(found, plan.offset))
            assert file is not None
            if not await ch.start(status, headers, sent._write_timeout):
                self._lost(request)
                return
            ch.sent = sent
            for head, offset, length in plan.parts:
                if not ch.write_ahead(head):
                    await ch.write(head)
                file.seek(offset)
                if not await self._copy_async(ch, file, length, chunk_size):
                    break  # truncated meanwhile: no other part may take its place
            else:
                if plan.parts:
                    if not ch.write_ahead(plan.end):
                        await ch.write(plan.end)
                else:
                    await self._copy_async(ch, file, plan.length, chunk_size)
            await file.close()
            await ch.finish(None)
        finally:
            if found is not None and found.is_open:
                _close_soon(asyncio.get_running_loop(), found)
            if file is not None:
                file.close_soon()  # never waits; does nothing once closed

    def _send_sync(self, request: SyncRequest) -> None:
        if self._abort_started(request):
            return
        sent = self._copy()
        data: bytes | _core.Content | None
        file: BinaryIO | None = None
        found: _core.FoundFile | None = None
        first = sent._known
        if (known := sent._at_hand(request)) is not None:
            plan, data, found = known
        else:
            plan, data, file = sent._prepare_file(request, first)
        try:
            sent.status = plan.status
            prep = request._prepare
            if prep is not None:  # the hooks see the final metadata (type, ETag, length, range)
                self._run_hooks(prep, request, sent)
            status, headers = sent.status, sent._head(request)
            ch = request._channel
            if not self._claim(request, sent):
                return
            if (file is None and found is None) or status == 304:
                if plan.status == 206 and data is not None and len(data) < plan.length:
                    request.abort()  # truncated meanwhile: it is not what Content-Range says
                    return
                if not ch.respond(status, headers, None if status == 304 else data, sent._write_timeout):
                    self._lost(request)  # a worker was faster since the last look
                else:
                    ch.sent = sent
                return
            chunk_size = sent._chunk_size(request)
            if self._sent_by_connection(ch, status, headers, plan.length):
                body = self._range(plan, found or file, chunk_size)
                if file is not None:
                    file.close()  # the connection has its own descriptor
                if not ch.respond_file(status, headers, body, sent._write_timeout):
                    self._lost(request)
                else:
                    ch.sent = sent
                return
            if found is not None:
                file = self._open_found(found, plan.offset)
            assert file is not None
            if not ch.start(status, headers, sent._write_timeout):
                self._lost(request)
                return
            ch.sent = sent
            reader = SyncFileReader(file)
            for head, offset, length in plan.parts:
                if not ch.write_ahead(head):
                    ch.write(head)
                file.seek(offset)
                if not self._copy_sync(ch, reader, length, chunk_size):
                    break  # truncated meanwhile: no other part may take its place
            else:
                if plan.parts:
                    if not ch.write_ahead(plan.end):
                        ch.write(plan.end)
                else:
                    self._copy_sync(ch, reader, plan.length, chunk_size)
            ch.finish(None)
        finally:
            if found is not None:
                found.close()
            if file is not None:
                file.close()


def _close_known(known: tuple[Path, _core.FoundFile] | None) -> None:
    """The file was not prepared, and the executor may not even have begun with it. A traceback that somebody
    keeps would hold what StaticFiles found. Does nothing if that was used."""
    if known is not None:
        known[1].close()


def _discard_prepared(
    known: tuple[Path, _core.FoundFile] | None,
    preparing: asyncio.Future[tuple[_FilePlan, bytes | None, _ExecutorFile | None]],
) -> None:
    """The response was cancelled while its file was opened: close it, or what was ``known`` if that failed."""
    if preparing.cancelled() or preparing.exception() is not None:
        _close_known(known)
    elif preparing.exception() is None and (file := preparing.result()[2]) is not None:
        file.close_soon()


class _Types:
    """The tables of :mod:`mimetypes`."""

    #: Whether they are complete. ``mimetypes.inited`` is true from the moment that starts to load them.
    loaded = False


def _guess_type(name: str) -> tuple[str | None, str | None]:
    """``mimetypes.guess_type()`` for a file name. That one parses it as a URL first, which takes most of its time."""
    if _Types.loaded and ":" not in name:
        ext = os.path.splitext(name)[1]
        low = ext.lower()
        if low not in mimetypes.suffix_map and ext not in mimetypes.encodings_map:
            return mimetypes.types_map.get(low), None
    guessed = mimetypes.guess_type(name)  # loads them itself if another thread is not ready with that
    _Types.loaded = True
    return guessed


@functools.lru_cache(maxsize=1024)
def _http_date(seconds: int) -> str:
    return format_datetime(datetime.fromtimestamp(seconds, UTC), usegmt=True)


#: What describes the file, not the error that is sent instead.
_FILE_HEADERS = frozenset(
    {
        "content-disposition",
        "content-encoding",
        "content-language",
        "content-length",
        "content-range",
        "content-type",
    }
)
_ETAG = re.compile(r'(?:W/)?"[^"]*"')


def _matches(value: str, etag: str, *, weak: bool) -> bool:
    """Whether ``If-Match`` or ``If-None-Match`` (compared weakly) names the file."""
    if value == etag:  # what a client sends back
        return weak or not etag.startswith("W/")
    if value.strip() == "*":
        return True
    if weak:
        return etag.removeprefix("W/") in (tag.removeprefix("W/") for tag in _ETAG.findall(value))
    return not etag.startswith("W/") and etag in _ETAG.findall(value)


def _parse_date(value: str) -> datetime | None:
    try:
        date = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    return date if date.tzinfo is not None else date.replace(tzinfo=UTC)


def _newer(modified: str, value: str) -> bool | None:
    """Whether the file was modified after the date ``value``; ``None`` if that is no date."""
    if value == modified:
        return False
    date, since = _parse_date(modified), _parse_date(value)
    return None if date is None or since is None else date > since


def _close_quietly(f: BinaryIO | _core.FoundFile) -> None:
    with contextlib.suppress(OSError):
        f.close()


class _ExecutorFile:
    """Own an open file and defer its close until the pending read completes.

    A read is not abandoned when the awaiting task is cancelled: the file is
    closed after the running read returned (in the executor), so close never
    races a read.
    """

    __slots__ = ("_file", "_loop", "_pending", "_reader")

    def __init__(self, loop: asyncio.AbstractEventLoop, file: BinaryIO) -> None:
        self._loop = loop
        self._file: BinaryIO | None = file
        self._reader = AsyncFileReader(file)
        self._pending: asyncio.Future[Any] | None = None  # the running read

    def fileno(self) -> int:
        assert self._file is not None
        return self._file.fileno()

    def seek(self, offset: int) -> None:
        """Where the next read starts. Not while one runs."""
        assert self._file is not None
        self._file.seek(offset)

    async def read(self, n: int) -> bytes:
        # A cancelled response must defer close until the outstanding read ends.
        task = self._loop.create_task(self._reader.read(n))
        self._pending = task
        try:
            return await asyncio.shield(task)
        finally:
            if task.done():
                self._pending = None
            del task  # it holds the error, whose traceback holds this frame

    async def close(self) -> None:
        f, self._file = self._file, None
        if f is not None:
            # Shielded: cancelling the caller while the close waits in the
            # executor queue must not drop it (the file would leak until GC).
            await asyncio.shield(self._loop.run_in_executor(None, _close_quietly, f))

    def close_now(self) -> None:
        """Close the file, which no operation used and of which there is a duplicate: that never blocks."""
        f, self._file = self._file, None
        if f is not None:
            _close_quietly(f)

    def close_soon(self) -> None:
        """Close the file once no operation runs; never blocks the loop."""
        pending = self._pending
        if pending is not None and not pending.done():
            pending.add_done_callback(self._close_after)
        else:
            self._close_after(None)

    def _close_after(self, _done: asyncio.Future[Any] | None) -> None:
        f, self._file = self._file, None
        if f is not None:
            _close_soon(self._loop, f)


def _close_soon(loop: asyncio.AbstractEventLoop, file: BinaryIO | _core.FoundFile) -> None:
    """Close the file on another thread: that may block."""
    try:
        loop.run_in_executor(None, _close_quietly, file)
    except RuntimeError:  # the loop or its executor is shutting down
        _close_quietly(file)


#: Media types of compressed files (mimetypes' "encodings" of .gz, .bz2, ...).
_ARCHIVE_TYPES = {
    "gzip": "application/gzip",
    "bzip2": "application/x-bzip2",
    "xz": "application/x-xz",
    "br": "application/x-brotli",
    "compress": "application/x-compress",
}


def _if_range_ok(value: str | None, etag: str, modified: str) -> bool:
    """Whether the client's part is of this very file: the same strong ETag, or the same date."""
    if value is None:
        return True
    value = value.strip()
    if value.startswith('"'):
        return value == etag
    return value == modified or ((date := _parse_date(value)) is not None and date == _parse_date(modified))


_BYTE_RANGE = re.compile(r"([0-9]*)-([0-9]*)")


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
        when the range lies outside the content. For several ranges see :meth:`parse_set`.
        """
        unit, _, spec = value.partition("=")
        return cls._parse_spec(spec.strip(), size) if unit.strip().lower() == "bytes" else None

    @classmethod
    def parse_set(cls, value: str, size: int, limit: int) -> tuple[ByteRange, ...] | None:
        """The ranges ``value`` selects from ``size`` bytes, at least one, in the order of the header.

        Those outside the content are left out; raises :class:`RangeNotSatisfiableError` if none
        is left. ``None`` means "ignore the header and send everything": besides the reasons of
        :meth:`parse`, there are more than ``limit`` ranges, or together they are longer than the content.
        """
        unit, _, specs = value.partition("=")
        if unit.strip().lower() != "bytes" or specs.count(",") >= limit:
            return None
        ranges: list[ByteRange] = []
        outside = False
        for spec in specs.split(","):
            if not (spec := spec.strip()):
                continue  # RFC 9110, 5.6.1.2: a list may have empty elements
            try:
                byte_range = cls._parse_spec(spec, size)
            except RangeNotSatisfiableError:
                outside = True
                continue
            if byte_range is None:
                return None
            ranges.append(byte_range)
        if not ranges:
            if outside:
                raise RangeNotSatisfiableError(value)
            return None
        return tuple(ranges) if sum(r.length for r in ranges) <= size else None

    @classmethod
    def _parse_spec(cls, spec: str, size: int) -> ByteRange | None:
        match = _BYTE_RANGE.fullmatch(spec)
        if match is None:
            return None
        first, last = match.groups()
        try:
            start = int(first) if first else None
            end = int(last) if last else None
        except ValueError:  # too many digits
            return None
        if start is None:  # suffix range: the last `end` bytes
            if end is None:
                return None  # "bytes=-": malformed
            if end == 0:
                raise RangeNotSatisfiableError(spec)
            if size == 0:
                return None  # nothing to slice: send the (empty) full body
            return cls(max(0, size - end), size - 1)
        if start >= size:
            raise RangeNotSatisfiableError(spec)
        if end is None:
            end = size - 1
        if end < start:
            return None
        return cls(start, min(end, size - 1))
