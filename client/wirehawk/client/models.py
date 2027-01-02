"""Client request and response models."""

from __future__ import annotations

import codecs
import copy
import re
import warnings
from collections.abc import AsyncIterator, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import timedelta
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Literal, Self

from wirehawk import _core
from wirehawk.exceptions import WirehawkError
from wirehawk.http import URL, Address, Headers, SetCookie, http_version_label, reason_phrase
from wirehawk.http.charset import text_codec
from wirehawk.http.url import _display_url
from wirehawk.json import JSONCodec, default_codec
from wirehawk.tls import TLSInfo

from ._upload import UploadBody
from .config import HTTPVersion, Timeout, _repr_with_url

if TYPE_CHECKING:
    from wirehawk._runtime import LoopBridge

    from .interceptor import NativeResponseLike

__all__ = [
    "AsyncResponse",
    "HTTPStatusError",
    "Request",
    "Response",
    "SyncResponse",
    "ResponseNotRead",
    "StreamClosed",
    "StreamConsumed",
    "TooManyRedirects",
]

#: Statuses the client follows (with a ``Location``) when redirects are enabled.
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_CHARSET_RE = re.compile(r"charset\s*=\s*\"?([\w.:-]+)\"?", re.IGNORECASE)


@dataclass(slots=True)
class Request:
    """A request about to be sent (mutable until it is sent).

    ``repr()`` shows ``url`` without credentials, query and fragment, masks
    credentials and cookies in ``headers`` and leaves ``content`` out.
    """

    method: str
    url: URL = field(repr=False)  # shown by __repr__
    headers: Headers = field(default_factory=Headers)
    content: bytes | UploadBody | None = field(default=None, repr=False)
    timeout: Timeout | None = None
    http_version: HTTPVersion | None = None
    #: Open a new connection for this request alone and close it afterwards.
    fresh_connection: bool = False

    def __post_init__(self) -> None:
        self.method = self.method.upper()

    def __repr__(self) -> str:
        return _repr_with_url(self, "url")

    def _copy(self) -> Request:
        """One with headers of its own. Several times as fast as ``dataclasses.replace()``."""
        if type(self) is not Request:  # with what a subclass added
            request = copy.copy(self)
            request.headers = self.headers.copy()
            return request
        return Request(
            self.method,
            self.url,
            self.headers.copy(),
            self.content,
            self.timeout,
            self.http_version,
            self.fresh_connection,
        )


@dataclass(slots=True, repr=False)
class _ForwardRequest(Request):
    """A request a server passes on (``wirehawk.web.ProxyResponse``), sent as it is.

    No client defaults, cookies, auth or redirects are applied to it, and the
    body of its response is not decompressed.
    """

    #: The body, straight from the server's exchange; instead of ``content``.
    forward_body: _core.ForwardBody | None = None

    def __post_init__(self) -> None:
        pass  # the method as received: it is case-sensitive


class HTTPStatusError(WirehawkError):
    """Raised by ``raise_for_status()`` for 4xx/5xx responses.

    :attr:`response` is a :class:`SyncResponse` for :class:`~wirehawk.client.SyncClient`
    and an :class:`AsyncResponse` for :class:`~wirehawk.client.AsyncClient`
    (typed as their common base, :class:`Response`).
    """

    def __init__(self, message: str, *, request: Request, response: Response) -> None:
        super().__init__(message)
        self.request = request
        self.response = response


class TooManyRedirects(WirehawkError):
    """The redirect limit was exceeded."""


class StreamConsumed(WirehawkError):
    """A streamed body was already iterated, so it cannot be read (again).

    Call ``read()`` *before* iterating to keep the body, or collect the
    chunks while iterating.
    """


class StreamClosed(WirehawkError):
    """A streamed body was closed (``close()``) before it was read."""


class ResponseNotRead(WirehawkError):
    """``content`` / ``text`` / ``json()`` of a streamed response before ``read()``."""


class Response:
    """The common base of :class:`SyncResponse` and :class:`AsyncResponse`.

    Status, headers, URL, request, history, the received body (``content`` /
    ``text`` / ``json()``) and :meth:`raise_for_status`. Reading a streamed
    body (``read()``, ``iter_bytes()`` & co.) and closing it block in
    ``SyncResponse`` and are awaited in ``AsyncResponse``, so they live only
    there; neither subclasses the other. Use ``Response`` in annotations that
    accept either form. Responses are created by the clients.
    """

    __slots__ = (
        "_codec",
        "_content",
        "_elapsed",
        "_headers",
        "_native",
        "_stream",
        "_streamed",
        "_tls",
        "history",
        "request",
        "status_code",
    )

    def __init__(
        self,
        native: NativeResponseLike,
        request: Request,
        *,
        elapsed: float,
        codec: JSONCodec = default_codec,
    ) -> None:
        self._native = native
        self.request = request
        self.status_code: int = native.status
        self._elapsed = elapsed
        #: The redirect responses before this one (oldest first), of the same class.
        self.history: list[Self] = []
        self._codec = codec
        self._headers: Headers | None = None
        self._tls: TLSInfo | None | Literal[False] = False  # False: not converted yet
        self._stream = native.stream
        self._streamed = False  # iter_bytes() started pulling from the stream
        self._content: bytes | None = None if self._stream is not None else native.take_body()

    # ------------------------------------------------------------- metadata
    @property
    def elapsed(self) -> timedelta:
        """The time from sending the request to its response (without the body of a streamed one)."""
        return timedelta(seconds=self._elapsed)

    @elapsed.setter
    def elapsed(self, value: timedelta) -> None:
        self._elapsed = value.total_seconds()

    @property
    def headers(self) -> Headers:
        if self._headers is None:
            self._headers = Headers._from_list(self._native.headers)
        return self._headers

    @property
    def cookies(self) -> Mapping[str, SetCookie]:
        """The cookies this response sets, by name (read-only), parsed from its ``Set-Cookie`` headers.

        Only this response's own: the client's jar is ``client.cookies``, and
        each redirect in :attr:`history` has its own. Includes cookies the
        jar refuses and deletions (``max_age=0``). Headers without a usable
        cookie are skipped; of several cookies with one name the last wins.
        """
        parsed = map(SetCookie.parse, self.headers.get_all("set-cookie"))
        return MappingProxyType({cookie.name: cookie for cookie in parsed if cookie is not None})

    @property
    def url(self) -> URL:
        return self.request.url

    @property
    def http_version(self) -> str:
        """``"HTTP/1.1"``, ``"HTTP/2"`` or ``"HTTP/3"``."""
        return http_version_label(self._native.version)

    @property
    def reason_phrase(self) -> str:
        return getattr(self._native, "reason", "") or reason_phrase(self.status_code)

    @property
    def tls(self) -> TLSInfo | None:
        tls = self._tls
        if tls is False:
            tls = self._tls = TLSInfo.from_native(self._native.tls)
        return tls

    @property
    def remote_address(self) -> Address:
        """The peer (server or proxy) the response came from."""
        return Address.from_native(self._native.remote)

    @property
    def is_informational(self) -> bool:
        return 100 <= self.status_code < 200

    @property
    def is_success(self) -> bool:
        return 200 <= self.status_code < 300

    @property
    def is_redirect(self) -> bool:
        return self.status_code in REDIRECT_STATUSES and "location" in self.headers

    @property
    def is_client_error(self) -> bool:
        return 400 <= self.status_code < 500

    @property
    def is_server_error(self) -> bool:
        return 500 <= self.status_code < 600

    @property
    def is_error(self) -> bool:
        return self.status_code >= 400

    @property
    def ok(self) -> bool:
        """requests-compatible alias: status below 400."""
        return self.status_code < 400

    def raise_for_status(self) -> Self:
        """Raise :class:`HTTPStatusError` for a 4xx or 5xx status, otherwise return the response.

        The message shows the URL without credentials, query and fragment;
        the error's ``request.url`` has all of it.
        """
        if self.status_code >= 400:
            kind = "Client error" if self.status_code < 500 else "Server error"
            raise HTTPStatusError(
                f"{kind} '{self.status_code} {self.reason_phrase}' for url '{_display_url(self.url)}'",
                request=self.request,
                response=self,
            )
        return self

    # ------------------------------------------------------------------ body
    @property
    def is_stream_consumed(self) -> bool:
        """``True`` once the body was read or streaming it has started."""
        return self._content is not None or self._streamed

    @property
    def content(self) -> bytes:
        if self._content is None:
            self._check_readable()  # StreamConsumed / StreamClosed when it can no longer be read
            raise ResponseNotRead("streamed response: call read() first")
        return self._content

    @property
    def encoding(self) -> str:
        """The codec :attr:`text` uses: the ``Content-Type`` charset, or UTF-8.

        The charset is chosen by the server, so only real text encodings are
        used; an unknown or unusable one (``undefined``, ``base64``, ...)
        falls back to UTF-8, and undecodable bytes become U+FFFD.
        """
        m = _CHARSET_RE.search(self.headers.get("content-type", ""))
        return (text_codec(m.group(1)) if m else None) or "utf-8"

    @property
    def text(self) -> str:
        return self.content.decode(self.encoding, errors="replace")

    def json(self) -> Any:
        return self._codec.loads(self.content)

    def _check_readable(self) -> None:
        """Raise unless the unread streamed body can still be read."""
        if self._streamed:
            raise StreamConsumed("the response body was already streamed (iter_bytes())")
        if self._stream is None:
            raise StreamClosed("the streamed response was closed before its body was read")

    def _start_stream(self) -> Any:
        """The native stream, marked as being consumed (after :meth:`_check_readable`)."""
        self._check_readable()
        self._streamed = True
        return self._stream

    def _text_decoder(self) -> codecs.IncrementalDecoder:
        return codecs.getincrementaldecoder(self.encoding)(errors="replace")

    def _close(self) -> None:
        """Abort an unfinished streamed body natively; never blocks (both forms, internal callers)."""
        if self._stream is not None:
            self._stream.cancel()
            self._stream = None

    def __del__(self) -> None:
        # An unread streamed body holds a pool slot (HTTP/1.1 connection,
        # HTTP/2 or HTTP/3 stream) until it is read or cancelled. Finalizers
        # may run on any thread, an event loop's included: cancel() only
        # posts to the I/O thread, it never blocks.
        try:
            stream = self._stream
            if stream is None:
                return
            self._stream = None
            stream.cancel()
            warnings.warn(f"unclosed streamed response {self!r}", ResourceWarning, source=self, stacklevel=1)
        except Exception:  # interpreter shutdown, or a half-constructed response
            pass

    def __repr__(self) -> str:
        return f"<{type(self).__name__} [{self.status_code} {self.reason_phrase}] {self.http_version}>"


def _split_lines(pending: list[str], text: str) -> list[str]:
    """The lines that ``text`` completes, without ``\\r\\n`` or ``\\n``.

    ``pending`` has the pieces of the unterminated line before ``text``, and
    then of the one after it. They are joined once the line ends: a long line
    in many chunks would otherwise be copied and searched again with each one.
    """
    *lines, rest = text.split("\n")
    if lines:
        pending.append(lines[0])
        lines[0] = "".join(pending)
        pending.clear()
    if rest:
        pending.append(rest)
    return [line.rstrip("\r") for line in lines]


class SyncResponse(Response):
    """An HTTP response of the blocking :class:`~wirehawk.client.SyncClient`.

    For regular requests the body is already fully received (natively) and
    available through :attr:`content`, :attr:`text` and :meth:`json`. For
    streamed requests (``client.stream()``) read it with :meth:`read` or
    :meth:`iter_bytes` / :meth:`iter_text` / :meth:`iter_lines`.
    :class:`AsyncResponse` is the ``asyncio`` form, with the same methods.
    """

    __slots__ = ()

    def read(self) -> bytes:
        """The complete body; for streamed responses it is received now (once)."""
        if self._content is None:
            self._check_readable()
            self._content = b"".join(self.iter_bytes())
        return self._content

    def iter_bytes(self) -> Iterator[bytes]:
        """The body in chunks as they arrive (the whole body once if it was read already)."""
        if self._content is not None:
            if self._content:
                yield self._content
            return
        stream = self._start_stream()
        while True:
            try:
                chunk = stream.read_sync()
            except BaseException:
                # ReadTimeout, a reset, Ctrl-C: the body can never be resumed,
                # abandon it natively.
                self._close()
                raise
            if not chunk:
                self._stream = None
                return
            yield chunk

    def iter_text(self) -> Iterator[str]:
        """The body decoded incrementally with :attr:`encoding`."""
        decoder = self._text_decoder()
        for chunk in self.iter_bytes():
            text = decoder.decode(chunk)
            if text:
                yield text
        tail = decoder.decode(b"", final=True)
        if tail:
            yield tail

    def iter_lines(self) -> Iterator[str]:
        """The body's lines, without their ``\\n`` / ``\\r\\n``."""
        pending: list[str] = []
        for text in self.iter_text():
            yield from _split_lines(pending, text)
        if pending:
            yield "".join(pending)

    def close(self) -> None:
        """Abort an unfinished streamed body (frees the connection/stream)."""
        self._close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


class AsyncResponse(Response):
    """An HTTP response of :class:`~wirehawk.client.AsyncClient`.

    The ``asyncio`` form of :class:`SyncResponse`, with the same attributes and
    method names: :meth:`read` and :meth:`close` are awaited, and
    :meth:`iter_bytes` / :meth:`iter_text` / :meth:`iter_lines` are iterated
    with ``async for``.
    """

    __slots__ = ("_bridge",)

    def __init__(
        self,
        native: NativeResponseLike,
        request: Request,
        *,
        elapsed: float,
        bridge: LoopBridge,
        codec: JSONCodec = default_codec,
    ) -> None:
        self._bridge = bridge
        super().__init__(native, request, elapsed=elapsed, codec=codec)

    async def read(self) -> bytes:
        """The complete body; for streamed responses it is received now (once)."""
        if self._content is None:
            self._check_readable()
            self._content = b"".join([chunk async for chunk in self.iter_bytes()])
        return self._content

    async def iter_bytes(self) -> AsyncIterator[bytes]:
        """The body in chunks as they arrive (the whole body once if it was read already)."""
        if self._content is not None:
            if self._content:
                yield self._content
            return
        stream = self._start_stream()
        bridge = self._bridge
        while True:
            fut = bridge.loop.create_future()
            stream.read(bridge.native, fut)
            try:
                chunk = await fut
            except BaseException:
                # Cancelled (or failed): the iterator is gone and the body can
                # never be resumed, so abandon it natively (closes the HTTP/1.1
                # connection, resets the HTTP/2 or HTTP/3 stream).
                self._close()
                raise
            finally:
                del fut  # it holds the error, whose traceback holds this frame
            if not chunk:
                self._stream = None
                return
            yield chunk

    async def iter_text(self) -> AsyncIterator[str]:
        """The body decoded incrementally with :attr:`encoding`."""
        decoder = self._text_decoder()
        async for chunk in self.iter_bytes():
            text = decoder.decode(chunk)
            if text:
                yield text
        tail = decoder.decode(b"", final=True)
        if tail:
            yield tail

    async def iter_lines(self) -> AsyncIterator[str]:
        """The body's lines, without their ``\\n`` / ``\\r\\n``."""
        pending: list[str] = []
        async for text in self.iter_text():
            for line in _split_lines(pending, text):
                yield line
        if pending:
            yield "".join(pending)

    async def close(self) -> None:
        """Abort an unfinished streamed body (frees the connection/stream)."""
        self._close()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()
