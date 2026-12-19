"""Client request and response models."""

from __future__ import annotations

import codecs
import re
import warnings
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from datetime import timedelta
from typing import TYPE_CHECKING, Any, Literal

from wirehawk.exceptions import WirehawkError
from wirehawk.http import URL, Address, Headers, http_version_label, reason_phrase
from wirehawk.http.charset import text_codec
from wirehawk.json import JSONCodec, default_codec
from wirehawk.tls import TLSInfo

from .config import HTTPVersion, Timeout

if TYPE_CHECKING:
    from wirehawk._runtime import LoopBridge

    from .interceptor import NativeResponseLike

__all__ = [
    "HTTPStatusError",
    "Request",
    "Response",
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
    """A request about to be sent (mutable until it is sent)."""

    method: str
    url: URL
    headers: Headers = field(default_factory=Headers)
    content: bytes | None = None
    timeout: Timeout | None = None
    http_version: HTTPVersion | None = None

    def __post_init__(self) -> None:
        self.method = self.method.upper()


class HTTPStatusError(WirehawkError):
    """Raised by :meth:`Response.raise_for_status` for 4xx/5xx responses."""

    def __init__(self, message: str, *, request: Request, response: Response) -> None:
        super().__init__(message)
        self.request = request
        self.response = response


class TooManyRedirects(WirehawkError):
    """The redirect limit was exceeded."""


class StreamConsumed(WirehawkError):
    """A streamed body was already iterated, so it cannot be read (again).

    Call :meth:`Response.read` / :meth:`Response.aread` *before* iterating to
    keep the body, or collect the chunks while iterating.
    """


class StreamClosed(WirehawkError):
    """A streamed body was closed (``Response.close()``) before it was read."""


class ResponseNotRead(WirehawkError):
    """``content`` / ``text`` / ``json()`` of a streamed response before :meth:`Response.read`."""


class Response:
    """An HTTP response.

    For regular requests the body is already fully received (natively) and
    available through :attr:`content`, :attr:`text` and :meth:`json`. For
    streamed requests read it with :meth:`iter_bytes` / :meth:`aiter_bytes`.
    """

    __slots__ = (
        "_bridge",
        "_codec",
        "_content",
        "_headers",
        "_native",
        "_stream",
        "_streamed",
        "_tls",
        "elapsed",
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
        bridge: LoopBridge | None = None,
    ) -> None:
        self._native = native
        self.request = request
        self.status_code: int = native.status
        self.elapsed = timedelta(seconds=elapsed)
        self.history: list[Response] = []
        self._codec = codec
        self._headers: Headers | None = None
        self._tls: TLSInfo | None | Literal[False] = False  # False: not converted yet
        self._stream = native.stream
        self._streamed = False  # iter_bytes()/aiter_bytes() started pulling from the stream
        self._content: bytes | None = None if self._stream is not None else native.take_body()
        self._bridge = bridge

    # ------------------------------------------------------------- metadata
    @property
    def headers(self) -> Headers:
        if self._headers is None:
            self._headers = Headers._from_list(self._native.headers)
        return self._headers

    @property
    def url(self) -> URL:
        return self.request.url

    @property
    def http_version(self) -> str:
        """``"HTTP/1.1"``, ``"HTTP/2"`` or ``"HTTP/3"``."""
        return http_version_label(self._native.version)

    @property
    def reason_phrase(self) -> str:
        return reason_phrase(self.status_code)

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

    def raise_for_status(self) -> Response:
        if self.status_code >= 400:
            kind = "Client error" if self.status_code < 500 else "Server error"
            raise HTTPStatusError(
                f"{kind} '{self.status_code} {self.reason_phrase}' for url '{self.url}'",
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
            raise ResponseNotRead("streamed response: call read() / aread() first")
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
            raise StreamConsumed("the response body was already streamed (iter_bytes()/aiter_bytes())")
        if self._stream is None:
            raise StreamClosed("the streamed response was closed before its body was read")

    def read(self) -> bytes:
        """The complete body; for streamed responses it is received now (once)."""
        if self._content is None:
            self._check_readable()
            self._content = b"".join(self.iter_bytes())
        return self._content

    async def aread(self) -> bytes:
        if self._content is None:
            self._check_readable()
            self._content = b"".join([chunk async for chunk in self.aiter_bytes()])
        return self._content

    def iter_bytes(self) -> Iterator[bytes]:
        if self._content is not None:
            if self._content:
                yield self._content
            return
        self._check_readable()
        stream = self._stream
        self._streamed = True
        while True:
            try:
                chunk = stream.read_sync()
            except BaseException:
                # ReadTimeout, a reset, Ctrl-C: the body can never be resumed,
                # abandon it natively (like aiter_bytes()).
                self.close()
                raise
            if not chunk:
                self._stream = None
                return
            yield chunk

    async def aiter_bytes(self) -> AsyncIterator[bytes]:
        if self._content is not None:
            if self._content:
                yield self._content
            return
        self._check_readable()
        if self._bridge is None:
            raise WirehawkError("response was not produced by an AsyncClient")
        stream = self._stream
        bridge = self._bridge
        self._streamed = True
        while True:
            fut = bridge.loop.create_future()
            stream.read(bridge.native, fut)
            try:
                chunk = await fut
            except BaseException:
                # Cancelled (or failed): the iterator is gone and the body can
                # never be resumed, so abandon it natively (closes the HTTP/1.1
                # connection, resets the HTTP/2 or HTTP/3 stream).
                self.close()
                raise
            if not chunk:
                self._stream = None
                return
            yield chunk

    def iter_text(self) -> Iterator[str]:
        decoder = codecs.getincrementaldecoder(self.encoding)(errors="replace")
        for chunk in self.iter_bytes():
            text = decoder.decode(chunk)
            if text:
                yield text
        tail = decoder.decode(b"", final=True)
        if tail:
            yield tail

    async def aiter_text(self) -> AsyncIterator[str]:
        decoder = codecs.getincrementaldecoder(self.encoding)(errors="replace")
        async for chunk in self.aiter_bytes():
            text = decoder.decode(chunk)
            if text:
                yield text
        tail = decoder.decode(b"", final=True)
        if tail:
            yield tail

    def iter_lines(self) -> Iterator[str]:
        pending = ""
        for text in self.iter_text():
            pending += text
            *lines, pending = pending.split("\n")
            for line in lines:
                yield line.rstrip("\r")
        if pending:
            yield pending

    async def aiter_lines(self) -> AsyncIterator[str]:
        pending = ""
        async for text in self.aiter_text():
            pending += text
            *lines, pending = pending.split("\n")
            for line in lines:
                yield line.rstrip("\r")
        if pending:
            yield pending

    def close(self) -> None:
        """Abort an unfinished streamed body (frees the connection/stream)."""
        if self._stream is not None:
            self._stream.cancel()
            self._stream = None

    async def aclose(self) -> None:
        self.close()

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

    def __enter__(self) -> Response:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    async def __aenter__(self) -> Response:
        return self

    async def __aexit__(self, *exc: object) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"<Response [{self.status_code} {self.reason_phrase}] {self.http_version}>"
