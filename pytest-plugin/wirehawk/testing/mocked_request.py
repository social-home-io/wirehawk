"""Requests without a server: :func:`make_mocked_request` and :func:`make_mocked_sync_request`.

For unit tests of middlewares, views, rate limiters, peer-address logic, ...
that only need a :class:`~wirehawk.web.Request` (or
:class:`~wirehawk.web.SyncRequest`), like aiohttp's
``aiohttp.test_utils.make_mocked_request``. The request is a real one: only
the native exchange underneath is replaced by an in-memory stand-in.

>>> request = make_mocked_request("GET", "/api/x?page=2", {"X-Forwarded-For": "203.0.113.7"}, remote="10.0.0.1")
>>> response = await middleware(request, handler)
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Final, cast

from wirehawk.http import Address, Headers, HeadersInput
from wirehawk.web import Application, Request, SyncRequest
from wirehawk.web._channel import AsyncChannel, HeaderList, SyncChannel
from wirehawk.web.routing import MatchInfo

if TYPE_CHECKING:
    from wirehawk import _core

__all__ = ["make_mocked_request", "make_mocked_sync_request"]

_VERSIONS: Final = {"HTTP/1.0": "1.0", "HTTP/1.1": "1.1", "HTTP/2": "2", "HTTP/3": "3"}
_TOKEN: Final = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
#: A request-target in origin form ("/..."), or "*"; no whitespace or control characters.
_TARGET: Final = re.compile(r"(?:/[^\x00-\x20\x7f]*|\*)")
_BAD_VALUE: Final = re.compile(r"[\r\n\x00]")
_WEBSOCKET_REFUSED: Final = "a mocked request has no connection to accept a WebSocket on; use TestClient"

RemoteInput = Address | tuple[str, int] | str | None


class _MockExchange:
    """The parts of a native exchange that the request types read (no connection)."""

    __slots__ = (
        "_body",
        "authority",
        "body_complete",
        "content_length",
        "headers",
        "keep_alive",
        "method",
        "protocol",
        "remote",
        "scheme",
        "target",
        "tls",
        "upgrade",
        "version",
    )

    def __init__(
        self,
        method: str,
        target: str,
        headers: list[tuple[str, str]],
        *,
        scheme: str,
        version: str,
        remote: tuple[str, int],
        body: bytes,
    ) -> None:
        h = Headers._from_list(headers)
        connection = {t.strip().lower() for t in ",".join(h.get_all("connection")).split(",")}
        self.method = method
        self.target = target
        self.headers = headers
        self.scheme = scheme
        self.authority = h.get("host", "localhost")
        self.protocol = ""
        self.version = version
        self.keep_alive = (
            "keep-alive" in connection if version == "1.0" else version != "1.1" or "close" not in connection
        )
        self.upgrade = version in ("1.0", "1.1") and "upgrade" in connection and "upgrade" in h
        cl = h.get("content-length", "")
        self.content_length = int(cl) if cl.isascii() and cl.isdigit() else -1
        self.remote = remote
        self.tls = None
        self.body_complete = True  # the whole body is inline: read() / iter_chunks() take it
        self._body = body

    def take_body(self) -> bytes:
        body, self._body = self._body, b""
        return body

    def abort(self, connection: bool = False) -> None:
        pass


class _MockAsyncChannel(AsyncChannel):
    """Response operations succeed and their output is discarded."""

    __slots__ = ()

    def __init__(self, ex: _MockExchange) -> None:  # no native bridge
        self._ex = cast("_core.Exchange", ex)
        self.prepare_state = None
        self.started = False
        self.aborted = False

    def respond(self, status: int, headers: HeaderList, body: Any) -> None:
        self.started = True

    async def read(self) -> bytes:
        return b""  # the body is inline (taken by the request): EOF

    async def start(self, status: int, headers: HeaderList) -> None:
        self.started = True

    async def write(self, data: bytes) -> None:
        pass

    async def finish(self, trailers: HeaderList | None = None) -> None:
        pass

    async def accept_websocket(self, headers: HeaderList, options: _core.WsOptions) -> _core.WebSocket:
        raise RuntimeError(_WEBSOCKET_REFUSED)

    def abort(self, connection: bool = False) -> None:
        self.aborted = True


class _MockSyncChannel(SyncChannel):
    """Response operations succeed and their output is discarded."""

    __slots__ = ()

    def __init__(self, ex: _MockExchange) -> None:
        super().__init__(cast("_core.Exchange", ex))

    def respond(self, status: int, headers: HeaderList, body: Any) -> None:
        self.started = True

    def read(self) -> bytes:
        return b""

    def start(self, status: int, headers: HeaderList) -> None:
        self.started = True

    def write(self, data: bytes) -> None:
        pass

    def finish(self, trailers: HeaderList | None = None) -> None:
        pass

    def accept_websocket(self, headers: HeaderList, options: _core.WsOptions) -> _core.WebSocket:
        raise RuntimeError(_WEBSOCKET_REFUSED)

    def abort(self, connection: bool = False) -> None:
        self.aborted = True


def make_mocked_request(
    method: str,
    path: str,
    headers: HeadersInput = None,
    *,
    match_info: Mapping[str, str] | None = None,
    app: Application | None = None,
    remote: RemoteInput = None,
    body: bytes = b"",
    http_version: str = "HTTP/1.1",
    scheme: str = "http",
) -> Request:
    """A :class:`~wirehawk.web.Request` for ``async`` code, without a server.

    * ``path``: the request-target as sent (``"/items/1?page=2"``, percent-encoding
      as on the wire; non-ASCII characters are sent as UTF-8).
    * ``headers``: a mapping or ``(name, value)`` pairs (repeat a name for a
      multi-valued header), passed as given. ``Host`` sets
      :attr:`~wirehawk.web.Request.host` (default ``localhost``);
      :attr:`~wirehawk.web.Request.content_length` comes from ``Content-Length``
      only (``None`` when it is missing or not a number), never from ``body``.
    * ``match_info``: the route's path parameters (no route is matched).
    * ``app``: the application (``request.app``, its state and JSON codec);
      a new empty :class:`~wirehawk.web.Application` by default.
    * ``remote``: the peer address (``Address``, ``(host, port)`` or a host),
      default ``127.0.0.1``. Forwarding headers such as ``X-Forwarded-For`` are
      ordinary headers, as with a server.
    * ``body``: the request body for ``read()`` / ``text()`` / ``json()`` /
      ``post()`` / ``iter_chunks()`` (one chunk).
    * ``http_version``: ``"HTTP/1.0"``, ``"HTTP/1.1"``, ``"HTTP/2"`` or ``"HTTP/3"``.
    * ``scheme``: ``"http"`` or ``"https"`` (``request.secure``; ``request.tls``
      is ``None``).

    A response can be prepared and written: its output is discarded.
    ``request.abort()`` only sets ``request.aborted``; ``request.websocket()``
    raises :class:`RuntimeError` (test WebSockets through a ``TestClient``).
    Arguments no server would deliver (a target with spaces or control
    characters, CR/LF in a header, ...) raise :class:`ValueError`.
    """
    ex = _exchange(method, path, headers, remote=remote, body=body, http_version=http_version, scheme=scheme)
    return Request(_MockAsyncChannel(ex), app or Application(), MatchInfo(None, match_info))


def make_mocked_sync_request(
    method: str,
    path: str,
    headers: HeadersInput = None,
    *,
    match_info: Mapping[str, str] | None = None,
    app: Application | None = None,
    remote: RemoteInput = None,
    body: bytes = b"",
    http_version: str = "HTTP/1.1",
    scheme: str = "http",
) -> SyncRequest:
    """A :class:`~wirehawk.web.SyncRequest` for blocking code: the counterpart of :func:`make_mocked_request`.

    Same arguments and behaviour; the body methods are the blocking ones.
    """
    ex = _exchange(method, path, headers, remote=remote, body=body, http_version=http_version, scheme=scheme)
    return SyncRequest(_MockSyncChannel(ex), app or Application(), MatchInfo(None, match_info))


def _exchange(
    method: str,
    path: str,
    headers: HeadersInput,
    *,
    remote: RemoteInput,
    body: bytes,
    http_version: str,
    scheme: str,
) -> _MockExchange:
    if not _TOKEN.fullmatch(method):
        raise ValueError(f"invalid method: {method!r}")
    if not _TARGET.fullmatch(path):
        raise ValueError(f"invalid request target (expected '/...' or '*', no spaces or control characters): {path!r}")
    version = _VERSIONS.get(http_version)
    if version is None:
        raise ValueError(f"http_version must be one of {', '.join(_VERSIONS)}: {http_version!r}")
    if scheme not in ("http", "https"):
        raise ValueError(f"scheme must be 'http' or 'https': {scheme!r}")
    items = Headers(headers).multi_items()
    for name, value in items:
        if not _TOKEN.fullmatch(name):
            raise ValueError(f"invalid header name: {name!r}")
        if _BAD_VALUE.search(value):
            raise ValueError(f"invalid header value for {name!r}: CR, LF and NUL are not allowed")
    if not isinstance(body, (bytes, bytearray, memoryview)):
        raise TypeError(f"body must be bytes, not {type(body).__name__}")
    # The engine hands the target's bytes over as Latin-1 (non-ASCII bytes are UTF-8 on the wire).
    target = path if path.isascii() else path.encode("utf-8").decode("latin-1")
    return _MockExchange(
        method.upper(),
        target,
        items,
        scheme=scheme,
        version=version,
        remote=_remote(remote),
        body=bytes(body),
    )


def _remote(remote: RemoteInput) -> tuple[str, int]:
    if remote is None:
        return ("127.0.0.1", 0)
    if isinstance(remote, str):
        host, port = remote, 0
    elif isinstance(remote, Address):
        host, port = remote.host, remote.port
    else:
        host, port = remote
    if not isinstance(port, int) or not 0 <= port <= 65535:
        raise ValueError(f"invalid remote port: {port!r}")
    return (str(host), port)
