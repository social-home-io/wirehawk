"""Requests without a server: :func:`make_mocked_async_request` and :func:`make_mocked_sync_request`.

For unit tests of middlewares, views, rate limiters, peer-address logic, ...
that only need a :class:`~wirehawk.web.AsyncRequest` (or
:class:`~wirehawk.web.SyncRequest`), like aiohttp's
``aiohttp.test_utils.make_mocked_async_request``. The request is a real one: only
the native exchange underneath is replaced by an in-memory stand-in.

>>> request = make_mocked_async_request("GET", "/api/x?page=2", {"X-Forwarded-For": "203.0.113.7"}, remote="10.0.0.1")
>>> response = await middleware(request, handler)
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Final, cast

from wirehawk import _core
from wirehawk.exceptions import ConnectionClosedError, PayloadTooLargeError
from wirehawk.http import Address, Headers, HeadersInput
from wirehawk.web import Application, AsyncRequest, Listener, ListenerKind, SyncRequest
from wirehawk.web._channel import AsyncChannel, HeaderList, SyncChannel
from wirehawk.web.listener import UNIX_PEER
from wirehawk.web.routing import MatchInfo

if TYPE_CHECKING:
    import asyncio

    from wirehawk._runtime.bridge import LoopBridge

__all__ = ["make_mocked_async_request", "make_mocked_sync_request"]

_VERSIONS: Final = {"HTTP/1.0": "1.0", "HTTP/1.1": "1.1", "HTTP/2": "2", "HTTP/3": "3"}
_TOKEN: Final = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
#: A request-target in origin form ("/..."), or "*"; no whitespace or control characters.
_TARGET: Final = re.compile(r"(?:/[^\x00-\x20\x7f]*|\*)")
#: Control characters other than HTAB, and anything outside Latin-1 (the engine's header bytes).
_BAD_VALUE: Final = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]|[^\x00-\xff]")
#: Longer Content-Length values do not fit the engine's 64-bit length.
_MAX_LENGTH_DIGITS: Final = 18
_WEBSOCKET_REFUSED: Final = (
    "a mocked request has no connection to accept a WebSocket on; use AsyncTestClient or SyncTestClient"
)

RemoteInput = Address | tuple[str, int] | str | None


class _MockExchange:
    """The parts of a native exchange that the request types read (no connection)."""

    __slots__ = (
        "_body",
        "_body_read",
        "authority",
        "body_complete",
        "body_read_timeout",
        "body_total_timeout",
        "content_length",
        "disconnected",
        "ended",
        "has_forwarding_headers",
        "headers",
        "keep_alive",
        "listener",
        "local",
        "max_body_size",
        "method",
        "protocol",
        "remote",
        "response_claimed",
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
        self.method = str.__str__(method)  # Match the plain str returned by a native exchange.
        self.target = target
        self.headers = headers
        self.has_forwarding_headers = any(
            name.startswith("x-forwarded-") or name in ("forwarded", "x-real-ip") for name in map(str.lower, h)
        )
        self.scheme = scheme
        self.authority = h.get("host", "localhost")
        self.protocol = ""
        self.version = version
        self.keep_alive = (
            "keep-alive" in connection if version == "1.0" else version != "1.1" or "close" not in connection
        )
        self.upgrade = version in ("1.0", "1.1") and "upgrade" in connection and "upgrade" in h
        cl = h.get("content-length", "").strip(" \t")  # optional whitespace, as the parser drops it
        valid = cl.isascii() and cl.isdigit() and len(cl) <= _MAX_LENGTH_DIGITS
        self.content_length = int(cl) if valid else -1
        self.remote = remote
        self.local = ("127.0.0.1", 443 if scheme == "https" else 80)  # Request.local_address
        self.listener: Listener | None = None  # Request.listener: None is the one for TCP and QUIC
        self.disconnected = False  # Request.disconnected
        self.ended = False
        self.tls = None
        self.response_claimed = False
        self.body_complete = True  # the whole body is inline: read() / iter_chunks() take it
        self._body = body
        self._body_read = False
        self.max_body_size = 0
        self.body_read_timeout = 60.0
        self.body_total_timeout = 0.0  # none

    def cgi_variables(
        self, into: dict[str, Any], prefix: int, scheme: str, headers: list[tuple[str, str]] | None = None
    ) -> None:
        _core.cgi_variables(
            into,
            prefix,
            scheme,
            self.method,
            self.target,
            self.version,
            self.authority,
            self.remote,
            self.local,
            self.headers if headers is None else headers,
        )

    def set_max_body_size(self, size: int) -> bool:
        if self._body_read:
            return False
        self.max_body_size = size
        return True

    def set_body_read_timeout(self, seconds: float) -> None:
        self.body_read_timeout = seconds

    def set_body_total_timeout(self, seconds: float) -> None:
        self.body_total_timeout = seconds

    @property
    def raw_headers(self) -> list[tuple[bytes, bytes]]:
        return [(name.lower().encode("latin-1"), value.encode("latin-1")) for name, value in self.headers]

    @property
    def has_inline_body(self) -> bool:
        return bool(self._body)

    def take_body(self) -> bytes:
        self._body_read = True
        # Mirror the native inline body check, including the tunnel exemption.
        if self.method != "CONNECT" and 0 < self.max_body_size < max(self.content_length, len(self._body)):
            raise PayloadTooLargeError("request body too large")
        body, self._body = self._body, b""
        return body

    def abort(self, connection: bool = False) -> None:
        pass

    def end(self) -> None:  # ActiveRequests.close()
        self.ended = self.disconnected = True


def _check_open(channel: AsyncChannel | SyncChannel) -> None:
    """Like a served exchange: once aborted or ended, response writes fail as closed."""
    if channel.aborted or cast("_MockExchange", channel._ex).ended:
        raise ConnectionClosedError("connection closed")


def _claim(channel: AsyncChannel | SyncChannel, status: int, headers: HeaderList) -> None:
    _core.check_response_head(status, headers)
    cast("_MockExchange", channel._ex).response_claimed = True


class _MockAsyncChannel(AsyncChannel):
    """Response operations succeed and their output is discarded."""

    __slots__ = ()

    def __init__(self, ex: _MockExchange) -> None:  # no native bridge, no event loop
        self._ex = cast("_core.Exchange", ex)
        self._bridge = cast("LoopBridge", None)
        self._native = cast("_core.Bridge", None)
        self.log_bridge = None
        self.head_result = None
        self.leave = None
        self.active = None
        self.websocket = None
        self.reports = None
        self.scope = None
        self._loop = cast("asyncio.AbstractEventLoop", None)
        self._pending_read = None
        self._reading = False
        self.released = False
        self.prepare_state = None
        self.responding = None
        self.claiming = False
        self.response = None
        self.aborted = False
        self.finished = False
        self.lost = None
        self.body_timeout = None
        self.watched = None

    @property
    def can_send_file(self) -> bool:
        return False

    def respond(self, status: int, headers: HeaderList, body: Any, write_timeout: float | None = None) -> bool:
        _claim(self, status, headers)
        self.finished = True
        return True

    async def read(self) -> bytes:
        return b""  # the body is inline (taken by the request): EOF

    async def start(self, status: int, headers: HeaderList, write_timeout: float | None = None) -> bool:
        _check_open(self)
        _claim(self, status, headers)
        return True

    def write_ahead(self, data: bytes) -> bool:
        return False  # every chunk goes through write()

    async def write(self, data: bytes) -> None:
        _check_open(self)

    async def finish(self, trailers: HeaderList | None = None) -> None:
        _check_open(self)
        if trailers:
            _core.check_response_head(200, trailers)
        self.finished = True

    async def accept_websocket(self, headers: HeaderList, options: _core.WsOptions) -> _core.WebSocket:
        raise RuntimeError(_WEBSOCKET_REFUSED)

    async def wait_disconnected(self, timeout: float | None) -> bool:
        return self._ex.disconnected  # it changes by nothing that a wait would see

    def abort(self, connection: bool = False) -> None:
        self.aborted = True


class _MockSyncChannel(SyncChannel):
    """Response operations succeed and their output is discarded."""

    __slots__ = ()

    def __init__(self, ex: _MockExchange) -> None:
        super().__init__(cast("_core.Exchange", ex))

    @property
    def can_send_file(self) -> bool:
        return False

    def respond(self, status: int, headers: HeaderList, body: Any, write_timeout: float | None = None) -> bool:
        _claim(self, status, headers)
        self.finished = True
        return True

    def read(self) -> bytes:
        return b""

    def start(self, status: int, headers: HeaderList, write_timeout: float | None = None) -> bool:
        _check_open(self)
        _claim(self, status, headers)
        return True

    def write_ahead(self, data: bytes) -> bool:
        return False

    def write(self, data: bytes) -> None:
        _check_open(self)

    def finish(self, trailers: HeaderList | None = None) -> None:
        _check_open(self)
        if trailers:
            _core.check_response_head(200, trailers)
        self.finished = True

    def accept_websocket(self, headers: HeaderList, options: _core.WsOptions) -> _core.WebSocket:
        raise RuntimeError(_WEBSOCKET_REFUSED)

    def wait_disconnected(self, timeout: float | None) -> bool:
        return self._ex.disconnected

    def abort(self, connection: bool = False) -> None:
        self.aborted = True


def make_mocked_async_request(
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
    listener: Listener | None = None,
    disconnected: bool = False,
) -> AsyncRequest:
    """A :class:`~wirehawk.web.AsyncRequest` for ``async`` code, without a server.

    * ``path``: the request-target as sent (``"/items/1?page=2"``, percent-encoding
      as on the wire; non-ASCII characters are sent as UTF-8).
    * ``headers``: a mapping or ``(name, value)`` pairs (repeat a name for a
      multi-valued header), passed as given. ``Host`` sets
      :attr:`~wirehawk.web.AsyncRequest.host` (default ``localhost``);
      :attr:`~wirehawk.web.AsyncRequest.content_length` comes from ``Content-Length``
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
    * ``listener``: :attr:`~wirehawk.web.Request.listener`, default the one
      for TCP and QUIC. Pass ``Listener(kind=ListenerKind.UNIX, path=...)`` for
      a request that came in on a Unix domain socket; ``remote`` is ``::``
      then unless given. Pass ``Listener(kind=ListenerKind.ADOPTED, name=...)``
      for one on an adopted listener, with the address that
      ``adopt_connection()`` would be told as ``remote``.
    * ``disconnected``: :attr:`~wirehawk.web.Request.disconnected`, for code
      that asks whether its client went away. It never changes by itself, so
      ``request.wait_disconnected()`` returns it at once, whatever its timeout.

    A response can be prepared and written: its output is discarded, but an
    invalid status or header raises the :class:`ValueError` a server raises.
    ``request.abort()`` sets ``request.aborted``, and later response writes
    raise :class:`~wirehawk.exceptions.ConnectionClosedError` as on a served
    request; ``request.websocket()``
    raises :class:`RuntimeError` (test WebSockets through an ``AsyncTestClient`` or a ``SyncTestClient``).
    Arguments no server would deliver (a target with spaces or control
    characters, CR/LF in a header, ...) raise :class:`ValueError`.
    """
    app = app or Application()
    ex = _exchange(method, path, headers, remote=remote, body=body, http_version=http_version, scheme=scheme)
    _set_listener(ex, listener, remote)
    ex.disconnected = _flag("disconnected", disconnected)
    ex.max_body_size = app.config.limits.max_body_size
    ex.body_read_timeout = app.config.timeouts.body_read
    ex.body_total_timeout = app.config.timeouts.body_total or 0.0
    return AsyncRequest(_MockAsyncChannel(ex), app, MatchInfo(None, match_info))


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
    listener: Listener | None = None,
    disconnected: bool = False,
) -> SyncRequest:
    """A :class:`~wirehawk.web.SyncRequest` for blocking code: the counterpart of :func:`make_mocked_async_request`.

    Same arguments and behaviour; the body methods are the blocking ones.
    """
    app = app or Application()
    ex = _exchange(method, path, headers, remote=remote, body=body, http_version=http_version, scheme=scheme)
    _set_listener(ex, listener, remote)
    ex.disconnected = _flag("disconnected", disconnected)
    ex.max_body_size = app.config.limits.max_body_size
    ex.body_read_timeout = app.config.timeouts.body_read
    ex.body_total_timeout = app.config.timeouts.body_total or 0.0
    return SyncRequest(_MockSyncChannel(ex), app, MatchInfo(None, match_info))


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
            raise ValueError(
                f"invalid header value for {name!r}: control characters (other than tab) and "
                "characters outside Latin-1 are not allowed"
            )
    if not isinstance(body, (bytes, bytearray, memoryview)):
        raise TypeError(f"body must be bytes, not {type(body).__name__}")
    # The engine hands the target's bytes over as Latin-1 (non-ASCII bytes are UTF-8 on the wire).
    target = path if path.isascii() else path.encode("utf-8").decode("latin-1")
    return _MockExchange(
        method,
        target,
        items,
        scheme=scheme,
        version=version,
        remote=_remote(remote),
        body=bytes(body),
    )


def _flag(name: str, value: bool) -> bool:
    if not isinstance(value, bool):
        raise TypeError(f"{name} must be a bool, not {type(value).__name__}")
    return value


def _set_listener(ex: _MockExchange, listener: Listener | None, remote: RemoteInput) -> None:
    """Make ``listener`` the request's: the exchange has the object itself, as a server's has."""
    if listener is None:
        return
    if not isinstance(listener, Listener):
        raise TypeError(f"listener must be a Listener, not {type(listener).__name__}")
    if listener.kind is ListenerKind.IP:
        return
    ex.listener = listener
    ex.local = ("", 0)  # only an IP listener has an address
    if remote is None and listener.kind is ListenerKind.UNIX:
        ex.remote = (UNIX_PEER, 0)


def _remote(remote: RemoteInput) -> tuple[str, int]:
    """``(host, port)`` as the engine reports a peer: a numeric IP address and a port."""
    if remote is None:
        return ("127.0.0.1", 0)
    if isinstance(remote, str):
        host, port = remote, 0
    elif isinstance(remote, Address):
        host, port = remote.host, remote.port
    elif isinstance(remote, tuple) and len(remote) == 2:
        host, port = remote
    else:
        raise ValueError(f"remote must be an Address, a (host, port) pair or a host: {remote!r}")
    if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
        raise ValueError(f"invalid remote port: {port!r}")
    try:
        ipaddress.ip_address(host)  # validation only: the host is kept as given
    except (TypeError, ValueError):
        raise ValueError(f"remote host must be an IP address (a peer has no name): {host!r}") from None
    return (host, port)
