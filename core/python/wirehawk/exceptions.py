"""Exception hierarchy shared by the wirehawk client and server."""

from __future__ import annotations

import builtins
import ipaddress
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .http import Headers
from enum import IntEnum

__all__ = [
    "AddressBlockedError",
    "BindError",
    "ConnectError",
    "ConnectionClosedError",
    "ConnectTimeout",
    "DecodingError",
    "InvalidRequestError",
    "InvalidURL",
    "PayloadTooLargeError",
    "PoolTimeout",
    "ProtocolError",
    "ProxyError",
    "ReadTimeout",
    "RequestCancelledError",
    "TimeoutException",
    "TLSError",
    "TotalTimeout",
    "TransportError",
    "WebSocketClosed",
    "WebSocketError",
    "WebSocketHandshakeError",
    "WebSocketLimitError",
    "WirehawkError",
    "WriteTimeout",
]


class ErrorKind(IntEnum):
    """Native error categories (mirrors ``wh::ErrorKind``)."""

    NONE = 0
    CONNECT = 1
    TIMEOUT = 2
    TLS = 3
    PROTOCOL = 4
    CLOSED = 5
    TOO_LARGE = 6
    CANCELLED = 7
    INVALID = 8
    PROXY = 9
    INTERNAL = 10
    BIND = 11


class ErrorDetail(IntEnum):
    """Native error sub-codes (mirrors ``wh::ErrorDetail``)."""

    NONE = 0
    CONNECT_TIMEOUT = 1
    POOL_TIMEOUT = 2
    READ_TIMEOUT = 3
    WRITE_TIMEOUT = 4
    DECODING = 5
    TOTAL_TIMEOUT = 6
    RESOLVE = 7  # a connect error whose name was not resolved; no exception type of its own
    WEBSOCKET_LIMIT = 8


class WirehawkError(Exception):
    """Base class of the client, transport, TLS and WebSocket errors.

    :class:`wirehawk.web.HTTPException` is not one: it is raised by handlers
    to send a response, not reported by wirehawk.
    """


class TransportError(WirehawkError):
    """A network-level failure."""


class ConnectError(TransportError):
    """Name resolution or TCP/QUIC connection failure."""


class AddressBlockedError(ConnectError):
    """Every address of the host was refused by the client's ``address_filter``, or for a redirect by
    :attr:`RedirectConfig.zones <wirehawk.client.RedirectConfig.zones>`; nothing was connected to.

    ``host`` and ``port`` are the request's (after redirects: the hop that
    was refused), ``addresses`` the refused addresses, in resolver order.
    ``redirect_from`` is ``None`` for ``address_filter``, otherwise the zone
    that the refused redirect came from: ``"public"`` or ``"private"``.
    Never retried by :class:`~wirehawk.client.RetryConfig`. When the filter
    itself raised, that exception is the ``__cause__``.
    """

    def __init__(
        self,
        host: str,
        port: int,
        addresses: tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...],
        *,
        redirect_from: str | None = None,
    ) -> None:
        shown = ", ".join(str(a) for a in addresses[:8]) + (", ..." if len(addresses) > 8 else "")
        where = f"[{host}]" if ":" in host else host
        by = "address_filter"
        if redirect_from is not None:
            by = f"RedirectZones.NO_MORE_PRIVATE after a redirect from a {redirect_from} address"
        super().__init__(f"connection to {where}:{port} refused by {by} ({shown})")
        self.host = host
        self.port = port
        self.addresses = addresses
        self.redirect_from = redirect_from


class TimeoutException(TransportError, builtins.TimeoutError):
    """A configured deadline expired."""


class ConnectTimeout(TimeoutException):
    """Connecting took longer than the connect timeout."""


class ReadTimeout(TimeoutException):
    """The peer was idle for longer than the read timeout."""


class WriteTimeout(TimeoutException):
    """Sending took longer than the write timeout."""


class PoolTimeout(TimeoutException):
    """No connection became available within the pool timeout."""


class TotalTimeout(TimeoutException):
    """The whole request (redirects, retries and body included) took longer than ``Timeout.total``."""


class TLSError(TransportError):
    """TLS handshake, certificate verification or pinning failure."""


class ProtocolError(TransportError):
    """The peer violated the HTTP or WebSocket protocol."""


class DecodingError(ProtocolError):
    """A response body could not be decoded (Content-Encoding / charset)."""


class ConnectionClosedError(TransportError):
    """The connection was closed unexpectedly."""


class ProxyError(TransportError):
    """Proxy negotiation failed."""


class PayloadTooLargeError(WirehawkError):
    """A configured size limit was exceeded."""


class RequestCancelledError(WirehawkError):
    """The operation was cancelled locally."""


class InvalidRequestError(WirehawkError, ValueError):
    """The caller supplied an invalid argument (URL, header, method...)."""


class InvalidURL(InvalidRequestError):
    """A URL that does not parse, or that ``URL.parse(url, strict=True)`` refuses.

    ``error`` names what is wrong: the WHATWG URL Standard's validation error
    (``"invalid-reverse-solidus"``, ``"invalid-credentials"``, ...) or, for
    what the standard accepts without one, wirehawk's own name (listed at
    :meth:`wirehawk.URL.parse`). It is ``None`` when the parser does not say
    why, which is always so for a URL refused without ``strict``. The
    message quotes the start of the URL without its userinfo, but with its
    query: log ``error`` instead if that may hold a token.
    """

    def __init__(self, message: str, *, error: str | None = None) -> None:
        super().__init__(message)
        self.error = error


class BindError(WirehawkError, OSError):
    """A server could not listen on a configured address, or not resolve its host name.

    An :class:`OSError` with ``errno`` (``EADDRINUSE``, ``EACCES``, ...) and
    ``strerror`` (the address and the system's message) set. For a missing
    permission too it is this class, not :class:`PermissionError`: check
    ``errno``. A name that doesn't resolve has ``EADDRNOTAVAIL`` and the
    resolver's error as ``__cause__``.
    """


class WebSocketError(WirehawkError):
    """WebSocket protocol error."""


class WebSocketHandshakeError(WebSocketError, ProtocolError):
    """The server's answer to a WebSocket opening handshake is not acceptable (e.g. a subprotocol not offered)."""

    def __init__(
        self, message: str, *, status_code: int | None = None, headers: Headers | None = None, body: bytes = b""
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.headers = headers
        self.body = body


class WebSocketLimitError(WebSocketError):
    """The client has as many WebSockets open as its ``Limits(max_websockets=)`` allows. Nothing was sent."""


class WebSocketClosed(WebSocketError):
    """The WebSocket is closed."""

    def __init__(self, code: int = 1006, reason: str = "") -> None:
        super().__init__(f"websocket closed ({code}){': ' + reason if reason else ''}")
        self.code = code
        self.reason = reason


_SIMPLE: dict[ErrorKind, type[WirehawkError]] = {
    ErrorKind.CONNECT: ConnectError,
    ErrorKind.TLS: TLSError,
    ErrorKind.PROTOCOL: ProtocolError,
    ErrorKind.CLOSED: ConnectionClosedError,
    ErrorKind.TOO_LARGE: PayloadTooLargeError,
    ErrorKind.CANCELLED: RequestCancelledError,
    ErrorKind.INVALID: InvalidRequestError,
    ErrorKind.PROXY: ProxyError,
}


_BY_DETAIL: dict[ErrorDetail, type[WirehawkError]] = {
    ErrorDetail.CONNECT_TIMEOUT: ConnectTimeout,
    ErrorDetail.POOL_TIMEOUT: PoolTimeout,
    ErrorDetail.READ_TIMEOUT: ReadTimeout,
    ErrorDetail.WRITE_TIMEOUT: WriteTimeout,
    ErrorDetail.TOTAL_TIMEOUT: TotalTimeout,
    ErrorDetail.DECODING: DecodingError,
    ErrorDetail.WEBSOCKET_LIMIT: WebSocketLimitError,
}


def error_from_native(kind: int, message: str, detail: int = 0, os_errno: int = 0) -> WirehawkError:
    """Build the Python exception for a native error (registered with ``_core``)."""
    try:
        k = ErrorKind(kind)
    except ValueError:
        return WirehawkError(message)
    if k is ErrorKind.BIND:
        return BindError(os_errno, message)
    try:
        exc_type = _BY_DETAIL.get(ErrorDetail(detail))
    except ValueError:
        exc_type = None
    if exc_type is not None:
        return exc_type(message)
    if k is ErrorKind.TIMEOUT:
        return ReadTimeout(message)  # an unclassified deadline (e.g. server side)
    return _SIMPLE.get(k, WirehawkError)(message)
