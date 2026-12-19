"""Exception hierarchy shared by the wirehawk client and server."""

from __future__ import annotations

import builtins
from enum import IntEnum

__all__ = [
    "ConnectError",
    "ConnectionClosedError",
    "ConnectTimeout",
    "DecodingError",
    "InvalidRequestError",
    "PayloadTooLargeError",
    "PoolTimeout",
    "ProtocolError",
    "ProxyError",
    "ReadTimeout",
    "RequestCancelledError",
    "TimeoutException",
    "TLSError",
    "TransportError",
    "WebSocketClosed",
    "WebSocketError",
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


class WirehawkError(Exception):
    """Base class for every wirehawk error."""


class TransportError(WirehawkError):
    """A network-level failure."""


class ConnectError(TransportError):
    """Name resolution or TCP/QUIC connection failure."""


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


class WebSocketError(WirehawkError):
    """WebSocket protocol error."""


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


def error_from_native(kind: int, message: str) -> WirehawkError:
    """Build the Python exception for a native error (registered with ``_core``)."""
    try:
        k = ErrorKind(kind)
    except ValueError:
        return WirehawkError(message)
    if k is ErrorKind.TIMEOUT:
        lowered = message.lower()
        if "connect" in lowered:
            return ConnectTimeout(message)
        if "pool" in lowered:
            return PoolTimeout(message)
        if "write" in lowered:
            return WriteTimeout(message)
        return ReadTimeout(message)
    if k is ErrorKind.PROTOCOL and ("compressed" in message or "encoding" in message):
        return DecodingError(message)
    return _SIMPLE.get(k, WirehawkError)(message)
