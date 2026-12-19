"""WebSocket sessions shared by the client and the server (sync and async)."""

from __future__ import annotations

import asyncio
import re
from collections.abc import AsyncIterator, Collection, Iterator
from dataclasses import dataclass
from enum import IntEnum
from typing import TYPE_CHECKING, Any

from . import _core
from .exceptions import WebSocketClosed, WebSocketError
from .json import JSONCodec, default_codec

if TYPE_CHECKING:
    from ._runtime import LoopBridge

__all__ = [
    "AsyncWebSocket",
    "CloseCode",
    "SyncWebSocket",
    "WSMessage",
    "WSMsgType",
    "WebSocketConfig",
]


class WSMsgType(IntEnum):
    TEXT = 1
    BINARY = 2
    CLOSE = 8
    PING = 9
    PONG = 10
    ERROR = -1


class CloseCode(IntEnum):
    NORMAL = 1000
    GOING_AWAY = 1001
    PROTOCOL_ERROR = 1002
    UNSUPPORTED_DATA = 1003
    NO_STATUS = 1005
    ABNORMAL = 1006
    INVALID_PAYLOAD = 1007
    POLICY_VIOLATION = 1008
    MESSAGE_TOO_BIG = 1009
    MANDATORY_EXTENSION = 1010
    INTERNAL_ERROR = 1011
    SERVICE_RESTART = 1012
    TRY_AGAIN_LATER = 1013


@dataclass(frozen=True, slots=True)
class WSMessage:
    """One received message (text, binary or close)."""

    type: WSMsgType
    data: str | bytes | None
    close_code: int | None = None
    reason: str = ""

    def json(self, codec: JSONCodec = default_codec) -> Any:
        if self.data is None:
            raise WebSocketError("message has no payload")
        return codec.loads(self.data)

    @classmethod
    def _from_native(cls, raw: tuple[int, Any, int, str]) -> WSMessage:
        kind, data, code, reason = raw
        t = WSMsgType(kind)
        if t is WSMsgType.CLOSE:
            return cls(t, None, code, reason)
        if t is WSMsgType.ERROR:
            return cls(t, None, None, reason)
        return cls(t, data)


#: A serialized origin (RFC 6454 6.2): ``scheme://host[:port]``, or ``null``.
_ORIGIN = re.compile(r"null|[a-z][a-z0-9+.-]*://(\[[0-9a-f:.]+\]|[^/?#@:\[\]\s]+)(:[0-9]{1,5})?")


#: Ports a serialized origin omits (browsers send ``https://a.example``, never ``:443``).
_DEFAULT_PORT_SUFFIX = {"http": ":80", "ws": ":80", "https": ":443", "wss": ":443"}


def _canonical_origin(origin: str) -> str:
    """Lower-cased, without surrounding space or the scheme's default port."""
    value = origin.strip().lower()
    scheme, sep, rest = value.partition("://")
    suffix = _DEFAULT_PORT_SUFFIX.get(scheme)
    if sep and suffix is not None and rest.endswith(suffix):
        host = rest[: -len(suffix)]
        if host.endswith("]") or ":" not in host:  # the port of host[:port], not of "host:1:443"
            value = f"{scheme}://{host}"
    return value


def _normalize_origin(origin: str) -> str:
    value = _canonical_origin(origin)
    if not _ORIGIN.fullmatch(value):
        raise ValueError(f"invalid origin {origin!r}: expected scheme://host[:port]")
    return value


@dataclass(frozen=True, slots=True, kw_only=True)
class WebSocketConfig:
    """Limits, keepalive and compression for WebSocket sessions."""

    max_message_size: int = 4 * 1024 * 1024
    max_queue: int = 32
    #: Inbound bytes buffered ahead of ``receive()`` before reading pauses.
    max_queue_bytes: int = 4 * 1024 * 1024
    #: Abort the connection when one write stalls this long (peer not reading).
    write_timeout: float | None = 30.0
    #: Cap on inflated / compressed size per message (0 disables).
    max_decompressed_ratio: int = 0
    ping_interval: float | None = 20.0
    ping_timeout: float = 20.0
    close_timeout: float = 5.0
    compression: bool = True
    compression_threshold: int = 128
    server_max_window_bits: int = 15
    client_max_window_bits: int = 15
    server_no_context_takeover: bool = False
    client_no_context_takeover: bool = False
    #: Server only (the client ignores it): origins allowed to open a
    #: WebSocket, e.g. ``{"https://app.example"}`` (default ports such as
    #: ``:443`` for https are ignored on both sides). A handshake whose
    #: ``Origin`` header names another origin is refused with 403; requests
    #: without ``Origin`` (non-browser clients) are accepted. ``None`` (the
    #: default) does not check ``Origin``: browsers send cookies with
    #: cross-site WebSocket handshakes, so cookie-authenticated endpoints
    #: must set this or check ``request.headers["Origin"]`` themselves.
    allowed_origins: Collection[str] | None = None

    def __post_init__(self) -> None:
        if self.allowed_origins is not None:
            if isinstance(self.allowed_origins, str):
                raise TypeError("allowed_origins must be a collection of origins, not a string")
            origins = frozenset(_normalize_origin(o) for o in self.allowed_origins)
            object.__setattr__(self, "allowed_origins", origins)
        for name in ("server_max_window_bits", "client_max_window_bits"):
            if not 9 <= getattr(self, name) <= 15:
                raise ValueError(f"{name} must be within 9..15")
        if self.max_message_size < 0 or self.max_queue < 1 or self.max_queue_bytes < 0:
            raise ValueError("invalid max_message_size / max_queue / max_queue_bytes")
        if self.max_decompressed_ratio < 0:
            raise ValueError("max_decompressed_ratio must be >= 0")

    def origin_allowed(self, origin: str | None) -> bool:
        """Whether a handshake with this ``Origin`` header value may proceed."""
        allowed = self.allowed_origins
        if allowed is None or origin is None:
            return True
        return _canonical_origin(origin) in allowed

    def to_native(self) -> _core.WsOptions:
        o = _core.WsOptions()
        o.max_message_size = self.max_message_size
        o.max_queue = self.max_queue
        o.max_queue_bytes = self.max_queue_bytes
        o.write_timeout = self.write_timeout or 0.0
        o.max_decompressed_ratio = self.max_decompressed_ratio
        o.ping_interval = self.ping_interval or 0.0
        o.ping_timeout = self.ping_timeout
        o.close_timeout = self.close_timeout
        o.compress = self.compression
        o.server_max_window_bits = self.server_max_window_bits
        o.client_max_window_bits = self.client_max_window_bits
        o.server_no_context_takeover = self.server_no_context_takeover
        o.client_no_context_takeover = self.client_no_context_takeover
        o.compress_threshold = self.compression_threshold
        return o


class _WebSocketBase:
    __slots__ = ("_closed_msg", "_codec", "_native", "extensions", "subprotocol")

    def __init__(
        self,
        native: _core.WebSocket,
        *,
        subprotocol: str | None = None,
        extensions: str = "",
        codec: JSONCodec = default_codec,
    ) -> None:
        self._native = native
        self._codec = codec
        self._closed_msg: WSMessage | None = None
        self.subprotocol = subprotocol or None
        self.extensions = extensions

    @property
    def closed(self) -> bool:
        return self._closed_msg is not None or self._native.closed

    @property
    def close_code(self) -> int | None:
        if self._closed_msg is not None:
            return self._closed_msg.close_code
        return self._native.close_code or None

    def _check_open(self) -> None:
        if self._closed_msg is not None:
            raise WebSocketClosed(self._closed_msg.close_code or 1006, self._closed_msg.reason)

    def _note(self, msg: WSMessage) -> WSMessage:
        if msg.type is WSMsgType.CLOSE:
            self._closed_msg = msg
        return msg

    @staticmethod
    def _expect(msg: WSMessage, kind: WSMsgType) -> Any:
        if msg.type is WSMsgType.CLOSE:
            raise WebSocketClosed(msg.close_code or 1006, msg.reason)
        if msg.type is WSMsgType.ERROR:
            raise WebSocketError(msg.reason)
        if msg.type is not kind:
            raise WebSocketError(f"expected {kind.name} message, got {msg.type.name}")
        return msg.data


class AsyncWebSocket(_WebSocketBase):
    """An open WebSocket used from asyncio code."""

    __slots__ = ("_bridge", "_pending", "_waiting")

    def __init__(self, native: _core.WebSocket, bridge: LoopBridge, **kw: Any) -> None:
        super().__init__(native, **kw)
        self._bridge = bridge
        #: A native receive whose caller was cancelled (e.g. ``wait_for``):
        #: the next ``receive()`` takes its message, so none is lost.
        self._pending: asyncio.Future[Any] | None = None
        self._waiting = False  # a caller is awaiting ``_pending``

    def _future(self) -> asyncio.Future[Any]:
        return self._bridge.loop.create_future()

    async def receive(self) -> WSMessage:
        """Next message; a CLOSE message once the session ends."""
        if self._closed_msg is not None:
            return self._closed_msg
        if self._waiting:
            # A concurrent receive: the native side reports the error.
            other = self._future()
            self._native.receive(self._bridge.native, other)
            return self._note(WSMessage._from_native(await other))
        fut = self._pending
        if fut is None:
            fut = self._pending = self._future()
            self._native.receive(self._bridge.native, fut)
        # Shielded: cancelling the caller must not cancel the native receive,
        # whose message would otherwise be lost (it stays for the next call).
        self._waiting = True
        try:
            raw = await asyncio.shield(fut)
        except asyncio.CancelledError:
            # The caller was cancelled. The native receive may have completed
            # in the same loop iteration: its message was not delivered to
            # anyone, so it stays pending for the next receive().
            if fut.cancelled():
                self._pending = None
            elif fut.done():
                # Kept for the next call, which re-raises a failure; mark it
                # retrieved so asyncio does not log it if no call follows.
                fut.exception()
            raise
        except BaseException:
            self._pending = None  # the receive's error reached this caller
            raise
        finally:
            self._waiting = False
        self._pending = None
        return self._note(WSMessage._from_native(raw))

    async def receive_text(self) -> str:
        text: str = self._expect(await self.receive(), WSMsgType.TEXT)
        return text

    async def receive_bytes(self) -> bytes:
        data: bytes = self._expect(await self.receive(), WSMsgType.BINARY)
        return data

    async def receive_json(self) -> Any:
        msg = await self.receive()
        if msg.type not in (WSMsgType.TEXT, WSMsgType.BINARY):
            self._expect(msg, WSMsgType.TEXT)
        return msg.json(self._codec)

    async def _send(self, opcode: int, data: str | bytes) -> None:
        self._check_open()
        fut = self._future()
        self._native.send(opcode, data, self._bridge.native, fut)
        await fut

    async def send_text(self, data: str) -> None:
        await self._send(WSMsgType.TEXT, data)

    async def send_bytes(self, data: bytes | bytearray | memoryview) -> None:
        await self._send(WSMsgType.BINARY, bytes(data) if not isinstance(data, bytes) else data)

    async def send_json(self, obj: Any, *, binary: bool = False) -> None:
        payload = self._codec.dumps(obj)
        if binary:
            await self._send(WSMsgType.BINARY, payload)
        else:
            await self._send(WSMsgType.TEXT, payload.decode("utf-8"))

    async def ping(self, payload: bytes = b"") -> None:
        await self._send(WSMsgType.PING, payload)

    async def close(self, code: int = CloseCode.NORMAL, reason: str = "") -> None:
        if self._native.closed:
            return
        fut = self._future()
        self._native.close(int(code), reason, self._bridge.native, fut)
        await fut
        # Drain until the peer's close frame (bounded natively by close_timeout).
        while self._closed_msg is None:
            msg = await self.receive()
            if msg.type is WSMsgType.ERROR:
                break

    def abort(self) -> None:
        self._native.abort()

    def __aiter__(self) -> AsyncIterator[WSMessage]:
        return self._iterate()

    async def _iterate(self) -> AsyncIterator[WSMessage]:
        while True:
            msg = await self.receive()
            if msg.type in (WSMsgType.CLOSE, WSMsgType.ERROR):
                return
            yield msg

    async def __aenter__(self) -> AsyncWebSocket:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()


class SyncWebSocket(_WebSocketBase):
    """An open WebSocket used from blocking code (any thread)."""

    __slots__ = ()

    def receive(self) -> WSMessage:
        if self._closed_msg is not None:
            return self._closed_msg
        return self._note(WSMessage._from_native(self._native.receive_sync()))

    def receive_text(self) -> str:
        text: str = self._expect(self.receive(), WSMsgType.TEXT)
        return text

    def receive_bytes(self) -> bytes:
        data: bytes = self._expect(self.receive(), WSMsgType.BINARY)
        return data

    def receive_json(self) -> Any:
        msg = self.receive()
        if msg.type not in (WSMsgType.TEXT, WSMsgType.BINARY):
            self._expect(msg, WSMsgType.TEXT)
        return msg.json(self._codec)

    def _send(self, opcode: int, data: str | bytes) -> None:
        self._check_open()
        self._native.send_sync(opcode, data)

    def send_text(self, data: str) -> None:
        self._send(WSMsgType.TEXT, data)

    def send_bytes(self, data: bytes | bytearray | memoryview) -> None:
        self._send(WSMsgType.BINARY, bytes(data) if not isinstance(data, bytes) else data)

    def send_json(self, obj: Any, *, binary: bool = False) -> None:
        payload = self._codec.dumps(obj)
        self._send(WSMsgType.BINARY if binary else WSMsgType.TEXT, payload if binary else payload.decode("utf-8"))

    def ping(self, payload: bytes = b"") -> None:
        self._send(WSMsgType.PING, payload)

    def close(self, code: int = CloseCode.NORMAL, reason: str = "") -> None:
        if self._native.closed:
            return
        self._native.close_sync(int(code), reason)
        while self._closed_msg is None:
            msg = self.receive()
            if msg.type is WSMsgType.ERROR:
                break

    def abort(self) -> None:
        self._native.abort()

    def __iter__(self) -> Iterator[WSMessage]:
        while True:
            msg = self.receive()
            if msg.type in (WSMsgType.CLOSE, WSMsgType.ERROR):
                return
            yield msg

    def __enter__(self) -> SyncWebSocket:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
