"""WebSocket sessions shared by the client and the server (sync and async)."""

from __future__ import annotations

import asyncio
import weakref
from collections.abc import AsyncIterator, Callable, Collection, Iterator
from dataclasses import dataclass
from enum import IntEnum
from typing import TYPE_CHECKING, Any

from . import _core
from ._checks import check_duration
from ._origin import canonical_origin, shown
from ._runtime.bridge import wait_kept
from .exceptions import WebSocketClosed, WebSocketError
from .json import JSONCodec, default_codec

if TYPE_CHECKING:
    from ._runtime import LoopBridge

__all__ = [
    "AsyncWebSocket",
    "CloseCode",
    "SyncWebSocket",
    "WSMessage",
    "WebSocket",
    "WSMsgType",
    "WebSocketConfig",
    "validate_close",
]


class WSMsgType(IntEnum):
    """Type of a :class:`WSMessage` (aiohttp-compatible names and values where they exist)."""

    TEXT = 1
    BINARY = 2
    #: The closing handshake ended the session (first terminal message).
    CLOSE = 8
    PING = 9
    PONG = 10
    #: ``close()`` started elsewhere (another task or thread) while this receive waited.
    CLOSING = 0x100
    #: Any receive after the session's CLOSE was delivered.
    CLOSED = 0x101
    #: A misuse such as two concurrent ``receive()`` calls; see ``exception()``.
    ERROR = -1


#: Receives answered CLOSING / CLOSED before the next one raises WebSocketClosed (aiohttp: 5).
_ENDED_READS_LIMIT = 5
#: Messages an ``AsyncWebSocket`` receives or sends in a row without waiting before other tasks get a turn.
_MAX_AT_ONCE = 32
#: Receive timeouts above this (seconds, ~31 years) wait without a limit.
_MAX_TIMEOUT = 1e9

#: Message types that end ``async for`` / ``for`` iteration.
_TERMINAL = frozenset({WSMsgType.CLOSE, WSMsgType.CLOSING, WSMsgType.CLOSED, WSMsgType.ERROR})


class CloseCode(IntEnum):
    """Registered close codes (RFC 6455 7.4.1). Applications may also send 3000-4999."""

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
    BAD_GATEWAY = 1014


#: Codes an endpoint may put in a close frame (RFC 6455 7.4): 1004, 1005,
#: 1006 and 1015 are reserved and never sent.
_SENDABLE_CODES = frozenset({1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014})


def validate_close(code: int, reason: str | bytes = "") -> str:
    """Check a close code and reason (RFC 6455 5.5.1, 7.4); return the reason as text.

    Raises ``ValueError`` for a reserved or out-of-range code (only the codes
    above and 3000-4999 may be sent) and for a reason that is not UTF-8 or
    longer than 123 bytes once encoded.
    """
    if isinstance(code, bool) or not isinstance(code, int):
        raise TypeError("close code must be an int")
    if code not in _SENDABLE_CODES and not 3000 <= code <= 4999:
        raise ValueError(f"invalid WebSocket close code {code}: use 1000-1003, 1007-1014 or 3000-4999")
    if isinstance(reason, bytes | bytearray | memoryview):
        raw = bytes(reason)
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("close reason must be valid UTF-8") from None
    else:
        text = reason
        try:
            raw = text.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("close reason must be valid UTF-8") from None
    if len(raw) > 123:
        raise ValueError(f"close reason is {len(raw)} bytes of UTF-8; at most 123 are allowed")
    return text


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
        if t is WSMsgType.CLOSING:
            return _CLOSING
        return cls(t, data)


_CLOSING = WSMessage(WSMsgType.CLOSING, None)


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


#: Entries of ``WebSocketConfig.allowed_origins`` that are no origins themselves.
_ANY_ORIGIN = "*"
_SAME_ORIGIN = "same-origin"


def _normalize_origin(origin: str) -> str:
    value = _canonical_origin(origin)
    if value in (_ANY_ORIGIN, _SAME_ORIGIN):
        return value
    if "*" in value:
        raise ValueError(f"invalid origin {shown(origin)}: patterns are not supported, only '*' alone for every origin")
    if value == "null":  # what sandboxed frames and file: pages send
        return value
    try:
        return canonical_origin(origin.strip())
    except ValueError as exc:
        raise ValueError(f"invalid origin {shown(origin)}: {exc}") from None


@dataclass(frozen=True, slots=True, kw_only=True)
class WebSocketConfig:
    """Limits, keepalive and compression for WebSocket sessions."""

    max_message_size: int = 4 * 1024 * 1024
    #: Inbound messages buffered ahead of ``receive()`` before reading pauses.
    #: It goes on once no more than half of either limit is left.
    max_queue: int = 32
    #: Inbound bytes buffered ahead of ``receive()`` before reading pauses.
    max_queue_bytes: int = 4 * 1024 * 1024
    #: Abort the connection when one write takes longer than this; ``None`` or
    #: 0: no limit. It covers the whole write (one message, or up to 64 queued
    #: ones at once), also while the peer reads some of it: allow enough time
    #: for the largest messages on a slow connection. A server's WebSocket over
    #: HTTP/2 or HTTP/3 also ends when the peer takes nothing for
    #: ``ServerTimeouts.write``, whatever is set here. Every waiting send fails
    #: at once; over HTTP/2 and HTTP/3 the connection may keep the buffers of
    #: that write until it has done with the stream. All durations must be
    #: finite.
    write_timeout: float | None = 30.0
    #: Cap on inflated / compressed size per message (0 disables).
    max_decompressed_ratio: int = 0
    #: Send a ping this long after the start and after each answered ping
    #: (seconds; ``None`` or 0 disables keepalive)...
    ping_interval: float | None = 20.0
    #: ...and fail the session with close code 1011 when no pong follows
    #: within this many seconds (a dead peer). They count from the moment the
    #: ping is due, also while it waits behind a stalled write; pongs that
    #: arrive before it went out don't answer it. aiohttp's ``heartbeat=30``
    #: is ``ping_interval=30, ping_timeout=15``.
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
    #: ``Origin`` header names another origin is refused with 403; for requests
    #: without ``Origin`` see ``require_origin``. The entry ``"same-origin"``
    #: allows the server's own origin, ``Request.public_origin``: behind a
    #: proxy that ends TLS, set ``ServerConfig.public_origin`` or
    #: ``forwarded_origin``. ``{"*"}`` allows
    #: every origin; there are no other patterns. Origins are
    #: normalized (lower case, IDNA, no default port). ``None`` (the default) allows every origin in ``ServerConfig``,
    #: and in the config of one WebSocket it means what ``ServerConfig`` says.
    #: Browsers send cookies with cross-site WebSocket handshakes, so
    #: cookie-authenticated endpoints must set this or check
    #: ``request.headers["Origin"]`` themselves.
    allowed_origins: Collection[str] | None = None
    #: Server only (the client ignores it): refuse a handshake without exactly
    #: one ``Origin`` with 403. Browsers always send it, other clients
    #: usually don't, and can send any: this doesn't replace authentication.
    #: Which origins may connect is up to ``allowed_origins`` alone. ``None``
    #: (the default) means ``False`` in ``ServerConfig``, and in the config of
    #: one WebSocket what ``ServerConfig`` says.
    require_origin: bool | None = None

    def __post_init__(self) -> None:
        if self.allowed_origins is not None:
            # Only the types in the errors: an origin could hold credentials.
            if isinstance(self.allowed_origins, (str, bytes)) or not isinstance(self.allowed_origins, Collection):
                raise TypeError(
                    f"allowed_origins must be a collection of strings, not {type(self.allowed_origins).__name__}"
                )
            for origin in self.allowed_origins:
                if not isinstance(origin, str):
                    raise TypeError(f"allowed_origins: expected a string, got {type(origin).__name__}")
            origins = frozenset(_normalize_origin(o) for o in self.allowed_origins)
            object.__setattr__(self, "allowed_origins", origins)
        if self.require_origin is not None and not isinstance(self.require_origin, bool):
            raise TypeError(f"require_origin must be a bool or None, not {type(self.require_origin).__name__}")
        for name in ("server_max_window_bits", "client_max_window_bits"):
            if not 9 <= getattr(self, name) <= 15:
                raise ValueError(f"{name} must be within 9..15")
        if self.max_message_size < 0 or self.max_queue < 1 or self.max_queue_bytes < 0:
            raise ValueError("invalid max_message_size / max_queue / max_queue_bytes")
        if self.max_decompressed_ratio < 0:
            raise ValueError("max_decompressed_ratio must be >= 0")
        for name in ("write_timeout", "ping_interval"):
            value = getattr(self, name)
            if value is not None:
                check_duration(name, value, allow_zero=True)
        check_duration("ping_timeout", self.ping_timeout)
        check_duration("close_timeout", self.close_timeout, allow_zero=True)

    def origin_allowed(self, origin: str | None, *, public_origin: str | None = None) -> bool:
        """Whether a handshake with this ``Origin`` header value may proceed (``None``: it has none).

        ``public_origin``: what the entry ``"same-origin"`` stands for. Without it, that entry allows nothing.
        """
        if self.require_origin and not (origin and origin.strip()):
            return False
        allowed = self.allowed_origins
        if allowed is None or origin is None or _ANY_ORIGIN in allowed:
            return True
        value = _canonical_origin(origin)
        if value == _SAME_ORIGIN:  # the entry's name, not an origin
            return False
        if value in allowed:
            return True
        return _SAME_ORIGIN in allowed and public_origin is not None and value == _canonical_origin(public_origin)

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


def _utf8(data: bytes | bytearray | memoryview) -> bytes:
    """The payload of a text message that is already encoded, checked to be UTF-8 (RFC 6455 5.6)."""
    if not isinstance(data, bytes):
        if not isinstance(data, (bytearray, memoryview)):
            raise TypeError("send_text expects str, bytes, bytearray or memoryview")
        data = bytes(data)
    # ASCII, as most JSON is, takes one scan and no copy. Anything else is decoded once to check it.
    if not bytes.isascii(data):
        try:
            bytes.decode(data, "utf-8")
        except UnicodeDecodeError as e:
            raise ValueError(f"text message is not valid UTF-8: {e.reason} at byte {e.start}") from None
    return data


class WebSocket:
    """The common base of :class:`AsyncWebSocket` and :class:`SyncWebSocket`: an open WebSocket session.

    It holds the form-neutral state: :attr:`subprotocol`, :attr:`extensions`,
    :attr:`closed`, :attr:`close_code`, :attr:`close_reason` and
    :meth:`exception`. Sending, receiving and closing are awaited on
    ``AsyncWebSocket`` and block on ``SyncWebSocket``, so they live only
    there. Use ``WebSocket`` in annotations that accept either form; the
    client and the server create the sessions, and it cannot be instantiated.
    """

    __slots__ = (
        "_aborted",
        "_closed_msg",
        "_closing",
        "_codec",
        "_ended_reads",
        "_exception",
        "_native",
        "_on_end",
        "extensions",
        "subprotocol",
    )

    def __init__(
        self,
        native: _core.WebSocket,
        *,
        subprotocol: str | None = None,
        extensions: str = "",
        codec: JSONCodec = default_codec,
    ) -> None:
        if type(self) is WebSocket:
            raise TypeError(
                "WebSocket is the common base of the two WebSocket forms; use AsyncWebSocket (asyncio) "
                "or SyncWebSocket (blocking)"
            )
        self._native = native
        self._codec = codec
        #: The CLOSE message once delivered; later receives answer CLOSED.
        self._closed_msg: WSMessage | None = None
        self._closing = False  # close() started on this side
        self._aborted = False
        self._ended_reads = 0  # receives answered CLOSING / CLOSED
        self._exception: BaseException | None = None
        #: The client's method that lets go of this socket, called once when it has ended.
        self._on_end: weakref.WeakMethod[Callable[[WebSocket], None]] | None = None
        self.subprotocol = subprotocol or None
        self.extensions = extensions

    @property
    def closed(self) -> bool:
        """True once ``close()`` started, the peer closed, or the connection ended."""
        return self._closing or self._aborted or self._closed_msg is not None or self._native.closed

    @property
    def close_code(self) -> int | None:
        """The close code (the peer's once its close frame arrived); ``None`` while open."""
        if self._closed_msg is not None:
            return self._closed_msg.close_code
        return self._native.close_code or (1006 if self._aborted else None)

    @property
    def close_reason(self) -> str | None:
        """The close reason matching ``close_code`` (the peer's, ours, or the failure); ``None`` while open."""
        if self._closed_msg is not None:
            return self._closed_msg.reason
        reason = self._native.close_reason
        return "" if reason is None and self._aborted else reason

    def abort(self) -> None:
        """Drop the connection at once, with what is not written yet (no closing handshake)."""
        self._aborted = True
        self._native.abort()
        self._ended()

    def set_max_message_size(self, size: int) -> None:
        """Change ``WebSocketConfig.max_message_size`` for this session (bytes; 0: no limit).

        It applies when the I/O thread parses a frame, including buffered
        frames it has not parsed yet. Messages the peer
        sends once it has seen a message sent after this call are under the
        new limit. Start a session that logs in by message with a small limit,
        and raise it before you answer the login. Nothing waits, so the call
        is the same in both forms. On a session that has ended it does nothing.
        """
        if isinstance(size, bool) or not isinstance(size, int):
            raise TypeError(f"size must be an int, not {type(size).__name__}")
        if size < 0:
            raise ValueError("size must be >= 0 (0: no limit)")
        if size >= 2**64:
            raise ValueError("size must fit in an unsigned 64-bit integer")
        self._native.set_max_message_size(size)

    def exception(self) -> BaseException | None:
        """The error that ended or disturbed the session, or ``None``.

        A protocol violation, an oversized message (1009), a missed pong
        (1011) or a dropped connection (1006) ends the session with a CLOSE
        message; this then returns a ``WebSocketError`` naming the cause.
        ``abort()`` and orderly closes from either side are not errors.
        """
        if self._exception is None:
            failure = self._native.failure
            if failure is not None:
                self._exception = WebSocketError(failure)
        return self._exception

    def _check_open(self) -> None:
        if self._closed_msg is not None:
            raise WebSocketClosed(self._closed_msg.close_code or 1006, self._closed_msg.reason)

    def _after_close(self) -> WSMessage | None:
        """What receive() answers without reading: CLOSED after CLOSE, CLOSING during our close().

        Like aiohttp, the fifth such receive raises ``WebSocketClosed``: a
        loop that only checks for CLOSE ends instead of spinning forever.
        """
        msg = self._closed_msg
        if msg is None and not self._closing:
            return None
        self._ended_reads += 1
        if self._ended_reads >= _ENDED_READS_LIMIT:
            if msg is None:
                raise WebSocketClosed(self._native.close_code or 1000, "closing")
            raise WebSocketClosed(msg.close_code or 1006, msg.reason)
        if msg is not None:
            return WSMessage(WSMsgType.CLOSED, None, msg.close_code, msg.reason)
        return _CLOSING

    def _ended(self) -> None:
        ref, self._on_end = self._on_end, None
        forget = ref() if ref is not None else None
        if forget is not None:
            forget(self)

    def _note(self, msg: WSMessage) -> WSMessage:
        if msg.type is WSMsgType.CLOSE:
            self._closed_msg = msg
            self._ended()
        elif msg.type is WSMsgType.ERROR:
            self._exception = WebSocketError(msg.reason)
        return msg

    @staticmethod
    def _timeout(timeout: float | None) -> float | None:
        """Validate a receive timeout; ``inf`` and anything beyond ~31 years mean no limit."""
        if timeout is None:
            return None
        if not timeout >= 0:  # also true for NaN; an int beyond every float is compared without a conversion
            raise ValueError("timeout must be >= 0 or None")
        return None if timeout > _MAX_TIMEOUT else float(timeout)

    @staticmethod
    def _expect(msg: WSMessage, kind: WSMsgType) -> Any:
        if msg.type in (WSMsgType.CLOSE, WSMsgType.CLOSED):
            raise WebSocketClosed(msg.close_code or 1006, msg.reason)
        if msg.type is WSMsgType.CLOSING:
            raise WebSocketClosed(1000, "closing")
        if msg.type is WSMsgType.ERROR:
            raise WebSocketError(msg.reason)
        if msg.type is not kind:
            raise WebSocketError(f"expected {kind.name} message, got {msg.type.name}")
        return msg.data

    def _json(self, msg: WSMessage) -> Any:
        if msg.type not in (WSMsgType.TEXT, WSMsgType.BINARY):
            self._expect(msg, WSMsgType.TEXT)
        return msg.json(self._codec)


class AsyncWebSocket(WebSocket):
    """An open WebSocket used from asyncio code.

    Any number of tasks may call the ``send_*`` methods concurrently: each
    message is queued whole on the connection's I/O thread and written as one
    frame, so messages never interleave, and the messages of one sender keep
    their order. A send waits for the write only if much is queued already, so
    a lost connection may show with the next one. One task at a time receives.
    """

    # Each method deletes its future at the end: the future holds the error, and
    # the error's traceback the method's frame and those of its callers, which
    # would stay until the garbage collector runs.

    __slots__ = ("_at_once", "_bridge", "_pending", "_waiting")

    def __init__(self, native: _core.WebSocket, bridge: LoopBridge, **kw: Any) -> None:
        super().__init__(native, **kw)
        self._bridge = bridge
        #: A native receive whose caller gave up (timeout, ``wait_for``,
        #: cancellation): the next ``receive()`` takes its message, so none is lost.
        self._pending: asyncio.Future[Any] | None = None
        self._waiting = False  # a caller is awaiting ``_pending``
        self._at_once = 0  # receives and sends in a row that didn't wait

    def _future(self) -> asyncio.Future[Any]:
        return self._bridge.loop.create_future()

    async def receive(self, timeout: float | None = None) -> WSMessage:
        """Next message: TEXT/BINARY, then CLOSE once the session ends, then CLOSED.

        ``timeout`` (seconds) raises ``TimeoutError`` (``asyncio.TimeoutError``)
        if nothing arrives in time; the socket stays usable and a message
        arriving at that moment is kept for the next call. Returns CLOSING if
        ``close()`` runs in another task meanwhile.

        The fifth receive answered CLOSING/CLOSED raises ``WebSocketClosed``.
        """
        timeout = self._timeout(timeout)
        if self._at_once >= _MAX_AT_ONCE:  # messages that come as fast as they are read must not starve the loop
            self._at_once = 0
            await asyncio.sleep(0)
        done = self._after_close()
        if done is not None:
            await asyncio.sleep(0)  # a loop polling a closed socket must not starve the event loop
            return done
        if self._waiting:
            # A concurrent receive: the native side reports the error.
            other = self._future()
            self._native.receive(self._bridge.native, other)
            try:
                return self._note(WSMessage._from_native(await other))
            finally:
                del other
        fut = self._pending
        if fut is None:
            raw = self._native.take()
            if raw is not None:
                self._at_once += 1
                return self._note(WSMessage._from_native(raw))
            self._at_once = 0
            fut = self._pending = self._future()
            self._native.receive(self._bridge.native, fut)
        # Kept: cancelling the caller must not cancel the native receive,
        # whose message would otherwise be lost (it stays for the next call).
        self._waiting = True
        try:
            if timeout is None:
                raw = await wait_kept(fut)
            else:
                async with asyncio.timeout(timeout):
                    raw = await wait_kept(fut)
        except (asyncio.CancelledError, TimeoutError):
            # The caller was cancelled or timed out. The native receive may
            # have completed in the same loop iteration: its message was not
            # delivered to anyone, so it stays pending for the next receive().
            if fut.cancelled():
                self._pending = None
            raise
        except BaseException:
            self._pending = None  # the receive's error reached this caller
            raise
        finally:
            self._waiting = False
            del fut
        self._pending = None
        if self._native.ended and raw[0] not in _TERMINAL:  # it was on its way, or kept, when the session was ended
            return await self.receive(timeout)
        return self._note(WSMessage._from_native(raw))

    async def receive_text(self, timeout: float | None = None) -> str:
        text: str = self._expect(await self.receive(timeout), WSMsgType.TEXT)
        return text

    async def receive_bytes(self, timeout: float | None = None) -> bytes:
        data: bytes = self._expect(await self.receive(timeout), WSMsgType.BINARY)
        return data

    async def receive_json(self, timeout: float | None = None) -> Any:
        return self._json(await self.receive(timeout))

    async def _send(self, opcode: int, data: str | bytes) -> None:
        self._check_open()
        if self._native.try_send(opcode, data):
            self._at_once += 1
            if self._at_once >= _MAX_AT_ONCE:  # as in receive()
                self._at_once = 0
                await asyncio.sleep(0)
            return
        await self._send_written(opcode, data)

    async def _send_written(self, opcode: int, data: str | bytes) -> None:
        """Send and wait until it is written, and so is all before it."""
        self._check_open()
        self._at_once = 0
        fut = self._future()
        self._native.send(opcode, data, self._bridge.native, fut)
        try:
            await fut
        finally:
            del fut

    async def send_text(self, data: str | bytes | bytearray | memoryview) -> None:
        """Send a text message: a ``str``, or its UTF-8 encoding.

        Encoded once, the same bytes can go to any number of sockets without
        being encoded again for each. The peer receives a text message either
        way. Bytes that are not UTF-8 raise ``ValueError`` and send nothing.
        """
        await self._send(WSMsgType.TEXT, data if isinstance(data, str) else _utf8(data))

    async def send_bytes(self, data: bytes | bytearray | memoryview) -> None:
        await self._send(WSMsgType.BINARY, bytes(data) if not isinstance(data, bytes) else data)

    async def send_json(self, obj: Any, *, binary: bool = False) -> None:
        payload = self._codec.dumps(obj)
        if binary:
            await self._send(WSMsgType.BINARY, payload)
        else:
            await self._send(WSMsgType.TEXT, _utf8(payload))

    async def ping(self, payload: bytes = b"") -> None:
        await self._send_written(WSMsgType.PING, payload)

    async def close(self, code: int = CloseCode.NORMAL, reason: str | bytes = "") -> None:
        """Send a close frame and wait for the peer's (bounded by ``close_timeout``).

        ``code`` is 1000-1003, 1007-1014 or an application code 3000-4999;
        ``reason`` at most 123 bytes of UTF-8 (``ValueError`` otherwise, even
        when already closed). A ``receive()`` waiting in another task returns
        CLOSING. No-op once closed or closing.
        """
        text = validate_close(int(code), reason)
        if self._closing or self._native.closed:
            if self._native.closed:
                self._ended()
            return
        self._closing = True
        # Wake a receive() waiting in another task first (I/O-thread order):
        # it answers CLOSING, and the peer's close frame comes to the drain below.
        self._native.interrupt_receive()
        fut = None
        try:
            fut = self._future()
            self._native.close(int(code), text, self._bridge.native, fut)
            await fut
            # Drain until the peer's close frame (bounded natively by close_timeout).
            while self._closed_msg is None:
                fut = self._future()
                self._native.receive(self._bridge.native, fut, drain=True)
                msg = WSMessage._from_native(await fut)
                if msg.type is WSMsgType.CLOSE:
                    self._closed_msg = msg
                elif msg.type is WSMsgType.ERROR:
                    break
        finally:
            del fut
            self._ended()

    def __aiter__(self) -> AsyncIterator[WSMessage]:
        return self._iterate()

    async def _iterate(self) -> AsyncIterator[WSMessage]:
        while True:
            msg = await self.receive()
            if msg.type in _TERMINAL:
                return
            yield msg

    async def __aenter__(self) -> AsyncWebSocket:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()


class SyncWebSocket(WebSocket):
    """An open WebSocket used from blocking code (any thread).

    Any number of threads may call the ``send_*`` methods concurrently: each
    message is queued whole on the connection's I/O thread and written as one
    frame, so messages never interleave, and the messages of one sender keep
    their order. A send waits for the write only if much is queued already, so
    a lost connection may show with the next one. One thread at a time receives.
    """

    __slots__ = ()

    def receive(self, timeout: float | None = None) -> WSMessage:
        """Next message: TEXT/BINARY, then CLOSE once the session ends, then CLOSED.

        ``timeout`` (seconds) raises ``TimeoutError`` if nothing arrives in
        time; the socket stays usable and a message arriving at that moment is
        kept for the next call. Returns CLOSING if ``close()`` runs in another
        thread meanwhile.

        The fifth receive answered CLOSING/CLOSED raises ``WebSocketClosed``.
        """
        timeout = self._timeout(timeout)
        done = self._after_close()
        if done is not None:
            return done
        raw = self._native.take()
        if raw is None:
            raw = self._native.receive_sync(timeout)
        if raw is None:
            raise TimeoutError(f"no WebSocket message within {timeout} s")
        if self._native.ended and raw[0] not in _TERMINAL:  # it was on its way when the session was ended
            return self.receive(timeout)
        return self._note(WSMessage._from_native(raw))

    def receive_text(self, timeout: float | None = None) -> str:
        text: str = self._expect(self.receive(timeout), WSMsgType.TEXT)
        return text

    def receive_bytes(self, timeout: float | None = None) -> bytes:
        data: bytes = self._expect(self.receive(timeout), WSMsgType.BINARY)
        return data

    def receive_json(self, timeout: float | None = None) -> Any:
        return self._json(self.receive(timeout))

    def _send(self, opcode: int, data: str | bytes) -> None:
        self._check_open()
        if not self._native.try_send(opcode, data):
            self._native.send_sync(opcode, data)

    def send_text(self, data: str | bytes | bytearray | memoryview) -> None:
        """Send a text message: a ``str``, or its UTF-8 encoding.

        Encoded once, the same bytes can go to any number of sockets without
        being encoded again for each. The peer receives a text message either
        way. Bytes that are not UTF-8 raise ``ValueError`` and send nothing.
        """
        self._send(WSMsgType.TEXT, data if isinstance(data, str) else _utf8(data))

    def send_bytes(self, data: bytes | bytearray | memoryview) -> None:
        self._send(WSMsgType.BINARY, bytes(data) if not isinstance(data, bytes) else data)

    def send_json(self, obj: Any, *, binary: bool = False) -> None:
        payload = self._codec.dumps(obj)
        self._send(WSMsgType.BINARY if binary else WSMsgType.TEXT, payload if binary else _utf8(payload))

    def ping(self, payload: bytes = b"") -> None:
        self._check_open()
        self._native.send_sync(WSMsgType.PING, payload)

    def close(self, code: int = CloseCode.NORMAL, reason: str | bytes = "") -> None:
        """Send a close frame and wait for the peer's (bounded by ``close_timeout``).

        ``code`` is 1000-1003, 1007-1014 or an application code 3000-4999;
        ``reason`` at most 123 bytes of UTF-8 (``ValueError`` otherwise, even
        when already closed). A ``receive()`` waiting in another thread
        returns CLOSING. No-op once closed or closing.
        """
        text = validate_close(int(code), reason)
        if self._closing or self._native.closed:
            if self._native.closed:
                self._ended()
            return
        self._closing = True
        # Wake a receive() waiting in another thread first (I/O-thread order):
        # it answers CLOSING, and the peer's close frame comes to the drain below.
        self._native.interrupt_receive()
        try:
            self._native.close_sync(int(code), text)
            while self._closed_msg is None:
                raw = self._native.receive_sync(None, drain=True)
                assert raw is not None
                msg = WSMessage._from_native(raw)
                if msg.type is WSMsgType.CLOSE:
                    self._closed_msg = msg
                elif msg.type is WSMsgType.ERROR:
                    break
        finally:
            self._ended()

    def __iter__(self) -> Iterator[WSMessage]:
        while True:
            msg = self.receive()
            if msg.type in _TERMINAL:
                return
            yield msg

    def __enter__(self) -> SyncWebSocket:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
