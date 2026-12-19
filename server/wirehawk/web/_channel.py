"""Async and blocking views of one native request exchange."""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from typing import Any, Protocol

from wirehawk import _core
from wirehawk._runtime.bridge import LoopBridge

__all__ = ["AsyncChannel", "NativeExchange", "SyncChannel"]

HeaderList = Sequence[tuple[str, str]]


class NativeExchange(Protocol):
    """Typed view of the native ``_core.Exchange`` (one request/response on a connection)."""

    @property
    def method(self) -> str: ...
    @property
    def target(self) -> str: ...
    @property
    def scheme(self) -> str: ...
    @property
    def authority(self) -> str: ...
    @property
    def version(self) -> str: ...  # "1.0", "1.1", "2" or "3"
    @property
    def headers(self) -> list[tuple[str, str]]: ...
    @property
    def content_length(self) -> int: ...  # -1: unknown
    @property
    def keep_alive(self) -> bool: ...
    @property
    def remote(self) -> tuple[str, int]: ...
    @property
    def tls(self) -> Any: ...
    @property
    def upgrade(self) -> bool: ...
    @property
    def protocol(self) -> str: ...  # :protocol of an extended CONNECT
    @property
    def body_complete(self) -> bool: ...

    def take_body(self) -> bytes: ...
    def respond(self, status: int, headers: HeaderList, body: Any) -> None: ...
    def read(self, bridge: Any, future: asyncio.Future[bytes]) -> None: ...
    def read_sync(self) -> bytes: ...
    def start_response(self, status: int, headers: HeaderList, bridge: Any, future: asyncio.Future[None]) -> None: ...
    def start_response_sync(self, status: int, headers: HeaderList) -> None: ...
    def write(self, data: bytes, bridge: Any, future: asyncio.Future[None]) -> None: ...
    def write_sync(self, data: bytes) -> None: ...
    def finish(self, trailers: HeaderList, bridge: Any, future: asyncio.Future[None]) -> None: ...
    def finish_sync(self, trailers: HeaderList) -> None: ...
    def accept_websocket(self, headers: HeaderList, options: Any, bridge: Any, future: asyncio.Future[Any]) -> None: ...
    def accept_websocket_sync(self, headers: HeaderList, options: _core.WsOptions) -> _core.WebSocket: ...
    def abort(self) -> None: ...


class AsyncChannel:
    """Exchange operations completing on the event loop."""

    __slots__ = ("_bridge", "_ex", "_loop", "_native", "_pending_read", "_reading", "started")

    is_async = True

    def __init__(self, ex: NativeExchange, bridge: LoopBridge) -> None:
        self._ex = ex
        self._bridge = bridge
        self._native = bridge.native
        self._loop = bridge.loop
        self.started = False  # a response head was (or is being) sent
        #: A native body read whose caller was cancelled: the next read() takes its chunk.
        self._pending_read: asyncio.Future[bytes] | None = None
        self._reading = False  # a caller is awaiting ``_pending_read``

    @property
    def exchange(self) -> NativeExchange:
        return self._ex

    def respond(self, status: int, headers: HeaderList, body: Any) -> None:
        """Send a complete response (fire-and-forget; errors surface as aborted connections)."""
        self.started = True
        self._ex.respond(status, headers, body)

    async def read(self) -> bytes:
        if self._reading:
            # A concurrent read: let the native side report it.
            other: asyncio.Future[bytes] = self._loop.create_future()
            self._ex.read(self._native, other)
            return await other
        fut = self._pending_read
        if fut is None:
            fut = self._pending_read = self._loop.create_future()
            self._ex.read(self._native, fut)
        # Shielded: cancelling the caller (wait_for, ...) must not lose the
        # chunk the native read delivers; the next read() picks it up.
        self._reading = True
        try:
            return await asyncio.shield(fut)
        finally:
            self._reading = False
            if fut.done():
                self._pending_read = None

    async def start(self, status: int, headers: HeaderList) -> None:
        self.started = True
        fut: asyncio.Future[None] = self._loop.create_future()
        self._ex.start_response(status, headers, self._native, fut)
        await fut

    async def write(self, data: bytes) -> None:
        fut: asyncio.Future[None] = self._loop.create_future()
        self._ex.write(data, self._native, fut)
        await fut

    async def finish(self, trailers: HeaderList | None = None) -> None:
        fut: asyncio.Future[None] = self._loop.create_future()
        self._ex.finish(trailers or [], self._native, fut)
        await fut

    async def accept_websocket(self, headers: HeaderList, options: _core.WsOptions) -> _core.WebSocket:
        self.started = True
        fut: asyncio.Future[_core.WebSocket] = self._loop.create_future()
        self._ex.accept_websocket(headers, options, self._native, fut)
        return await fut

    def abort(self) -> None:
        self._ex.abort()


class SyncChannel:
    """Blocking exchange operations (any thread; the GIL is released while waiting)."""

    __slots__ = ("_ex", "started")

    is_async = False

    def __init__(self, ex: NativeExchange) -> None:
        self._ex = ex
        self.started = False

    @property
    def exchange(self) -> NativeExchange:
        return self._ex

    def respond(self, status: int, headers: HeaderList, body: Any) -> None:
        self.started = True
        self._ex.respond(status, headers, body)

    def read(self) -> bytes:
        return self._ex.read_sync()

    def start(self, status: int, headers: HeaderList) -> None:
        self.started = True
        self._ex.start_response_sync(status, headers)

    def write(self, data: bytes) -> None:
        self._ex.write_sync(data)

    def finish(self, trailers: HeaderList | None = None) -> None:
        self._ex.finish_sync(trailers or [])

    def accept_websocket(self, headers: HeaderList, options: _core.WsOptions) -> _core.WebSocket:
        self.started = True
        return self._ex.accept_websocket_sync(headers, options)

    def abort(self) -> None:
        self._ex.abort()
