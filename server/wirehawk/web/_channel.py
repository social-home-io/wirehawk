"""Async and blocking views of one native request exchange."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from wirehawk import _core
from wirehawk._runtime.bridge import LoopBridge

__all__ = ["AsyncChannel", "SyncChannel"]

HeaderList = Sequence[tuple[str, str]]


class AsyncChannel:
    """Exchange operations completing on the event loop."""

    __slots__ = ("_bridge", "_ex", "_loop", "_native", "started")

    is_async = True

    def __init__(self, ex: _core.Exchange, bridge: LoopBridge) -> None:
        self._ex = ex
        self._bridge = bridge
        self._native = bridge.native
        self._loop = bridge.loop
        self.started = False  # a response head was (or is being) sent

    @property
    def exchange(self) -> _core.Exchange:
        return self._ex

    def respond(self, status: int, headers: HeaderList, body: Any) -> None:
        """Send a complete response (fire-and-forget; errors surface as aborted connections)."""
        self.started = True
        self._ex.respond(status, headers, body)

    async def read(self) -> bytes:
        fut = self._loop.create_future()
        self._ex.read(self._native, fut)
        return await fut

    async def start(self, status: int, headers: HeaderList) -> None:
        self.started = True
        fut = self._loop.create_future()
        self._ex.start_response(status, headers, self._native, fut)
        await fut

    async def write(self, data: bytes) -> None:
        fut = self._loop.create_future()
        self._ex.write(data, self._native, fut)
        await fut

    async def finish(self, trailers: HeaderList | None = None) -> None:
        fut = self._loop.create_future()
        self._ex.finish(trailers or [], self._native, fut)
        await fut

    async def accept_websocket(self, headers: HeaderList, options: _core.WsOptions) -> _core.WebSocket:
        self.started = True
        fut = self._loop.create_future()
        self._ex.accept_websocket(headers, options, self._native, fut)
        return await fut

    def abort(self) -> None:
        self._ex.abort()


class SyncChannel:
    """Blocking exchange operations (any thread; the GIL is released while waiting)."""

    __slots__ = ("_ex", "started")

    is_async = False

    def __init__(self, ex: _core.Exchange) -> None:
        self._ex = ex
        self.started = False

    @property
    def exchange(self) -> _core.Exchange:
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
