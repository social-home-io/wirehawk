"""Async and blocking views of one native request exchange."""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from typing import Any

from wirehawk import _core
from wirehawk._runtime.bridge import LoopBridge

__all__ = ["AsyncChannel", "SyncChannel"]

HeaderList = Sequence[tuple[str, str]]


class AsyncChannel:
    """Exchange operations completing on the event loop."""

    __slots__ = (
        "_bridge",
        "_ex",
        "_loop",
        "_native",
        "_pending_read",
        "_reading",
        "aborted",
        "finished",
        "prepare_state",
        "released",
        "response",
        "started",
    )

    is_async = True

    def __init__(self, ex: _core.Exchange, bridge: LoopBridge) -> None:
        self._ex = ex
        self._bridge = bridge
        self._native = bridge.native
        self._loop = bridge.loop
        self.started = False  # a response head was (or is being) sent
        self.aborted = False  # dropped without (finishing) a response: nothing more is sent
        self.released = False  # dispatch is over, including access logging cleanup
        self.finished = False  # the complete response was handed over: too late to abort
        #: A native body read whose caller was cancelled: the next read() takes its chunk.
        self._pending_read: asyncio.Future[bytes] | None = None
        self._reading = False  # a caller is awaiting ``_pending_read``
        #: (response, state) of the on_response_prepare step (see response.py).
        self.prepare_state: tuple[Any, int] | None = None
        #: The response whose head was sent (see response.py): the access log reports it.
        self.response: Any = None

    @property
    def exchange(self) -> _core.Exchange:
        return self._ex

    def respond(self, status: int, headers: HeaderList, body: Any) -> None:
        """Send a complete response (fire-and-forget; errors surface as aborted connections)."""
        self.started = True
        self._ex.respond(status, headers, body)  # raises on an invalid status / header: not finished
        self.finished = True

    async def respond_logged(self, status: int, headers: HeaderList, body: Any) -> None:
        self.started = True
        fut: asyncio.Future[None] = self._loop.create_future()
        self._ex.respond_logged(status, headers, body, self._native, fut)
        await fut
        self.finished = True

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
            chunk = await asyncio.shield(fut)
        except asyncio.CancelledError:
            # The caller was cancelled; a chunk delivered in the same loop
            # iteration reached no one, so it stays for the next read().
            if fut.cancelled():
                self._pending_read = None
            elif fut.done():
                # Kept for the next call, which re-raises a failure; mark it
                # retrieved so asyncio does not log it if no call follows.
                fut.exception()
            raise
        except BaseException:
            self._pending_read = None  # the read's error reached this caller
            raise
        finally:
            self._reading = False
        self._pending_read = None
        return chunk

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
        self.finished = True

    async def accept_websocket(self, headers: HeaderList, options: _core.WsOptions) -> _core.WebSocket:
        self.started = True
        fut: asyncio.Future[_core.WebSocket] = self._loop.create_future()
        self._ex.accept_websocket(headers, options, self._native, fut)
        return await fut

    def abort(self, connection: bool = False) -> None:
        self.aborted = True
        self._ex.abort(connection)


class SyncChannel:
    """Blocking exchange operations (any thread; the GIL is released while waiting)."""

    __slots__ = ("_aborted", "_ex", "_finished", "_parent", "_prepare_state", "_released", "_response", "_started")

    is_async = False

    def __init__(self, ex: _core.Exchange, parent: AsyncChannel | None = None) -> None:
        self._ex = ex
        #: The async channel of the same exchange (a sync handler behind async
        #: middlewares): its start, abort and completion state is shared with it.
        self._parent = parent
        self._started = False
        self._aborted = False
        self._finished = False
        self._released = False
        self._prepare_state: tuple[Any, int] | None = None
        self._response: Any = None

    @property
    def exchange(self) -> _core.Exchange:
        return self._ex

    @property
    def released(self) -> bool:
        return self._released if self._parent is None else self._parent.released

    @released.setter
    def released(self, value: bool) -> None:
        if self._parent is None:
            self._released = value
        else:
            self._parent.released = value

    @property
    def response(self) -> Any:
        """The response whose head was sent, through this view or the async request it belongs to."""
        return self._response if self._parent is None else self._parent.response

    @response.setter
    def response(self, value: Any) -> None:
        if self._parent is None:
            self._response = value
        else:
            self._parent.response = value

    @property
    def prepare_state(self) -> tuple[Any, int] | None:
        """(response, state) of the on_response_prepare step (see response.py), shared with the async request.

        A hook that failed on this view must not run again (and the response
        go out) when the async request sends the same response.
        """
        return self._prepare_state if self._parent is None else self._parent.prepare_state

    @prepare_state.setter
    def prepare_state(self, value: tuple[Any, int] | None) -> None:
        if self._parent is None:
            self._prepare_state = value
        else:
            self._parent.prepare_state = value

    @property
    def started(self) -> bool:
        """A response head was (or is being) sent, through this view or the async request it belongs to."""
        return self._started or (self._parent is not None and self._parent.started)

    @started.setter
    def started(self, value: bool) -> None:
        self._started = value
        if value and self._parent is not None:
            self._parent.started = True

    @property
    def aborted(self) -> bool:
        """Dropped without (finishing) a response, through this view or the async request it belongs to."""
        return self._aborted or (self._parent is not None and self._parent.aborted)

    @aborted.setter
    def aborted(self, value: bool) -> None:
        self._aborted = value
        if value and self._parent is not None:
            self._parent.aborted = True

    @property
    def finished(self) -> bool:
        """The complete response was handed over (through this view or the async request)."""
        return self._finished or (self._parent is not None and self._parent.finished)

    @finished.setter
    def finished(self, value: bool) -> None:
        self._finished = value
        if value and self._parent is not None:
            self._parent.finished = True

    def respond(self, status: int, headers: HeaderList, body: Any) -> None:
        self.started = True
        self._ex.respond(status, headers, body)  # raises on an invalid status / header: not finished
        self.finished = True

    def respond_logged(self, status: int, headers: HeaderList, body: Any) -> None:
        self.started = True
        self._ex.respond_logged_sync(status, headers, body)
        self.finished = True

    def read(self) -> bytes:
        return self._ex.read_sync()

    def start(self, status: int, headers: HeaderList) -> None:
        self.started = True
        self._ex.start_response_sync(status, headers)

    def write(self, data: bytes) -> None:
        self._ex.write_sync(data)

    def finish(self, trailers: HeaderList | None = None) -> None:
        self._ex.finish_sync(trailers or [])
        self.finished = True

    def accept_websocket(self, headers: HeaderList, options: _core.WsOptions) -> _core.WebSocket:
        self.started = True
        return self._ex.accept_websocket_sync(headers, options)

    def abort(self, connection: bool = False) -> None:
        self.aborted = True
        self._ex.abort(connection)
