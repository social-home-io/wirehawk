"""Async and blocking views of one native request exchange."""

from __future__ import annotations

import asyncio
import contextlib
import enum
import threading
import weakref
from collections.abc import Callable, Sequence
from concurrent.futures import Future, wait
from time import monotonic
from typing import TYPE_CHECKING, Any

from wirehawk import _core
from wirehawk._runtime.bridge import LoopBridge, wait_kept
from wirehawk.exceptions import ConnectionClosedError, ReadTimeout, WirehawkError

from .context import RequestScope

if TYPE_CHECKING:
    from ._reports import Reports
    from .active import ActiveRequest

__all__ = ["AsyncChannel", "Cancellable", "Loss", "SyncChannel", "take_response"]

HeaderList = Sequence[tuple[str, str]]

#: Seconds after a wait for the connection in which write_ahead() takes chunks. Content that comes slower is
#: written chunk by chunk: it is told at once that its client is gone. Content that never waits by itself
#: gives way to the event loop after that long.
_AHEAD_SECONDS = 0.01
#: How often a thread that waits for the event loop looks whether it still runs.
_LOOP_CHECK_SECONDS = 1.0
#: Held to take :attr:`AsyncChannel.responding`: several threads can answer one request.
_taking = threading.Lock()


def _respond(
    channel: AsyncChannel | SyncChannel, status: int, headers: HeaderList, body: Any, write_timeout: float | None
) -> bool:
    """``False``: another response was started before."""
    bridge = channel.log_bridge
    if bridge is None:
        accepted = channel.exchange.respond(status, headers, body, write_timeout=write_timeout)
    else:
        # The dispatcher may run on a worker and the result arrives on the
        # loop. Publish the future only for the caller that won the claim.
        result: Future[bool] = Future()
        accepted = channel.exchange.respond(status, headers, body, bridge, result.set_result, write_timeout)
        if accepted:
            channel.head_result = result
    if accepted:
        channel.finished = True
    return accepted


def take_response(channel: AsyncChannel | SyncChannel, response: Any) -> bool:
    """Whether the caller is the one ``respond()`` that answers: not if another one does or did.

    The engine decides only when the head is sent. Before that come hooks and
    file reads, in which a second response must not get as far as to disturb the first.
    """
    with _taking:
        if channel.responding is not None or channel.started:
            return False
        channel.responding, channel.claiming = response, False
        return True


def _lost(channel: AsyncChannel | SyncChannel, exc: ConnectionClosedError) -> None:
    """Remember that ``exc`` reports the end of the request's own connection (or stream).

    Weakly: its traceback refers to the channel.
    """
    channel.lost = weakref.ref(exc)


def _read_failed(channel: AsyncChannel | SyncChannel, exc: BaseException) -> None:
    """Remember a failed read of the request's own body: the client is gone, or stopped sending."""
    if isinstance(exc, ConnectionClosedError):
        _lost(channel, exc)
    elif isinstance(exc, ReadTimeout):
        channel.body_timeout = weakref.ref(exc)


class Loss(enum.StrEnum):
    """Why a request lost its connection or stream before its response was handed over.

    The values are what the engine reports (``_core.Exchange.loss``), and the
    text for the log and for the handler's error.
    """

    #: The connection or stream ended, and nothing says who ended it.
    CLOSED = "connection closed"
    #: The client closed or reset it, or stopped sending (an HTTP/1.1 half-close).
    CLIENT = "client disconnected"
    #: The client took none of the response for its write timeout: the server closed.
    WRITE_TIMEOUT = "response write timeout"
    #: The server closed the connection because its listener stops.
    STOPPED = "listener stopped"
    #: The application did, from outside of the handler (:meth:`~wirehawk.web.ActiveRequests.close`).
    ENDED = "ended by the application"

    # Only ``CLIENT`` is the client's leaving. After every other loss the reads and writes of the
    # request keep their own errors (see ``AsyncChannel._ended``).


class Cancellable:
    """The tasks of ``async def`` handlers that are cancelled when their request loses its connection.

    Apart from the dispatcher, so that the engine's hook can hold it.
    """

    __slots__ = ("ended", "stopping", "tasks")

    def __init__(self) -> None:
        #: By exchange: the handlers that did not finish at once, until their exchange is over.
        self.tasks: dict[_core.Exchange, asyncio.Task[None]] = {}
        #: The tasks cancelled because not the client ended their exchange (rare): a read or write of
        #: the exchange that such a task awaits fails by itself instead (:meth:`AsyncChannel._ended`).
        self.ended: dict[_core.Exchange, asyncio.Task[None]] = {}
        #: The server stops: it gives the handlers its grace period, then closes their connections and
        #: cancels them itself. A cancellation from here as well would be a second one, in their cleanup.
        self.stopping = False

    def gone(self, ex: _core.Exchange) -> None:
        """``ex`` lost its connection (on the loop): cancel the task that still owes it the response, once.

        The cancellation names the cause, as the log does.
        """
        if self.stopping:
            return
        task = self.tasks.pop(ex, None)
        if task is None:
            return
        loss = Loss(ex.loss)
        if loss is not Loss.CLIENT:
            self.ended[ex] = task
        task.cancel(loss.value)

    def forget(self, ex: _core.Exchange) -> None:
        """The exchange is over: its task is no longer cancelled for it."""
        self.tasks.pop(ex, None)
        if self.ended:
            self.ended.pop(ex, None)


class AsyncChannel:
    """Exchange operations completing on the event loop.

    Each method deletes its future at the end. The future holds the error, and
    the error's traceback the method's frame and those of its callers: the
    request would stay until the garbage collector runs. An HTTP/3 client gets
    the stream back only when the exchange is released.
    """

    __slots__ = (
        "_ahead_until",
        "_bridge",
        "_collecting",
        "_ex",
        "_gone",
        "_loop",
        "_native",
        "_pending_read",
        "_reading",
        "aborted",
        "active",
        "body_timeout",
        "claiming",
        "finished",
        "head_result",
        "leave",
        "log_bridge",
        "lost",
        "prepare_state",
        "released",
        "reports",
        "responding",
        "response",
        "scope",
        "sent",
        "watched",
        "websocket",
    )

    is_async = True

    def __init__(self, ex: _core.Exchange, bridge: LoopBridge) -> None:
        self._ex = ex
        self.head_result: Future[bool] | None = None
        self.scope: RequestScope | None = None  # current_request(), if the application uses it
        #: Gives back the request's place in ``max_requests_per_client``; None: it has none.
        self.leave: Callable[[], None] | None = None
        #: The request in the application's :class:`~wirehawk.web.ActiveRequests`; None: it is in none.
        self.active: ActiveRequest | None = None
        #: The WebSocket that the exchange became.
        self.websocket: _core.WebSocket | None = None
        self.log_bridge: _core.Bridge | None = None
        #: What the server reports to its application; None: nobody asked for it.
        self.reports: Reports | None = None
        self._bridge = bridge
        self._native = bridge.native
        self._loop = bridge.loop
        self.aborted = False  # dropped without (finishing) a response: nothing more is sent
        self.released = False  # dispatch is over, including access logging cleanup
        self.finished = False  # the complete response was handed over: too late to abort
        #: The error that told the handler its client is gone (see :func:`_lost`).
        self.lost: weakref.ref[ConnectionClosedError] | None = None
        #: The error of a read of the request body that waited too long (weakly, as ``lost``).
        self.body_timeout: weakref.ref[ReadTimeout] | None = None
        #: A native body read whose caller was cancelled: the next read() takes its chunk.
        self._pending_read: asyncio.Future[bytes] | None = None
        self._reading = False  # a caller is awaiting ``_pending_read``
        #: The native wait for the whole body (:meth:`collect`), until a caller saw its end.
        self._collecting: asyncio.Future[None] | None = None
        self._ahead_until = 0.0  # write_ahead() takes chunks until then
        #: The native wait of :meth:`wait_disconnected`, which all its callers share.
        self._gone: asyncio.Future[bool] | None = None
        #: (response, state) of the on_response_prepare step (see response.py).
        self.prepare_state: tuple[Any, int] | None = None
        #: The response whose head was sent (see response.py): the access log reports it.
        self.response: Any = None
        #: What the client got of it, if that is not the response itself, for the access log: the copy of a
        #: FileResponse, or the coding and the compressed body of a Response.
        self.sent: Any = None
        #: What a ``request.respond()`` that runs is sending; None as soon as another response was faster.
        self.responding: Any = None
        #: That response has the exchange, or is about to get it: if it fails, nothing else can be sent.
        self.claiming = False
        #: Where the dispatcher keeps this exchange's task, to cancel it if the client goes away
        #: (``ClientDisconnect.CANCEL``); None: it doesn't.
        self.watched: Cancellable | None = None

    @property
    def exchange(self) -> _core.Exchange:
        return self._ex

    @property
    def started(self) -> bool:
        """A response head was (or is being) sent. Not if it was refused as invalid: an error page can follow."""
        return self._ex.response_claimed

    def _ended(self) -> bool:
        """For the ``except CancelledError`` of a read or write: whether its own error is to be raised instead.

        It is if the caller is the handler's task, cancelled because the
        request lost its connection to something else than its client leaving
        (the server's write timeout, a limit, a stopped listener: every
        :class:`Loss` but ``CLIENT``), and cancelled by nobody else. Such an
        end fails the reads and writes of the exchange with errors that name
        it: a handler that awaits one gets that error, as it does without
        ``ClientDisconnect.CANCEL``, and no ``CancelledError`` in its place.
        The cancellation is taken back then. A handler that awaits anything
        else stays cancelled.
        """
        watch = self.watched
        if watch is None or not watch.ended:
            return False
        task = asyncio.current_task()
        if task is None or watch.ended.get(self._ex) is not task or task.cancelling() != 1:
            return False  # a wait in another task, or somebody else cancelled as well
        del watch.ended[self._ex]
        task.uncancel()
        return True

    def _fails_itself(self, fut: asyncio.Future[Any]) -> None:
        """For the ``except CancelledError`` of a write that awaited ``fut``: raise its own error (see :meth:`_ended`).

        That is the error the write got, if it came before the cancellation.
        Otherwise the cancellation took the future, and with it the error that
        was on its way: the same kind of error, with the cause as its text.
        """
        if not self._ended():
            return
        error = fut.exception() if fut.done() and not fut.cancelled() else None
        if error is None:
            error = ConnectionClosedError(self._ex.loss)
        try:
            raise error
        finally:
            del error  # its traceback holds this frame

    def respond(self, status: int, headers: HeaderList, body: Any, write_timeout: float | None = None) -> bool:
        """Send a complete response (fire-and-forget; errors surface as aborted connections).

        ``False``: another one was started.
        """
        return _respond(self, status, headers, body, write_timeout)

    @property
    def waits_for_body(self) -> bool:
        """A caller gave up waiting for the body: what the native side delivers is for the next :meth:`read`."""
        return self._pending_read is not None or self._collecting is not None

    async def read(self) -> bytes:
        if self._collecting is not None:  # its caller was cancelled
            await self.collect()
        if self._reading:
            # A concurrent read: let the native side report it.
            other: asyncio.Future[bytes] = self._loop.create_future()
            self._ex.read(self._native, other)
            try:
                return await other
            finally:
                del other
        fut = self._pending_read
        if fut is None:
            fut = self._pending_read = self._loop.create_future()
            self._ex.read(self._native, fut)
        # Kept: cancelling the caller (wait_for, ...) must not lose the
        # chunk the native read delivers; the next read() picks it up.
        self._reading = True
        try:
            try:
                chunk = await wait_kept(fut)
            except asyncio.CancelledError:
                if fut.cancelled() or not self._ended():
                    raise
                # The exchange is gone, which ends the native read as well: with its own error,
                # or with what had arrived.
                chunk = await wait_kept(fut)
        except asyncio.CancelledError:
            # The caller was cancelled; a chunk delivered in the same loop
            # iteration reached no one, so it stays for the next read().
            if fut.cancelled():
                self._pending_read = None
            raise
        except BaseException as exc:
            self._pending_read = None  # the read's error reached this caller
            _read_failed(self, exc)
            raise
        finally:
            self._reading = False
            del fut
        self._pending_read = None
        return chunk

    async def collect(self) -> None:
        """Wait until the body is complete, as if it had come with the request, or failed: the next read tells why.

        The native side goes on if the caller is cancelled: the next read, or
        the next :meth:`collect`, waits for it.
        """
        if self._pending_read is not None:  # somebody read on: there can't be two readers
            return
        fut = self._collecting
        if fut is None:
            fut = self._collecting = self._loop.create_future()
            self._ex.collect(self._native, fut)
        try:
            try:
                await wait_kept(fut)
            except asyncio.CancelledError:
                if fut.cancelled() or not self._ended():
                    raise
                await wait_kept(fut)  # the exchange is gone, which ends it: the next read raises why
        finally:
            del fut
        self._collecting = None

    async def start(self, status: int, headers: HeaderList, write_timeout: float | None = None) -> bool:
        fut: asyncio.Future[None] = self._loop.create_future()
        if not self._ex.start_response(status, headers, self._native, fut, write_timeout):
            return False
        try:
            try:
                await fut
            except asyncio.CancelledError:
                self._fails_itself(fut)
                raise
        except ConnectionClosedError as exc:
            _lost(self, exc)
            if self._ex.version == "2":
                self.aborted = True  # native reset or peer close, no error page
            raise
        finally:
            del fut
        self._ahead_until = monotonic() + _AHEAD_SECONDS
        return True

    def write_ahead(self, data: bytes) -> bool:
        """Hand over a chunk of ``content=`` without waiting until it is written.

        ``False``: it was not taken, so ``await write()`` it. That is so when
        the last wait is too long ago, when too much is under way (see
        ``Exchange::write_ahead`` in the core for the bound), after an abort
        and once an earlier chunk failed, which that ``write()`` then raises.
        """
        return monotonic() < self._ahead_until and self._ex.write_ahead(data)

    async def write(self, data: bytes) -> None:
        fut: asyncio.Future[None] = self._loop.create_future()
        self._ex.write(data, self._native, fut)
        try:
            try:
                await fut
            except asyncio.CancelledError:
                self._fails_itself(fut)
                raise
        except ConnectionClosedError as exc:
            _lost(self, exc)
            raise
        finally:
            del fut
        self._ahead_until = monotonic() + _AHEAD_SECONDS

    @property
    def can_send_file(self) -> bool:
        """The connection sends files itself: :meth:`respond_file`. (A mocked one doesn't.)"""
        return True

    async def respond_file(
        self, status: int, headers: HeaderList, file: _core.FileRange, write_timeout: float | None = None
    ) -> bool:
        """Send a complete response with part of a file as its body; returns once it was written.

        Not ``finished`` before the end: until then an abort drops the connection.
        """
        fut: asyncio.Future[None] = self._loop.create_future()
        if not self._ex.respond_file(status, headers, file, self._native, fut, write_timeout):
            return False
        try:
            await fut
        except ConnectionClosedError as exc:
            _lost(self, exc)
            raise
        finally:
            del fut
        self.finished = True
        return True

    async def relay(
        self, status: int, headers: HeaderList, body: _core.ResponseStream, write_timeout: float | None = None
    ) -> bool:
        """Send a client response's body as this response; returns once all of it was written.

        ``False``: another response was started. A body that breaks off raises
        the upstream's error; the exchange is then aborted, as it is without
        an error when the client goes away.
        """
        fut: asyncio.Future[bool] = self._loop.create_future()
        try:
            accepted = self._ex.relay(status, headers, body, self._native, fut, write_timeout)
        except ValueError:  # a header that can't be sent
            body.cancel()
            raise
        if not accepted:
            return False
        try:
            self.finished = await fut
        except WirehawkError:
            self.aborted = True
            raise
        finally:
            del fut
        self.aborted |= not self.finished
        return True

    async def finish(self, trailers: HeaderList | None = None) -> None:
        fut: asyncio.Future[None] = self._loop.create_future()
        self._ex.finish(trailers or [], self._native, fut)
        try:
            try:
                await fut
            except asyncio.CancelledError:
                self._fails_itself(fut)
                raise
        except ConnectionClosedError as exc:
            _lost(self, exc)
            raise
        finally:
            del fut
        self.finished = True

    async def accept_websocket(self, headers: HeaderList, options: _core.WsOptions) -> _core.WebSocket:
        fut: asyncio.Future[_core.WebSocket] = self._loop.create_future()
        self._ex.accept_websocket(headers, options, self._native, fut)
        try:
            return await fut
        except asyncio.CancelledError:
            # Cancelled just as it was accepted: nobody else has the WebSocket to close it.
            if fut.done() and not fut.cancelled() and fut.exception() is None:
                fut.result().abort()
            raise
        except ConnectionClosedError as exc:
            _lost(self, exc)
            raise
        finally:
            del fut

    async def wait_disconnected(self, timeout: float | None) -> bool:
        fut = self._gone
        if fut is None:
            fut = self._loop.create_future()
            self._ex.wait_disconnected(self._native, fut)
            self._gone = fut  # not before: without the native wait nobody would ever end it
        try:
            async with asyncio.timeout(timeout):
                return await wait_kept(fut)
        except TimeoutError:
            return False

    def abort(self, connection: bool = False) -> None:
        self.aborted = True
        self._ex.abort(connection)


class SyncChannel:
    """Blocking exchange operations (any thread; the GIL is released while waiting)."""

    __slots__ = (
        "_aborted",
        "_active",
        "_ahead_until",
        "_body_timeout",
        "_claiming",
        "_ex",
        "_finished",
        "_leave",
        "_lost",
        "_parent",
        "_prepare_state",
        "_released",
        "_responding",
        "_response",
        "_sent",
        "_websocket",
        "head_result",
        "log_bridge",
        "reports",
        "scope",
    )

    is_async = False
    #: Only the task of an async request is cancelled when the client goes away (see AsyncChannel).
    watched: None = None

    def __init__(self, ex: _core.Exchange, parent: AsyncChannel | None = None) -> None:
        self._ex = ex
        self.head_result: Future[bool] | None = None
        self.scope: RequestScope | None = None  # current_request(), if the application uses it
        #: The async channel of the same exchange (a sync handler behind async
        #: middlewares): its start, abort and completion state is shared with it.
        self._parent = parent
        self._ahead_until = 0.0  # (see AsyncChannel)
        self.log_bridge = parent.log_bridge if parent is not None else None
        self.reports = parent.reports if parent is not None else None
        self._aborted = False
        self._finished = False
        self._responding: Any = None
        self._claiming = False
        self._lost: weakref.ref[ConnectionClosedError] | None = None
        self._body_timeout: weakref.ref[ReadTimeout] | None = None
        self._released = False
        self._leave: Callable[[], None] | None = None
        self._active: ActiveRequest | None = None
        self._websocket: _core.WebSocket | None = None
        self._prepare_state: tuple[Any, int] | None = None
        self._response: Any = None
        self._sent: Any = None

    @property
    def exchange(self) -> _core.Exchange:
        return self._ex

    @property
    def lost(self) -> weakref.ref[ConnectionClosedError] | None:
        """The error that told the handler its client is gone (see :func:`_lost`), shared with the async request."""
        return self._lost if self._parent is None else self._parent.lost

    @lost.setter
    def lost(self, value: weakref.ref[ConnectionClosedError] | None) -> None:
        if self._parent is None:
            self._lost = value
        else:
            self._parent.lost = value

    @property
    def body_timeout(self) -> weakref.ref[ReadTimeout] | None:
        """The error of a read of the request body that waited too long, shared with the async request."""
        return self._body_timeout if self._parent is None else self._parent.body_timeout

    @body_timeout.setter
    def body_timeout(self, value: weakref.ref[ReadTimeout] | None) -> None:
        if self._parent is None:
            self._body_timeout = value
        else:
            self._parent.body_timeout = value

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
    def leave(self) -> Callable[[], None] | None:
        """(see AsyncChannel), shared with the async request."""
        return self._leave if self._parent is None else self._parent.leave

    @leave.setter
    def leave(self, value: Callable[[], None] | None) -> None:
        if self._parent is None:
            self._leave = value
        else:
            self._parent.leave = value

    @property
    def active(self) -> ActiveRequest | None:
        """(see AsyncChannel), shared with the async request."""
        return self._active if self._parent is None else self._parent.active

    @active.setter
    def active(self, value: ActiveRequest | None) -> None:
        if self._parent is None:
            self._active = value
        else:
            self._parent.active = value

    @property
    def websocket(self) -> _core.WebSocket | None:
        """(see AsyncChannel), shared with the async request."""
        return self._websocket if self._parent is None else self._parent.websocket

    @websocket.setter
    def websocket(self, value: _core.WebSocket | None) -> None:
        if self._parent is None:
            self._websocket = value
        else:
            self._parent.websocket = value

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
    def sent(self) -> Any:
        """(see AsyncChannel), shared with the async request."""
        return self._sent if self._parent is None else self._parent.sent

    @sent.setter
    def sent(self, value: Any) -> None:
        if self._parent is None:
            self._sent = value
        else:
            self._parent.sent = value

    @property
    def responding(self) -> Any:
        """What a ``respond()`` is sending, through this view or the async request it belongs to."""
        return self._responding if self._parent is None else self._parent.responding

    @responding.setter
    def responding(self, value: Any) -> None:
        if self._parent is None:
            self._responding = value
        else:
            self._parent.responding = value

    @property
    def claiming(self) -> bool:
        """What :attr:`responding` sends has the exchange, or is about to get it."""
        return self._claiming if self._parent is None else self._parent.claiming

    @claiming.setter
    def claiming(self, value: bool) -> None:
        if self._parent is None:
            self._claiming = value
        else:
            self._parent.claiming = value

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
        return self._ex.response_claimed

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

    def respond(self, status: int, headers: HeaderList, body: Any, write_timeout: float | None = None) -> bool:
        return _respond(self, status, headers, body, write_timeout)

    def read(self) -> bytes:
        parent = self._parent
        try:
            if parent is not None and parent.waits_for_body:
                return self._take_over(parent)
            return self._ex.read_sync()
        except (ConnectionClosedError, ReadTimeout) as exc:
            _read_failed(self, exc)
            raise

    @staticmethod
    def _take_over(parent: AsyncChannel) -> bytes:
        """Read what the async request waited for, which only its event loop can tell.

        This thread can outlive the loop, and the server with it: the
        connection is closed then. A read past the loop could miss a chunk.
        """
        loop = parent._loop
        if loop.is_running():
            read = parent.read()
            try:
                chunk = asyncio.run_coroutine_threadsafe(read, loop)
            except RuntimeError:  # closed just now
                read.close()
            else:
                while not wait([chunk], _LOOP_CHECK_SECONDS).done and loop.is_running():
                    pass
                if chunk.done() and not chunk.cancelled():
                    return chunk.result()
                with contextlib.suppress(RuntimeError):  # closed just now
                    chunk.cancel()  # a loop that only paused can still give the chunk to the next read
        raise ConnectionClosedError(Loss.CLOSED)

    def collect(self) -> None:
        """As :meth:`AsyncChannel.collect`."""
        self._ex.collect_sync()

    def start(self, status: int, headers: HeaderList, write_timeout: float | None = None) -> bool:
        try:
            accepted = self._ex.start_response_sync(status, headers, write_timeout)
        except ConnectionClosedError as exc:
            _lost(self, exc)
            if self._ex.version == "2":
                self.aborted = True
            raise
        self._ahead_until = monotonic() + _AHEAD_SECONDS
        return accepted

    def write_ahead(self, data: bytes) -> bool:
        """As :meth:`AsyncChannel.write_ahead`; never blocks."""
        return monotonic() < self._ahead_until and self._ex.write_ahead(data)

    def write(self, data: bytes) -> None:
        try:
            self._ex.write_sync(data)
        except ConnectionClosedError as exc:
            _lost(self, exc)
            raise
        self._ahead_until = monotonic() + _AHEAD_SECONDS

    @property
    def can_send_file(self) -> bool:
        """The connection sends files itself: :meth:`respond_file`. (A mocked one doesn't.)"""
        return True

    def respond_file(
        self, status: int, headers: HeaderList, file: _core.FileRange, write_timeout: float | None = None
    ) -> bool:
        try:
            if not self._ex.respond_file_sync(status, headers, file, write_timeout):
                return False
        except ConnectionClosedError as exc:
            _lost(self, exc)
            raise
        self.finished = True
        return True

    def relay(
        self, status: int, headers: HeaderList, body: _core.ResponseStream, write_timeout: float | None = None
    ) -> bool:
        try:
            complete = self._ex.relay_sync(status, headers, body, write_timeout)
        except WirehawkError:  # first: some are a ValueError as well
            self.aborted = True
            raise
        except ValueError:
            body.cancel()
            raise
        if complete is None:
            return False
        if complete:
            self.finished = True
        else:
            self.aborted = True
        return True

    def finish(self, trailers: HeaderList | None = None) -> None:
        try:
            self._ex.finish_sync(trailers or [])
        except ConnectionClosedError as exc:
            _lost(self, exc)
            raise
        self.finished = True

    def accept_websocket(self, headers: HeaderList, options: _core.WsOptions) -> _core.WebSocket:
        try:
            return self._ex.accept_websocket_sync(headers, options)
        except ConnectionClosedError as exc:
            _lost(self, exc)
            raise

    def wait_disconnected(self, timeout: float | None) -> bool:
        return self._ex.wait_disconnected_sync(timeout)

    def abort(self, connection: bool = False) -> None:
        self.aborted = True
        self._ex.abort(connection)
