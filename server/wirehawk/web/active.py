"""Requests that end with a session: :class:`ActiveRequests`."""

from __future__ import annotations

import threading
from collections.abc import Hashable
from typing import TYPE_CHECKING

from wirehawk.websocket import CloseCode, validate_close

if TYPE_CHECKING:
    from wirehawk import _core

    from .request import Request

__all__ = ["ActiveRequests"]

#: Guards every table and record. One for all: a request can be in several tables, and nothing below holds it
#: for more than a few dictionary operations a request.
_lock = threading.Lock()


class ActiveRequest:
    """A request that is in at least one :class:`ActiveRequests`, until its exchange is over."""

    __slots__ = ("_ended", "_entries", "_exchange", "_native")

    def __init__(self, exchange: _core.Exchange) -> None:
        self._exchange = exchange
        self._native: _core.WebSocket | None = None  # once accepted
        self._ended: tuple[int, str] | None = None  # the close code and reason
        self._entries: list[tuple[dict[Hashable, dict[ActiveRequest, None]], Hashable]] = []

    def accepted(self, native: _core.WebSocket) -> None:
        """The request became a WebSocket, maybe just after it was ended."""
        with _lock:
            self._native = native
            ended = self._ended
        if ended is not None:
            native.end(*ended)

    def end(self, code: int, reason: str) -> None:
        native = self._native
        if native is not None:
            native.end(code, reason)
        else:  # if it is just being accepted, accepted() does the rest
            self._exchange.end()

    def over(self) -> None:
        """The exchange is over: out of every table."""
        with _lock:
            for table, key in self._entries:
                if (requests := table.get(key)) is not None:
                    requests.pop(self, None)
                    if not requests:
                        del table[key]
            self._entries.clear()


class ActiveRequests:
    """The running requests of each session, user or token, to end them when it does.

    A logout refuses the next request, but a WebSocket, an event stream or a
    download that is under way goes on. :meth:`add` a request under what it
    belongs to once you know that, and :meth:`close` ends all of them:

    >>> active = ActiveRequests()
    >>> def require_user(request: Request) -> User:  # what checks your logins
    ...     session_id = request.cookies.get("session", "")
    ...     active.add(request, session_id)  # before the lookup, so that no logout is missed
    ...     return sessions[session_id]
    >>> def logout(request: SyncRequest) -> Response:
    ...     session_id = request.cookies["session"]
    ...     del sessions[session_id]
    ...     active.close(session_id, keep=request)
    ...     return Response(status=204)

    It knows the requests of this process only. The methods are the same for
    both forms and never block, and any thread may call them.
    """

    __slots__ = ("_requests",)

    def __init__(self) -> None:
        self._requests: dict[Hashable, dict[ActiveRequest, None]] = {}

    def add(self, request: Request, *keys: Hashable) -> None:
        """``request`` belongs to ``keys``, such as a session and its user, until it is over.

        Call it before you look up whether the session is still valid. A
        logout between the two would otherwise miss this request. A request
        can be added more than once; one that is over is ignored.
        """
        _check(keys)
        channel = request._channel
        with _lock:
            active = channel.active
            if active is None:
                active = ActiveRequest(channel.exchange)
            for key in keys:
                requests = self._requests.setdefault(key, {})
                if active not in requests:
                    requests[active] = None
                    active._entries.append((self._requests, key))
            channel.active = active
            # Read after the line above, which is written after this in Request._accepted(): one of the two sees the
            # other's.
            if active._native is None:
                active._native = channel.websocket
        if channel.released:  # the same with _release(), which marks the channel first
            channel.active = None
            active.over()

    def close(
        self, *keys: Hashable, keep: Request | None = None, code: int = CloseCode.POLICY_VIOLATION, reason: str = ""
    ) -> int:
        """End the running requests of all ``keys``, and return how many that are. Doesn't wait for them.

        A WebSocket is closed with ``code`` and ``reason``: its handler gets
        CLOSE from the next ``receive()``, and nothing any more that the client
        sent. Any other request loses its connection, on HTTP/2 and HTTP/3 only
        its stream. For its handler that is a client that went away:
        :attr:`Request.disconnected` is true, writing raises
        ``ConnectionClosedError``, and ``ClientDisconnect.CANCEL`` cancels an
        ``async def`` handler. Without that, a handler that does neither runs on.

        ``keep`` is the request that goes on, such as the logout itself.
        ``code`` is 1000-1003, 1007-1014 or 3000-4999, ``reason`` at most 123
        bytes of UTF-8.
        """
        _check(keys)
        reason = validate_close(int(code), reason)
        kept = keep._channel.active if keep is not None else None
        ending = []
        with _lock:
            for key in keys:
                for active in self._requests.get(key, ()):
                    if active is not kept and active._ended is None:
                        active._ended = (int(code), reason)
                        ending.append(active)
        failed: BaseException | None = None
        for active in ending:
            try:
                active.end(int(code), reason)
            except MemoryError as exc:  # the others end all the same, and this one can be tried again
                active._ended = None
                failed = exc
        if failed is not None:
            raise failed
        return len(ending)

    def _keys(self) -> list[Hashable]:
        with _lock:
            return list(self._requests)

    def count(self, key: Hashable) -> int:
        """How many requests of ``key`` are running."""
        with _lock:
            return len(self._requests.get(key, ()))


def _check(keys: tuple[Hashable, ...]) -> None:
    if not keys:
        raise TypeError("pass at least one key, such as the id of the session")
    for key in keys:
        if key is None:
            raise ValueError("None is no key: every request without a session would share it")
        hash(key)  # raises here, before anything has changed
