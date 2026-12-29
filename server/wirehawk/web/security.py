"""Security events: what the guards, limits and bans of an application decided, for ``on_security_event``."""

from __future__ import annotations

import asyncio
import inspect
import logging
import sys
from collections import deque
from collections.abc import Awaitable, Callable, Coroutine
from dataclasses import dataclass
from enum import StrEnum
from http import HTTPMethod
from ipaddress import IPv4Network, IPv6Network
from typing import TYPE_CHECKING, Any, cast

from ._callbacks import CallbackRunner
from ._error_log import ERROR_INTERVAL, _ErrorRateLimit
from ._fields import is_async_callable

if TYPE_CHECKING:
    from .request import Request

__all__ = ["SecurityEvent", "SecurityEventKind", "SecurityEventOutcome", "SecurityEventReason"]

log = logging.getLogger("wirehawk.web")

#: How many events may wait for an ``async def`` callback. More are dropped.
MAX_WAITING = 10_000
#: Calls for requests without a server (mocked ones). The event loop holds its tasks weakly.
_calls: set[asyncio.Task[None]] = set()


class SecurityEventKind(StrEnum):
    """What a :class:`SecurityEvent` decided about."""

    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    THROTTLING = "throttling"
    BAN = "ban"
    NETWORK = "network"
    SIGNED_LINK = "signed_link"
    CROSS_SITE = "cross_site"
    SIGNED_REQUEST = "signed_request"
    DECOY = "decoy"
    HOST = "host"


class SecurityEventOutcome(StrEnum):
    """What a :class:`SecurityEvent` decided."""

    ALLOWED = "allowed"
    DENIED = "denied"
    #: The check gave no verdict, and the request was refused.
    ERROR = "error"
    #: A ban began.
    IMPOSED = "imposed"
    #: Would have been denied, but ``ServerConfig.report_only`` has the policy: the request went on.
    REPORTED = "reported"


class SecurityEventReason(StrEnum):
    """Why a :class:`SecurityEvent` was decided. The documentation lists the reasons of each kind."""

    ACCOUNT_LIMIT = "account_limit"
    ANONYMOUS = "anonymous"
    BANNED = "banned"
    CHECK_FAILED = "check_failed"
    FORBIDDEN = "forbidden"
    FOREIGN_ORIGIN = "foreign_origin"
    FROM_BROWSER = "from_browser"
    INVALID_LINK = "invalid_link"
    INVALID_SIGNATURE = "invalid_signature"
    LOGIN_FAILED = "login_failed"
    LOGIN_SUCCEEDED = "login_succeeded"
    MANY_BANS = "many_bans"
    NETWORK_LIMIT = "network_limit"
    OUTSIDE_NETWORKS = "outside_networks"
    PERMITTED = "permitted"
    PROBED = "probed"
    RATE_LIMIT = "rate_limit"
    REFUSED = "refused"
    REPEATED = "repeated"
    REQUEST_LIMIT = "request_limit"
    TOO_MANY_FAILURES = "too_many_failures"
    UNAUTHENTICATED = "unauthenticated"
    UNKNOWN_HOST = "unknown_host"
    VERIFIED = "verified"


@dataclass(frozen=True, slots=True, kw_only=True)
class SecurityEvent:
    """One decision about a request, passed to ``Application(on_security_event=...)``.

    It holds nothing that the client chose to send: no path, query, header
    field, body, account or principal. :attr:`client` is personal data in many
    places, though.
    """

    #: What was decided about.
    kind: SecurityEventKind
    #: ``ERROR``: the check gave no verdict, and the request was refused. ``IMPOSED``: a ban began.
    #: ``REPORTED``: a policy that is only reported would have refused the request.
    outcome: SecurityEventOutcome
    #: Why. The documentation lists the reasons of each kind.
    reason: SecurityEventReason
    #: The request method; ``"_OTHER"`` for one that is neither a standard method nor that of the route.
    method: str
    #: The pattern of the route as registered, such as ``/join/{token}``, or the decoy; ``None``: no route matched.
    route: str | None
    #: ``request.client_network``: the client's address, or its network for IPv6.
    #: For ``MANY_BANS`` the larger network that is banned now.
    client: IPv4Network | IPv6Network


class SecurityEvents:
    """The callback of an application, and what happens when it fails."""

    __slots__ = ("callback", "errors", "is_async")

    def __init__(self, callback: Callable[[SecurityEvent], Awaitable[None] | None]) -> None:
        if not callable(callback):
            raise TypeError(f"on_security_event must be callable, got {type(callback).__name__}")
        self.callback = callback
        self.is_async = is_async_callable(callback)
        self.errors = _ErrorRateLimit(ERROR_INTERVAL, source="on_security_event, event dropped")

    def emit(
        self,
        request: Request,
        kind: SecurityEventKind,
        outcome: SecurityEventOutcome,
        reason: SecurityEventReason,
        client: IPv4Network | IPv6Network | None = None,
        *,
        decoy: str | None = None,
    ) -> None:
        handled = sys.exception()
        try:
            route = request.match_info.route
            method = request.method
            if method not in HTTPMethod and (route is None or method != route.method):
                method = "_OTHER"
            event = SecurityEvent(
                kind=kind,
                outcome=outcome,
                reason=reason,
                method=method,
                route=decoy if route is None else route._label,
                client=request.client_network if client is None else client,
            )
            if self.is_async:
                reports = request._channel.reports
                if reports is not None and reports.events is not None:
                    reports.events.put(event)
                else:
                    self._call_without_server(event)
                return
            result = self.callback(event)
            if inspect.isawaitable(result):
                if inspect.iscoroutine(result):
                    result.close()
                raise TypeError(
                    f"on_security_event returned {type(result).__name__}, which nothing awaits: "
                    "make the function itself an async def"
                )
        except Exception as exc:  # the decision stands, whatever becomes of its event
            _detach(exc, handled)
            self.errors.report(exc)

    async def call(self, event: SecurityEvent) -> None:
        """Await an ``async def`` callback."""
        try:
            await cast("Awaitable[None]", self.callback(event))
        except Exception as exc:
            self.errors.report(exc)

    def _call_without_server(self, event: SecurityEvent) -> None:
        """For a mocked request: in a task on the running event loop, or right here if there is none."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            asyncio.run(self.call(event))
            return
        task = loop.create_task(self.call(event))
        _calls.add(task)
        task.add_done_callback(_calls.discard)


class SecurityEventQueue:
    """Hands the events of one server to an ``async def`` callback on its event loop, one at a time and in order."""

    __slots__ = ("events", "full", "runner", "waiting")

    def __init__(self, events: SecurityEvents, loop: asyncio.AbstractEventLoop) -> None:
        self.events = events
        self.waiting: deque[SecurityEvent] = deque()
        self.full = _ErrorRateLimit(ERROR_INTERVAL)
        self.runner = CallbackRunner(loop, self._take, self._cancelled)

    def put(self, event: SecurityEvent) -> None:
        """On any thread."""
        with self.runner.lock:
            if self.runner.closed:  # a plain handler that outlived the stop
                raise RuntimeError("the server has stopped")
            if not (full := len(self.waiting) >= MAX_WAITING):
                self.waiting.append(event)
        if full:
            if (missed := self.full.due()) is not None:
                more = f" ({missed} more dropped)" if missed else ""
                log.warning("%d events wait for on_security_event, event dropped%s", MAX_WAITING, more)
            return
        try:
            self.runner.wake()
        except RuntimeError:  # the event loop is closed
            self.waiting.clear()
            raise

    def _take(self) -> Coroutine[Any, Any, None] | None:
        return self.events.call(self.waiting.popleft()) if self.waiting else None

    def _cancelled(self) -> None:
        self.events.errors.report(RuntimeError("the call was cancelled"))

    async def stop(self, timeout: float, cancel_wait: float) -> None:
        """Hand over what waits for up to ``timeout`` seconds. The rest is lost, and all of it if this is cancelled."""
        try:
            await self.runner.drain(timeout)
        except asyncio.CancelledError:
            await self._close(cancel_wait)
            raise
        await self._close(cancel_wait)

    async def _close(self, cancel_wait: float) -> None:
        with self.runner.lock:
            self.runner.closed = True
            lost = len(self.waiting)
            self.waiting.clear()
        lost += self.runner.task is not None and not self.runner.task.done()
        if lost:
            log.warning("%d security event(s) lost: the server's stop did not wait longer for on_security_event", lost)
        await self.runner.close(cancel_wait)


def emit(
    request: Request,
    kind: SecurityEventKind,
    outcome: SecurityEventOutcome,
    reason: SecurityEventReason,
    client: IPv4Network | IPv6Network | None = None,
    *,
    decoy: str | None = None,
) -> None:
    """Report a decision that has taken effect. Not under a lock: the callback is the application's code."""
    events = request.app._security_events
    if events is not None:
        events.emit(request, kind, outcome, reason, client, decoy=decoy)


def _detach(exc: BaseException, handled: BaseException | None) -> None:
    """Cut the error that was being handled off the context of ``exc``: it may name credentials."""
    seen: BaseException | None = exc
    while handled is not None and seen is not None:
        if seen.__context__ is handled:
            seen.__context__ = None
        seen = seen.__context__
