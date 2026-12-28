"""Security events: what the guards, limits and bans of an application decided, for ``on_security_event``."""

from __future__ import annotations

import inspect
import sys
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from http import HTTPMethod
from ipaddress import IPv4Network, IPv6Network
from typing import TYPE_CHECKING, Any

from ._error_log import ERROR_INTERVAL, _ErrorRateLimit
from ._fields import is_async_callable

if TYPE_CHECKING:
    from .request import Request

__all__ = ["SecurityEvent", "SecurityEventKind", "SecurityEventOutcome", "SecurityEventReason"]


class SecurityEventKind(StrEnum):
    """What a :class:`SecurityEvent` decided about."""

    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    THROTTLING = "throttling"
    BAN = "ban"
    NETWORK = "network"
    SIGNED_LINK = "signed_link"
    CROSS_SITE = "cross_site"


class SecurityEventOutcome(StrEnum):
    """What a :class:`SecurityEvent` decided."""

    ALLOWED = "allowed"
    DENIED = "denied"
    #: The check gave no verdict, and the request was refused.
    ERROR = "error"
    #: A ban began.
    IMPOSED = "imposed"


class SecurityEventReason(StrEnum):
    """Why a :class:`SecurityEvent` was decided. The documentation lists the reasons of each kind."""

    ACCOUNT_LIMIT = "account_limit"
    ANONYMOUS = "anonymous"
    BANNED = "banned"
    CHECK_FAILED = "check_failed"
    FORBIDDEN = "forbidden"
    FOREIGN_ORIGIN = "foreign_origin"
    INVALID_LINK = "invalid_link"
    LOGIN_FAILED = "login_failed"
    LOGIN_SUCCEEDED = "login_succeeded"
    MANY_BANS = "many_bans"
    NETWORK_LIMIT = "network_limit"
    OUTSIDE_NETWORKS = "outside_networks"
    PERMITTED = "permitted"
    REFUSED = "refused"
    REQUEST_LIMIT = "request_limit"
    TOO_MANY_FAILURES = "too_many_failures"
    UNAUTHENTICATED = "unauthenticated"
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
    outcome: SecurityEventOutcome
    #: Why. The documentation lists the reasons of each kind.
    reason: SecurityEventReason
    #: The request method; ``"_OTHER"`` for one that is neither a standard method nor that of the route.
    method: str
    #: The pattern of the route as registered, such as ``/join/{token}``; ``None``: no route matched.
    route: str | None
    #: ``request.client_network``: the client's address, or its network for IPv6.
    #: For ``MANY_BANS`` the larger network that is banned now.
    client: IPv4Network | IPv6Network


class SecurityEvents:
    """The callback of an application, and what happens when it fails."""

    __slots__ = ("callback", "errors")

    def __init__(self, callback: Callable[[SecurityEvent], None]) -> None:
        if not callable(callback):
            raise TypeError(f"on_security_event must be callable, got {type(callback).__name__}")
        if is_async_callable(callback):
            raise TypeError(
                "on_security_event must be a plain def function: decisions are also made where nothing can be "
                "awaited. To work with events asynchronously, put them into a queue that a task of yours reads"
            )
        self.callback = callback
        self.errors = _ErrorRateLimit(ERROR_INTERVAL, source="on_security_event, event dropped")

    def emit(
        self,
        request: Request,
        kind: SecurityEventKind,
        outcome: SecurityEventOutcome,
        reason: SecurityEventReason,
        client: IPv4Network | IPv6Network | None = None,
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
                route=None if route is None else route._label,
                client=request.client_network if client is None else client,
            )
            result: Any = self.callback(event)  # Any: typed as None, but nobody checks that at runtime
            if inspect.isawaitable(result):
                if inspect.iscoroutine(result):
                    result.close()
                raise TypeError(f"on_security_event returned {type(result).__name__}, which nothing awaits")
        except Exception as exc:  # the decision stands, whatever becomes of its event
            _detach(exc, handled)
            self.errors.report(exc)


def emit(
    request: Request,
    kind: SecurityEventKind,
    outcome: SecurityEventOutcome,
    reason: SecurityEventReason,
    client: IPv4Network | IPv6Network | None = None,
) -> None:
    """Report a decision that has taken effect. Not under a lock: the callback is the application's code."""
    events = request.app._security_events
    if events is not None:
        events.emit(request, kind, outcome, reason, client)


def _detach(exc: BaseException, handled: BaseException | None) -> None:
    """Cut the error that was being handled off the context of ``exc``: it may name credentials."""
    seen: BaseException | None = exc
    while handled is not None and seen is not None:
        if seen.__context__ is handled:
            seen.__context__ = None
        seen = seen.__context__
