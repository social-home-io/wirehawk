"""Security events: what the guards, limits and bans of an application decided, for ``on_security_event``."""

from __future__ import annotations

import inspect
import sys
from collections.abc import Callable
from dataclasses import dataclass
from http import HTTPMethod
from ipaddress import IPv4Network, IPv6Network
from typing import TYPE_CHECKING, Any, Literal, TypeAlias

from ._error_log import ERROR_INTERVAL, _ErrorRateLimit
from ._fields import is_async_callable

if TYPE_CHECKING:
    from .request import Request

__all__ = ["SecurityEvent"]

_Kind: TypeAlias = Literal["authentication", "authorization", "throttling", "ban", "network"]
_Outcome: TypeAlias = Literal["allowed", "denied", "error", "imposed"]
_Reason: TypeAlias = Literal[
    "account_limit",
    "banned",
    "check_failed",
    "forbidden",
    "login_failed",
    "login_succeeded",
    "network_limit",
    "outside_networks",
    "permitted",
    "refused",
    "too_many_failures",
    "unauthenticated",
    "verified",
]


@dataclass(frozen=True, slots=True, kw_only=True)
class SecurityEvent:
    """One decision about a request, passed to ``Application(on_security_event=...)``.

    It holds nothing that the client chose to send: no path, query, header
    field, body, account or principal. :attr:`client` is personal data in many
    places, though.
    """

    #: What was decided about.
    kind: _Kind
    #: ``"error"``: the check gave no verdict, and the request was refused. ``"imposed"``: a ban began.
    outcome: _Outcome
    #: Why. The documentation lists the reasons of each kind.
    reason: _Reason
    #: The request method; ``"_OTHER"`` for one that is neither a standard method nor that of the route.
    method: str
    #: The pattern of the route as registered, such as ``/join/{token}``; ``None``: no route matched.
    route: str | None
    #: ``request.client_network``: the client's address, or its network for IPv6.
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

    def emit(self, request: Request, kind: _Kind, outcome: _Outcome, reason: _Reason) -> None:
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
                client=request.client_network,
            )
            result: Any = self.callback(event)  # Any: typed as None, but nobody checks that at runtime
            if inspect.isawaitable(result):
                if inspect.iscoroutine(result):
                    result.close()
                raise TypeError(f"on_security_event returned {type(result).__name__}, which nothing awaits")
        except Exception as exc:  # the decision stands, whatever becomes of its event
            _detach(exc, handled)
            self.errors.report(exc)


def emit(request: Request, kind: _Kind, outcome: _Outcome, reason: _Reason) -> None:
    """Report a decision that has taken effect. Not under a lock: the callback is the application's code."""
    events = request.app._security_events
    if events is not None:
        events.emit(request, kind, outcome, reason)


def _detach(exc: BaseException, handled: BaseException | None) -> None:
    """Cut the error that was being handled off the context of ``exc``: it may name credentials."""
    seen: BaseException | None = exc
    while handled is not None and seen is not None:
        if seen.__context__ is handled:
            seen.__context__ = None
        seen = seen.__context__
