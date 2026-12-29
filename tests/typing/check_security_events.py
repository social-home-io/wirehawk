"""Static typing checks for ``Application(on_security_event=...)`` (mypy --strict, not pytest)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from ipaddress import IPv4Network, IPv6Network
from typing import assert_never, assert_type

from wirehawk.web import (
    Application,
    SecurityEvent,
    SecurityEventKind,
    SecurityEventOutcome,
    SecurityEventReason,
)


def callback(event: SecurityEvent) -> None:
    assert_type(event.kind, SecurityEventKind)
    assert_type(event.outcome, SecurityEventOutcome)
    assert_type(event.reason, SecurityEventReason)
    assert_type(event.method, str)
    assert_type(event.route, str | None)
    assert_type(event.client, IPv4Network | IPv6Network)
    if event.reason is SecurityEventReason.LOGN_FAILED:  # type: ignore[attr-defined]
        pass
    match event.outcome:  # closed: mypy knows when every member is handled
        case SecurityEventOutcome.ALLOWED | SecurityEventOutcome.DENIED:
            pass
        case SecurityEventOutcome.ERROR | SecurityEventOutcome.IMPOSED | SecurityEventOutcome.REPORTED:
            pass
        case _:
            assert_never(event.outcome)
    event.reason = SecurityEventReason.BANNED  # type: ignore[misc]


async def async_callback(event: SecurityEvent) -> None: ...


def takes_a_string(event: str) -> None: ...


app = Application(on_security_event=callback)
assert_type(app.on_security_event, Callable[[SecurityEvent], Awaitable[None] | None] | None)
events: list[SecurityEvent] = []
Application(on_security_event=events.append)
Application(on_security_event=async_callback)
Application(on_security_event=takes_a_string)  # type: ignore[arg-type]

SecurityEvent(
    kind=SecurityEventKind.NETWORK,
    outcome=SecurityEventOutcome.DENIED,
    reason=SecurityEventReason.OUTSIDE_NETWORKS,
    method="GET",
    route=None,
    client=IPv4Network("192.0.2.1"),
)
SecurityEvent(
    kind="network",  # type: ignore[arg-type]
    outcome="denied",  # type: ignore[arg-type]
    reason="outside_networks",  # type: ignore[arg-type]
    method="GET",
    route=None,
    client=IPv4Network("192.0.2.1"),
)
