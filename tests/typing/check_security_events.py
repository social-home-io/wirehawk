"""Static typing checks for ``Application(on_security_event=...)`` (mypy --strict, not pytest)."""

from __future__ import annotations

from collections.abc import Callable
from ipaddress import IPv4Network, IPv6Network
from typing import Literal, assert_type

from wirehawk.web import Application, SecurityEvent


def callback(event: SecurityEvent) -> None:
    assert_type(event.kind, Literal["authentication", "authorization", "throttling", "ban", "network"])
    assert_type(event.outcome, Literal["allowed", "denied", "error", "imposed"])
    assert_type(event.method, str)
    assert_type(event.route, str | None)
    assert_type(event.client, IPv4Network | IPv6Network)
    if event.reason == "logn_failed":  # type: ignore[comparison-overlap]
        pass
    event.reason = "banned"  # type: ignore[misc]


async def async_callback(event: SecurityEvent) -> None: ...


def takes_a_string(event: str) -> None: ...


app = Application(on_security_event=callback)
assert_type(app.on_security_event, Callable[[SecurityEvent], None] | None)
events: list[SecurityEvent] = []
Application(on_security_event=events.append)
Application(on_security_event=async_callback)  # type: ignore[arg-type]
Application(on_security_event=takes_a_string)  # type: ignore[arg-type]
