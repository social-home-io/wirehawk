"""Static typing checks for ``Application(refusals=...)`` (mypy --strict, not pytest)."""

from __future__ import annotations

from ipaddress import IPv4Network, IPv6Network
from typing import assert_type

from wirehawk.web import Application, RefusalConfig, RefusalReason, Refusals


def callback(refusals: tuple[Refusals, ...]) -> None:
    for refused in refusals:
        assert_type(refused.reason, RefusalReason)
        assert_type(refused.client, IPv4Network | IPv6Network | None)
        assert_type(refused.count, int)
        refused.count = 1  # type: ignore[misc]


async def async_callback(refusals: tuple[Refusals, ...]) -> None: ...


def takes_one(refusals: Refusals) -> None: ...


app = Application(refusals=RefusalConfig(on_refusals=callback, interval=5, max_clients=100))
assert_type(app.refusals, RefusalConfig | None)
Application(refusals=RefusalConfig(on_refusals=async_callback))
RefusalConfig(on_refusals=takes_one)  # type: ignore[arg-type]
Application(refusals=callback)  # type: ignore[arg-type]
