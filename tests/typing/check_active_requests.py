"""Static typing checks for ``ActiveRequests`` (mypy --strict, not pytest)."""

from __future__ import annotations

from typing import assert_type

from wirehawk.web import ActiveRequests, AsyncRequest, Request, SyncRequest
from wirehawk.websocket import CloseCode

active = ActiveRequests()


async def in_async(request: AsyncRequest) -> None:
    active.add(request, "session")
    assert_type(active.close("session", 1, ("user", 2), keep=request), int)


def in_sync(request: SyncRequest) -> None:
    active.add(request, "session", 1)
    active.close("session", keep=request, code=CloseCode.GOING_AWAY, reason="bye")


def either(request: Request) -> int:
    active.add(request, b"token")
    return assert_type(active.count(b"token"), int)


active.add("session", "x")  # type: ignore[arg-type]
active.close("session", keep="x")  # type: ignore[arg-type]
active.close("session", 4000, code="4000")  # type: ignore[arg-type]
active.add(either, [])  # type: ignore[arg-type]
