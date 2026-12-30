"""Static typing checks for ``Server.status()`` and ``Request.server`` (mypy --strict, not pytest)."""

from __future__ import annotations

from typing import assert_type

from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncServer,
    CoreInfo,
    HandlerThreadStatus,
    IoThreadScaling,
    ListenerKind,
    Server,
    ServerState,
    ServerStatus,
    SyncRequest,
    SyncServer,
)

app = Application()
assert_type(AsyncServer(app).status(), ServerStatus)
assert_type(SyncServer(app).status(), ServerStatus)


def read(server: Server) -> None:
    status = assert_type(server.status(), ServerStatus)
    assert_type(status.state, ServerState)
    assert_type(status.uptime, float | None)
    assert_type(status.listeners[0].kind, ListenerKind)
    assert_type(status.connections.admitted, int | None)
    assert_type(status.io_threads.scaling, IoThreadScaling)
    assert_type(status.handler_threads, HandlerThreadStatus)
    assert_type(status.handler_threads.oldest_wait, float)
    assert_type(status.loop_delay, float | None)
    assert_type(status.awaited_handler_threads, HandlerThreadStatus | None)
    assert_type(status.core, CoreInfo)
    assert_type(status.to_json(), str)
    status.pid = 1  # type: ignore[misc]


async def awaiting(request: AsyncRequest) -> None:
    assert_type(request.server, Server)


def blocking(request: SyncRequest) -> None:
    assert_type(request.server, Server)
    request.server = SyncServer(app)  # type: ignore[misc]
