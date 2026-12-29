"""Static typing checks for ``ServerLimits(max_websockets=)`` and ``websocket_count`` (mypy --strict, not pytest)."""

from __future__ import annotations

from typing import assert_type

from wirehawk.web import Application, AsyncServer, RefusalReason, Server, ServerConfig, ServerLimits, SyncServer

app = Application(config=ServerConfig(limits=ServerLimits(max_websockets=100)))
ServerLimits(max_websockets="100")  # type: ignore[arg-type]
assert_type(app.config.limits.max_websockets, int)


def metrics(server: Server) -> int:
    server.websocket_count = 1  # type: ignore[misc]
    return assert_type(server.websocket_count, int)


assert_type(AsyncServer(app).websocket_count, int)
assert_type(SyncServer(app).websocket_count, int)
metrics(AsyncServer(app))
refused: RefusalReason = RefusalReason.WEBSOCKETS
