"""Static typing checks for ``ExecutionConfig(io_scaling=)`` and ``Server.io_threads`` (mypy --strict, not pytest)."""

from __future__ import annotations

from typing import assert_type

from wirehawk.web import (
    Application,
    AsyncServer,
    ExecutionConfig,
    IoThreadScaling,
    IoThreadStats,
    Server,
    SyncServer,
)

assert_type(ExecutionConfig(io_scaling=IoThreadScaling.FIXED).io_scaling, IoThreadScaling)
ExecutionConfig(io_scaling="fixed")  # type: ignore[arg-type]


def metrics(server: Server) -> int:
    server.io_threads = IoThreadStats()  # type: ignore[misc]
    server.io_threads.active = 1  # type: ignore[misc]
    return assert_type(server.io_threads.active, int)


app = Application()
assert_type(AsyncServer(app).io_threads, IoThreadStats)
assert_type(SyncServer(app).io_threads, IoThreadStats)
metrics(SyncServer(app))
