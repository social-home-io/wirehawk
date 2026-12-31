"""The thread counts that nobody set follow the CPUs that the process may use."""

from __future__ import annotations

import os
import subprocess
import sys

import pytest
from wirehawk._runtime import engine
from wirehawk._runtime.cpus import usable_cpus
from wirehawk._runtime.engine import EngineProvider
from wirehawk.web import (
    Application,
    AsyncServer,
    ExecutionConfig,
    ExecutionMode,
    ListenConfig,
    ServerConfig,
    SyncServer,
    config,
)

needs_affinity = pytest.mark.skipif(not hasattr(os, "sched_setaffinity"), reason="needs sched_setaffinity()")

_PINNED = """
import os, sys
os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
from wirehawk._runtime.engine import EngineProvider
from wirehawk.web import ExecutionConfig
e = ExecutionConfig()
print(e.resolved_io_threads, e.resolved_handler_threads, EngineProvider.default_threads())
"""


@needs_affinity
def test_a_pinned_process() -> None:
    env = {name: value for name, value in os.environ.items() if name != "PYTHON_CPU_COUNT"}
    out = subprocess.run([sys.executable, "-c", _PINNED], capture_output=True, text=True, check=True, env=env)
    assert out.stdout.split() == ["1", "5", "1"]


@pytest.mark.parametrize(("cpus", "io", "handlers"), [(1, 1, 5), (3, 3, 7), (16, 4, 20), (64, 4, 32)])
def test_the_defaults(monkeypatch: pytest.MonkeyPatch, cpus: int, io: int, handlers: int) -> None:
    monkeypatch.setattr(config, "usable_cpus", lambda: cpus)
    monkeypatch.setattr(engine, "usable_cpus", lambda: cpus)
    execution = ExecutionConfig()
    assert (execution.resolved_io_threads, execution.resolved_handler_threads) == (io, handlers)
    assert EngineProvider.default_threads() == io
    chosen = ExecutionConfig(io_threads=7, handler_threads=9)  # win
    assert (chosen.resolved_io_threads, chosen.resolved_handler_threads) == (7, 9)


def test_each_way_to_ask(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "cpu_count", lambda: 16)
    monkeypatch.setattr(os, "sched_getaffinity", lambda pid: {0, 5}, raising=False)
    monkeypatch.setattr(os, "process_cpu_count", lambda: 3, raising=False)
    assert usable_cpus() == 3
    monkeypatch.setattr(os, "process_cpu_count", lambda: None)
    assert usable_cpus() == 1  # unknown
    monkeypatch.delattr(os, "process_cpu_count")
    assert usable_cpus() == 2
    monkeypatch.delattr(os, "sched_getaffinity")
    assert usable_cpus() == 16
    monkeypatch.setattr(os, "cpu_count", lambda: None)
    assert usable_cpus() == 1


CONFIG = ServerConfig(listen=(ListenConfig(port=0),))


@pytest.mark.parametrize("mode", list(ExecutionMode))
def test_the_status_of_a_sync_server_tells_the_threads_it_has(
    monkeypatch: pytest.MonkeyPatch, mode: ExecutionMode
) -> None:
    monkeypatch.setattr(config, "usable_cpus", lambda: 3)
    server = SyncServer(Application(), ServerConfig(listen=CONFIG.listen, execution=ExecutionConfig(mode=mode)))
    server.start()
    try:
        monkeypatch.setattr(config, "usable_cpus", lambda: 1)  # as asked by a pinned thread
        status = server.status()
        assert (status.io_threads.configured, status.handler_threads.threads) == (3, 7)
    finally:
        server.stop()
    status = server.status()  # what a start would make now
    assert (status.io_threads.configured, status.handler_threads.threads) == (1, 5)


async def test_the_status_of_an_async_server_tells_the_threads_it_has(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "usable_cpus", lambda: 3)
    server = AsyncServer(Application(), CONFIG)
    await server.start()
    try:
        monkeypatch.setattr(config, "usable_cpus", lambda: 1)
        status = server.status()
        assert (status.io_threads.configured, status.handler_threads.threads) == (3, 7)
    finally:
        await server.stop()
