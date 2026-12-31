"""``WorkersConfig(stall_timeout=...)``: workers that are stuck, and what ``Server.status()`` tells about a stall."""

from __future__ import annotations

import asyncio
import contextlib
import functools
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from wirehawk.client import ClientConfig, SyncClient, Timeout
from wirehawk.exceptions import WirehawkError
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncServer,
    ExecutionConfig,
    ExecutionMode,
    HardenedServerConfig,
    ListenConfig,
    Response,
    ServerConfig,
    SyncRequest,
    SyncServer,
    WorkersConfig,
    _stall,
)
from wirehawk.web._stall import LoopPulse, StallWatch, Vital, stands_still
from wirehawk.web.server import _HandlerTurns
from wirehawk.web.status import HandlerExecutor

AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
modes = pytest.mark.parametrize("mode", [AUTO, THREADED])
needs_fork = pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork()")


# ------------------------------------------------------------------ configuration
def test_off_by_default() -> None:
    assert WorkersConfig().stall_timeout is None
    assert HardenedServerConfig().workers.stall_timeout is None


@pytest.mark.parametrize("seconds", [0, 0.9, -1, float("nan"), float("inf")])
def test_the_timeout_is_a_duration(seconds: float) -> None:
    with pytest.raises(ValueError, match="stall_timeout must be"):
        WorkersConfig(stall_timeout=seconds)


def _one_process(mode: ExecutionMode) -> ServerConfig:
    return ServerConfig(
        listen=(ListenConfig(port=0),),
        execution=ExecutionConfig(mode=mode, handler_threads=1),
        workers=WorkersConfig(stall_timeout=30),
    )


@modes
def test_one_process_has_nobody_who_could_replace_it_sync(mode: ExecutionMode, caplog: Any) -> None:
    server = SyncServer(Application(), _one_process(mode))
    server.start()
    server.stop()
    assert "WorkersConfig.stall_timeout does nothing with one process" in caplog.text


async def test_one_process_has_nobody_who_could_replace_it_async(caplog: Any) -> None:
    server = AsyncServer(Application(), _one_process(AUTO))
    await server.start()
    await server.stop()
    assert "WorkersConfig.stall_timeout does nothing with one process" in caplog.text


# ------------------------------------------------------------------ the figures of status()
def _eventually(check: Any) -> None:
    end = time.monotonic() + 10
    while not check():
        assert time.monotonic() < end
        time.sleep(0.01)


@modes
@pytest.mark.parametrize("awaited", [False, True])
def test_status_tells_how_long_the_oldest_handler_waits(serve: Any, mode: ExecutionMode, awaited: bool) -> None:
    app, go = Application(), threading.Event()
    if awaited:
        if mode is THREADED:
            pytest.skip("one pool")

        async def around(request: AsyncRequest, handler: Any) -> Any:
            return await handler(request)

        app.middlewares.append(around)

    @app.get("/")
    def wait(request: SyncRequest) -> Response:
        go.wait(20)
        return Response()

    with serve(app, mode=mode, handler_threads=1) as srv:

        def pool() -> Any:
            status = srv.server.status()
            return status.awaited_handler_threads if awaited else status.handler_threads

        def get() -> None:
            with SyncClient(config=ClientConfig(trust_env=False)) as client:
                client.get(srv.url())

        assert pool().oldest_wait == 0
        clients = [threading.Thread(target=get) for _ in range(2)]
        try:
            for thread in clients:
                thread.start()
            _eventually(lambda: pool().queued == 1)
            _eventually(lambda: pool().oldest_wait > 0.2)
            assert pool().oldest_wait < 20
        finally:
            go.set()
            for thread in clients:
                thread.join()
        _eventually(lambda: pool().oldest_wait == 0)


def test_a_cancelled_call_waits_no_more() -> None:
    go = threading.Event()
    with HandlerExecutor(1, lambda: None) as pool:
        first = pool.submit(go.wait, 20)
        second = pool.submit(go.wait, 20)
        _eventually(lambda: pool.load()[4] == 1)
        assert pool.load()[2] == 1 and pool.load()[3] > 0
        assert second.cancel()
        # It stays in the queue: clients that give up must not hide that no thread gets free.
        assert pool.load()[2:4] == (1, 0)
        go.set()
        assert first.result()
    with pytest.raises(RuntimeError):
        pool.submit(go.wait)
    assert pool.load()[3] == 0


async def test_status_tells_how_late_the_event_loop_is() -> None:
    server = AsyncServer(Application(), ServerConfig(listen=(ListenConfig(port=0),)))
    server._new_pulse = functools.partial(LoopPulse, interval=0.05)
    assert server.status().loop_delay == 0
    await server.start()
    try:
        seen: list[float | None] = []

        def look() -> None:
            time.sleep(0.4)
            seen.append(server.status().loop_delay)

        thread = threading.Thread(target=look)
        thread.start()
        time.sleep(0.6)  # blocks the loop
        thread.join()
        assert seen[0] is not None and seen[0] > 0.3  # while it was blocked
        await asyncio.sleep(0)
        delay = server.status().loop_delay
        assert delay is not None and delay > 0.4  # the last time that was measured
        end = time.monotonic() + 10
        while (server.status().loop_delay or 0) > 0.2:
            assert time.monotonic() < end
            await asyncio.sleep(0.02)
    finally:
        await server.stop()
    assert server.status().loop_delay == 0


def test_threaded_mode_has_no_event_loop_to_be_late(serve: Any) -> None:
    with serve(Application(), mode=THREADED) as srv:
        assert srv.server.status().loop_delay is None


# ------------------------------------------------------------------ who is stuck
class _Watched:
    """A :class:`StallWatch` of 4 s, which looks every second, and one worker."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.still = False
        monkeypatch.setattr(_stall, "stands_still", lambda pid: self.still)
        self.watch = StallWatch(4, 2)
        self.now = 50.0

    def beat(self, *vitals: Vital) -> None:
        for vital in vitals:
            self.watch.vitals.beat(1, vital, True)

    def look(self, passed: float = 1) -> list[str]:
        self.now += passed
        return [f"{stall.pid} {stall.vital.name} {stall.seconds:g}" for stall in self.watch.look(self.now, {7: 1})]


@pytest.fixture
def watched(monkeypatch: pytest.MonkeyPatch) -> Iterator[_Watched]:
    made = _Watched(monkeypatch)
    yield made
    made.watch.close()


def test_a_worker_that_gets_on_is_not_stuck(watched: _Watched) -> None:
    for _ in range(20):
        watched.beat(*Vital)
        assert watched.look() == []


@pytest.mark.parametrize("stuck", list(Vital))
def test_one_part_that_is_stuck_is_enough(watched: _Watched, stuck: Vital) -> None:
    others = [vital for vital in Vital if vital is not stuck]
    watched.beat(*Vital)
    watched.look()
    for _ in range(4):
        watched.beat(*others)
        assert watched.look() == []
    watched.beat(*others)
    assert watched.look() == [f"7 {stuck.name} 5"]


def test_a_worker_that_starts_or_stops_is_not_stuck(watched: _Watched) -> None:
    for _ in range(20):
        assert watched.look() == []
    watched.beat(*Vital)
    for _ in range(4):
        assert watched.look() == []
    watched.watch.vitals.clear(1)
    for _ in range(20):
        assert watched.look() == []


def test_a_new_worker_starts_from_zero(watched: _Watched) -> None:
    watched.beat(*Vital)
    for _ in range(5):
        assert watched.look() == []
    watched.watch.forget(1)
    watched.beat(*Vital)
    for _ in range(5):
        assert watched.look() == []
    assert watched.look() != []


def test_the_time_that_the_machine_slept_does_not_count(watched: _Watched) -> None:
    watched.beat(*Vital)
    assert watched.look() == []
    assert watched.look(10_000) == []
    assert watched.look() == []
    watched.beat(*Vital)
    assert watched.look() == []


def test_the_time_in_a_debugger_does_not_count(watched: _Watched) -> None:
    watched.beat(*Vital)
    watched.look()
    watched.still = True
    for _ in range(20):
        assert watched.look() == []
    watched.still = False  # it goes on, but has shown nothing yet
    for _ in range(4):
        assert watched.look() == []
    assert watched.look() != []


def test_it_looks_no_more_often_than_it_has_to(watched: _Watched) -> None:
    watched.beat(*Vital)
    watched.look()
    for _ in range(9):
        watched.look(0.1)
    assert watched.watch.due == 52.0
    long = StallWatch(3600, 1)
    assert (long.interval, long.pulse) == (2.0, 1.0)
    long.close()


def test_a_stopped_process_stands_still() -> None:
    command = [sys.executable, "-c", "print(flush=True); input()"]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        try:
            assert child.stdout is not None
            assert child.stdout.readline()  # it runs: macOS can lose a SIGSTOP in the first ms of a process
            assert not stands_still(child.pid)
            child.send_signal(signal.SIGSTOP)
            _eventually(lambda: stands_still(child.pid))
            child.send_signal(signal.SIGCONT)
            _eventually(lambda: not stands_still(child.pid))
        finally:
            child.kill()
    assert not stands_still(child.pid)  # gone


@pytest.mark.parametrize(("state", "still"), [("Ss\n", False), ("T\n", True), ("SX+\n", True), ("", False)])
def test_without_proc_ps_tells(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, state: str, still: bool) -> None:
    asked: list[Any] = []

    def run(command: list[str], **options: Any) -> subprocess.CompletedProcess[str]:
        asked.append(command)
        return subprocess.CompletedProcess(command, 0, stdout=state)

    monkeypatch.setattr(subprocess, "run", run)
    assert stands_still(4711, tmp_path) is still
    assert asked == [["/bin/ps", "-o", "state=", "-p", "4711"]]


def test_a_traced_process_stands_still(tmp_path: Path) -> None:
    (tmp_path / "self").mkdir()
    for pid, status in {"8": "odd\n", "9": "State:\t\nTracerPid:\t0\n"}.items():
        (tmp_path / pid).mkdir()
        (tmp_path / pid / "status").write_text(status)
        assert not stands_still(int(pid), tmp_path)
    (tmp_path / "7").mkdir()
    (tmp_path / "7" / "status").write_text("Name:\tx: y\nState:\tS (sleeping)\nTracerPid:\t12\n")
    assert stands_still(7, tmp_path)


# ------------------------------------------------------------------ real workers
_SCRIPT = r"""
import logging, os, sys, threading, time
from wirehawk.web import *

logging.basicConfig(format="%(process)d %(message)s")
logging.getLogger("wirehawk.web").setLevel(logging.INFO)
mode, port, restart = sys.argv[1:]
app = Application(config=ServerConfig(
    listen=(ListenConfig(port=int(port), reuse_port=True),),
    execution=ExecutionConfig(mode=ExecutionMode(mode), io_threads=1, handler_threads=1),
    timeouts=ServerTimeouts(shutdown_grace=0.2),
    workers=WorkersConfig(processes=2, stall_timeout=2, kill_after=0.3, restart_on_crash=restart == "yes"),
))

@app.get("/")
def pid(request):
    return Response(text=str(os.getpid()))

@app.get("/keep-the-gil")
def keep(request):
    print("blocked", os.getpid(), flush=True)
    sum(range(10**12))

@app.get("/block")
def block(request):
    print("blocked", os.getpid(), flush=True)
    threading.Event().wait()

if mode == "auto":
    @app.get("/block-loop")
    async def block_loop(request):
        print("blocked", os.getpid(), flush=True)
        threading.Event().wait()

app.run()
"""


@contextlib.contextmanager
def _workers(mode: ExecutionMode, port: int, log: Path, restart: bool = True) -> Iterator[subprocess.Popen[str]]:
    command = [sys.executable, "-c", _SCRIPT, mode.value, str(port), "yes" if restart else "no"]
    with (
        log.open("w") as errors,
        subprocess.Popen(command, stdout=subprocess.PIPE, stderr=errors, text=True) as process,
    ):
        try:
            # Both: where the newest one gets all connections, the other would take them from a stuck one.
            _eventually(lambda: len(_listening(log)) == 2 and _pid(port) is not None)
            yield process
        finally:
            process.terminate()
            try:
                process.wait(20)
            finally:
                process.kill()


def _listening(log: Path) -> set[int]:
    """The workers that have listened so far."""
    return {int(line.split()[0]) for line in log.read_text().splitlines() if " listening on " in line}


def _pid(port: int) -> int | None:
    """Of a worker that answers, over a connection of its own."""
    config = ClientConfig(trust_env=False, timeout=Timeout(total=0.5))
    try:
        with SyncClient(config=config) as client:
            return int(client.get(f"http://127.0.0.1:{port}/").text)
    except WirehawkError:
        return None


def _send(port: int, path: str) -> socket.socket:
    sock = socket.create_connection(("127.0.0.1", port))
    sock.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    return sock


def _runs(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


@needs_fork
def test_a_worker_with_a_blocked_event_loop_is_replaced(worker_port: int, tmp_path: Path) -> None:
    log = tmp_path / "log"
    with _workers(AUTO, worker_port, log) as process, _send(worker_port, "/block-loop"):
        assert process.stdout is not None
        first = _listening(log)
        stuck = int(process.stdout.readline().split()[1])
        _eventually(lambda: not _runs(stuck))
        # Only Linux spreads the connections. On macOS the worker that listens last gets them all, so the
        # one that was left may never answer.
        _eventually(lambda: _pid(worker_port) not in {None, *first})
    text = log.read_text()
    assert f"worker {stuck} is stuck, ending it (WorkersConfig.stall_timeout): for " in text
    assert "s, its event loop did not turn" in text
    assert f"worker {stuck} did not stop in time; killing it" in text


@needs_fork
@pytest.mark.timeout(30)  # its waits alone take 6 s
@modes
def test_a_worker_whose_handlers_get_no_thread_is_replaced(
    mode: ExecutionMode, worker_port: int, tmp_path: Path
) -> None:
    log = tmp_path / "log"
    with _workers(mode, worker_port, log) as process, _send(worker_port, "/block"):
        assert process.stdout is not None
        first = _listening(log)
        stuck = int(process.stdout.readline().split()[1])
        time.sleep(3)
        assert _runs(stuck)  # its thread is busy, and nobody waits for it
        end = time.monotonic() + 15
        while _runs(stuck):
            assert time.monotonic() < end
            _pid(worker_port)  # some of these go to that worker, and time out
        # Only Linux spreads the connections. On macOS the worker that listens last gets them all, so the
        # one that was left may never answer.
        _eventually(lambda: _pid(worker_port) not in {None, *first})
    text = log.read_text()
    assert f"worker {stuck} is stuck" in text and "`def` handlers waited and none got a thread" in text


@needs_fork
def test_a_worker_whose_first_handler_keeps_the_gil_is_replaced(worker_port: int, tmp_path: Path) -> None:
    log = tmp_path / "log"
    command = [sys.executable, "-c", _SCRIPT, "threaded", str(worker_port), "yes"]
    with log.open("w") as errors, subprocess.Popen(command, stdout=subprocess.PIPE, stderr=errors, text=True) as run:
        try:
            assert run.stdout is not None
            sent: list[socket.socket] = []

            def send() -> bool:
                with contextlib.suppress(ConnectionRefusedError):
                    sent.append(_send(worker_port, "/keep-the-gil"))
                return bool(sent)

            _eventually(send)
            stuck = int(run.stdout.readline().split()[1])
            _eventually(lambda: not _runs(stuck))
            sent[0].close()
        finally:
            run.terminate()
            try:
                run.wait(20)
            finally:
                run.kill()
    assert f"worker {stuck} is stuck" in log.read_text()


@needs_fork
@pytest.mark.timeout(30)  # its waits alone take 6 s
def test_without_restart_the_place_of_a_stuck_worker_stays_empty(worker_port: int, tmp_path: Path) -> None:
    log = tmp_path / "log"
    with _workers(AUTO, worker_port, log, restart=False) as process:
        assert process.stdout is not None
        for _ in range(2):
            with _send(worker_port, "/block-loop"):
                stuck = int(process.stdout.readline().split()[1])
                _eventually(lambda pid=stuck: not _runs(pid))
        assert process.wait(10) == 1  # none is left
    assert "no worker process is left" in log.read_text()


@needs_fork
@pytest.mark.skipif(sys.platform != "linux", reason="needs to find the workers of a process")
def test_stopped_workers_are_not_ended(worker_port: int, tmp_path: Path) -> None:
    log = tmp_path / "log"
    with _workers(AUTO, worker_port, log) as process:
        children = Path(f"/proc/{process.pid}/task/{process.pid}/children").read_text().split()
        workers = [int(pid) for pid in children]
        assert len(workers) == 2
        for pid in workers:
            os.kill(pid, signal.SIGSTOP)
        time.sleep(4)
        for pid in workers:
            os.kill(pid, signal.SIGCONT)
        time.sleep(1)
        assert all(_runs(pid) for pid in workers)
        assert _pid(worker_port) in workers
    assert "stuck" not in log.read_text()


# ------------------------------------------------------------------ in the worker
@modes
def test_a_server_shows_its_parts_while_it_runs(mode: ExecutionMode) -> None:
    go = threading.Event()
    app = Application()

    @app.get("/")
    def wait(request: SyncRequest) -> Response:
        go.wait(20)
        return Response()

    server = SyncServer(app, _one_process(mode))
    watch = StallWatch(0.8, 1)
    turns = server._handler_turns = _HandlerTurns(server, watch, 0)
    beat = functools.partial(watch.vitals.beat, 0, Vital.LOOP)
    server._new_pulse = functools.partial(LoopPulse, interval=watch.pulse, beat=beat)
    turns.show()
    assert watch.vitals.read(0) == (0, 0, 0)  # it has not started
    server.start()
    try:
        loop, handlers, awaited = watch.vitals.read(0)
        assert (loop > 0, handlers, awaited) == (mode is AUTO, 1, 1)  # at once
        if mode is AUTO:
            _eventually(lambda: watch.vitals.read(0)[0] > loop)
        socks = [_send(server.addresses[0].port, "/") for _ in range(2)]
        _eventually(lambda: server.status().handler_threads.queued == 1)
        turns.show()  # one got its thread
        before = watch.vitals.read(0)[1:]
        turns.show()
        after = watch.vitals.read(0)[1:]
        assert after[0] == before[0]  # the other waits, and none got one since
        assert after[1] == before[1] + 1  # nothing waits here
        go.set()
        _eventually(lambda: server.status().handler_threads.queued == 0)
        turns.show()
        assert watch.vitals.read(0)[1] == after[0] + 1
        for sock in socks:
            sock.close()
    finally:
        go.set()
        server.stop()
    turns.show()
    assert watch.vitals.read(0) == (0, 0, 0)
    watch.close()
