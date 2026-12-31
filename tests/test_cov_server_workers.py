"""Multi-process workers: the WorkerSupervisor's fork/wait/restart logic and a real end-to-end run."""

from __future__ import annotations

import contextlib
import errno
import http.client
import itertools
import json
import logging
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import replace
from fractions import Fraction
from pathlib import Path

import pytest
from wirehawk.web import (
    Application,
    AsyncRequest,
    BanList,
    ListenConfig,
    LoginProtection,
    RateLimit,
    RateLimiter,
    Response,
    ServerConfig,
    ServerTimeouts,
    SyncServer,
    WorkersConfig,
    _stall,
)
from wirehawk.web import server as server_mod
from wirehawk.web._sockets import WorkerSockets
from wirehawk.web._stall import Vital
from wirehawk.web.rate_limit import check_rate_limit
from wirehawk.web.server import WorkerSupervisor

DEADLINE = 4.0

pytestmark = pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork()")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_server(processes: int = 2, restart_on_crash: bool = True) -> SyncServer:
    app = Application()

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        return Response(text="ok")

    cfg = ServerConfig(
        listen=(ListenConfig(host="127.0.0.1", port=free_port()), ListenConfig(host="127.0.0.1", port=free_port())),
        workers=WorkersConfig(processes=processes, restart_on_crash=restart_on_crash),
    )
    return SyncServer(app, cfg)


def exited(code: int) -> int:
    """A wait() status for a normal exit with ``code``."""
    return (code & 0xFF) << 8


class FakeClock:
    """Manual monotonic clock; ``sleep`` advances it and records the delay."""

    def __init__(self) -> None:
        self.now = 100.0
        self.slept: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


#: What happens while the supervisor waits: the worker that ends, with its status, or None for nothing.
type Event = Callable[[FakeOS], tuple[int, int] | None]


class FakeOS:
    """Scripted os.fork / os.waitpid / os.kill and a manual clock for driving the supervisor in-process.

    Each time the supervisor has nothing to do but wait, the next event
    happens. While a restart is due, its time passes instead. After the last
    event, someone else has waited for the workers that are left.
    """

    def __init__(self, monkeypatch: pytest.MonkeyPatch, events: list[Event]) -> None:
        self.next_pid = 1000
        self.forked: list[int] = []
        self.killed: list[tuple[int, int]] = []
        self.dead: set[int] = set()
        self.ended: dict[int, int] = {}
        self.events = list(events)
        self.over = False
        self.clock = FakeClock()
        monkeypatch.setattr(os, "fork", self.fork)
        monkeypatch.setattr(os, "waitpid", self.waitpid)
        monkeypatch.setattr(os, "kill", self.kill)

    def supervisor(self, server: SyncServer) -> WorkerSupervisor:
        sup = WorkerSupervisor(server)

        def pause(timeout: float | None) -> None:
            if sup.due and not sup.stopping:
                assert timeout is not None
                self.clock.sleep(timeout)
            elif self.events:
                if (ended := self.events.pop(0)(self)) is not None:
                    self.ended[ended[0]] = ended[1]
            else:
                self.over = True

        sup.clock = self.clock
        sup.pause = pause
        return sup

    def fork(self) -> int:
        self.next_pid += 1
        self.forked.append(self.next_pid)
        return self.next_pid

    def waitpid(self, pid: int, options: int) -> tuple[int, int]:
        assert pid in self.forked and options == os.WNOHANG  # never -1: other children are not the supervisor's
        if pid in self.ended:
            return pid, self.ended.pop(pid)
        if self.over:
            raise ChildProcessError("no children")
        return 0, 0

    def kill(self, pid: int, sig: int) -> None:
        if pid in self.dead:
            raise ProcessLookupError(pid)
        self.killed.append((pid, sig))

    @staticmethod
    def deliver(sig: int) -> None:
        handler = signal.getsignal(sig)
        assert callable(handler)
        handler(sig, None)


@pytest.fixture
def saved_signals() -> Iterator[None]:
    before = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGCHLD)}
    try:
        yield
    finally:
        for s, h in before.items():
            signal.signal(s, h)
    # the supervisor restores the handlers itself
    assert {s: signal.getsignal(s) for s in before} == before


main_thread_only = pytest.mark.skipif(
    threading.current_thread() is not threading.main_thread(), reason="installs signal handlers"
)


# ---------------------------------------------------------------- configuration
def test_supervisor_config_forces_reuse_port_and_single_process_children() -> None:
    server = make_server(processes=3)
    sup = WorkerSupervisor(server)
    assert sup.server is server
    assert all(spec.reuse_port for spec in sup.config.listen)
    assert [s.port for s in sup.config.listen] == [s.port for s in server.config.listen]
    assert sup.config.workers.processes == 1
    assert server.config.workers.processes == 3  # the original config is untouched
    assert sup.children == {} and not sup.stopping


def test_supervisor_needs_fork(monkeypatch: pytest.MonkeyPatch) -> None:
    server = make_server()
    monkeypatch.delattr(os, "fork")
    with pytest.raises(RuntimeError, match=r"os\.fork"):
        WorkerSupervisor(server)


def test_multi_process_config_needs_fixed_ports() -> None:
    with pytest.raises(ValueError, match="fixed ports"):
        ServerConfig(listen=(ListenConfig(port=0),), workers=WorkersConfig(processes=2))


def test_run_delegates_to_supervisor(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[WorkerSupervisor] = []

    def fake_run(self: WorkerSupervisor) -> None:
        calls.append(self)

    monkeypatch.setattr(WorkerSupervisor, "run", fake_run)
    monkeypatch.setattr(SyncServer, "_run_single", lambda self: pytest.fail("_run_single must not be called"))
    server = make_server(processes=2)
    server.run()
    assert len(calls) == 1 and calls[0].server is server


# ---------------------------------------------------------------- parent side
@main_thread_only
def test_supervisor_restarts_crashed_workers_then_stops_on_signal(
    monkeypatch: pytest.MonkeyPatch, saved_signals: None, caplog: pytest.LogCaptureFixture
) -> None:
    def sigterm(fake: FakeOS) -> None:
        fake.dead.add(fake.forked[1])  # already gone: kill() raises ProcessLookupError
        fake.deliver(signal.SIGTERM)

    fake = FakeOS(
        monkeypatch,
        [
            lambda f: (f.forked[0], exited(3)),
            lambda f: None,  # a signal that says nothing about a worker
            sigterm,
            lambda f: (f.forked[1], exited(0)),
            lambda f: (f.forked[2], exited(0)),
        ],
    )
    sup = fake.supervisor(make_server(processes=2))
    with caplog.at_level(logging.WARNING, logger="wirehawk.web"):
        sup.run()
    # two workers, one restart into the crashed worker's slot
    assert fake.forked == [1001, 1002, 1003]
    assert sup.stopping
    assert sup.children == {}
    assert fake.killed == [(1003, signal.SIGTERM)]
    assert "worker 1001 exited with 3" in caplog.text


@main_thread_only
def test_supervisor_restart_reuses_slot(monkeypatch: pytest.MonkeyPatch, saved_signals: None) -> None:
    slots: list[dict[int, int]] = []

    def crash_second(fake: FakeOS) -> tuple[int, int]:
        slots.append(dict(sup.children))
        return fake.forked[1], exited(1)

    def stop(fake: FakeOS) -> None:
        slots.append(dict(sup.children))
        fake.deliver(signal.SIGINT)

    fake = FakeOS(
        monkeypatch,
        [crash_second, stop, lambda f: (f.forked[0], exited(0)), lambda f: (f.forked[2], exited(0))],
    )
    sup = fake.supervisor(make_server(processes=2))
    sup.run()
    assert slots == [{1001: 0, 1002: 1}, {1001: 0, 1003: 1}]
    assert sorted(fake.killed) == [(1001, signal.SIGTERM), (1003, signal.SIGTERM)]


@main_thread_only
@pytest.mark.parametrize("last", [exited(0), 9], ids=["done", "killed"])
def test_supervisor_without_restart_ends_with_its_workers(
    monkeypatch: pytest.MonkeyPatch, saved_signals: None, caplog: pytest.LogCaptureFixture, last: int
) -> None:
    fake = FakeOS(monkeypatch, [lambda f: (f.forked[0], exited(2)), lambda f: (f.forked[1], last)])
    sup = fake.supervisor(make_server(processes=2, restart_on_crash=False))
    emptied: list[int] = []
    monkeypatch.setattr(WorkerSockets, "close_slot", lambda self, slot: emptied.append(slot))
    with (
        caplog.at_level(logging.WARNING, logger="wirehawk.web"),
        pytest.raises(RuntimeError, match="no worker process is left") if last else contextlib.nullcontext(),
    ):
        sup.run()
    assert fake.forked == [1001, 1002]
    assert emptied == [0, 1, 0, 1]  # as each one ends, and at the end of run()
    assert sup.children == {} and not sup.stopping
    assert "worker 1001 exited with 2" in caplog.text
    assert f"worker 1002 exited with {-last}" in caplog.text


@main_thread_only
def test_supervisor_goes_on_when_others_wait_for_its_workers(
    monkeypatch: pytest.MonkeyPatch, saved_signals: None, caplog: pytest.LogCaptureFixture
) -> None:
    """Code of the application that waits for all child processes takes the status away."""
    fake = FakeOS(monkeypatch, [])
    sup = fake.supervisor(make_server(processes=2, restart_on_crash=False))
    with pytest.raises(RuntimeError, match="no worker process is left"):
        sup.run()
    assert fake.forked == [1001, 1002]
    assert sup.children == {}
    assert "worker 1002 exited with an unknown status" in caplog.text


@main_thread_only
def test_supervisor_backs_off_and_gives_up_on_a_crash_loop(
    monkeypatch: pytest.MonkeyPatch, saved_signals: None, caplog: pytest.LogCaptureFixture
) -> None:
    def crash_latest(fake: FakeOS) -> tuple[int, int]:
        fake.clock.now += 0.01  # dies right after starting
        return fake.forked[-1], exited(1)

    fake = FakeOS(monkeypatch, [crash_latest] * 10)
    sup = fake.supervisor(make_server(processes=1))
    emptied: list[int] = []
    monkeypatch.setattr(WorkerSockets, "close_slot", lambda self, slot: emptied.append(len(fake.forked)))
    with caplog.at_level(logging.WARNING, logger="wirehawk.web"), pytest.raises(RuntimeError, match="no worker"):
        sup.run()
    # 1 initial worker + 9 restarts; the 10th rapid failure gives the slot up
    assert len(fake.forked) == 10
    assert emptied == [10, 10]  # only then, and at the end of run()
    assert sup.children == {}
    assert fake.clock.slept == pytest.approx([0.1, 0.2, 0.4, 0.8, 1.6, 3.2, 5, 5, 5])
    assert "worker slot 0 failed 10 times in a row; not restarting it" in caplog.text
    assert any(r.levelno == logging.ERROR for r in caplog.records)


@main_thread_only
def test_supervisor_backoff_resets_after_a_long_lived_worker(
    monkeypatch: pytest.MonkeyPatch, saved_signals: None
) -> None:
    def crash(lifetime: float) -> Event:
        def wait(fake: FakeOS) -> tuple[int, int]:
            fake.clock.now += lifetime
            return fake.forked[-1], exited(1)

        return wait

    fake = FakeOS(monkeypatch, [crash(0.01), crash(0.01), crash(60.0), lambda f: f.deliver(signal.SIGTERM)])
    fake.supervisor(make_server(processes=1)).run()
    assert len(fake.forked) == 4
    # backoffs before each restart: 0.1, 0.2, then back to 0.1 after the worker lived 60 s
    assert fake.clock.slept == pytest.approx([0.1, 0.2, 0.1])


@main_thread_only
def test_supervisor_backoff_is_interrupted_by_stop_signal(monkeypatch: pytest.MonkeyPatch, saved_signals: None) -> None:
    fake = FakeOS(monkeypatch, [lambda f: (f.forked[-1], exited(1))])
    sup = fake.supervisor(make_server(processes=1))
    pause = sup.pause

    def stop_in_backoff(timeout: float | None) -> None:
        if sup.due:
            fake.deliver(signal.SIGTERM)
        else:
            pause(timeout)

    sup.pause = stop_in_backoff
    sup.run()  # a stop, not a failure
    assert fake.forked == [1001]  # no restart once stopping


@main_thread_only
def test_supervisor_restarts_each_slot_in_its_own_time(monkeypatch: pytest.MonkeyPatch, saved_signals: None) -> None:
    def both_end(fake: FakeOS) -> None:
        fake.ended.update({1001: exited(1), 1002: exited(1)})

    fake = FakeOS(monkeypatch, [both_end, lambda f: f.deliver(signal.SIGTERM)])
    server = make_server(processes=2)
    server.config = replace(server.config, workers=replace(server.config.workers, restart_backoff=5.0))
    fake.supervisor(server).run()
    assert len(fake.forked) == 4
    assert fake.clock.slept == [5.0]  # not one after the other


@main_thread_only
def test_supervisor_tries_a_failed_fork_again(
    monkeypatch: pytest.MonkeyPatch, saved_signals: None, caplog: pytest.LogCaptureFixture
) -> None:
    fake = FakeOS(monkeypatch, [lambda f: f.deliver(signal.SIGTERM)])
    failures = [BlockingIOError(errno.EAGAIN, "Resource temporarily unavailable")]

    def fork() -> int:
        if failures:
            raise failures.pop()
        return fake.fork()

    monkeypatch.setattr(os, "fork", fork)
    sup = fake.supervisor(make_server(processes=2))
    sup.run()
    assert len(fake.forked) == 2  # the first slot got its worker later
    assert fake.clock.slept == pytest.approx([0.1])
    assert "cannot fork a worker process: [Errno" in caplog.text


@main_thread_only
def test_supervisor_gives_up_when_it_can_never_fork(monkeypatch: pytest.MonkeyPatch, saved_signals: None) -> None:
    fake = FakeOS(monkeypatch, [])

    def fork() -> int:
        raise OSError(errno.ENOMEM, "Cannot allocate memory")

    monkeypatch.setattr(os, "fork", fork)
    with pytest.raises(RuntimeError, match="no worker process is left"):
        fake.supervisor(make_server(processes=2)).run()


@main_thread_only
def test_supervisor_stops_its_workers_before_it_raises(monkeypatch: pytest.MonkeyPatch, saved_signals: None) -> None:
    def broken(fake: FakeOS) -> None:
        raise LookupError("a bug")

    fake = FakeOS(monkeypatch, [broken, lambda f: (f.forked[0], exited(0)), lambda f: (f.forked[1], exited(0))])
    sup = fake.supervisor(make_server(processes=2))
    with pytest.raises(LookupError, match="a bug"):
        sup.run()
    assert fake.killed == [(1001, signal.SIGTERM), (1002, signal.SIGTERM)]
    assert sup.children == {} and sup.pipes == []


@main_thread_only
def test_supervisor_stops_a_worker_forked_during_the_signal(
    monkeypatch: pytest.MonkeyPatch, saved_signals: None
) -> None:
    # Nothing happens in the first wait: the signal ends it at once.
    fake = FakeOS(monkeypatch, [lambda f: None, lambda f: (f.forked[0], exited(0))])

    def fork() -> int:
        fake.deliver(signal.SIGTERM)  # before the supervisor knows the pid
        return fake.fork()

    monkeypatch.setattr(os, "fork", fork)
    fake.supervisor(make_server(processes=3)).run()
    assert fake.forked == [1001]  # and no further ones
    assert fake.killed == [(1001, signal.SIGTERM)]


@main_thread_only
def test_supervisor_blocks_signals_while_it_forks(monkeypatch: pytest.MonkeyPatch, saved_signals: None) -> None:
    """The child would run the supervisor's handlers until it has its own."""
    fake = FakeOS(monkeypatch, [lambda f: f.deliver(signal.SIGTERM)])
    before = signal.pthread_sigmask(signal.SIG_BLOCK, ())
    masks = []

    def fork() -> int:
        masks.append(signal.pthread_sigmask(signal.SIG_BLOCK, ()))
        return fake.fork()

    monkeypatch.setattr(os, "fork", fork)
    fake.supervisor(make_server(processes=1)).run()
    assert masks[0] >= {signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGCHLD}
    assert signal.pthread_sigmask(signal.SIG_BLOCK, ()) == before


def test_workers_config_validates_restart_policy() -> None:
    with pytest.raises(ValueError, match="max_rapid_restarts"):
        WorkersConfig(max_rapid_restarts=0)
    with pytest.raises(ValueError, match="restart_backoff"):
        WorkersConfig(restart_backoff=-1)


def _delay_after(failures: int, policy: WorkersConfig) -> float | None:
    """Return the delay after consecutive quick exits, or None if the supervisor gives up."""
    server = SyncServer(Application(), ServerConfig(workers=policy))
    clock = FakeClock()
    sup = WorkerSupervisor(server)
    sup.clock = clock
    sup.slots[0] = server_mod._SlotState(started=clock.now, failures=failures - 1)
    delay = sup._restart_delay(0)
    assert sup.slots[0].failures == failures
    return delay


# Keep even the largest exponent safe to evaluate if the old power calculation returns.
MANY_FAILURES = 1_000_000
PATIENT = MANY_FAILURES + 1


@pytest.mark.parametrize("backoff", [0.1, 0.3, 1, 7])
@pytest.mark.parametrize("cap", [5.0, 60, 1e300])
def test_restart_backoff_doubles_up_to_its_cap(backoff: float, cap: float) -> None:
    policy = WorkersConfig(restart_backoff=backoff, restart_backoff_max=cap, max_rapid_restarts=PATIENT)
    for failures in range(1, 200):
        assert _delay_after(failures, policy) == min(backoff * 2 ** (failures - 1), cap)


@pytest.mark.parametrize("failures", [1023, 1024, 1025, 1026, 1100, 5000])
@pytest.mark.parametrize("backoff", [0.1, 1, 1.7e308, 10**308])
def test_restart_backoff_stays_at_its_cap_beyond_every_float(failures: int, backoff: float) -> None:
    """2.0**1024 is no float: the supervisor died of an OverflowError instead of restarting its worker."""
    for cap in (5.0, 5, 1.7e308, 0):
        policy = WorkersConfig(restart_backoff=backoff, restart_backoff_max=cap, max_rapid_restarts=PATIENT)
        assert _delay_after(failures, policy) == min(Fraction(backoff) * 2 ** (failures - 1), Fraction(cap))


@pytest.mark.parametrize("failures", [1024, 1025, 1026, 1100])
def test_restart_backoff_of_the_smallest_float(failures: int) -> None:
    """2**1074 times 5e-324 is 1.0, although 2**1074 is no float itself."""
    policy = WorkersConfig(restart_backoff=5e-324, restart_backoff_max=5.0, max_rapid_restarts=PATIENT)
    assert _delay_after(failures, policy) == {1024: 2.0**-51, 1025: 2.0**-50, 1026: 2.0**-49, 1100: 5.0}[failures]
    assert _delay_after(1075, policy) == 1.0


@pytest.mark.parametrize("failures", [1, 1025, MANY_FAILURES])
def test_restart_backoff_can_be_zero(failures: int) -> None:
    for zero in (0, 0.0):
        policy = WorkersConfig(restart_backoff=zero, max_rapid_restarts=PATIENT)
        assert _delay_after(failures, policy) == 0


@pytest.mark.parametrize("backoff", [5e-324, 0.1, 1])
def test_restart_backoff_after_many_failures(backoff: float) -> None:
    policy = WorkersConfig(restart_backoff=backoff, max_rapid_restarts=PATIENT)
    assert _delay_after(MANY_FAILURES, policy) == policy.restart_backoff_max


@pytest.mark.parametrize("limit", [2, 10, 1025, MANY_FAILURES])
def test_restart_limit_and_reset_with_many_failures(limit: int) -> None:
    policy = WorkersConfig(restart_backoff=0.25, max_rapid_restarts=limit)
    assert _delay_after(limit - 1, policy) == min(0.25 * 2 ** min(limit - 2, 10), 5.0)
    assert _delay_after(limit, policy) is None
    server = SyncServer(Application(), ServerConfig(workers=policy))
    clock = FakeClock()
    sup = WorkerSupervisor(server)
    sup.clock = clock
    sup.slots[0] = server_mod._SlotState(started=clock.now, failures=limit - 1)
    clock.now += policy.restart_reset_after + 1  # it ran long enough
    assert sup._restart_delay(0) == 0.25
    assert sup.slots[0].failures == 1


@main_thread_only
def test_supervisor_goes_on_after_more_failures_than_a_float_can_double(
    monkeypatch: pytest.MonkeyPatch, saved_signals: None
) -> None:
    crashes = 1100

    def crash(fake: FakeOS) -> tuple[int, int]:
        return fake.forked[-1], exited(1)

    fake = FakeOS(monkeypatch, [crash] * crashes)
    server = make_server(processes=1)
    policy = replace(server.config.workers, restart_backoff_max=0.1, max_rapid_restarts=crashes)
    server.config = replace(server.config, workers=policy)
    with pytest.raises(RuntimeError, match="no worker"):
        fake.supervisor(server).run()
    assert len(fake.forked) == crashes  # the first worker and a restart after every failure but the last
    assert sum(fake.clock.slept) == pytest.approx(0.1 * (crashes - 1))


# ---------------------------------------------------------------- child side
class _Exit(Exception):
    def __init__(self, code: int) -> None:
        self.code = code


@pytest.mark.parametrize("crash", [False, True])
def test_child_branch_runs_single_server_and_exits(
    monkeypatch: pytest.MonkeyPatch, saved_signals: None, caplog: pytest.LogCaptureFixture, crash: bool
) -> None:
    ran: list[SyncServer] = []

    def _run_single(self: SyncServer) -> None:
        ran.append(self)
        if crash:
            raise OSError("bind failed")

    def fake_exit(code: int) -> None:
        raise _Exit(code)

    monkeypatch.setattr(os, "fork", lambda: 0)
    monkeypatch.setattr(os, "_exit", fake_exit)
    monkeypatch.setattr(SyncServer, "_run_single", _run_single)
    server = make_server(processes=2)
    sup = WorkerSupervisor(server)
    asked = threading.Event()
    monkeypatch.setattr(SyncServer, "_request_tls_reload", lambda self: asked.set())
    orphaned = threading.Event()
    monkeypatch.setattr(WorkerSupervisor, "_orphaned", lambda self: orphaned.set())
    sup._open_pipes()
    assert sup.lifeline is not None and sup.lifeline_write is not None and sup.wakeup is not None
    lifeline_write = sup.lifeline_write
    supervisors_own = os.dup(lifeline_write)  # the child closes its copy
    wakeup = sup.wakeup
    with caplog.at_level(logging.ERROR, logger="wirehawk.web"), pytest.raises(_Exit) as info:
        sup._spawn(0)
    (watcher,) = [t for t in threading.enumerate() if t.name == "wirehawk-supervisor-watch"]
    sup.reload_workers()
    assert asked.wait(5)  # the child watches its pipe
    assert not orphaned.is_set()
    os.close(supervisors_own)
    watcher.join(5)
    assert orphaned.is_set() and not watcher.is_alive()
    for fd in (lifeline_write, *wakeup):
        with pytest.raises(OSError, match="Bad file descriptor"):
            os.fstat(fd)
    for fd in (*itertools.chain.from_iterable(sup.pipes), sup.lifeline):
        os.close(fd)
    assert info.value.code == (1 if crash else 0)
    assert ("crashed" in caplog.text) is crash
    assert len(ran) == 1
    child = ran[0]
    assert child.app is server.app
    assert child.config.workers.processes == 1
    assert all(spec.reuse_port for spec in child.config.listen)
    assert sup.children == {}  # the child never registers itself


# ---------------------------------------------------------------- real processes
_WORKERS_SCRIPT = r"""
import os, sys
from pathlib import Path
from wirehawk.web import Application, ExecutionConfig, ListenConfig, Response, ServerConfig, WorkersConfig, run_app

app = Application()

def record_worker(app):
    (Path(sys.argv[2]) / str(os.getpid())).touch()

app.on_startup.append(record_worker)

@app.get("/")
async def index(request):
    return Response(text=str(os.getpid()))

@app.get("/status")
async def status(request):
    return Response(text=request.server.status().to_json())

@app.get("/crash")
async def crash(request):
    os._exit(3)

cfg = ServerConfig(
    listen=(ListenConfig(host="127.0.0.1", port=int(sys.argv[1]), reuse_port=True),),
    execution=ExecutionConfig(io_threads=1, handler_threads=1),
    workers=WorkersConfig(processes=2, restart_on_crash=True),
)
print("supervisor", os.getpid(), flush=True)
run_app(app, config=cfg)
print("supervisor exit", flush=True)
"""


def _get(port: int, path: str = "/") -> str | None:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1.0)
    try:
        conn.request("GET", path, headers={"Connection": "close"})
        return conn.getresponse().read().decode()
    except (OSError, http.client.HTTPException):
        return None
    finally:
        conn.close()


def _wait_for_pids(port: int, want: Callable[[set[int]], bool], seen: set[int]) -> None:
    end = time.monotonic() + DEADLINE
    while not want(seen):
        if time.monotonic() > end:
            raise AssertionError(f"workers seen so far: {seen}")
        body = _get(port)
        if body:
            seen.add(int(body))
        else:
            time.sleep(0.02)


def test_worker_port_refuses_connections_before_startup(worker_port: int) -> None:
    with socket.socket() as probe, pytest.raises(ConnectionRefusedError):
        probe.settimeout(1)
        probe.connect(("127.0.0.1", worker_port))


def test_real_workers_share_port_restart_and_stop_on_sigterm(tmp_path: Path, worker_port: int) -> None:
    port = worker_port
    proc = subprocess.Popen(
        [sys.executable, "-c", _WORKERS_SCRIPT, str(port), str(tmp_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )

    def started() -> set[int]:
        return {int(p.name) for p in tmp_path.iterdir()}

    workers: set[int] = set()
    try:
        # Only Linux SO_REUSEPORT spreads connections over the workers; on
        # macOS/BSD the most recently bound socket receives all of them.
        spread = 2 if sys.platform.startswith("linux") else 1
        # A worker that never got a request can serve the next one after the
        # crash. Identify both original workers independently of port sharing.
        _wait_for_pids(port, lambda s: len(s) >= spread and len(started()) >= 2, workers)
        first = started()
        assert len(first) == 2 and workers <= first
        assert proc.pid not in first  # requests are served by forked workers
        workers.update(first)
        status = json.loads(_get(port, "/status") or "")
        assert (status["state"], status["pid"] in first) == ("running", True)  # each worker tells its own
        assert _get(port, "/crash") is None  # the worker dies mid-request
        # the supervisor forks a replacement
        _wait_for_pids(port, lambda s: bool(s - first), workers)
        assert len(workers) == 3 and workers == started()
        proc.send_signal(signal.SIGTERM)
        out, err = proc.communicate(timeout=DEADLINE)
        assert proc.returncode == 0, err[-2000:]
        assert "supervisor exit" in out
        assert "exited with 3" in err
        # all workers were reaped by the supervisor before it exited
        for pid in workers:
            with pytest.raises(ProcessLookupError):
                os.kill(pid, 0)
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(DEADLINE)
        for pid in workers:
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)


_FAILURES_SCRIPT = r"""
import os, signal, subprocess, sys, threading, time, urllib.request
from wirehawk.web import *

app = Application()

@app.get("/")
async def index(request):
    return Response(text=str(os.getpid()))

@app.get("/block")
async def block(request):
    time.sleep(60)

@app.get("/crash")
async def crash(request):
    os._exit(3)

def fail(app):
    raise LookupError("no database")

what = sys.argv[2]
if what == "fail":
    app.on_startup.append(fail)
if what == "blocked":  # as left by the process that started this one
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGCHLD})
    def tell(app):
        assert signal.pthread_sigmask(signal.SIG_BLOCK, ()) == {signal.SIGCHLD}
    app.on_startup.append(tell)
if what == "fork":  # a process of the application's own, without exec()
    def fork_later():
        while urllib.request.urlopen(f"http://127.0.0.1:{sys.argv[1]}/").status != 200:
            pass
        if os.fork() == 0:
            time.sleep(60)
            os._exit(0)
        print("forked", flush=True)
    def patiently():
        while True:
            try:
                return fork_later()
            except OSError:
                time.sleep(0.02)
    threading.Thread(target=patiently, daemon=True).start()
if what == "slow":
    def slow(app):
        print("starting", flush=True)
        time.sleep(30)
    app.on_startup.append(slow)
cfg = ServerConfig(
    listen=(ListenConfig(host="127.0.0.1", port=int(sys.argv[1]), reuse_port=True),),
    timeouts=ServerTimeouts(shutdown_grace=0.2),
    workers=WorkersConfig(processes=2, restart_backoff=0.01, max_rapid_restarts=2, kill_after=0.3),
)
other = subprocess.Popen([sys.executable, "-c", "raise SystemExit(17)"])  # the application's own
signal.signal(signal.SIGCHLD, lambda signum, frame: os.write(1, b"own SIGCHLD handler\n"))
run_app(app, config=cfg)
print("other exited with", other.wait(), "wakeup", signal.set_wakeup_fd(-1), flush=True)
"""


def _run_failures(port: int, what: str) -> subprocess.Popen[str]:
    return subprocess.Popen(
        [sys.executable, "-c", _FAILURES_SCRIPT, str(port), what],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )


def test_real_workers_that_all_fail_end_the_process_with_an_error(worker_port: int) -> None:
    """Exit code 0 told a service manager that all is well."""
    proc = _run_failures(worker_port, "fail")
    try:
        _, err = proc.communicate(timeout=20)
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(DEADLINE)
    assert proc.returncode == 1
    assert "LookupError: no database" in err
    assert "RuntimeError: no worker process is left" in err


def test_real_supervisor_leaves_the_applications_child_processes_alone(worker_port: int) -> None:
    """It took their exit status: subprocess then reports 0."""
    proc = _run_failures(worker_port, "serve")
    try:
        _wait_for_pids(worker_port, bool, set())
        _get(worker_port, "/crash")
        assert proc.stderr is not None
        seen = ""
        while "exited with 3" not in seen:  # not reported any more once the supervisor stops
            line = proc.stderr.readline()
            assert line, seen
            seen += line
        proc.terminate()
        out, err = proc.communicate(timeout=20)
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(DEADLINE)
    assert proc.returncode == 0, err
    assert "other exited with 17 wakeup -1" in out
    assert "own SIGCHLD handler" in out


@pytest.mark.parametrize("blocked", [False, True])
def test_real_workers_stop_when_their_supervisor_is_killed(worker_port: int, blocked: bool) -> None:
    proc = _run_failures(worker_port, "serve")
    try:
        _wait_for_pids(worker_port, bool, set())
        if blocked:  # its event loop never hears of the SIGTERM
            _get(worker_port, "/block")
        proc.kill()
        _, err = proc.communicate(timeout=20)  # until the last worker closed its end of the pipe
    finally:
        with contextlib.suppress(ProcessLookupError):  # the workers are in its process group
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(DEADLINE)
    assert err.count("the supervisor process is gone") == 2
    assert err.count("did not stop in time; ending it") == blocked
    with socket.socket() as probe, pytest.raises(ConnectionRefusedError):
        probe.connect(("127.0.0.1", worker_port))


def test_real_supervisor_hears_of_its_workers_with_sigchld_blocked(worker_port: int) -> None:
    proc = _run_failures(worker_port, "blocked")
    try:
        seen: set[int] = set()
        _wait_for_pids(worker_port, bool, seen)
        first = set(seen)
        for _ in range(2):  # the second one, too: nobody would serve
            _get(worker_port, "/crash")
        _wait_for_pids(worker_port, lambda s: bool(s - first), seen)
        started = time.monotonic()
        proc.terminate()
        _, err = proc.communicate(timeout=20)
        assert time.monotonic() - started < 0.5 + DEADLINE / 2  # not after the longest pause
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(DEADLINE)
    assert proc.returncode == 0, err
    assert "AssertionError" not in err  # the workers have the mask that the application set
    assert "did not stop in time" not in err


def test_real_workers_stop_although_another_child_of_their_supervisor_lives(worker_port: int) -> None:
    proc = _run_failures(worker_port, "fork")
    try:
        assert proc.stdout is not None
        assert "forked\n" in iter(proc.stdout.readline, "")
        proc.kill()
        end = time.monotonic() + DEADLINE
        while _get(worker_port) is not None:
            assert time.monotonic() < end, "the workers still serve"
            time.sleep(0.02)
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.communicate(timeout=DEADLINE)


def test_real_supervisor_stops_while_its_workers_start(worker_port: int) -> None:
    proc = _run_failures(worker_port, "slow")
    try:
        assert proc.stdout is not None
        assert "starting\n" in iter(proc.stdout.readline, "")
        proc.terminate()
        proc.communicate(timeout=DEADLINE)  # until every worker is gone, too
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(DEADLINE)
    assert proc.returncode == 0


def test_an_orphaned_worker_takes_every_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    """time.sleep() refuses the longest one."""
    waited: list[float] = []

    class Event:
        def wait(self, timeout: float) -> None:
            waited.append(timeout)

    class Ended(Exception):
        pass

    def end(code: int) -> None:
        raise Ended

    server = make_server()
    server.config = replace(server.config, timeouts=ServerTimeouts(shutdown_grace=1e300))
    sup = WorkerSupervisor(server)
    monkeypatch.setattr(os, "kill", lambda pid, sig: None)
    monkeypatch.setattr(os, "_exit", end)
    monkeypatch.setattr(server_mod.threading, "Event", Event)
    with pytest.raises(Ended):
        sup._orphaned()
    assert waited == [threading.TIMEOUT_MAX]


def test_server_module_exports() -> None:
    assert set(server_mod.__all__) == {"AsyncServer", "BoundAddress", "Server", "SyncServer", "run_app"}


@main_thread_only
def test_supervisor_kills_workers_that_ignore_sigterm(
    monkeypatch: pytest.MonkeyPatch, saved_signals: None, caplog: pytest.LogCaptureFixture
) -> None:
    waited: list[float | None] = []

    def deadline(fake: FakeOS) -> None:
        fake.clock.now += waited[-1] or 0

    fake = FakeOS(
        monkeypatch,
        [
            lambda f: f.deliver(signal.SIGTERM),
            lambda f: (f.forked[0], exited(0)),
            deadline,
            lambda f: (f.forked[1], 9),
        ],
    )
    sup = fake.supervisor(make_server(processes=2))
    pause = sup.pause

    def record(timeout: float | None) -> None:
        waited.append(timeout)
        pause(timeout)

    sup.pause = record
    with caplog.at_level(logging.WARNING, logger="wirehawk.web"):
        sup.run()
    assert waited == [None, 20.0, 20.0, None]
    assert fake.killed == [(1001, signal.SIGTERM), (1002, signal.SIGTERM), (1002, signal.SIGKILL)]
    assert "1 worker(s) did not stop in time; killing them" in caplog.text
    assert sup.children == {}


@main_thread_only
def test_supervisor_passes_every_stop_signal_on(monkeypatch: pytest.MonkeyPatch, saved_signals: None) -> None:
    fake = FakeOS(
        monkeypatch,
        [
            lambda f: f.deliver(signal.SIGTERM),
            lambda f: f.deliver(signal.SIGINT),
            lambda f: (f.forked[0], exited(0)),
        ],
    )
    fake.supervisor(make_server(processes=1)).run()
    assert fake.killed == [(1001, signal.SIGTERM)] * 2


@main_thread_only
@pytest.mark.parametrize(
    ("grace", "kill_after", "delay"),
    [
        (10.0, 5.0, 15.0),
        (0, 0.0, 0.0),
        (threading.TIMEOUT_MAX - 1, 1, threading.TIMEOUT_MAX),
        (threading.TIMEOUT_MAX, 1, threading.TIMEOUT_MAX),
        (1.7e308, 1.7e308, threading.TIMEOUT_MAX),  # their sum is inf
        (10**308, 10**308, threading.TIMEOUT_MAX),  # and this one beyond every float
        (10**308, 1.7e308, threading.TIMEOUT_MAX),
    ],
    ids=["ordinary", "zero", "largest", "beyond", "huge-floats", "huge-ints", "huge-mixed"],
)
def test_supervisor_takes_every_deadline(
    monkeypatch: pytest.MonkeyPatch, saved_signals: None, grace: float, kill_after: float, delay: float
) -> None:
    server = make_server(processes=2)
    server.config = replace(
        server.config,
        timeouts=ServerTimeouts(shutdown_grace=grace),
        workers=replace(server.config.workers, kill_after=kill_after),
    )
    sup = WorkerSupervisor(server)
    assert sup._kill_delay() == delay
    sup._open_pipes()
    assert sup.wakeup is not None
    os.write(sup.wakeup[1], b"x")
    sup.pause(delay)  # poll() takes it: a signal is there already
    sup._close_pipes()


# ---------------------------------------------------------------- login protection per worker
@main_thread_only
@pytest.mark.parametrize("bans", [None, BanList()])
def test_supervisor_warns_once_that_each_worker_counts_logins(
    monkeypatch: pytest.MonkeyPatch, saved_signals: None, caplog: pytest.LogCaptureFixture, bans: BanList | None
) -> None:
    server = make_server(processes=3)
    networks, accounts = RateLimiter(20, 900), RateLimiter(5, 900)
    server.app._login_protection = LoginProtection(networks=networks, accounts=accounts, bans=bans)

    def crash(fake: FakeOS) -> tuple[int, int]:
        return fake.forked[0], exited(1)

    def stop(fake: FakeOS) -> tuple[int, int]:
        FakeOS.deliver(signal.SIGTERM)
        return fake.forked[1], exited(0)

    fake = FakeOS(monkeypatch, [crash, stop])
    sup = fake.supervisor(server)
    with caplog.at_level(logging.WARNING, logger="wirehawk.web"):
        sup.run()
    assert len(fake.forked) == 4  # three workers, and one restarted: no second warning
    warnings = [r.getMessage() for r in caplog.records if "login_protection" in r.getMessage()]
    assert len(warnings) == 1
    assert "each of the 3 worker processes" in warnings[0] and "up to 3 times" in warnings[0]
    assert "Nothing was adjusted" in warnings[0]
    assert ("strikes" in warnings[0]) is (bans is not None)
    assert (networks.limit, accounts.limit) == (20, 5)  # as configured


@main_thread_only
def test_supervisor_does_not_warn_without_login_protection(
    monkeypatch: pytest.MonkeyPatch, saved_signals: None, caplog: pytest.LogCaptureFixture
) -> None:
    fake = FakeOS(monkeypatch, [lambda f: f.deliver(signal.SIGTERM)])
    with caplog.at_level(logging.WARNING, logger="wirehawk.web"):
        fake.supervisor(make_server()).run()
    assert "login_protection" not in caplog.text
    assert "rate_limit" not in caplog.text


@main_thread_only
@pytest.mark.parametrize("default", [False, True])
def test_supervisor_warns_that_each_worker_counts_requests(
    monkeypatch: pytest.MonkeyPatch, saved_signals: None, caplog: pytest.LogCaptureFixture, default: bool
) -> None:
    fake = FakeOS(monkeypatch, [lambda f: f.deliver(signal.SIGTERM)])
    server = make_server(processes=3)
    limit = RateLimit(20, 900)
    if default:
        server.app._limits = check_rate_limit(limit)
    else:
        server.app.add_route("GET", "/limited", lambda request: Response(), rate_limit=limit)
    with caplog.at_level(logging.WARNING, logger="wirehawk.web"):
        fake.supervisor(server).run()
    warnings = [r.getMessage() for r in caplog.records if "rate_limit" in r.getMessage()]
    assert len(warnings) == 1
    assert "each of the 3 worker processes" in warnings[0] and "up to 3 times each limit" in warnings[0]


# ---------------------------------------------------------------- workers that are stuck
class StuckWorkers(FakeOS):
    """Two workers with a stall timeout of 4 s; that of slot 1 shows ``still`` once and gets nowhere from then on."""

    def __init__(
        self, monkeypatch: pytest.MonkeyPatch, still: Vital, events: list[Event], *, restart: bool, reacts: bool = False
    ) -> None:
        super().__init__(monkeypatch, events)
        monkeypatch.setattr(_stall, "stands_still", lambda pid: False)
        self.signals: list[tuple[float, int, int]] = []
        self.reacts = reacts
        self.waits: list[float | None] = []
        config = make_server().config
        workers = WorkersConfig(processes=2, stall_timeout=4, kill_after=3, restart_on_crash=restart)
        timeouts = ServerTimeouts(shutdown_grace=2)
        self.sup = self.supervisor(SyncServer(Application(), replace(config, workers=workers, timeouts=timeouts)))
        pause = self.sup.pause

        def wait(timeout: float | None) -> None:
            assert self.sup.stalls is not None
            self.waits.append(timeout)
            stops = self.reacts and (1002, signal.SIGTERM) in self.killed and 1002 in self.sup.children
            for vital in Vital:
                self.sup.stalls.vitals.beat(0, vital, alive=True)
                if stops or vital is not still or self.sup.stalls.vitals.read(1)[vital] == 0:
                    self.sup.stalls.vitals.beat(1, vital, alive=not stops)
            pause(timeout)

        self.sup.pause = wait

    def kill(self, pid: int, sig: int) -> None:
        super().kill(pid, sig)
        self.signals.append((self.clock.now, pid, sig))


def seconds_pass(count: int) -> list[Event]:
    def second(fake: FakeOS) -> None:
        fake.clock.now += 1

    return [second] * count


@main_thread_only
@pytest.mark.parametrize(("still", "delay"), [(vital, delay) for vital in Vital for delay in (3, 5)])
def test_supervisor_ends_a_stuck_worker_and_starts_another(
    monkeypatch: pytest.MonkeyPatch,
    saved_signals: None,
    caplog: pytest.LogCaptureFixture,
    still: Vital,
    delay: float,
) -> None:
    """SIGKILL after ``kill_after``, or after the grace period, too, if the worker begins to stop."""
    states: list[tuple[bool, float | None]] = []

    def killed(fake: FakeOS) -> tuple[int, int]:
        return fake.forked[1], signal.SIGKILL

    def look_and_stop(fake: FakeOS) -> None:
        state = stuck.sup.slots[1]
        states.append((state.stuck, state.kill_at))
        fake.deliver(signal.SIGTERM)

    # 1 s to be seen, 5 s to be found, then the wait for its end, and some more: nothing is sent twice.
    events = [*seconds_pass(6 + int(delay) + 3), killed, look_and_stop]
    events += [lambda f: (f.forked[0], exited(0)), lambda f: (f.forked[2], exited(0))]
    stuck = StuckWorkers(monkeypatch, still, events, restart=True, reacts=delay == 5)
    with caplog.at_level(logging.WARNING, logger="wirehawk.web"):
        stuck.sup.run()
    (found, *first), (ended, *second), *shutdown = stuck.signals
    assert (first, second) == ([1002, signal.SIGTERM], [1002, signal.SIGKILL])
    assert ended - found == delay
    assert [pid for _, pid, _ in shutdown] == [1001, 1003]
    assert states == [(False, None)]  # the new one starts afresh
    assert caplog.text.count("worker 1002 is stuck, ending it (WorkersConfig.stall_timeout): ") == 1
    assert "for 5.0 s, " in caplog.text and "worker 1002 did not stop in time; killing it" in caplog.text
    assert all(wait is not None and wait <= 1 for wait in stuck.waits[:10])  # it wakes up to look
    assert stuck.sup.stalls is None


@main_thread_only
def test_a_stuck_worker_that_is_not_replaced_is_a_failure(monkeypatch: pytest.MonkeyPatch, saved_signals: None) -> None:
    """Also if it stopped in the end, with exit code 0."""
    events = [lambda f: (f.forked[0], exited(0)), *seconds_pass(6), lambda f: (f.forked[1], exited(0))]
    stuck = StuckWorkers(monkeypatch, Vital.HANDLERS, events, restart=False)
    with pytest.raises(RuntimeError, match="no worker process is left"):
        stuck.sup.run()
    assert [sig for _, _, sig in stuck.signals] == [signal.SIGTERM]
