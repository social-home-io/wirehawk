"""Multi-process workers: the WorkerSupervisor's fork/wait/restart logic and a real end-to-end run."""

from __future__ import annotations

import contextlib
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
)
from wirehawk.web import server as server_mod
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


class FakeOS:
    """Scripted os.fork / os.wait / os.kill for driving the supervisor in-process."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, waits: list[Callable[[FakeOS], tuple[int, int]]]) -> None:
        self.next_pid = 1000
        self.forked: list[int] = []
        self.killed: list[tuple[int, int]] = []
        self.dead: set[int] = set()
        self.waits = list(waits)
        monkeypatch.setattr(os, "fork", self.fork)
        monkeypatch.setattr(os, "wait", self.wait)
        monkeypatch.setattr(os, "kill", self.kill)

    def fork(self) -> int:
        self.next_pid += 1
        self.forked.append(self.next_pid)
        return self.next_pid

    def wait(self) -> tuple[int, int]:
        if not self.waits:
            raise ChildProcessError("no children")
        return self.waits.pop(0)(self)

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
    before = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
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
    def crash_first(fake: FakeOS) -> tuple[int, int]:
        return fake.forked[0], exited(3)

    def interrupted(fake: FakeOS) -> tuple[int, int]:
        raise InterruptedError

    def unknown_child(fake: FakeOS) -> tuple[int, int]:
        return 4242, exited(0)

    def sigterm(fake: FakeOS) -> tuple[int, int]:
        fake.dead.add(fake.forked[1])  # already gone: kill() raises ProcessLookupError
        fake.deliver(signal.SIGTERM)
        return fake.forked[2], exited(0)

    fake = FakeOS(monkeypatch, [crash_first, interrupted, unknown_child, sigterm])
    sup = WorkerSupervisor(make_server(processes=2))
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

    def stop(fake: FakeOS) -> tuple[int, int]:
        slots.append(dict(sup.children))
        fake.deliver(signal.SIGINT)
        return fake.forked[0], exited(0)

    def last(fake: FakeOS) -> tuple[int, int]:
        return fake.forked[2], exited(0)

    fake = FakeOS(monkeypatch, [crash_second, stop, last])
    sup = WorkerSupervisor(make_server(processes=2))
    sup.run()
    assert slots == [{1001: 0, 1002: 1}, {1001: 0, 1003: 1}]
    assert sorted(fake.killed) == [(1001, signal.SIGTERM), (1003, signal.SIGTERM)]


@main_thread_only
def test_supervisor_without_restart_exits_when_workers_die(
    monkeypatch: pytest.MonkeyPatch, saved_signals: None, caplog: pytest.LogCaptureFixture
) -> None:
    fake = FakeOS(
        monkeypatch,
        [lambda f: (f.forked[0], exited(2)), lambda f: (f.forked[1], 9)],  # 9 = killed by SIGKILL
    )
    sup = WorkerSupervisor(make_server(processes=2, restart_on_crash=False))
    with caplog.at_level(logging.WARNING, logger="wirehawk.web"):
        sup.run()
    assert fake.forked == [1001, 1002]
    assert sup.children == {} and not sup.stopping
    assert "worker 1001 exited with 2" in caplog.text
    assert "worker 1002 exited with -9" in caplog.text


@main_thread_only
def test_supervisor_stops_when_no_children_remain(monkeypatch: pytest.MonkeyPatch, saved_signals: None) -> None:
    fake = FakeOS(monkeypatch, [])  # wait() raises ChildProcessError immediately
    sup = WorkerSupervisor(make_server(processes=2))
    sup.run()
    assert fake.forked == [1001, 1002]
    assert sup.children == {1001: 0, 1002: 1}  # loop left via ChildProcessError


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


def _supervisor(server: SyncServer, clock: FakeClock) -> WorkerSupervisor:
    sup = WorkerSupervisor(server)
    sup.clock = clock
    sup.sleep = clock.sleep
    return sup


@main_thread_only
def test_supervisor_backs_off_and_gives_up_on_a_crash_loop(
    monkeypatch: pytest.MonkeyPatch, saved_signals: None, caplog: pytest.LogCaptureFixture
) -> None:
    clock = FakeClock()

    def crash_latest(fake: FakeOS) -> tuple[int, int]:
        clock.now += 0.01  # dies right after starting
        return fake.forked[-1], exited(1)

    fake = FakeOS(monkeypatch, [crash_latest] * 10)
    sup = _supervisor(make_server(processes=1), clock)
    with caplog.at_level(logging.WARNING, logger="wirehawk.web"):
        sup.run()
    # 1 initial worker + 9 restarts; the 10th rapid failure gives the slot up
    assert len(fake.forked) == 10
    assert sup.children == {}
    # per-restart backoff: 0.1 s doubling, capped at 5 s (sleeps are sliced into <= 0.1 s steps)
    total = sum(clock.slept)
    assert total == pytest.approx(0.1 + 0.2 + 0.4 + 0.8 + 1.6 + 3.2 + 5 + 5 + 5)
    assert max(clock.slept) <= 0.1 + 1e-9
    assert "worker slot 0 failed 10 times in a row; not restarting it" in caplog.text
    assert any(r.levelno == logging.ERROR for r in caplog.records)


@main_thread_only
def test_supervisor_backoff_resets_after_a_long_lived_worker(
    monkeypatch: pytest.MonkeyPatch, saved_signals: None
) -> None:
    clock = FakeClock()
    slept_before_wait: list[float] = []

    def crash(lifetime: float) -> Callable[[FakeOS], tuple[int, int]]:
        def wait(fake: FakeOS) -> tuple[int, int]:
            slept_before_wait.append(sum(clock.slept))
            clock.now += lifetime
            return fake.forked[-1], exited(1)

        return wait

    def stop(fake: FakeOS) -> tuple[int, int]:
        slept_before_wait.append(sum(clock.slept))
        fake.deliver(signal.SIGTERM)
        return fake.forked[-1], exited(0)

    fake = FakeOS(monkeypatch, [crash(0.01), crash(0.01), crash(60.0), stop])
    sup = _supervisor(make_server(processes=1), clock)
    sup.run()
    assert len(fake.forked) == 4
    # backoffs before each restart: 0.1, 0.2, then back to 0.1 after the worker lived 60 s
    backoffs = [b - a for a, b in itertools.pairwise(slept_before_wait)]
    assert backoffs == pytest.approx([0.1, 0.2, 0.1])


@main_thread_only
def test_supervisor_backoff_is_interrupted_by_stop_signal(monkeypatch: pytest.MonkeyPatch, saved_signals: None) -> None:
    clock = FakeClock()

    def crash(fake: FakeOS) -> tuple[int, int]:
        return fake.forked[-1], exited(1)

    fake = FakeOS(monkeypatch, [crash])
    sup = _supervisor(make_server(processes=1), clock)

    def sleep(seconds: float) -> None:
        clock.sleep(seconds)
        FakeOS.deliver(signal.SIGTERM)  # stop arrives during the backoff

    sup.sleep = sleep
    sup.run()
    assert fake.forked == [1001]  # no restart once stopping
    assert len(clock.slept) == 1


def test_workers_config_validates_restart_policy() -> None:
    with pytest.raises(ValueError, match="max_rapid_restarts"):
        WorkersConfig(max_rapid_restarts=0)
    with pytest.raises(ValueError, match="restart_backoff"):
        WorkersConfig(restart_backoff=-1)


def _delay_after(failures: int, policy: WorkersConfig) -> float | None:
    """Return the delay after consecutive quick exits, or None if the supervisor gives up."""
    server = SyncServer(Application(), ServerConfig(workers=policy))
    clock = FakeClock()
    sup = _supervisor(server, clock)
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
    sup = _supervisor(server, clock)
    sup.slots[0] = server_mod._SlotState(started=clock.now, failures=limit - 1)
    clock.now += policy.restart_reset_after + 1  # it ran long enough
    assert sup._restart_delay(0) == 0.25
    assert sup.slots[0].failures == 1


@main_thread_only
def test_supervisor_goes_on_after_more_failures_than_a_float_can_double(
    monkeypatch: pytest.MonkeyPatch, saved_signals: None
) -> None:
    clock = FakeClock()
    crashes = 1100

    def crash(fake: FakeOS) -> tuple[int, int]:
        return fake.forked[-1], exited(1)

    fake = FakeOS(monkeypatch, [crash] * crashes)
    server = make_server(processes=1)
    policy = replace(server.config.workers, restart_backoff_max=0.1, max_rapid_restarts=crashes)
    server.config = replace(server.config, workers=policy)
    sup = _supervisor(server, clock)
    sup.run()
    assert len(fake.forked) == crashes  # the first worker and a restart after every failure but the last
    assert sum(clock.slept) == pytest.approx(0.1 * (crashes - 1))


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
    sup._open_pipes()
    with caplog.at_level(logging.ERROR, logger="wirehawk.web"), pytest.raises(_Exit) as info:
        sup._spawn(0)
    (watcher,) = [t for t in threading.enumerate() if t.name == "wirehawk-tls-reload-watch"]
    sup.reload_workers()
    assert asked.wait(5)  # the child watches its pipe
    for _, write_end in sup.pipes:
        os.close(write_end)
    watcher.join(5)
    for read_end, _ in sup.pipes:
        os.close(read_end)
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
    listen=(ListenConfig(host="127.0.0.1", port=int(sys.argv[1])),),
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


def test_server_module_exports() -> None:
    assert set(server_mod.__all__) == {"AsyncServer", "BoundAddress", "Server", "SyncServer", "run_app"}


@main_thread_only
def test_supervisor_kills_workers_that_ignore_sigterm(monkeypatch: pytest.MonkeyPatch, saved_signals: None) -> None:
    def stuck(fake: FakeOS) -> tuple[int, int]:
        fake.deliver(signal.SIGTERM)
        # The timer thread must be done, not just have sent its first SIGKILL, before the test reads what it did.
        assert sup.killer is not None
        sup.killer.join(DEADLINE)
        assert not sup.killer.is_alive(), "the kill timer did not finish"
        return fake.forked[0], 9

    fake = FakeOS(monkeypatch, [stuck, lambda f: (f.forked[1], 9)])
    server = make_server(processes=2)
    server.config = replace(
        server.config,
        timeouts=replace(server.config.timeouts, shutdown_grace=0.0),
        workers=replace(server.config.workers, kill_after=0.05),
    )
    sup = WorkerSupervisor(server)
    sup.run()
    assert sorted(fake.killed) == [
        (1001, signal.SIGKILL),
        (1001, signal.SIGTERM),
        (1002, signal.SIGKILL),
        (1002, signal.SIGTERM),
    ]
    assert sup.children == {}
    assert sup.killer is not None and not sup.killer.is_alive()


@main_thread_only
def test_supervisor_cancels_kill_timer_when_workers_exit(monkeypatch: pytest.MonkeyPatch, saved_signals: None) -> None:
    def stop(fake: FakeOS) -> tuple[int, int]:
        fake.deliver(signal.SIGTERM)
        return fake.forked[0], exited(0)

    fake = FakeOS(monkeypatch, [stop, lambda f: (f.forked[1], exited(0))])
    sup = WorkerSupervisor(make_server(processes=2))
    sup.run()
    assert all(sig == signal.SIGTERM for _, sig in fake.killed)
    assert sup.killer is not None
    sup.killer.join(1)
    assert not sup.killer.is_alive()  # cancelled, not waiting for the 20 s deadline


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
def test_supervisor_kill_timer_takes_every_deadline(
    monkeypatch: pytest.MonkeyPatch, saved_signals: None, grace: float, kill_after: float, delay: float
) -> None:
    errors: list[object] = []
    monkeypatch.setattr(threading, "excepthook", lambda args: errors.append(args.exc_value))

    def stop(fake: FakeOS) -> tuple[int, int]:
        fake.deliver(signal.SIGTERM)
        return fake.forked[0], exited(0)

    FakeOS(monkeypatch, [stop, lambda f: (f.forked[1], exited(0))])
    server = make_server(processes=2)
    server.config = replace(
        server.config,
        timeouts=ServerTimeouts(shutdown_grace=grace),
        workers=replace(server.config.workers, kill_after=kill_after),
    )
    sup = WorkerSupervisor(server)
    sup.run()
    assert sup.killer is not None
    assert sup.killer.interval == delay
    sup.killer.join(5)
    assert not sup.killer.is_alive()
    assert errors == []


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
    sup = WorkerSupervisor(server)
    sup.sleep = lambda _delay: None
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
    FakeOS(monkeypatch, [])
    with caplog.at_level(logging.WARNING, logger="wirehawk.web"):
        WorkerSupervisor(make_server()).run()
    assert "login_protection" not in caplog.text
    assert "rate_limit" not in caplog.text


@main_thread_only
@pytest.mark.parametrize("default", [False, True])
def test_supervisor_warns_that_each_worker_counts_requests(
    monkeypatch: pytest.MonkeyPatch, saved_signals: None, caplog: pytest.LogCaptureFixture, default: bool
) -> None:
    FakeOS(monkeypatch, [])
    server = make_server(processes=3)
    limit = RateLimit(20, 900)
    if default:
        server.app._limits = check_rate_limit(limit)
    else:
        server.app.add_route("GET", "/limited", lambda request: Response(), rate_limit=limit)
    with caplog.at_level(logging.WARNING, logger="wirehawk.web"):
        WorkerSupervisor(server).run()
    warnings = [r.getMessage() for r in caplog.records if "rate_limit" in r.getMessage()]
    assert len(warnings) == 1
    assert "each of the 3 worker processes" in warnings[0] and "up to 3 times each limit" in warnings[0]
