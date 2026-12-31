"""A server that has no file descriptor left for new connections says so, and goes on once it has."""

from __future__ import annotations

import contextlib
import errno
import json
import logging
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from wirehawk import _core
from wirehawk.web import ExecutionMode, ServerLimits, _accept

_SCRIPT = r"""
import asyncio, logging, sys, time
from wirehawk.web import *
from wirehawk.web._accept import resource  # an own import would hide that it lacks it

path, form, mode = sys.argv[1:]
logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
app = Application()

@app.get("/")
def status(request):
    return Response(text=request.server.status().to_json())

@app.get("/block")
def block(request):
    print("blocked", flush=True)
    time.sleep(60)

config = ServerConfig(
    listen=(ListenConfig(port=0),), execution=ExecutionConfig(mode=ExecutionMode(mode), io_threads=1, handler_threads=1)
)

def ready(server):
    # Everything that the server opens for itself is open now, on its way to the first answer as well.
    print(server.addresses[0].port, flush=True)
    sys.stdin.readline()
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
    print("limited", flush=True)

unix = UnixListenConfig(path=path)
if form == "sync":
    server = SyncServer(app, config)
    server.start()
    server.start_unix_listener(unix)
    ready(server)
    server.serve_forever()
else:
    async def main():
        server = AsyncServer(app, config)
        await server.start()
        await server.start_unix_listener(unix)
        await asyncio.to_thread(ready, server)
        await server.serve_forever()
    asyncio.run(main())
"""


@pytest.fixture
def sock_dir() -> Iterator[Path]:
    """A short one: the path of a Unix socket fits in about 100 bytes."""
    with tempfile.TemporaryDirectory(prefix="wh-", dir="/tmp") as path:
        yield Path(path)


def _connect(address: int | str, timeout: float) -> socket.socket:
    s = socket.socket(socket.AF_INET if isinstance(address, int) else socket.AF_UNIX)
    s.settimeout(timeout)
    s.connect(("127.0.0.1", address) if isinstance(address, int) else address)
    return s


def _warning(proc: subprocess.Popen[str]) -> str:
    """The first one; fails after 20 s without."""
    assert proc.stderr is not None
    timer = threading.Timer(20, proc.kill)
    timer.start()
    try:
        return next((line for line in proc.stderr if "WARNING" in line), "no warning")
    finally:
        timer.cancel()


def _status(address: int | str, timeout: float = 5) -> dict[str, object]:
    with _connect(address, timeout) as s:
        s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        answer = b""
        while chunk := s.recv(65536):
            answer += chunk
    return json.loads(answer.partition(b"\r\n\r\n")[2])


@contextlib.contextmanager
def _server(path: Path, form: str, mode: str) -> Iterator[tuple[subprocess.Popen[str], int]]:
    proc = subprocess.Popen(
        [sys.executable, "-c", _SCRIPT, str(path), form, mode],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin is not None and proc.stdout is not None
    try:
        port = int(proc.stdout.readline())
        _status(port)
        proc.stdin.write("\n")
        proc.stdin.flush()
        assert proc.stdout.readline() == "limited\n"
        yield proc, port
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGKILL)
        proc.communicate(timeout=5)


@pytest.mark.skipif(sys.platform == "win32", reason="needs setrlimit() and Unix sockets")
@pytest.mark.parametrize("listener", ["tcp", "unix"])
@pytest.mark.parametrize("mode", [str(m) for m in ExecutionMode])
@pytest.mark.parametrize("form", ["async", "sync"])
def test_no_descriptor_left(sock_dir: Path, form: str, mode: str, listener: str) -> None:
    path = sock_dir / "s"
    with _server(path, form, mode) as (proc, port):
        address = port if listener == "tcp" else str(path)
        assert _status(address)["connections"]["accept_failures"] == 0  # type: ignore[index]
        idle = [_connect(address, 5) for _ in range(70)]  # the system takes them, the server can't
        try:
            warning = _warning(proc)
            assert "cannot accept new connections, they have to wait" in warning
            assert os.strerror(errno.EMFILE) in warning
            assert "`ulimit -n`, now 64" in warning and "ServerLimits.max_connections (10000)" in warning
            time.sleep(0.2)  # it tries again
        finally:
            for s in idle:
                s.close()
        failures = _status(address)["connections"]["accept_failures"]  # type: ignore[index]
        assert 2 <= failures < 100  # not as fast as it can
        proc.kill()
        assert proc.stderr is not None
        assert "cannot accept" not in proc.stderr.read()  # said once


@pytest.mark.skipif(sys.platform == "win32", reason="needs setrlimit() and Unix sockets")
@pytest.mark.parametrize("mode", [str(m) for m in ExecutionMode])
@pytest.mark.parametrize("form", ["async", "sync"])
def test_the_warning_does_not_wait_for_busy_handler_threads(sock_dir: Path, form: str, mode: str) -> None:
    with contextlib.ExitStack() as stack:
        proc, port = stack.enter_context(_server(sock_dir / "s", form, mode))
        busy = stack.enter_context(_connect(port, 5))
        busy.sendall(b"GET /block HTTP/1.1\r\nHost: x\r\n\r\n")
        assert proc.stdout is not None and proc.stdout.readline() == "blocked\n"
        for _ in range(70):
            stack.enter_context(_connect(port, 5))
        assert "cannot accept new connections" in _warning(proc)


@pytest.mark.parametrize("code", [errno.ENFILE, errno.ENOMEM])
def test_other_causes_get_no_advice_about_the_process(caplog: pytest.LogCaptureFixture, code: int) -> None:
    with caplog.at_level(logging.WARNING, logger="wirehawk.web"):
        _accept.accept_failure_logger(ServerLimits())(code, 1200)
    assert caplog.messages == [
        f"cannot accept new connections, they have to wait: {os.strerror(code)} (1200 time(s) since the last warning)."
    ]


def test_without_a_connection_limit(caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_accept, "resource", None)  # Windows
    with caplog.at_level(logging.WARNING, logger="wirehawk.web"):
        _accept.accept_failure_logger(ServerLimits(max_connections=0))(errno.EMFILE, 1)
    assert "raise its limit (`ulimit -n`), or set ServerLimits.max_connections well below it" in caplog.text


def test_the_native_server_needs_a_loop_to_report_on() -> None:
    engine = _core.new_engine(1)
    try:
        with pytest.raises(ValueError, match="on_accept_failure requires a bridge"):
            _core.Server(engine, _core.ServerConfig(), print, None, on_accept_failure=print)
    finally:
        engine.stop()
