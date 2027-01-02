"""``run_wsgi()`` and the command line ``wirehawk-wsgi module:app``. What they share with ASGI: test_asgi_run.py."""

from __future__ import annotations

import re
import signal
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from wirehawk.client import SyncClient
from wirehawk.web import (
    Application,
    ExecutionConfig,
    ExecutionMode,
    HardenedServerConfig,
    ServerConfig,
    SyncServer,
    WorkersConfig,
)
from wirehawk.wsgi import AppNotFoundError, WSGIConfig, __main__, run_wsgi

WAIT = 20.0
SCRIPT = Path(sys.executable).parent / "wirehawk-wsgi"

MODULE = """
import os, threading

print("imported in", os.getpid(), flush=True)

def app(environ, start_response):
    found = [os.getpid(), os.getppid(), environ["SCRIPT_NAME"], environ["PATH_INFO"], environ["REMOTE_ADDR"]]
    found += [environ["wsgi.url_scheme"], environ["wsgi.multiprocess"]]
    start_response("200 OK", [("Content-Type", "text/plain")])
    return [" ".join(map(str, found)).encode()]

def make():
    return app

async def asgi(scope, receive, send): ...

async def two(environ, start_response): ...
"""


@pytest.fixture
def shop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    (tmp_path / "wshop.py").write_text(MODULE)
    monkeypatch.syspath_prepend(str(tmp_path))
    yield tmp_path
    sys.modules.pop("wshop", None)


class Running:
    """The command line in a process of its own."""

    def __init__(self, folder: Path, *args: str, script: bool = False) -> None:
        command = [str(SCRIPT)] if script else [sys.executable, "-m", "wirehawk.wsgi"]
        self._log = folder / "log"
        with self._log.open("w") as log:
            self.process = subprocess.Popen([*command, *args], cwd=folder, stdout=log, stderr=log)

    @property
    def log(self) -> str:
        return self._log.read_text()

    def __enter__(self) -> Running:
        return self

    def __exit__(self, *_exc: object) -> None:
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait()

    def url(self) -> str:
        deadline = time.monotonic() + WAIT
        while (found := re.search(r"listening on (https?://\S+)", self.log)) is None:
            assert self.process.poll() is None, self.log
            assert time.monotonic() < deadline, self.log
            time.sleep(0.02)
        return found[1]

    def stop(self) -> int:
        self.process.send_signal(signal.SIGTERM)
        return self.process.wait(WAIT)


@pytest.mark.timeout(60)
@pytest.mark.parametrize("script", [False, True])
def test_the_command_line(shop: Path, script: bool) -> None:
    if script and not SCRIPT.exists():
        pytest.skip("the script is not installed here")
    args = ["wshop:app", "--port", "0", "--script-name", "/shop", "--trusted-proxy", "127.0.0.1", "--threads", "2"]
    with Running(shop, *args, *(["--access-log"] if script else []), script=script) as run, SyncClient() as c:
        headers = {"X-Forwarded-For": "203.0.113.7", "X-Forwarded-Proto": "https"}
        answer = c.get(run.url() + "/cart", headers=headers).text.split()
        assert answer[0] == str(run.process.pid)
        assert answer[2:] == ["/shop", "/cart", "203.0.113.7", "https", "False"]
        assert run.stop() == 0
        assert ('"GET /cart HTTP/1.1" 200' in run.log) is script


@pytest.mark.timeout(60)
def test_each_worker_imports_the_application(shop: Path) -> None:
    import socket

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    with Running(shop, "wshop:make", "--factory", "--port", str(port), "--workers", "2") as run:
        deadline = time.monotonic() + WAIT
        while run.log.count("imported in") < 3 and time.monotonic() < deadline:
            time.sleep(0.02)
        url = run.url()
        with SyncClient() as c:
            answer = c.get(url).text.split()
        assert answer[1] == str(run.process.pid)
        assert answer[-1] == "True"  # wsgi.multiprocess
        imported = set(re.findall(r"imported in (\d+)", run.log))
        assert answer[0] in imported
        assert str(run.process.pid) not in imported
        assert run.stop() == 0


@pytest.mark.timeout(60)
@pytest.mark.parametrize("workers", ["1", "2"])
def test_a_wrong_name_is_one_line(shop: Path, workers: str) -> None:
    for args, error in (
        (["nowhere_at_all:app"], "no module 'nowhere_at_all'"),
        (["wshop:make"], "'wshop:make' does not take (environ, start_response). Is it a factory?"),
        (["wshop:two"], "'wshop:two' is no WSGI application, but an async one: for ASGI there is wirehawk.asgi"),
        (["wshop:asgi"], "'wshop:asgi' is no WSGI application, but an async one: for ASGI there is wirehawk.asgi"),
    ):
        with Running(shop, *args, "--workers", workers, "--port", "18997") as run:
            assert run.process.wait(WAIT) == 1
            lines = [x for x in run.log.splitlines() if not x.startswith("imported in")]
            assert lines == [f"wirehawk-wsgi: {error}"]


# ------------------------------------------------------------ in this process
@pytest.fixture
def started(monkeypatch: pytest.MonkeyPatch) -> list[Application]:
    """Keeps the application from running; has what would have run."""
    apps: list[Application] = []
    monkeypatch.setattr("wirehawk.web.Application.run", lambda self: apps.append(self))  # noqa: PLW0108
    return apps


def function(environ: dict[str, Any], start_response: Any) -> list[bytes]:
    start_response("200 OK", [])
    return [b"fine"]


def test_run_wsgi(shop: Path, started: list[Application]) -> None:
    config = HardenedServerConfig()
    run_wsgi(function, server_config=config, config=WSGIConfig(script_name="/x"))
    assert started[0].config is config
    run_wsgi("wshop:make", factory=True)
    assert started[1].config.execution.mode is ExecutionMode.THREADED
    assert not started[1].config.access_log.enabled
    assert len(list(started[1].router)) == 1
    with pytest.raises(TypeError, match="factory=True goes with the name"):
        run_wsgi(function, factory=True)
    with pytest.raises(AppNotFoundError, match="needs arguments"):
        run_wsgi("wshop:app", factory=True)


async def test_the_import_in_a_worker(shop: Path, started: list[Application]) -> None:
    run_wsgi("wshop:app", server_config=ServerConfig(workers=WorkersConfig(processes=2)))
    assert "wshop" not in sys.modules
    (app,) = started
    await app.startup()
    await app.startup()
    assert "wshop" in sys.modules
    await app.cleanup()


def test_one_io_thread_serves_at_first(started: list[Application], monkeypatch: pytest.MonkeyPatch) -> None:
    """More of them only take time from Python, which is the limit of a WSGI application."""
    monkeypatch.setattr("wirehawk.web.config.usable_cpus", lambda: 8)
    monkeypatch.setattr("wirehawk._core.can_scale", lambda: True)
    run_wsgi(function)
    assert SyncServer(started[0])._count_threads().serving == (1, 4)
    assert SyncServer(Application())._count_threads().serving == (2, 4)
    run_wsgi(function, server_config=ServerConfig(execution=ExecutionConfig(io_threads=1)))
    assert SyncServer(started[1])._count_threads().serving is None


def run_main(monkeypatch: pytest.MonkeyPatch, *args: str) -> tuple[WSGIConfig, ServerConfig]:
    calls: list[Any] = []
    monkeypatch.setattr(__main__, "run_wsgi", lambda app, **kw: calls.append((app, kw)))
    monkeypatch.setattr("logging.basicConfig", lambda **_kw: None)
    monkeypatch.setattr(sys, "path", list(sys.path))
    __main__.main(["a:b", *args])
    ((app, kw),) = calls
    assert app == "a:b"
    return kw["config"], kw["server_config"]


def test_arguments(monkeypatch: pytest.MonkeyPatch, pki: Any) -> None:
    wsgi, server = run_main(monkeypatch)
    assert wsgi == WSGIConfig()
    assert [(x.host, x.port, x.tls) for x in server.listen] == [("127.0.0.1", 8000, None)]
    assert type(server) is ServerConfig
    assert server.execution == ExecutionConfig(mode=ExecutionMode.THREADED)
    assert not server.access_log.enabled
    wsgi, server = run_main(
        monkeypatch,
        *["--tls-cert", str(pki.server_cert), "--tls-key", str(pki.server_key), "--http3", "--workers", "3"],
        *["--hardened", "--access-log", "--threads", "7", "--script-name", "/x", "--trusted-proxy", "10.0.0.0/8"],
    )
    assert wsgi == WSGIConfig(script_name="/x")
    assert server.listen[0].http3
    assert type(server) is HardenedServerConfig
    assert server.workers.processes == 3
    assert server.access_log.enabled
    assert server.execution.handler_threads == 7
    assert server.forwarded_origin


@pytest.mark.parametrize(
    ("args", "error"),
    [
        (["--tls-cert", "x"], "go together"),
        (["--workers", "0"], "processes"),
        (["--threads", "-1"], "--threads must be"),
        (["--script-name", "x"], "script_name"),
    ],
)
def test_wrong_arguments(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], args: list[str], error: str
) -> None:
    with pytest.raises(SystemExit) as info:
        run_main(monkeypatch, *args)
    assert info.value.code == 2
    assert error in capsys.readouterr().err
