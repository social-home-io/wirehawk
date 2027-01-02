"""``run_asgi()`` and the command line ``wirehawk-asgi module:app``."""

from __future__ import annotations

import asyncio
import os
import re
import signal
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from wirehawk.asgi import AppImportError, AppNotFoundError, ASGIConfig, Lifespan, __main__, run_asgi
from wirehawk.asgi._run import ASGI
from wirehawk.client import SyncClient
from wirehawk.web import HardenedServerConfig, ServerConfig, WorkersConfig
from wirehawk.web._launch import load_app

WAIT = 20.0
SCRIPT = Path(sys.executable).parent / "wirehawk-asgi"

MODULE = """
import asyncio, os

print("imported in", os.getpid(), flush=True)

async def app(scope, receive, send):
    if scope["type"] == "lifespan":
        raise NotImplementedError
    loop = type(asyncio.get_running_loop()).__module__
    body = f"{os.getpid()} {os.getppid()} {scope['path']} {scope['root_path']}"
    body += f" {scope['client'][0]} {scope['scheme']} {loop}"
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": body.encode()})

class Space:
    app = app

def make():
    return app

def wrong():
    return "text"

def failing():
    raise LookupError("no settings")

class Framework:
    async def __call__(self, scope, receive, send): ...

text = "text"
"""


@pytest.fixture
def shop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    (tmp_path / "shop_pkg").mkdir()
    (tmp_path / "shop_pkg" / "__init__.py").write_text("import os\nprint('package in', os.getpid(), flush=True)\n")
    (tmp_path / "shop_pkg" / "main.py").write_text(MODULE)
    (tmp_path / "shop_pkg" / "broken.py").write_text("import not_installed_anywhere\n")
    (tmp_path / "shop_pkg" / "wrong.py").write_text("raise ImportError('of its own')\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    yield tmp_path
    for name in [n for n in sys.modules if n.startswith("shop_pkg")]:
        del sys.modules[name]


class Running:
    """The command line in a process of its own."""

    def __init__(self, folder: Path, *args: str, script: bool = False) -> None:
        command = (
            [str(Path(sys.executable).parent / "wirehawk-asgi")] if script else [sys.executable, "-m", "wirehawk.asgi"]
        )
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
    args = [
        "shop_pkg.main:app",
        "--port",
        "0",
        "--root-path",
        "/shop",
        "--trusted-proxy",
        "127.0.0.1",
        "--loop",
        "asyncio",
    ]
    with Running(shop, *args, script=script) as run, SyncClient() as c:
        headers = {"X-Forwarded-For": "203.0.113.7", "X-Forwarded-Proto": "https"}
        answer = c.get(run.url() + "/cart", headers=headers).text.split()
        assert answer[0] == str(run.process.pid)
        assert answer[2:] == ["/shop/cart", "/shop", "203.0.113.7", "https", "asyncio.unix_events"]
        assert run.stop() == 0
        assert '"GET /cart HTTP/1.1" 200' in run.log


@pytest.mark.timeout(60)
def test_each_worker_imports_the_application(shop: Path) -> None:
    import socket

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    with Running(
        shop, "shop_pkg.main:make", "--factory", "--port", str(port), "--workers", "2", "--no-access-log"
    ) as run:
        deadline = time.monotonic() + WAIT
        while run.log.count("imported in") < 3 and time.monotonic() < deadline:
            time.sleep(0.02)
        url = run.url()
        with SyncClient() as c:
            pid, parent = c.get(url).text.split()[:2]
        assert parent == str(run.process.pid)
        imported = set(re.findall(r"imported in (\d+)", run.log))
        assert pid in imported
        assert str(run.process.pid) not in imported
        assert set(re.findall(r"package in (\d+)", run.log)) == imported  # its parent package neither
        assert run.stop() == 0
        assert "GET /" not in run.log


@pytest.mark.timeout(60)
@pytest.mark.parametrize("workers", ["1", "2"])
def test_a_wrong_name_is_one_line(shop: Path, workers: str) -> None:
    for args, error in (
        (["shop_pkg.nowhere:app"], "no module 'shop_pkg.nowhere'"),
        (["shop_pkg.main:other"], "'shop_pkg.main' has no 'other'"),
        (["shop_pkg.main:text", "--factory"], "'shop_pkg.main:text' is no factory: it can't be called"),
        (["shop_pkg.main:wrong", "--factory"], "'shop_pkg.main:wrong' is no ASGI application, but 'text'"),
        (["shop_pkg.main:make"], "'shop_pkg.main:make' does not take (scope, receive, send). Is it a factory?"),
    ):
        with Running(shop, *args, "--workers", workers, "--port", "18999") as run:
            assert run.process.wait(WAIT) == 1
            lines = [x for x in run.log.splitlines() if not re.fullmatch(r"(package|imported) in \d+", x)]
            assert lines == [f"wirehawk-asgi: {error}"]


@pytest.mark.timeout(60)
@pytest.mark.parametrize(
    ("args", "error"),
    [
        (["shop_pkg.broken:app"], "No module named 'not_installed_anywhere'"),
        (["shop_pkg.main:failing", "--factory"], "LookupError: no settings"),
    ],
)
def test_an_application_that_fails_does_so_once_not_in_every_worker(shop: Path, args: list[str], error: str) -> None:
    with Running(shop, *args, "--workers", "2", "--port", "18999") as run:
        assert run.process.wait(WAIT) == 1
        assert run.log.count("Traceback") == 1
        assert error in run.log
        assert run.log.endswith(f"wirehawk-asgi: {args[0]!r} can't be imported: see the error above\n")


# ------------------------------------------------------------ in this process
def test_an_application_without_a_signature(shop: Path) -> None:
    (shop / "shop_pkg" / "native.py").write_text(
        "class Native:\n    __signature__ = 1\n    def __call__(self, *_): ...\n\napp = Native()\n"
    )
    assert callable(load_app("shop_pkg.native:app", ASGI))


def test_a_check_that_dies(shop: Path, started: list[Any]) -> None:
    (shop / "shop_pkg" / "dies.py").write_text("import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n")
    with pytest.raises(AppImportError, match="signal 9"):
        run_asgi("shop_pkg.dies:app", server_config=ServerConfig(workers=WorkersConfig(processes=2)))
    assert started == []


def test_decorated_functions(shop: Path) -> None:
    """What counts is the function that is called, not the one it wraps."""
    (shop / "shop_pkg" / "wrapped.py").write_text(
        "import functools\n"
        "def asgi(view):\n"
        "    @functools.wraps(view)\n"
        "    async def app(scope, receive, send): ...\n"
        "    return app\n"
        "def configured(make):\n"
        "    @functools.wraps(make)\n"
        "    def factory(): return make('settings')\n"
        "    return factory\n"
        "@asgi\n"
        "def app(request): ...\n"
        "@configured\n"
        "def create_app(settings): return app\n"
    )
    app = load_app("shop_pkg.wrapped:app", ASGI)
    assert load_app("shop_pkg.wrapped:create_app", ASGI, factory=True) is app


@pytest.mark.parametrize(
    ("module", "error"),
    [
        ("import os\nos._exit(3)\n", "ended with status 3"),
        (
            "class Long:\n    __call__ = None\n    def __repr__(self): return '\u00e4' * 9999\napp = [Long()]\n",
            "no ASGI app",
        ),
    ],
)
def test_odd_modules(shop: Path, started: list[Any], module: str, error: str) -> None:
    (shop / "shop_pkg" / "odd.py").write_text(module, encoding="utf-8")
    with pytest.raises(ImportError, match=error):
        run_asgi("shop_pkg.odd:app", server_config=ServerConfig(workers=WorkersConfig(processes=2)))
    assert started == []


@pytest.mark.timeout(60)
@pytest.mark.parametrize("number", [signal.SIGTERM, signal.SIGINT, signal.SIGHUP])
def test_a_stop_while_the_name_is_tried_out(shop: Path, number: signal.Signals) -> None:
    (shop / "shop_pkg" / "slow.py").write_text(
        "import os, time\nprint('slow in', os.getpid(), flush=True)\ntime.sleep(60)\n"
    )
    with Running(shop, "shop_pkg.slow:app", "--workers", "2", "--port", "18998") as run:
        deadline = time.monotonic() + WAIT
        while (found := re.search(r"slow in (\d+)", run.log)) is None:
            assert time.monotonic() < deadline, run.log
            time.sleep(0.02)
        run.process.send_signal(number)
        assert run.process.wait(WAIT) == 128 + number
        with pytest.raises(ProcessLookupError):
            os.kill(int(found[1]), 0)
        assert "Traceback" not in run.log


def test_the_signals_are_as_before_the_check(shop: Path, started: list[Any]) -> None:
    """What the process ignores stays ignored (``nohup``), and in the process that tries the name as well."""
    (shop / "shop_pkg" / "signals.py").write_text(
        "import signal\nfrom shop_pkg.main import app\n"
        "assert signal.getsignal(signal.SIGHUP) is signal.SIG_IGN\n"
        "assert signal.getsignal(signal.SIGTERM) is signal.SIG_DFL\n"
        "assert not signal.pthread_sigmask(signal.SIG_BLOCK, [])\n"
    )

    def own(_number: int, _frame: object) -> None: ...

    before = {signal.SIGHUP: signal.getsignal(signal.SIGHUP), signal.SIGTERM: signal.getsignal(signal.SIGTERM)}
    try:
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, own)
        run_asgi("shop_pkg.signals:app", server_config=ServerConfig(workers=WorkersConfig(processes=2)))
        assert signal.getsignal(signal.SIGHUP) is signal.SIG_IGN
        assert signal.getsignal(signal.SIGTERM) is own
        assert not signal.pthread_sigmask(signal.SIG_BLOCK, [])
    finally:
        for number, handler in before.items():
            signal.signal(number, handler)
    assert len(started) == 1


@pytest.mark.parametrize("number", [signal.SIGTERM, signal.SIGHUP])
def test_a_handler_of_the_program_is_called_during_the_check(
    shop: Path, started: list[Any], number: signal.Signals
) -> None:
    (shop / "shop_pkg" / "sends.py").write_text(
        f"import os\nfrom shop_pkg.main import app\nos.kill(os.getppid(), {int(number)})\n"
    )
    calls: list[int] = []
    before = signal.signal(number, lambda n, _frame: calls.append(n))
    try:
        run_asgi("shop_pkg.sends:app", server_config=ServerConfig(workers=WorkersConfig(processes=2)))
    finally:
        signal.signal(number, before)
    assert calls == [number]
    assert len(started) == 1


def test_names(shop: Path) -> None:
    import shop_pkg.main as main  # type: ignore[import-not-found]

    assert load_app("shop_pkg.main:app", ASGI) is main.app
    assert load_app("shop_pkg.main:Space.app", ASGI) is main.app
    assert load_app("shop_pkg.main:make", ASGI, factory=True) is main.app
    assert isinstance(load_app("shop_pkg.main:Framework", ASGI, factory=True), main.Framework)


@pytest.mark.parametrize(
    ("target", "factory", "error"),
    [
        ("shop_pkg.main", False, "not of the form"),
        ("shop_pkg.main:", False, "not of the form"),
        (":app", False, "not of the form"),
        ("nowhere:app", False, "no module 'nowhere'"),
        ("nowhere.at.all:app", False, "no module 'nowhere.at.all'"),
        ("shop_pkg.main.app:app", False, "no module"),
        ("shop_pkg.main:other", False, "has no 'other'"),
        ("shop_pkg.main:app.other", False, "has no 'app.other'"),
        ("shop_pkg.main:text", False, "no ASGI application"),
        ("shop_pkg.main:Framework", False, "no ASGI application"),
        ("shop_pkg.main:text", True, "no factory"),
        ("shop_pkg.main:make", False, "Is it a factory"),
        ("shop_pkg.main:app", True, "needs arguments"),
    ],
)
def test_names_of_nothing(shop: Path, target: str, factory: bool, error: str) -> None:
    with pytest.raises(AppNotFoundError, match=error):
        load_app(target, ASGI, factory=factory)


@pytest.mark.parametrize("module", ["broken", "wrong"])
def test_an_error_of_the_application_keeps_its_traceback(shop: Path, module: str) -> None:
    with pytest.raises(ImportError) as info:
        load_app(f"shop_pkg.{module}:app", ASGI)
    assert not isinstance(info.value, AppNotFoundError)


@pytest.fixture
def started(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """Keeps the application from running; has what would have run."""
    apps: list[Any] = []
    monkeypatch.setattr("wirehawk.web.Application.run", lambda self: apps.append(self))  # noqa: PLW0108
    return apps


async def function(scope: Any, receive: Any, send: Any) -> None: ...


def test_run_asgi(shop: Path, started: list[Any]) -> None:
    config = HardenedServerConfig()
    run_asgi(function, server_config=config, config=ASGIConfig(lifespan=Lifespan.OFF))
    assert started[0].config is config
    assert started[0].on_startup == []
    run_asgi("shop_pkg.main:app")
    assert len(started[1].on_startup) == 1
    with pytest.raises(TypeError, match="factory=True goes with the name"):
        run_asgi(function, factory=True)


async def test_the_import_in_a_worker(shop: Path, started: list[Any]) -> None:
    run_asgi("shop_pkg.main:app", server_config=ServerConfig(workers=WorkersConfig(processes=2)))
    assert "shop_pkg" not in sys.modules
    (app,) = started
    await app.startup()
    await app.startup()
    assert "shop_pkg.main" in sys.modules
    await app.cleanup()


def run_main(monkeypatch: pytest.MonkeyPatch, *args: str) -> tuple[ASGIConfig, ServerConfig]:
    calls: list[Any] = []
    monkeypatch.setattr(__main__, "run_asgi", lambda app, **kw: calls.append((app, kw)))
    monkeypatch.setattr("logging.basicConfig", lambda **_kw: None)
    monkeypatch.setattr(sys, "path", list(sys.path))
    __main__.main(["a:b", *args])
    ((app, kw),) = calls
    assert app == "a:b"
    return kw["config"], kw["server_config"]


def test_arguments(monkeypatch: pytest.MonkeyPatch, pki: Any) -> None:
    asgi, server = run_main(monkeypatch)
    assert asgi == ASGIConfig()
    assert [(x.host, x.port, x.tls) for x in server.listen] == [("127.0.0.1", 8000, None)]
    assert type(server) is ServerConfig
    assert server.access_log.enabled
    assert (list(server.trusted_proxies), server.forwarded_origin) == ([], False)
    monkeypatch.chdir("/")
    monkeypatch.setattr(sys, "path", [])
    asgi, server = run_main(
        monkeypatch,
        *["--host", "::", "--port", "8443", "--tls-cert", str(pki.server_cert), "--tls-key", str(pki.server_key)],
        *["--http3", "--workers", "3", "--hardened", "--no-access-log", "--lifespan", "on"],
        *["--trusted-proxy", "10.0.0.0/8", "--trusted-proxy", "192.0.2.1", "--root-path", "/x"],
    )
    assert asgi == ASGIConfig(root_path="/x", lifespan=Lifespan.ON)
    (listen,) = server.listen
    assert (listen.host, listen.port, listen.http3) == ("::", 8443, True)
    assert listen.tls is not None
    assert type(server) is HardenedServerConfig
    assert server.workers.processes == 3
    assert not server.access_log.enabled
    assert len(server.trusted_proxies) == 2
    assert server.forwarded_origin


def test_event_loops(monkeypatch: pytest.MonkeyPatch) -> None:
    def loop(name: str) -> Any:
        return run_main(monkeypatch, "--loop", name)[1].execution.loop_factory

    assert loop("asyncio") is None

    class Fake:
        @staticmethod
        def new_event_loop() -> asyncio.AbstractEventLoop:
            raise NotImplementedError

    monkeypatch.setitem(sys.modules, "uvloop", Fake)
    assert loop("auto") is Fake.new_event_loop
    assert loop("uvloop") is Fake.new_event_loop
    monkeypatch.setitem(sys.modules, "uvloop", None)  # also if it is there and can't be imported
    assert loop("auto") is None


@pytest.mark.parametrize(
    ("args", "error"),
    [
        (["--tls-cert", "x"], "go together"),
        (["--http3"], "needs --tls-cert"),
        (["--tls-cert", "/nowhere.pem", "--tls-key", "/nowhere.key"], "/nowhere.pem"),
        (["--tls-cert", __file__, "--tls-key", __file__], "certificate"),
        (["--workers", "0"], "processes"),
        (["--root-path", "x"], "root_path"),
        (["--trusted-proxy", "nobody"], "nobody"),
        (["--loop", "fast"], "fast"),
        (["--loop", "uvloop"], "uvloop"),
    ],
)
def test_wrong_arguments(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], args: list[str], error: str
) -> None:
    monkeypatch.setitem(sys.modules, "uvloop", None)  # as if it weren't installed
    with pytest.raises(SystemExit) as info:
        run_main(monkeypatch, *args)
    assert info.value.code == 2
    assert error in capsys.readouterr().err


def test_a_port_in_use_is_one_line(shop: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import socket

    monkeypatch.setattr("logging.basicConfig", lambda **_kw: None)
    with socket.create_server(("127.0.0.1", 0)) as taken:
        with pytest.raises(SystemExit, match=r"wirehawk-asgi: .*127\.0\.0\.1"):
            __main__.main(["shop_pkg.main:app", "--port", str(taken.getsockname()[1])])
