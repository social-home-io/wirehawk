"""Replacing the TLS certificate of a running server: reload_tls(), SIGHUP and worker processes."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import shutil
import signal
import ssl
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path

import pytest
from wirehawk import TLSError
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient
from wirehawk.tls import ClientAuth, TLSConfig
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncServer,
    ExecutionConfig,
    ExecutionMode,
    ListenConfig,
    Response,
    ServerConfig,
    SyncRequest,
    SyncServer,
    WorkersConfig,
)
from wirehawk.web import server as server_mod
from wirehawk.web.server import WorkerSupervisor

DEADLINE = 8.0
H1, H2, H3 = HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2, HTTPVersion.HTTP_3

needs_sighup = pytest.mark.skipif(not hasattr(signal, "SIGHUP"), reason="needs SIGHUP")


@dataclass
class Files:
    """The certificate files of a server, replaced as an ACME client would."""

    cert: Path
    key: Path
    pki: object

    def tls(self, **kw: object) -> TLSConfig:
        return TLSConfig(cert_file=self.cert, key_file=self.key, use_system_store=False, **kw)

    def install(self, stem: str, *, key: bool = True) -> bytes:
        """Put the ``server`` or ``other`` certificate in place; returns it as DER."""
        cert = getattr(self.pki, f"{stem}_cert")
        shutil.copy(cert, self.cert)
        if key:
            shutil.copy(getattr(self.pki, f"{stem}_key"), self.key)
        return ssl.PEM_cert_to_DER_cert(cert.read_text())


@pytest.fixture
def files(tmp_path: Path, pki) -> Files:
    f = Files(tmp_path / "cert.pem", tmp_path / "key.pem", pki)
    f.install("server")
    return f


def client_config(pki, version: HTTPVersion = H1) -> ClientConfig:
    # The "other" certificate is for another host name; the CA is checked.
    tls = replace(pki.client_tls(), check_hostname=False)
    return ClientConfig(trust_env=False, tls=tls, http_version=version, http3=version is H3)


def seen(url: str, pki, version: HTTPVersion = H1) -> bytes:
    """The certificate a new connection gets."""
    with SyncClient(config=client_config(pki, version)) as c:
        r = c.get(url)
        assert r.status_code == 200 and r.tls is not None and r.tls.peer_certificate is not None
        return r.tls.peer_certificate


def make_app(mode: ExecutionMode = ExecutionMode.AUTO) -> Application:
    app = Application()

    if mode is ExecutionMode.THREADED:

        @app.get("/")
        def index(request: SyncRequest) -> Response:
            return Response(text="ok")

        @app.websocket("/ws")
        def echo(request: SyncRequest) -> None:
            ws = request.websocket()
            for msg in ws:
                ws.send_text(f"echo {msg.data}")

    else:

        @app.get("/")
        async def index_async(request: AsyncRequest) -> Response:
            return Response(text="ok")

        @app.websocket("/ws")
        async def echo_async(request: AsyncRequest) -> None:
            ws = await request.websocket()
            async for msg in ws:
                await ws.send_text(f"echo {msg.data}")

    return app


def listen(tls: TLSConfig | None, *, http3: bool = False) -> ListenConfig:
    return ListenConfig(host="127.0.0.1", port=0, tls=tls, http3=http3)


def wait_until(check: Callable[[], bool]) -> None:
    end = time.monotonic() + DEADLINE
    while not check():
        assert time.monotonic() < end, "timed out"
        time.sleep(0.02)


@pytest.mark.parametrize("mode", ExecutionMode)
@pytest.mark.parametrize("version", [H1, H2, H3])
def test_reload_changes_new_connections_only(serve, files, pki, mode, version):
    old = files.install("server")
    with serve(make_app(mode), tls=files.tls(), http3=True, mode=mode) as srv:
        url = srv.url(host="localhost") + "/"
        with SyncClient(config=client_config(pki, version)) as c, c.websocket(url + "ws") as ws:
            assert c.get(url).tls.peer_certificate == old
            new = files.install("other")
            assert new != old
            assert seen(url, pki, version) == old  # nothing is read before the call
            srv.server.reload_tls()
            for v in (H1, H2, H3):
                assert seen(url, pki, v) == new
            # The connections opened before still work, with the certificate they started with.
            ws.send_text("hi")
            assert ws.receive_text() == "echo hi"
            r = c.get(url)
            assert r.status_code == 200 and r.tls.peer_certificate == old


@pytest.mark.parametrize("mode", ExecutionMode)
async def test_async_reload(files, pki, mode):
    old = files.install("server")
    config = ServerConfig(listen=(listen(files.tls(), http3=True),), execution=ExecutionConfig(mode=mode))
    server = AsyncServer(make_app(mode), config)
    with pytest.raises(RuntimeError, match="not running"):
        await server.reload_tls()
    await server.start()
    try:
        url = server.addresses[0].url + "/"
        async with AsyncClient(config=client_config(pki)) as c, await c.websocket(url + "ws") as ws:
            assert (await c.get(url)).tls.peer_certificate == old
            new = files.install("other")
            await server.reload_tls()
            for version in (H1, H2, H3):
                assert await asyncio.to_thread(seen, url, pki, version) == new
            await ws.send_text("hi")
            assert await ws.receive_text() == "echo hi"
            files.key.unlink()
            with pytest.raises(TLSError, match="cannot read key file"):
                await server.reload_tls()
            assert await asyncio.to_thread(seen, url, pki) == new
    finally:
        await server.stop()
    with pytest.raises(RuntimeError, match="not running"):
        await server.reload_tls()


def _missing_cert(files: Files) -> None:
    files.cert.unlink()


def _missing_key(files: Files) -> None:
    files.key.unlink()


def _mismatched(files: Files) -> None:
    files.install("other", key=False)


def _garbage(files: Files) -> None:
    files.cert.write_text("not a certificate")


@pytest.mark.parametrize("damage", [_missing_cert, _missing_key, _mismatched, _garbage])
def test_bad_files_keep_every_listener_as_it_is(files, pki, tmp_path, damage):
    # The first listener's files are fine and renewed: it must not change either.
    good = Files(tmp_path / "good.pem", tmp_path / "good.key", pki)
    old = good.install("server")
    config = ServerConfig(listen=(listen(good.tls()), listen(None), listen(files.tls(), http3=True)))
    server = SyncServer(make_app(), config)
    server.start()
    try:
        urls = [a.url + "/" for a in server.addresses]
        new = good.install("other")
        damage(files)
        with pytest.raises(TLSError):
            server.reload_tls()
        assert [seen(urls[0], pki), seen(urls[2], pki), seen(urls[2], pki, H3)] == [old] * 3
        files.install("other")
        server.reload_tls()
        assert [seen(urls[0], pki), seen(urls[2], pki), seen(urls[2], pki, H3)] == [new] * 3
        with SyncClient(config=client_config(pki)) as c:
            assert c.get(urls[1]).tls is None  # the plaintext listener stays one
    finally:
        server.stop()


def test_reload_reads_the_client_cas_again(serve, files, pki, tmp_path):
    ca = tmp_path / "clients.pem"
    shutil.copy(pki.server_cert, ca)  # not the issuer of the client certificate
    cfg = replace(client_config(pki), tls=replace(pki.client_tls(with_cert=True), check_hostname=False))
    with serve(make_app(), tls=files.tls(ca_file=ca, client_auth=ClientAuth.REQUIRED)) as srv:
        url = srv.url() + "/"
        with SyncClient(config=cfg) as c, pytest.raises(Exception):  # noqa: B017 - TLS 1.3 reports it late, in any form
            c.get(url)
        shutil.copy(pki.ca, ca)
        srv.server.reload_tls()
        with SyncClient(config=cfg) as c:
            assert c.get(url).status_code == 200


def test_reload_needs_a_running_tls_server(serve, files):
    server = SyncServer(make_app(), ServerConfig(listen=(listen(files.tls()),)))
    with pytest.raises(RuntimeError, match="not running"):
        server.reload_tls()
    with serve(make_app()) as srv, pytest.raises(RuntimeError, match="no TLS listener"):
        srv.server.reload_tls()


def test_native_set_tls_checks_the_listeners(serve, files):
    tls = files.tls()
    tcp, quic = tls.build(server=True, alpn=["http/1.1"]), tls.build(server=True, alpn=["h3"], quic=True)
    with serve(make_app(), tls=tls) as srv:
        native = srv.server._native
        with pytest.raises(ValueError, match="every listener"):
            native.set_tls([])
        for contexts in ((None, None), (tcp, quic)):
            with pytest.raises(ValueError, match="turned on or off"):
                native.set_tls([contexts])
        native.set_tls([(tcp, None)])


async def test_handler_reloads_its_own_server(files, pki):
    app = Application()

    @app.post("/reload")
    async def reload(request: AsyncRequest) -> Response:
        await server.reload_tls()
        return Response(text="done")

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        return Response(text="ok")

    server = AsyncServer(app, ServerConfig(listen=(listen(files.tls()),)))
    await server.start()
    try:
        url = server.addresses[0].url + "/"
        new = files.install("other")
        async with AsyncClient(config=client_config(pki)) as c:
            assert (await c.post(url + "reload")).text == "done"
        assert await asyncio.to_thread(seen, url, pki) == new
    finally:
        await server.stop()


def test_reloads_during_handshakes(serve, files, pki):
    """Contexts are replaced while connections are set up: each handshake keeps the one it started with."""
    with serve(make_app(), tls=files.tls(), http3=True) as srv:
        url = srv.url() + "/"
        known = {files.install("other"), files.install("server")}
        stop = threading.Event()
        failures: list[BaseException] = []

        def connect(version: HTTPVersion) -> None:
            try:
                while not stop.is_set():
                    assert seen(url, pki, version) in known
            except BaseException as exc:
                failures.append(exc)

        threads = [threading.Thread(target=connect, args=(v,)) for v in (H1, H2, H3, H3)]
        for t in threads:
            t.start()
        for i in range(60):
            files.install("other" if i % 2 else "server")
            srv.server.reload_tls()
            time.sleep(0.01)
        stop.set()
        for t in threads:
            t.join()
        assert not failures


# ---------------------------------------------------------------- SIGHUP
_RUN_SCRIPT = r"""
import logging, os, signal, sys
from wirehawk.tls import TLSConfig
from wirehawk.web import (
    Application, AsyncServer, ExecutionConfig, ExecutionMode, ListenConfig, Response, ServerConfig, SyncServer,
    WorkersConfig, run_app,
)

form, port, cert, key, own = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
logging.basicConfig(level=logging.INFO, stream=sys.stdout, format="%(message)s")
app = Application()

@app.get("/")
def index(request):
    return Response(text=str(os.getpid()))

@app.get("/reload")
def reload(request):
    server.reload_tls()
    return Response(text="done")

if form == "workers":
    # A signal while a worker starts is not lost and doesn't end it.
    app.on_startup.append(lambda app: os.kill(os.getpid(), signal.SIGHUP))
cfg = ServerConfig(
    listen=(ListenConfig(
        host="127.0.0.1", port=port, reuse_port=True, tls=TLSConfig(cert_file=cert, key_file=key) if cert else None
    ),),
    execution=ExecutionConfig(
        mode=ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO, io_threads=1, handler_threads=1
    ),
    workers=WorkersConfig(processes=2 if form == "workers" else 1),
)
server = SyncServer(app, cfg)
def handler(*_):
    os.write(1, b"own handler\n")  # one write: several processes share the output
if own and form != "loop":
    signal.signal(signal.SIGHUP, handler)
if form == "loop":
    import asyncio
    async def main():
        asyncio.get_running_loop().add_signal_handler(signal.SIGHUP, handler)
        await AsyncServer(app, cfg).run()
        assert asyncio.get_running_loop().remove_signal_handler(signal.SIGHUP)
        signal.signal(signal.SIGHUP, handler)
    asyncio.run(main())
elif form == "async":
    import asyncio
    asyncio.run(AsyncServer(app, cfg).run())
elif form == "run_app":
    run_app(app, config=cfg)
else:
    server.run()
print("ended", flush=True)
if own and signal.getsignal(signal.SIGHUP) is handler:
    print("restored", flush=True)
"""


class Process:
    """A server process whose output is collected."""

    def __init__(self, form: str, port: int, files: Files | None, own: str = "") -> None:
        self.lines: list[str] = []
        cert, key = (str(files.cert), str(files.key)) if files else ("", "")
        self.proc = subprocess.Popen(
            [sys.executable, "-u", "-c", _RUN_SCRIPT, form, str(port), cert, key, own],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            start_new_session=True,
        )
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self) -> None:
        assert self.proc.stdout is not None
        self.lines.extend(iter(self.proc.stdout.readline, ""))

    def count(self, text: str) -> int:
        return sum(text in line for line in list(self.lines))

    def wait_for(self, text: str, times: int = 1) -> None:
        try:
            wait_until(lambda: self.count(text) >= times)
        except AssertionError:
            raise AssertionError(f"no {text!r} in {self.lines}") from None

    def __enter__(self) -> Process:
        return self

    def __exit__(self, *exc: object) -> None:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(self.proc.pid, signal.SIGKILL)
        self.proc.wait(DEADLINE)
        self.reader.join(DEADLINE)


@needs_sighup
@pytest.mark.parametrize("form", ["threaded", "async", "run_app"])
def test_sighup_reloads(files, pki, worker_port, form):
    url = f"https://127.0.0.1:{worker_port}/"
    with Process(form, worker_port, files) as p:
        p.wait_for("listening on")
        new = files.install("other")
        p.proc.send_signal(signal.SIGHUP)
        p.wait_for("reloaded the TLS certificates")
        assert seen(url, pki) == new
        files.cert.write_text("broken")
        p.proc.send_signal(signal.SIGHUP)
        p.wait_for("TLS reload failed, keeping the current certificates")
        assert seen(url, pki) == new
        p.proc.send_signal(signal.SIGTERM)
        assert p.proc.wait(DEADLINE) == 0
        p.wait_for("ended")


@needs_sighup
def test_every_worker_reloads(files, pki, worker_port):
    url = f"https://127.0.0.1:{worker_port}/"
    with Process("workers", worker_port, files) as p:
        # Both workers sent themselves a SIGHUP while they started.
        p.wait_for("reloaded the TLS certificates", 2)
        new = files.install("other")
        p.proc.send_signal(signal.SIGHUP)  # the supervisor passes it on
        p.wait_for("reloaded the TLS certificates", 4)
        assert {seen(url, pki) for _ in range(8)} == {new}
        old = files.install("server")
        with SyncClient(config=client_config(pki)) as c:
            assert c.get(url + "reload").text == "done"  # one worker's handler reloads both
            p.wait_for("reloaded the TLS certificates", 6)
            assert {seen(url, pki) for _ in range(8)} == {old}
            files.key.unlink()
            assert c.get(url + "reload").status_code == 500  # checked before the workers are told
        assert p.count("TLS reload failed") == 0 and p.count("exited with") == 0
        p.proc.send_signal(signal.SIGTERM)
        assert p.proc.wait(DEADLINE) == 0


@needs_sighup
@pytest.mark.parametrize("form", ["threaded", "async", "run_app", "workers"])
def test_sighup_without_tls_does_not_end_the_server(worker_port, form):
    with Process(form, worker_port, None) as p, SyncClient(config=ClientConfig(trust_env=False)) as c:
        # Each worker also sends itself a SIGHUP while it starts.
        started = 2 if form == "workers" else 0
        p.wait_for("nothing to reload", started)
        p.wait_for("listening on")
        p.proc.send_signal(signal.SIGHUP)
        p.wait_for("nothing to reload", started * 2 or 1)
        assert c.get(f"http://127.0.0.1:{worker_port}/").status_code == 200
        p.proc.send_signal(signal.SIGTERM)
        assert p.proc.wait(DEADLINE) == 0
        assert p.count("exited with") == 0


@needs_sighup
@pytest.mark.parametrize("form", ["threaded", "async", "run_app", "workers", "loop"])
def test_sighup_also_calls_the_applications_handler(files, pki, worker_port, form):
    with Process(form, worker_port, files, "own-handler") as p:
        workers = 2 if form == "workers" else 0
        p.wait_for("listening on")
        p.wait_for("reloaded the TLS certificates", workers)
        p.wait_for("own handler", workers)
        new = files.install("other")
        p.proc.send_signal(signal.SIGHUP)
        p.wait_for("reloaded the TLS certificates", workers * 2 or 1)
        p.wait_for("own handler", workers + 1)  # once, in the process that got the signal
        assert seen(f"https://127.0.0.1:{worker_port}/", pki) == new
        p.proc.send_signal(signal.SIGTERM)
        assert p.proc.wait(DEADLINE) == 0
        p.wait_for("restored")
        assert p.count("own handler") == workers + 1


@needs_sighup
def test_restarted_worker_reloads_too(files, pki, worker_port):
    with Process("workers", worker_port, files) as p, SyncClient(config=client_config(pki)) as c:
        p.wait_for("reloaded the TLS certificates", 2)
        pid = int(c.get(f"https://127.0.0.1:{worker_port}/").text)
        os.kill(pid, signal.SIGKILL)
        p.wait_for("exited with")
        p.wait_for("reloaded the TLS certificates", 3)
        new = files.install("other")
        p.proc.send_signal(signal.SIGHUP)
        p.wait_for("reloaded the TLS certificates", 5)
        assert {seen(f"https://127.0.0.1:{worker_port}/", pki) for _ in range(8)} == {new}


@needs_sighup
@pytest.mark.parametrize("own", [signal.SIG_DFL, signal.SIG_IGN, None, "callable"])
def test_supervisor_tells_the_workers(files, monkeypatch, worker_port, own):
    """The supervisor's side, without processes."""
    config = ServerConfig(
        listen=(replace(listen(files.tls()), port=worker_port, reuse_port=True),),
        workers=WorkersConfig(processes=2, restart_on_crash=False),
    )
    server = SyncServer(make_app(), config)
    called: list[int] = []
    pids = iter((1001, 1002))
    supervisor = WorkerSupervisor(server)

    def requests() -> list[int]:
        counts = []
        for read_end, _ in supervisor.pipes:
            os.set_blocking(read_end, False)
            try:
                counts.append(len(os.read(read_end, 1 << 20)))
            except BlockingIOError:
                counts.append(0)
        return counts

    def wait(timeout: float | None) -> None:
        server.reload_tls()  # as from another thread of the supervisor process
        assert requests() == [1, 1]
        files.key.unlink()
        with pytest.raises(TLSError):
            server.reload_tls()
        assert requests() == [0, 0]
        files.install("server")
        os.kill(os.getpid(), signal.SIGHUP)
        assert requests() == [1, 1]
        for _ in range(100_000):  # more than a pipe holds: a worker that hangs must not block the others
            supervisor.reload_workers()
        assert min(requests()) > 0
        ended.update((1001, 1002))

    monkeypatch.setattr(os, "fork", lambda: next(pids))
    ended: set[int] = set()
    monkeypatch.setattr(os, "waitpid", lambda pid, options: (pid, 0) if pid in ended else (0, 0))
    supervisor.pause = wait
    previous = signal.getsignal(signal.SIGHUP)
    handler = (lambda signum, frame: called.append(signum)) if own == "callable" else own
    try:
        if handler is None:  # one not installed from Python
            real = signal.getsignal
            monkeypatch.setattr(signal, "getsignal", lambda s: None if s == signal.SIGHUP else real(s))
        else:
            signal.signal(signal.SIGHUP, handler)
        supervisor.run()
        assert called == ([signal.SIGHUP] if own == "callable" else [])
        if handler is not None:
            assert signal.getsignal(signal.SIGHUP) is handler
    finally:
        signal.signal(signal.SIGHUP, previous)
    assert server._supervisor is None
    server._supervisor = supervisor  # a call that was under way when the supervisor ended
    with pytest.raises(RuntimeError, match="not running"):
        server.reload_tls()


@needs_sighup
async def test_loop_handlers_run_and_come_back(serve):
    """AsyncServer.run() on a loop that has a SIGHUP handler."""
    loop = asyncio.get_running_loop()
    calls: list[object] = []
    server = AsyncServer(make_app(), ServerConfig(listen=(listen(None),)))
    monitor = asyncio.Event()

    def own(arg: str) -> None:
        calls.append(arg)
        monitor.set()

    loop.add_signal_handler(signal.SIGHUP, own, "own")
    try:
        with server_mod._LoopSignalHandlers(server._signal_callbacks()):
            os.kill(os.getpid(), signal.SIGHUP)
            await asyncio.wait_for(monitor.wait(), DEADLINE)
            assert server._tls_reload_pending
        monitor.clear()
        server._tls_reload_pending = False
        os.kill(os.getpid(), signal.SIGHUP)
        await asyncio.wait_for(monitor.wait(), DEADLINE)
        assert calls == ["own", "own"] and not server._tls_reload_pending
    finally:
        loop.remove_signal_handler(signal.SIGHUP)


def test_reload_signal_without_tls_is_logged(serve, caplog):
    with serve(make_app()) as srv, caplog.at_level(logging.INFO, logger="wirehawk.web"):
        for n in (1, 2):
            srv.server._request_tls_reload()
            wait_until(lambda n=n: caplog.text.count("nothing to reload") == n)


@needs_sighup
async def test_loop_that_hides_its_handler_keeps_it(monkeypatch, caplog):
    """uvloop: the signal's process-wide handler is a method of the loop, the application's callback unknown."""

    class Loop:
        def __init__(self) -> None:
            self.added: list[int] = []

        def on_signal(self, signum: int, frame: object) -> None: ...

        def add_signal_handler(self, sig: int, *_: object) -> None:
            self.added.append(sig)

        def remove_signal_handler(self, sig: int) -> None: ...

        def is_closed(self) -> bool:
            return False

    server = AsyncServer(make_app(), ServerConfig(listen=(listen(None),)))
    loop = Loop()
    previous = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    try:
        signal.signal(signal.SIGHUP, loop.on_signal)
        with monkeypatch.context() as m, caplog.at_level(logging.WARNING, logger="wirehawk.web"):
            m.setattr(asyncio, "get_running_loop", lambda: loop)
            with server_mod._LoopSignalHandlers(server._signal_callbacks()):
                pass
        assert loop.added == [signal.SIGINT, signal.SIGTERM]
        assert signal.getsignal(signal.SIGHUP) == loop.on_signal
        assert "the event loop has a SIGHUP handler" in caplog.text
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


@needs_sighup
@pytest.mark.parametrize("own", ["none", "loop", "process"])
def test_sighup_on_uvloop(own):
    uvloop = pytest.importorskip("uvloop")
    calls: list[str] = []
    server = AsyncServer(make_app(), ServerConfig(listen=(listen(None),)))
    reloads: list[str] = []
    server._request_tls_reload = lambda: reloads.append("reload")  # type: ignore[method-assign]
    before = signal.getsignal(signal.SIGHUP)

    async def main() -> None:
        loop = asyncio.get_running_loop()
        if own == "loop":
            loop.add_signal_handler(signal.SIGHUP, calls.append, "own")
        with server_mod._LoopSignalHandlers(server._signal_callbacks()):
            os.kill(os.getpid(), signal.SIGHUP)
            await asyncio.sleep(0.1)
            os.kill(os.getpid(), signal.SIGHUP)
            await asyncio.sleep(0.1)
        assert reloads == ([] if own == "loop" else ["reload"] * 2)
        assert len(calls) == (0 if own == "none" else 2)
        if own != "none":
            os.kill(os.getpid(), signal.SIGHUP)  # the handler is back
            await asyncio.sleep(0.1)
            assert len(calls) == 3 and len(reloads) <= 2

    try:
        if own == "process":
            signal.signal(signal.SIGHUP, lambda *_: calls.append("own"))
        with asyncio.Runner(loop_factory=uvloop.new_event_loop) as runner:
            runner.run(main())
    finally:
        signal.signal(signal.SIGHUP, before)


def test_signals_during_a_reload_queue_one_more(serve, files, pki, caplog):
    with serve(make_app(), tls=files.tls()) as srv, caplog.at_level(logging.INFO, logger="wirehawk.web"):
        with srv.server._tls_lock:  # a reload is reading the files
            for _ in range(20):
                srv.server._request_tls_reload()
            names = [t.name for t in threading.enumerate()]
            assert names.count("wirehawk-tls-reload") == 1
            new = files.install("other")
        wait_until(lambda: caplog.text.count("reloaded the TLS certificates") == 1)
        assert seen(srv.url() + "/", pki) == new
        srv.server._request_tls_reload()  # the next signal reloads again
        wait_until(lambda: caplog.text.count("reloaded the TLS certificates") == 2)


def test_signal_without_a_free_thread_is_logged(serve, files, monkeypatch, caplog):
    def start(self: threading.Thread) -> None:
        raise RuntimeError("can't start new thread")

    with serve(make_app(), tls=files.tls()) as srv, caplog.at_level(logging.INFO, logger="wirehawk.web"):
        with monkeypatch.context() as m:
            m.setattr(threading.Thread, "start", start)
            srv.server._request_tls_reload()
        assert "TLS reload failed, keeping the current certificates: can't start new thread" in caplog.text
        srv.server._request_tls_reload()
        wait_until(lambda: "reloaded the TLS certificates" in caplog.text)


@pytest.mark.parametrize("mode", ExecutionMode)
def test_reload_requested_while_starting_is_made_up_for(files, pki, mode, caplog):
    server = SyncServer(
        make_app(mode), ServerConfig(listen=(listen(files.tls()),), execution=ExecutionConfig(mode=mode))
    )
    build, new = server._listen, b""

    def listen_then_renew(native: object) -> None:
        nonlocal new
        build(native)  # has read the old files
        new = files.install("other")
        server._request_tls_reload()

    server._listen = listen_then_renew  # type: ignore[method-assign]
    with caplog.at_level(logging.INFO, logger="wirehawk.web"):
        server.start()
        try:
            wait_until(lambda: "reloaded the TLS certificates" in caplog.text)
            assert seen(server.addresses[0].url + "/", pki) == new
        finally:
            server.stop()
        server._reload_tls_logged()  # stopped meanwhile: no error
    assert "TLS reload failed" not in caplog.text
