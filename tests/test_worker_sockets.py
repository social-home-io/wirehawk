"""Ports of worker processes: one in use is an error of ``run()``, and HTTP/3 survives the restart of a worker."""

from __future__ import annotations

import contextlib
import errno
import os
import random
import signal
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from wirehawk import BindError, WirehawkError, _core
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient, Timeout
from wirehawk.web import (
    Application,
    ListenConfig,
    Response,
    ServerConfig,
    SyncRequest,
    SyncServer,
    WorkersConfig,
    _sockets,
)
from wirehawk.web._sockets import WorkerSockets

pytestmark = pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork()")

_SCRIPT = r"""
import os, sys, time
from wirehawk.web import *

port, cert, key = sys.argv[1:]
app = Application(config=ServerConfig(
    listen=(ListenConfig(port=int(port), http3=True, tls=TLSConfig(cert_file=cert, key_file=key)),),
    execution=ExecutionConfig(io_threads=1, handler_threads=1),
    workers=WorkersConfig(processes=2),
))

@app.get("/")
def pid(request):
    return Response(text=str(os.getpid()))

@app.get("/slow")
def slow(request):
    print("slow", flush=True)
    time.sleep(5)
    return Response(text=str(os.getpid()))

app.run()
"""


def _free_port() -> int:
    """For TCP and UDP. Not one that the system gives to outgoing connections: those of other tests could take it."""
    while True:
        with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            port = random.randrange(20_000, 32_000)
            with contextlib.suppress(OSError):
                tcp.bind(("127.0.0.1", port))
                udp.bind(("127.0.0.1", port))
                return port


def _config(**listen: Any) -> ServerConfig:
    return ServerConfig(listen=(ListenConfig(**listen),), workers=WorkersConfig(processes=2))


def _never_forks(monkeypatch: pytest.MonkeyPatch) -> None:
    def fork() -> int:
        raise AssertionError("no worker may start")

    monkeypatch.setattr(os, "fork", fork)


@pytest.mark.parametrize("taken", ["tcp", "udp", "tcp-reuse-port"])
def test_run_tells_that_a_port_is_in_use(monkeypatch: pytest.MonkeyPatch, pki: Any, taken: str) -> None:
    """Also if the other program would share it: such as a second start of the same server."""
    _never_forks(monkeypatch)
    port = _free_port()
    with socket.socket(type=socket.SOCK_DGRAM if taken.startswith("udp") else socket.SOCK_STREAM) as other:
        if taken.endswith("reuse-port"):
            other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        other.bind(("127.0.0.1", port))
        if taken.startswith("tcp"):
            other.listen()
        server = SyncServer(Application(), _config(port=port, http3=True, tls=pki.server_tls()))
        with pytest.raises(BindError, match=f"bind 127.0.0.1:{port}: ") as info:
            server.run()
    assert info.value.errno == errno.EADDRINUSE


def test_a_port_that_is_shared_on_purpose(pki: Any) -> None:
    port = _free_port()
    with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
        for other in (tcp, udp):
            other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            other.bind(("127.0.0.1", port))
        tcp.listen()
        config = _config(port=port, http3=True, tls=pki.server_tls(), reuse_port=True)
        with contextlib.closing(WorkerSockets(config)) as sockets:
            assert [len(slot) for slot in sockets.slots] == [1, 1]


def test_run_tells_that_the_address_is_not_there(monkeypatch: pytest.MonkeyPatch) -> None:
    _never_forks(monkeypatch)
    server = SyncServer(Application(), _config(host="192.0.2.1", port=_free_port()))
    with pytest.raises(BindError) as info:
        server.run()
    assert info.value.errno == errno.EADDRNOTAVAIL


def test_addresses_that_the_machine_lacks_have_no_socket(monkeypatch: pytest.MonkeyPatch, pki: Any) -> None:
    monkeypatch.setattr(_sockets, "listen_addresses", lambda host, ipv6_only: ["192.0.2.1", "127.0.0.1", "127.0.0.1"])
    config = _config(host="some.name", port=_free_port(), http3=True, tls=pki.server_tls())
    with contextlib.closing(WorkerSockets(config)) as sockets:
        for slot in (0, 1):
            addresses, fds = sockets.of(slot, 0)
            assert addresses == ["192.0.2.1", "127.0.0.1"]
            assert fds[0] == -1 and fds[1] > 0


def test_only_http3_needs_sockets_beforehand() -> None:
    with contextlib.closing(WorkerSockets(_config(port=_free_port()))) as sockets:
        assert sockets.of(0, 0) == ([], [])


def test_a_failure_leaves_nothing_open(monkeypatch: pytest.MonkeyPatch, pki: Any) -> None:
    first, second = _free_port(), _free_port()
    config = ServerConfig(
        listen=(
            ListenConfig(port=first, http3=True, tls=pki.server_tls()),
            ListenConfig(port=second, http3=True, tls=pki.server_tls()),
        ),
        workers=WorkersConfig(processes=2),
    )
    with socket.socket() as other:
        other.bind(("127.0.0.1", second))
        other.listen()
        with pytest.raises(BindError):
            WorkerSockets(config)
    with socket.socket(type=socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", first))


def test_a_worker_keeps_its_own_only(pki: Any) -> None:
    config = _config(port=_free_port(), http3=True, tls=pki.server_tls())
    with contextlib.closing(WorkerSockets(config)) as sockets:
        (own,), (other,) = (sockets.of(slot, 0)[1] for slot in (1, 0))
        sockets.keep_only(1)
        os.fstat(own)
        with pytest.raises(OSError, match="Bad file descriptor"):
            os.fstat(other)
        sockets.close_slot(0)  # again: nothing happens
    with pytest.raises(OSError, match="Bad file descriptor"):
        os.fstat(own)


@contextlib.contextmanager
def _workers(pki: Any, port: int = 0) -> Iterator[tuple[subprocess.Popen[str], int]]:
    tls, port = pki.server_tls(), port or _free_port()
    proc = subprocess.Popen(
        [sys.executable, "-c", _SCRIPT, str(port), str(tls.cert_file), str(tls.key_file)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        yield proc, port
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            assert proc.wait(8) == 0
    finally:
        proc.kill()
        proc.communicate(timeout=5)


class _Clients:
    """Many clients with one HTTP/3 connection each, and the worker that each one talks to."""

    def __init__(self, pki: Any, port: int, server: subprocess.Popen[str]) -> None:
        self.server = server
        self.url = f"https://127.0.0.1:{port}/"
        self.config = ClientConfig(
            trust_env=False, tls=pki.client_tls(), http3=True, http_version=HTTPVersion.HTTP_3, timeout=Timeout(total=3)
        )
        self.of: dict[SyncClient, int] = {}

    def spread(self, count: int = 24) -> set[int]:
        """New connections. Those of one worker that starts may have to wait for it."""
        self.close()
        deadline = time.monotonic() + 8
        while len(self.of) < count:
            client = SyncClient(self.config)
            try:
                self.of[client] = int(client.get(self.url).text)
            except Exception:
                client.close()
                if self.server.poll() is not None:
                    assert self.server.stderr is not None
                    pytest.fail(f"the server ended: {self.server.stderr.read()}")
                assert time.monotonic() < deadline
        return set(self.of.values())

    def broken(self, gone: int) -> int:
        """How many connections of workers other than ``gone`` don't work any more."""
        count = 0
        for client, pid in self.of.items():
            if pid != gone:
                try:
                    count += int(client.get(self.url).text) != pid
                except Exception:
                    count += 1
        return count

    def close(self) -> None:
        for client in self.of:
            client.close()
        self.of.clear()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="only Linux spreads datagrams over the workers")
def test_a_restarted_worker_leaves_the_others_their_http3_connections(pki: Any) -> None:
    """Whichever it is: the kernel used to give the place of a closed socket to another one."""
    with _workers(pki) as (proc, port), contextlib.closing(_Clients(pki, port, proc)) as clients:
        clients.spread(1)
        for _ in range(2):
            pids = clients.spread()
            assert len(pids) == 2
            victim = min(pids)
            os.kill(victim, signal.SIGKILL)
            time.sleep(0.5)  # until the new one has its socket: 0.1 s and its start
            assert clients.broken(victim) == 0


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="only Linux spreads datagrams over the workers")
def test_a_new_start_while_the_workers_of_a_killed_supervisor_finish(pki: Any) -> None:
    with _workers(pki) as (proc, port), contextlib.closing(_Clients(pki, port, proc)) as clients:
        clients.spread(1)
        ((client, old),) = clients.of.items()
        with ThreadPoolExecutor(1) as pool:
            slow = pool.submit(client.get, clients.url + "slow", timeout=Timeout(total=8))
            assert proc.stdout is not None and proc.stdout.readline() == "slow\n"
            proc.kill()
            with _workers(pki, port) as (again, _):
                deadline = time.monotonic() + 4  # the old worker still has its request
                tcp = ClientConfig(trust_env=False, tls=pki.client_tls(), timeout=Timeout(total=1))
                parent = 0
                while parent != again.pid:  # a worker of the new supervisor answers
                    assert again.poll() is None and time.monotonic() < deadline
                    with contextlib.suppress(WirehawkError, OSError), SyncClient(tcp) as other:
                        stat = Path(f"/proc/{other.get(clients.url).text}/stat").read_text()
                        parent = int(stat.rpartition(")")[2].split()[1])
                assert not slow.done()
                assert slow.result().text == str(old)


def test_http3_of_a_single_process_is_as_before(pki: Any) -> None:
    app = Application(config=ServerConfig(listen=(ListenConfig(port=0, http3=True, tls=pki.server_tls()),)))

    @app.get("/")
    def index(request: SyncRequest) -> Response:
        return Response(text="ok")

    server = SyncServer(app)
    server.start()
    try:
        config = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=True, http_version=HTTPVersion.HTTP_3)
        with SyncClient(config) as client:
            assert client.get(f"https://127.0.0.1:{server.addresses[0].port}/").text == "ok"
    finally:
        server.stop()


def test_the_native_server_checks_the_sockets_it_gets(pki: Any) -> None:
    engine = _core.new_engine(1)
    try:
        spec = ListenConfig(port=0, http3=True, tls=pki.server_tls())
        config = ServerConfig(listen=(spec,))
        tls = config.build_tls(spec)
        native = _core.Server(engine, config.to_native(), lambda ex: None, None)
        with pytest.raises(WirehawkError, match="one entry per address"):
            native.listen(["127.0.0.1"], 0, tls.tcp, http3=True, quic_tls=tls.quic, udp_sockets=[-1, -1])
        with pytest.raises(BindError, match="inherit a UDP socket"):
            native.listen(["127.0.0.1"], 0, tls.tcp, http3=True, quic_tls=tls.quic, udp_sockets=[999_999])
        with socket.socket(type=socket.SOCK_DGRAM) as udp:
            udp.bind(("127.0.0.1", 0))
            port, _ = native.listen(
                ["127.0.0.1"], 0, tls.tcp, http3=True, quic_tls=tls.quic, udp_sockets=[udp.fileno()]
            )
            assert port
            native.stop_sync(0)
            os.fstat(udp.fileno())  # it was a duplicate
    finally:
        engine.stop()
