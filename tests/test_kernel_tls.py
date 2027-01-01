"""Kernel TLS (``ServerConfig.kernel_tls``): what goes over it, what doesn't, and the way back to the server's own TLS.

Most of it needs a Linux kernel with its ``tls`` module loaded and is skipped elsewhere, unless
``WIREHAWK_REQUIRE_KERNEL_TLS`` is set, as in the CI job that loads it.
"""

from __future__ import annotations

import contextlib
import logging
import os
import re
import socket
import ssl
import stat
import struct
import sys
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from wirehawk import _core
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncServer,
    AsyncWebSocket,
    ExecutionMode,
    FileResponse,
    HardenedServerConfig,
    HTTP1Config,
    KernelTLSConfig,
    ListenConfig,
    Response,
    ServerConfig,
    ServerTimeouts,
    SyncRequest,
    SyncServer,
    SyncStreamResponse,
)

MIN = 1024 * 1024
SIZE = 9 * MIN + 4321
WS_UPGRADE = (
    b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
    b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
)
TCP_ULP, SOL_TLS, TLS_TX = 31, 282, 1
AVAILABLE = _core.kernel_tls_available() or bool(os.environ.get("WIREHAWK_REQUIRE_KERNEL_TLS"))
needs_kernel = pytest.mark.skipif(not AVAILABLE, reason="no kernel TLS (Linux with the `tls` module)")


@pytest.fixture(scope="module")
def files(tmp_path_factory: pytest.TempPathFactory) -> dict[str, bytes]:
    block = os.urandom(MIN + 7)
    big = (block * (SIZE // len(block) + 1))[:SIZE]
    return {"big": big, "middle": big[: MIN - 1], "edge": big[:MIN], "small": big[:1000]}


@pytest.fixture
def folder(tmp_path: Path, files: dict[str, bytes]) -> Path:
    for name, data in files.items():
        (tmp_path / name).write_bytes(data)
    return tmp_path


def make_app(folder: Path) -> Application:
    app = Application()

    @app.get("/async/{name}")
    async def a(request: AsyncRequest) -> FileResponse:
        return FileResponse(folder / request.match_info["name"])

    @app.get("/sync/{name}")
    def s(request: SyncRequest) -> FileResponse:
        return FileResponse(folder / request.match_info["name"])

    @app.post("/size")
    def size(request: SyncRequest) -> Response:
        return Response(text=str(len(request.read())))

    @app.get("/text")
    def text(request: SyncRequest) -> Response:
        return Response(text="x" * 300_000)

    app.add_static("/static", folder)
    return app


@contextlib.contextmanager
def server_side(client: socket.socket) -> Iterator[socket.socket]:
    """The server's socket of the connection of `client`: the server runs in this process."""
    want = client.getsockname()
    for fd in os.listdir("/proc/self/fd"):
        with contextlib.suppress(OSError):
            if not stat.S_ISSOCK(os.fstat(int(fd)).st_mode):
                continue
            s = socket.socket(fileno=os.dup(int(fd)))
            with s:
                if s.family != socket.AF_INET or s.getpeername() != want:
                    continue
                yield s
                return
    raise AssertionError("no such connection")


def kernel_side(client: socket.socket) -> tuple[int, int] | None:
    """The TLS version and cipher type that the kernel has for sending to `client`."""
    with server_side(client) as s:
        if not s.getsockopt(socket.IPPROTO_TCP, TCP_ULP, 16).startswith(b"tls"):
            return None
        return struct.unpack("HH", s.getsockopt(SOL_TLS, TLS_TX, 4))


class Peer:
    """An HTTP/1.1 client on the TLS of Python (OpenSSL), which refuses a connection cut without close_notify."""

    def __init__(self, port: int, ca: Path, *, version: ssl.TLSVersion | None = None, rcvbuf: int = 0) -> None:
        context = ssl.create_default_context(cafile=str(ca))
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        if version:
            context.minimum_version = context.maximum_version = version
        raw = socket.socket()
        if rcvbuf:
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        raw.settimeout(20)
        raw.connect(("127.0.0.1", port))
        self.sock = context.wrap_socket(raw, server_hostname="localhost", suppress_ragged_eofs=False)
        self.buf = b""

    def __enter__(self) -> Peer:
        return self

    def __exit__(self, *exc: object) -> None:
        self.sock.close()

    def ask(self, path: str, *headers: str, body: bytes = b"", method: str = "GET") -> None:
        head = [f"{method} {path} HTTP/1.1", "Host: localhost", *headers]
        if body:
            head.append(f"Content-Length: {len(body)}")
        self.sock.sendall("\r\n".join([*head, "", ""]).encode() + body)

    def answer(self, *, no_body: bool = False) -> tuple[int, bytes]:
        while b"\r\n\r\n" not in self.buf:
            self.buf += self._more()
        head, _, self.buf = self.buf.partition(b"\r\n\r\n")
        length = re.search(rb"(?i)content-length: (\d+)", head)
        assert length
        size = 0 if no_body else int(length[1])
        parts, got = [self.buf], len(self.buf)
        while got < size:
            parts.append(self._more())
            got += len(parts[-1])
        data = b"".join(parts)
        self.buf = data[size:]
        return int(head.split()[1]), data[:size]

    def get(self, path: str, *headers: str) -> tuple[int, bytes]:
        self.ask(path, *headers)
        return self.answer()

    def _more(self) -> bytes:
        data = self.sock.recv(1 << 18)
        assert data, "closed"
        return data

    @property
    def in_kernel(self) -> bool:
        return kernel_side(self.sock) is not None


@pytest.fixture(params=[ExecutionMode.AUTO, ExecutionMode.THREADED])
def mode(request: pytest.FixtureRequest) -> ExecutionMode:
    return request.param  # type: ignore[no-any-return]


def port_of(srv: object) -> int:
    return int(srv.url().rpartition(":")[2])  # type: ignore[attr-defined]


@needs_kernel
def test_the_system_has_it() -> None:
    assert _core.kernel_tls_available()


@needs_kernel
@pytest.mark.parametrize("version", [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3])
@pytest.mark.parametrize("handler", ["sync", "static", "async"])
def test_a_connection_changes_with_its_first_large_file(serve, pki, folder, files, mode, handler, version) -> None:
    if mode is ExecutionMode.THREADED and handler == "async":
        pytest.skip("no async handlers in this mode")
    app = make_app(folder)
    if mode is ExecutionMode.THREADED:
        app = Application()
        app.add_static("/static", folder)

        @app.get("/sync/{name}")
        def s(request: SyncRequest) -> FileResponse:
            return FileResponse(folder / request.match_info["name"])

        @app.post("/size")
        def size(request: SyncRequest) -> Response:
            return Response(text=str(len(request.read())))

    with (
        serve(app, tls=pki.server_tls(), mode=mode, kernel_tls=KernelTLSConfig()) as srv,
        Peer(port_of(srv), pki.ca, version=version) as peer,
    ):
        for name in ("small", "middle"):
            assert peer.get(f"/{handler}/{name}") == (200, files[name])
            assert not peer.in_kernel
        assert peer.get(f"/{handler}/edge") == (200, files["edge"])
        assert kernel_side(peer.sock)[0] == version  # type: ignore[index]
        # All that follows goes the same way, whatever its size.
        for name in ("small", "big", "middle", "big"):
            assert peer.get(f"/{handler}/{name}") == (200, files[name])
        assert peer.get(f"/{handler}/big", "Range: bytes=100000-5000001") == (206, files["big"][100000:5000002])
        for _ in range(2):  # and what the client sends is still read
            peer.ask("/size", body=files["big"], method="POST")
            assert peer.answer() == (200, str(SIZE).encode())
        assert peer.in_kernel
        assert peer.get(f"/{handler}/big", "Connection: close") == (200, files["big"])
        assert peer.sock.recv(1) == b""  # a close_notify: a mere FIN raises


@needs_kernel
def test_the_size_that_counts_is_what_is_sent(serve, pki, folder, files) -> None:
    config = KernelTLSConfig(min_file_size=5 * MIN)
    with (
        serve(make_app(folder), tls=pki.server_tls(), kernel_tls=config) as srv,
        Peer(port_of(srv), pki.ca) as peer,
    ):
        assert peer.get("/static/big", f"Range: bytes=0-{5 * MIN - 2}")[1] == files["big"][: 5 * MIN - 1]
        peer.ask("/static/big", method="HEAD")
        assert peer.answer(no_body=True) == (200, b"")
        assert peer.get("/text")[1] == b"x" * 300_000
        assert not peer.in_kernel
        assert peer.get("/static/big", f"Range: bytes=0-{5 * MIN - 1}")[1] == files["big"][: 5 * MIN]
        assert peer.in_kernel


@needs_kernel
def test_several_ranges(serve, pki, folder, files) -> None:
    """All of them together are the size that counts."""
    big = files["big"]
    with (
        serve(make_app(folder), tls=pki.server_tls(), kernel_tls=KernelTLSConfig(min_file_size=3 * MIN)) as srv,
        Peer(port_of(srv), pki.ca) as peer,
    ):
        for last, in_kernel in ((3 * MIN, False), (4 * MIN, True), (3 * MIN, True)):
            status, body = peer.get("/static/big", f"Range: bytes=0-{MIN - 1},{2 * MIN}-{last - 1}")
            assert (status, peer.in_kernel) == (206, in_kernel)
            _, first, second = body.split(b"Content-Range: bytes ")
            assert first.partition(b"\r\n\r\n")[2].startswith(big[:MIN] + b"\r\n--")
            assert second.partition(b"\r\n\r\n")[2].startswith(big[2 * MIN : last] + b"\r\n--")
            assert peer.get("/static/small") == (200, files["small"])


@needs_kernel
def test_a_resumed_session(serve, pki, folder, files) -> None:
    """Its keys come from another place in the handshake."""
    with serve(make_app(folder), tls=pki.server_tls(), kernel_tls=KernelTLSConfig()) as srv:
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            context = ssl.create_default_context(cafile=str(pki.ca))
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.minimum_version = context.maximum_version = version
            session = None
            for reused in (False, True, True):
                with (
                    socket.create_connection(("127.0.0.1", port_of(srv)), timeout=20) as raw,
                    context.wrap_socket(raw, server_hostname="localhost", session=session) as sock,
                ):
                    peer = Peer.__new__(Peer)
                    peer.sock, peer.buf = sock, b""
                    assert peer.get("/static/big") == (200, files["big"])
                    assert peer.in_kernel
                    assert sock.session_reused is reused
                    session = sock.session


@needs_kernel
def test_pipelined_files(serve, pki, folder, files) -> None:
    """All come whole, whichever of them changes the connection. A file afterwards does so at the latest."""
    with (
        serve(make_app(folder), tls=pki.server_tls(), kernel_tls=KernelTLSConfig()) as srv,
        Peer(port_of(srv), pki.ca) as peer,
    ):
        names = ["small", "big", "small", "big", "middle", "big"]
        peer.sock.sendall(b"".join(f"GET /sync/{n} HTTP/1.1\r\nHost: x\r\n\r\n".encode() for n in names))
        for name in names:
            assert peer.answer() == (200, files[name])
        assert peer.get("/sync/big") == (200, files["big"])
        assert peer.in_kernel


@needs_kernel
@pytest.mark.parametrize("off", ["config", "h2", "h3"])
def test_connections_that_keep_the_servers_own_tls(serve, pki, folder, files, off) -> None:
    before = _counters()
    config = None if off == "config" else KernelTLSConfig()
    versions = {"config": HTTPVersion.HTTP_1_1, "h2": HTTPVersion.HTTP_2, "h3": HTTPVersion.HTTP_3}
    name = {"config": "HTTP/1.1", "h2": "HTTP/2", "h3": "HTTP/3"}[off]
    client = ClientConfig(trust_env=False, tls=pki.client_tls(), http_version=versions[off], http3=off == "h3")
    with (
        serve(make_app(folder), tls=pki.server_tls(), http3=off == "h3", kernel_tls=config) as srv,
        SyncClient(config=client) as c,
    ):
        for _ in range(2):
            r = c.get(srv.url() + "/static/big")
            assert r.content == files["big"]
        assert r.http_version == name
        if off != "h3" and "PYTEST_XDIST_WORKER" not in os.environ:  # the whole system's
            assert _counters() == before


def _counters() -> list[str]:
    """How many sockets have used it so far, in software and in network cards."""
    return [line for line in Path("/proc/net/tls_stat").read_text().splitlines() if line.startswith("TlsTx")]


@needs_kernel
def test_clients_that_leave(serve, pki, folder, files) -> None:
    """Also in the middle of a very large file: the kernel takes data for a connection that is gone without an error."""
    with open(folder / "huge", "wb") as f:
        f.truncate(50 * 1024**3)

    def open_files() -> int:
        want, n = (folder / "huge").stat(), 0
        for fd in os.listdir("/proc/self/fd"):
            with contextlib.suppress(OSError):
                n += os.path.samestat(os.fstat(int(fd)), want)
        return n

    with serve(make_app(folder), tls=pki.server_tls(), kernel_tls=KernelTLSConfig()) as srv:
        for _ in range(10):
            with Peer(port_of(srv), pki.ca, rcvbuf=65536) as peer:
                peer.ask("/sync/huge")
                peer.sock.recv(1000)
        end = time.monotonic() + 10
        while open_files() and time.monotonic() < end:
            time.sleep(0.05)
        assert open_files() == 0
        with Peer(port_of(srv), pki.ca) as peer:
            assert peer.get("/sync/big") == (200, files["big"])


@needs_kernel
def test_a_stream_without_end_hears_that_its_client_left(serve, pki, folder, files) -> None:
    app, ended = make_app(folder), threading.Event()

    @app.get("/stream")
    def stream(request: SyncRequest) -> SyncStreamResponse:
        response = SyncStreamResponse()
        response.prepare(request)
        try:
            while True:
                response.write(b"x" * 100)
                time.sleep(0.01)
        finally:
            ended.set()

    with serve(app, tls=pki.server_tls(), kernel_tls=KernelTLSConfig()) as srv:
        with Peer(port_of(srv), pki.ca) as peer:
            assert peer.get("/static/big") == (200, files["big"])
            peer.ask("/stream")
            for _ in range(5):
                assert peer.sock.recv(1000)
            assert peer.in_kernel
            assert not ended.is_set()
        assert ended.wait(10)


@needs_kernel
@pytest.mark.timeout(60)  # it waits for almost 10 s
def test_a_slow_client(serve, pki, folder, files) -> None:
    timeouts = ServerTimeouts(write=3.0)
    with (
        serve(make_app(folder), tls=pki.server_tls(), kernel_tls=KernelTLSConfig(), timeouts=timeouts) as srv,
        Peer(port_of(srv), pki.ca, rcvbuf=65536) as peer,
    ):
        peer.ask("/sync/big", "Connection: close")
        data = b""
        while len(data) < 4 * MIN:  # reads all the time, but for longer than the timeout
            data += peer.sock.recv(65536)
            time.sleep(0.02)
        while part := peer.sock.recv(1 << 18):
            data += part
        assert data.endswith(files["big"])
        with Peer(port_of(srv), pki.ca, rcvbuf=65536) as stalled:
            stalled.ask("/sync/big")
            time.sleep(4.5)
            with pytest.raises((ssl.SSLError, ConnectionError)):
                while stalled.sock.recv(1 << 18):
                    pass


@needs_kernel
@pytest.mark.timeout(60)  # it waits for slow clients
@pytest.mark.parametrize("half_closed", [False, True])
def test_the_last_records_may_still_be_in_the_kernel(serve, pki, folder, files, half_closed) -> None:
    """The kernel takes data that doesn't fit into the socket any more, and would drop it with the connection."""

    def slow_end(port: int, size: int) -> bool:
        with Peer(port, pki.ca, rcvbuf=32768) as peer:
            assert peer.get("/static/edge") == (200, files["edge"])
            with server_side(peer.sock) as server:
                server.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
            peer.ask("/static/big", f"Range: bytes=0-{size - 1}", "Connection: close")
            if half_closed:  # not unwrap(), which waits for the server's close_notify
                socket.socket.shutdown(peer.sock, socket.SHUT_WR)
            time.sleep(5)  # by now the server has sent all, or as much of it as fits
            got = b""
            try:
                while part := peer.sock.recv(1 << 18):
                    got += part
            except (ssl.SSLError, ConnectionError):  # no close_notify
                return False
            return got.partition(b"\r\n\r\n")[2] == files["big"][:size]

    with serve(make_app(folder), tls=pki.server_tls(), kernel_tls=KernelTLSConfig()) as srv:
        sizes = list(range(30_000, 430_000, 5_000))  # around what the sockets hold
        with ThreadPoolExecutor(len(sizes)) as pool:
            whole = list(pool.map(slow_end, [port_of(srv)] * len(sizes), sizes))
        assert [size for size, ok in zip(sizes, whole, strict=True) if not ok] == []
        # Each connection also leaves the server: none is forgotten once its client is gone.
        deadline = time.monotonic() + 20
        while srv.server.connection_count and time.monotonic() < deadline:
            time.sleep(0.05)
        assert srv.server.connection_count == 0


@needs_kernel
def test_a_file_that_ends_too_early(serve, pki, folder, files) -> None:
    with (
        serve(make_app(folder), tls=pki.server_tls(), kernel_tls=KernelTLSConfig()) as srv,
        Peer(port_of(srv), pki.ca, rcvbuf=65536) as peer,
    ):
        peer.ask("/sync/big")
        got = peer.sock.recv(1000)
        os.truncate(folder / "big", 5 * MIN + 77)
        with pytest.raises((ssl.SSLError, ConnectionError)):  # never an orderly end
            while part := peer.sock.recv(1 << 18):
                got += part
        assert len(got) < SIZE


@needs_kernel
def test_a_websocket_afterwards(serve, pki, folder, files) -> None:
    app = make_app(folder)

    @app.websocket("/ws")
    async def ws(request: AsyncRequest) -> None:
        async with await request.websocket() as session:
            assert isinstance(session, AsyncWebSocket)
            async for message in session:
                await session.send_text(str(message.data))

    with (
        serve(app, tls=pki.server_tls(), kernel_tls=KernelTLSConfig()) as srv,
        Peer(port_of(srv), pki.ca) as peer,
    ):
        assert peer.get("/static/big") == (200, files["big"])
        peer.sock.sendall(WS_UPGRADE)
        got = b""
        while b"\r\n\r\n" not in got:
            got += peer.sock.recv(1000)
        assert got.startswith(b"HTTP/1.1 101 ")
        peer.sock.sendall(b"\x81\x85\0\0\0\0hello")  # masked with zeros
        assert peer.sock.recv(1000) == b"\x81\x05hello"
        assert peer.in_kernel


@pytest.mark.skipif(sys.platform != "linux", reason="server_side() needs /proc")
@pytest.mark.timeout(60)  # it waits for slow clients
@pytest.mark.parametrize("kernel_tls", [None, pytest.param(KernelTLSConfig(), marks=needs_kernel)])
def test_the_last_message_of_a_websocket(serve, pki, folder, files, kernel_tls) -> None:
    """The client asks for a large message, says that it closes and reads late: it still gets all of it."""
    app = make_app(folder)

    @app.websocket("/ws")
    async def ws(request: AsyncRequest) -> None:
        async with await request.websocket() as session:
            async for message in session:
                await session.send_bytes(files["big"][: int(message.data)])

    def slow(port: int, size: int) -> bool:
        with Peer(port, pki.ca, rcvbuf=32768) as peer:
            assert peer.get("/static/edge") == (200, files["edge"])
            with server_side(peer.sock) as server:
                server.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
            peer.sock.sendall(WS_UPGRADE)
            got = b""
            while b"\r\n\r\n" not in got:
                got += peer.sock.recv(1000)
            text = str(size).encode()
            peer.sock.sendall(bytes([0x81, 0x80 | len(text), 0, 0, 0, 0]) + text)
            time.sleep(1)
            peer.sock.sendall(b"\x88\x82\0\0\0\0\x03\xe8")  # close, 1000
            time.sleep(4)
            got = b""
            with contextlib.suppress(ssl.SSLError, ConnectionError):
                while part := peer.sock.recv(1 << 18):
                    got += part
            return got.endswith(files["big"][:size][-100:] + b"\x88\x02\x03\xe8")

    with serve(app, tls=pki.server_tls(), kernel_tls=kernel_tls) as srv:
        sizes = list(range(30_000, 430_000, 5_000))  # around what the sockets hold
        with ThreadPoolExecutor(len(sizes)) as pool:
            whole = list(pool.map(slow, [port_of(srv)] * len(sizes), sizes))
        assert [size for size, ok in zip(sizes, whole, strict=True) if not ok] == []


@pytest.mark.parametrize("kernel_tls", [None, pytest.param(KernelTLSConfig(), marks=needs_kernel)])
def test_an_idle_connection_when_the_server_stops(serve, pki, folder, files, kernel_tls) -> None:
    """It ends at once. With kernel TLS always in order; the server's own TLS leaves the close_notify out."""
    with (
        serve(make_app(folder), tls=pki.server_tls(), kernel_tls=kernel_tls) as srv,
        Peer(port_of(srv), pki.ca) as peer,
    ):
        assert peer.get("/static/big") == (200, files["big"])
        started = time.monotonic()
        srv.server.stop()
        assert time.monotonic() - started < 2
        with contextlib.nullcontext() if kernel_tls else contextlib.suppress(ssl.SSLEOFError):
            assert peer.sock.recv(1) == b""


# ---- Everywhere: the option, and a system without kernel TLS


@pytest.fixture
def unavailable(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(_core, "kernel_tls_available", lambda: False)
    yield


@pytest.mark.parametrize("form", ["async", "sync"])
async def test_a_system_without_it_is_told_once(unavailable, pki, folder, form, caplog, monkeypatch) -> None:
    caplog.set_level(logging.WARNING)
    listen = (ListenConfig(host="127.0.0.1", port=0, tls=pki.server_tls()),)
    for platform, hint in (("linux", "module"), ("darwin", "Linux")):
        for option, count in ((KernelTLSConfig(), 1), (None, 0)):
            caplog.clear()
            app = Application()
            app.add_static("/static", folder)
            config = ServerConfig(listen=listen, kernel_tls=option)
            monkeypatch.setattr(sys, "platform", platform)
            if form == "async":
                server = AsyncServer(app, config)
                await server.start()
                await server.stop()
            else:
                blocking = SyncServer(app, config)
                blocking.start()
                blocking.stop()
            monkeypatch.undo()
            monkeypatch.setattr(_core, "kernel_tls_available", lambda: False)
            told = [r.getMessage() for r in caplog.records if "kernel_tls" in r.getMessage()]
            assert len(told) == count
            assert all(hint in text for text in told)
            assert SyncServer(app, config)._native_config().kernel_tls_min_file == 0  # no connection tries it either


def test_files_come_whole_with_the_option_on_any_system(serve, pki, folder, files, mode) -> None:
    app = Application()
    app.add_static("/static", folder)
    with (
        serve(app, tls=pki.server_tls(), mode=mode, kernel_tls=KernelTLSConfig(min_file_size=1)) as srv,
        Peer(port_of(srv), pki.ca) as peer,
    ):
        for name in ("small", "big", "small", "edge", "big"):
            assert peer.get(f"/static/{name}") == (200, files[name])
        assert peer.get("/static/big", "Connection: close") == (200, files["big"])
        assert peer.sock.recv(1) == b""


def test_a_listener_without_tls(serve, folder, files) -> None:
    with (
        serve(make_app(folder), kernel_tls=KernelTLSConfig()) as srv,
        SyncClient(config=ClientConfig(trust_env=False)) as c,
    ):
        assert c.get(srv.url() + "/static/big").content == files["big"]


def test_the_option() -> None:
    assert ServerConfig().kernel_tls is None
    assert HardenedServerConfig().kernel_tls is None
    assert ServerConfig().to_native().kernel_tls_min_file == 0
    assert KernelTLSConfig().min_file_size == MIN
    assert ServerConfig(kernel_tls=KernelTLSConfig(min_file_size=77)).to_native().kernel_tls_min_file == 77
    for size in (0, -1, 2**63):
        with pytest.raises(ValueError, match="min_file_size"):
            KernelTLSConfig(min_file_size=size)
    for other in (True, 1.5, "1"):
        with pytest.raises(TypeError, match="min_file_size"):
            KernelTLSConfig(min_file_size=other)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="KernelTLSConfig or None, not bool"):
        ServerConfig(kernel_tls=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match=r"HTTP/1\.x only"):
        ServerConfig(kernel_tls=KernelTLSConfig(), http1=HTTP1Config(enabled=False))
