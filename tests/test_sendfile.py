"""File responses sent by the connection (natively) or streamed: content, failures, cleanup, in both handler forms."""

from __future__ import annotations

import asyncio
import contextlib
import gc
import os
import socket
import ssl
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import replace
from pathlib import Path

import pytest
from wirehawk import WirehawkError
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import (
    Application,
    AsyncMiddleware,
    AsyncRequest,
    ExecutionConfig,
    ExecutionMode,
    FileResponse,
    HTTPForbidden,
    ListenConfig,
    Response,
    ServerTimeouts,
    SyncRequest,
    SyncServer,
)
from wirehawk.web._channel import AsyncChannel, SyncChannel

SIZE = 24 * 1024 * 1024 + 12345


@pytest.fixture(scope="module")
def data() -> bytes:
    block = os.urandom(1024 * 1024 + 7)
    return (block * (SIZE // len(block) + 1))[:SIZE]


@pytest.fixture
def path(tmp_path: Path, data: bytes) -> Path:
    p = tmp_path / "file.bin"
    p.write_bytes(data)
    return p


@pytest.fixture(params=["native", "stream"])
def mode(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> str:
    """Both ways to send a file behave the same."""
    if request.param == "stream":
        monkeypatch.setattr(AsyncChannel, "can_send_file", False)
        monkeypatch.setattr(SyncChannel, "can_send_file", False)
    return str(request.param)


def make_app(path: Path) -> Application:
    app = Application()

    @app.get("/async")
    async def a(request: AsyncRequest) -> FileResponse:
        return FileResponse(path)

    @app.get("/sync")
    def s(request: SyncRequest) -> FileResponse:
        return FileResponse(path)

    app.add_static("/static", path.parent)

    @app.get("/ping")
    async def ping(request: AsyncRequest) -> Response:
        return Response(text="pong")

    return app


def open_files(path: Path) -> int:
    """How many descriptors of this process refer to `path`."""
    want = path.stat()

    def scan() -> int:
        n = 0
        for fd in os.listdir("/dev/fd"):  # Linux and macOS
            with contextlib.suppress(OSError):
                st = os.fstat(int(fd))
                n += (st.st_dev, st.st_ino) == (want.st_dev, want.st_ino)
        return n

    # One scan misses a file handed over meanwhile: its duplicate is not in
    # the listing yet and the listed descriptor is closed already.
    return max(scan(), scan())


def eventually(cond: Callable[[], bool], timeout: float = 5.0) -> bool:
    end = time.monotonic() + timeout
    while not cond():
        if time.monotonic() > end:
            return False
        gc.collect()
        time.sleep(0.02)
    return True


@pytest.mark.parametrize("handler", ["async", "sync"])
@pytest.mark.parametrize("proto", ["h1", "h1-tls", "h2", "h3"])
def test_content_ranges_and_reuse(serve, pki, path, data, mode, proto, handler) -> None:
    tls = proto != "h1"
    version = {"h2": HTTPVersion.HTTP_2, "h3": HTTPVersion.HTTP_3}.get(proto, HTTPVersion.HTTP_1_1)
    cfg = ClientConfig(
        trust_env=False, http_version=version, http3=proto == "h3", **({"tls": pki.client_tls()} if tls else {})
    )
    kw = {"tls": pki.server_tls(), "http3": proto == "h3"} if tls else {}
    with serve(make_app(path), **kw) as srv, SyncClient(config=cfg) as c:
        url = srv.url()
        for _ in range(2):
            r = c.get(f"{url}/{handler}")
            assert r.status_code == 200
            assert r.content == data
        r = c.get(f"{url}/{handler}", headers={"Range": f"bytes=12345-{SIZE - 77}"})
        assert r.status_code == 206
        assert r.content == data[12345 : SIZE - 76]
        assert c.get(f"{url}/ping").text == "pong"
        assert eventually(lambda: open_files(path) == 0)


def _connect(srv, *, rcvbuf: int = 65536) -> socket.socket:
    host, port = srv.url().removeprefix("http://").split(":")
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    s.settimeout(10)
    s.connect((host, int(port)))
    return s


def _drain(s: socket.socket) -> bytes:
    out = bytearray()
    try:
        while chunk := s.recv(1 << 20):
            out += chunk
    except ConnectionError:
        pass
    return bytes(out)


def test_pipelined_files_stay_in_order(serve, path, data, mode) -> None:
    get = "GET /{} HTTP/1.1\r\nHost: x\r\n\r\n"
    with serve(make_app(path)) as srv, _connect(srv) as s:
        s.sendall(
            (get.format("async") + get.format("ping") + get.format("sync")).encode()
            + b"GET /ping HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
        )
        got = _drain(s)
    bodies = []
    while got:
        head, _, got = got.partition(b"\r\n\r\n")
        n = int(next(line for line in head.lower().split(b"\r\n") if line.startswith(b"content-length")).split(b":")[1])
        bodies.append(got[:n])
        got = got[n:]
    assert [len(b) for b in bodies] == [SIZE, 4, SIZE, 4]
    assert bodies[0] == data
    assert bodies[2] == data


@pytest.mark.parametrize("handler", ["async", "sync"])
def test_pipelined_files_open_one_at_a_time(serve, path, data, mode, handler) -> None:
    """A client that pipelines and doesn't read must not hold a file per request."""
    with serve(make_app(path)) as srv, _connect(srv) as s:
        s.sendall(f"GET /{handler} HTTP/1.1\r\nHost: x\r\n\r\n".encode() * 16)
        assert eventually(lambda: open_files(path) > 0)
        most = open_files(path)
        for _ in range(25):
            time.sleep(0.02)
            most = max(most, open_files(path))
        assert most <= 2, most  # a transfer may use a duplicate
        head = b""
        while b"\r\n\r\n" not in head:
            head += s.recv(1000)
        got = len(head.partition(b"\r\n\r\n")[2])
        while got < SIZE + 1000:  # the next response follows once the client reads
            got += len(s.recv(1 << 20))


@pytest.mark.parametrize("handler", ["async", "sync", "static/file.bin"])
def test_disconnect_releases_everything(serve, path, mode, handler) -> None:
    with serve(make_app(path)) as srv:
        for _ in range(8):
            with _connect(srv) as s:
                s.sendall(f"GET /{handler} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
                assert s.recv(1000)
        assert eventually(lambda: open_files(path) == 0), open_files(path)
        with _connect(srv) as s:
            s.sendall(b"GET /ping HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            assert _drain(s).endswith(b"pong")


@pytest.mark.parametrize("handler", ["async", "sync", "static/file.bin"])
def test_stalled_client_hits_the_write_timeout(serve, path, mode, handler) -> None:
    with serve(make_app(path), timeouts=ServerTimeouts(write=0.5)) as srv, _connect(srv) as s:
        s.sendall(f"GET /{handler} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        assert eventually(lambda: open_files(path) > 0)
        start = time.monotonic()
        assert eventually(lambda: open_files(path) == 0)
        assert time.monotonic() - start < 3
        assert len(_drain(s)) < SIZE


def test_slow_client_is_not_timed_out(serve, path, mode) -> None:
    """Progress re-arms the timeout: a transfer may take longer than it."""
    with serve(make_app(path), timeouts=ServerTimeouts(write=0.6)) as srv, _connect(srv) as s:
        s.sendall(b"GET /async HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        got = 0
        for _ in range(12):
            time.sleep(0.15)
            for _ in range(20):
                got += len(s.recv(1 << 17))
        got += len(_drain(s))
        assert got > SIZE


@pytest.mark.parametrize("handler", ["async", "static/file.bin"])
def test_shutdown_during_a_stalled_transfer(serve, path, mode, handler) -> None:
    srv = serve(make_app(path), timeouts=ServerTimeouts(shutdown_grace=0.2))
    with srv as running, _connect(running) as s:
        s.sendall(f"GET /{handler} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        assert s.recv(1000)
        start = time.monotonic()
        running.__exit__(None, None, None)
        assert time.monotonic() - start < 4
    assert eventually(lambda: open_files(path) == 0)


def test_truncated_file_closes_short(serve, path, mode) -> None:
    with serve(make_app(path)) as srv, _connect(srv) as s:
        s.sendall(b"GET /async HTTP/1.1\r\nHost: x\r\n\r\n")
        assert s.recv(1000)
        time.sleep(0.3)  # the socket buffers are full
        os.truncate(path, 1000)
        assert len(_drain(s)) < SIZE
        assert eventually(lambda: open_files(path) == 0)


def _get(s: socket.socket, path: str) -> tuple[bytes, bytes]:
    s.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
    head, _, body = _drain(s).partition(b"\r\n\r\n")
    return head, body


@pytest.mark.parametrize("handler", ["async", "sync"])
def test_the_connection_sends_plaintext_files(serve, path, data, monkeypatch, handler) -> None:
    calls: list[str] = []
    for cls in (AsyncChannel, SyncChannel):
        real = cls.respond_file

        def track(self, *args, _real=real, _name=cls.__name__):
            calls.append(_name)
            return _real(self, *args)

        monkeypatch.setattr(cls, "respond_file", track)
    with serve(make_app(path)) as srv, _connect(srv) as s:
        assert _get(s, f"/{handler}")[1] == data
    assert calls == ["AsyncChannel" if handler == "async" else "SyncChannel"]


@pytest.mark.parametrize("handler", ["async", "sync"])
def test_hooks_that_change_the_framing(serve, path, data, mode, handler) -> None:
    """The response then follows the rules of a stream; the connection never sends the file itself."""
    app = make_app(path)
    change = "length"

    @app.on_response_prepare.append
    def hook(request, response) -> None:
        nonlocal change
        if change == "length":
            del response.headers["Content-Length"]
        elif change == "status":
            response.status = 304
        elif change == "fail":
            change = ""  # the error page itself passes
            raise HTTPForbidden

    with serve(app) as srv:
        with _connect(srv) as s:
            head, body = _get(s, f"/{handler}")
        assert b"transfer-encoding: chunked" in head.lower()
        assert len(body) > len(data)
        change = "status"
        with _connect(srv) as s:
            head, body = _get(s, f"/{handler}")
        assert head.startswith(b"HTTP/1.1 304")
        assert body == b""
        change = "fail"
        with _connect(srv) as s:
            head, body = _get(s, f"/{handler}")
        assert head.startswith((b"HTTP/1.1 403", b"HTTP/1.1 500"))
        assert len(body) < 1000
        assert eventually(lambda: open_files(path) == 0)


@pytest.mark.parametrize("target", ["cancel", "static/file.bin"])
def test_cancelled_transfer_drops_the_connection(serve, path, mode, target) -> None:
    tasks: list[asyncio.Task[None]] = []

    class Track(AsyncMiddleware):
        async def __call__(self, request, handler):
            task = asyncio.current_task()
            assert task is not None
            tasks.append(task)
            return await handler(request)

    app = Application(middlewares=[Track()])
    app.add_static("/static", path.parent)

    @app.get("/cancel")
    async def cancel(request: AsyncRequest) -> FileResponse:
        return FileResponse(path)

    with serve(app) as srv, _connect(srv) as s:
        s.sendall(f"GET /{target} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        assert s.recv(1000)
        assert srv._loop is not None
        srv._loop.call_soon_threadsafe(tasks[0].cancel)
        assert eventually(lambda: open_files(path) == 0)
        assert len(_drain(s)) < SIZE


def test_more_transfers_than_file_threads(serve, path, data, mode) -> None:
    """Stalled clients occupy no worker: others are served meanwhile."""
    app = make_app(path)
    app.config = replace(app.config, execution=ExecutionConfig(file_threads=1))
    server = SyncServer(app, replace(app.config, listen=(ListenConfig(host="127.0.0.1", port=0),)))
    server.start()
    stalled: list[socket.socket] = []
    try:
        for _ in range(6):
            s = socket.create_connection(("127.0.0.1", server.addresses[0].port), 10)
            s.sendall(b"GET /async HTTP/1.1\r\nHost: x\r\n\r\n")
            assert s.recv(1000)
            stalled.append(s)
        with socket.create_connection(("127.0.0.1", server.addresses[0].port), 10) as s:
            assert _get(s, "/async")[1] == data
    finally:
        for s in stalled:
            s.close()
        server.stop()


def test_threaded_mode_sends_files(serve, path, data, mode) -> None:
    app = Application()

    @app.get("/sync")
    def s(request: SyncRequest) -> FileResponse:
        return FileResponse(path)

    with serve(app, mode=ExecutionMode.THREADED) as srv:
        with _connect(srv) as c:
            assert _get(c, "/sync")[1] == data
        with _connect(srv) as c:
            c.sendall(b"GET /sync HTTP/1.1\r\nHost: x\r\n\r\n")
            assert c.recv(1000)
        assert eventually(lambda: open_files(path) == 0)


def _upload(s: socket.socket, path: str) -> None:
    """Most of a request body the handler never reads, more than a lingering close drains."""
    s.sendall(f"POST {path} HTTP/1.1\r\nHost: x\r\nContent-Length: 30000000\r\n\r\n".encode())
    with contextlib.suppress(ConnectionError):
        s.sendall(b"y" * 3_000_000)


def _app_ignoring_uploads(path: Path) -> Application:
    app = Application()

    @app.post("/async")
    async def a(request: AsyncRequest) -> FileResponse:
        return FileResponse(path)

    @app.post("/sync")
    def s(request: SyncRequest) -> FileResponse:
        return FileResponse(path)

    return app


@pytest.mark.parametrize("slow", [False, True], ids=["fast", "slow"])
@pytest.mark.parametrize("handler", ["async", "sync"])
def test_unread_upload_does_not_cut_the_response(serve, path, data, mode, handler, slow) -> None:
    """The closing connection keeps draining input until the client has the file."""
    size = SIZE // 3 if slow else SIZE  # more than the socket buffers hold
    os.truncate(path, size)
    with serve(_app_ignoring_uploads(path)) as srv, _connect(srv) as s:
        uploading = threading.Thread(target=_upload, args=(s, f"/{handler}"))
        uploading.start()
        out = bytearray()
        paused = 0
        with contextlib.suppress(ConnectionError):
            while chunk := s.recv(65536):
                out += chunk
                if slow and len(out) - paused >= 65536:  # by volume: the size of a read depends on the platform
                    paused = len(out)
                    time.sleep(0.004)
        uploading.join()
        body = out.partition(b"\r\n\r\n")[2]
        assert len(body) == size
        assert body.endswith(data[size - 1000 : size])


@pytest.mark.parametrize("size", [1_500_000, SIZE], ids=["fits-the-socket", "large"])
def test_unread_upload_and_a_stalled_client_end_with_the_write_timeout(serve, path, mode, size) -> None:
    os.truncate(path, size)
    with serve(_app_ignoring_uploads(path), timeouts=ServerTimeouts(write=1)) as srv, _connect(srv) as s:
        with contextlib.suppress(OSError):
            s.settimeout(3)
            _upload(s, "/async")
        assert eventually(lambda: srv.server.connection_count == 0, 8)


def test_a_transfer_uses_three_descriptors(serve, path) -> None:
    """The socket, its duplicate and the file; Python's own file is closed at once."""
    with serve(make_app(path)) as srv:
        for handler in ("async", "sync"):
            with _connect(srv) as s:
                s.sendall(f"GET /{handler} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
                assert s.recv(1000)
                assert eventually(lambda: open_files(path) == 1)
            assert eventually(lambda: open_files(path) == 0)


def test_missing_permission_is_an_error_page(serve, path, mode) -> None:
    path.chmod(0)
    if os.access(path, os.R_OK):
        pytest.skip("running as root")
    with serve(make_app(path)) as srv, _connect(srv) as s:
        assert _get(s, "/async")[0].startswith(b"HTTP/1.1 500")


class Peer:
    """A server with TLS and a client of one HTTP version."""

    def __init__(self, serve, pki, proto: str) -> None:
        self._serve, self._pki, self.proto = serve, pki, proto

    def serve(self, app: Application, **kw):
        return self._serve(app, tls=self._pki.server_tls(), http3=self.proto == "h3", **kw)

    def client(self) -> SyncClient:
        version = {"h2": HTTPVersion.HTTP_2, "h3": HTTPVersion.HTTP_3}.get(self.proto, HTTPVersion.HTTP_1_1)
        return SyncClient(
            config=ClientConfig(
                trust_env=False, http_version=version, http3=self.proto == "h3", tls=self._pki.client_tls()
            )
        )


@pytest.fixture(params=["h1-tls", "h2", "h3"])
def peer(request: pytest.FixtureRequest, serve, pki) -> Peer:
    return Peer(serve, pki, request.param)


def _rest(response) -> int:
    """How much of the body still arrives before the transfer fails."""
    n = 0
    with pytest.raises(WirehawkError):
        for chunk in response.iter_bytes():
            n += len(chunk)
    return n


@pytest.mark.parametrize("handler", ["async", "sync"])
def test_the_connection_sends_files_of_every_protocol(peer, path, data, monkeypatch, handler) -> None:
    calls: list[str] = []
    for cls in (AsyncChannel, SyncChannel):
        real = cls.respond_file

        def track(self, *args, _real=real, _name=cls.__name__):
            calls.append(_name)
            return _real(self, *args)

        monkeypatch.setattr(cls, "respond_file", track)
    # An odd size, larger files than a chunk, and one of exactly a chunk.
    for chunk_size in (99_999, SIZE):
        calls.clear()
        with peer.serve(make_app(path), file_chunk_size=chunk_size) as srv, peer.client() as c:
            assert c.get(f"{srv.url()}/{handler}").content == data
            r = c.head(f"{srv.url()}/{handler}")
            assert (r.status_code, r.headers["Content-Length"], r.content) == (200, str(SIZE), b"")
        assert set(calls) == {"AsyncChannel" if handler == "async" else "SyncChannel"}
    assert eventually(lambda: open_files(path) == 0)


@pytest.mark.parametrize("handler", ["async", "sync"])
def test_tls_disconnect_releases_everything(peer, path, mode, handler) -> None:
    with peer.serve(make_app(path)) as srv, peer.client() as c:
        for _ in range(4):
            with c.stream("GET", f"{srv.url()}/{handler}") as r:
                assert next(iter(r.iter_bytes()))
                assert open_files(path) > 0
        assert eventually(lambda: open_files(path) == 0), open_files(path)
        assert c.get(f"{srv.url()}/ping").text == "pong"


@pytest.mark.parametrize("handler", ["async", "sync"])
def test_tls_stalled_client_hits_the_write_timeout(peer, path, mode, handler) -> None:
    with (
        peer.serve(make_app(path), timeouts=ServerTimeouts(write=0.5)) as srv,
        peer.client() as c,
        c.stream("GET", f"{srv.url()}/{handler}") as r,
    ):
        assert eventually(lambda: open_files(path) > 0)
        assert eventually(lambda: open_files(path) == 0)
        assert _rest(r) < SIZE


@pytest.mark.parametrize("handler", ["async", "sync"])
def test_tls_truncated_file_fails_the_transfer(peer, path, mode, handler) -> None:
    with peer.serve(make_app(path)) as srv, peer.client() as c:
        with c.stream("GET", f"{srv.url()}/{handler}") as r:
            assert eventually(lambda: open_files(path) > 0)
            time.sleep(0.2)  # the buffers are full
            os.truncate(path, 1000)
            assert _rest(r) < SIZE
        assert eventually(lambda: open_files(path) == 0)
        assert c.get(f"{srv.url()}/ping").text == "pong"


@pytest.mark.parametrize(
    ("handler", "execution"),
    [("async", ExecutionMode.AUTO), ("sync", ExecutionMode.AUTO), ("sync", ExecutionMode.THREADED)],
)
def test_tls_shutdown_during_a_stalled_transfer(peer, path, mode, handler, execution) -> None:
    app = Application()
    if handler == "async":

        @app.get("/file")
        async def a(request: AsyncRequest) -> FileResponse:
            return FileResponse(path)
    else:

        @app.get("/file")
        def s(request: SyncRequest) -> FileResponse:
            return FileResponse(path)

    srv = peer.serve(app, mode=execution, timeouts=ServerTimeouts(shutdown_grace=0.2))
    with srv as running, peer.client() as c, c.stream("GET", f"{running.url()}/file") as r:
        assert eventually(lambda: open_files(path) > 0)
        start = time.monotonic()
        running.__exit__(None, None, None)
        assert time.monotonic() - start < 4
        assert _rest(r) < SIZE
    assert eventually(lambda: open_files(path) == 0)


@pytest.mark.parametrize("handler", ["async", "sync"])
def test_tls_pipelining_and_http_1_0(serve, pki, path, data, mode, handler) -> None:
    context = ssl.create_default_context(cafile=pki.ca)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    with serve(make_app(path), tls=pki.server_tls()) as srv:
        port = int(srv.url().rsplit(":", 1)[1])

        def exchange(requests: str) -> bytes:
            with (
                socket.create_connection(("127.0.0.1", port), 10) as raw,
                context.wrap_socket(raw, server_hostname="localhost") as s,
            ):
                s.sendall(requests.encode())
                return _drain(s)

        get = "GET /{} HTTP/1.1\r\nHost: x\r\n{}\r\n"
        got = exchange(
            get.format(handler, f"Range: bytes=5-{SIZE - 9}\r\n")
            + get.format("ping", "")
            + get.format(handler, "Connection: close\r\n")
        )
        for body in (data[5 : SIZE - 8], b"pong", data):
            head, _, got = got.partition(b"\r\n\r\n")
            assert f"content-length: {len(body)}" in head.decode().lower()
            assert got[: len(body)] == body
            got = got[len(body) :]
        assert got == b""
        head, _, body = exchange(f"GET /{handler} HTTP/1.0\r\nHost: x\r\n\r\n").partition(b"\r\n\r\n")
        assert b" 200 " in head
        assert body == data


def test_tls_cancelled_transfer_fails(peer, path, mode) -> None:
    app = make_app(path)
    tasks: list[asyncio.Task[None]] = []

    @app.get("/cancel")
    async def cancel(request: AsyncRequest) -> FileResponse:
        task = asyncio.current_task()
        assert task is not None
        tasks.append(task)
        return FileResponse(path)

    with peer.serve(app) as srv, peer.client() as c, c.stream("GET", f"{srv.url()}/cancel") as r:
        assert eventually(lambda: open_files(path) > 0)
        assert srv._loop is not None
        srv._loop.call_soon_threadsafe(tasks[0].cancel)
        assert eventually(lambda: open_files(path) == 0)
        assert _rest(r) < SIZE


def test_tls_stalled_clients_occupy_no_worker(peer, path, data, mode) -> None:
    with (
        peer.serve(make_app(path), file_threads=1) as srv,
        contextlib.ExitStack() as stalled,
        peer.client() as c,
    ):
        for _ in range(6):
            client = stalled.enter_context(peer.client())
            response = stalled.enter_context(client.stream("GET", f"{srv.url()}/async"))
            assert response.status_code == 200
        assert c.get(f"{srv.url()}/async").content == data


def test_tls_threaded_mode_sends_files(peer, path, data, mode) -> None:
    app = Application()

    @app.get("/sync")
    def s(request: SyncRequest) -> FileResponse:
        return FileResponse(path)

    with peer.serve(app, mode=ExecutionMode.THREADED) as srv, peer.client() as c:
        assert c.get(f"{srv.url()}/sync").content == data
        with c.stream("GET", f"{srv.url()}/sync") as r:
            assert next(iter(r.iter_bytes()))
        assert eventually(lambda: open_files(path) == 0)


@pytest.mark.parametrize("threads", [0, -1, 1025])
def test_invalid_file_threads(threads) -> None:
    with pytest.raises(ValueError, match="file_threads"):
        ExecutionConfig(file_threads=threads)


@pytest.fixture(autouse=True)
def _collect() -> Iterator[None]:
    yield
    gc.collect()
