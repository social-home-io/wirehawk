"""An HTTP/2 connection whose server takes nothing any more gets no new requests."""

from __future__ import annotations

import asyncio
import contextlib
import socket
import ssl
import sys
import threading
import time
from collections.abc import Awaitable, Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived, RequestReceived, StreamEnded
from h2.settings import SettingCodes, Settings
from wirehawk import ReadTimeout, TimeoutException, TotalTimeout, WriteTimeout
from wirehawk.client import AsyncClient, AsyncResponse, ClientConfig, HTTPVersion, Limits, SyncClient, Timeout

MIB = 1024 * 1024
CONFIG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_2)
#: All requests share the connection, also those of the start.
ONE = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_2, limits=Limits(max_connections=1))
#: They share it as long as it takes requests.
SHARED = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_2, limits=Limits(pool_shards=1))
TIMEOUT = Timeout(read=0.5, write=0.5, total=10)


class Server:
    """Stops reading a connection at the first request for /dead, or for /early, which it answers in part before.

    Streams /ticks until ``release``.
    """

    tls: ssl.SSLContext | None = None
    streams = 100  # at a time on a connection
    pace = 4 * MIB  # bytes a second that it takes of /moving
    silent = False  # sends nothing either once it has stopped reading

    def __init__(self, listener: socket.socket) -> None:
        self.listener = listener
        self.url = f"http://127.0.0.1:{listener.getsockname()[1]}"
        self.dead = threading.Event()  # /dead is there
        self.pauses = threading.Event()  # /pause is there: nothing more is read for a while
        self.hangs = threading.Event()  # /hang is there: it gets no answer
        self.connections = 0
        self.closed = threading.Semaphore(0)  # connections the client has closed
        self.release = threading.Event()
        self.over = threading.Event()

    def run(self) -> None:
        with contextlib.suppress(OSError):
            while True:
                conn, _ = self.listener.accept()
                if self.over.is_set():
                    conn.close()
                    return
                self.connections += 1
                threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn: socket.socket) -> None:
        h2 = H2Connection(H2Configuration(client_side=False))
        h2.local_settings = Settings(client=False, initial_values={SettingCodes.MAX_CONCURRENT_STREAMS: self.streams})
        h2.initiate_connection()
        h2.increment_flow_control_window(1 << 30)
        paths: dict[int, bytes] = {}
        free = 0.0  # when the server is done with what it has of /moving
        with contextlib.suppress(OSError):
            if self.tls:
                conn = self.tls.wrap_socket(conn, server_side=True)
            conn.sendall(h2.data_to_send())
            while data := conn.recv(16384):
                for event in h2.receive_data(data):
                    if isinstance(event, RequestReceived):
                        paths[event.stream_id] = dict(event.headers)[b":path"]
                        if paths[event.stream_id] in (b"/dead", b"/early", b"/moving", b"/pause"):
                            h2.increment_flow_control_window(64 * MIB, event.stream_id)
                        if paths[event.stream_id] == b"/early":
                            h2.send_headers(event.stream_id, [(b":status", b"200")])
                            h2.send_data(event.stream_id, b"first")
                    elif isinstance(event, DataReceived) and paths[event.stream_id] == b"/moving":
                        # Slow, but not for the timeout. Sleeps that take longer than asked for are made up for.
                        free = max(free, time.monotonic() - 0.1) + len(event.data) / self.pace
                        time.sleep(max(0, free - time.monotonic()))
                    elif isinstance(event, StreamEnded) and paths[event.stream_id] in (b"/hang", b"/dead"):
                        self.hangs.set()
                    elif isinstance(event, StreamEnded):
                        h2.send_headers(event.stream_id, [(b":status", b"200")])
                        ticks = paths[event.stream_id] == b"/ticks"
                        h2.send_data(event.stream_id, b"ok", end_stream=not ticks)
                conn.sendall(h2.data_to_send())
                if b"/pause" in paths.values() and not self.pauses.is_set():
                    self.pauses.set()
                    time.sleep(1.2)
                if b"/dead" in paths.values() or b"/early" in paths.values():
                    self.dead.set()
                    self.stall(conn, h2, [i for i, path in paths.items() if path == b"/ticks"])
                    return
        conn.close()

    def stall(self, conn: socket.socket, h2: H2Connection, ticks: list[int]) -> None:
        """Reads nothing, but goes on with what it sends."""
        if self.silent:
            self.over.wait()
            conn.close()
            return
        # A closed client answers what is sent to it with a reset. The ping is no part of the test.
        with contextlib.suppress(OSError):
            while ticks and not self.release.wait(0.05):
                for stream in ticks:
                    h2.send_data(stream, b".")
                conn.sendall(h2.data_to_send())
            for stream in ticks:
                h2.send_data(stream, b"last", end_stream=True)
            conn.sendall(h2.data_to_send())
            while not self.over.wait(0.05):
                h2.ping(b"12345678")
                conn.sendall(h2.data_to_send())
        if not self.over.is_set():
            self.closed.release()
        conn.close()


@pytest.fixture
def server() -> Iterator[Server]:
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        listener.bind(("127.0.0.1", 0))
        listener.listen(5)
        server = Server(listener)
        accepting = threading.Thread(target=server.run, daemon=True)
        accepting.start()
        try:
            yield server
        finally:
            server.release.set()
            server.over.set()
            # The thread ends before the listener closes: musl's accept() may call the system twice, and the
            # second call would take a connection of the next test, whose listener has the same descriptor.
            with contextlib.suppress(OSError):
                socket.create_connection(listener.getsockname(), timeout=5).close()
            accepting.join(5)


#: macOS enlarges the buffer of the server at its first read, but not every time. Then the body doesn't fit.
FITTED = TimeoutException if sys.platform == "darwin" else ReadTimeout


def sizes(fits: int) -> pytest.MarkDecorator:
    """A body that fills the socket, and one that fits into it: more than the server takes, but no write waits."""
    return pytest.mark.parametrize(("size", "error"), [(10 * MIB, WriteTimeout), (fits, FITTED)], ids=["write", "read"])


#: macOS doubles the buffer of the server at its first read, though not with TLS. Of a plain connection it takes
#: 590 KB then, and the client's side holds 155 KB more; with TLS it is 344 KB and as much more.
SIZES = sizes(640 * 1024 if sys.platform == "darwin" else MIB)
TLS_SIZES = sizes(432 * 1024 if sys.platform == "darwin" else MIB)


@SIZES
def test_a_new_connection_after_a_stalled_upload_sync(server: Server, size: int, error: type[Exception]) -> None:
    with SyncClient(config=CONFIG, timeout=TIMEOUT) as c:
        with pytest.raises(error):
            c.post(server.url + "/dead", content=bytes(size))
        assert c.get(server.url + "/").content == b"ok"
        assert server.connections == 2
        assert server.closed.acquire(timeout=5)  # nothing kept it


@SIZES
async def test_a_new_connection_after_a_stalled_upload_async(server: Server, size: int, error: type[Exception]) -> None:
    async with AsyncClient(config=CONFIG, timeout=TIMEOUT) as c:
        with pytest.raises(error):
            await c.post(server.url + "/dead", content=bytes(size))
        assert (await c.get(server.url + "/")).content == b"ok"
        assert server.connections == 2
        assert await asyncio.to_thread(server.closed.acquire, timeout=5)


@pytest.fixture
def tls_config(server: Server, pki: Any) -> ClientConfig:
    server.tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    server.tls.load_cert_chain(pki.server_cert, pki.server_key)
    server.tls.set_alpn_protocols(["h2"])
    server.url = server.url.replace("http://127.0.0.1", "https://localhost")
    return ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_2, tls=pki.client_tls())


@TLS_SIZES
def test_a_new_connection_after_a_stalled_upload_with_tls_sync(
    server: Server, tls_config: ClientConfig, size: int, error: type[Exception]
) -> None:
    with SyncClient(config=tls_config, timeout=TIMEOUT) as c:
        with pytest.raises(error):
            c.post(server.url + "/dead", content=bytes(size))
        assert c.get(server.url + "/").content == b"ok"
        assert server.connections == 2


@TLS_SIZES
async def test_a_new_connection_after_a_stalled_upload_with_tls_async(
    server: Server, tls_config: ClientConfig, size: int, error: type[Exception]
) -> None:
    async with AsyncClient(config=tls_config, timeout=TIMEOUT) as c:
        with pytest.raises(error):
            await c.post(server.url + "/dead", content=bytes(size))
        assert (await c.get(server.url + "/")).content == b"ok"
        assert server.connections == 2


@SIZES
def test_a_request_that_waits_for_the_stalled_connection_sync(
    server: Server, size: int, error: type[Exception]
) -> None:
    """It gets the place of the upload, but not there."""
    server.streams = 1
    with SyncClient(config=ONE, timeout=TIMEOUT) as c, ThreadPoolExecutor(1) as threads:
        assert c.get(server.url + "/").content == b"ok"  # the client knows the limit now
        upload = threads.submit(c.post, server.url + "/dead", content=bytes(size))
        assert server.dead.wait(5)
        assert c.get(server.url + "/").content == b"ok"
        with pytest.raises(error):
            upload.result()
        assert server.connections == 2


@SIZES
async def test_a_request_that_waits_for_the_stalled_connection_async(
    server: Server, size: int, error: type[Exception]
) -> None:
    server.streams = 1
    async with AsyncClient(config=ONE, timeout=TIMEOUT) as c:
        assert (await c.get(server.url + "/")).content == b"ok"
        upload = asyncio.create_task(c.post(server.url + "/dead", content=bytes(size)))
        assert await asyncio.to_thread(server.dead.wait, 5)
        assert (await c.get(server.url + "/")).content == b"ok"
        with pytest.raises(error):
            await upload
        assert server.connections == 2


def test_a_response_goes_on_after_a_stalled_upload_sync(server: Server) -> None:
    with SyncClient(config=CONFIG, timeout=TIMEOUT) as c, c.stream("GET", server.url + "/ticks") as ticks:
        chunks = ticks.iter_bytes()
        assert next(chunks).startswith(b"ok")
        with pytest.raises(WriteTimeout):
            c.post(server.url + "/dead", content=bytes(10 * MIB))
        assert c.get(server.url + "/").content == b"ok"
        assert not server.closed.acquire(timeout=0.3)
        server.release.set()
        assert b"".join(chunks).endswith(b"last")
        assert server.closed.acquire(timeout=5)
    assert server.connections == 2


async def test_a_response_goes_on_after_a_stalled_upload_async(server: Server) -> None:
    async with AsyncClient(config=CONFIG, timeout=TIMEOUT) as c, c.stream("GET", server.url + "/ticks") as ticks:
        chunks = ticks.iter_bytes()
        assert (await anext(chunks)).startswith(b"ok")
        with pytest.raises(WriteTimeout):
            await c.post(server.url + "/dead", content=bytes(10 * MIB))
        assert (await c.get(server.url + "/")).content == b"ok"
        assert not await asyncio.to_thread(server.closed.acquire, timeout=0.3)
        server.release.set()
        assert b"".join([chunk async for chunk in chunks]).endswith(b"last")
        assert await asyncio.to_thread(server.closed.acquire, timeout=5)
    assert server.connections == 2


#: An event stream: the server may be silent for as long as it likes.
ENDLESS = Timeout(read=None, write=0.5)


def test_a_response_that_the_caller_closes_after_a_stalled_upload_sync(server: Server) -> None:
    """Nothing else is left on the connection then: it closes, and its place is free."""
    with SyncClient(config=ONE, timeout=TIMEOUT) as c:
        with c.stream("GET", server.url + "/ticks", timeout=ENDLESS) as ticks:
            chunks = ticks.iter_bytes()
            assert next(chunks).startswith(b"ok")
            with pytest.raises(WriteTimeout):
                c.post(server.url + "/dead", content=bytes(10 * MIB))
        assert server.closed.acquire(timeout=5)
        assert c.get(server.url + "/").content == b"ok"


async def test_a_response_that_the_caller_closes_after_a_stalled_upload_async(server: Server) -> None:
    async with AsyncClient(config=ONE, timeout=TIMEOUT) as c:
        async with c.stream("GET", server.url + "/ticks", timeout=ENDLESS) as ticks:
            chunks = ticks.iter_bytes()
            assert (await anext(chunks)).startswith(b"ok")
            with pytest.raises(WriteTimeout):
                await c.post(server.url + "/dead", content=bytes(10 * MIB))
        assert await asyncio.to_thread(server.closed.acquire, timeout=5)
        assert (await c.get(server.url + "/")).content == b"ok"


@SIZES
def test_a_silent_server_sync(server: Server, size: int, error: type[Exception]) -> None:
    """The connection closes although nothing arrives on it any more."""
    server.silent = True
    with SyncClient(config=ONE, timeout=TIMEOUT) as c:
        with pytest.raises(error):
            c.post(server.url + "/dead", content=bytes(size))
        assert c.get(server.url + "/").content == b"ok"
        assert server.connections == 2


@SIZES
async def test_a_silent_server_async(server: Server, size: int, error: type[Exception]) -> None:
    server.silent = True
    async with AsyncClient(config=ONE, timeout=TIMEOUT) as c:
        with pytest.raises(error):
            await c.post(server.url + "/dead", content=bytes(size))
        assert (await c.get(server.url + "/")).content == b"ok"
        assert server.connections == 2


#: When the caller closes its other response: before the client notices the stall, or after.
BEFORE = pytest.mark.parametrize("before", [True, False], ids=["before", "after"])


@BEFORE
def test_a_response_of_a_silent_server_that_the_caller_closes_sync(server: Server, before: bool) -> None:
    server.silent = True
    with SyncClient(config=ONE, timeout=TIMEOUT) as c, ThreadPoolExecutor(1) as threads:
        with c.stream("GET", server.url + "/ticks", timeout=ENDLESS) as ticks:
            assert next(ticks.iter_bytes()).startswith(b"ok")
            upload = threads.submit(c.post, server.url + "/dead", content=bytes(10 * MIB))
            assert server.dead.wait(5)
            if before:
                time.sleep(0.15)  # the socket is full then: not even the reset of the stream goes out
            else:
                assert isinstance(upload.exception(), WriteTimeout)
        assert isinstance(upload.exception(), WriteTimeout)
        assert c.get(server.url + "/").content == b"ok"
        assert server.connections == 2


@BEFORE
async def test_a_response_of_a_silent_server_that_the_caller_closes_async(server: Server, before: bool) -> None:
    server.silent = True
    async with AsyncClient(config=ONE, timeout=TIMEOUT) as c:
        async with c.stream("GET", server.url + "/ticks", timeout=ENDLESS) as ticks:
            assert (await anext(ticks.iter_bytes())).startswith(b"ok")
            upload = asyncio.create_task(c.post(server.url + "/dead", content=bytes(10 * MIB)))
            assert await asyncio.to_thread(server.dead.wait, 5)
            if before:
                await asyncio.sleep(0.15)
            else:
                await asyncio.wait([upload])
        with pytest.raises(WriteTimeout):
            await upload
        assert (await c.get(server.url + "/")).content == b"ok"
        assert server.connections == 2


def test_the_last_request_to_a_silent_server_ends_early_sync(server: Server) -> None:
    server.silent = True
    with SyncClient(config=ONE, timeout=TIMEOUT) as c, ThreadPoolExecutor(1) as threads:
        waiting = threads.submit(c.get, server.url + "/hang", timeout=Timeout(read=None, write=None, total=2))
        assert server.hangs.wait(5)
        with pytest.raises(WriteTimeout):
            c.post(server.url + "/dead", content=bytes(10 * MIB))
        assert isinstance(waiting.exception(), TotalTimeout)
        assert c.get(server.url + "/").content == b"ok"
        assert server.connections == 2


@pytest.mark.parametrize("cancel", [True, False], ids=["cancel", "total"])
async def test_the_last_request_to_a_silent_server_ends_early_async(server: Server, cancel: bool) -> None:
    server.silent = True
    timeout = Timeout(read=None, write=None, total=30 if cancel else 2)
    async with AsyncClient(config=ONE, timeout=TIMEOUT) as c:
        waiting = asyncio.create_task(c.get(server.url + "/hang", timeout=timeout))
        assert await asyncio.to_thread(server.hangs.wait, 5)
        with pytest.raises(WriteTimeout):
            await c.post(server.url + "/dead", content=bytes(10 * MIB))
        if cancel:
            assert not waiting.done()
            waiting.cancel()
        with pytest.raises(asyncio.CancelledError if cancel else TotalTimeout):
            await waiting
        assert (await c.get(server.url + "/")).content == b"ok"
        assert server.connections == 2


def test_a_stuck_stream_keeps_the_connection_sync(server: Server) -> None:
    """Its own window is closed: the server still takes everything else."""
    with SyncClient(config=ONE, timeout=TIMEOUT) as c, ThreadPoolExecutor(1) as threads:
        moving = threads.submit(c.post, server.url + "/moving", content=bytes(8 * MIB))
        with pytest.raises(WriteTimeout):
            c.post(server.url + "/stuck", content=bytes(MIB))
        assert not moving.done()
        assert c.get(server.url + "/", timeout=5).content == b"ok"
        assert moving.result().content == b"ok"
        with pytest.raises(WriteTimeout):  # and with nothing else going on
            c.post(server.url + "/stuck", content=bytes(MIB))
        assert c.get(server.url + "/").content == b"ok"
        assert server.connections == 1


async def test_a_stuck_stream_keeps_the_connection_async(server: Server) -> None:
    async with AsyncClient(config=ONE, timeout=TIMEOUT) as c:
        moving = asyncio.create_task(c.post(server.url + "/moving", content=bytes(8 * MIB)))
        with pytest.raises(WriteTimeout):
            await c.post(server.url + "/stuck", content=bytes(MIB))
        assert not moving.done()
        assert (await c.get(server.url + "/", timeout=5)).content == b"ok"
        assert (await moving).content == b"ok"
        with pytest.raises(WriteTimeout):
            await c.post(server.url + "/stuck", content=bytes(MIB))
        assert (await c.get(server.url + "/")).content == b"ok"
        assert server.connections == 1


def refused(request: Callable[[], Any], error: type[Exception], attempts: int) -> int:
    """How many attempts fail with ``error`` before one succeeds."""
    for failed in range(attempts):
        with contextlib.suppress(error):
            assert request().content == b"ok"
            return failed
    return attempts


async def refused_async(request: Callable[[], Awaitable[Any]], error: type[Exception], attempts: int) -> int:
    for failed in range(attempts):
        with contextlib.suppress(error):
            assert (await request()).content == b"ok"
            return failed
    return attempts


@SIZES
def test_the_caller_gives_up_first_sync(server: Server, size: int, error: type[Exception]) -> None:
    """``total`` ends the upload before ``write`` or ``read`` shows the stall. That is noticed all the same."""
    with SyncClient(config=CONFIG, timeout=TIMEOUT) as c:
        with pytest.raises(TotalTimeout):
            c.post(server.url + "/dead", content=bytes(size), timeout=Timeout(read=0.5, write=0.5, total=0.2))
        # The head of the next request can still fit into the socket. It may have arrived, so it isn't sent again.
        assert refused(lambda: c.get(server.url + "/"), ReadTimeout, 5) <= (0 if error is WriteTimeout else 1)
        assert c.get(server.url + "/").content == b"ok"
        assert server.connections == 2
        assert server.closed.acquire(timeout=5)


@SIZES
@pytest.mark.parametrize("cancel", [True, False], ids=["cancel", "total"])
async def test_the_caller_gives_up_first_async(server: Server, size: int, error: type[Exception], cancel: bool) -> None:
    async with AsyncClient(config=CONFIG, timeout=TIMEOUT) as c:
        timeout = Timeout(read=0.5, write=0.5, total=10 if cancel else 0.2)
        with pytest.raises(TimeoutError if cancel else TotalTimeout):
            async with asyncio.timeout(0.2 if cancel else None):
                await c.post(server.url + "/dead", content=bytes(size), timeout=timeout)
        failed = await refused_async(lambda: c.get(server.url + "/"), ReadTimeout, 5)
        assert failed <= (0 if error is WriteTimeout else 1)
        assert (await c.get(server.url + "/")).content == b"ok"
        assert server.connections == 2
        assert await asyncio.to_thread(server.closed.acquire, timeout=5)


def test_a_request_given_up_on_a_connection_that_moves_sync(server: Server) -> None:
    """The server takes what is there of it a little later. That is no stall."""
    with SyncClient(config=ONE, timeout=TIMEOUT) as c:
        for _ in range(2):
            with pytest.raises(TotalTimeout):
                c.post(server.url + "/moving", content=bytes(10 * MIB), timeout=Timeout(read=0.5, write=0.5, total=0.2))
        time.sleep(1.5)
        assert c.get(server.url + "/", timeout=Timeout(read=5)).content == b"ok"
        assert server.connections == 1


async def test_a_request_given_up_on_a_connection_that_moves_async(server: Server) -> None:
    async with AsyncClient(config=ONE, timeout=TIMEOUT) as c:
        for _ in range(2):
            with pytest.raises(TimeoutError):
                async with asyncio.timeout(0.2):
                    await c.post(server.url + "/moving", content=bytes(10 * MIB))
        await asyncio.sleep(1.5)
        assert (await c.get(server.url + "/", timeout=Timeout(read=5))).content == b"ok"
        assert server.connections == 1


#: Of a request that is given up while the server pauses for longer than ``TIMEOUT`` allows.
PATIENT = Timeout(read=30, write=30, total=0.3)


def test_the_timeout_of_a_request_ends_with_what_it_sent_sync(server: Server) -> None:
    """The server takes all of the first request. What it still has to take is of one that has more time."""
    with SyncClient(config=SHARED, timeout=TIMEOUT) as c:
        assert c.get(server.url + "/").content == b"ok"
        with pytest.raises(TotalTimeout):
            c.post(server.url + "/moving", content=bytes(10 * MIB), timeout=Timeout(read=0.5, write=0.5, total=0.1))
        time.sleep(0.15)
        with pytest.raises(TotalTimeout):
            c.post(server.url + "/pause", content=bytes(10 * MIB), timeout=PATIENT)
        assert server.pauses.wait(5)
        time.sleep(1)
        assert c.get(server.url + "/", timeout=Timeout(read=5)).content == b"ok"
        assert server.connections == 1


async def test_the_timeout_of_a_request_ends_with_what_it_sent_async(server: Server) -> None:
    async with AsyncClient(config=SHARED, timeout=TIMEOUT) as c:
        assert (await c.get(server.url + "/")).content == b"ok"
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(0.1):
                await c.post(server.url + "/moving", content=bytes(10 * MIB))
        await asyncio.sleep(0.15)
        with pytest.raises(TotalTimeout):
            await c.post(server.url + "/pause", content=bytes(10 * MIB), timeout=PATIENT)
        assert await asyncio.to_thread(server.pauses.wait, 5)
        await asyncio.sleep(1)
        assert (await c.get(server.url + "/", timeout=Timeout(read=5))).content == b"ok"
        assert server.connections == 1


def test_a_stream_closed_before_its_upload_times_out_sync(server: Server) -> None:
    server.silent = True
    with SyncClient(config=CONFIG, timeout=TIMEOUT) as c:
        with c.stream("POST", server.url + "/early", content=bytes(10 * MIB)) as r:
            assert next(r.iter_bytes()) == b"first"
            time.sleep(0.15)
        assert c.get(server.url + "/").content == b"ok"
        assert server.connections == 2


async def test_a_stream_closed_before_its_upload_times_out_async(server: Server) -> None:
    server.silent = True
    async with AsyncClient(config=CONFIG, timeout=TIMEOUT) as c:
        async with c.stream("POST", server.url + "/early", content=bytes(10 * MIB)) as r:
            assert await anext(r.iter_bytes()) == b"first"
            await asyncio.sleep(0.15)
        assert (await c.get(server.url + "/")).content == b"ok"
        assert server.connections == 2


#: A head that is as large as the receive buffer of the server.
PAD = {"x-pad": "#" * 60000}


def test_requests_without_a_body_show_a_stall_sync(server: Server) -> None:
    with SyncClient(config=SHARED, timeout=TIMEOUT) as c, ThreadPoolExecutor(20) as threads:
        dead = threads.submit(c.get, server.url + "/dead", timeout=Timeout(read=5, write=5))
        assert server.dead.wait(5)
        waiting = [threads.submit(c.get, server.url + "/", headers=PAD) for _ in range(12)]
        results = {type(w.exception()) for w in waiting}
        assert ReadTimeout in results and results <= {ReadTimeout, type(None)}
        assert c.get(server.url + "/").content == b"ok"
        assert server.connections == 2
        assert isinstance(dead.exception(), ReadTimeout)


async def test_requests_without_a_body_show_a_stall_async(server: Server) -> None:
    async with AsyncClient(config=SHARED, timeout=TIMEOUT) as c:
        dead = asyncio.create_task(c.get(server.url + "/dead", timeout=Timeout(read=5, write=5)))
        assert await asyncio.to_thread(server.dead.wait, 5)
        waiting = (c.get(server.url + "/", headers=PAD) for _ in range(12))
        results = {type(r) for r in await asyncio.gather(*waiting, return_exceptions=True)}
        assert ReadTimeout in results and results <= {ReadTimeout, AsyncResponse}
        assert (await c.get(server.url + "/")).content == b"ok"
        assert server.connections == 2
        with pytest.raises(ReadTimeout):
            await dead


def test_requests_behind_a_stuck_upload_move_on_sync(server: Server) -> None:
    """Nothing of them went out: they go to a new connection as soon as the stall is noticed."""
    with SyncClient(config=CONFIG, timeout=Timeout(read=3, write=3)) as c, ThreadPoolExecutor(4) as threads:
        upload = threads.submit(c.post, server.url + "/dead", content=bytes(10 * MIB), timeout=TIMEOUT)
        assert server.dead.wait(5)
        time.sleep(0.1)
        start = time.monotonic()
        answers = threads.map(lambda send: send(server.url + "/").content, [c.get, c.get, c.post])
        assert list(answers) == [b"ok"] * 3
        assert time.monotonic() - start < 2
        assert isinstance(upload.exception(), WriteTimeout)
        assert server.connections == 2


async def test_requests_behind_a_stuck_upload_move_on_async(server: Server) -> None:
    async with AsyncClient(config=CONFIG, timeout=Timeout(read=3, write=3)) as c:
        upload = asyncio.create_task(c.post(server.url + "/dead", content=bytes(10 * MIB), timeout=TIMEOUT))
        assert await asyncio.to_thread(server.dead.wait, 5)
        await asyncio.sleep(0.1)
        async with asyncio.timeout(2):
            answers = await asyncio.gather(*(send(server.url + "/") for send in (c.get, c.get, c.post)))
        assert [r.content for r in answers] == [b"ok"] * 3
        with pytest.raises(WriteTimeout):
            await upload
        assert server.connections == 2


#: On macOS the server's own buffer holds most of what is ahead of the head. A server that is slow enough for the
#: head to wait for longer than ``read`` then needs about as long for that buffer, when the head counts as taken.
SMALL_BUFFER = pytest.mark.skipif(sys.platform == "darwin", reason="the receive buffer of the server grows")


@SMALL_BUFFER
def test_a_head_behind_a_slow_upload_sync(server: Server) -> None:
    """It waits for longer than ``read``, but the server takes what is ahead of it all the time."""
    server.pace = MIB
    with SyncClient(config=ONE, timeout=TIMEOUT) as c, ThreadPoolExecutor(1) as threads:
        assert c.get(server.url + "/").content == b"ok"
        moving = threads.submit(c.post, server.url + "/moving", content=bytes(4 * MIB))
        time.sleep(0.3)
        start = time.monotonic()
        assert c.get(server.url + "/").content == b"ok"
        assert time.monotonic() - start > 0.5
        assert moving.result().content == b"ok"
        assert server.connections == 1


@SMALL_BUFFER
async def test_a_head_behind_a_slow_upload_async(server: Server) -> None:
    server.pace = MIB
    async with AsyncClient(config=ONE, timeout=TIMEOUT) as c:
        assert (await c.get(server.url + "/")).content == b"ok"
        moving = asyncio.create_task(c.post(server.url + "/moving", content=bytes(4 * MIB)))
        await asyncio.sleep(0.3)
        start = time.monotonic()
        assert (await c.get(server.url + "/")).content == b"ok"
        assert time.monotonic() - start > 0.5
        assert (await moving).content == b"ok"
        assert server.connections == 1


def test_read_still_counts_from_the_request_sync(server: Server) -> None:
    """What the server's system takes of a head that waited for nothing is no reason to wait longer."""
    with SyncClient(config=CONFIG, timeout=Timeout(read=2, write=2)) as c:
        start = time.monotonic()
        with pytest.raises(ReadTimeout):
            c.get(server.url + "/hang")
        assert 1.9 < time.monotonic() - start < 2.4


async def test_read_still_counts_from_the_request_async(server: Server) -> None:
    async with AsyncClient(config=CONFIG, timeout=Timeout(read=2, write=2)) as c:
        start = time.monotonic()
        with pytest.raises(ReadTimeout):
            await c.get(server.url + "/hang")
        assert 1.9 < time.monotonic() - start < 2.4
