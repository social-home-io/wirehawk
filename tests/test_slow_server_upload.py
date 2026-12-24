"""A slow server that never stops reading: neither ``write`` nor ``read`` may end the upload.

The kernel says that a full socket has room again only once a good part of its
buffer is free. That takes such a server longer than the timeouts used here.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import socket
import ssl
import sys
import threading
import time
from collections.abc import AsyncIterator, Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived, RequestReceived, StreamEnded
from h2.settings import SettingCodes, Settings
from wirehawk import ReadTimeout, WriteTimeout
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, Limits, SyncClient, Timeout

MIB = 1024 * 1024
#: More than the socket buffers hold, and less.
LARGE, SMALL = 10 * MIB, (2 if sys.platform == "darwin" else 1) * MIB
SLOW = 2.5  # seconds
LIMITS = Timeout(read=1, write=1, total=20)


#: Bytes a second. A receiver on macOS opens its window only after all of its
#: buffer was read, 256 KiB here: nobody sees it take anything in between.
PACE = 1024 * 1024 if sys.platform == "darwin" else 320 * 1024


def slowly(conn: socket.socket, seconds: float) -> Iterator[bytes]:
    """Takes ``PACE`` for so long, however small the pieces are, then everything."""
    end = time.monotonic() + seconds
    free = 0.0  # when the server is done with what it has
    while data := conn.recv(16384):
        yield data
        # Sleeps may take longer than asked for: that is made up for, unlike a pause of the client.
        free = max(free, time.monotonic() - 0.2) + len(data) / PACE
        if (now := time.monotonic()) < min(free, end):
            time.sleep(free - now)


def in_bursts(conn: socket.socket, gap: float, count: int) -> Iterator[bytes]:
    """Takes nothing for ``gap`` seconds, then what ``PACE`` allows for them, ``count`` times, then everything."""
    start = time.monotonic()  # late wakeups don't add up
    for i in range(1, count + 1):
        time.sleep(max(0, start + i * gap - time.monotonic()))
        left = int(PACE * gap)
        while left > 0 and (data := conn.recv(min(left, 65536))):
            left -= len(data)
            yield data
    while data := conn.recv(65536):
        yield data


def http1(conn: socket.socket, chunks: Iterator[bytes]) -> None:
    head = next(chunks)
    while b"\r\n\r\n" not in head:
        head += next(chunks)
    head, _, rest = head.partition(b"\r\n\r\n")
    size = int(head.lower().partition(b"content-length: ")[2].partition(b"\r\n")[0])
    body = len(rest)
    while body < size:
        body += len(next(chunks))
    answer = b"%d" % body
    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(answer), answer))


def http2(conn: socket.socket, chunks: Iterator[bytes]) -> None:
    h2 = H2Connection(H2Configuration(client_side=False))
    h2.local_settings = Settings(
        client=False,
        initial_values={SettingCodes.INITIAL_WINDOW_SIZE: 64 * MIB, SettingCodes.MAX_CONCURRENT_STREAMS: 10},
    )
    h2.initiate_connection()
    h2.increment_flow_control_window(64 * MIB)
    conn.sendall(h2.data_to_send())
    body = 0
    for data in chunks:
        for event in h2.receive_data(data):
            if isinstance(event, DataReceived):
                body += len(event.data)
            elif isinstance(event, StreamEnded):
                h2.send_headers(event.stream_id, [(b":status", b"200")])
                h2.send_data(event.stream_id, b"%d" % body, end_stream=True)
        if out := h2.data_to_send():
            conn.sendall(out)


@pytest.fixture(params=["h1", "h2", "h1-tls", "h2-tls"])
def slow_server(request: pytest.FixtureRequest, pki: Any) -> Iterator[Callable[..., Any]]:
    """Makes a server for one connection: its URL and the client's configuration."""
    version, _, tls = request.param.partition("-")
    answer = http1 if version == "h1" else http2
    http_version = HTTPVersion.HTTP_1_1 if version == "h1" else HTTPVersion.HTTP_2
    config = ClientConfig(trust_env=False, http_version=http_version, tls=pki.client_tls())

    @contextlib.contextmanager
    def make(seconds: float = SLOW, stops: bool = False, gap: float = 0) -> Iterator[tuple[str, ClientConfig]]:
        over = threading.Event()

        def take(conn: socket.socket) -> Iterator[bytes]:
            if gap:
                yield from in_bursts(conn, gap, 4)
                return
            end = time.monotonic() + seconds
            for data in slowly(conn, seconds):
                yield data
                if stops and time.monotonic() > end:
                    over.wait(20)
                    return

        def run() -> None:
            conn, _ = listener.accept()
            with contextlib.suppress(OSError, StopIteration, RuntimeError):
                if tls:
                    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
                    context.load_cert_chain(pki.server_cert, pki.server_key)
                    context.set_alpn_protocols(["h2" if version == "h2" else "http/1.1"])
                    conn = context.wrap_socket(conn, server_side=True)
                answer(conn, take(conn))
                over.wait(20)
            conn.close()

        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            thread = threading.Thread(target=run, daemon=True)
            thread.start()
            try:
                yield f"http{'s' if tls else ''}://localhost:{listener.getsockname()[1]}/", config
            finally:
                over.set()
                thread.join(5)

    return make


SIZES = pytest.mark.parametrize("size", [LARGE, SMALL], ids=["large", "small"])


@SIZES
def test_a_slow_server_sync(slow_server: Callable[..., Any], size: int) -> None:
    """Small: the whole body is in the socket at once, so that ``read`` counts."""
    with slow_server() as (url, config), SyncClient(config=config, timeout=LIMITS) as c:
        start = time.monotonic()
        assert c.post(url, content=bytes(size)).content == b"%d" % size
        assert time.monotonic() - start > 1.5


@SIZES
async def test_a_slow_server_async(slow_server: Callable[..., Any], size: int) -> None:
    with slow_server() as (url, config):
        async with AsyncClient(config=config, timeout=LIMITS) as c:
            start = time.monotonic()
            assert (await c.post(url, content=bytes(size))).content == b"%d" % size
            assert time.monotonic() - start > 1.5


def pieces(size: int, piece: int) -> Iterator[bytes]:
    """Each goes out with one write of its own."""
    for _ in range(size // piece):
        yield bytes(piece)


async def pieces_async(size: int, piece: int) -> AsyncIterator[bytes]:
    for data in pieces(size, piece):
        yield data


#: A write of 4 KiB goes into the socket in one part, also over TLS: it reports no progress.
PIECES = pytest.mark.parametrize(
    ("size", "piece"), [(LARGE, 32768), (LARGE, 4096), (SMALL, 4096)], ids=["large-32k", "large-4k", "small-4k"]
)


@PIECES
def test_a_slow_server_and_a_body_in_pieces_sync(slow_server: Callable[..., Any], size: int, piece: int) -> None:
    with slow_server() as (url, config), SyncClient(config=config, timeout=LIMITS) as c:
        r = c.post(url, content=pieces(size, piece), headers={"Content-Length": str(size)})
        assert r.content == b"%d" % size


@PIECES
async def test_a_slow_server_and_a_body_in_pieces_async(slow_server: Callable[..., Any], size: int, piece: int) -> None:
    with slow_server() as (url, config):
        async with AsyncClient(config=config, timeout=LIMITS) as c:
            r = await c.post(url, content=pieces_async(size, piece), headers={"Content-Length": str(size)})
            assert r.content == b"%d" % size


STOPS = pytest.mark.parametrize(("size", "error"), [(LARGE, WriteTimeout), (SMALL, ReadTimeout)], ids=["write", "read"])


@STOPS
def test_a_slow_server_that_stops_sync(slow_server: Callable[..., Any], size: int, error: type[Exception]) -> None:
    """The timeout runs from what it took last."""
    with slow_server(1.5, stops=True) as (url, config), SyncClient(config=config, timeout=LIMITS) as c:
        start = time.monotonic()
        with pytest.raises(error):
            c.post(url, content=bytes(size))
        assert 2 < time.monotonic() - start < 4.5


@STOPS
async def test_a_slow_server_that_stops_async(
    slow_server: Callable[..., Any], size: int, error: type[Exception]
) -> None:
    with slow_server(1.5, stops=True) as (url, config):
        async with AsyncClient(config=config, timeout=LIMITS) as c:
            start = time.monotonic()
            with pytest.raises(error):
                await c.post(url, content=bytes(size))
            assert 2 < time.monotonic() - start < 4.5


#: The server takes something just before the timeout, each time: after the client's last regular look.
BURSTS = Timeout(read=2, write=2, total=20)
PLAIN = pytest.mark.parametrize("slow_server", ["h1", "h2"], indirect=True)


@PLAIN
def test_a_server_that_takes_something_just_in_time_sync(slow_server: Callable[..., Any]) -> None:
    with slow_server(gap=1.85) as (url, config), SyncClient(config=config, timeout=BURSTS) as c:
        assert c.post(url, content=bytes(LARGE)).content == b"%d" % LARGE


@PLAIN
async def test_a_server_that_takes_something_just_in_time_async(slow_server: Callable[..., Any]) -> None:
    with slow_server(gap=1.85) as (url, config):
        async with AsyncClient(config=config, timeout=BURSTS) as c:
            assert (await c.post(url, content=bytes(LARGE))).content == b"%d" % LARGE


@pytest.fixture
def half_stuck_server(request: pytest.FixtureRequest) -> Iterator[str]:
    """HTTP/2: takes uploads slowly, but next to nothing of /stuck, and of /moving only once /stuck is there.

    Accepts one connection. The parameter: for how many seconds it is slow."""
    over = threading.Event()

    def run() -> None:
        conn, _ = listener.accept()
        with contextlib.suppress(OSError):
            h2 = H2Connection(H2Configuration(client_side=False))
            h2.initiate_connection()
            h2.increment_flow_control_window(1 << 30)
            conn.sendall(h2.data_to_send())
            body: dict[int, int] = {}  # not of /stuck
            waiting: list[int] = []
            stuck = False
            for data in slowly(conn, getattr(request, "param", 20)):
                for event in h2.receive_data(data):
                    if isinstance(event, RequestReceived):
                        path = dict(event.headers)[b":path"]
                        if path == b"/stuck":
                            stuck = True  # what it may send is not behind the whole body of /moving
                        else:
                            body[event.stream_id] = 0
                            waiting.append(event.stream_id)
                        if stuck or path not in (b"/stuck", b"/moving"):
                            while waiting:
                                h2.increment_flow_control_window(64 * MIB, waiting.pop())
                    elif isinstance(event, DataReceived) and event.stream_id in body:
                        body[event.stream_id] += len(event.data)
                    elif isinstance(event, StreamEnded):
                        h2.send_headers(event.stream_id, [(b":status", b"200")])
                        h2.send_data(event.stream_id, b"%d" % body[event.stream_id], end_stream=True)
                if out := h2.data_to_send():
                    conn.sendall(out)
        over.wait(20)
        conn.close()

    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{listener.getsockname()[1]}"
        finally:
            over.set()
            thread.join(5)


ONE = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_2, limits=Limits(max_connections=1))
MOVING = int(PACE * 3.5)


def test_a_stuck_upload_next_to_a_moving_one_sync(half_stuck_server: str) -> None:
    """Progress counts for the uploads that made it, not for all on the connection."""
    with SyncClient(config=ONE, timeout=LIMITS) as c, ThreadPoolExecutor(1) as threads:
        moving = threads.submit(c.post, half_stuck_server + "/moving", content=bytes(MOVING))
        with pytest.raises(WriteTimeout):
            c.post(half_stuck_server + "/stuck", content=bytes(MIB))
        assert not moving.done()
        assert moving.result().content == b"%d" % MOVING


async def test_a_stuck_upload_next_to_a_moving_one_async(half_stuck_server: str) -> None:
    async with AsyncClient(config=ONE, timeout=LIMITS) as c:
        moving = asyncio.create_task(c.post(half_stuck_server + "/moving", content=bytes(MOVING)))
        with pytest.raises(WriteTimeout):
            await c.post(half_stuck_server + "/stuck", content=bytes(MIB))
        assert not moving.done()
        assert (await moving).content == b"%d" % MOVING


def test_the_end_of_an_upload_waits_behind_another_one_sync(half_stuck_server: str) -> None:
    """All of its data was taken, but not what tells the server that this was all."""
    with SyncClient(config=ONE, timeout=LIMITS) as c, ThreadPoolExecutor(1) as threads:
        others = []

        def body() -> Iterator[bytes]:
            yield bytes(65536)
            others.append(threads.submit(c.post, half_stuck_server + "/other", content=bytes(SMALL)))
            time.sleep(0.3)  # it is in the socket

        assert c.post(half_stuck_server + "/pieces", content=body()).content == b"65536"
        assert others[0].result().content == b"%d" % SMALL


async def test_the_end_of_an_upload_waits_behind_another_one_async(half_stuck_server: str) -> None:
    async with AsyncClient(config=ONE, timeout=LIMITS) as c:
        others = []

        async def body() -> AsyncIterator[bytes]:
            yield bytes(65536)
            others.append(asyncio.create_task(c.post(half_stuck_server + "/other", content=bytes(SMALL))))
            await asyncio.sleep(0.3)

        assert (await c.post(half_stuck_server + "/pieces", content=body())).content == b"65536"
        assert (await others[0]).content == b"%d" % SMALL


SLOW_AT_FIRST = pytest.mark.parametrize("half_stuck_server", [SLOW], indirect=True, ids=[""])


@SLOW_AT_FIRST
def test_an_upload_ends_before_it_gets_its_turn_sync(half_stuck_server: str) -> None:
    """Nothing of it is in the socket yet: it waits for the write of another one."""
    with SyncClient(config=HTTP_2, timeout=LIMITS) as c, ThreadPoolExecutor(1) as threads:
        other = threads.submit(c.post, half_stuck_server + "/other", content=bytes(LARGE))
        time.sleep(0.5)
        assert c.post(half_stuck_server + "/empty", content=pieces(0, 1)).content == b"0"
        assert other.result().content == b"%d" % LARGE


@SLOW_AT_FIRST
async def test_an_upload_ends_before_it_gets_its_turn_async(half_stuck_server: str) -> None:
    async with AsyncClient(config=HTTP_2, timeout=LIMITS) as c:
        other = asyncio.create_task(c.post(half_stuck_server + "/other", content=bytes(LARGE)))
        await asyncio.sleep(0.5)
        assert (await c.post(half_stuck_server + "/empty", content=pieces_async(0, 1))).content == b"0"
        assert (await other).content == b"%d" % LARGE


def wakeups() -> int:
    """How often the other threads of this process have run."""
    total = 0
    for task in os.listdir("/proc/self/task"):
        if int(task) != threading.get_native_id():
            with contextlib.suppress(OSError), open(f"/proc/self/task/{task}/schedstat") as f:
                total += int(f.read().split()[2])
    return total


@pytest.mark.skipif(not os.path.exists("/proc/self/schedstat"), reason="counts wakeups with /proc")
@pytest.mark.parametrize("slow_server", ["h1", "h2"], indirect=True)
def test_nothing_looks_after_the_timeout(slow_server: Callable[..., Any]) -> None:
    """The connection's data stays in the socket, but nobody waits for the server any more."""
    with (
        slow_server(0, stops=True) as (url, config),
        SyncClient(config=config, timeout=Timeout(read=0.04, write=0.04)) as c,  # looks every 10 ms
    ):
        with pytest.raises(WriteTimeout):
            c.post(url, content=bytes(LARGE))
        time.sleep(0.1)
        before = wakeups()
        time.sleep(1)
        assert wakeups() - before < 30
