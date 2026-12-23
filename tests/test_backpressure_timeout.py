"""A streamed response whose reader is slow: the read timeout bounds the server's silence, not the reader's.

Once enough of the body is queued the client stops reading from the socket, so
no byte can arrive. That pause must not count as the server being silent.
"""

from __future__ import annotations

import asyncio
import contextlib
import socket
import threading
import time
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager

import h2.config
import h2.connection
import h2.events
import pytest
from wirehawk import ReadTimeout
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient, Timeout
from wirehawk.web import Application, AsyncRequest, AsyncStreamResponse, Response

VERSIONS = [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2, HTTPVersion.HTTP_3]
IDS = ["h1", "h2", "h3"]
SIZE = 24 * 1024 * 1024  # beyond the client's queue, its flow-control windows and the socket buffers
READ = 0.4
MARK = 1024 * 1024  # what the client queues before it stops asking for more


def make_app() -> Application:
    app = Application()

    @app.get("/big")
    async def big(request: AsyncRequest) -> Response:
        return Response(body=b"x" * SIZE)

    @app.get("/small")
    async def small(request: AsyncRequest) -> Response:
        return Response(text="small")

    @app.post("/early")
    async def early(request: AsyncRequest) -> AsyncStreamResponse:
        """Answers before it has the body, and reads the body to its end."""
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        writing = asyncio.create_task(resp.write(b"x" * SIZE))
        await request.read()
        await writing
        return resp

    @app.get("/stall")
    async def stall(request: AsyncRequest) -> AsyncStreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        for _ in range(4):
            await resp.write(b"x" * 1024 * 1024)
        await asyncio.sleep(5)
        return resp

    return app


@pytest.fixture(params=VERSIONS, ids=IDS)
def target(request, serve, pki) -> Iterator[tuple[str, ClientConfig]]:
    """A running server's URL and a client config for one HTTP version."""
    h3 = request.param is HTTPVersion.HTTP_3
    config = ClientConfig(
        trust_env=False,
        http_version=request.param,
        http3=h3,
        tls=pki.client_tls(),
        timeout=Timeout(read=READ),
    )
    with serve(make_app(), tls=pki.server_tls() if h3 else None, http3=h3) as srv:
        yield srv.url(host="localhost"), config


def test_slow_reader_sync(target):
    url, config = target
    with SyncClient(config=config) as c, c.stream("GET", url + "/big") as r:
        chunks = r.iter_bytes()
        got = len(next(chunks))
        time.sleep(READ * 3)
        assert got + sum(map(len, chunks)) == SIZE


async def test_slow_reader_async(target):
    url, config = target
    async with AsyncClient(config=config) as c, c.stream("GET", url + "/big") as r:
        chunks = r.iter_bytes()
        got = len(await anext(chunks))
        await asyncio.sleep(READ * 3)
        async for chunk in chunks:
            got += len(chunk)
        assert got == SIZE


def test_a_silent_server_still_times_out_after_a_pause(target):
    url, config = target
    with SyncClient(config=config) as c, c.stream("GET", url + "/stall") as r:
        chunks = r.iter_bytes()
        next(chunks)
        time.sleep(READ * 2)
        start = time.monotonic()
        with pytest.raises(ReadTimeout):
            for _ in chunks:
                pass
        assert time.monotonic() - start < 4


def test_an_upload_that_ends_while_the_reader_pauses(target):
    """The end of the upload starts the wait for the server, but not while the caller holds the server back."""
    url, config = target

    def body() -> Iterator[bytes]:
        for _ in range(4):
            time.sleep(READ / 2)
            yield b"y"

    with SyncClient(config=config) as c, c.stream("POST", url + "/early", content=body()) as r:
        chunks = r.iter_bytes()
        got = len(next(chunks))
        time.sleep(READ * 6)
        assert got + sum(map(len, chunks)) == SIZE


@pytest.mark.timeout(30)  # 144 MiB, which take several seconds over HTTP/3 with sanitizers
def test_slow_readers_do_not_stop_the_others(target):
    """Streams of one connection share its window: unread ones must not use it up."""
    url, config = target
    with SyncClient(config=config) as c, contextlib.ExitStack() as stack:
        parked = [stack.enter_context(c.stream("GET", url + "/big")) for _ in range(6)]
        time.sleep(READ * 2)
        for _ in range(3):
            assert c.get(url + "/small").text == "small"
        for r in parked:
            assert sum(map(len, r.iter_bytes())) == SIZE


@pytest.mark.timeout(30)  # 144 MiB, which take several seconds over HTTP/3 with sanitizers
async def test_slow_readers_do_not_stop_the_others_async(target):
    url, config = target
    async with AsyncClient(config=config) as c, contextlib.AsyncExitStack() as stack:
        parked = [await stack.enter_async_context(c.stream("GET", url + "/big")) for _ in range(6)]
        await asyncio.sleep(READ * 2)
        for _ in range(3):
            assert (await c.get(url + "/small")).text == "small"
        for r in parked:
            assert sum([len(chunk) async for chunk in r.iter_bytes()]) == SIZE


def test_a_slow_upload_after_an_early_answer(target):
    """The caller gets the answer after the upload: a pause of its producer is not the server's silence."""
    url, config = target

    def body() -> Iterator[bytes]:
        yield b"y"
        for _ in range(2):
            time.sleep(READ * 2)
            yield b"y"

    with SyncClient(config=config) as c, c.stream("POST", url + "/early", content=body()) as r:
        assert sum(map(len, r.iter_bytes())) == SIZE


async def test_a_slow_upload_after_an_early_answer_async(target):
    url, config = target

    async def body() -> AsyncIterator[bytes]:
        yield b"y"
        for _ in range(2):
            await asyncio.sleep(READ * 2)
            yield b"y"

    async with AsyncClient(config=config) as c, c.stream("POST", url + "/early", content=body()) as r:
        assert sum([len(chunk) async for chunk in r.iter_bytes()]) == SIZE


def test_an_upload_that_fails_while_the_reader_pauses():
    """The server answers early, in full, and closes: the answer waits for the caller."""
    # The client has read all of MARK when it pauses. So the tail fits its socket
    # buffer, and the server has nothing left to send that its reset would drop.
    tail = 1000
    size = MARK + tail

    def run() -> None:
        sock, _ = listener.accept()
        with sock:
            sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % size + b"x" * MARK)
            time.sleep(READ / 4)
            sock.sendall(b"x" * tail)
            sock.settimeout(0.05)
            end = time.monotonic() + READ / 2
            while time.monotonic() < end:
                with contextlib.suppress(TimeoutError):
                    sock.recv(1 << 20)

    def body() -> Iterator[bytes]:
        for _ in range(100):
            yield b"y" * 65536
            time.sleep(0.01)

    config = ClientConfig(trust_env=False, timeout=Timeout(read=READ))
    with socket.create_server(("127.0.0.1", 0)) as listener:
        thread = threading.Thread(target=run)
        thread.start()
        url = f"http://127.0.0.1:{listener.getsockname()[1]}/"
        with SyncClient(config=config) as c, c.stream("POST", url, content=body()) as r:
            time.sleep(READ * 3)
            assert sum(map(len, r.iter_bytes())) == size
        thread.join()


@contextmanager
def silent_after_a_burst() -> Iterator[str]:
    """An HTTP/2 server: almost MARK bytes, then two frames in one write that cross it, then silence."""
    done = threading.Event()

    def run() -> None:
        sock, _ = listener.accept()
        with sock:
            conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=False))
            conn.initiate_connection()
            sock.sendall(conn.data_to_send())
            stream = 0
            while not stream:
                for event in conn.receive_data(sock.recv(65536)):
                    if isinstance(event, h2.events.RequestReceived):
                        stream = event.stream_id
                sock.sendall(conn.data_to_send())
            conn.send_headers(stream, [(":status", "200")])
            left = MARK - 4096
            while left:
                size = min(conn.local_flow_control_window(stream), conn.max_outbound_frame_size, left)
                if size:
                    conn.send_data(stream, b"a" * size)
                    left -= size
                    sock.sendall(conn.data_to_send())
                else:
                    conn.receive_data(sock.recv(65536))
            time.sleep(0.1)
            conn.send_data(stream, b"b" * 2048)
            conn.send_data(stream, b"c" * 8192)
            sock.sendall(conn.data_to_send())
            done.wait(10)

    with socket.create_server(("127.0.0.1", 0)) as listener:
        thread = threading.Thread(target=run)
        thread.start()
        try:
            yield f"http://127.0.0.1:{listener.getsockname()[1]}/"
        finally:
            done.set()
            thread.join()


def test_silence_after_a_burst_over_the_mark():
    """Credit for both frames was returned with the first: the clock must start again all the same."""
    config = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_2, timeout=Timeout(read=READ))
    with silent_after_a_burst() as url, SyncClient(config=config) as c, c.stream("GET", url) as r:
        time.sleep(READ * 2)
        start = time.monotonic()
        with pytest.raises(ReadTimeout):
            for _ in r.iter_bytes():
                pass
        assert time.monotonic() - start < 4
