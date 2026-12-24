"""Which timeout bounds a request with a body, on every protocol.

While the body goes out a stall may last for ``write``, or for the longer one of
``read`` and ``write`` once the server has answered. After the body only ``read``
counts.
"""

from __future__ import annotations

import asyncio
import contextlib
import socket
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
from wirehawk import ReadTimeout, TotalTimeout, WriteTimeout
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, Limits, SyncClient, Timeout
from wirehawk.web import Application, AsyncRequest, AsyncStreamResponse, Response, ServerLimits

VERSIONS = [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2, HTTPVersion.HTTP_3]
IDS = ["h1", "h2", "h3"]
MIB = 1024 * 1024
#: Beyond the flow-control windows and the socket buffers.
STUCK = 64 * MIB
SLOW = 24 * MIB
#: Twice that crosses the connection; still far more than all buffers hold.
ECHO = 32 * MIB


def make_app(done: threading.Event) -> Application:
    app = Application()

    async def silence() -> None:
        while not done.is_set():
            await asyncio.sleep(0.02)

    @app.post("/silent")
    async def silent(request: AsyncRequest) -> Response:
        await request.read()
        await silence()
        return Response(text="late")

    @app.post("/stuck")
    async def stuck(request: AsyncRequest) -> AsyncStreamResponse:
        """Answers once the upload is stuck, and never reads it."""
        await asyncio.sleep(0.3)
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        await resp.write(b"first")
        await silence()
        return resp

    @app.post("/ignored")
    async def ignored(request: AsyncRequest) -> Response:
        """Neither reads the body nor answers."""
        await silence()
        return Response(text="late")

    @app.post("/slow/{early}")
    async def slow(request: AsyncRequest) -> AsyncStreamResponse:
        """Takes about two seconds for the body, with a word before it or not."""
        resp = AsyncStreamResponse()
        if request.match_info["early"] == "early":
            await resp.prepare(request)
            await resp.write(b"first ")
        n = pause = 0
        async for chunk in request.iter_chunks():
            n += len(chunk)
            # Not for the last part: it is in socket buffers already, and the client waits for the answer.
            if pause <= n < SLOW - 8 * MIB:
                pause += MIB
                await asyncio.sleep(0.12)
        if not resp.prepared:
            await resp.prepare(request)
        await resp.write(b"%d" % n)
        return resp

    @app.post("/echo")
    async def echo(request: AsyncRequest) -> AsyncStreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        async for chunk in request.iter_chunks():
            await resp.write(chunk)
        return resp

    return app


@pytest.fixture(params=VERSIONS, ids=IDS)
def target(request: pytest.FixtureRequest, serve: Any, pki: Any) -> Iterator[tuple[str, ClientConfig]]:
    h3 = request.param is HTTPVersion.HTTP_3
    config = ClientConfig(trust_env=False, http_version=request.param, http3=h3, tls=pki.client_tls())
    limits = ServerLimits(inline_body_limit=0, max_body_size=1 << 30)
    done = threading.Event()
    with serve(make_app(done), tls=pki.server_tls() if h3 else None, http3=h3, limits=limits) as srv:
        yield srv.url(host="localhost"), config
        done.set()


async def achunks() -> AsyncIterator[bytes]:
    yield b"a"
    yield b"b"


CONTENT = pytest.mark.parametrize("generator", [False, True], ids=["bytes", "generator"])


@CONTENT
def test_silence_after_the_body(target: tuple[str, ClientConfig], generator: bool) -> None:
    url, config = target
    with SyncClient(config=config, timeout=Timeout(read=0.4, write=2)) as c:
        start = time.monotonic()
        with pytest.raises(ReadTimeout):
            c.post(url + "/silent", content=iter([b"a", b"b"]) if generator else b"ab")
        assert 0.3 < time.monotonic() - start < 1.6


@CONTENT
async def test_silence_after_the_body_async(target: tuple[str, ClientConfig], generator: bool) -> None:
    url, config = target
    async with AsyncClient(config=config, timeout=Timeout(read=0.4, write=2)) as c:
        start = time.monotonic()
        with pytest.raises(ReadTimeout):
            await c.post(url + "/silent", content=achunks() if generator else b"ab")
        assert 0.3 < time.monotonic() - start < 1.6


async def one_chunk() -> AsyncIterator[bytes]:
    yield bytes(STUCK)


#: A disabled read timeout (0 or None) leaves the write timeout in force.
UNREAD = pytest.mark.parametrize("read", [0.3, 5, 0, None])


@CONTENT
@UNREAD
def test_a_stuck_body_without_an_answer(target: tuple[str, ClientConfig], read: float | None, generator: bool) -> None:
    url, config = target
    with SyncClient(config=config, timeout=Timeout(read=read, write=0.8, total=4)) as c:
        start = time.monotonic()
        with pytest.raises(WriteTimeout):
            c.post(url + "/ignored", content=iter([bytes(STUCK)]) if generator else bytes(STUCK))
        assert 0.7 < time.monotonic() - start < 2.5


@CONTENT
@UNREAD
async def test_a_stuck_body_without_an_answer_async(
    target: tuple[str, ClientConfig], read: float | None, generator: bool
) -> None:
    url, config = target
    async with AsyncClient(config=config, timeout=Timeout(read=read, write=0.8, total=4)) as c:
        start = time.monotonic()
        with pytest.raises(WriteTimeout):
            await c.post(url + "/ignored", content=one_chunk() if generator else bytes(STUCK))
        assert 0.7 < time.monotonic() - start < 2.5


ANSWERED = pytest.mark.parametrize(("read", "write"), [(0.5, 1.6), (1.6, 1.2)])


@ANSWERED
def test_an_answer_while_the_body_is_stuck(target: tuple[str, ClientConfig], read: float, write: float) -> None:
    """The longer one of the two holds, also if the answer comes after the last byte that went out."""
    url, config = target
    with (
        SyncClient(config=config, timeout=Timeout(read=read, write=write, total=5)) as c,
        c.stream("POST", url + "/stuck", content=bytes(STUCK)) as r,
    ):
        start = time.monotonic()
        chunks = r.iter_bytes()
        assert next(chunks) == b"first"
        with pytest.raises(ReadTimeout):
            next(chunks)
        assert 1.2 < time.monotonic() - start < 3


@ANSWERED
async def test_an_answer_while_the_body_is_stuck_async(
    target: tuple[str, ClientConfig], read: float, write: float
) -> None:
    url, config = target
    async with (
        AsyncClient(config=config, timeout=Timeout(read=read, write=write, total=5)) as c,
        c.stream("POST", url + "/stuck", content=bytes(STUCK)) as r,
    ):
        start = time.monotonic()
        chunks = r.iter_bytes()
        assert await anext(chunks) == b"first"
        with pytest.raises(ReadTimeout):
            await anext(chunks)
        assert 1.2 < time.monotonic() - start < 3


#: 0 and None both turn a timeout off.
OFF = pytest.mark.parametrize(("read", "write"), [(None, 0.6), (0, 0.6), (0.6, None), (0.6, 0)])


@OFF
def test_an_answer_with_a_timeout_off(
    target: tuple[str, ClientConfig], read: float | None, write: float | None
) -> None:
    """The longer one of the two is then no limit at all."""
    url, config = target
    with (
        SyncClient(config=config, timeout=Timeout(read=read, write=write, total=2)) as c,
        c.stream("POST", url + "/stuck", content=bytes(STUCK)) as r,
    ):
        chunks = r.iter_bytes()
        assert next(chunks) == b"first"
        with pytest.raises(TotalTimeout):
            next(chunks)


@OFF
async def test_an_answer_with_a_timeout_off_async(
    target: tuple[str, ClientConfig], read: float | None, write: float | None
) -> None:
    url, config = target
    async with (
        AsyncClient(config=config, timeout=Timeout(read=read, write=write, total=2)) as c,
        c.stream("POST", url + "/stuck", content=bytes(STUCK)) as r,
    ):
        chunks = r.iter_bytes()
        assert await anext(chunks) == b"first"
        with pytest.raises(TotalTimeout):
            await anext(chunks)


def test_a_slow_caller_while_the_body_goes_out(target: tuple[str, ClientConfig]) -> None:
    """The server can't take more of the body until the caller reads: that is not its stall."""
    url, config = target
    with (
        SyncClient(config=config, timeout=Timeout(read=0.5, write=0.5)) as c,
        c.stream("POST", url + "/echo", content=bytes(ECHO)) as r,
    ):
        time.sleep(1.5)
        assert sum(len(chunk) for chunk in r.iter_bytes()) == ECHO


async def test_a_slow_caller_while_the_body_goes_out_async(target: tuple[str, ClientConfig]) -> None:
    url, config = target
    async with (
        AsyncClient(config=config, timeout=Timeout(read=0.5, write=0.5)) as c,
        c.stream("POST", url + "/echo", content=bytes(ECHO)) as r,
    ):
        await asyncio.sleep(1.5)
        n = 0
        async for chunk in r.iter_bytes():
            n += len(chunk)
        assert n == ECHO


EARLY = pytest.mark.parametrize("early", ["early", "late"])


@EARLY
def test_a_server_that_takes_the_body_slowly(target: tuple[str, ClientConfig], early: str) -> None:
    """Every part it takes counts as life, before its answer and after it."""
    url, config = target
    with SyncClient(config=config, timeout=Timeout(read=0.8, write=0.8)) as c:
        start = time.monotonic()
        with c.stream("POST", f"{url}/slow/{early}", content=bytes(SLOW)) as r:
            out = r.read()
        assert time.monotonic() - start > 1.2
    assert out.endswith(b"%d" % SLOW)


@EARLY
async def test_a_server_that_takes_the_body_slowly_async(target: tuple[str, ClientConfig], early: str) -> None:
    url, config = target
    async with AsyncClient(config=config, timeout=Timeout(read=0.8, write=0.8)) as c:
        start = time.monotonic()
        async with c.stream("POST", f"{url}/slow/{early}", content=bytes(SLOW)) as r:
            out = await r.read()
        assert time.monotonic() - start > 1.2
    assert out.endswith(b"%d" % SLOW)


async def late_chunks() -> AsyncIterator[bytes]:
    yield b"a"
    await asyncio.sleep(0.2)
    yield bytes(STUCK)


def late_chunks_sync() -> Iterator[bytes]:
    yield b"a"
    time.sleep(0.2)
    yield bytes(STUCK)


@contextlib.asynccontextmanager
async def quic_server(pki: Any, on_head: Callable[[Any, int], None]) -> AsyncIterator[tuple[str, ClientConfig]]:
    """An HTTP/3 server that calls ``on_head(protocol, stream_id)`` for every request and does nothing else."""
    pytest.importorskip("aioquic")
    from aioquic.asyncio import serve as quic_serve
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3_ALPN, H3Connection
    from aioquic.h3.events import HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration

    class Server(QuicConnectionProtocol):
        h3: H3Connection | None = None

        def quic_event_received(self, event: Any) -> None:
            if self.h3 is None:
                self.h3 = H3Connection(self._quic)
            for ev in self.h3.handle_event(event):
                if isinstance(ev, HeadersReceived):
                    on_head(self, ev.stream_id)
            self.transmit()

    quic = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    quic.load_cert_chain(pki.server_cert, pki.server_key)
    srv = await quic_serve("127.0.0.1", 0, configuration=quic, create_protocol=Server)
    config = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_3, http3=True, tls=pki.client_tls())
    try:
        yield f"https://localhost:{srv._transport.get_extra_info('sockname')[1]}/", config
    finally:
        srv.close()


def stop_sending(server: Any, stream_id: int) -> None:
    server._quic.stop_stream(stream_id, 0x100)


@CONTENT
async def test_a_server_that_wants_no_more_of_the_body(pki: Any, generator: bool) -> None:
    """HTTP/3 STOP_SENDING: the rest never goes out, so only ``read`` counts."""

    def run(url: str, config: ClientConfig) -> None:
        with SyncClient(config=config, timeout=Timeout(read=0.6, write=4)) as c:
            start = time.monotonic()
            with pytest.raises(ReadTimeout):
                c.post(url, content=late_chunks_sync() if generator else bytes(STUCK))
            assert 0.5 < time.monotonic() - start < 2.5

    async with quic_server(pki, stop_sending) as (url, config):
        await asyncio.to_thread(run, url, config)


@CONTENT
async def test_a_server_that_wants_no_more_of_the_body_async(pki: Any, generator: bool) -> None:
    async with (
        quic_server(pki, stop_sending) as (url, config),
        AsyncClient(config=config, timeout=Timeout(read=0.6, write=4)) as c,
    ):
        start = time.monotonic()
        with pytest.raises(ReadTimeout):
            await c.post(url, content=late_chunks() if generator else bytes(STUCK))
        assert 0.5 < time.monotonic() - start < 2.5


@contextlib.contextmanager
def raw_server(run: Callable[[socket.socket], None]) -> Iterator[str]:
    """A server for one connection with a small receive buffer.

    Another one is refused, so that no request waits for it.
    """
    with socket.socket() as ls:
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        ls.bind(("127.0.0.1", 0))
        ls.listen(1)
        url = f"http://127.0.0.1:{ls.getsockname()[1]}/"

        def serve() -> None:
            conn, _ = ls.accept()
            ls.close()
            with conn, contextlib.suppress(OSError):
                run(conn)
                # Closing with something unread would be a reset, which can overtake the answer.
                conn.shutdown(socket.SHUT_WR)
                conn.settimeout(5)
                while conn.recv(65536):
                    pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        yield url
        thread.join(5)


#: The server says something this often, and for that long.
WORDS, PAUSE = 8, 0.2


def says(*words: bytes) -> Callable[[socket.socket], None]:
    def run(conn: socket.socket) -> None:
        conn.recv(1000)
        for word in words:
            time.sleep(PAUSE)
            conn.sendall(word)

    return run


HINTS = [(b":status", b"103"), (b"link", b"</a.css>; rel=preload")]


def hints_h2(conn: socket.socket) -> None:
    h2 = H2Connection(H2Configuration(client_side=False))
    h2.initiate_connection()
    conn.sendall(h2.data_to_send())
    stream_id = 0
    while not stream_id:
        for event in h2.receive_data(conn.recv(65536)):
            if isinstance(event, RequestReceived):
                stream_id = event.stream_id
    for _ in range(WORDS):
        time.sleep(PAUSE)
        h2.send_headers(stream_id, HINTS)
        conn.sendall(h2.data_to_send())
    h2.send_headers(stream_id, [(b":status", b"200")])
    h2.send_data(stream_id, b"done", end_stream=True)
    conn.sendall(h2.data_to_send())


def hints_h3(server: Any, stream_id: int) -> None:
    # Never opens the windows further, so that a large body gets stuck.
    server._quic._write_connection_limits = server._quic._write_stream_limits = lambda **_: None

    def say(left: int) -> None:
        if left:
            server.h3.send_headers(stream_id, HINTS)
            asyncio.get_running_loop().call_later(PAUSE, say, left - 1)
        else:
            server.h3.send_headers(stream_id, [(b":status", b"200")])
            server.h3.send_data(stream_id, b"done", end_stream=True)
        server.transmit()

    asyncio.get_running_loop().call_later(PAUSE, say, WORDS)


@contextlib.asynccontextmanager
async def hints_server(version: HTTPVersion, pki: Any) -> AsyncIterator[tuple[str, ClientConfig]]:
    """Sends a 103 every 0.2 seconds, eight times, then the answer. Reads (nearly) nothing of the body."""
    if version is HTTPVersion.HTTP_3:
        async with quic_server(pki, hints_h3) as target:
            yield target
        return
    hint = b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n"
    h1 = says(*[hint] * WORDS, b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone")
    with raw_server(h1 if version is HTTPVersion.HTTP_1_1 else hints_h2) as url:
        yield url, ClientConfig(trust_env=False, http_version=version)


EVERY_VERSION = pytest.mark.parametrize("version", VERSIONS, ids=IDS)


@EVERY_VERSION
async def test_interim_responses_while_the_body_is_stuck(version: HTTPVersion, pki: Any) -> None:
    """They are not the answer, and take nothing of the request."""

    def run(url: str, config: ClientConfig) -> None:
        with SyncClient(config=config, timeout=Timeout(read=5, write=0.6)) as c:
            start = time.monotonic()
            with pytest.raises(WriteTimeout):
                c.post(url, content=bytes(STUCK))
            assert 0.5 < time.monotonic() - start < 1.4

    async with hints_server(version, pki) as (url, config):
        await asyncio.to_thread(run, url, config)


@EVERY_VERSION
async def test_interim_responses_while_the_body_is_stuck_async(version: HTTPVersion, pki: Any) -> None:
    async with (
        hints_server(version, pki) as (url, config),
        AsyncClient(config=config, timeout=Timeout(read=5, write=0.6)) as c,
    ):
        start = time.monotonic()
        with pytest.raises(WriteTimeout):
            await c.post(url, content=bytes(STUCK))
        assert 0.5 < time.monotonic() - start < 1.4


@EVERY_VERSION
async def test_interim_responses_after_the_body(version: HTTPVersion, pki: Any) -> None:
    """Then they are bytes of the response like any other, and ``read`` is the gap between those."""

    def run(url: str, config: ClientConfig) -> bytes:
        with SyncClient(config=config, timeout=Timeout(read=0.8, write=5)) as c:
            return c.post(url, content=b"small").content

    async with hints_server(version, pki) as (url, config):
        assert await asyncio.to_thread(run, url, config) == b"done"


@EVERY_VERSION
async def test_interim_responses_after_the_body_async(version: HTTPVersion, pki: Any) -> None:
    async with (
        hints_server(version, pki) as (url, config),
        AsyncClient(config=config, timeout=Timeout(read=0.8, write=5)) as c,
    ):
        assert (await c.post(url, content=b"small")).content == b"done"


part_of_a_head = says(b"HTTP/1.1 200 OK\r\nX-A: ", *[b"a"] * WORDS)


def test_a_stuck_body_before_the_whole_head() -> None:
    """The server says something, but its answer isn't there yet."""
    config = ClientConfig(trust_env=False)
    with (
        raw_server(part_of_a_head) as url,
        SyncClient(config=config, timeout=Timeout(read=5, write=0.6)) as c,
    ):
        start = time.monotonic()
        with pytest.raises(WriteTimeout):
            c.post(url, content=bytes(STUCK))
        assert 0.5 < time.monotonic() - start < 1.4


async def test_a_stuck_body_before_the_whole_head_async() -> None:
    config = ClientConfig(trust_env=False)
    with raw_server(part_of_a_head) as url:
        async with AsyncClient(config=config, timeout=Timeout(read=5, write=0.6)) as c:
            start = time.monotonic()
            with pytest.raises(WriteTimeout):
                await c.post(url, content=bytes(STUCK))
            assert 0.5 < time.monotonic() - start < 1.4


#: What the slow server takes in 2.4 s. Less than its windows, much more than the socket buffers.
STEADY = 15 * MIB


def slowly(conn: socket.socket) -> Iterator[bytes]:
    """What arrives, at that pace however small the pieces are: macOS gives less than asked for."""
    free = 0.0  # when the server is done with what it has
    while data := conn.recv(65536):
        yield data
        # Sleeps may take longer than asked for: that is made up for, unlike a pause of the client.
        free = max(free, time.monotonic() - 0.2) + len(data) / STEADY * 2.4
        if (busy := free - time.monotonic()) > 0.005:
            time.sleep(busy)


def steady_h2(conn: socket.socket) -> None:
    """Opens windows for the whole body at once and takes it slowly from the socket."""
    h2 = H2Connection(H2Configuration(client_side=False))
    values = {
        SettingCodes.INITIAL_WINDOW_SIZE: 2**24,
        SettingCodes.MAX_CONCURRENT_STREAMS: 1000,
        SettingCodes.MAX_HEADER_LIST_SIZE: 2**22,
    }
    h2.local_settings = Settings(client=False, initial_values=values)
    h2.initiate_connection()
    h2.increment_flow_control_window(2**24)
    conn.sendall(h2.data_to_send())
    got = 0
    for data in slowly(conn):
        for event in h2.receive_data(data):
            if isinstance(event, DataReceived):
                got += len(event.data)
            elif isinstance(event, StreamEnded):
                h2.send_headers(event.stream_id, [(":status", "200")])
                h2.send_data(event.stream_id, b"%d" % got, end_stream=True)
        conn.sendall(h2.data_to_send())


#: One thread and so one connection, whatever the client has to do.
H2C = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_2, limits=Limits(pool_shards=1))


def test_a_server_that_takes_a_full_window_slowly() -> None:
    """HTTP/2: the whole body fits the windows, and only the socket tells how far it got."""
    with raw_server(steady_h2) as url, SyncClient(config=H2C, timeout=Timeout(read=10, write=1)) as c:
        start = time.monotonic()
        assert c.post(url, content=bytes(STEADY)).content == b"%d" % STEADY
        assert time.monotonic() - start > 2


async def test_a_server_that_takes_a_full_window_slowly_async() -> None:
    with raw_server(steady_h2) as url:
        async with AsyncClient(config=H2C, timeout=Timeout(read=10, write=1)) as c:
            start = time.monotonic()
            assert (await c.post(url, content=bytes(STEADY))).content == b"%d" % STEADY
            assert time.monotonic() - start > 2


PART = STEADY // 4


def test_uploads_that_share_a_slow_connection() -> None:
    """HTTP/2: a body that waits for its turn isn't stuck."""
    with (
        raw_server(steady_h2) as url,
        SyncClient(config=H2C, timeout=Timeout(read=10, write=1)) as c,
        ThreadPoolExecutor(4) as threads,
    ):
        answers = list(threads.map(lambda _: c.post(url, content=bytes(PART)), range(4)))
        assert [r.status_code for r in answers] == [200] * 4


async def test_uploads_that_share_a_slow_connection_async() -> None:
    with raw_server(steady_h2) as url:
        async with AsyncClient(config=H2C, timeout=Timeout(read=10, write=1)) as c:
            answers = await asyncio.gather(*(c.post(url, content=bytes(PART)) for _ in range(4)))
            assert [r.status_code for r in answers] == [200] * 4


#: Large enough that the server takes the requests in several steps. Not Huffman-coded, which is slow to decode here.
PAD = {"x-pad": "#" * 57344}
#: Heads that take the server two seconds: more than the socket buffers and a write of the client hold.
HEADS = 240
#: Shorter than that, but longer than a pause of a busy machine.
TURN = Timeout(read=10, write=1)


def test_an_upload_behind_many_requests() -> None:
    """HTTP/2: heads go out first. While the server takes them the body waits for its turn, not for a window."""
    with (
        raw_server(steady_h2) as url,
        SyncClient(config=H2C, timeout=TURN) as c,
        ThreadPoolExecutor(HEADS + 1) as threads,
    ):
        upload = threads.submit(c.post, url, content=bytes(STEADY))
        time.sleep(0.5)
        assert [r.status_code for r in threads.map(lambda _: c.get(url, headers=PAD), range(HEADS))] == [200] * HEADS
        assert upload.result().status_code == 200


async def test_an_upload_behind_many_requests_async() -> None:
    with raw_server(steady_h2) as url:
        async with AsyncClient(config=H2C, timeout=TURN) as c:
            upload = asyncio.create_task(c.post(url, content=bytes(STEADY)))
            await asyncio.sleep(0.5)
            answers = await asyncio.gather(*(c.get(url, headers=PAD) for _ in range(HEADS)))
            assert [r.status_code for r in answers] == [200] * HEADS
            assert (await upload).status_code == 200


def test_an_upload_whose_head_waits() -> None:
    """HTTP/2: the heads of earlier requests are on their way, so not even its own is out yet."""
    with (
        raw_server(steady_h2) as url,
        SyncClient(config=H2C, timeout=TURN) as c,
        ThreadPoolExecutor(HEADS) as threads,
    ):
        c.get(url)  # now the client knows that one connection takes them all
        others = [threads.submit(c.get, url, headers=PAD) for _ in range(HEADS)]
        time.sleep(0.2)
        assert c.post(url, content=b"x" * 1000).content == b"1000"
        assert [r.result().status_code for r in others] == [200] * HEADS


async def test_an_upload_whose_head_waits_async() -> None:
    with raw_server(steady_h2) as url:
        async with AsyncClient(config=H2C, timeout=TURN) as c:
            await c.get(url)
            others = [asyncio.create_task(c.get(url, headers=PAD)) for _ in range(HEADS)]
            await asyncio.sleep(0.2)
            assert (await c.post(url, content=b"x" * 1000)).content == b"1000"
            assert [r.status_code for r in await asyncio.gather(*others)] == [200] * HEADS


def busy_h2(conn: socket.socket) -> None:
    """Never returns the connection window, though each stream has a large one. Answers requests without a body."""
    h2 = H2Connection(H2Configuration(client_side=False))
    h2.local_settings = Settings(
        client=False,
        initial_values={SettingCodes.INITIAL_WINDOW_SIZE: 2**24, SettingCodes.MAX_HEADER_LIST_SIZE: 2**22},
    )
    h2.initiate_connection()
    conn.sendall(h2.data_to_send())
    for data in slowly(conn):
        for event in h2.receive_data(data):
            if isinstance(event, RequestReceived) and dict(event.headers)[b":method"] == b"GET":
                h2.send_headers(event.stream_id, [(":status", "200")], end_stream=True)
        conn.sendall(h2.data_to_send())


#: Heads that fill the socket buffer, so that a write takes several steps.
BUSY = 24


def test_a_stuck_body_on_a_busy_connection() -> None:
    """HTTP/2: what the server takes of other requests is nothing of this one."""
    with (
        raw_server(busy_h2) as url,
        SyncClient(config=H2C, timeout=Timeout(read=5, write=0.8, total=6)) as c,
        ThreadPoolExecutor(BUSY + 1) as threads,
    ):

        def upload() -> float:
            start = time.monotonic()
            with pytest.raises(WriteTimeout):
                c.post(url, content=bytes(4 * MIB))
            return time.monotonic() - start

        stuck = threads.submit(upload)
        while not stuck.done():
            time.sleep(0.25)
            assert [r.status_code for r in threads.map(lambda _: c.get(url, headers=PAD), range(BUSY))] == [200] * BUSY
        assert 0.7 < stuck.result() < 1.8


async def test_a_stuck_body_on_a_busy_connection_async() -> None:
    with raw_server(busy_h2) as url:
        async with AsyncClient(config=H2C, timeout=Timeout(read=5, write=0.8, total=6)) as c:

            async def upload() -> float:
                start = time.monotonic()
                with pytest.raises(WriteTimeout):
                    await c.post(url, content=bytes(4 * MIB))
                return time.monotonic() - start

            stuck = asyncio.create_task(upload())
            while not stuck.done():
                await asyncio.sleep(0.25)
                answers = await asyncio.gather(*(c.get(url, headers=PAD) for _ in range(BUSY)))
                assert [r.status_code for r in answers] == [200] * BUSY
            assert 0.7 < await stuck < 1.8
