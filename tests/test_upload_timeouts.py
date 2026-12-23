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
from typing import Any

import pytest
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived, StreamEnded
from h2.settings import SettingCodes, Settings
from wirehawk import ReadTimeout, TotalTimeout, WriteTimeout
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient, Timeout
from wirehawk.web import Application, AsyncRequest, AsyncStreamResponse, Response, ServerLimits

VERSIONS = [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2, HTTPVersion.HTTP_3]
IDS = ["h1", "h2", "h3"]
MIB = 1024 * 1024
#: Beyond the flow-control windows and the socket buffers.
STUCK = 64 * MIB
SLOW = 24 * MIB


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
        c.stream("POST", url + "/echo", content=bytes(STUCK)) as r,
    ):
        time.sleep(1.5)
        assert sum(len(chunk) for chunk in r.iter_bytes()) == STUCK


async def test_a_slow_caller_while_the_body_goes_out_async(target: tuple[str, ClientConfig]) -> None:
    url, config = target
    async with (
        AsyncClient(config=config, timeout=Timeout(read=0.5, write=0.5)) as c,
        c.stream("POST", url + "/echo", content=bytes(STUCK)) as r,
    ):
        await asyncio.sleep(1.5)
        n = 0
        async for chunk in r.iter_bytes():
            n += len(chunk)
        assert n == STUCK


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
async def stop_sending_server(pki: Any) -> AsyncIterator[tuple[str, ClientConfig]]:
    """Answers the head of every HTTP/3 request with STOP_SENDING, and says nothing more."""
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
                    self._quic.stop_stream(ev.stream_id, 0x100)
            self.transmit()

    quic = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    quic.load_cert_chain(pki.server_cert, pki.server_key)
    srv = await quic_serve("127.0.0.1", 0, configuration=quic, create_protocol=Server)
    config = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_3, http3=True, tls=pki.client_tls())
    try:
        yield f"https://localhost:{srv._transport.get_extra_info('sockname')[1]}/", config
    finally:
        srv.close()


@CONTENT
async def test_a_server_that_wants_no_more_of_the_body(pki: Any, generator: bool) -> None:
    """HTTP/3 STOP_SENDING: the rest never goes out, so only ``read`` counts."""

    def run(url: str, config: ClientConfig) -> None:
        with SyncClient(config=config, timeout=Timeout(read=0.6, write=4)) as c:
            start = time.monotonic()
            with pytest.raises(ReadTimeout):
                c.post(url, content=late_chunks_sync() if generator else bytes(STUCK))
            assert 0.5 < time.monotonic() - start < 2.5

    async with stop_sending_server(pki) as (url, config):
        await asyncio.to_thread(run, url, config)


@CONTENT
async def test_a_server_that_wants_no_more_of_the_body_async(pki: Any, generator: bool) -> None:
    async with (
        stop_sending_server(pki) as (url, config),
        AsyncClient(config=config, timeout=Timeout(read=0.6, write=4)) as c,
    ):
        start = time.monotonic()
        with pytest.raises(ReadTimeout):
            await c.post(url, content=late_chunks() if generator else bytes(STUCK))
        assert 0.5 < time.monotonic() - start < 2.5


@contextlib.contextmanager
def raw_server(run: Callable[[socket.socket], None]) -> Iterator[str]:
    """A server for one connection with a small receive buffer."""
    with socket.socket() as ls:
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        ls.bind(("127.0.0.1", 0))
        ls.listen(1)

        def serve() -> None:
            conn, _ = ls.accept()
            with conn, contextlib.suppress(OSError):
                run(conn)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        yield f"http://127.0.0.1:{ls.getsockname()[1]}/"
        thread.join(5)


INTERIM = pytest.mark.parametrize(
    "said", [b"HTTP/1.1 103 Early Hints\r\n\r\n", b"HTTP/1.1 200 OK\r\nConte"], ids=["103", "part"]
)


def says(said: bytes) -> Callable[[socket.socket], None]:
    def run(conn: socket.socket) -> None:
        conn.recv(1000)
        time.sleep(0.2)
        conn.sendall(said)
        time.sleep(1.8)

    return run


@INTERIM
def test_a_stuck_body_before_the_whole_head(said: bytes) -> None:
    """The server said something, but its answer isn't there yet."""
    config = ClientConfig(trust_env=False)
    with raw_server(says(said)) as url, SyncClient(config=config, timeout=Timeout(read=5, write=0.6)) as c:
        with pytest.raises(WriteTimeout):
            c.post(url, content=bytes(STUCK))


@INTERIM
async def test_a_stuck_body_before_the_whole_head_async(said: bytes) -> None:
    config = ClientConfig(trust_env=False)
    with raw_server(says(said)) as url:
        async with AsyncClient(config=config, timeout=Timeout(read=5, write=0.6)) as c:
            with pytest.raises(WriteTimeout):
                await c.post(url, content=bytes(STUCK))


#: What the slow server takes, 64 KiB every 10 ms: over 2.4 s. Less than its windows, much more than the socket buffers.
STEADY = 15 * MIB


def steady_h2(conn: socket.socket) -> None:
    """Opens windows for the whole body at once and takes it slowly from the socket."""
    h2 = H2Connection(H2Configuration(client_side=False))
    h2.local_settings = Settings(client=False, initial_values={SettingCodes.INITIAL_WINDOW_SIZE: 2**24})
    h2.initiate_connection()
    h2.increment_flow_control_window(2**24)
    conn.sendall(h2.data_to_send())
    got = 0
    while data := conn.recv(65536):
        for event in h2.receive_data(data):
            if isinstance(event, DataReceived):
                got += len(event.data)
            elif isinstance(event, StreamEnded):
                h2.send_headers(event.stream_id, [(":status", "200")])
                h2.send_data(event.stream_id, b"%d" % got, end_stream=True)
        conn.sendall(h2.data_to_send())
        time.sleep(0.01)


H2C = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_2)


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


async def test_uploads_that_share_a_slow_connection() -> None:
    """HTTP/2: a body that waits for its turn isn't stuck."""
    timeout = Timeout(read=10, write=1)
    with raw_server(steady_h2) as url:
        async with AsyncClient(config=H2C, timeout=timeout) as c:
            part = STEADY // 4
            answers = await asyncio.gather(*(c.post(url, content=bytes(part)) for _ in range(4)))
            assert [r.status_code for r in answers] == [200] * 4
