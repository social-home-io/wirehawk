"""Which timeout bounds a request with a body, on every protocol.

While the body goes out a stall may last for ``write``, or for the longer one of
``read`` and ``write`` once the server has answered. After the body only ``read``
counts.
"""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import AsyncIterator, Iterator
from typing import Any

import pytest
from wirehawk import ReadTimeout, WriteTimeout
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
            if n >= pause:
                pause += MIB
                await asyncio.sleep(0.08)
        if not resp.prepared:
            await resp.prepare(request)
        await resp.write(b"%d" % n)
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


ANSWERED = pytest.mark.parametrize(("read", "write"), [(0.5, 1.6), (1.6, 0.8), (0, 1.6)])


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


async def test_a_server_that_wants_no_more_of_the_body(pki: Any) -> None:
    """HTTP/3 STOP_SENDING: the rest never goes out, so only ``read`` counts."""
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
    url = f"https://localhost:{srv._transport.get_extra_info('sockname')[1]}/"
    config = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_3, http3=True, tls=pki.client_tls())
    try:
        async with AsyncClient(config=config, timeout=Timeout(read=0.5, write=4)) as c:
            start = time.monotonic()
            with pytest.raises(ReadTimeout):
                await c.post(url, content=bytes(STUCK))
            assert 0.4 < time.monotonic() - start < 2.5
    finally:
        srv.close()
