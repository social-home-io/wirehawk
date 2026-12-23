"""Which timeout bounds a request with a body, on every protocol.

While the body goes out a stall may last for ``write``, or for the longer one of
``read`` and ``write`` once the server has answered. After the body only ``read``
counts.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator, Iterator
from typing import Any

import pytest
from wirehawk import ReadTimeout
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient, Timeout
from wirehawk.web import Application, AsyncRequest, AsyncStreamResponse, Response, ServerLimits

VERSIONS = [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2, HTTPVersion.HTTP_3]
IDS = ["h1", "h2", "h3"]
MIB = 1024 * 1024
#: Beyond the flow-control windows and the socket buffers.
STUCK = 64 * MIB
SLOW = 24 * MIB


def make_app() -> Application:
    app = Application()

    @app.post("/silent")
    async def silent(request: AsyncRequest) -> Response:
        await request.read()
        await asyncio.sleep(4)
        return Response(text="late")

    @app.post("/stuck")
    async def stuck(request: AsyncRequest) -> AsyncStreamResponse:
        """Answers once the upload is stuck, and never reads it."""
        await asyncio.sleep(0.3)
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        await resp.write(b"first")
        await asyncio.sleep(4)
        return resp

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
    with serve(make_app(), tls=pki.server_tls() if h3 else None, http3=h3, limits=limits) as srv:
        yield srv.url(host="localhost"), config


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


@pytest.mark.parametrize(("read", "write"), [(0.5, 1.6), (1.6, 0.8)])
def test_an_answer_while_the_body_is_stuck(target: tuple[str, ClientConfig], read: float, write: float) -> None:
    """The longer one of the two holds, also if the answer comes after the last byte that went out."""
    url, config = target
    with (
        SyncClient(config=config, timeout=Timeout(read=read, write=write)) as c,
        c.stream("POST", url + "/stuck", content=bytes(STUCK)) as r,
    ):
        start = time.monotonic()
        chunks = r.iter_bytes()
        assert next(chunks) == b"first"
        with pytest.raises(ReadTimeout):
            next(chunks)
        assert 1.3 < time.monotonic() - start < 3


@pytest.mark.parametrize("early", ["early", "late"])
def test_a_server_that_takes_the_body_slowly(target: tuple[str, ClientConfig], early: str) -> None:
    """Every part it takes counts as life, before its answer and after it."""
    url, config = target
    with SyncClient(config=config, timeout=Timeout(read=0.8, write=0.8)) as c:
        start = time.monotonic()
        with c.stream("POST", f"{url}/slow/{early}", content=bytes(SLOW)) as r:
            out = r.read()
        assert time.monotonic() - start > 1.2
    assert out.endswith(b"%d" % SLOW)
