"""Each client deadline raises its own exception type (from native sub-codes)."""

from __future__ import annotations

import asyncio
import socket
import threading
import time

import pytest
from wirehawk.client import AsyncClient, ClientConfig, Limits, Timeout
from wirehawk.exceptions import PoolTimeout, ReadTimeout
from wirehawk.web import Application, Request, Response, ServerTimeouts


def slow_app() -> Application:
    app = Application()

    @app.get("/slow")
    async def slow(request: Request) -> Response:
        await asyncio.sleep(1.0)
        return Response(text="late")

    return app


async def test_read_timeout(serve):
    cfg = ClientConfig(trust_env=False, timeout=Timeout(connect=5, read=0.2, write=5, pool=5))
    with serve(slow_app()) as srv:
        async with AsyncClient(config=cfg) as c:
            with pytest.raises(ReadTimeout):
                await c.get(srv.url() + "/slow")


def held_app(entered: threading.Event, release: threading.Event) -> Application:
    """``/held`` answers once the test sets ``release`` (``entered`` tells it the request arrived)."""
    app = Application()

    @app.get("/held")
    async def held(request: Request) -> Response:
        entered.set()
        await asyncio.to_thread(release.wait, 10)
        return Response(text="late")

    return app


async def test_pool_timeout(serve):
    entered, release = threading.Event(), threading.Event()
    cfg = ClientConfig(
        trust_env=False,
        # The wait for a connection is bounded by pool + connect.
        timeout=Timeout(connect=0.2, read=5, write=5, pool=0.2),
        limits=Limits(max_connections=1, max_connections_per_host=1),
    )
    with serve(held_app(entered, release)) as srv:
        async with AsyncClient(config=cfg) as c:
            first = asyncio.ensure_future(c.get(srv.url() + "/held"))
            # The first request holds the only connection until released: no timing guess.
            assert await asyncio.to_thread(entered.wait, 10)
            try:
                with pytest.raises(PoolTimeout):
                    await c.get(srv.url() + "/held")
            finally:
                release.set()
            assert (await first).text == "late"


# ------------------------------------------------- write timeouts bound stalls
BIG = 24 * 1024 * 1024


def big_app() -> Application:
    app = Application()

    @app.get("/big")
    async def big(request: Request) -> Response:
        return Response(body=b"x" * BIG)  # one gathered write

    @app.post("/sink")
    async def sink(request: Request) -> Response:
        n = 0
        async for chunk in request.iter_chunks():
            n += len(chunk)
            await asyncio.sleep(0.02)  # a slow consumer: the upload makes steady progress
        return Response(text=str(n))

    return app


def test_server_write_timeout_is_progress_based(serve):
    """A slow but steady reader outlives the write timeout (it bounds stalls only)."""
    with serve(big_app(), timeouts=ServerTimeouts(write=0.4)) as srv:
        port = srv.server.addresses[0].port
        with socket.socket() as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 64 * 1024)
            s.connect(("127.0.0.1", port))
            s.sendall(b"GET /big HTTP/1.1\r\nHost: x\r\n\r\n")
            s.settimeout(5)
            got = 0
            start = time.monotonic()
            while got < BIG:
                data = s.recv(256 * 1024)
                if not data:
                    break
                got += len(data)
                time.sleep(0.002)
            elapsed = time.monotonic() - start
        assert got > BIG, f"connection closed after {got} bytes ({elapsed:.2f}s)"
        assert elapsed > 0.4  # the transfer really took longer than the timeout


async def test_client_write_timeout_is_progress_based(serve):
    # The kernel wakes a blocked writer only once much of its (auto-tuned, MBs)
    # send buffer drained, so even steady progress arrives in bursts of a few
    # hundred ms at this consumer's ~3 MB/s: the timeout leaves room for that.
    cfg = ClientConfig(trust_env=False, timeout=Timeout(connect=5, read=5, write=1.0, pool=5))
    with serve(big_app()) as srv:
        async with AsyncClient(config=cfg) as c:
            start = time.monotonic()
            r = await c.post(srv.url() + "/sink", content=b"y" * (8 * 1024 * 1024))
            assert r.text == str(8 * 1024 * 1024)
            assert time.monotonic() - start > 1.0  # the upload outlived the write timeout
