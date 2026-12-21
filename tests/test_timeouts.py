"""Each client deadline raises its own exception type (from native sub-codes)."""

from __future__ import annotations

import asyncio
import socket
import threading
import time

import pytest
from wirehawk.client import AsyncClient, ClientConfig, Limits, Timeout
from wirehawk.exceptions import PoolTimeout, ReadTimeout
from wirehawk.web import Application, AsyncRequest, Response, ServerTimeouts


def slow_app() -> Application:
    app = Application()

    @app.get("/slow")
    async def slow(request: AsyncRequest) -> Response:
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
    async def held(request: AsyncRequest) -> Response:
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
# Both sides of a transfer are paced by bytes, not by sleeps per recv()/chunk:
# how much one call moves depends on kernel buffer sizes, so per-call sleeps
# made the duration (the tests' precondition) vary between machines. Paced,
# a transfer lasts at least size / rate, however slow or fast the runner.
BIG = 24 * 1024 * 1024
UPLOAD = 16 * 1024 * 1024
# Rates: slow enough that the transfers last several write timeouts, fast
# enough that a writer blocked on a full socket buffer (Linux and macOS
# auto-tune them to a few MiB, and the kernel wakes the writer only when much
# of it drained) still sees progress well within the timeout.
DOWNLOAD_RATE = 16 * 1024 * 1024  # bytes/s: 24 MiB take >= 1.5 s, write timeout 0.5 s
UPLOAD_RATE = 8 * 1024 * 1024  # bytes/s: 16 MiB take >= 2 s, write timeout 1 s


def _pace(start: float, done: int, rate: int) -> float:
    """Seconds to wait so that ``done`` bytes took at least ``done / rate`` since ``start``."""
    return max(0.0, start + done / rate - time.monotonic())


def big_app() -> Application:
    app = Application()

    @app.get("/big")
    async def big(request: AsyncRequest) -> Response:
        return Response(body=b"x" * BIG)  # one gathered write

    @app.post("/sink")
    async def sink(request: AsyncRequest) -> Response:
        n = 0
        start = time.monotonic()
        async for chunk in request.iter_chunks():
            n += len(chunk)
            await asyncio.sleep(_pace(start, n, UPLOAD_RATE))  # a slow, steady consumer
        return Response(text=str(n))

    return app


def test_server_write_timeout_is_progress_based(serve):
    """A slow but steady reader outlives the write timeout (it bounds stalls only)."""
    with serve(big_app(), timeouts=ServerTimeouts(write=0.5)) as srv:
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
                time.sleep(_pace(start, got, DOWNLOAD_RATE))
            elapsed = time.monotonic() - start
        assert got > BIG, f"connection closed after {got} bytes ({elapsed:.2f}s)"
        assert elapsed >= BIG / DOWNLOAD_RATE - 0.1  # paced: it outlived the 0.5 s timeout


async def test_client_write_timeout_is_progress_based(serve):
    cfg = ClientConfig(trust_env=False, timeout=Timeout(connect=5, read=10, write=1.0, pool=5))
    with serve(big_app()) as srv:
        async with AsyncClient(config=cfg) as c:
            start = time.monotonic()
            r = await c.post(srv.url() + "/sink", content=b"y" * UPLOAD)
            assert r.text == str(UPLOAD)
            # Paced: the upload outlived the 1 s write timeout. It is larger
            # than the client's send plus the server's receive buffer, so the
            # client's writes really blocked.
            assert time.monotonic() - start >= UPLOAD / UPLOAD_RATE - 0.1
