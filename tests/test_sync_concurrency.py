"""Blocking (plain ``def``) handlers must run concurrently on the worker threads."""

from __future__ import annotations

import asyncio
import threading

import pytest
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion
from wirehawk.web import Application, ExecutionMode, Response, SyncRequest


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
async def test_blocking_handlers_overlap(serve, mode):
    """Every burst of n blocking requests runs n handlers at once (no wall-clock bounds).

    Each handler waits at a barrier for the rest of its burst: if the server
    serialised them (or failed to wake a worker), the barrier times out and
    the request fails.
    """
    app = Application()
    barrier = threading.Barrier(1)

    @app.get("/sleep")
    def sleep(request: SyncRequest) -> Response:
        barrier.wait(timeout=30)
        return Response(text="ok")

    cfg = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)
    # Size the pool for the largest burst: the default (cpu + 4) is 7 on a 3-core runner.
    with serve(app, mode=mode, handler_threads=8) as srv:
        async with AsyncClient(config=cfg, base_url=srv.url()) as c:
            for n in (1, 2, 8):  # small bursts are the hard case for wake heuristics
                barrier = threading.Barrier(n)
                rs = await asyncio.gather(*(c.get("/sleep") for _ in range(n)))
                assert [r.status_code for r in rs] == [200] * n, f"burst of {n} did not overlap"


def test_worker_pool_submit():
    from wirehawk import _core

    pool = _core.WorkerPool(2)
    done = threading.Event()
    got = []
    pool.submit(lambda a, b: (got.append(a + b), done.set()), 1, 2)
    assert done.wait(5)
    pool.stop()
    assert got == [3]
