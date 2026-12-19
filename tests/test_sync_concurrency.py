"""Blocking (plain ``def``) handlers must run concurrently on the worker threads."""

from __future__ import annotations

import asyncio
import threading
import time

import pytest

from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion
from wirehawk.web import Application, ExecutionMode, Response, SyncRequest


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
async def test_blocking_handlers_overlap(serve, mode):
    app = Application()
    active = 0
    peak = 0
    lock = threading.Lock()

    @app.get("/sleep")
    def sleep(request: SyncRequest) -> Response:
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        time.sleep(0.3)
        with lock:
            active -= 1
        return Response(text="ok")

    cfg = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)
    with serve(app, mode=mode) as srv:
        async with AsyncClient(config=cfg, base_url=srv.url()) as c:
            for n in (1, 2, 8):  # small bursts are the hard case for wake heuristics
                start = time.perf_counter()
                rs = await asyncio.gather(*(c.get("/sleep") for _ in range(n)))
                elapsed = time.perf_counter() - start
                assert all(r.status_code == 200 for r in rs)
                assert elapsed < 0.55, f"{n} blocking requests took {elapsed:.2f}s (serialized?)"
    assert peak >= 8


def test_worker_pool_submit():
    from wirehawk import _core

    pool = _core.WorkerPool(2)
    done = threading.Event()
    got = []
    pool.submit(lambda a, b: (got.append(a + b), done.set()), 1, 2)
    assert done.wait(5)
    pool.stop()
    assert got == [3]
