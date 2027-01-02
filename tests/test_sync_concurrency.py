"""Blocking (plain ``def``) handlers must run concurrently on the worker threads."""

from __future__ import annotations

import asyncio
import itertools
import os
import statistics
import threading
import time
from collections import Counter

import pytest
from wirehawk import _core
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
    pool = _core.WorkerPool(2)
    done = threading.Event()
    got = []
    pool.submit(lambda a, b: (got.append(a + b), done.set()), 1, 2)
    assert done.wait(5)
    pool.stop()
    assert got == [3]


def test_short_jobs_stay_on_few_threads():
    """A burst of short jobs doesn't wake threads that would only fight for the GIL."""
    pool = _core.WorkerPool(16)
    shares = []
    try:
        for _ in range(5):
            ran: list[int] = []
            done = threading.Event()

            def job(last: bool, ran: list[int] = ran, done: threading.Event = done) -> None:
                os.stat("/")  # gives up the GIL for a moment, as many handlers do: whoever waits for it gets it
                ran.append(threading.get_ident())
                if last:
                    done.set()

            for i in range(400):
                pool.submit(job, i == 399)
            assert done.wait(10)
            shares.append(max(Counter(ran).values()) / len(ran))
    finally:
        pool.stop()
    # The best of a few rounds: on a busy machine a pause can look like a job that blocks.
    assert max(shares) > 0.5, shares


def test_jobs_that_began_come_before_new_ones():
    """Jobs that only compute, more than the workers can do at a time: none waits for the GIL while hundreds pass it."""
    pool = _core.WorkerPool(16)
    begun = itertools.count()
    passed: list[int] = []  # by each job: how many began while it ran
    over = threading.Event()
    ended = threading.Semaphore(0)

    def job() -> None:
        mine = next(begun)
        for _ in range(8000):
            pass
        passed.append(next(begun) - mine)
        if over.is_set():
            ended.release()
        else:
            pool.submit(job)

    shares = []
    try:
        for _ in range(3):  # on a busy machine one of them may be off
            over.clear()
            passed.clear()
            for _ in range(48):
                pool.submit(job)
            time.sleep(0.5)
            over.set()
            for _ in range(48):
                assert ended.acquire(timeout=10)
            shares.append(sum(n > 100 for n in passed) / len(passed))
            if shares[-1] < 0.004:  # without that order it is above 0.01
                return
    finally:
        pool.stop()
    raise AssertionError(shares)


@pytest.mark.parametrize("workers", [1, 16])
def test_blocking_jobs_get_their_threads(workers):
    """Each round needs every worker at once, also right after the round before."""
    pool = _core.WorkerPool(workers)
    try:
        for _ in range(50):
            barrier = threading.Barrier(workers + 1)
            for _ in range(workers):
                pool.submit(barrier.wait, 10)
            barrier.wait(10)
    finally:
        pool.stop()


@pytest.mark.parametrize("workers", [1, 2, 8])
def test_no_job_is_left_behind(workers):
    """Jobs that come just as the workers go to sleep: each one runs, without another one to wake them."""
    pool = _core.WorkerPool(workers)
    try:
        for _ in range(3000):
            done = threading.Event()
            pool.submit(done.set)
            assert done.wait(5)
    finally:
        pool.stop()


@pytest.mark.parametrize("pause", [0, 0.0003])
def test_jobs_run_next_to_held_workers(pause):
    """Workers that are held for long, as by a WebSocket in a ``def`` handler, don't hide that others are needed."""
    pool = _core.WorkerPool(4)
    release = threading.Event()
    try:
        for _ in range(2):
            pool.submit(release.wait)
        for i in range(1000):
            done = threading.Event()
            pool.submit(done.set)
            assert done.wait(5), f"job {i} never ran"
            if pause:
                time.sleep(pause)
    finally:
        release.set()
        pool.stop()


def test_a_burst_of_blocking_jobs_has_its_workers_soon():
    pool = _core.WorkerPool(16)
    took = []
    try:
        for _ in range(20):
            barrier = threading.Barrier(17)
            start = time.perf_counter()
            for _ in range(16):
                pool.submit(barrier.wait, 10)
            barrier.wait(10)
            took.append(time.perf_counter() - start)
            time.sleep(0.005)  # all asleep again
    finally:
        pool.stop()
    # About half a millisecond. One worker per millisecond would take 15.
    assert min(took) < 0.01, took


@pytest.mark.timeout(60)  # four rounds take longer than 10 s on a busy macOS runner
def test_short_jobs_in_a_burst_do_not_delay_its_blocking_ones():
    pool = _core.WorkerPool(20)

    def burst(short: int) -> float:
        """When the last of 20 blocking jobs starts, with ``short`` jobs before each one."""
        started: list[float] = []
        ended = threading.Semaphore(0)

        def blocking() -> None:
            started.append(time.perf_counter())
            time.sleep(0.02)
            ended.release()

        start = time.perf_counter()
        for _ in range(20):
            for _ in range(short):
                pool.submit(lambda: None)
            pool.submit(blocking)
        for _ in range(20):
            assert ended.acquire(timeout=10)
        time.sleep(0.003)  # all asleep again
        return max(started) - start

    ratios = []
    try:
        for _ in range(4):  # on a busy machine one of them may be off
            pairs = [(burst(1), burst(0)) for _ in range(30)]
            ratios.append(statistics.median(a for a, _ in pairs) / statistics.median(b for _, b in pairs))
            if ratios[-1] < 1.5:
                return
    finally:
        pool.stop()
    pytest.fail(f"short jobs broke the chain that wakes the workers: {ratios}")
