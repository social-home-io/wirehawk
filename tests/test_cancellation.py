"""asyncio cancellation reaches the native operations (requests, reads, WebSocket receives)."""

from __future__ import annotations

import asyncio
import threading
import time

import pytest
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, Limits
from wirehawk.web import Application, AsyncRequest, AsyncStreamResponse, Response, StreamResponse


def make_app() -> Application:
    app = Application()
    fast_started = asyncio.Event()

    @app.get("/slow")
    async def slow(request: AsyncRequest) -> Response:
        # Hold the slot until the next request reaches the server.
        await asyncio.wait_for(fast_started.wait(), 3)
        return Response(text="late")

    @app.get("/fast")
    async def fast(request: AsyncRequest) -> Response:
        fast_started.set()
        return Response(text="ok")

    @app.get("/trickle")
    async def trickle(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        for i in range(3):
            await asyncio.sleep(0.3)
            await resp.write(b"chunk%d;" % i)
        await resp.write_eof()
        return resp

    @app.post("/twice")
    async def twice(request: AsyncRequest) -> Response:
        # Two reads at once: one gets the chunk, the other the native error;
        # never the same chunk twice.
        ch = request._channel
        got = await asyncio.gather(ch.read(), ch.read(), return_exceptions=True)
        return Response(text=" ".join(type(g).__name__ if isinstance(g, BaseException) else g.decode() for g in got))

    @app.websocket("/ws")
    async def ws_late(request: AsyncRequest) -> None:
        ws = await request.websocket()
        await asyncio.sleep(0.4)
        await ws.send_text("one")
        await ws.send_text("two")
        async for _ in ws:
            pass

    return app


def _inflight(c: AsyncClient) -> int:
    return sum(p.inflight for group in c._pool._groups.values() for p in group.pools)


async def _wait_idle(c: AsyncClient) -> None:
    for _ in range(100):
        if _inflight(c) == 0:
            return
        await asyncio.sleep(0.01)
    raise AssertionError(f"{_inflight(c)} request(s) still in flight")


async def _check_cancel_frees_slot(c: AsyncClient, base: str, version: str) -> None:
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(c.get(base + "/slow"), 0.2)
    await _wait_idle(c)
    start = time.perf_counter()
    r = await c.get(base + "/fast")
    assert r.text == "ok" and r.http_version == version
    # Not queued behind the abandoned request.
    assert time.perf_counter() - start < 1.0
    assert _inflight(c) == 0


async def test_cancelled_request_frees_pool_slot_http1(serve):
    cfg = ClientConfig(trust_env=False, limits=Limits(max_connections=1))
    with serve(make_app()) as srv:
        async with AsyncClient(config=cfg) as c:
            await _check_cancel_frees_slot(c, srv.url(), "HTTP/1.1")


async def test_cancelled_request_resets_stream_http2(serve, pki):
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), limits=Limits(max_connections=1))
    with serve(make_app(), tls=pki.server_tls()) as srv:
        async with AsyncClient(config=cfg) as c:
            await _check_cancel_frees_slot(c, srv.url(host="localhost"), "HTTP/2")


async def test_cancelled_request_resets_stream_http3(serve, pki):
    cfg = ClientConfig(
        trust_env=False,
        tls=pki.client_tls(),
        http3=True,
        http_version=HTTPVersion.HTTP_3,
        limits=Limits(max_connections=1),
    )
    with serve(make_app(), tls=pki.server_tls(), http3=True) as srv:
        async with AsyncClient(config=cfg) as c:
            await _check_cancel_frees_slot(c, srv.url(host="localhost"), "HTTP/3")


async def test_cancel_while_waiting_for_a_connection(serve):
    cfg = ClientConfig(trust_env=False, limits=Limits(max_connections=1))
    with serve(make_app()) as srv:
        async with AsyncClient(config=cfg) as c:
            busy = asyncio.create_task(c.get(srv.url() + "/slow"))
            await asyncio.sleep(0.1)
            # Queued behind `busy` (one connection): cancelled while waiting.
            with pytest.raises(TimeoutError):
                await asyncio.wait_for(c.get(srv.url() + "/fast"), 0.2)
            busy.cancel()
            with pytest.raises(asyncio.CancelledError):
                await busy
            await _wait_idle(c)
            assert (await c.get(srv.url() + "/fast")).text == "ok"


async def test_cancelled_stream_read_releases_connection(serve):
    release = threading.Event()
    app = make_app()

    @app.get("/held-body")
    async def held_body(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        await asyncio.to_thread(release.wait, 30)  # no body until the test is done
        await resp.write(b"late")
        return resp

    cfg = ClientConfig(trust_env=False, limits=Limits(max_connections=1))
    with serve(app) as srv:
        try:
            async with AsyncClient(config=cfg) as c:
                async with c.stream("GET", srv.url() + "/held-body") as r:
                    with pytest.raises(TimeoutError):  # no chunk can arrive: no timing guess
                        await asyncio.wait_for(anext(r.iter_bytes()), 0.1)
                    assert r._stream is None  # abandoned natively right away
                # The only connection is free again while /held-body still holds
                # its response open: without the release this waits for the pool.
                assert (await asyncio.wait_for(c.get(srv.url() + "/fast"), 10)).text == "ok"
        finally:
            release.set()


async def test_concurrent_body_reads_do_not_share_a_chunk(serve):
    with serve(make_app()) as srv:
        async with AsyncClient(config=ClientConfig(trust_env=False)) as c:
            r = await c.post(srv.url() + "/twice", content=b"body")
            assert r.text.split(" ").count("body") == 1, r.text


async def test_websocket_receive_timeout_loses_no_message(serve):
    with serve(make_app()) as srv:
        async with AsyncClient(config=ClientConfig(trust_env=False)) as c:
            ws = await c.websocket(srv.url().replace("http", "ws") + "/ws")
            with pytest.raises(TimeoutError):
                await asyncio.wait_for(ws.receive(), 0.1)
            assert await ws.receive_text() == "one"
            assert await ws.receive_text() == "two"
            await ws.close()


async def test_websocket_connect_cancel(serve):
    with serve(make_app()) as srv:
        async with AsyncClient(config=ClientConfig(trust_env=False)) as c:
            task = asyncio.create_task(c.websocket(srv.url().replace("http", "ws") + "/ws"))
            await asyncio.sleep(0)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            ws = await c.websocket(srv.url().replace("http", "ws") + "/ws")
            assert await ws.receive_text() == "one"
            await ws.close()


def test_worker_pool_refuses_jobs_after_stop() -> None:
    # The dispatcher relies on this to fail the exchange instead of
    # dropping it (a silently dropped job leaves the client hanging).
    from wirehawk import _core
    from wirehawk.exceptions import ConnectionClosedError

    pool = _core.WorkerPool(1)
    ran: list[int] = []
    pool.stop()
    with pytest.raises(ConnectionClosedError, match="worker pool is stopped"):
        pool.submit(ran.append, 1)
    assert ran == []
