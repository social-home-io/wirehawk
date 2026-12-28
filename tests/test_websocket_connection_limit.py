"""A WebSocket counts towards the client's connection limits until its handshake is over."""

from __future__ import annotations

import asyncio
import contextlib
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import pytest
from test_pool_spread import queued
from test_proxy_response import FORMS, proxied
from wirehawk import ConnectionClosedError, PoolTimeout, ReadTimeout, TransportError, WebSocketHandshakeError
from wirehawk.client import AsyncClient, ClientConfig, Limits, SyncClient, Timeout
from wirehawk.web import Application, AsyncRequest, AsyncStreamResponse, Response

LIMITS = pytest.mark.parametrize(
    "limits", [{"max_connections_per_host": 2}, {"max_connections": 2}], ids=["host", "all"]
)
LIMIT = pytest.mark.parametrize("limit", ["max_connections", "max_connections_per_host"])
SHARDS = pytest.mark.parametrize("shards", [1, 2])


@dataclass
class Gated:
    """A server that answers a handshake to ``/slow``, or ends ``/hold``, when the test says so."""

    srv: Any = None
    gate: threading.Event = field(default_factory=threading.Event)
    ongoing: int = 0  # handshakes that wait for the gate
    most: int = 0
    open: int = 0  # WebSockets of ``/slow``
    seen: list[str] = field(default_factory=list)  # what arrived, in order

    def url(self, path: str) -> str:
        return str(self.srv.url()) + path

    def config(self, limits: dict[str, int], shards: int = 1, pool: float = 8, read: float = 8) -> ClientConfig:
        return ClientConfig(
            trust_env=False,
            io_threads=shards,
            limits=Limits(pool_shards=shards, **limits),
            timeout=Timeout(pool=pool, read=read),
        )


@pytest.fixture
def gated(serve: Any) -> Iterator[Gated]:
    app, state = Application(), Gated()

    async def wait() -> None:
        while not state.gate.is_set():
            await asyncio.sleep(0.002)

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        state.seen.append(request.query_string)
        return Response(text="ok")

    @app.get("/hold")
    async def hold(request: AsyncRequest) -> AsyncStreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        await resp.write(b"a")
        await wait()
        return resp

    @app.websocket("/ws")
    async def ws(request: AsyncRequest) -> None:
        state.seen.append(request.query_string)
        async for message in (socket := await request.websocket()):
            await socket.send_text(message.data)

    @app.websocket("/slow")
    async def slow(request: AsyncRequest) -> None:
        state.ongoing += 1
        state.most = max(state.most, state.ongoing)
        try:
            await wait()
        finally:
            state.ongoing -= 1
        state.open += 1
        try:
            async for _ in await request.websocket():
                pass
        finally:
            state.open -= 1

    @app.get("/refused")
    async def refused(request: AsyncRequest) -> Response:
        return Response(text="no", status=403)

    with serve(app) as state.srv:
        try:
            yield state
        finally:
            state.gate.set()


def connections(c: AsyncClient | SyncClient) -> int:
    return sum(p.connection_count for p in c._pool._groups[None].pools)


def waiting(c: AsyncClient | SyncClient) -> int:
    """Requests and handshakes that were not answered yet."""
    return sum(p.inflight for p in c._pool._groups[None].pools) + queued(c)


def until(condition: Callable[[], bool]) -> None:
    end = time.monotonic() + 8
    while not condition():
        assert time.monotonic() < end
        time.sleep(0.002)


async def until_async(condition: Callable[[], bool]) -> None:
    async with asyncio.timeout(8):
        while not condition():
            await asyncio.sleep(0.002)


@LIMITS
@SHARDS
def test_a_burst_keeps_the_limit_sync(gated, limits, shards):
    with SyncClient(config=gated.config(limits, shards)) as c, ThreadPoolExecutor(7) as pool:
        calls = [pool.submit(c.websocket, gated.url("/slow")) for _ in range(7)]
        until(lambda: gated.ongoing == 2 and waiting(c) == 7)
        assert connections(c) == 2
        gated.gate.set()
        sockets = [call.result(8) for call in calls]  # more than the limit: open ones don't count
        assert gated.most == 2
        until(lambda: connections(c) == 0)
        assert c.get(gated.url("/")).text == "ok"
        assert not any(ws.closed for ws in sockets)


@LIMITS
@SHARDS
async def test_a_burst_keeps_the_limit_async(gated, limits, shards):
    async with AsyncClient(config=gated.config(limits, shards)) as c, asyncio.TaskGroup() as tasks:
        calls = [tasks.create_task(c.websocket(gated.url("/slow"))) for _ in range(7)]
        await until_async(lambda: gated.ongoing == 2 and waiting(c) == 7)
        assert connections(c) == 2
        gated.gate.set()
        sockets = [await call for call in calls]
        assert gated.most == 2
        await until_async(lambda: connections(c) == 0)
        assert (await c.get(gated.url("/"))).text == "ok"
        assert not any(ws.closed for ws in sockets)


@LIMIT
@SHARDS
def test_waits_for_a_connection_sync(gated, limit, shards):
    """In the order they came, together with the requests."""
    with SyncClient(config=gated.config({limit: shards}, shards)) as c, ThreadPoolExecutor(4) as pool:
        streams = [c.stream("GET", gated.url("/hold")) for _ in range(shards)]
        for s in streams:
            s.__enter__()
        calls = []
        for i, path in enumerate(["/?0", "/ws?1", "/?2", "/ws?3"]):
            calls.append(pool.submit(c.websocket if "ws" in path else c.get, gated.url(path)))
            until(lambda n=i + 1: waiting(c) == n)
        time.sleep(0.05)
        assert gated.seen == []
        streams[0].__exit__(None, None, None)  # one connection is free: one after the other
        for call in calls:
            call.result(8)
        assert gated.seen == ["0", "1", "2", "3"]
        gated.gate.set()
        for s in streams[1:]:
            s.__exit__(None, None, None)


@LIMIT
@SHARDS
async def test_waits_for_a_connection_async(gated, limit, shards):
    async with AsyncClient(config=gated.config({limit: shards}, shards)) as c, asyncio.TaskGroup() as tasks:
        streams = [c.stream("GET", gated.url("/hold")) for _ in range(shards)]
        for s in streams:
            await s.__aenter__()
        calls: list[asyncio.Task[Any]] = []
        for i, path in enumerate(["/?0", "/ws?1", "/?2", "/ws?3"]):
            calls.append(tasks.create_task((c.websocket if "ws" in path else c.get)(gated.url(path))))
            await until_async(lambda n=i + 1: waiting(c) == n)
        await asyncio.sleep(0.05)
        assert gated.seen == []
        await streams[0].__aexit__(None, None, None)
        for call in calls:
            await call
        assert gated.seen == ["0", "1", "2", "3"]
        gated.gate.set()
        for s in streams[1:]:
            await s.__aexit__(None, None, None)


@LIMIT
def test_fresh_connection_keeps_its_turn_sync(gated, limit):
    with SyncClient(config=gated.config({limit: 1})) as c, ThreadPoolExecutor(3) as pool:
        with c.stream("GET", gated.url("/hold")):
            calls = []
            for i in range(3):
                calls.append(pool.submit(c.get, gated.url(f"/?{i}"), fresh_connection=i == 1))
                until(lambda n=i + 1: waiting(c) == n)
        for call in calls:
            call.result(8)
        assert gated.seen == ["0", "1", "2"]


@LIMIT
async def test_fresh_connection_keeps_its_turn_async(gated, limit):
    async with AsyncClient(config=gated.config({limit: 1})) as c, asyncio.TaskGroup() as tasks:
        async with c.stream("GET", gated.url("/hold")):
            calls = []
            for i in range(3):
                calls.append(tasks.create_task(c.get(gated.url(f"/?{i}"), fresh_connection=i == 1)))
                await until_async(lambda n=i + 1: waiting(c) == n)
        for call in calls:
            await call
        assert gated.seen == ["0", "1", "2"]


@SHARDS
def test_pool_timeout_sync(gated, shards):
    cfg = gated.config({"max_connections": shards}, shards, pool=0.1)
    with SyncClient(config=cfg) as c, ThreadPoolExecutor(shards) as pool:
        calls = [pool.submit(c.websocket, gated.url("/slow")) for _ in range(shards)]
        until(lambda: gated.ongoing == shards)
        with pytest.raises(PoolTimeout):
            c.websocket(gated.url("/ws"))
        with pytest.raises(PoolTimeout):  # a request waits for a handshake as well
            c.get(gated.url("/"))
        gated.gate.set()
        for call in calls:
            call.result(8)
        c.websocket(gated.url("/ws"))


@SHARDS
async def test_pool_timeout_async(gated, shards):
    cfg = gated.config({"max_connections": shards}, shards, pool=0.1)
    async with AsyncClient(config=cfg) as c, asyncio.TaskGroup() as tasks:
        calls = [tasks.create_task(c.websocket(gated.url("/slow"))) for _ in range(shards)]
        await until_async(lambda: gated.ongoing == shards)
        with pytest.raises(PoolTimeout):
            await c.websocket(gated.url("/ws"))
        with pytest.raises(PoolTimeout):
            await c.get(gated.url("/"))
        gated.gate.set()
        for call in calls:
            await call
        await c.websocket(gated.url("/ws"))


def test_an_idle_connection_makes_room_sync(gated):
    with SyncClient(config=gated.config({"max_connections": 1})) as c:
        c.get(gated.url("/"))
        assert connections(c) == 1
        ws = c.websocket(gated.url("/ws"))
        until(lambda: connections(c) == 0)
        ws.send_text("a")
        assert ws.receive_text(timeout=8) == "a"


async def test_an_idle_connection_makes_room_async(gated):
    async with AsyncClient(config=gated.config({"max_connections": 1})) as c:
        await c.get(gated.url("/"))
        assert connections(c) == 1
        ws = await c.websocket(gated.url("/ws"))
        await until_async(lambda: connections(c) == 0)
        await ws.send_text("a")
        assert await ws.receive_text(timeout=8) == "a"


def test_a_failed_handshake_gives_its_place_back_sync(gated, refused_port):
    with SyncClient(config=gated.config({"max_connections": 1}, read=0.2)) as c:
        for path, error in [("/refused", WebSocketHandshakeError), ("/slow", ReadTimeout), ("/ws", None)]:
            if error is None:
                c.websocket(gated.url(path))
                continue
            with pytest.raises(error):
                c.websocket(gated.url(path))
            assert c.get(gated.url("/")).text == "ok"
        with pytest.raises(TransportError):
            c.websocket(f"ws://127.0.0.1:{refused_port}/")  # nobody listens
        assert c.get(gated.url("/")).text == "ok"


async def test_a_failed_handshake_gives_its_place_back_async(gated, refused_port):
    async with AsyncClient(config=gated.config({"max_connections": 1}, read=0.2)) as c:
        for path, error in [("/refused", WebSocketHandshakeError), ("/slow", ReadTimeout), ("/ws", None)]:
            if error is None:
                await c.websocket(gated.url(path))
                continue
            with pytest.raises(error):
                await c.websocket(gated.url(path))
            assert (await c.get(gated.url("/"))).text == "ok"
        with pytest.raises(TransportError):
            await c.websocket(f"ws://127.0.0.1:{refused_port}/")
        assert (await c.get(gated.url("/"))).text == "ok"


@SHARDS
async def test_cancelled(gated, shards):
    """In its handshake, and while it waits for its turn."""
    async with AsyncClient(config=gated.config({"max_connections": shards}, shards)) as c:
        going = [asyncio.ensure_future(c.websocket(gated.url("/slow"))) for _ in range(shards)]
        await until_async(lambda: gated.ongoing == shards)
        queued = asyncio.ensure_future(c.websocket(gated.url("/ws?never")))
        await until_async(lambda: waiting(c) == shards + 1)
        for left, call in zip(range(shards, -1, -1), (queued, *going), strict=True):
            call.cancel()
            with pytest.raises(asyncio.CancelledError):
                await call
            await until_async(lambda n=left: waiting(c) == n)  # its I/O thread learns of it later
        assert (await c.get(gated.url("/?then"))).text == "ok"
        assert gated.seen == ["then"]
        await until_async(lambda: waiting(c) == 0)


@LIMIT
@pytest.mark.parametrize("cancelled", [False, True], ids=["both-idle", "cancelled"])
async def test_a_request_behind_a_dial_is_served(serve, pki, limit, cancelled):
    """A handshake whose connection is on its way holds up nobody behind it.

    Either two connections become idle at once and it needs only one of them, or it
    takes over the connection of a cancelled one.
    """
    gates = [asyncio.Event(), asyncio.Event()]
    app, held = Application(), []

    @app.get("/hold/{n}")
    async def hold(request: AsyncRequest) -> AsyncStreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        await resp.write(b"a")
        while not gates[int(request.match_info["n"])].is_set():
            await asyncio.sleep(0.002)
        return resp

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        return Response(text="ok")

    async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(ConnectionError):
            while data := await reader.read(65536):
                writer.write(data)
        writer.close()

    async def relay(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        held.append(writer)
        if len(held) <= 2:  # later ones get no answer to their TLS handshake
            up_reader, up_writer = await asyncio.open_connection("127.0.0.1", urlsplit(srv.url()).port)
            await asyncio.gather(pipe(reader, up_writer), pipe(up_reader, writer))

    with serve(app, tls=pki.server_tls()) as srv:
        front = await asyncio.start_server(relay, "127.0.0.1", 0)
        url = f"https://localhost:{front.sockets[0].getsockname()[1]}"
        config = ClientConfig(
            trust_env=False,
            http2=False,
            io_threads=1,
            tls=pki.client_tls(),
            limits=Limits(pool_shards=1, **{limit: 2}),
            timeout=Timeout(connect=20, pool=20),
        )
        async with AsyncClient(config=config) as c:
            streams = [c.stream("GET", f"{url}/hold/{n}") for n in range(2)]
            responses = [await s.__aenter__() for s in streams]
            calls: list[asyncio.Task[Any]] = []
            for i, call in enumerate([c.websocket, c.websocket, c.get] if cancelled else [c.websocket, c.get]):
                calls.append(asyncio.ensure_future(call(url + "/")))
                await until_async(lambda n=i + 1: waiting(c) == n)
            if cancelled:
                gates[0].set()
                await responses[0].read()
                await streams[0].__aexit__(None, None, None)
                await until_async(lambda: len(held) == 3)  # the first handshake's connection
                calls.pop(0).cancel()
                await until_async(lambda: waiting(c) == 2)
            for gate in gates:
                gate.set()
            async with asyncio.timeout(5):
                assert (await calls[1]).text == "ok"
            assert not calls[0].done()
            calls[0].cancel()
            await asyncio.wait(calls)
            for response, stream in zip(responses[cancelled:], streams[cancelled:], strict=True):
                await response.read()
                await stream.__aexit__(None, None, None)
        for writer in held:
            writer.close()
        front.close()


@SHARDS
def test_closing_the_client_ends_them_sync(gated, shards):
    c = SyncClient(config=gated.config({"max_connections": shards}, shards))
    with ThreadPoolExecutor(shards + 1) as pool:
        calls = [pool.submit(c.websocket, gated.url("/slow")) for _ in range(shards + 1)]
        until(lambda: gated.ongoing == shards and waiting(c) == shards + 1)
        c.close()
        for call in calls:
            with pytest.raises(ConnectionClosedError):
                call.result(8)


@SHARDS
async def test_closing_the_client_ends_them_async(gated, shards):
    c = AsyncClient(config=gated.config({"max_connections": shards}, shards))
    calls = [asyncio.ensure_future(c.websocket(gated.url("/slow"))) for _ in range(shards + 1)]
    await until_async(lambda: gated.ongoing == shards and waiting(c) == shards + 1)
    await c.close()
    for call in calls:
        with pytest.raises(ConnectionClosedError):
            await call


def test_without_a_limit_sync(gated):
    with SyncClient(config=gated.config({"max_connections": 0}, 2)) as c, ThreadPoolExecutor(9) as pool:
        calls = [pool.submit(c.websocket, gated.url("/slow")) for _ in range(9)]
        until(lambda: gated.ongoing == 9)
        gated.gate.set()
        for call in calls:
            call.result(8)


async def test_without_a_limit_async(gated):
    async with AsyncClient(config=gated.config({"max_connections": 0}, 2)) as c, asyncio.TaskGroup() as tasks:
        calls = [tasks.create_task(c.websocket(gated.url("/slow"))) for _ in range(9)]
        await until_async(lambda: gated.ongoing == 9)
        gated.gate.set()
        for call in calls:
            await call


@SHARDS
@pytest.mark.parametrize("form", FORMS)
def test_passed_on_by_a_server(gated, serve, form, shards):
    """``ProxyResponse``: at the limit the browser gets a 504, and open ones don't count."""
    config = gated.config({"max_connections": shards}, shards, pool=0.1)
    with (
        proxied(serve, form, str(gated.srv.url()), client=config) as front,
        SyncClient(config=ClientConfig(trust_env=False)) as browser,
        ThreadPoolExecutor(shards) as pool,
    ):
        calls = [pool.submit(browser.websocket, str(front.url()) + "/slow") for _ in range(shards)]
        until(lambda: gated.ongoing == shards)
        with pytest.raises(WebSocketHandshakeError) as refused:
            browser.websocket(str(front.url()) + "/ws")
        assert refused.value.status_code == 504
        gated.gate.set()
        sockets = [call.result(8) for call in calls]
        with browser.websocket(str(front.url()) + "/ws") as ws:
            ws.send_text("a")
            assert ws.receive_text(timeout=8) == "a"
        for ws in sockets:
            ws.close()
