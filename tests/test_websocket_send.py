"""Sends that don't wait until their message is written: order, back-pressure, errors and the end."""

from __future__ import annotations

import asyncio
import threading
import time
from typing import Any

import pytest
from wirehawk import ConnectionClosedError, WirehawkError
from wirehawk.client import AsyncClient, ClientConfig, SyncClient
from wirehawk.web import Application, AsyncRequest, SyncRequest, WebSocketConfig, WSMsgType
from wirehawk.websocket import AsyncWebSocket, SyncWebSocket

CFG = ClientConfig(trust_env=False)
WS = WebSocketConfig(ping_interval=None, compression=False, close_timeout=5)
LARGE = 300_000  # always waits for its write
ALONE = 200_000  # waits unless it is the only one
FORMS = pytest.mark.parametrize("form", ["async", "sync"])
SIDES = pytest.mark.parametrize("side", ["client", "server"])


class Spy:
    """The native session; counts the sends that are waited for."""

    def __init__(self, native: Any) -> None:
        self.native, self.waited = native, 0

    def __getattr__(self, name: str) -> Any:
        if name in ("send", "send_sync"):
            self.waited += 1
        return getattr(self.native, name)


class Pair:
    """``use(ws)`` sends from a socket of this form and side; ``peer(ws)`` runs at the other end."""

    def __init__(self, serve: Any, form: str, side: str) -> None:
        self.serve, self.form, self.side = serve, form, side

    async def run(self, use: Any, peer: Any, config: WebSocketConfig = WS) -> Any:
        app = Application()
        result: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
        loop = asyncio.get_running_loop()

        def settle(value: Any, error: BaseException | None = None) -> None:
            loop.call_soon_threadsafe(result.set_exception if error else result.set_result, error or value)

        if self.side == "client":

            @app.websocket("/ws")
            async def other(request: AsyncRequest) -> None:
                await peer(await request.websocket(config=WebSocketConfig(ping_interval=None, max_queue=4)))

        elif self.form == "async":

            @app.websocket("/ws")
            async def sender(request: AsyncRequest) -> None:
                try:
                    settle(await use(await request.websocket(config=config)))
                except BaseException as exc:
                    settle(None, exc)

        else:

            @app.websocket("/ws")
            def sender_sync(request: SyncRequest) -> None:
                try:
                    settle(use(request.websocket(config=config)))
                except BaseException as exc:
                    settle(None, exc)

        def client_sync(url: str) -> Any:
            with SyncClient(config=CFG) as c:
                return use(c.websocket(url, config=config))

        with self.serve(app) as srv:
            url = srv.url().replace("http", "ws") + "/ws"
            async with asyncio.timeout(30), AsyncClient(config=CFG) as c:
                if self.side == "server":
                    await peer(await c.websocket(url, config=WebSocketConfig(ping_interval=None, max_queue=4)))
                    return await result
                if self.form == "sync":
                    return await asyncio.to_thread(client_sync, url)
                return await use(await c.websocket(url, config=config))


@FORMS
@SIDES
async def test_order_and_what_is_queued_at_the_end(serve, form, side):
    """Small ones don't wait, large ones do; close() sends all of them first."""
    texts = [str(i) if i % 50 else str(i).ljust(LARGE) for i in range(300)]
    got: list[Any] = []
    done = asyncio.Event()
    waited = []

    async def peer(ws: AsyncWebSocket) -> None:
        got.extend([msg.data async for msg in ws])
        done.set()

    async def use(ws: AsyncWebSocket) -> None:
        ws._native = spy = Spy(ws._native)  # type: ignore[assignment]
        await ws.send_text("first")
        waited.append(spy.waited)
        for text in texts:
            await ws.send_text(text)
        await ws.send_bytes(b"last")
        waited.append(spy.waited)
        await ws.close()

    def use_sync(ws: SyncWebSocket) -> None:
        ws._native = spy = Spy(ws._native)  # type: ignore[assignment]
        ws.send_text("first")
        waited.append(spy.waited)
        for text in texts:
            ws.send_text(text)
        ws.send_bytes(b"last")
        waited.append(spy.waited)
        ws.close()

    await Pair(serve, form, side).run(use if form == "async" else use_sync, peer)
    if side == "server":
        await asyncio.wait_for(done.wait(), 10)
    assert got == ["first", *texts, b"last"]
    assert waited[0] == 0
    assert waited[1] >= 6  # the large ones


@FORMS
@SIDES
@pytest.mark.parametrize("kind", ["str", "bytes"])
async def test_a_large_message_alone_does_not_wait_and_close_sends_it(serve, form, side, kind):
    got: list[Any] = []
    done = asyncio.Event()
    data: Any = "x" * ALONE if kind == "str" else b"x" * ALONE

    async def peer(ws: AsyncWebSocket) -> None:
        got.extend([msg.data async for msg in ws])
        done.set()

    async def use(ws: AsyncWebSocket) -> int:
        ws._native = spy = Spy(ws._native)  # type: ignore[assignment]
        await (ws.send_text(data) if kind == "str" else ws.send_bytes(data))
        waited = spy.waited
        await ws.close()
        return waited

    def use_sync(ws: SyncWebSocket) -> int:
        ws._native = spy = Spy(ws._native)  # type: ignore[assignment]
        if kind == "str":
            ws.send_text(data)
        else:
            ws.send_bytes(data)
        waited = spy.waited
        ws.close()
        return waited

    assert await Pair(serve, form, side).run(use if form == "async" else use_sync, peer) == 0
    if side == "server":
        await asyncio.wait_for(done.wait(), 10)
    assert got == [data]


@FORMS
@SIDES
async def test_abort_drops_a_large_message_that_is_queued(serve, form, side):
    over = threading.Event()
    data = bytes(ALONE)

    async def peer(ws: AsyncWebSocket) -> None:
        await asyncio.to_thread(over.wait, 20)
        ws.abort()

    async def use(ws: AsyncWebSocket) -> float:
        try:
            while ws._native.try_send(WSMsgType.BINARY, data):  # until one stays in the queue
                await asyncio.sleep(0.05)
            start = time.monotonic()
            ws.abort()
            with pytest.raises(WirehawkError):
                await ws.send_bytes(data)
            return time.monotonic() - start
        finally:
            over.set()

    def use_sync(ws: SyncWebSocket) -> float:
        try:
            while ws._native.try_send(WSMsgType.BINARY, data):
                time.sleep(0.05)
            start = time.monotonic()
            ws.abort()
            with pytest.raises(WirehawkError):
                ws.send_bytes(data)
            return time.monotonic() - start
        finally:
            over.set()

    assert await Pair(serve, form, side).run(use if form == "async" else use_sync, peer) < 5


@FORMS
@SIDES
@pytest.mark.parametrize("size", [4000, ALONE])
async def test_a_peer_that_does_not_read_stops_the_sender(serve, form, side, size):
    config = WebSocketConfig(ping_interval=None, compression=False, write_timeout=1)
    over = threading.Event()
    data = bytes(size)
    limit = 64 * 1024 * 1024 // len(data)  # far more than the system's buffers

    async def peer(ws: AsyncWebSocket) -> None:
        await asyncio.to_thread(over.wait, 20)
        ws.abort()

    async def use(ws: AsyncWebSocket) -> tuple[int, float, Any]:
        start = last = time.monotonic()
        n = 0
        try:
            while n < limit:
                await ws.send_bytes(data)
                n, last = n + 1, time.monotonic()
        except ConnectionClosedError:
            pass
        finally:
            over.set()
        with pytest.raises(ConnectionClosedError):
            await ws.send_bytes(data)
        return n, time.monotonic() - max(last, start), ws.close_reason

    def use_sync(ws: SyncWebSocket) -> tuple[int, float, Any]:
        start = last = time.monotonic()
        n = 0
        try:
            while n < limit:
                ws.send_bytes(data)
                n, last = n + 1, time.monotonic()
        except ConnectionClosedError:
            pass
        finally:
            over.set()
        with pytest.raises(ConnectionClosedError):
            ws.send_bytes(data)
        return n, time.monotonic() - max(last, start), ws.close_reason

    n, waited, reason = await Pair(serve, form, side).run(use if form == "async" else use_sync, peer, config)
    assert n < limit
    assert waited > 0.5  # for the write that didn't end
    assert reason == "write timeout"


@FORMS
@SIDES
async def test_a_lost_connection_shows_with_a_later_send(serve, form, side):
    async def peer(ws: AsyncWebSocket) -> None:
        await ws.receive()
        ws.abort()

    async def use(ws: AsyncWebSocket) -> BaseException | None:
        with pytest.raises(WirehawkError) as info:
            for _ in range(2000):
                await ws.send_text("x")
                await asyncio.sleep(0.005)
        assert isinstance(info.value, ConnectionClosedError)
        assert (await ws.receive()).type is WSMsgType.CLOSE
        return ws.exception()

    def use_sync(ws: SyncWebSocket) -> BaseException | None:
        with pytest.raises(WirehawkError) as info:
            for _ in range(2000):
                ws.send_text("x")
                time.sleep(0.005)
        assert isinstance(info.value, ConnectionClosedError)
        assert ws.receive().type is WSMsgType.CLOSE
        return ws.exception()

    error = await Pair(serve, form, side).run(use if form == "async" else use_sync, peer)
    assert error is not None


async def test_many_sends_leave_the_loop_to_other_tasks(serve):
    turns = 0

    async def other() -> None:
        nonlocal turns
        while True:
            turns += 1
            await asyncio.sleep(0)

    async def peer(ws: AsyncWebSocket) -> None:
        async for _ in ws:
            pass

    async def use(ws: AsyncWebSocket) -> None:
        task = asyncio.create_task(other())
        for _ in range(3200):
            await ws.send_text("x")
        assert turns >= 3200 // 32 - 1
        task.cancel()
        await ws.close()

    await Pair(serve, "async", "client").run(use, peer)
