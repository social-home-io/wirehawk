"""Messages that wait already are received without the I/O thread, with the same rules as those waited for."""

from __future__ import annotations

import asyncio
import contextlib
import threading
from typing import Any

import pytest
from wirehawk import ConnectionClosedError, WebSocketClosed
from wirehawk.client import AsyncClient, ClientConfig, SyncClient
from wirehawk.web import Application, AsyncRequest, SyncRequest, WebSocketConfig, WSMsgType
from wirehawk.websocket import AsyncWebSocket, SyncWebSocket

CFG = ClientConfig(trust_env=False)
WS = WebSocketConfig(ping_interval=None, compression=False, close_timeout=2)


class Spy:
    """The native session; counts the receives that go to the I/O thread."""

    def __init__(self, native: Any) -> None:
        self.native, self.receives = native, 0

    def __getattr__(self, name: str) -> Any:
        if name in ("receive", "receive_sync"):
            self.receives += 1
        return getattr(self.native, name)


def spy(ws: AsyncWebSocket | SyncWebSocket) -> Spy:
    ws._native = native = Spy(ws._native)  # type: ignore[assignment]
    return native


@pytest.fixture
def url(serve):
    """``/numbers?n=3&end=close``: that many messages at once, then the end."""
    app = Application()

    @app.websocket("/numbers")
    async def numbers(request: AsyncRequest) -> None:
        ws = await request.websocket(config=WS)
        for i in range(int(request.query["n"])):
            await ws.send_text(str(i))
        end = request.query.get("end")
        if end == "close":
            await ws.close(4001, "done")
        elif end == "abort":
            await ws.ping()  # returns once all before it is written
            ws.abort()
        else:
            async for msg in ws:
                await ws.send_text(f"echo {msg.data}")

    with serve(app) as srv:
        yield srv.url().replace("http", "ws") + "/numbers"


async def all_there(ws: AsyncWebSocket | SyncWebSocket) -> None:
    """The peer's end has arrived, and so has all before it."""
    async with asyncio.timeout(10):
        while ws.close_code is None:
            await asyncio.sleep(0.001)
    with pytest.raises(ConnectionClosedError):
        ws._native.send_sync(WSMsgType.PING, b"")  # answered by the I/O thread, once it is through with the end


async def test_waiting_messages_async(url):
    async with AsyncClient(config=CFG) as c:
        ws = await c.websocket(url + "?n=20&end=close", config=WS)
        await all_there(ws)
        native = spy(ws)
        assert [await ws.receive_text() for _ in range(20)] == [str(i) for i in range(20)]
        end = await ws.receive()
        assert (end.type, end.close_code, end.reason) == (WSMsgType.CLOSE, 4001, "done")
        assert native.receives == 0
        assert [(await ws.receive()).type for _ in range(4)] == [WSMsgType.CLOSED] * 4
        with pytest.raises(WebSocketClosed):
            await ws.receive()


async def test_waiting_messages_sync(url):
    def run() -> int:
        with SyncClient(config=CFG) as c:
            ws = c.websocket(url + "?n=20&end=close", config=WS)
            asyncio.run(all_there(ws))
            native = spy(ws)
            assert [ws.receive_text() for _ in range(20)] == [str(i) for i in range(20)]
            end = ws.receive()
            assert (end.type, end.close_code, end.reason) == (WSMsgType.CLOSE, 4001, "done")
            assert [ws.receive().type for _ in range(4)] == [WSMsgType.CLOSED] * 4
            with pytest.raises(WebSocketClosed):
                ws.receive()
            return native.receives

    assert await asyncio.to_thread(run) == 0


@pytest.mark.parametrize("queue", [1, 2, 3, 32])
async def test_more_messages_than_the_queue_holds(url, queue):
    config = WebSocketConfig(ping_interval=None, compression=False, max_queue=queue)

    def run() -> list[str]:
        with SyncClient(config=CFG) as c, c.websocket(url + "?n=3000", config=config) as ws:
            return [ws.receive_text(timeout=10) for _ in range(3000)]

    async with AsyncClient(config=CFG) as c, await c.websocket(url + "?n=3000", config=config) as ws:
        got = [await ws.receive_text(timeout=10) for _ in range(3000)]
    assert got == await asyncio.to_thread(run) == [str(i) for i in range(3000)]


async def test_a_flood_leaves_the_loop_to_other_tasks(url):
    config = WebSocketConfig(ping_interval=None, compression=False, max_queue=10_000)
    turns = 0

    async def other() -> None:
        nonlocal turns
        while True:
            turns += 1
            await asyncio.sleep(0)

    async with AsyncClient(config=CFG) as c:
        ws = await c.websocket(url + "?n=3200&end=close", config=config)
        await all_there(ws)  # nothing to wait for
        task = asyncio.create_task(other())
        n = 0
        async for _ in ws:
            n += 1
        assert n == 3200
        assert turns >= 3200 // 32 - 1
        task.cancel()


async def test_a_waiting_message_beats_any_timeout_async(url):
    async with AsyncClient(config=CFG) as c:
        ws = await c.websocket(url + "?n=100&end=close", config=WebSocketConfig(ping_interval=None, max_queue=200))
        await all_there(ws)
        assert [await ws.receive_text(timeout=0) for _ in range(100)] == [str(i) for i in range(100)]


async def test_order_after_receives_that_gave_up_async(url):
    async with AsyncClient(config=CFG) as c, await c.websocket(url + "?n=2", config=WS) as ws:
        assert [await ws.receive_text() for _ in range(2)] == ["0", "1"]
        with pytest.raises(TimeoutError):
            await ws.receive(timeout=0.01)
        task = asyncio.create_task(ws.receive())
        await asyncio.sleep(0.01)
        task.cancel()
        await asyncio.wait([task])
        for i in range(5):
            await ws.send_text(str(i))
        await asyncio.sleep(0.1)  # the first went to the receive that gave up, the others wait
        assert [await ws.receive_text(timeout=5) for _ in range(5)] == [f"echo {i}" for i in range(5)]


async def test_order_after_receives_that_gave_up_sync(url):
    def run() -> list[str]:
        with SyncClient(config=CFG) as c, c.websocket(url + "?n=0", config=WS) as ws:
            got = []
            for i in range(200):
                ws.send_text(str(2 * i))
                ws.send_text(str(2 * i + 1))
                while len(got) < 2 * i + 2:
                    with contextlib.suppress(TimeoutError):  # often gives up just when a message comes
                        got.append(ws.receive_text(timeout=0.00005))
            return got

    assert await asyncio.to_thread(run) == [f"echo {i}" for i in range(400)]


async def test_close_and_abort_with_unread_messages(url):
    async with AsyncClient(config=CFG) as c:
        ws = await c.websocket(url + "?n=20", config=WS)
        assert await ws.receive_text() == "0"
        await ws.close()  # reads the others until the peer's close frame
        assert ws.close_code == 1000
        assert (await ws.receive()).type is WSMsgType.CLOSED

        ws = await c.websocket(url + "?n=3&end=abort", config=WS)
        await all_there(ws)
        assert [await ws.receive_text() for _ in range(3)] == ["0", "1", "2"]
        end = await ws.receive()
        assert (end.type, end.close_code) == (WSMsgType.CLOSE, 1006)

    def run() -> None:
        with SyncClient(config=CFG) as c:
            ws = c.websocket(url + "?n=20", config=WS)
            assert ws.receive_text() == "0"
            ws.close()
            assert ws.close_code == 1000
            assert ws.receive().type is WSMsgType.CLOSED

    await asyncio.to_thread(run)


async def test_the_server_receives_them_too(serve):
    app = Application()
    ready = {"async": threading.Event(), "sync": threading.Event()}
    seen: dict[str, tuple[list[str], int]] = {}

    @app.websocket("/async")
    async def receive_async(request: AsyncRequest) -> None:
        ws = await request.websocket(config=WS)
        await asyncio.to_thread(ready["async"].wait, 10)
        await all_there(ws)
        native = spy(ws)
        seen["async"] = [msg.data async for msg in ws], native.receives

    @app.websocket("/sync")
    def receive_sync(request: SyncRequest) -> None:
        ws = request.websocket(config=WS)
        ready["sync"].wait(10)
        asyncio.run(all_there(ws))
        native = spy(ws)
        seen["sync"] = [msg.data for msg in ws], native.receives

    with serve(app) as srv:
        async with AsyncClient(config=CFG) as c:
            for form, event in ready.items():
                ws = await c.websocket(srv.url().replace("http", "ws") + "/" + form, config=WS)
                for i in range(20):
                    await ws.send_text(str(i))
                event.set()
                await ws.close()
                async with asyncio.timeout(10):
                    while form not in seen:
                        await asyncio.sleep(0.01)
    assert seen == dict.fromkeys(ready, ([str(i) for i in range(20)], 0))
