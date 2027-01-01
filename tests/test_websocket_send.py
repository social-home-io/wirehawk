"""Sends that don't wait until their message is written: order, back-pressure, errors and the end."""

from __future__ import annotations

import asyncio
import itertools
import random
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


async def exchange(serve: Any, form: str, side: str, messages: Any, *, close: bool = True) -> list[Any]:
    """What arrives of ``messages``, an iterable whose messages nobody else holds once they are sent."""
    got: list[Any] = []
    done = asyncio.Event()

    async def peer(ws: AsyncWebSocket) -> None:
        got.extend([msg.data async for msg in ws])
        done.set()

    async def use(ws: AsyncWebSocket) -> None:
        for data in messages:
            await (ws.send_text(data) if isinstance(data, str) else ws.send_bytes(data))
            del data
        if close:
            await ws.close()

    def use_sync(ws: SyncWebSocket) -> None:
        for data in messages:
            if isinstance(data, str):
                ws.send_text(data)
            else:
                ws.send_bytes(data)
            del data
        if close:
            ws.close()

    await Pair(serve, form, side).run(use if form == "async" else use_sync, peer)
    await asyncio.wait_for(done.wait(), 10)
    return got


@FORMS
@SIDES
async def test_order_around_a_large_message_that_is_queued_alone(serve, form, side):
    sizes = [ALONE, 1, 70_000, 5, LARGE, 2, ALONE, ALONE, 3, 60_000, 60_000, 4000, 5000, ALONE]
    texts = [f"{i} ".ljust(size, "x") for i, size in enumerate(sizes * 10)]
    assert await exchange(serve, form, side, texts) == texts


@FORMS
@pytest.mark.parametrize("size", [100, ALONE])
async def test_a_handler_that_returns_sends_what_is_queued(serve, form, size):
    data = bytes(size)
    assert await exchange(serve, form, "server", [data], close=False) == [data]


#: Around each size from which try_send() treats a message in another way.
SIZES = [n + d for n in (4096, 40 * 1024, 64 * 1024, 256 * 1024) for d in (-129, -1, 0, 1)]


@FORMS
@SIDES
@pytest.mark.parametrize("kind", ["str", "latin", "wide", "bytes"])
async def test_every_message_arrives_as_it_was_when_it_was_sent(serve, form, side, kind):
    """A message may have the address of the one before, its size and nearly its text, or be that one again."""
    char = {"str": "x", "latin": "\xfc", "wide": "\u540d", "bytes": "x"}[kind]
    rng = random.Random(kind)

    def make(number: int, size: int) -> Any:
        text = f"{number:06}" + char * ((size - 12) // len(char.encode())) + f"{number:06}"
        return text.encode() if kind == "bytes" else text

    plan = [(n, rng.choice(SIZES), rng.choice([1, 1, 2, 3])) for n in range(150)]
    plan += [(1000 + n, size, 1) for size in SIZES for n in range(4)]  # one after the other of a size

    def messages() -> Any:
        for number, size, times in plan:
            data = make(number, size)
            yield from itertools.repeat(data, times)
            del data

    got = await exchange(serve, form, side, messages())
    assert got == [make(number, size) for number, size, times in plan for _ in range(times)]


@FORMS
@pytest.mark.parametrize("kind", ["str", "bytes"])
@pytest.mark.parametrize("size", [100, 20_000, 60_000, ALONE])
async def test_a_broadcast_reaches_every_socket(serve, form, kind, size):
    """Two events in turn, each one object for all sockets, from two threads in the sync form."""
    events: list[Any] = [str(n).ljust(size) for n in range(2)]
    if kind == "bytes":
        events = [e.encode() for e in events]
    app, rounds = Application(), 10

    @app.websocket("/ws")
    async def echo(request: AsyncRequest) -> None:
        ws = await request.websocket()
        for _ in range(rounds):
            for event in events:
                data = (await ws.receive()).data
                assert (data if kind == "str" else data.decode()) == (event if kind == "str" else event.decode())
        await ws.send_text("all")

    with serve(app) as srv:
        url = srv.url().replace("http", "ws") + "/ws"
        if form == "async":
            async with AsyncClient(config=CFG) as c:
                sockets = [await c.websocket(url, config=WS) for _ in range(6)]
                for _ in range(rounds):
                    for event in events:
                        for ws in sockets:
                            await (ws.send_text(event) if kind == "str" else ws.send_bytes(event))
                assert [(await ws.receive()).data for ws in sockets] == ["all"] * 6
            return

        def broadcast(sockets: list[SyncWebSocket]) -> None:
            for _ in range(rounds):
                for event in events:
                    for ws in sockets:
                        if kind == "str":
                            ws.send_text(event)
                        else:
                            ws.send_bytes(event)

        def use_sync() -> None:
            with SyncClient(config=CFG) as c:
                sockets = [c.websocket(url, config=WS) for _ in range(6)]
                other = threading.Thread(target=broadcast, args=(sockets[3:],))
                other.start()
                broadcast(sockets[:3])
                other.join()
                assert [ws.receive().data for ws in sockets] == ["all"] * 6

        await asyncio.to_thread(use_sync)


@FORMS
@SIDES
@pytest.mark.parametrize("size", [1, 20_000, ALONE])
async def test_a_send_after_abort_raises(serve, form, side, size):
    """Also if the I/O thread hasn't got to the abort yet: nobody would tell that the message is lost."""
    data = bytes(size)

    async def peer(ws: AsyncWebSocket) -> None:
        async for _ in ws:
            pass

    async def use(ws: AsyncWebSocket) -> None:
        ws.abort()
        with pytest.raises(WirehawkError):
            await ws.send_bytes(data)

    def use_sync(ws: SyncWebSocket) -> None:
        ws.abort()
        with pytest.raises(WirehawkError):
            ws.send_bytes(data)

    for _ in range(5):
        await Pair(serve, form, side).run(use if form == "async" else use_sync, peer)


@FORMS
@SIDES
@pytest.mark.parametrize("size", [100, 5000, 60_000, ALONE])
async def test_the_io_thread_releases_no_subclass_of_bytes(serve, form, side, size):
    """Its __del__ may run any code: what waits for the I/O thread, like ws.ping(), would do so for ever there."""
    released: list[int] = []

    class Data(bytes):
        def __del__(self) -> None:
            released.append(threading.get_ident())

    async def peer(ws: AsyncWebSocket) -> None:
        async for _ in ws:
            pass

    async def use(ws: AsyncWebSocket) -> int:
        for _ in range(20):
            assert ws._native.try_send(WSMsgType.BINARY, Data(size))
            await ws.ping()
        return threading.get_ident()

    def use_sync(ws: SyncWebSocket) -> int:
        for _ in range(20):
            assert ws._native.try_send(WSMsgType.BINARY, Data(size))
            ws.ping()
        return threading.get_ident()

    sender = await Pair(serve, form, side).run(use if form == "async" else use_sync, peer)
    assert released == [sender] * 20


@FORMS
@SIDES
@pytest.mark.parametrize("kind", ["too large", "behind another"])
async def test_nor_if_the_send_waits(serve, form, side, kind):
    """The write is done, and its sender goes on, before the I/O thread drops what it wrote."""
    released: list[int] = []

    class Data(bytes):
        def __del__(self) -> None:
            released.append(threading.get_ident())

    async def peer(ws: AsyncWebSocket) -> None:
        async for _ in ws:
            pass

    async def use(ws: AsyncWebSocket) -> int:
        for _ in range(40):
            if kind == "behind another":
                await ws.send_bytes(bytes(ALONE))
            await ws.send_bytes(Data(LARGE if kind == "too large" else 5000))
        await ws.ping()
        return threading.get_ident()

    def use_sync(ws: SyncWebSocket) -> int:
        for _ in range(40):
            if kind == "behind another":
                ws.send_bytes(bytes(ALONE))
            ws.send_bytes(Data(LARGE if kind == "too large" else 5000))
        ws.ping()
        return threading.get_ident()

    sender = await Pair(serve, form, side).run(use if form == "async" else use_sync, peer)
    assert released == [sender] * 40


@FORMS
@SIDES
@pytest.mark.parametrize("size", [1, 20_000, ALONE])
async def test_a_send_while_close_runs_raises(serve, form, side, size):
    """What is sent behind the close frame would never arrive."""
    got: list[int] = []
    done = asyncio.Event()

    async def peer(ws: AsyncWebSocket) -> None:
        got.extend([len(msg.data) async for msg in ws])
        done.set()

    async def use(ws: AsyncWebSocket) -> None:
        await ws.send_bytes(b"before")
        closing = asyncio.create_task(ws.close())
        await asyncio.sleep(0)
        with pytest.raises(WirehawkError):
            await ws.send_bytes(bytes(size))
        await closing

    def use_sync(ws: SyncWebSocket) -> None:
        ws.send_bytes(b"before")
        ws.close()
        with pytest.raises(WirehawkError):
            ws.send_bytes(bytes(size))

    await Pair(serve, form, side).run(use if form == "async" else use_sync, peer)
    await done.wait()
    assert got == [6]
