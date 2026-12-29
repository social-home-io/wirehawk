"""WebSockets: async and sync on both ends, compression, subprotocols."""

from __future__ import annotations

import asyncio
import base64
import os
import socket
import threading
import time
from typing import Any

import pytest
from wirehawk import WebSocketClosed, WirehawkError
from wirehawk.client import AsyncClient, ClientConfig, SyncClient
from wirehawk.web import Application, AsyncRequest, SyncRequest, WebSocketConfig, WSMsgType


def make_app() -> Application:
    app = Application()

    @app.websocket("/ws")
    async def ws_echo(request: AsyncRequest) -> None:
        ws = await request.websocket(subprotocols=["chat", "other"])
        async for msg in ws:
            if msg.type is WSMsgType.TEXT:
                if msg.data == "close":
                    await ws.close(4000, "bye")
                    break
                await ws.send_text(msg.data.upper())
            elif msg.type is WSMsgType.BINARY:
                await ws.send_bytes(msg.data[::-1])

    @app.websocket("/sync-ws")
    def ws_sync(request: SyncRequest) -> None:
        ws = request.websocket()
        for msg in ws:
            if msg.type is WSMsgType.TEXT:
                ws.send_json({"echo": msg.data, "ext": ws.extensions})

    @app.get("/plain")
    async def plain(request: AsyncRequest) -> None:
        await request.websocket()

    return app


async def test_async_websocket(serve):
    with serve(make_app()) as srv:
        async with AsyncClient(config=ClientConfig(trust_env=False)) as c:
            ws_url = srv.url().replace("http", "ws") + "/ws"
            async with await c.websocket(ws_url, subprotocols=["other", "chat"]) as ws:
                assert ws.subprotocol == "chat"
                assert "permessage-deflate" in ws.extensions
                await ws.send_text("hello")
                assert await ws.receive_text() == "HELLO"
                big = bytes(range(256)) * 4096
                await ws.send_bytes(big)
                assert await ws.receive_bytes() == big[::-1]
                await ws.send_text("close")
                with pytest.raises(WebSocketClosed) as info:
                    await ws.receive_text()
                assert info.value.code == 4000


def test_sync_websocket_against_sync_handler(serve):
    with serve(make_app()) as srv, SyncClient(config=ClientConfig(trust_env=False)) as c:
        with c.websocket(srv.url().replace("http", "ws") + "/sync-ws") as ws:
            ws.send_text("x" * 10000)
            msg = ws.receive_json()
            assert msg["echo"] == "x" * 10000
            assert "permessage-deflate" in msg["ext"]


def test_websocket_without_compression(serve):
    cfg = ClientConfig(trust_env=False, websocket=WebSocketConfig(compression=False))
    with serve(make_app()) as srv, SyncClient(config=cfg) as c:
        with c.websocket(srv.url().replace("http", "ws") + "/ws") as ws:
            assert ws.extensions == ""
            ws.send_text("abc")
            assert ws.receive_text() == "ABC"


def test_plain_get_to_websocket_route(serve):
    with serve(make_app()) as srv, SyncClient(config=ClientConfig(trust_env=False)) as c:
        assert c.get(srv.url() + "/plain").status_code == 400


async def test_failed_session_closes_although_peer_stopped_reading(serve):
    """fail() queues a close frame; with write_timeout disabled it must still end (close_timeout)."""
    state: dict[str, object] = {}
    app = Application()
    cfg = WebSocketConfig(write_timeout=None, close_timeout=0.3, ping_interval=0, compression=False)

    @app.websocket("/flood")
    async def flood(request: AsyncRequest) -> None:
        ws = await request.websocket(config=cfg)
        start = time.monotonic()
        try:
            while True:
                await ws.send_bytes(b"x" * 65536)
        except WirehawkError as exc:
            state["error"] = repr(exc)  # not the exception: its traceback keeps the session alive
        state["elapsed"] = time.monotonic() - start

    with serve(app) as srv:
        port = srv.server.addresses[0].port
        with socket.socket() as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16 * 1024)
            s.connect(("127.0.0.1", port))
            key = base64.b64encode(os.urandom(16)).decode()
            s.sendall(
                (
                    "GET /flood HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                    f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n"
                ).encode()
            )
            await asyncio.sleep(0.5)  # the server fills our (unread) receive buffer
            s.sendall(b"\x81\x02hi")  # unmasked client frame: protocol error -> fail(1002)
            for _ in range(100):
                if "error" in state:
                    break
                await asyncio.sleep(0.05)
        assert "error" in state, "the failed session never closed"


def test_a_cancelled_handler_ends_the_session(serve):
    """At once, also while something still holds the task, and with it the WebSocket."""
    tasks: list[asyncio.Task[object]] = []
    waiting = threading.Event()
    app = Application()

    @app.websocket("/ws")
    async def ws(request: AsyncRequest) -> None:
        task = asyncio.current_task()
        assert task is not None
        tasks.append(task)
        session = await request.websocket()
        asyncio.get_running_loop().call_soon(waiting.set)
        await session.receive()

    with serve(app) as srv, SyncClient(trust_env=False) as c, c.websocket(srv.url() + "/ws") as w:
        assert waiting.wait(5)
        tasks[0].get_loop().call_soon_threadsafe(tasks[0].cancel)
        assert w.receive(timeout=5).type in (WSMsgType.CLOSE, WSMsgType.CLOSED, WSMsgType.ERROR)
    assert tasks[0].cancelled()


def test_an_accept_cancelled_as_it_completes_leaves_no_open_connection(serve):
    """The handler never gets the WebSocket, so nobody else would close it."""
    app = Application()
    cancelled = threading.Event()

    class Loop:
        """Cancels the handler in the same step in which its accept is done."""

        def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
            self.loop = loop

        def create_future(self) -> asyncio.Future[Any]:
            task = asyncio.current_task()
            assert task is not None
            fut = self.loop.create_future()
            fut.add_done_callback(lambda _: task.cancel())
            return fut

    @app.websocket("/")
    async def handler(request: AsyncRequest) -> None:
        channel: Any = request._channel
        channel._loop = Loop(channel._loop)
        try:
            await request.websocket()
        except asyncio.CancelledError:
            cancelled.set()
            raise

    with serve(app) as srv:
        a = srv.server.addresses[0]
        with socket.create_connection((a.host, a.port), timeout=3) as s:
            s.sendall(
                b"GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            )
            data = b""
            while chunk := s.recv(65536):  # the end, or a timeout
                data += chunk
    assert data.startswith(b"HTTP/1.1 101 ")
    assert cancelled.is_set()
