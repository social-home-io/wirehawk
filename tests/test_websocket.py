"""WebSockets: async and sync on both ends, compression, subprotocols."""

from __future__ import annotations

import pytest
from wirehawk import WebSocketClosed
from wirehawk.client import AsyncClient, Client, ClientConfig
from wirehawk.web import Application, Request, SyncRequest, WebSocketConfig, WSMsgType


def make_app() -> Application:
    app = Application()

    @app.websocket("/ws")
    async def ws_echo(request: Request) -> None:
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
    async def plain(request: Request) -> None:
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
    with serve(make_app()) as srv, Client(config=ClientConfig(trust_env=False)) as c:
        with c.websocket(srv.url().replace("http", "ws") + "/sync-ws") as ws:
            ws.send_text("x" * 10000)
            msg = ws.receive_json()
            assert msg["echo"] == "x" * 10000
            assert "permessage-deflate" in msg["ext"]


def test_websocket_without_compression(serve):
    cfg = ClientConfig(trust_env=False, websocket=WebSocketConfig(compression=False))
    with serve(make_app()) as srv, Client(config=cfg) as c:
        with c.websocket(srv.url().replace("http", "ws") + "/ws") as ws:
            assert ws.extensions == ""
            ws.send_text("abc")
            assert ws.receive_text() == "ABC"


def test_plain_get_to_websocket_route(serve):
    with serve(make_app()) as srv, Client(config=ClientConfig(trust_env=False)) as c:
        assert c.get(srv.url() + "/plain").status_code == 400
