"""Static typing checks for the WebSocket session API, sync and async (mypy, not pytest)."""

from __future__ import annotations

from typing import Any, assert_type

from wirehawk.client import AsyncClient, SyncClient
from wirehawk.web import Application, AsyncRequest, SyncRequest, WebSocketConfig, WSMessage, WSMsgType
from wirehawk.websocket import AsyncWebSocket, CloseCode, SyncWebSocket, validate_close

app = Application()
per_socket = WebSocketConfig(ping_interval=30, ping_timeout=15, max_message_size=64 * 1024)
same_origin = WebSocketConfig(allowed_origins={"same-origin"}, require_origin=True)
assert_type(same_origin.require_origin, bool | None)
assert_type(same_origin.origin_allowed("https://a.example", public_origin="https://a.example"), bool)
WebSocketConfig(require_origin="yes")  # type: ignore[arg-type]


@app.websocket("/async")
async def async_ws(request: AsyncRequest) -> None:
    ws = await request.websocket(config=per_socket)
    assert_type(await ws.receive(timeout=5), WSMessage)
    assert_type(await ws.receive_text(timeout=5), str)
    assert_type(await ws.receive_bytes(timeout=5.0), bytes)
    assert_type(await ws.receive_json(timeout=None), Any)
    assert_type(ws.exception(), BaseException | None)
    assert_type(ws.close_reason, str | None)
    assert_type(ws.close_code, int | None)
    await ws.close(4401, "auth-failed")
    await ws.close(CloseCode.POLICY_VIOLATION, b"signed out")
    await ws.close(code=4000)
    await ws.close("4000")  # type: ignore[arg-type]


@app.websocket("/sync")
def sync_ws(request: SyncRequest) -> None:
    ws = request.websocket(config=per_socket)
    assert_type(ws.receive(timeout=5), WSMessage)
    assert_type(ws.receive_text(timeout=5), str)
    assert_type(ws.receive_bytes(timeout=5.0), bytes)
    assert_type(ws.receive_json(timeout=None), Any)
    assert_type(ws.exception(), BaseException | None)
    assert_type(ws.close_reason, str | None)
    ws.close(4401, "auth-failed")
    ws.close(CloseCode.POLICY_VIOLATION, b"signed out")


async def clients() -> None:
    async with AsyncClient() as ac:
        aws = await ac.websocket("wss://example.com/ws", config=per_socket)
        assert_type(aws, AsyncWebSocket)
        msg = await aws.receive(timeout=0.5)
        if msg.type in (WSMsgType.CLOSE, WSMsgType.CLOSING, WSMsgType.CLOSED):
            print(aws.close_code, aws.close_reason, msg.reason)
        async with aws as session:
            assert_type(session, AsyncWebSocket)
            async for message in session:
                assert_type(message, WSMessage)
    with SyncClient() as c:
        sws = c.websocket("wss://example.com/ws", config=per_socket)
        assert_type(sws, SyncWebSocket)
        assert_type(sws.receive(timeout=0.5).type, WSMsgType)
        with sws as sync_session:
            assert_type(sync_session, SyncWebSocket)
            for message in sync_session:
                assert_type(message, WSMessage)


assert_type(validate_close(4000, "x"), str)
