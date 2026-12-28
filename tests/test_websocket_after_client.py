"""A WebSocket that the application keeps after its client, whose I/O threads nobody else uses, is gone.

The native side is in ``core/tests/native/test_ws_handshake.cpp``, which AddressSanitizer checks.
"""

from __future__ import annotations

import gc
import weakref

import pytest
from test_websocket_connection_limit import gated  # noqa: F401  (a fixture)
from wirehawk import WebSocketClosed
from wirehawk.client import AsyncClient, ClientConfig, SyncClient
from wirehawk.websocket import WSMsgType

ROUNDS = 20  # the memory of the threads is used again soon

CONFIG = ClientConfig(trust_env=False, io_threads=1)


@pytest.mark.parametrize("ended", [False, True])
def test_a_kept_socket_sync(gated, ended):  # noqa: F811
    kept = []
    for _ in range(ROUNDS):
        with SyncClient(config=CONFIG) as client:
            ws = client.websocket(gated.url("/ws"))
            ws.send_text("a")
            assert ws.receive_text(timeout=8) == "a"
            if ended:
                ws.close()
        gone = weakref.ref(client)
        del client
        gc.collect()
        assert gone() is None
        kept.append(ws)
    for ws in kept:
        assert ws.closed
        assert ws.receive(timeout=8).type in (WSMsgType.CLOSE, WSMsgType.CLOSED)
        with pytest.raises(WebSocketClosed):
            ws.send_text("b")
        ws.abort()


@pytest.mark.parametrize("ended", [False, True])
async def test_a_kept_socket_async(gated, ended):  # noqa: F811
    kept = []
    for _ in range(ROUNDS):
        async with AsyncClient(config=CONFIG) as client:
            ws = await client.websocket(gated.url("/ws"))
            await ws.send_text("a")
            assert await ws.receive_text(timeout=8) == "a"
            if ended:
                await ws.close()
        gone = weakref.ref(client)
        del client
        gc.collect()
        assert gone() is None
        kept.append(ws)
    for ws in kept:
        assert ws.closed
        assert (await ws.receive(timeout=8)).type in (WSMsgType.CLOSE, WSMsgType.CLOSED)
        with pytest.raises(WebSocketClosed):
            await ws.send_text("b")
        ws.abort()
