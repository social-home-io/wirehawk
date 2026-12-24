"""What an application keeps of its requests doesn't keep the application, once its server has stopped."""

from __future__ import annotations

import gc
import time
import weakref
from typing import Any

import pytest
from wirehawk.client import ClientConfig, SyncClient
from wirehawk.web import Application, AsyncRequest, ExecutionMode, SyncRequest


def keeping(form: str, kind: str) -> Application:
    """An application whose handler refers to what it keeps: a cycle through the native server while that runs."""
    app = Application()
    kept: list[Any] = []

    async def handle_async(request: AsyncRequest) -> None:
        ws = await request.websocket()
        kept.append(ws if kind == "websocket" else request)
        await ws.send_text("hi")
        async for _ in ws:
            pass

    def handle_sync(request: SyncRequest) -> None:
        ws = request.websocket()
        kept.append(ws if kind == "websocket" else request)
        ws.send_text("hi")
        for _ in ws:
            pass

    app.router.add_route("GET", "/ws", handle_async if form == "async" else handle_sync)
    return app


@pytest.mark.parametrize("kind", ["websocket", "request"])
@pytest.mark.parametrize("form", ["async", "sync", "threaded"])
def test_a_kept_websocket_does_not_keep_its_server(serve, form: str, kind: str) -> None:
    app = keeping(form, kind)
    mode = ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO
    with serve(app, mode=mode) as srv, SyncClient(config=ClientConfig(trust_env=False)) as c:
        ws = c.websocket(srv.url().replace("http", "ws", 1) + "/ws")
        assert ws.receive_text(5) == "hi"
        ws.close()
    ref = weakref.ref(app)
    del app, srv
    until = time.monotonic() + 5
    while ref() is not None:
        assert time.monotonic() < until
        gc.collect()
        time.sleep(0.01)
