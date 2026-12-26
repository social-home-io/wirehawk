"""What an application keeps of its requests doesn't keep the application, once its server has stopped."""

from __future__ import annotations

import asyncio
import gc
import os
import socket
import time
import weakref
from collections.abc import Callable
from dataclasses import replace
from typing import Any

import pytest
from test_cov_web_websocket import _h2_frames, _h2_open
from test_http3_hardening import h3_port, h3_server, open_websocket, peer
from wirehawk.client import ClientConfig, SyncClient
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncServer,
    ExecutionConfig,
    ExecutionMode,
    ListenConfig,
    ServerTimeouts,
    SyncRequest,
)
from wirehawk.websocket import WebSocketClosed, WSMsgType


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
    eventually(lambda: ref() is None)


@pytest.mark.parametrize("kind", ["websocket", "request"])
@pytest.mark.parametrize("form", ["async", "sync", "threaded"])
async def test_a_kept_websocket_does_not_keep_its_async_server(form: str, kind: str) -> None:
    app = keeping(form, kind)
    mode = ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO
    config = replace(app.config, listen=(ListenConfig(host="127.0.0.1", port=0),), execution=ExecutionConfig(mode=mode))
    server = AsyncServer(app, config)
    await server.start()
    url = f"ws://127.0.0.1:{server.addresses[0].port}/ws"

    def talk() -> None:
        with SyncClient(config=ClientConfig(trust_env=False)) as c:
            ws = c.websocket(url)
            assert ws.receive_text(5) == "hi"
            ws.close()

    await asyncio.to_thread(talk)
    await server.stop()
    ref = weakref.ref(app)
    del app, server
    until = time.monotonic() + 5
    while ref() is not None:
        assert time.monotonic() < until
        gc.collect()
        await asyncio.sleep(0.01)


def eventually(condition: Callable[[], bool]) -> None:
    until = time.monotonic() + 5
    while not condition():
        assert time.monotonic() < until
        gc.collect()
        time.sleep(0.01)


def descriptors() -> int:
    return len(os.listdir("/dev/fd"))


def settled() -> int:
    """The descriptors that stay after a first server: those of the client's shared engine."""
    # For a second, not a number of times: in a run of the whole suite one collection takes 0.2 s and more.
    counts = []
    until = time.monotonic() + 1
    while not counts or time.monotonic() < until:
        gc.collect()
        counts.append(descriptors())
        time.sleep(0.01)
    return min(counts)


def reused(kept: list[Any], form: str = "async") -> Application:
    """One application for several servers. It keeps the WebSockets, which have a message nobody took."""
    app = Application()

    async def ws(request: AsyncRequest) -> None:
        ws = await request.websocket()
        kept.append(ws)
        await ws.send_text("hi")
        while not ws.closed:
            await asyncio.sleep(0.005)

    def sync_ws(request: SyncRequest) -> None:
        ws = request.websocket()
        kept.append(ws)
        ws.send_text("hi")
        while not ws.closed:
            time.sleep(0.005)

    app.websocket("/{path:.*}")(ws if form == "async" else sync_ws)
    return app


GRACE = {"timeouts": ServerTimeouts(shutdown_grace=0.2)}


@pytest.mark.skipif(not os.path.isdir("/dev/fd"), reason="counts descriptors")
@pytest.mark.parametrize("form", ["async", "sync", "threaded"])
def test_kept_websockets_do_not_keep_the_engines_of_their_servers(serve, form: str) -> None:
    kept: list[Any] = []
    app = reused(kept, form)
    mode = ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO

    def once() -> None:
        with serve(app, mode=mode, **GRACE) as srv, SyncClient(config=ClientConfig(trust_env=False)) as c:
            ws = c.websocket(srv.url().replace("http", "ws", 1) + "/x")
            assert ws.receive_text(5) == "hi"
            ws.send_text("unread")
            ws.close()

    once()
    kept.clear()
    before = settled()
    for _ in range(3):
        once()
    eventually(lambda: descriptors() <= before)
    assert len(kept) == 3
    if form != "async":  # what is left still answers, without the engine
        for ws in kept:
            assert ws.receive(5).type is WSMsgType.TEXT
            assert ws.receive(5).type is WSMsgType.CLOSE
            assert ws.close_code == 1000
            with pytest.raises(WebSocketClosed):
                ws.send_text("late")
            ws.close()
            ws.abort()


@pytest.mark.skipif(not os.path.isdir("/dev/fd"), reason="counts descriptors")
def test_kept_websockets_do_not_keep_the_engines_of_their_servers_http2(serve) -> None:
    kept: list[Any] = []
    app = reused(kept)

    def once() -> None:
        with serve(app, **GRACE) as srv:
            with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5) as s:
                s.sendall(_h2_open("websocket"))
                assert next(data for kind, stream, data in _h2_frames(s) if stream == 1 and kind == 0)
            eventually(lambda: kept[-1].closed)

    once()
    kept.clear()
    before = settled()
    for _ in range(3):
        once()
    eventually(lambda: descriptors() <= before)
    assert len(kept) == 3


@pytest.mark.skipif(not os.path.isdir("/dev/fd"), reason="counts descriptors")
async def test_kept_websockets_do_not_keep_the_engines_of_their_servers_http3(serve, pki) -> None:
    kept: list[Any] = []
    app = reused(kept)

    async def once() -> None:
        with h3_server(serve, app, pki, **GRACE) as srv:
            async with peer(h3_port(srv), str(pki.ca)) as p:
                await open_websocket(p, "/x")

    await once()
    kept.clear()
    before = settled()
    for _ in range(3):
        await once()
    until = time.monotonic() + 5
    while descriptors() > before:
        assert time.monotonic() < until
        gc.collect()
        await asyncio.sleep(0.01)
    assert len(kept) == 3


async def test_a_kept_async_websocket_answers_without_its_engine(serve) -> None:
    """Its loop goes with the server: the calls come from this one."""
    app, kept = Application(), []

    @app.websocket("/ws")
    async def ws(request: AsyncRequest) -> None:
        kept.append(await request.websocket())
        while not kept[0].closed:
            await asyncio.sleep(0.005)

    config = replace(app.config, listen=(ListenConfig(host="127.0.0.1", port=0),))
    server = AsyncServer(app, config)
    await server.start()
    url = f"ws://127.0.0.1:{server.addresses[0].port}/ws"

    def talk() -> None:
        with SyncClient(config=ClientConfig(trust_env=False)) as c:
            ws = c.websocket(url)
            ws.send_text("unread")
            ws.close(4001, "bye")

    await asyncio.to_thread(talk)
    await server.stop()
    del server
    gc.collect()
    await asyncio.sleep(0.1)
    session = kept[0]
    assert (await session.receive(5)).data == "unread"
    message = await session.receive(5)
    assert (message.type, message.close_code, message.reason) == (WSMsgType.CLOSE, 4001, "bye")
    with pytest.raises(WebSocketClosed):
        await session.send_text("late")
    await session.close()
    session.abort()
