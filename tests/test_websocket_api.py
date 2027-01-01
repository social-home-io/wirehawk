"""WebSocket session API: receive timeouts, close states, exception(), close codes,
concurrent senders and per-socket heartbeat / size limits (server and client)."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import gc
import hashlib
import linecache
import math
import os
import random
import select
import signal
import socket
import sys
import threading
import time
import weakref
import zlib
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from wirehawk import ConnectionClosedError, WebSocketClosed, WebSocketError, WirehawkError
from wirehawk.client import AsyncClient, ClientConfig, ConnectionPool, SyncClient, TLSConfig
from wirehawk.client._pool import PoolGroup
from wirehawk.client.config import TLSContextCache
from wirehawk.exceptions import WebSocketHandshakeError
from wirehawk.web import Application, AsyncRequest, Response, ServerTimeouts, SyncRequest, WebSocketConfig, WSMsgType
from wirehawk.websocket import WebSocket, validate_close

CFG = ClientConfig(trust_env=False)


def ws_url(srv, path: str) -> str:
    return srv.url().replace("http", "ws") + path


# ------------------------------------------------------------------ helpers
def recv_exact(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("eof")
        buf += chunk
    return buf


def read_frame(s: socket.socket) -> tuple[int, bytes]:
    """One frame: (opcode, payload)."""
    b0, b1 = recv_exact(s, 2)
    n = b1 & 0x7F
    if n == 126:
        n = int.from_bytes(recv_exact(s, 2), "big")
    elif n == 127:
        n = int.from_bytes(recv_exact(s, 8), "big")
    key = recv_exact(s, 4) if b1 & 0x80 else None  # client to server frames are masked
    payload = recv_exact(s, n)
    return b0 & 0x0F, bytes(b ^ key[i % 4] for i, b in enumerate(payload)) if key else payload


def server_frame(opcode: int, payload: bytes) -> bytes:
    """One short unmasked (server to client) frame."""
    assert len(payload) < 126
    return bytes([0x80 | opcode, len(payload)]) + payload


def client_frame(opcode: int, payload: bytes, *, fin: bool = True, rsv1: bool = False) -> bytes:
    """One masked (client to server) frame."""
    head = bytes([(0x80 if fin else 0) | (0x40 if rsv1 else 0) | opcode])
    n = len(payload)
    if n < 126:
        head += bytes([0x80 | n])
    elif n < 65536:
        head += bytes([0x80 | 126]) + n.to_bytes(2, "big")
    else:
        head += bytes([0x80 | 127]) + n.to_bytes(8, "big")
    key = os.urandom(4)
    return head + key + bytes(b ^ key[i % 4] for i, b in enumerate(payload))


@contextmanager
def raw_ws_client(port: int, path: str, *, deflate: bool = False) -> Iterator[socket.socket]:
    """A hand-rolled client that completes the handshake and then does nothing on its own."""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        key = base64.b64encode(os.urandom(16)).decode()
        ext = "Sec-WebSocket-Extensions: permessage-deflate\r\n" if deflate else ""
        s.sendall(
            (
                f"GET {path} HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n{ext}\r\n"
            ).encode()
        )
        head = b""
        while b"\r\n\r\n" not in head:
            head += s.recv(1)
        assert head.startswith(b"HTTP/1.1 101"), head
        yield s


def wait_in_receive(ident: int, timeout: float = 10.0) -> None:
    """Return once thread ``ident`` is in a sync ``receive()``'s native wait.

    Ordering by observation instead of by sleeping: slow CI runners can take
    any time to get a thread there. The innermost Python frame of a thread
    blocked in the native call is ``receive()`` on its ``receive_sync`` line.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        frame = sys._current_frames().get(ident)
        if (
            frame is not None
            and frame.f_code.co_name == "receive"
            and frame.f_code.co_filename.endswith(os.path.join("wirehawk", "websocket.py"))
            and "receive_sync(" in linecache.getline(frame.f_code.co_filename, frame.f_lineno)
        ):
            return
        time.sleep(0.001)
    raise AssertionError("the thread never blocked in receive()")


def start_receiver(receive) -> threading.Thread:
    """Run ``receive`` in a thread and return once it is blocked in ``receive()``."""
    t = threading.Thread(target=receive)
    t.start()
    assert t.ident is not None
    wait_in_receive(t.ident)
    return t


async def wait_until(cond, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not cond():
        if time.monotonic() > deadline:
            raise AssertionError("condition not met in time")
        await asyncio.sleep(0.01)


# ------------------------------------------------------------------ receive(timeout=)
def drip_app() -> Application:
    """Sends ``n`` numbered messages with small random gaps when asked."""
    app = Application()

    @app.websocket("/drip")
    async def drip(request: AsyncRequest) -> None:
        async with await request.websocket() as ws:
            async for msg in ws:
                n = int(msg.data)
                for i in range(n):
                    if i % 50 == 25:
                        await asyncio.sleep(0.05)  # far above the client's timeouts: some must expire
                    elif random.random() < 0.3:
                        await asyncio.sleep(random.random() * 0.004)
                    await ws.send_json({"i": i})

    @app.websocket("/quiet")
    async def quiet(request: AsyncRequest) -> None:
        async with await request.websocket() as ws:
            async for msg in ws:
                await asyncio.sleep(0.5)  # well above the short client timeouts, even on slow CI runners
                if msg.type is WSMsgType.BINARY:
                    await ws.send_bytes(msg.data)
                else:
                    await ws.send_text(msg.data)

    return app


async def test_async_receive_timeout_raises_and_keeps_the_socket(serve):
    with serve(drip_app()) as srv:
        async with AsyncClient(config=CFG) as c, await c.websocket(ws_url(srv, "/quiet")) as ws:
            for helper in ("receive", "receive_text", "receive_json"):
                with pytest.raises(asyncio.TimeoutError):
                    await getattr(ws, helper)(timeout=0.02)
            await ws.send_text('"late"')
            with pytest.raises(TimeoutError):
                await ws.receive_text(timeout=0.05)
            assert await ws.receive_json(timeout=2) == "late"  # the message was not lost
            await ws.send_bytes(b"x")
            with pytest.raises(TimeoutError):
                await ws.receive_bytes(timeout=0.01)
            assert await ws.receive_bytes(timeout=2) == b"x"
            assert not ws.closed and ws.exception() is None


async def test_async_receive_timeouts_never_lose_messages(serve):
    """Tight timeouts racing with arrivals: every message still arrives exactly once, in order."""
    n = 400
    with serve(drip_app()) as srv:
        async with AsyncClient(config=CFG) as c, await c.websocket(ws_url(srv, "/drip")) as ws:
            await ws.send_text(str(n))
            got: list[int] = []
            timeouts = 0
            while len(got) < n:
                try:
                    got.append((await ws.receive_json(timeout=random.choice((0.0005, 0.001, 0.002))))["i"])
                except TimeoutError:
                    timeouts += 1
            assert got == list(range(n))
            assert timeouts > 0


def test_sync_receive_timeout_raises_and_keeps_the_socket(serve):
    with serve(drip_app()) as srv, SyncClient(config=CFG) as c, c.websocket(ws_url(srv, "/quiet")) as ws:
        for helper in ("receive", "receive_text", "receive_bytes", "receive_json"):
            with pytest.raises(TimeoutError):
                getattr(ws, helper)(timeout=0.02)
        ws.send_text("late")
        with pytest.raises(TimeoutError):
            ws.receive(timeout=0.05)
        assert ws.receive_text(timeout=2) == "late"
        assert not ws.closed and ws.exception() is None


def test_sync_receive_timeouts_never_lose_messages(serve):
    n = 300
    with serve(drip_app()) as srv, SyncClient(config=CFG) as c, c.websocket(ws_url(srv, "/drip")) as ws:
        ws.send_text(str(n))
        got: list[int] = []
        while len(got) < n:
            with contextlib.suppress(TimeoutError):
                got.append(ws.receive_json(timeout=random.choice((0.0005, 0.001, 0.002)))["i"])
        assert got == list(range(n))


def timeout_handler_app(seen: list) -> Application:
    app = Application()

    @app.websocket("/async")
    async def a(request: AsyncRequest) -> None:
        async with await request.websocket() as ws:
            for helper in ("receive", "receive_text", "receive_bytes", "receive_json"):
                try:
                    await getattr(ws, helper)(timeout=0.02)
                except TimeoutError as exc:
                    seen.append(type(exc))
            await ws.send_text("ready")
            seen.append(await ws.receive_text(timeout=5))

    @app.websocket("/sync")
    def s(request: SyncRequest) -> None:
        with request.websocket() as ws:
            for helper in ("receive", "receive_text", "receive_bytes", "receive_json"):
                try:
                    getattr(ws, helper)(timeout=0.02)
                except TimeoutError as exc:
                    seen.append(type(exc))
            ws.send_text("ready")
            seen.append(ws.receive_text(timeout=5))

    return app


@pytest.mark.parametrize("kind", ["async", "sync"])
def test_server_handler_receive_timeout(serve, kind):
    seen: list[object] = []
    with (
        serve(timeout_handler_app(seen)) as srv,
        SyncClient(config=CFG) as c,
        c.websocket(ws_url(srv, f"/{kind}")) as ws,
    ):
        assert ws.receive_text(timeout=5) == "ready"
        ws.send_text("hi")
        assert ws.receive(timeout=5).type is WSMsgType.CLOSE
    assert seen == [TimeoutError] * 4 + ["hi"]


async def test_receive_timeout_must_not_be_negative(serve):
    with serve(drip_app()) as srv:
        with SyncClient(config=CFG) as c, c.websocket(ws_url(srv, "/quiet")) as ws:
            with pytest.raises(ValueError):
                ws.receive(timeout=-1)
        async with AsyncClient(config=CFG) as ac, await ac.websocket(ws_url(srv, "/quiet")) as aws:
            with pytest.raises(ValueError):
                await aws.receive(timeout=-1)


# ------------------------------------------------------------------ CLOSE / CLOSING / CLOSED
def closer_app(events: list) -> Application:
    app = Application()

    @app.websocket("/close-async")
    async def close_async(request: AsyncRequest) -> None:
        ws = await request.websocket()
        await ws.receive()
        await ws.close(4401, "auth-failed")
        events.append(("server", ws.close_code, ws.close_reason, (await ws.receive()).type))

    @app.websocket("/close-sync")
    def close_sync(request: SyncRequest) -> None:
        ws = request.websocket()
        ws.receive()
        ws.close(4401, "auth-failed")
        events.append(("server", ws.close_code, ws.close_reason, ws.receive().type))

    @app.websocket("/hold")
    async def hold(request: AsyncRequest) -> None:
        async with await request.websocket() as ws:
            async for _ in ws:
                pass

    @app.websocket("/closing-async")
    async def closing_async(request: AsyncRequest) -> None:
        ws = await request.websocket()
        reader = asyncio.create_task(ws.receive())
        await asyncio.sleep(0.05)
        await ws.close(4000, "server stop")
        msg = await reader
        events.append(("closing", msg.type, ws.close_code, (await ws.receive()).type, ws.exception()))

    @app.websocket("/closing-sync")
    def closing_sync(request: SyncRequest) -> None:
        ws = request.websocket()
        got: list = []
        t = start_receiver(lambda: got.append(ws.receive(timeout=5)))
        ws.close(4000, "server stop")
        t.join(5)
        events.append(("closing", got[0].type, ws.close_code, ws.receive().type, ws.exception()))

    return app


@pytest.mark.parametrize("kind", ["async", "sync"])
async def test_server_close_wakes_a_concurrent_receiver_with_closing(serve, kind):
    events: list = []
    with serve(closer_app(events)) as srv:
        async with AsyncClient(config=CFG) as c:
            ws = await c.websocket(ws_url(srv, f"/closing-{kind}"))
            msg = await ws.receive(timeout=5)
            assert (msg.type, msg.close_code, msg.reason) == (WSMsgType.CLOSE, 4000, "server stop")
            await ws.close()
        await wait_until(lambda: bool(events))
    assert events == [("closing", WSMsgType.CLOSING, 4000, WSMsgType.CLOSED, None)]


@pytest.mark.parametrize("kind", ["async", "sync"])
async def test_close_then_closed_messages(serve, kind):
    events: list = []
    with serve(closer_app(events)) as srv:
        async with AsyncClient(config=CFG) as c:
            ws = await c.websocket(ws_url(srv, f"/close-{kind}"))
            await ws.send_text("go")
            first = await ws.receive()
            assert (first.type, first.close_code, first.reason) == (WSMsgType.CLOSE, 4401, "auth-failed")
            assert ws.closed and ws.close_code == 4401 and ws.close_reason == "auth-failed"
            for _ in range(2):
                again = await ws.receive()
                assert (again.type, again.close_code, again.reason) == (WSMsgType.CLOSED, 4401, "auth-failed")
            assert ws.exception() is None
            await ws.close()
    await wait_until(lambda: bool(events))
    # close() consumed the peer's CLOSE: the server's next receive() reports CLOSED.
    assert events == [("server", 4401, "auth-failed", WSMsgType.CLOSED)]


@pytest.mark.parametrize("kind", ["async", "sync"])
def test_sync_close_then_closed_messages(serve, kind):
    events: list = []
    with serve(closer_app(events)) as srv, SyncClient(config=CFG) as c:
        ws = c.websocket(ws_url(srv, f"/close-{kind}"))
        ws.send_text("go")
        first = ws.receive()
        assert (first.type, first.close_code, first.reason) == (WSMsgType.CLOSE, 4401, "auth-failed")
        again = ws.receive()
        assert (again.type, again.close_code, again.reason) == (WSMsgType.CLOSED, 4401, "auth-failed")
        assert ws.closed and ws.close_code == 4401 and ws.close_reason == "auth-failed"
        assert ws.exception() is None
        assert list(ws) == []
        ws.close()
    assert events == [("server", 4401, "auth-failed", WSMsgType.CLOSED)]


async def test_close_wakes_a_concurrent_receiver_with_closing(serve):
    """Like aiohttp: close() from another task makes the pending receive() return CLOSING."""
    with serve(closer_app([])) as srv:
        async with AsyncClient(config=CFG) as c:
            ws = await c.websocket(ws_url(srv, "/hold"))
            reader = asyncio.create_task(ws.receive())
            await asyncio.sleep(0.05)
            await asyncio.wait_for(ws.close(4000, "stop"), 5)
            msg = await asyncio.wait_for(reader, 1)
            assert msg.type is WSMsgType.CLOSING
            assert ws.closed and ws.close_code == 4000
            assert (await ws.receive()).type is WSMsgType.CLOSED
            assert ws.exception() is None


async def test_async_for_ends_on_closing(serve):
    with serve(closer_app([])) as srv:
        async with AsyncClient(config=CFG) as c:
            ws = await c.websocket(ws_url(srv, "/hold"))

            async def loop() -> list:
                return [m async for m in ws]

            task = asyncio.create_task(loop())
            await asyncio.sleep(0.05)
            await ws.close()
            assert await asyncio.wait_for(task, 2) == []


def test_for_loop_ends_on_closing(serve):
    with serve(closer_app([])) as srv, SyncClient(config=CFG) as c:
        ws = c.websocket(ws_url(srv, "/hold"))
        got: list = []
        t = start_receiver(lambda: got.extend(ws))
        ws.close()
        t.join(5)
        assert not t.is_alive() and got == []


def test_sync_close_wakes_a_receiver_in_another_thread_with_closing(serve):
    with serve(closer_app([])) as srv, SyncClient(config=CFG) as c:
        ws = c.websocket(ws_url(srv, "/hold"))
        got: list = []
        t = start_receiver(lambda: got.append(ws.receive(timeout=5).type))
        ws.close(4000)
        t.join(5)
        assert got == [WSMsgType.CLOSING]
        assert ws.closed and ws.close_code == 4000
        assert ws.receive().type is WSMsgType.CLOSED
        assert ws.exception() is None


# ------------------------------------------------------------------ exception() / close_reason
def failure_app(seen: dict) -> Application:
    app = Application()
    cfg = WebSocketConfig(compression=False, ping_interval=None)

    @app.websocket("/async")
    async def a(request: AsyncRequest) -> None:
        ws = await request.websocket(config=cfg)
        seen["before"] = (ws.exception(), ws.close_reason)
        await ws.send_text("ready")  # the peer misbehaves only after this
        msg = await ws.receive()
        seen.update(msg=msg, exc=ws.exception(), code=ws.close_code, reason=ws.close_reason)

    @app.websocket("/sync")
    def s(request: SyncRequest) -> None:
        ws = request.websocket(config=cfg)
        seen["before"] = (ws.exception(), ws.close_reason)
        ws.send_text("ready")  # the peer misbehaves only after this
        msg = ws.receive()
        seen.update(msg=msg, exc=ws.exception(), code=ws.close_code, reason=ws.close_reason)

    return app


@pytest.mark.parametrize("kind", ["async", "sync"])
async def test_protocol_failure_sets_exception(serve, kind):
    seen: dict[str, object] = {}
    with serve(failure_app(seen)) as srv, raw_ws_client(srv.server.addresses[0].port, f"/{kind}") as s:
        assert read_frame(s) == (1, b"ready")
        s.sendall(b"\x81\x02hi")  # unmasked client frame: protocol error
        opcode, payload = read_frame(s)
        assert opcode == 8 and payload[:2] == (1002).to_bytes(2, "big")
        await wait_until(lambda: "msg" in seen)
    assert seen["before"] == (None, None)
    msg = seen["msg"]
    assert msg.type is WSMsgType.CLOSE and msg.close_code == 1002
    assert isinstance(seen["exc"], WebSocketError) and "unmasked" in str(seen["exc"])
    assert seen["code"] == 1002 and seen["reason"] == "unmasked frame from client"


async def test_local_abort_is_not_an_error(serve):
    with serve(closer_app([])) as srv:
        async with AsyncClient(config=CFG) as c:
            ws = await c.websocket(ws_url(srv, "/hold"))
            ws.abort()
            msg = await ws.receive(timeout=5)
            assert msg.type is WSMsgType.CLOSE and msg.close_code == 1006
            assert ws.close_code == 1006 and ws.close_reason == ""
            assert ws.exception() is None
        with SyncClient(config=CFG) as sc:
            sws = sc.websocket(ws_url(srv, "/hold"))
            sws.abort()
            assert sws.receive(timeout=5).close_code == 1006
            assert sws.exception() is None


@pytest.mark.parametrize("kind", ["async", "sync"])
async def test_peer_drop_sets_exception(serve, kind):
    app = Application()
    seen: dict[str, object] = {}

    @app.websocket("/async")
    async def a(request: AsyncRequest) -> None:
        ws = await request.websocket()
        msg = await ws.receive(timeout=5)
        seen.update(type=msg.type, code=msg.close_code, exc=ws.exception())

    @app.websocket("/sync")
    def s(request: SyncRequest) -> None:
        ws = request.websocket()
        msg = ws.receive(timeout=5)
        seen.update(type=msg.type, code=msg.close_code, exc=ws.exception())

    with serve(app) as srv:
        with raw_ws_client(srv.server.addresses[0].port, f"/{kind}"):
            pass  # TCP closed without a close frame
        await wait_until(lambda: bool(seen))
    assert seen["type"] is WSMsgType.CLOSE and seen["code"] == 1006
    assert isinstance(seen["exc"], WebSocketError)


def test_concurrent_receive_error_is_recorded(serve):
    with serve(closer_app([])) as srv, SyncClient(config=CFG) as c, c.websocket(ws_url(srv, "/hold")) as ws:
        t = start_receiver(lambda: quiet_receive(ws, 10))
        msg = ws.receive(timeout=5)
        assert msg.type is WSMsgType.ERROR
        assert isinstance(ws.exception(), WebSocketError)
        ws.close()  # wakes the first receive with CLOSING
        t.join(5)
        assert not t.is_alive()


async def test_async_concurrent_receive_error_is_recorded(serve):
    with serve(closer_app([])) as srv:
        async with AsyncClient(config=CFG) as c, await c.websocket(ws_url(srv, "/hold")) as ws:
            first = asyncio.create_task(ws.receive(timeout=10))
            await asyncio.sleep(0)  # the task runs up to its (native) wait
            msg = await ws.receive(timeout=5)
            assert msg.type is WSMsgType.ERROR
            assert isinstance(ws.exception(), WebSocketError)
            await ws.close()  # wakes the first receive with CLOSING
            assert (await asyncio.wait_for(first, 5)).type is WSMsgType.CLOSING


def quiet_receive(ws, timeout: float) -> None:
    with contextlib.suppress(TimeoutError):
        ws.receive(timeout=timeout)


# ------------------------------------------------------------------ close codes
@pytest.mark.parametrize("code", [1000, 1001, 1003, 1007, 1011, 1014, 3000, 4000, 4401, 4999])
def test_validate_close_accepts(code):
    validate_close(code, "x" * 123)
    validate_close(code, "é" * 61 + "x")  # 123 bytes of UTF-8


@pytest.mark.parametrize("code", [0, 999, 1004, 1005, 1006, 1015, 1016, 2999, 5000, 65535])
def test_validate_close_rejects_codes(code):
    with pytest.raises(ValueError):
        validate_close(code, "")


def test_validate_close_rejects_long_reason():
    with pytest.raises(ValueError):
        validate_close(1000, "x" * 124)
    with pytest.raises(ValueError):
        validate_close(1000, "é" * 62)  # 62 characters, 124 bytes
    with pytest.raises(ValueError):
        validate_close(1000, b"\xff")  # not UTF-8
    validate_close(1000, b"bytes reason")


def app_close_code_app(events: list) -> Application:
    app = Application()

    @app.websocket("/a")
    async def a(request: AsyncRequest) -> None:
        ws = await request.websocket()
        msg = await ws.receive()
        events.append(("a", msg.close_code, msg.reason))

    @app.websocket("/s")
    def s(request: SyncRequest) -> None:
        ws = request.websocket()
        msg = ws.receive()
        events.append(("s", msg.close_code, msg.reason))

    @app.websocket("/server-closes")
    async def server_closes(request: AsyncRequest) -> None:
        ws = await request.websocket()
        with pytest.raises(ValueError):
            await ws.close(1005)
        with pytest.raises(ValueError):
            await ws.close(4000, "r" * 124)
        await ws.close(4408, "claim-timeout")

    @app.websocket("/sync-server-closes")
    def sync_server_closes(request: SyncRequest) -> None:
        ws = request.websocket()
        with pytest.raises(ValueError):
            ws.close(1006)
        ws.close(4999, b"bytes")

    return app


async def test_application_close_codes_both_sides(serve):
    events: list = []
    with serve(app_close_code_app(events)) as srv:
        async with AsyncClient(config=CFG) as c:
            ws = await c.websocket(ws_url(srv, "/a"))
            for bad in (1004, 1005, 1006, 1015, 5000, 999):
                with pytest.raises(ValueError):
                    await ws.close(bad)
            assert not ws.closed  # a rejected close() leaves the socket open
            await ws.close(4400, "claim-required")
            ws = await c.websocket(ws_url(srv, "/server-closes"))
            msg = await ws.receive(timeout=5)
            assert (msg.close_code, msg.reason) == (4408, "claim-timeout")
            ws = await c.websocket(ws_url(srv, "/sync-server-closes"))
            msg = await ws.receive(timeout=5)
            assert (msg.close_code, msg.reason) == (4999, "bytes")
        with SyncClient(config=CFG) as sc:
            sws = sc.websocket(ws_url(srv, "/s"))
            with pytest.raises(ValueError):
                sws.close(1015)
            sws.close(4001, "é" * 61)
        await wait_until(lambda: len(events) == 2)
    assert sorted(events) == [("a", 4400, "claim-required"), ("s", 4001, "é" * 61)]


async def test_close_validation_happens_even_when_already_closed(serve):
    with serve(closer_app([])) as srv:
        async with AsyncClient(config=CFG) as c:
            ws = await c.websocket(ws_url(srv, "/hold"))
            await ws.close()
            with pytest.raises(ValueError):
                await ws.close(1006)
            await ws.close()  # still a no-op


# ------------------------------------------------------------------ concurrent senders
def sink_app(results: dict) -> Application:
    """Collects every message and checks each one is intact."""
    app = Application()

    @app.websocket("/sink")
    async def sink(request: AsyncRequest) -> None:
        async with await request.websocket(config=WebSocketConfig(max_message_size=1 << 22)) as ws:
            bad = 0
            count = 0
            per_sender: dict[str, list[int]] = {}
            async for msg in ws:
                data = msg.data if isinstance(msg.data, bytes) else msg.data.encode()
                head, _, body = data.partition(b"|")
                sender, seq, size, digest = head.decode().split(":")
                if len(body) != int(size) or hashlib.sha256(body).hexdigest()[:16] != digest:
                    bad += 1
                per_sender.setdefault(sender, []).append(int(seq))
                count += 1
                if count == results["expect"]:
                    break
            results.update(bad=bad, count=count, per_sender=per_sender)
            await ws.send_text("ok")

    return app


def frame_payload(sender: str, seq: int, *, text: bool = False) -> bytes:
    """``sender:seq:size:digest|body``: the receiver can tell a torn or mixed message."""
    size = random.choice((0, 1, 125, 126, 1000, 65535, 65536, 70000, 300_000))
    body = os.urandom(size // 2).hex().encode() if text else os.urandom(size)
    return f"{sender}:{seq}:{len(body)}:{hashlib.sha256(body).hexdigest()[:16]}|".encode() + body


@pytest.mark.parametrize("compression", [True, False])
async def test_concurrent_async_senders_never_interleave(serve, compression):
    tasks, per_task = 12, 25
    results: dict = {"expect": tasks * per_task}
    with serve(sink_app(results)) as srv:
        cfg = ClientConfig(trust_env=False, websocket=WebSocketConfig(compression=compression))
        async with AsyncClient(config=cfg) as c, await c.websocket(ws_url(srv, "/sink")) as ws:

            async def sender(name: str) -> None:
                for i in range(per_task):
                    if i % 2:
                        await ws.send_text(frame_payload(name, i, text=True).decode())
                    else:
                        await ws.send_bytes(frame_payload(name, i))
                    if random.random() < 0.2:
                        await asyncio.sleep(0)

            await asyncio.gather(*(sender(f"t{k}") for k in range(tasks)))
            assert await ws.receive_text(timeout=30) == "ok"
    assert results["bad"] == 0 and results["count"] == tasks * per_task
    for seqs in results["per_sender"].values():
        assert seqs == list(range(per_task))  # each sender's messages keep their order


def test_concurrent_sync_senders_from_threads_never_interleave(serve):
    threads, per_thread = 8, 25
    results: dict = {"expect": threads * per_thread}
    with serve(sink_app(results)) as srv, SyncClient(config=CFG) as c, c.websocket(ws_url(srv, "/sink")) as ws:
        errors: list[BaseException] = []

        def sender(name: str) -> None:
            try:
                for i in range(per_thread):
                    ws.send_bytes(frame_payload(name, i))
            except BaseException as exc:  # pragma: no cover - reported below
                errors.append(exc)

        pool = [threading.Thread(target=sender, args=(f"th{k}",)) for k in range(threads)]
        for t in pool:
            t.start()
        for t in pool:
            t.join(60)
        assert not errors
        assert ws.receive_text(timeout=30) == "ok"
    assert results["bad"] == 0 and results["count"] == threads * per_thread
    for seqs in results["per_sender"].values():
        assert seqs == list(range(per_thread))


async def test_server_fan_out_from_many_tasks(serve):
    """The server side: several tasks write to one socket while the handler reads it."""
    app = Application()
    tasks, per_task = 10, 30

    @app.websocket("/fan")
    async def fan(request: AsyncRequest) -> None:
        async with await request.websocket() as ws:

            async def pump(k: int) -> None:
                for i in range(per_task):
                    await ws.send_json({"k": k, "i": i, "pad": "p" * random.choice((0, 200, 70000))})

            await asyncio.gather(*(pump(k) for k in range(tasks)))
            await ws.receive()

    with serve(app) as srv:
        async with AsyncClient(config=CFG) as c, await c.websocket(ws_url(srv, "/fan")) as ws:
            seen: dict[int, list[int]] = {}
            for _ in range(tasks * per_task):
                obj = await ws.receive_json(timeout=30)
                seen.setdefault(obj["k"], []).append(obj["i"])
            assert seen == {k: list(range(per_task)) for k in range(tasks)}


def test_sync_server_fan_out_from_many_threads(serve):
    """A sync handler's socket written from several threads while another thread reads it."""
    app = Application()
    threads, per_thread = 8, 30

    @app.websocket("/fan")
    def fan(request: SyncRequest) -> None:
        with request.websocket() as ws:

            def pump(k: int) -> None:
                for i in range(per_thread):
                    ws.send_json({"k": k, "i": i, "pad": "p" * random.choice((0, 200, 70000))})

            pool = [threading.Thread(target=pump, args=(k,)) for k in range(threads)]
            for t in pool:
                t.start()
            for t in pool:
                t.join(60)
            ws.receive()

    with serve(app) as srv, SyncClient(config=CFG) as c, c.websocket(ws_url(srv, "/fan")) as ws:
        seen: dict[int, list[int]] = {}
        for _ in range(threads * per_thread):
            obj = ws.receive_json(timeout=30)
            seen.setdefault(obj["k"], []).append(obj["i"])
        assert seen == {k: list(range(per_thread)) for k in range(threads)}


# ------------------------------------------------------------------ per-socket heartbeat / size
@pytest.mark.parametrize("kind", ["async", "sync"])
async def test_server_heartbeat_closes_a_dead_peer(serve, kind):
    seen: dict[str, object] = {}
    app = Application()
    cfg = WebSocketConfig(ping_interval=0.1, ping_timeout=0.2, close_timeout=0.2, compression=False)

    @app.websocket("/async")
    async def a(request: AsyncRequest) -> None:
        ws = await request.websocket(config=cfg)
        start = time.monotonic()
        msg = await ws.receive(timeout=10)
        seen.update(msg=msg, exc=ws.exception(), elapsed=time.monotonic() - start)

    @app.websocket("/sync")
    def s(request: SyncRequest) -> None:
        ws = request.websocket(config=cfg)
        start = time.monotonic()
        msg = ws.receive(timeout=10)
        seen.update(msg=msg, exc=ws.exception(), elapsed=time.monotonic() - start)

    with serve(app) as srv, raw_ws_client(srv.server.addresses[0].port, f"/{kind}") as sock:
        opcode, _ = read_frame(sock)
        assert opcode == 9  # a ping we never answer
        await wait_until(lambda: bool(seen))
    msg = seen["msg"]
    assert msg.type is WSMsgType.CLOSE and msg.close_code == 1011
    assert msg.reason == "keepalive ping timeout"
    assert isinstance(seen["exc"], WebSocketError)
    assert seen["elapsed"] < 3


@contextmanager
def silent_ws_server(then: Callable[[socket.socket], None] | None = None) -> Iterator[int]:
    """A server that accepts the WebSocket handshake, runs ``then`` and never answers anything else."""
    from wirehawk import _core

    lsock = socket.socket()
    lsock.bind(("127.0.0.1", 0))
    lsock.listen()
    conns: list[socket.socket] = []

    def run() -> None:
        try:
            conn, _ = lsock.accept()
        except OSError:
            return
        conns.append(conn)
        head = b""
        while b"\r\n\r\n" not in head:
            head += conn.recv(4096)
        key = next(
            line.split(b":", 1)[1].strip().decode()
            for line in head.split(b"\r\n")
            if line.lower().startswith(b"sec-websocket-key:")
        )
        conn.sendall(
            (
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {_core.ws_accept_key(key)}\r\n\r\n"
            ).encode()
        )
        if then is not None:
            then(conn)

    t = threading.Thread(target=run, daemon=True)
    t.start()
    try:
        yield lsock.getsockname()[1]
    finally:
        lsock.close()
        for conn in conns:
            conn.close()
        t.join(2)


async def test_client_heartbeat_closes_a_dead_peer():
    with silent_ws_server() as port:
        async with AsyncClient(config=CFG) as c:
            cfg = WebSocketConfig(ping_interval=0.1, ping_timeout=0.2, close_timeout=0.2)
            ws = await c.websocket(f"ws://127.0.0.1:{port}/", config=cfg)
            msg = await ws.receive(timeout=10)
            assert msg.type is WSMsgType.CLOSE and msg.close_code == 1011
            assert isinstance(ws.exception(), WebSocketError)
            assert ws.close_reason == "keepalive ping timeout"


def test_sync_client_heartbeat_closes_a_dead_peer():
    with silent_ws_server() as port, SyncClient(config=CFG) as c:
        cfg = WebSocketConfig(ping_interval=0.1, ping_timeout=0.2, close_timeout=0.2)
        ws = c.websocket(f"ws://127.0.0.1:{port}/", config=cfg)
        msg = ws.receive(timeout=10)
        assert msg.type is WSMsgType.CLOSE and msg.close_code == 1011
        assert isinstance(ws.exception(), WebSocketError)
        assert ws.close_reason == "keepalive ping timeout"


# An answered ping: the next one is due ping_interval after the pong, whatever ping_timeout is.
# The long interval's ping_timeout leaves a busy host time to schedule the peer that answers; it stays
# well below ping_interval, so a ping that is due after ping_timeout still comes too early.
PINGS = pytest.mark.parametrize(
    ("config", "count", "least", "most"),
    [
        (WebSocketConfig(ping_interval=0.1, ping_timeout=5), 3, 0.2, 3),
        (WebSocketConfig(ping_interval=1, ping_timeout=0.5), 2, 1, 5),
    ],
    ids=["short-interval", "long-interval"],
)


def answer_pings(s: socket.socket, count: int, frame: Callable[[int, bytes], bytes]) -> float:
    """Answer ``count`` pings, then send "done"; the seconds between the first and the last ping."""
    s.settimeout(8)
    came = []
    for _ in range(count):
        opcode, payload = read_frame(s)
        assert opcode == 9
        came.append(time.monotonic())
        s.sendall(frame(10, payload))
    s.sendall(frame(1, b"done"))
    return came[-1] - came[0]


@PINGS
@pytest.mark.parametrize("kind", ["async", "sync"])
async def test_server_pings_every_interval(serve, kind, config, count, least, most):
    got: list[str] = []
    app = Application()

    @app.websocket("/async")
    async def a(request: AsyncRequest) -> None:
        got.append(await (await request.websocket(config=config)).receive_text())

    @app.websocket("/sync")
    def s(request: SyncRequest) -> None:
        got.append(request.websocket(config=config).receive_text())

    with serve(app) as srv, raw_ws_client(srv.server.addresses[0].port, f"/{kind}") as sock:
        assert least <= answer_pings(sock, count, client_frame) < most
        await wait_until(lambda: got == ["done"])


@PINGS
@pytest.mark.parametrize("kind", ["async", "sync"])
async def test_client_pings_every_interval(kind, config, count, least, most):
    took: list[float] = []
    with silent_ws_server(lambda s: took.append(answer_pings(s, count, server_frame))) as port:
        url = f"ws://127.0.0.1:{port}/"
        if kind == "async":
            async with AsyncClient(config=CFG) as c:
                ws = await c.websocket(url, config=config)
                assert await ws.receive_text(timeout=9) == "done"
                ws.abort()
        else:
            with SyncClient(config=CFG) as sc:
                sws = sc.websocket(url, config=config)
                assert sws.receive_text(timeout=9) == "done"
                sws.abort()
        await wait_until(lambda: bool(took))
    assert least <= took[0] < most


def test_unsolicited_pongs_do_not_put_off_the_ping(serve):
    app = Application()
    seen: list[int | None] = []

    @app.websocket("/ws")
    def ws(request: SyncRequest) -> None:
        sock = request.websocket(config=WebSocketConfig(ping_interval=0.5, ping_timeout=0.2, close_timeout=0.2))
        seen.append(sock.receive().close_code)

    with serve(app) as srv, raw_ws_client(srv.server.addresses[0].port, "/ws") as s:
        end = time.monotonic() + 5
        while not select.select([s], [], [], 0.05)[0]:
            assert time.monotonic() < end, "no ping"
            s.sendall(client_frame(10, b""))
        assert read_frame(s)[0] == 9
        s.sendall(client_frame(10, b"wh"))
        assert read_frame(s)[0] == 9  # not answered
        opcode, payload = read_frame(s)
        assert (opcode, payload[:2]) == (8, (1011).to_bytes(2, "big"))
    assert seen == [1011]


# ------------------------------------------------------------------ write_timeout
BULK = 32 * 1024 * 1024  # more than the socket buffers hold


def bulk_app(config: WebSocketConfig, ended: list[str | None]) -> Application:
    """Sends BULK bytes in one message; ``ended``: ``None``, or why it failed."""
    app = Application()

    @app.websocket("/async")
    async def a(request: AsyncRequest) -> None:
        ws = await request.websocket(config=config)
        with contextlib.suppress(ConnectionClosedError):
            await ws.send_bytes(bytes(BULK))
        ended.append(ws.close_reason)

    @app.websocket("/sync")
    def s(request: SyncRequest) -> None:
        ws = request.websocket(config=config)
        with contextlib.suppress(ConnectionClosedError):
            ws.send_bytes(bytes(BULK))
        ended.append(ws.close_reason)

    return app


def drain(s: socket.socket, pause: float = 0) -> int:
    """Read BULK bytes with their frame header, unless the connection ends before; how much came."""
    got = 0
    with contextlib.suppress(ConnectionError):
        while got < BULK + 10 and (n := len(s.recv(256 * 1024))):
            got += n
            time.sleep(pause)
    return got


@pytest.mark.parametrize("kind", ["async", "sync"])
async def test_write_timeout_bounds_the_whole_write(serve, kind):
    """A peer that reads all the time, but too slowly, is cut off, too."""
    ended: list[str | None] = []
    config = WebSocketConfig(write_timeout=0.5, ping_interval=None, compression=False)
    with serve(bulk_app(config, ended)) as srv, raw_ws_client(srv.server.addresses[0].port, f"/{kind}") as s:
        assert await asyncio.to_thread(drain, s, 0.02) < BULK
        await wait_until(lambda: ended == ["write timeout"])


@pytest.mark.parametrize("off", [None, 0])
@pytest.mark.parametrize("kind", ["async", "sync"])
async def test_http1_has_no_other_write_timeout(serve, kind, off):
    """ServerTimeouts.write ends with the upgrade (HTTP/2 and HTTP/3 keep it, see their tests)."""
    ended: list[str | None] = []
    config = WebSocketConfig(write_timeout=off, ping_interval=None, compression=False)
    with serve(bulk_app(config, ended), timeouts=ServerTimeouts(write=0.3)) as srv:
        with raw_ws_client(srv.server.addresses[0].port, f"/{kind}") as s:
            await asyncio.sleep(1.5)  # reads nothing
            assert ended == []
            assert await asyncio.to_thread(drain, s) >= BULK + 10
            await wait_until(lambda: ended == [None])


@pytest.mark.parametrize("form", ["async", "sync"])
async def test_write_timeout_of_a_client(serve, form):
    """It bounds a client's writes as it does a server's: here to a handler that receives nothing."""
    app = Application()
    done = threading.Event()

    @app.websocket("/ws")
    def s(request: SyncRequest) -> None:
        request.websocket(config=WebSocketConfig(max_queue=1, ping_interval=None, compression=False))
        done.wait(8)

    config = WebSocketConfig(write_timeout=0.5, ping_interval=None, compression=False)

    def send_sync(url: str) -> tuple[int | None, str | None]:
        with SyncClient(config=CFG) as c, c.websocket(url, config=config) as ws:
            ws.send_text("fills the queue")
            with pytest.raises(ConnectionClosedError):
                ws.send_bytes(bytes(BULK))
            return ws.close_code, ws.close_reason

    async def send_async(url: str) -> tuple[int | None, str | None]:
        async with AsyncClient(config=CFG) as c, await c.websocket(url, config=config) as ws:
            await ws.send_text("fills the queue")
            with pytest.raises(ConnectionClosedError):
                await ws.send_bytes(bytes(BULK))
            return ws.close_code, ws.close_reason

    with serve(app) as srv:
        url = ws_url(srv, "/ws")
        try:
            ended = await (asyncio.to_thread(send_sync, url) if form == "sync" else send_async(url))
        finally:
            done.set()
        assert ended == (1006, "write timeout")


async def test_per_socket_max_message_size(serve):
    app = Application()

    @app.websocket("/small")
    async def small(request: AsyncRequest) -> None:
        async with await request.websocket(config=WebSocketConfig(max_message_size=1024)) as ws:
            async for msg in ws:
                await ws.send_bytes(msg.data * 4)  # 4 KiB answers to the client's 1 KiB

    @app.websocket("/big")
    async def big(request: AsyncRequest) -> None:
        async with await request.websocket() as ws:
            async for _ in ws:
                await ws.send_bytes(b"z" * 4096)

    with serve(app) as srv:
        async with AsyncClient(config=CFG) as c:
            ws = await c.websocket(ws_url(srv, "/small"), config=WebSocketConfig(compression=False))
            await ws.send_bytes(os.urandom(1024))  # at the server's limit: accepted
            assert len(await ws.receive_bytes(timeout=5)) == 4096
            await ws.send_bytes(os.urandom(1025))  # over it: 1009
            msg = await ws.receive(timeout=5)
            assert msg.type is WSMsgType.CLOSE and msg.close_code == 1009
            ws = await c.websocket(
                ws_url(srv, "/big"), config=WebSocketConfig(max_message_size=1000, compression=False)
            )
            await ws.send_text("go")
            msg = await ws.receive(timeout=5)
            assert msg.type is WSMsgType.CLOSE and msg.close_code == 1009
            assert isinstance(ws.exception(), WebSocketError)


def test_per_socket_max_message_size_sync(serve):
    app = Application()

    @app.websocket("/small")
    def small(request: SyncRequest) -> None:
        with request.websocket(config=WebSocketConfig(max_message_size=1024)) as ws:
            for msg in ws:
                ws.send_bytes(msg.data * 4)

    @app.websocket("/big")
    def big(request: SyncRequest) -> None:
        with request.websocket() as ws:
            for _ in ws:
                ws.send_bytes(b"z" * 4096)

    with serve(app) as srv, SyncClient(config=CFG) as c:
        ws = c.websocket(ws_url(srv, "/small"), config=WebSocketConfig(compression=False))
        ws.send_bytes(os.urandom(1024))
        assert len(ws.receive_bytes(timeout=5)) == 4096
        ws.send_bytes(os.urandom(1025))
        msg = ws.receive(timeout=5)
        assert msg.type is WSMsgType.CLOSE and msg.close_code == 1009
        ws = c.websocket(ws_url(srv, "/big"), config=WebSocketConfig(max_message_size=1000, compression=False))
        ws.send_text("go")
        msg = ws.receive(timeout=5)
        assert msg.type is WSMsgType.CLOSE and msg.close_code == 1009
        assert isinstance(ws.exception(), WebSocketError)


# ------------------------------------------------------------------ review regressions
@pytest.mark.parametrize("kind", ["async", "sync"])
@pytest.mark.parametrize("shape", ["fragmented", "deflated"])
async def test_server_max_message_size_counts_fragments_and_inflated_size(serve, kind, shape):
    seen: dict[str, object] = {}
    app = Application()
    cfg = WebSocketConfig(max_message_size=1024, ping_interval=None)

    @app.websocket("/async")
    async def a(request: AsyncRequest) -> None:
        ws = await request.websocket(config=cfg)
        msg = await ws.receive(timeout=5)
        seen.update(msg=msg, exc=ws.exception())

    @app.websocket("/sync")
    def s(request: SyncRequest) -> None:
        ws = request.websocket(config=cfg)
        msg = ws.receive(timeout=5)
        seen.update(msg=msg, exc=ws.exception())

    port = None
    with serve(app) as srv:
        port = srv.server.addresses[0].port
        with raw_ws_client(port, f"/{kind}", deflate=shape == "deflated") as sock:
            if shape == "fragmented":  # 600 + 600 bytes: each frame fits, the message does not
                sock.sendall(client_frame(2, b"a" * 600, fin=False) + client_frame(0, b"b" * 600))
            else:  # 100 KB of zeros deflate to ~100 bytes
                co = zlib.compressobj(wbits=-15)
                data = (co.compress(b"\0" * 100_000) + co.flush(zlib.Z_SYNC_FLUSH))[:-4]
                assert len(data) < 1024
                sock.sendall(client_frame(2, data, rsv1=True))
            opcode, payload = read_frame(sock)
            assert opcode == 8 and payload[:2] == (1009).to_bytes(2, "big")
            await wait_until(lambda: bool(seen))
    msg = seen["msg"]
    assert msg.type is WSMsgType.CLOSE and msg.close_code == 1009
    assert isinstance(seen["exc"], WebSocketError)


@pytest.mark.parametrize("compression", [False, True])
async def test_client_max_message_size_counts_inflated_size(serve, compression):
    app = Application()

    @app.websocket("/big")
    async def big(request: AsyncRequest) -> None:
        async with await request.websocket() as ws:
            async for _ in ws:
                await ws.send_bytes(b"z" * 4096)  # deflates to a few bytes

    with serve(app) as srv:
        cfg = WebSocketConfig(max_message_size=1000, compression=compression)
        async with AsyncClient(config=CFG) as c:
            ws = await c.websocket(ws_url(srv, "/big"), config=cfg)
            assert ("permessage-deflate" in ws.extensions) is compression
            await ws.send_text("go")
            msg = await ws.receive(timeout=5)
            assert msg.type is WSMsgType.CLOSE and msg.close_code == 1009
        with SyncClient(config=CFG) as sc:
            sws = sc.websocket(ws_url(srv, "/big"), config=cfg)
            sws.send_text("go")
            assert sws.receive(timeout=5).close_code == 1009


def gated_app(gate: threading.Event) -> Application:
    """Answers "late" only once ``gate`` is set."""
    app = Application()

    @app.websocket("/gated")
    async def gated(request: AsyncRequest) -> None:
        async with await request.websocket() as ws:
            async for _ in ws:
                await asyncio.to_thread(gate.wait, 30)
                await ws.send_text("late")

    return app


@pytest.mark.skipif(not hasattr(signal, "pthread_kill"), reason="needs pthread_kill")
def test_sync_receive_interrupted_by_ctrl_c_keeps_the_message(serve):
    """SIGINT is pending when the message arrives: receive() raises KeyboardInterrupt and keeps the message.

    Ordered by events, not timers: the signal is sent once the main thread
    waits in receive(), and the server answers only after that. The message
    usually lands before receive()'s 200 ms signal poll (the path that lost
    it before the fix); if the poll wins, no message was taken either.
    """
    gate = threading.Event()
    main = threading.get_ident()

    def interrupt() -> None:
        wait_in_receive(main)
        signal.pthread_kill(main, signal.SIGINT)
        gate.set()  # only now may the message come

    with serve(gated_app(gate)) as srv, SyncClient(config=CFG) as c, c.websocket(ws_url(srv, "/gated")) as ws:
        ws.send_text("go")
        killer = threading.Thread(target=interrupt)
        got = None
        killer.start()
        try:
            with pytest.raises(KeyboardInterrupt) as info:
                got = ws.receive(timeout=30)
        finally:
            killer.join(30)
        assert got is None
        assert any(entry.name == "receive" for entry in info.traceback)  # raised by receive() itself
        msg = ws.receive(timeout=10)  # nothing was lost
        assert (msg.type, msg.data) == (WSMsgType.TEXT, "late")


async def test_async_receive_loop_that_ignores_closing_cannot_spin(serve):
    """Like aiohttp: receives past the end yield to the loop, then raise instead of spinning forever."""
    with serve(closer_app([])) as srv:
        async with AsyncClient(config=CFG) as c:
            ws = await c.websocket(ws_url(srv, "/hold"))
            count = 0

            async def reader() -> None:
                nonlocal count
                while True:
                    msg = await ws.receive()
                    count += 1
                    if msg.type is WSMsgType.CLOSE:  # never true: this task sees CLOSING, then CLOSED
                        return

            task = asyncio.create_task(reader())
            await asyncio.sleep(0.05)
            await asyncio.wait_for(ws.close(), 5)  # would never return if the reader spun
            with pytest.raises(WebSocketClosed):
                await asyncio.wait_for(task, 5)
            assert count < 10


def test_sync_receive_past_the_end_raises(serve):
    with serve(closer_app([])) as srv, SyncClient(config=CFG) as c:
        ws = c.websocket(ws_url(srv, "/hold"))
        ws.close()
        types = []
        with pytest.raises(WebSocketClosed):
            for _ in range(10):
                types.append(ws.receive().type)
        assert types == [WSMsgType.CLOSED] * 4


async def test_async_receive_past_the_end_raises(serve):
    with serve(closer_app([])) as srv:
        async with AsyncClient(config=CFG) as c:
            ws = await c.websocket(ws_url(srv, "/hold"))
            await ws.close()
            types = []
            with pytest.raises(WebSocketClosed):
                for _ in range(10):
                    types.append((await ws.receive()).type)
            assert types == [WSMsgType.CLOSED] * 4


@pytest.mark.parametrize(
    ("timeout", "native"),
    [
        (None, None),
        (0, 0.0),
        (3, 3.0),
        (0.25, 0.25),
        (10**9, 1e9),
        (10**9 + 1, None),
        (10**400, None),
        (math.inf, None),
        (sys.float_info.max, None),
    ],
    ids=lambda v: f"{v:.3g}" if isinstance(v, float) else str(v)[:12],
)
def test_receive_timeout_values(timeout, native):
    got = WebSocket._timeout(timeout)
    assert got == native
    assert got is None or type(got) is float


@pytest.mark.parametrize(
    "timeout", [-1, -0.5, -(10**400), -math.inf, math.nan], ids=["-1", "-0.5", "-10**400", "-inf", "nan"]
)
def test_receive_timeout_refuses(timeout):
    with pytest.raises(ValueError, match="timeout must be >= 0 or None"):
        WebSocket._timeout(timeout)


@pytest.mark.parametrize("timeout", [math.inf, 1e10, 1e300, 10**400], ids=["inf", "1e10", "1e300", "10**400"])
async def test_huge_receive_timeouts_mean_no_timeout(serve, timeout):
    with serve(drip_app()) as srv:
        with SyncClient(config=CFG) as c, c.websocket(ws_url(srv, "/quiet")) as ws:
            ws.send_text("a")
            assert ws.receive_text(timeout=timeout) == "a"
        async with AsyncClient(config=CFG) as ac, await ac.websocket(ws_url(srv, "/quiet")) as aws:
            await aws.send_text("a")
            assert await aws.receive_text(timeout=timeout) == "a"


async def test_nan_receive_timeout_is_rejected(serve):
    with serve(drip_app()) as srv:
        with SyncClient(config=CFG) as c, c.websocket(ws_url(srv, "/quiet")) as ws:
            with pytest.raises(ValueError):
                ws.receive(timeout=math.nan)
        async with AsyncClient(config=CFG) as ac, await ac.websocket(ws_url(srv, "/quiet")) as aws:
            with pytest.raises(ValueError):
                await aws.receive(timeout=math.nan)


class EchoLessPeer:
    """A raw server that completes the handshake, then either stays silent or drops TCP on the first frame."""

    def __init__(self, mode: str) -> None:
        from wirehawk import _core

        self._core = _core
        self.mode = mode
        self.stop = threading.Event()
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen()
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self) -> None:
        try:
            conn, _ = self.sock.accept()
        except OSError:
            return
        with conn:
            head = b""
            while b"\r\n\r\n" not in head:
                head += conn.recv(4096)
            key = next(
                line.split(b":", 1)[1].strip().decode()
                for line in head.split(b"\r\n")
                if line.lower().startswith(b"sec-websocket-key:")
            )
            conn.sendall(
                (
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {self._core.ws_accept_key(key)}\r\n\r\n"
                ).encode()
            )
            if self.mode == "drop":
                conn.recv(100)  # our close frame: drop TCP without answering
            else:
                self.stop.wait(5)

    def close(self) -> None:
        self.stop.set()
        self.sock.close()
        self.thread.join(5)


EXPECTED_NO_ECHO = {"silent": "close handshake timeout", "drop": "connection lost"}


@pytest.mark.parametrize("mode", ["silent", "drop"])
async def test_close_without_the_peers_close_frame_is_abnormal(mode):
    """RFC 6455 7.1.5: no close frame received means 1006, and exception() says why."""
    peer = EchoLessPeer(mode)
    try:
        cfg = WebSocketConfig(compression=False, close_timeout=0.3)
        async with AsyncClient(config=CFG) as c:
            ws = await c.websocket(f"ws://127.0.0.1:{peer.port}/", config=cfg)
            await asyncio.wait_for(ws.close(1000, "bye"), 5)
            assert (ws.close_code, ws.close_reason) == (1006, EXPECTED_NO_ECHO[mode])
            assert isinstance(ws.exception(), WebSocketError)
    finally:
        peer.close()


@pytest.mark.parametrize("mode", ["silent", "drop"])
def test_sync_close_without_the_peers_close_frame_is_abnormal(mode):
    peer = EchoLessPeer(mode)
    try:
        cfg = WebSocketConfig(compression=False, close_timeout=0.3)
        with SyncClient(config=CFG) as c:
            ws = c.websocket(f"ws://127.0.0.1:{peer.port}/", config=cfg)
            ws.close(1000, "bye")
            assert (ws.close_code, ws.close_reason) == (1006, EXPECTED_NO_ECHO[mode])
            assert isinstance(ws.exception(), WebSocketError)
    finally:
        peer.close()


def late_receives(ws, go: threading.Barrier, got: list) -> None:
    go.wait()
    for _ in range(3):
        with contextlib.suppress(WebSocketClosed):
            got.append(ws.receive(timeout=5).type)


def test_sync_receive_racing_close_answers_closing(serve):
    """A receive() that starts while close() runs in another thread answers CLOSING, never ERROR."""
    for _ in range(20):
        with serve(closer_app([])) as srv, SyncClient(config=CFG) as c:
            ws = c.websocket(ws_url(srv, "/hold"))
            got: list = []
            go = threading.Barrier(2)

            t = threading.Thread(target=late_receives, args=(ws, go, got))
            t.start()
            go.wait()
            ws.close()
            t.join(5)
            assert WSMsgType.ERROR not in got
            assert ws.exception() is None


def ending_app() -> Application:
    app = Application()

    @app.websocket("/bye")
    async def bye(request: AsyncRequest) -> None:
        await (await request.websocket()).close()

    @app.websocket("/echo")
    async def echo(request: AsyncRequest) -> None:
        async for msg in await request.websocket():
            assert msg.type is WSMsgType.TEXT

    return app


@pytest.mark.parametrize("ends", ["close", "abort", "peer"])
def test_a_client_keeps_only_open_websockets(serve, ends):
    with serve(ending_app()) as srv, SyncClient(config=CFG) as c:
        first = c.websocket(ws_url(srv, "/echo"))
        ws = c.websocket(ws_url(srv, "/bye" if ends == "peer" else "/echo"))
        assert c._sockets == {first, ws}
        if ends == "peer":
            assert ws.receive(5).type is WSMsgType.CLOSE
        else:
            getattr(ws, ends)()
        assert c._sockets == {first}


@pytest.mark.parametrize("ends", ["close", "abort", "peer"])
async def test_a_client_keeps_only_open_websockets_async(serve, ends):
    with serve(ending_app()) as srv:
        async with AsyncClient(config=CFG) as c:
            first = await c.websocket(ws_url(srv, "/echo"))
            ws = await c.websocket(ws_url(srv, "/bye" if ends == "peer" else "/echo"))
            assert c._sockets == {first, ws}
            if ends == "peer":
                assert (await ws.receive(5)).type is WSMsgType.CLOSE
            elif ends == "close":
                await ws.close()
            else:
                ws.abort()
            assert c._sockets == {first}


def test_websockets_that_nobody_reads_do_not_pile_up(serve):
    """They end without a call that would tell: the client drops them from time to time."""
    with serve(ending_app()) as srv, SyncClient(config=CFG) as c:
        for _ in range(40):
            ws = c.websocket(ws_url(srv, "/bye"))
            until = time.monotonic() + 5
            while not ws.closed:
                assert time.monotonic() < until
                time.sleep(0.001)
        assert len(c._sockets) <= 17
        ws.close()  # has ended, but now somebody tells
        assert ws not in c._sockets
        first = [c.websocket(ws_url(srv, "/echo")) for _ in range(40)]
        for ws in first:
            ws.close()
        assert c._sockets_prune_at < 40  # not that of the burst


async def test_websockets_that_nobody_reads_do_not_pile_up_async(serve):
    with serve(ending_app()) as srv:
        async with AsyncClient(config=CFG) as c:
            for _ in range(40):
                ws = await c.websocket(ws_url(srv, "/bye"))
                async with asyncio.timeout(5):
                    while not ws.closed:
                        await asyncio.sleep(0.001)
            assert len(c._sockets) <= 17
            await ws.close()
            assert ws not in c._sockets
            first = [await c.websocket(ws_url(srv, "/echo")) for _ in range(40)]
            for ws in first:
                await ws.close()
            assert c._sockets_prune_at < 40


async def test_a_cancelled_close_lets_go(serve):
    async with AsyncClient(config=CFG) as c:
        peer = EchoLessPeer("silent")
        try:
            ws = await c.websocket(f"ws://127.0.0.1:{peer.port}/", config=WebSocketConfig(close_timeout=3))
            with pytest.raises(TimeoutError):
                async with asyncio.timeout(0.1):
                    await ws.close()
            assert not c._sockets
        finally:
            peer.close()


def ending_at(monkeypatch, point, end):
    """Runs ``end()`` once while a client registers a WebSocket, as the garbage collector may do."""
    from wirehawk.client import _base

    todo = [end]
    if point == "prune_second":
        todo.append(lambda: None)

    class Closed:
        def __init__(self, attribute):
            self.attribute = attribute

        def __get__(self, ws, owner):
            if todo:
                todo.pop()()
            return self.attribute.__get__(ws, owner)

    if point.startswith("prune"):
        monkeypatch.setattr(WebSocket, "closed", Closed(WebSocket.closed))
        return
    real = weakref.WeakMethod

    def weak_method(method):
        if todo:
            todo.pop()()
        return real(method)

    monkeypatch.setattr(_base.weakref, "WeakMethod", weak_method)


POINTS = pytest.mark.parametrize("point", ["prune", "prune_second", "add"])


@POINTS
def test_a_finalizer_may_end_a_websocket_while_another_one_starts_sync(serve, monkeypatch, point):
    with serve(ending_app()) as srv, SyncClient(config=CFG) as c:
        first, second = (c.websocket(ws_url(srv, "/echo")) for _ in range(2))
        c._sockets_prune_at = 2
        with monkeypatch.context() as patch:
            ending_at(patch, point, first.abort)
            third = c.websocket(ws_url(srv, "/echo"))
        assert c._sockets == {second, third}


@POINTS
async def test_a_finalizer_may_end_a_websocket_while_another_one_starts_async(serve, monkeypatch, point):
    with serve(ending_app()) as srv:
        async with AsyncClient(config=CFG) as c:
            first, second = [await c.websocket(ws_url(srv, "/echo")) for _ in range(2)]
            c._sockets_prune_at = 2
            with monkeypatch.context() as patch:
                ending_at(patch, point, first.abort)
                third = await c.websocket(ws_url(srv, "/echo"))
            assert c._sockets == {second, third}


@POINTS
def test_a_finalizer_may_close_the_client_while_a_websocket_starts(serve, monkeypatch, point):
    """Only a SyncClient: nothing awaits AsyncClient.close() in a finalizer."""
    with serve(ending_app()) as srv:
        c = SyncClient(config=CFG)
        first, second = (c.websocket(ws_url(srv, "/echo")) for _ in range(2))
        c._sockets_prune_at = 2
        with monkeypatch.context() as patch:
            ending_at(patch, point, c.close)
            with pytest.raises(ConnectionClosedError, match="client is closed"):
                c.websocket(ws_url(srv, "/echo"))
        assert first.closed and second.closed and not c._sockets


def while_built(monkeypatch, finalizer, error=None):
    """Runs ``finalizer()`` once while a client makes its first group of pools, as the garbage collector may do.

    One TLS context exists by then, the others are made afterwards, or making them raises ``error``.
    Returns the groups in the order of their creation, and those that were closed.
    """
    made, closed, contexts = [], [], []
    build, init, close = TLSConfig.build, PoolGroup.__init__, PoolGroup.close_nowait

    def building(*args, **kwargs):
        if error is not None and contexts:
            raise error
        context = build(*args, **kwargs)
        contexts.append(context)
        if len(contexts) == 1:
            finalizer()
        return context

    def making(group, *args):
        init(group, *args)
        made.append(group)

    def closing(group):
        closed.append(group)
        close(group)

    monkeypatch.setattr(TLSConfig, "build", building)
    monkeypatch.setattr(PoolGroup, "__init__", making)
    monkeypatch.setattr(PoolGroup, "close_nowait", closing)
    return made, closed


#: A request is under way by then, a WebSocket is not.
CALLS = pytest.mark.parametrize(
    ("call", "error"),
    [("get", (ConnectionClosedError, "client is closed")), ("websocket", (RuntimeError, "connection pool is closed"))],
    ids=["get", "websocket"],
)


@CALLS
def test_a_finalizer_may_close_the_pool_while_it_is_first_used_sync(serve, monkeypatch, call, error):
    with serve(ending_app()) as srv:
        c = SyncClient(config=CFG)
        made, closed = while_built(monkeypatch, c.close)
        with pytest.raises(error[0], match=error[1]):
            getattr(c, call)(ws_url(srv, "/echo") if call == "websocket" else srv.url())
        assert len(made) == 1 and closed == made
        assert not c._pool._groups and not len(c._pool._tls_contexts)


@CALLS
async def test_a_finalizer_may_close_the_pool_while_it_is_first_used_async(serve, monkeypatch, call, error):
    """That of a shared pool: nothing awaits AsyncClient.close() in a finalizer."""
    with serve(ending_app()) as srv:
        pool = ConnectionPool(CFG)
        async with AsyncClient(config=CFG, pool=pool) as c:
            made, closed = while_built(monkeypatch, pool.close)
            with pytest.raises(error[0], match=error[1]):
                await getattr(c, call)(ws_url(srv, "/echo") if call == "websocket" else srv.url())
            assert len(made) == 1 and closed == made
        assert not pool._groups and not len(pool._tls_contexts)


def test_a_finalizer_may_use_the_pool_while_it_is_first_used_sync(serve, monkeypatch):
    with serve(ending_app()) as srv, SyncClient(config=CFG) as c:
        made, closed = while_built(monkeypatch, lambda: c.get(srv.url()))
        c.get(srv.url())
        assert list(c._pool._groups.values()) == made[:1] and closed == made[1:] and len(made) == 2


async def test_a_finalizer_may_use_the_pool_while_it_is_first_used_async(serve, monkeypatch):
    with serve(ending_app()) as srv:
        pool = ConnectionPool(CFG)
        async with AsyncClient(config=CFG, pool=pool) as c:
            with SyncClient(config=CFG, pool=pool) as other:
                made, closed = while_built(monkeypatch, lambda: other.get(srv.url()))
                await c.get(srv.url())
            assert list(pool._groups.values()) == made[:1] and closed == made[1:] and len(made) == 2
        pool.close()


def test_a_failed_setup_leaves_nothing_in_a_pool_closed_meanwhile_sync(monkeypatch):
    c = SyncClient(config=CFG)
    made, _ = while_built(monkeypatch, c.close, OSError("no key log"))
    with pytest.raises(OSError, match="no key log"):
        c.get("http://127.0.0.1/")
    assert not made and not len(c._pool._tls_contexts)


async def test_a_failed_setup_leaves_nothing_in_a_pool_closed_meanwhile_async(monkeypatch):
    pool = ConnectionPool(CFG)
    async with AsyncClient(config=CFG, pool=pool) as c:
        made, _ = while_built(monkeypatch, pool.close, OSError("no key log"))
        with pytest.raises(OSError, match="no key log"):
            await c.get("http://127.0.0.1/")
    assert not made and not len(pool._tls_contexts)


def test_a_failed_setup_keeps_the_tls_contexts_of_an_open_pool(monkeypatch):
    with SyncClient(config=CFG) as c:
        while_built(monkeypatch, lambda: None, OSError("no key log"))
        with pytest.raises(OSError, match="no key log"):
            c.get("http://127.0.0.1/")
        assert len(c._pool._tls_contexts) == 1


def detached_at(step, at_exit):
    """Takes a pool's groups; a finalizer adds one before instruction ``step``: did it run, and is it lost?"""
    pool, group, code, count = ConnectionPool(CFG), object(), ConnectionPool._detach.__code__, 0

    def finalizer(called, offset):
        nonlocal count
        count += 1
        if count == step:
            pool._groups["used by the finalizer"] = group

    monitoring, event = sys.monitoring, sys.monitoring.events.INSTRUCTION
    tool = next(i for i in range(6) if monitoring.get_tool(i) is None)
    pool._groups["used before"] = object()
    monitoring.use_tool_id(tool, "finalizer")
    try:
        monitoring.register_callback(tool, event, finalizer)
        monitoring.set_local_events(tool, code, event)
        taken = pool._detach(at_exit=at_exit)
    finally:
        monitoring.set_local_events(tool, code, 0)
        monitoring.register_callback(tool, event, None)
        monitoring.free_tool_id(tool)
    lost = group not in taken and group not in pool._groups.values()
    pool._groups.clear()
    pool.close()
    return count >= step, lost


@pytest.mark.parametrize("at_exit", [False, True], ids=["close", "exit"])
def test_a_finalizer_may_use_the_pool_while_its_groups_are_taken(at_exit):
    """Whenever it runs, its group is closed with the others or stays in the pool. The same for both forms."""
    step = 1
    while (result := detached_at(step, at_exit))[0]:
        assert result == (True, False), step
        step += 1
    assert step > 10


class Context:
    """Stands in for a TLS context; the garbage collector may run when its key log ends."""

    def __init__(self, on_stop=lambda: None):
        self.on_stop, self.stopped = on_stop, 0

    def _stop_keylog(self):
        self.stopped += 1
        self.on_stop()


@pytest.mark.parametrize("shared", [False, True], ids=["client", "pool"])
def test_a_finalizer_may_close_the_pool_while_it_is_closed_sync(serve, shared):
    with serve(ending_app()) as srv:
        pool = ConnectionPool(CFG) if shared else None
        c = SyncClient(config=CFG, pool=pool)
        c.get(srv.url())
        close = pool.close if pool else c.close
        contexts = [Context(close), Context()]
        c._pool._tls_contexts._contexts.update(enumerate(contexts))
        close()
        assert [context.stopped for context in contexts] == [1, 1]
        assert not c._pool._groups and not len(c._pool._tls_contexts)
        c.close()


async def test_a_finalizer_may_close_the_pool_while_it_is_closed_async(serve):
    with serve(ending_app()) as srv:
        c = AsyncClient(config=CFG)
        await c.get(srv.url())
        contexts = [Context(c._pool.close), Context()]
        c._pool._tls_contexts._contexts.update(enumerate(contexts))
        await c.close()
        assert [context.stopped for context in contexts] == [1, 1]
        assert not c._pool._groups and not len(c._pool._tls_contexts)


def test_a_finalizer_may_use_the_pool_while_a_tls_context_is_built():
    """Its context is the one the cache keeps: clear() has to reach every context in use."""
    made = []

    class Config:
        def build(self, **kwargs):
            if not made:
                made.append(None)
                assert cache.get(["h2"]) is made[1]
            made.append(Context())
            return made[-1]

    cache = TLSContextCache(Config())
    assert cache.get(["h2"]) is made[1]
    assert [context.stopped for context in made[1:]] == [0, 1]
    cache.clear()
    assert [context.stopped for context in made[1:]] == [1, 1]


def test_closed_right_after_abort_sync(serve):
    with serve(ending_app()) as srv, SyncClient(config=CFG) as c:
        ws = c.websocket(ws_url(srv, "/echo"))
        assert (ws.close_code, ws.close_reason) == (None, None)
        ws.abort()
        assert ws.closed
        assert (ws.close_code, ws.close_reason) == (1006, "")
        assert ws.receive(5).type is WSMsgType.CLOSE


async def test_closed_right_after_abort_async(serve):
    with serve(ending_app()) as srv:
        async with AsyncClient(config=CFG) as c:
            ws = await c.websocket(ws_url(srv, "/echo"))
            assert (ws.close_code, ws.close_reason) == (None, None)
            ws.abort()
            assert ws.closed
            assert (ws.close_code, ws.close_reason) == (1006, "")
            assert (await ws.receive(5)).type is WSMsgType.CLOSE


@pytest.mark.filterwarnings("ignore:unclosed")
async def test_closed_right_after_its_client_is_finalized(serve):
    with serve(ending_app()) as srv:
        sync, client = SyncClient(config=CFG), AsyncClient(config=CFG)
        sockets = [sync.websocket(ws_url(srv, "/echo")), await client.websocket(ws_url(srv, "/echo"))]
        for c in (sync, client):
            c._abort_sockets()
        assert [ws.closed for ws in sockets] == [True, True]
        sync.close()
        await client.close()


def test_a_fork_child_starts_with_an_empty_registry():
    with SyncClient(config=CFG) as c:
        c._sockets_prune_at = 500
        c._after_fork()
        assert c._sockets_prune_at == 16


def subprotocols(first: str, second: str) -> Application:
    app = Application()

    @app.websocket("/")
    async def ws(request: AsyncRequest):
        fields = {"Sec-WebSocket-Protocol": first, "sec-websocket-protocol": second}
        return await request.websocket(headers=fields)

    return app


TWO = pytest.mark.parametrize("fields", [("a", "b"), ("a", "a"), ("", "a"), ("a", "")])


@TWO
def test_a_server_may_choose_one_subprotocol_only_sync(serve, fields, monkeypatch):
    monkeypatch.setattr("wirehawk.web.websocket._NEGOTIATED", frozenset())  # so that this server can break the rule
    with serve(subprotocols(*fields)) as srv, SyncClient(config=CFG) as c:
        with pytest.raises(WirehawkError, match="Sec-WebSocket-Protocol in handshake response"):
            c.websocket(ws_url(srv, "/"), subprotocols=["a", "b"])


@TWO
async def test_a_server_may_choose_one_subprotocol_only_async(serve, fields, monkeypatch):
    monkeypatch.setattr("wirehawk.web.websocket._NEGOTIATED", frozenset())  # so that this server can break the rule
    with serve(subprotocols(*fields)) as srv:
        async with AsyncClient(config=CFG) as c:
            with pytest.raises(WirehawkError, match="Sec-WebSocket-Protocol in handshake response"):
                await c.websocket(ws_url(srv, "/"), subprotocols=["a", "b"])


class EndsMeanwhile:
    """A WebSocket whose abort() by the finalizer comes together with its end in another thread."""

    def __init__(self, client: Any, others: list[EndsMeanwhile]) -> None:
        self.client, self.others, self.aborted, self._native = client, others, 0, self

    def abort(self) -> None:
        self.aborted += 1
        for ws in self.others:
            self.client._forget_socket(ws)


@pytest.mark.parametrize("kind", [SyncClient, AsyncClient])
def test_the_finalizer_ends_every_websocket(kind):
    c = kind(config=CFG)
    sockets: list[EndsMeanwhile] = []
    sockets += [EndsMeanwhile(c, sockets) for _ in range(5)]
    c._sockets = set(sockets)
    c._abort_sockets()
    assert [ws.aborted for ws in sockets] == [1] * 5
    c._close_pools()


def test_a_websocket_does_not_keep_its_client(serve):
    with serve(ending_app()) as srv:
        c = SyncClient(config=CFG)
        ws = c.websocket(ws_url(srv, "/echo"))
        with pytest.warns(ResourceWarning, match="unclosed SyncClient"):
            del c
            gc.collect()
        ws.abort()


# ------------------------------------------------------------------ text that is already encoded
#: What ``send_text`` takes besides ``str``, and what must arrive: ASCII, other UTF-8, empty, and
#: more than the 4 KiB up to which the session copies the bytes.
ENCODED = ["plain", "Tür ö € 🦅", "", "x" * 5000, "ü" * 70000]


def encoded_as(kind: type, text: str) -> Any:
    return kind(text.encode())


@pytest.mark.parametrize("kind", [bytes, bytearray, memoryview])
@pytest.mark.parametrize("compression", [False, True], ids=["plain", "deflate"])
async def test_send_text_takes_utf8_bytes(serve, kind, compression):
    """Bytes go out as a text message, from the server and from the client (which masks them)."""
    app = Application()
    got: list[tuple[WSMsgType, Any]] = []

    @app.websocket("/ws")
    async def ws_handler(request: AsyncRequest) -> None:
        async with await request.websocket() as ws:
            async for msg in ws:
                got.append((msg.type, msg.data))
                await ws.send_text(encoded_as(kind, msg.data))

    with serve(app) as srv:
        async with AsyncClient(config=CFG) as c:
            ws = await c.websocket(ws_url(srv, "/ws"), config=WebSocketConfig(compression=compression))
            for text in ENCODED:
                payload = encoded_as(kind, text)
                await ws.send_text(payload)
                if kind is bytearray:
                    payload[:] = b"!" * len(payload)  # the session has its own copy
                msg = await ws.receive(timeout=5)
                assert (msg.type, msg.data) == (WSMsgType.TEXT, text)
            await ws.close()
    assert got == [(WSMsgType.TEXT, text) for text in ENCODED]


@pytest.mark.parametrize("kind", [bytes, bytearray, memoryview])
def test_send_text_takes_utf8_bytes_sync(serve, kind):
    app = Application()
    got: list[tuple[WSMsgType, Any]] = []

    @app.websocket("/ws")
    def ws_handler(request: SyncRequest) -> None:
        with request.websocket() as ws:
            for msg in ws:
                got.append((msg.type, msg.data))
                ws.send_text(encoded_as(kind, msg.data))

    with serve(app) as srv, SyncClient(config=CFG) as c:
        ws = c.websocket(ws_url(srv, "/ws"))
        for text in ENCODED:
            ws.send_text(encoded_as(kind, text))
            msg = ws.receive(timeout=5)
            assert (msg.type, msg.data) == (WSMsgType.TEXT, text)
        ws.close()
    assert got == [(WSMsgType.TEXT, text) for text in ENCODED]


#: Not UTF-8 (RFC 3629): a lone continuation byte, a cut sequence, an overlong form, a surrogate, beyond U+10FFFF.
NOT_UTF8 = [b"\x80", b"abc\xc3", b"\xc0\xaf", b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"x" * 5000 + b"\xff"]


async def test_send_text_refuses_bytes_that_are_not_utf8(serve):
    """Nothing is sent, the socket stays open, and the peer never sees a text message it must fail with 1007."""
    app = Application()
    errors: list[str] = []

    @app.websocket("/ws")
    async def ws_handler(request: AsyncRequest) -> None:
        async with await request.websocket() as ws:
            for bad in NOT_UTF8:
                with pytest.raises(ValueError, match="not valid UTF-8") as e:
                    await ws.send_text(bad)
                errors.append(str(e.value))
            for invalid in (3, [1]):
                with pytest.raises(TypeError):
                    await ws.send_text(invalid)
            await ws.send_text(b"still open")

    with serve(app) as srv:
        async with AsyncClient(config=CFG) as c:
            ws = await c.websocket(ws_url(srv, "/ws"))
            for bad in NOT_UTF8:
                with pytest.raises(ValueError, match="not valid UTF-8"):
                    await ws.send_text(bytearray(bad))
            assert await ws.receive_text(timeout=5) == "still open"
            msg = await ws.receive(timeout=5)
            assert msg.type is WSMsgType.CLOSE and msg.close_code == 1000
    assert len(errors) == len(NOT_UTF8) and "at byte 5000" in errors[-1]


def test_send_text_refuses_bytes_that_are_not_utf8_sync(serve):
    app = Application()
    refused = 0

    @app.websocket("/ws")
    def ws_handler(request: SyncRequest) -> None:
        nonlocal refused
        with request.websocket() as ws:
            for bad in NOT_UTF8:
                with pytest.raises(ValueError, match="not valid UTF-8"):
                    ws.send_text(bad)
                refused += 1
            for invalid in (3, [1]):
                with pytest.raises(TypeError):
                    ws.send_text(invalid)
            ws.send_text(b"still open")

    with serve(app) as srv, SyncClient(config=CFG) as c:
        ws = c.websocket(ws_url(srv, "/ws"))
        for bad in NOT_UTF8:
            with pytest.raises(ValueError, match="not valid UTF-8"):
                ws.send_text(memoryview(bad))
        assert ws.receive_text(timeout=5) == "still open"
        msg = ws.receive(timeout=5)
        assert msg.type is WSMsgType.CLOSE and msg.close_code == 1000
    assert refused == len(NOT_UTF8)


async def test_send_text_bytes_on_a_closed_socket_and_send_json_stay_text(serve):
    app = Application()

    @app.websocket("/ws")
    async def ws_handler(request: AsyncRequest) -> None:
        async with await request.websocket() as ws:
            await ws.send_json({"name": "Tür", "n": 1})
            await ws.send_json({"n": 2}, binary=True)

    def sync_part(url: str) -> None:
        with SyncClient(config=CFG) as c:
            ws = c.websocket(url)
            assert ws.receive(timeout=5).type is WSMsgType.TEXT
            ws.close()
            with pytest.raises(WirehawkError):
                ws.send_text(b"late")
            with pytest.raises(ValueError, match="not valid UTF-8"):  # checked first, as close() checks its code
                ws.send_text(b"\xff")

    with serve(app) as srv:
        async with AsyncClient(config=CFG) as c:
            ws = await c.websocket(ws_url(srv, "/ws"))
            first, second = await ws.receive(timeout=5), await ws.receive(timeout=5)
            assert (first.type, first.data) == (WSMsgType.TEXT, '{"name":"Tür","n":1}')
            assert (second.type, second.data) == (WSMsgType.BINARY, b'{"n":2}')
            assert (await ws.receive(timeout=5)).type is WSMsgType.CLOSE
            with pytest.raises(WebSocketClosed):
                await ws.send_text(b"late")
            with pytest.raises(ValueError, match="not valid UTF-8"):
                await ws.send_text(b"\xff")
        await asyncio.to_thread(sync_part, ws_url(srv, "/ws"))


async def test_cancelled_send_of_encoded_text_keeps_the_frames_whole(serve):
    """Senders that are cancelled while they wait for the write leave the other messages whole and in order."""
    app = Application()
    payloads = [(b"%04d" % i) + b"p" * random.choice((10, 5000, 90000)) for i in range(60)]

    @app.websocket("/ws")
    async def ws_handler(request: AsyncRequest) -> None:
        async with await request.websocket() as ws:
            tasks = [asyncio.ensure_future(ws.send_text(p)) for p in payloads]
            await asyncio.sleep(0)
            for task in tasks[1::2]:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await ws.send_text(b"end")
            await ws.receive(timeout=5)

    with serve(app) as srv:
        async with AsyncClient(config=CFG) as c:
            ws = await c.websocket(ws_url(srv, "/ws"), config=WebSocketConfig(max_queue=4))
            seen = []
            while (text := await ws.receive_text(timeout=5)) != "end":
                await asyncio.sleep(0.001)  # a reader that is slower than the sender
                seen.append(text.encode())
            await ws.close()
    # Every message that arrived is one that was sent, whole, and they kept their order.
    assert [p for p in payloads if p in seen] == seen
    assert set(payloads[0::2]) <= set(seen)


# ------------------------------------------------------------------ set_max_message_size
async def test_set_max_message_size(serve):
    """A small limit until the handler raises it, before the answer that lets the client send more."""
    app = Application()

    @app.websocket("/ws")
    async def ws_handler(request: AsyncRequest) -> None:
        async with await request.websocket(config=WebSocketConfig(max_message_size=100)) as ws:
            assert await ws.receive_text(timeout=5) == "a" * 100
            ws.set_max_message_size(10_000)
            await ws.send_text("more")
            assert len(await ws.receive_bytes(timeout=5)) == 10_000
            ws.set_max_message_size(0)  # no limit
            await ws.send_text("anything")
            assert len(await ws.receive_bytes(timeout=5)) == 5 << 20
            ws.set_max_message_size(50)  # and down again
            await ws.send_text("less")
            await ws.receive(timeout=5)

    with serve(app) as srv:
        async with AsyncClient(config=CFG) as c:
            ws = await c.websocket(ws_url(srv, "/ws"), config=WebSocketConfig(compression=False, max_message_size=4))
            await ws.send_text("a" * 100)
            assert await ws.receive_text(timeout=5) == "more"
            # The client's own limit of 4 bytes would refuse the answer of 8: raised before what brings it.
            ws.set_max_message_size(8)
            await ws.send_bytes(bytes(10_000))
            assert await ws.receive_text(timeout=5) == "anything"
            await ws.send_bytes(bytes(5 << 20))
            assert await ws.receive_text(timeout=5) == "less"
            await ws.send_bytes(bytes(51))
            msg = await ws.receive(timeout=5)
            assert msg.type is WSMsgType.CLOSE and msg.close_code == 1009
            ws.set_max_message_size(1)  # on a session that has ended: nothing happens


def test_set_max_message_size_sync(serve):
    app = Application()

    @app.websocket("/ws")
    def ws_handler(request: SyncRequest) -> None:
        with request.websocket(config=WebSocketConfig(max_message_size=100)) as ws:
            assert ws.receive_text(timeout=5) == "a" * 100
            ws.set_max_message_size(10_000)
            ws.send_text("more")
            assert len(ws.receive_bytes(timeout=5)) == 10_000
            ws.set_max_message_size(0)
            ws.send_text("anything")
            assert len(ws.receive_bytes(timeout=5)) == 5 << 20
            ws.set_max_message_size(50)
            ws.send_text("less")
            ws.receive(timeout=5)

    with serve(app) as srv, SyncClient(config=CFG) as c:
        ws = c.websocket(ws_url(srv, "/ws"), config=WebSocketConfig(compression=False, max_message_size=4))
        ws.send_text("a" * 100)
        assert ws.receive_text(timeout=5) == "more"
        ws.set_max_message_size(8)
        ws.send_bytes(bytes(10_000))
        assert ws.receive_text(timeout=5) == "anything"
        ws.send_bytes(bytes(5 << 20))
        assert ws.receive_text(timeout=5) == "less"
        ws.send_bytes(bytes(51))
        msg = ws.receive(timeout=5)
        assert msg.type is WSMsgType.CLOSE and msg.close_code == 1009
        ws.set_max_message_size(1)


@pytest.mark.parametrize("without_raising", [True, False], ids=["kept", "raised"])
async def test_small_limit_refuses_what_only_the_raised_one_takes(serve, without_raising):
    """The counter-test: the same message is refused with 1009 unless the limit was raised."""
    app = Application()

    @app.websocket("/ws")
    async def ws_handler(request: AsyncRequest) -> None:
        async with await request.websocket(config=WebSocketConfig(max_message_size=100)) as ws:
            if not without_raising:
                ws.set_max_message_size(101)
            await ws.send_text("go")
            await ws.receive(timeout=5)
            await ws.send_text("taken")

    with serve(app) as srv:
        async with AsyncClient(config=CFG) as c:
            ws = await c.websocket(ws_url(srv, "/ws"), config=WebSocketConfig(compression=False))
            assert await ws.receive_text(timeout=5) == "go"
            await ws.send_bytes(bytes(101))
            msg = await ws.receive(timeout=5)
            if without_raising:
                assert msg.type is WSMsgType.CLOSE and msg.close_code == 1009
            else:
                assert msg.data == "taken"


@pytest.mark.parametrize(
    ("size", "error", "match"),
    [
        (-1, ValueError, "must be >= 0"),
        (2**64, ValueError, "must fit"),
        (1.5, TypeError, "must be an int, not float"),
        (True, TypeError, "must be an int, not bool"),
        ("64", TypeError, "must be an int, not str"),
        (None, TypeError, "must be an int, not NoneType"),
    ],
)
def test_set_max_message_size_refuses_other_values(serve, size, error, match):
    app = Application()
    raised: list[BaseException] = []

    @app.websocket("/a")
    async def async_handler(request: AsyncRequest) -> None:
        async with await request.websocket() as ws:
            try:
                ws.set_max_message_size(size)
            except Exception as e:
                raised.append(e)

    @app.websocket("/s")
    def sync_handler(request: SyncRequest) -> None:
        with request.websocket() as ws:
            try:
                ws.set_max_message_size(size)
            except Exception as e:
                raised.append(e)

    with serve(app) as srv, SyncClient(config=CFG) as c:
        for path in ("/a", "/s"):
            ws = c.websocket(ws_url(srv, path))
            with pytest.raises(error, match=match):
                ws.set_max_message_size(size)
            assert ws.receive(timeout=5).type is WSMsgType.CLOSE
    assert [type(e) for e in raised] == [error, error]


@pytest.mark.parametrize("name", ["Sec-WebSocket-Accept", "sec-websocket-protocol", "Sec-WebSocket-Extensions"])
@pytest.mark.parametrize("kind", ["async", "sync"])
def test_headers_of_the_handshake_itself_are_refused(serve, kind, name):
    """They would contradict what was negotiated."""
    errors: list[str] = []
    app = Application()
    if kind == "async":

        @app.get("/")
        async def handler(request: AsyncRequest) -> Response:
            with pytest.raises(ValueError, match="(?i)" + name) as info:
                await request.websocket(headers={name: "x"})
            errors.append(str(info.value))
            return Response(status=409)

    else:

        @app.get("/")
        def sync_handler(request: SyncRequest) -> Response:
            with pytest.raises(ValueError, match="(?i)" + name) as info:
                request.websocket(headers={name: "x"})
            errors.append(str(info.value))
            return Response(status=409)

    with serve(app) as srv, SyncClient() as c:
        with pytest.raises(WebSocketHandshakeError) as info:
            c.websocket(srv.url().replace("http", "ws", 1)).__enter__()
        assert info.value.status_code == 409
        # Whatever the client sent: here it is no handshake at all.
        assert c.get(srv.url()).status_code == 409
    assert len(errors) == 2
