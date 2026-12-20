"""WebSocket session API: receive timeouts, close states, exception(), close codes,
concurrent senders and per-socket heartbeat / size limits (server and client)."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import os
import random
import socket
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager

import pytest
from wirehawk import WebSocketError
from wirehawk.client import AsyncClient, Client, ClientConfig
from wirehawk.web import Application, Request, SyncRequest, WebSocketConfig, WSMsgType
from wirehawk.websocket import validate_close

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
    """One unmasked (server to client) frame: (opcode, payload)."""
    b0, b1 = recv_exact(s, 2)
    n = b1 & 0x7F
    if n == 126:
        n = int.from_bytes(recv_exact(s, 2), "big")
    elif n == 127:
        n = int.from_bytes(recv_exact(s, 8), "big")
    return b0 & 0x0F, recv_exact(s, n)


@contextmanager
def raw_ws_client(port: int, path: str) -> Iterator[socket.socket]:
    """A hand-rolled client that completes the handshake and then does nothing on its own."""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        key = base64.b64encode(os.urandom(16)).decode()
        s.sendall(
            (
                f"GET {path} HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n"
            ).encode()
        )
        head = b""
        while b"\r\n\r\n" not in head:
            head += s.recv(1)
        assert head.startswith(b"HTTP/1.1 101"), head
        yield s


def start_receiver(receive) -> threading.Thread:
    """Run ``receive`` in a thread and return once it is (almost surely) blocked in it."""
    started = threading.Event()

    def run() -> None:
        started.set()
        receive()

    t = threading.Thread(target=run)
    t.start()
    started.wait(5)
    time.sleep(0.1)  # from the event to the native receive is a few microseconds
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
    async def drip(request: Request) -> None:
        async with await request.websocket() as ws:
            async for msg in ws:
                n = int(msg.data)
                for i in range(n):
                    if random.random() < 0.3:
                        await asyncio.sleep(random.random() * 0.004)
                    await ws.send_json({"i": i})

    @app.websocket("/quiet")
    async def quiet(request: Request) -> None:
        async with await request.websocket() as ws:
            async for msg in ws:
                await asyncio.sleep(0.15)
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
    with serve(drip_app()) as srv, Client(config=CFG) as c, c.websocket(ws_url(srv, "/quiet")) as ws:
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
    with serve(drip_app()) as srv, Client(config=CFG) as c, c.websocket(ws_url(srv, "/drip")) as ws:
        ws.send_text(str(n))
        got: list[int] = []
        while len(got) < n:
            with contextlib.suppress(TimeoutError):
                got.append(ws.receive_json(timeout=random.choice((0.0005, 0.001, 0.002)))["i"])
        assert got == list(range(n))


def timeout_handler_app(seen: list) -> Application:
    app = Application()

    @app.websocket("/async")
    async def a(request: Request) -> None:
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
    with serve(timeout_handler_app(seen)) as srv, Client(config=CFG) as c, c.websocket(ws_url(srv, f"/{kind}")) as ws:
        assert ws.receive_text(timeout=5) == "ready"
        ws.send_text("hi")
        assert ws.receive(timeout=5).type is WSMsgType.CLOSE
    assert seen == [TimeoutError] * 4 + ["hi"]


async def test_receive_timeout_must_not_be_negative(serve):
    with serve(drip_app()) as srv:
        with Client(config=CFG) as c, c.websocket(ws_url(srv, "/quiet")) as ws:
            with pytest.raises(ValueError):
                ws.receive(timeout=-1)
        async with AsyncClient(config=CFG) as ac, await ac.websocket(ws_url(srv, "/quiet")) as aws:
            with pytest.raises(ValueError):
                await aws.receive(timeout=-1)


# ------------------------------------------------------------------ CLOSE / CLOSING / CLOSED
def closer_app(events: list) -> Application:
    app = Application()

    @app.websocket("/close-async")
    async def close_async(request: Request) -> None:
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
    async def hold(request: Request) -> None:
        async with await request.websocket() as ws:
            async for _ in ws:
                pass

    @app.websocket("/closing-async")
    async def closing_async(request: Request) -> None:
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
    with serve(closer_app(events)) as srv, Client(config=CFG) as c:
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
    with serve(closer_app([])) as srv, Client(config=CFG) as c:
        ws = c.websocket(ws_url(srv, "/hold"))
        got: list = []
        t = start_receiver(lambda: got.extend(ws))
        ws.close()
        t.join(5)
        assert not t.is_alive() and got == []


def test_sync_close_wakes_a_receiver_in_another_thread_with_closing(serve):
    with serve(closer_app([])) as srv, Client(config=CFG) as c:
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
    async def a(request: Request) -> None:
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
        with Client(config=CFG) as sc:
            sws = sc.websocket(ws_url(srv, "/hold"))
            sws.abort()
            assert sws.receive(timeout=5).close_code == 1006
            assert sws.exception() is None


@pytest.mark.parametrize("kind", ["async", "sync"])
async def test_peer_drop_sets_exception(serve, kind):
    app = Application()
    seen: dict[str, object] = {}

    @app.websocket("/async")
    async def a(request: Request) -> None:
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
    with serve(closer_app([])) as srv, Client(config=CFG) as c, c.websocket(ws_url(srv, "/hold")) as ws:
        t = threading.Thread(target=quiet_receive, args=(ws, 0.5))
        t.start()
        time.sleep(0.1)
        msg = ws.receive(timeout=0.2)
        assert msg.type is WSMsgType.ERROR
        assert isinstance(ws.exception(), WebSocketError)
        t.join(2)


async def test_async_concurrent_receive_error_is_recorded(serve):
    with serve(closer_app([])) as srv:
        async with AsyncClient(config=CFG) as c, await c.websocket(ws_url(srv, "/hold")) as ws:
            first = asyncio.create_task(ws.receive(timeout=0.5))
            await asyncio.sleep(0.05)
            msg = await ws.receive(timeout=0.2)
            assert msg.type is WSMsgType.ERROR
            assert isinstance(ws.exception(), WebSocketError)
            with pytest.raises(TimeoutError):
                await first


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
    async def a(request: Request) -> None:
        ws = await request.websocket()
        msg = await ws.receive()
        events.append(("a", msg.close_code, msg.reason))

    @app.websocket("/s")
    def s(request: SyncRequest) -> None:
        ws = request.websocket()
        msg = ws.receive()
        events.append(("s", msg.close_code, msg.reason))

    @app.websocket("/server-closes")
    async def server_closes(request: Request) -> None:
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
        with Client(config=CFG) as sc:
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
    async def sink(request: Request) -> None:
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
    with serve(sink_app(results)) as srv, Client(config=CFG) as c, c.websocket(ws_url(srv, "/sink")) as ws:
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
    async def fan(request: Request) -> None:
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

    with serve(app) as srv, Client(config=CFG) as c, c.websocket(ws_url(srv, "/fan")) as ws:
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
    async def a(request: Request) -> None:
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
def silent_ws_server() -> Iterator[int]:
    """A server that accepts the WebSocket handshake and then never answers anything."""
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
    with silent_ws_server() as port, Client(config=CFG) as c:
        cfg = WebSocketConfig(ping_interval=0.1, ping_timeout=0.2, close_timeout=0.2)
        ws = c.websocket(f"ws://127.0.0.1:{port}/", config=cfg)
        msg = ws.receive(timeout=10)
        assert msg.type is WSMsgType.CLOSE and msg.close_code == 1011
        assert isinstance(ws.exception(), WebSocketError)
        assert ws.close_reason == "keepalive ping timeout"


async def test_per_socket_max_message_size(serve):
    app = Application()

    @app.websocket("/small")
    async def small(request: Request) -> None:
        async with await request.websocket(config=WebSocketConfig(max_message_size=1024)) as ws:
            async for msg in ws:
                await ws.send_bytes(msg.data * 4)  # 4 KiB answers to the client's 1 KiB

    @app.websocket("/big")
    async def big(request: Request) -> None:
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

    with serve(app) as srv, Client(config=CFG) as c:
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
