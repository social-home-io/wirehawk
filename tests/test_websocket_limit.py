"""``Limits(max_websockets=)``: how many WebSockets a client may have open."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import gc
import hashlib
import os
import signal
import socket
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor

import pytest
from test_proxy_response import FORMS, proxied
from test_websocket_connection_limit import SHARDS, connections, gated, until, until_async  # noqa: F401  (a fixture)
from wirehawk import (
    ConnectError,
    ConnectionClosedError,
    ReadTimeout,
    WebSocketError,
    WebSocketHandshakeError,
    WebSocketLimitError,
)
from wirehawk.client import AsyncClient, ClientConfig, ConnectionPool, Limits, SyncClient, Timeout
from wirehawk.websocket import WSMsgType


class Leave(KeyboardInterrupt):
    """An event loop doesn't hold it back, as it does with other exceptions of a task."""


ONE = {"max_websockets": 1}
REFUSED = r"max_websockets=1\b"
AGAIN = 30  # often enough to meet a place that comes back a moment too late


@contextlib.contextmanager
def raw_server(then: Callable[[socket.socket], None]) -> Iterator[str]:
    """Accepts each handshake and leaves the connection to ``then``. It stays open when ``then`` returns."""
    kept: list[socket.socket] = []
    stopping: list[bool] = []

    def serve_one(peer: socket.socket) -> None:
        head = b""
        while b"\r\n\r\n" not in head:
            if not (data := peer.recv(4096)):
                return
            head += data
        key = next(line for line in head.split(b"\r\n") if line.lower().startswith(b"sec-websocket-key:"))[18:].strip()
        accept = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
        peer.sendall(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n"
        )
        with contextlib.suppress(OSError):
            then(peer)

    def accept_all() -> None:
        with contextlib.suppress(OSError):
            while not stopping:
                kept.append(listener.accept()[0])
                threading.Thread(target=serve_one, args=(kept[-1],), daemon=True).start()

    with socket.create_server(("127.0.0.1", 0)) as listener:
        thread = threading.Thread(target=accept_all, daemon=True)
        thread.start()
        yield f"ws://127.0.0.1:{listener.getsockname()[1]}/"
        stopping.append(True)
        socket.create_connection(listener.getsockname()).close()  # accept() returns
        thread.join(8)
    for peer in kept:
        peer.close()


def answers_the_close_only(peer: socket.socket) -> None:
    """The closing handshake is complete, but the server doesn't close the connection."""
    peer.recv(100)
    peer.sendall(b"\x88\x02\x03\xe8")


def closes(peer: socket.socket) -> None:
    peer.sendall(b"\x88\x02\x03\xe8")


def is_lost(peer: socket.socket) -> None:
    peer.shutdown(socket.SHUT_RDWR)


def breaks_the_protocol(peer: socket.socket) -> None:
    peer.sendall(b"\xff\x00")


ENDS = pytest.mark.parametrize("end", [closes, is_lost, breaks_the_protocol])


def small(limits: dict[str, int], shards: int = 1, **options: object) -> ClientConfig:
    return ClientConfig(  # type: ignore[arg-type]
        trust_env=False, io_threads=shards, limits=Limits(pool_shards=shards, **limits), **options
    )


# ---------------------------------------------------------------- at the limit


@SHARDS
def test_refused_at_once_sync(gated, shards):  # noqa: F811
    config = gated.config({"max_websockets": 2, "max_connections": 2}, shards)
    with SyncClient(config=config) as c:
        first, second = c.websocket(gated.url("/ws")), c.websocket(gated.url("/ws"))
        start = time.monotonic()
        with pytest.raises(WebSocketLimitError, match=r"max_websockets=2\b"):
            c.websocket(gated.url("/ws?never"))
        assert time.monotonic() - start < 2  # not after Timeout(pool=8)
        assert c.get(gated.url("/")).text == "ok"  # requests don't mind
        first.close()
        with c.websocket(gated.url("/ws")) as third:
            for ws in (second, third):
                ws.send_text("a")
                assert ws.receive_text(timeout=8) == "a"
        second.close()
    assert "never" not in gated.seen


@SHARDS
async def test_refused_at_once_async(gated, shards):  # noqa: F811
    config = gated.config({"max_websockets": 2, "max_connections": 2}, shards)
    async with AsyncClient(config=config) as c:
        first, second = await c.websocket(gated.url("/ws")), await c.websocket(gated.url("/ws"))
        async with asyncio.timeout(2):
            with pytest.raises(WebSocketLimitError, match=r"max_websockets=2\b"):
                await c.websocket(gated.url("/ws?never"))
        assert (await c.get(gated.url("/"))).text == "ok"
        await first.close()
        async with await c.websocket(gated.url("/ws")) as third:
            for ws in (second, third):
                await ws.send_text("a")
                assert await ws.receive_text(timeout=8) == "a"
        await second.close()
    assert "never" not in gated.seen


def test_a_handshake_counts_sync(gated):  # noqa: F811
    with SyncClient(config=gated.config(ONE)) as c, ThreadPoolExecutor(1) as pool:
        call = pool.submit(c.websocket, gated.url("/slow"))
        until(lambda: gated.ongoing == 1)
        with pytest.raises(WebSocketLimitError, match=REFUSED):
            c.websocket(gated.url("/ws"))
        gated.gate.set()
        call.result(8).close()


async def test_a_handshake_counts_async(gated):  # noqa: F811
    async with AsyncClient(config=gated.config(ONE)) as c, asyncio.TaskGroup() as tasks:
        call = tasks.create_task(c.websocket(gated.url("/slow")))
        await until_async(lambda: gated.ongoing == 1)
        with pytest.raises(WebSocketLimitError, match=REFUSED):
            await c.websocket(gated.url("/ws"))
        gated.gate.set()
        await (await call).close()


def test_a_burst_from_threads(gated):  # noqa: F811
    """Never more than the limit, whichever threads they come from."""
    with SyncClient(config=gated.config({"max_websockets": 5}, 2)) as c, ThreadPoolExecutor(16) as pool:
        calls = [pool.submit(c.websocket, gated.url("/ws")) for _ in range(40)]
        opened = [call.result(8) for call in calls if call.exception(8) is None]
        errors = [error for call in calls if (error := call.exception(8)) is not None]
        assert len(opened) == 5
        assert {type(error) for error in errors} == {WebSocketLimitError}
        for ws in opened:
            ws.close()


# ---------------------------------------------------------- the place is free again


def test_after_close_sync():
    """At once, although the server is slow to close the connection."""
    with raw_server(answers_the_close_only) as url, SyncClient(config=small(ONE)) as c:
        for _ in range(AGAIN):
            c.websocket(url).close()


async def test_after_close_async():
    with raw_server(answers_the_close_only) as url:
        async with AsyncClient(config=small(ONE)) as c:
            for _ in range(AGAIN):
                await (await c.websocket(url)).close()


@ENDS
def test_after_the_other_side_ended_it_sync(end):
    with raw_server(end) as url, SyncClient(config=small(ONE)) as c:
        for _ in range(AGAIN):
            assert c.websocket(url).receive(timeout=8).type is WSMsgType.CLOSE


@ENDS
async def test_after_the_other_side_ended_it_async(end):
    with raw_server(end) as url:
        async with AsyncClient(config=small(ONE)) as c:
            for _ in range(AGAIN):
                assert (await (await c.websocket(url)).receive(timeout=8)).type is WSMsgType.CLOSE


def test_after_abort_sync(gated):  # noqa: F811
    with SyncClient(config=gated.config(ONE)) as c:
        for _ in range(AGAIN):
            c.websocket(gated.url("/ws")).abort()


async def test_after_abort_async(gated):  # noqa: F811
    async with AsyncClient(config=gated.config(ONE)) as c:
        for _ in range(AGAIN):
            (await c.websocket(gated.url("/ws"))).abort()


def test_after_a_failed_handshake_sync(gated, refused_port):  # noqa: F811
    with SyncClient(config=gated.config(ONE, read=0.1)) as c:
        for _ in range(AGAIN):
            with pytest.raises(WebSocketHandshakeError):
                c.websocket(gated.url("/refused"))
            with pytest.raises(ConnectError):
                c.websocket(f"ws://127.0.0.1:{refused_port}/")
        with pytest.raises(ReadTimeout):
            c.websocket(gated.url("/slow"))
        c.websocket(gated.url("/ws"), timeout=8).close()


async def test_after_a_failed_handshake_async(gated, refused_port):  # noqa: F811
    async with AsyncClient(config=gated.config(ONE, read=0.1)) as c:
        for _ in range(AGAIN):
            with pytest.raises(WebSocketHandshakeError):
                await c.websocket(gated.url("/refused"))
            with pytest.raises(ConnectError):
                await c.websocket(f"ws://127.0.0.1:{refused_port}/")
        with pytest.raises(ReadTimeout):
            await c.websocket(gated.url("/slow"))
        await (await c.websocket(gated.url("/ws"), timeout=8)).close()


async def test_after_a_cancelled_handshake(gated):  # noqa: F811
    async with AsyncClient(config=gated.config(ONE)) as c:
        for n in range(1, AGAIN + 1):
            call = asyncio.ensure_future(c.websocket(gated.url("/slow")))
            await until_async(lambda n=n: gated.ongoing == n)  # (its handler goes on)
            call.cancel()
            with pytest.raises(asyncio.CancelledError):
                await call
            await (await c.websocket(gated.url("/ws"))).close()


async def test_another_one_right_after_a_cancelled_handshake(gated):  # noqa: F811
    """The handshake succeeds when its caller is gone, and the event loop has yet to hear of that."""
    async with AsyncClient(config=gated.config(ONE)) as c:

        async def connects_again() -> None:
            with pytest.raises(asyncio.CancelledError):
                await c.websocket(gated.url("/slow"))
            await (await c.websocket(gated.url("/ws"))).close()

        task = asyncio.ensure_future(connects_again())
        await until_async(lambda: gated.ongoing == 1)
        task.cancel()
        gated.gate.set()
        until(lambda: connections(c) == 0)  # the handshake is over; this blocks the event loop
        await task


async def test_cancelled_as_the_handshake_succeeds(gated, monkeypatch):  # noqa: F811
    """Nobody gets the WebSocket, so it is closed."""
    loop = asyncio.get_running_loop()
    make = loop.create_future
    async with AsyncClient(config=gated.config(ONE)) as c:
        await (await c.websocket(gated.url("/ws"))).close()

        def cancels() -> asyncio.Future[object]:
            future = make()
            future.add_done_callback(lambda _: call.cancel())  # runs before the task goes on
            return future

        call = asyncio.ensure_future(c.websocket(gated.url("/ws")))
        monkeypatch.setattr(loop, "create_future", cancels)
        with pytest.raises(asyncio.CancelledError):
            await call
        monkeypatch.undo()
        await (await c.websocket(gated.url("/ws"))).close()


@pytest.mark.parametrize("limits", [ONE, {}], ids=["limit", "none"])
@pytest.mark.parametrize("then", ["cancelled", "used", "used in a second loop", "closed"])
def test_the_event_loop_closes_before_it_hears_of_the_success(gated, then, limits):  # noqa: F811
    """Nobody gets the WebSocket. It ends when its caller is cancelled, or with the next use of the client."""
    answered, ended = threading.Event(), threading.Event()

    def ends(peer: socket.socket) -> None:
        answered.set()
        with contextlib.suppress(ConnectionError):
            peer.recv(100)  # nothing comes but the end
        ended.set()

    async def connects() -> None:
        try:
            await c.websocket(url)
        except asyncio.CancelledError:
            raise Leave from None

    async def main() -> None:
        call = asyncio.ensure_future(connects())
        await asyncio.sleep(0)
        assert any(c._handshakes.values())  # it has begun
        if then == "cancelled":
            call.cancel()
        until(answered.is_set)  # this blocks the event loop
        until(lambda: connections(c) == 0)  # the handshake is over
        if then != "cancelled":
            raise Leave
        await call

    async def uses() -> None:
        await (await c.websocket(gated.url("/ws"))).close()

    with raw_server(ends) as url:
        c = AsyncClient(config=gated.config(limits))
        loop = asyncio.new_event_loop()
        loop.set_exception_handler(lambda *_: None)  # (a task that was left alone)
        with pytest.raises(Leave):
            loop.run_until_complete(main())
        with asyncio.Runner() as second:
            if then == "used in a second loop":  # which is the client's last one before the first is closed
                assert second.run(c.get(gated.url("/"))).status_code == 200
            loop.close()
            if then == "cancelled":
                assert ended.wait(8)
            if then != "closed":
                second.run(uses())
                assert ended.wait(8)
            second.run(c.close())
            assert ended.wait(8)


@pytest.mark.parametrize("answered", [True, False])
async def test_the_coroutine_of_a_handshake_is_closed(gated, answered):  # noqa: F811
    errors: list[object] = []
    asyncio.get_running_loop().set_exception_handler(lambda _, context: errors.append(context))
    async with AsyncClient(config=gated.config(ONE)) as c:
        call = c.websocket(gated.url("/slow"))
        call.send(None)
        await until_async(lambda: gated.ongoing == 1)
        if answered:
            gated.gate.set()
            until(lambda: gated.open == 1)
            until(lambda: connections(c) == 0)  # the handshake is over; this blocks the event loop
        call.close()
        await (await c.websocket(gated.url("/ws"))).close()
        gated.gate.set()
        await until_async(lambda: gated.open == 0)  # the server hears of the end
        await until_async(lambda: connections(c) == 0)
    del call
    gc.collect()
    assert not errors


@pytest.mark.skipif(not hasattr(signal, "pthread_kill"), reason="needs signal.pthread_kill")
def test_interrupted_as_the_handshake_succeeds(gated):  # noqa: F811
    """The same with a signal (Ctrl-C), whose handler raises."""

    def interrupts(*_: object) -> None:
        gated.gate.set()
        until(lambda: connections(c) == 0)  # the handshake is over
        raise KeyboardInterrupt

    def send() -> None:
        until(lambda: gated.ongoing == 1)
        signal.pthread_kill(threading.main_thread().ident, signal.SIGUSR1)

    before = signal.signal(signal.SIGUSR1, interrupts)
    try:
        with SyncClient(config=gated.config(ONE)) as c, ThreadPoolExecutor(1) as pool:
            sent = pool.submit(send)
            with pytest.raises(KeyboardInterrupt):
                c.websocket(gated.url("/slow"))
            sent.result(8)
            c.websocket(gated.url("/ws")).close()
    finally:
        signal.signal(signal.SIGUSR1, before)


# ---------------------------------------------------------------- what it covers


async def test_a_shared_pool_has_one_limit(gated):  # noqa: F811
    pool = ConnectionPool(gated.config(ONE))
    other, c = SyncClient(pool=pool), AsyncClient(pool=pool)
    ws = other.websocket(gated.url("/ws"))
    with pytest.raises(WebSocketLimitError, match=REFUSED):
        await c.websocket(gated.url("/ws"))
    assert not ws.closed
    other.close()  # and its WebSocket
    await (await c.websocket(gated.url("/ws"))).close()
    await c.close()
    pool.close()


def test_all_proxy_routes_have_one_limit(gated, refused_port, monkeypatch):  # noqa: F811
    monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{refused_port}")
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    with SyncClient(limits=Limits(max_websockets=1), timeout=Timeout(8)) as c:
        with c.websocket(gated.url("/ws")), pytest.raises(WebSocketLimitError, match=REFUSED):
            c.websocket("ws://behind.test/")
        with pytest.raises(ConnectError, match=str(refused_port)):  # it does go to the proxy
            c.websocket("ws://behind.test/")


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork")
@pytest.mark.filterwarnings("ignore:.*fork.*:DeprecationWarning")
def test_a_fork_child_starts_at_zero(gated):  # noqa: F811
    with SyncClient(config=gated.config(ONE)) as c, c.websocket(gated.url("/ws")) as ws:
        pid = os.fork()
        if pid == 0:  # pragma: no cover
            code = 1
            with contextlib.suppress(BaseException):
                c.websocket(gated.url("/ws")).close()
                code = 0
            os._exit(code)
        assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 0
        with pytest.raises(WebSocketLimitError, match=REFUSED):
            c.websocket(gated.url("/ws"))
        ws.send_text("a")
        assert ws.receive_text(timeout=8) == "a"


@SHARDS
@pytest.mark.parametrize("form", FORMS)
def test_passed_on_by_a_server(gated, serve, caplog, form, shards):  # noqa: F811
    """``ProxyResponse``: at the limit the browser gets a 503."""
    with (
        proxied(serve, form, str(gated.srv.url()), client=gated.config(ONE, shards)) as front,
        SyncClient(config=ClientConfig(trust_env=False)) as browser,
    ):
        url = str(front.url())
        with browser.websocket(url + "/ws") as ws:
            with pytest.raises(WebSocketHandshakeError) as refused:
                browser.websocket(url + "/ws")
            assert refused.value.status_code == 503
            assert browser.get(url + "/").text == "ok"
            ws.send_text("a")
            assert ws.receive_text(timeout=8) == "a"
        end = time.monotonic() + 8
        while True:  # the server's side ends a moment later
            try:
                browser.websocket(url + "/ws").close()
                break
            except WebSocketHandshakeError:
                assert time.monotonic() < end
                time.sleep(0.002)
    assert "WebSocketLimitError" in caplog.text


# ---------------------------------------------------------------- the setting


def test_no_limit_by_default(gated):  # noqa: F811
    assert Limits().max_websockets == 0
    with SyncClient(config=gated.config({"max_connections": 2})) as c:
        sockets = [c.websocket(gated.url("/ws")) for _ in range(20)]
        for ws in sockets:
            ws.close()


@pytest.mark.parametrize("value", [-1, 1.5, True, "5", None])
def test_invalid(value):
    with pytest.raises((TypeError, ValueError), match="max_websockets"):
        Limits(max_websockets=value)


def test_the_error():
    assert issubclass(WebSocketLimitError, WebSocketError)
    assert not issubclass(WebSocketLimitError, (WebSocketHandshakeError, ConnectionClosedError, TimeoutError))
