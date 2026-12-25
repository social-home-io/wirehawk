"""A WebSocket handshake that is under way when its client or pool closes."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import socket
import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor

import pytest
from wirehawk import ConnectionClosedError
from wirehawk.client import AsyncClient, ClientConfig, ConnectionPool, ProxyConfig, SyncClient, Timeout


class Upstream:
    """Takes one connection and answers its handshake once ``answer`` is set."""

    def __init__(self) -> None:
        self.asked, self.answer, self.gone = threading.Event(), threading.Event(), threading.Event()
        self.over = False
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self) -> None:
        with contextlib.suppress(OSError):
            conn, _ = self.listener.accept()
            with conn:
                head = b""
                while b"\r\n\r\n" not in head and not self.over:
                    head += conn.recv(4096)
                self.asked.set()
                conn.settimeout(0.02)
                while not self.over:
                    if self.answer.is_set():
                        self.answer.clear()
                        conn.sendall(accepting(head))
                    with contextlib.suppress(TimeoutError):
                        if not conn.recv(4096):
                            break
        self.gone.set()


def accepting(head: bytes) -> bytes:
    key = next(line for line in head.split(b"\r\n") if line.lower().startswith(b"sec-websocket-key:")).split(b": ")[1]
    accept = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
    return (
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        b"Sec-WebSocket-Accept: %s\r\n\r\n" % accept
    )


@pytest.fixture
def upstream() -> Iterator[Upstream]:
    up = Upstream()
    yield up
    up.over = True
    # Wakes accept(). The thread ends before the listener closes, or it could take a connection of the next test,
    # whose listener may have the same descriptor (musl's accept() may call the system twice).
    with contextlib.suppress(OSError):
        socket.create_connection(("127.0.0.1", up.port), timeout=5).close()
    up.thread.join(5)
    up.listener.close()


#: Far longer than a test may take: the close ends the handshake, not a timeout.
SLOW = Timeout(connect=30, read=30, total=30)


@pytest.fixture(params=["answer", "proxy"])
def config(request: pytest.FixtureRequest, upstream: Upstream) -> ClientConfig:
    """What the handshake waits for: the server's answer, or still for its connection (through a silent proxy)."""
    proxy = ProxyConfig(f"http://127.0.0.1:{upstream.port}") if request.param == "proxy" else None
    return ClientConfig(trust_env=False, proxy=proxy, timeout=SLOW)


OWNER = pytest.mark.parametrize("shared", [False, True], ids=["client", "pool"])


@OWNER
def test_closing_ends_the_handshake_sync(upstream: Upstream, config: ClientConfig, shared: bool) -> None:
    pool = ConnectionPool(config) if shared else None
    c = SyncClient(config=config, pool=pool)
    with ThreadPoolExecutor(1) as threads:
        opening = threads.submit(c.websocket, f"ws://127.0.0.1:{upstream.port}/")
        assert upstream.asked.wait(5)
        (pool or c).close()
        with pytest.raises(ConnectionClosedError):
            opening.result(5)
    c.close()
    if config.proxy is None:
        assert upstream.gone.wait(5)


@OWNER
async def test_closing_ends_the_handshake_async(upstream: Upstream, config: ClientConfig, shared: bool) -> None:
    pool = ConnectionPool(config) if shared else None
    c = AsyncClient(config=config, pool=pool)
    opening = asyncio.create_task(c.websocket(f"ws://127.0.0.1:{upstream.port}/"))
    assert await asyncio.to_thread(upstream.asked.wait, 5)
    if pool:
        pool.close()
    else:
        await c.close()
    with pytest.raises(ConnectionClosedError):
        await asyncio.wait_for(opening, 5)
    await c.close()
    if config.proxy is None:
        assert await asyncio.to_thread(upstream.gone.wait, 5)


PLAIN = ClientConfig(trust_env=False, timeout=SLOW)


def test_a_borrower_closes_before_the_answer_sync(upstream: Upstream) -> None:
    """The pool goes on, and so does the handshake; nobody gets the WebSocket."""
    pool = ConnectionPool(PLAIN)
    c = SyncClient(config=PLAIN, pool=pool)
    with ThreadPoolExecutor(1) as threads:
        opening = threads.submit(c.websocket, f"ws://127.0.0.1:{upstream.port}/")
        assert upstream.asked.wait(5)
        c.close()
        assert not opening.done()
        upstream.answer.set()
        with pytest.raises(ConnectionClosedError, match="client is closed"):
            opening.result(5)
    assert upstream.gone.wait(5)
    pool.close()


async def test_a_borrower_closes_before_the_answer_async(upstream: Upstream) -> None:
    pool = ConnectionPool(PLAIN)
    c = AsyncClient(config=PLAIN, pool=pool)
    opening = asyncio.create_task(c.websocket(f"ws://127.0.0.1:{upstream.port}/"))
    assert await asyncio.to_thread(upstream.asked.wait, 5)
    await c.close()
    assert not opening.done()
    upstream.answer.set()
    with pytest.raises(ConnectionClosedError, match="client is closed"):
        await asyncio.wait_for(opening, 5)
    assert await asyncio.to_thread(upstream.gone.wait, 5)
    pool.close()


async def test_a_cancelled_handshake_frees_its_connection(upstream: Upstream) -> None:
    async with AsyncClient(config=PLAIN) as c:
        opening = asyncio.create_task(c.websocket(f"ws://127.0.0.1:{upstream.port}/"))
        assert await asyncio.to_thread(upstream.asked.wait, 5)
        opening.cancel()
        assert await asyncio.to_thread(upstream.gone.wait, 5)
