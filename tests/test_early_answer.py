"""A server that answers a large upload before reading it all, and closes: the client returns that answer."""

from __future__ import annotations

import asyncio
import collections
import contextlib
import socket
import ssl
import threading
import time
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import contextmanager
from typing import Any

import h2.config
import h2.connection
import h2.events
import h2.settings
import pytest
from wirehawk import ConnectionClosedError
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, Limits, SyncClient, Timeout

BODY = b"\0" * (8 << 20)  # more than the socket buffers hold: the client is still writing
CHUNK = 1 << 16
ROUNDS = 40  # whether the client notices the failed write or the answer first is a race
ANSWER = b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 9\r\n\r\ntoo large"


def refuse_h1(answer: bytes) -> Callable[[Any], None]:
    def serve(conn: Any) -> None:
        head = b""
        while b"\r\n\r\n" not in head:
            head += conn.recv(4096)
        time.sleep(0.01)
        if answer:
            conn.sendall(answer)

    return serve


def refuse_h2(conn: Any) -> None:
    c = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False))
    c.initiate_connection()
    c.update_settings({h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: 2**30})
    c.increment_flow_control_window(2**30)
    conn.sendall(c.data_to_send())
    stream = 0
    while not stream:
        for event in c.receive_data(conn.recv(4096)):
            if isinstance(event, h2.events.RequestReceived):
                stream = event.stream_id
    conn.sendall(c.data_to_send())
    time.sleep(0.01)
    c.send_headers(stream, [(":status", "413"), ("content-length", "9")])
    c.send_data(stream, b"too large", end_stream=True)
    conn.sendall(c.data_to_send())


@contextmanager
def server(refuse: Callable[[Any], None], context: ssl.SSLContext | None = None) -> Iterator[int]:
    """Runs ``refuse`` for each connection, then closes it: with input unread, which resets it."""
    listener = socket.create_server(("127.0.0.1", 0))

    def run(conn: socket.socket) -> None:
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)  # the answer leaves before the reset
        try:
            with context.wrap_socket(conn, server_side=True) if context else conn as c:
                refuse(c)
        except OSError:
            pass

    def accept() -> None:
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=run, args=(conn,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    try:
        yield listener.getsockname()[1]
    finally:
        listener.close()


def content(streamed: bool, sync: bool) -> Any:
    def chunks() -> Iterator[bytes]:
        for _ in range(len(BODY) // CHUNK):
            yield BODY[:CHUNK]

    async def achunks() -> AsyncIterator[bytes]:
        for chunk in chunks():
            yield chunk

    return BODY if not streamed else chunks() if sync else achunks()


async def post_all(url: str, config: ClientConfig, sync: bool, streamed: bool) -> collections.Counter[Any]:
    """The outcomes of ROUNDS uploads, four at a time."""
    slots = asyncio.Semaphore(4)

    def post_sync(client: SyncClient) -> Any:
        return client.post(url, content=content(streamed, sync), fresh_connection=True)

    async def one(client: Any) -> Any:
        async with slots:
            try:
                r = await (
                    asyncio.to_thread(post_sync, client)
                    if sync
                    else client.post(url, content=content(streamed, sync), fresh_connection=True)
                )
            except ConnectionClosedError as e:
                return str(e)
            return r.status_code, r.content

    if sync:
        with SyncClient(config=config) as client:
            return collections.Counter(await asyncio.gather(*(one(client) for _ in range(ROUNDS))))
    async with AsyncClient(config=config) as aclient:
        return collections.Counter(await asyncio.gather(*(one(aclient) for _ in range(ROUNDS))))


@pytest.mark.parametrize("streamed", [False, True], ids=["bytes", "stream"])
@pytest.mark.parametrize("sync", [False, True], ids=["async", "sync"])
@pytest.mark.parametrize("protocol", ["h1", "h1-tls", "h2"])
async def test_answer_is_returned_when_the_upload_fails(pki, protocol, sync, streamed) -> None:
    context = None
    if protocol == "h1-tls":
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(pki.server_cert, pki.server_key)
    config = ClientConfig(
        trust_env=False,
        http3=False,
        tls=pki.client_tls(),
        http_version=HTTPVersion.HTTP_2 if protocol == "h2" else HTTPVersion.HTTP_1_1,
        limits=Limits(pool_shards=1),
        timeout=Timeout(connect=5, read=5, write=5, pool=20),
    )
    with server(refuse_h2 if protocol == "h2" else refuse_h1(ANSWER), context) as port:
        url = f"https://localhost:{port}/" if context else f"http://127.0.0.1:{port}/"
        assert await post_all(url, config, sync, streamed) == {(413, b"too large"): ROUNDS}


@pytest.mark.parametrize("streamed", [False, True], ids=["bytes", "stream"])
@pytest.mark.parametrize("sync", [False, True], ids=["async", "sync"])
async def test_failed_upload_without_an_answer_raises_at_once(sync, streamed) -> None:
    config = ClientConfig(trust_env=False, limits=Limits(pool_shards=1), timeout=Timeout(read=20, write=20))
    started = time.monotonic()
    with server(refuse_h1(b"")) as port:
        got = await post_all(f"http://127.0.0.1:{port}/", config, sync, streamed)
    assert all(isinstance(outcome, str) for outcome in got), got
    assert time.monotonic() - started < 8  # not after a timeout


async def test_partial_answer_is_an_error() -> None:
    config = ClientConfig(trust_env=False, limits=Limits(pool_shards=1), timeout=Timeout(read=20, write=20))
    with server(refuse_h1(ANSWER[:-4])) as port:
        got = await post_all(f"http://127.0.0.1:{port}/", config, False, False)
    assert set(got) == {"connection closed before response completed"}


@pytest.mark.parametrize("sync", [False, True], ids=["async", "sync"])
async def test_large_answer_to_a_failed_upload_reaches_the_caller(sync) -> None:
    """It is longer than the client queues (1 MiB) while the caller waits for the upload to end."""
    queued = 1 << 20
    size = queued + (1 << 19)

    def refuse(conn: Any) -> None:
        conn.settimeout(1)  # small socket buffers don't take it all: reset the connection anyway
        refuse_h1(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: %d\r\n\r\n" % size + b"x" * size)(conn)
        time.sleep(0.3)  # the client has paused reading when the reset comes

    config = ClientConfig(trust_env=False, timeout=Timeout(read=5, write=5))

    # The reset discards what the server could not send yet, so the end of the body may be missing.
    def run(url: str) -> tuple[int, int]:
        got = 0
        with (
            SyncClient(config=config) as client,
            client.stream("POST", url, content=content(True, True)) as r,
            contextlib.suppress(ConnectionClosedError),
        ):
            for chunk in r.iter_bytes():
                got += len(chunk)
        return r.status_code, got

    async def arun(url: str) -> tuple[int, int]:
        got = 0
        async with AsyncClient(config=config) as client, client.stream("POST", url, content=content(True, False)) as r:
            with contextlib.suppress(ConnectionClosedError):
                async for chunk in r.iter_bytes():
                    got += len(chunk)
        return r.status_code, got

    with server(refuse) as port:
        url = f"http://127.0.0.1:{port}/"
        outcomes = await asyncio.gather(*(asyncio.to_thread(run, url) if sync else arun(url) for _ in range(4)))
    assert all(status == 413 and got >= queued for status, got in outcomes), outcomes


@pytest.mark.parametrize("sync", [False, True], ids=["async", "sync"])
@pytest.mark.parametrize(
    ("method", "streamed", "repeated"), [("PUT", False, True), ("PUT", True, False), ("POST", False, False)]
)
async def test_upload_failing_on_a_kept_alive_connection(sync, method, streamed, repeated) -> None:
    """Repeated on a new connection if the method and the body allow it, like after a failed read."""
    connections = 0

    def serve(conn: Any) -> None:
        nonlocal connections
        connections += 1
        first = connections == 1
        ok = refuse_h1(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        ok(conn)
        if first:
            got = b""  # the second request: reset while its body is sent, so after some of it came
            while not got.partition(b"\r\n\r\n")[2]:
                data = conn.recv(4096)
                if not data:
                    return
                got += data

    config = ClientConfig(trust_env=False, limits=Limits(pool_shards=1), timeout=Timeout(read=10, write=10))

    def run(url: str) -> int:
        with SyncClient(config=config) as client:
            assert client.get(url).status_code == 200
            return client.request(method, url, content=content(streamed, True)).status_code

    async def arun(url: str) -> int:
        async with AsyncClient(config=config) as client:
            assert (await client.get(url)).status_code == 200
            return (await client.request(method, url, content=content(streamed, False))).status_code

    with server(serve) as port:
        url = f"http://127.0.0.1:{port}/"
        outcome = asyncio.to_thread(run, url) if sync else arun(url)
        if repeated:
            assert await outcome == 200
        else:
            with pytest.raises(ConnectionClosedError):
                await outcome
    assert connections == (2 if repeated else 1)
