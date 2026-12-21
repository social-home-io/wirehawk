"""A handler is not cancelled when its client goes away (aiohttp's ``handler_cancellation=False``).

The client closing its HTTP/1.1 connection, closing an HTTP/2 connection or
resetting only its HTTP/2 stream does not cancel an ``async def`` handler
(nor interrupt a ``def`` handler): it runs to completion and its response
is discarded. A handler notices the disconnect only when it writes a
streamed response (or reads the body): that raises
:class:`~wirehawk.ConnectionClosedError`.
"""

from __future__ import annotations

import asyncio
import socket
import threading
import time
from collections.abc import AsyncIterator, Callable, Iterator

import h2.config
import h2.connection
import pytest
from wirehawk import ConnectionClosedError, WirehawkError
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncStreamResponse,
    EventSourceResponse,
    ExecutionMode,
    Response,
    StreamResponse,
    SyncRequest,
)

HOLD = 0.5  # how long the handler keeps working after the client left


class Probe:
    """What the handlers saw: they set ``entered``, then ``finished`` after :data:`HOLD`."""

    def __init__(self) -> None:
        self.entered = threading.Event()
        self.finished = threading.Event()
        self.cancelled = threading.Event()
        self.write_error: BaseException | None = None
        self.chunks_left: int | None = None  # 0: a sync body was iterated to the end
        #: Body sources the application still references: only an explicit
        #: close (not garbage collection) can run their cleanup.
        self.sources: list[object] = []


def make_app(probe: Probe, mode: ExecutionMode = ExecutionMode.AUTO) -> Application:
    """The ``/sync*`` routes, plus the ``/async*`` ones unless ``mode`` is THREADED (no event loop)."""
    app = Application()
    threaded = mode is ExecutionMode.THREADED

    async def async_handler(request: AsyncRequest) -> Response:
        probe.entered.set()
        try:
            await asyncio.sleep(HOLD)
        except asyncio.CancelledError:
            probe.cancelled.set()
            raise
        probe.finished.set()
        return Response(text="done")

    @app.get("/sync")
    def sync_handler(request: SyncRequest) -> Response:
        probe.entered.set()
        time.sleep(HOLD)
        probe.finished.set()
        return Response(text="done")

    async def async_stream(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        probe.entered.set()
        await asyncio.sleep(HOLD)
        try:
            for _ in range(50):  # the first writes may still fit in socket buffers
                await resp.write(b"x" * 65536)
                await asyncio.sleep(0.01)
        except WirehawkError as exc:
            probe.write_error = exc
        probe.finished.set()
        return resp

    @app.get("/sync-stream")
    def sync_stream(request: SyncRequest) -> StreamResponse:
        # Sync handlers stream an iterable: when a write fails, the
        # dispatcher stops iterating and the generator is closed.
        def body() -> Iterator[bytes]:
            probe.entered.set()
            time.sleep(HOLD)
            try:
                for _ in range(50):
                    yield b"x" * 65536
                    time.sleep(0.01)
                probe.chunks_left = 0
            finally:
                probe.finished.set()

        return StreamResponse(content=body())

    async def async_gen_stream(request: AsyncRequest) -> StreamResponse:
        async def body() -> AsyncIterator[bytes]:
            probe.entered.set()
            await asyncio.sleep(HOLD)
            try:
                for _ in range(50):
                    yield b"x" * 65536
                    await asyncio.sleep(0.01)
                probe.chunks_left = 0
            finally:
                probe.finished.set()

        return StreamResponse(content=body())

    @app.post("/sync-read")
    def sync_read(request: SyncRequest) -> Response:
        probe.entered.set()
        time.sleep(HOLD)
        try:
            request.read()
        except WirehawkError as exc:
            probe.write_error = exc
        probe.finished.set()
        return Response(text="done")

    async def async_read(request: AsyncRequest) -> Response:
        probe.entered.set()
        await asyncio.sleep(HOLD)
        try:
            await request.read()
        except WirehawkError as exc:
            probe.write_error = exc
        probe.finished.set()
        return Response(text="done")

    def sync_events() -> Iterator[str]:
        probe.entered.set()
        time.sleep(HOLD)
        try:
            for i in range(5000):
                yield "x" * 1000 + str(i)
            probe.chunks_left = 0
        finally:
            probe.finished.set()

    async def async_events() -> AsyncIterator[str]:
        probe.entered.set()
        await asyncio.sleep(HOLD)
        try:
            for i in range(5000):
                yield "x" * 1000 + str(i)
                if i % 64 == 0:
                    await asyncio.sleep(0)
            probe.chunks_left = 0
        finally:
            probe.finished.set()

    def sync_body() -> Iterator[bytes]:
        probe.entered.set()
        time.sleep(HOLD)  # blocks the loop briefly: fine for a test
        try:
            for _ in range(50):
                yield b"x" * 65536
            probe.chunks_left = 0
        finally:
            probe.finished.set()

    @app.get("/sync-sse")
    def sync_sse(request: SyncRequest) -> StreamResponse:
        probe.sources.append(source := sync_events())
        return EventSourceResponse(source)

    async def async_sse(request: AsyncRequest) -> StreamResponse:
        probe.sources.append(source := async_events())
        return EventSourceResponse(source)

    async def async_sse_sync_source(request: AsyncRequest) -> StreamResponse:
        probe.sources.append(source := sync_events())
        return EventSourceResponse(source)

    async def async_sync_gen_stream(request: AsyncRequest) -> StreamResponse:
        probe.sources.append(source := sync_body())
        return StreamResponse(content=source)

    if not threaded:
        app.add_route("GET", "/async-sse", async_sse)
        app.add_route("GET", "/async-sse-sync-source", async_sse_sync_source)
        app.add_route("GET", "/async-sync-gen-stream", async_sync_gen_stream)
        app.add_route("POST", "/async-read", async_read)
        app.add_route("GET", "/async", async_handler)
        app.add_route("GET", "/async-stream", async_stream)
        app.add_route("GET", "/async-gen-stream", async_gen_stream)
    return app


def _addr(srv) -> tuple[str, int]:
    a = srv.server.addresses[0]
    return a.host, a.port


# ------------------------------------------------------------ the clients
def http1_close(srv, path: str, probe: Probe) -> None:
    """Send an HTTP/1.1 request and close the connection while the handler runs."""
    with socket.create_connection(_addr(srv), timeout=5) as s:
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        assert probe.entered.wait(5)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")  # RST


def _h2_open(srv, path: str) -> tuple[socket.socket, h2.connection.H2Connection]:
    s = socket.create_connection(_addr(srv), timeout=5)
    conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
    conn.initiate_connection()
    conn.send_headers(
        1, [(":method", "GET"), (":path", path), (":scheme", "http"), (":authority", "x")], end_stream=True
    )
    s.sendall(conn.data_to_send())
    return s, conn


def http2_reset_stream(srv, path: str, probe: Probe) -> None:
    """Reset the HTTP/2 stream (the connection stays open) while the handler runs."""
    s, conn = _h2_open(srv, path)
    with s:
        assert probe.entered.wait(5)
        conn.reset_stream(1)
        s.sendall(conn.data_to_send())
        # Keep the connection open until the handler is done.
        assert probe.finished.wait(5)


def http2_close(srv, path: str, probe: Probe) -> None:
    """Close the whole HTTP/2 connection while the handler runs."""
    s, _ = _h2_open(srv, path)
    with s:
        assert probe.entered.wait(5)


CLIENTS: dict[str, Callable[..., None]] = {
    "h1-close": http1_close,
    "h2-reset": http2_reset_stream,
    "h2-close": http2_close,
}
HANDLERS = [
    ("/async", ExecutionMode.AUTO),
    ("/sync", ExecutionMode.AUTO),
    ("/sync", ExecutionMode.THREADED),
]


@pytest.mark.parametrize(("path", "mode"), HANDLERS, ids=["async", "sync", "sync-threaded"])
@pytest.mark.parametrize("client", CLIENTS)
def test_handler_runs_to_completion_after_disconnect(serve, client, path, mode):
    probe = Probe()
    with serve(make_app(probe, mode), mode=mode) as srv:
        start = time.monotonic()
        CLIENTS[client](srv, path, probe)
        assert probe.finished.wait(5), "the handler did not finish"
        assert not probe.cancelled.is_set()
        assert time.monotonic() - start >= HOLD * 0.9  # it really slept through the disconnect


@pytest.mark.parametrize("client", CLIENTS)
def test_async_streamed_write_after_disconnect_raises(serve, client):
    probe = Probe()
    with serve(make_app(probe)) as srv:
        CLIENTS[client](srv, "/async-stream", probe)
        assert probe.finished.wait(10), "the handler did not finish"
        assert isinstance(probe.write_error, ConnectionClosedError), repr(probe.write_error)


@pytest.mark.parametrize(
    ("path", "mode"),
    [
        ("/sync-stream", ExecutionMode.AUTO),
        ("/sync-stream", ExecutionMode.THREADED),
        ("/async-gen-stream", ExecutionMode.AUTO),
        ("/async-sync-gen-stream", ExecutionMode.AUTO),
        ("/sync-sse", ExecutionMode.AUTO),
        ("/sync-sse", ExecutionMode.THREADED),
        ("/async-sse", ExecutionMode.AUTO),
        ("/async-sse-sync-source", ExecutionMode.AUTO),
    ],
    ids=[
        "sync",
        "sync-threaded",
        "async",
        "async-handler-sync-gen",
        "sse-sync",
        "sse-sync-threaded",
        "sse-async",
        "sse-async-handler-sync-source",
    ],
)
@pytest.mark.parametrize("client", CLIENTS)
def test_streamed_body_generator_closed_after_disconnect(serve, client, path, mode):
    # A generator body stops at the first failed write and is closed (its
    # finally runs) right away, not when it happens to be garbage collected.
    probe = Probe()
    with serve(make_app(probe, mode), mode=mode) as srv:
        CLIENTS[client](srv, path, probe)
        assert probe.finished.wait(10), "the body generator was not closed"
        assert probe.chunks_left is None  # stopped early, not iterated to the end


@pytest.mark.parametrize(
    ("path", "mode"),
    [("/async-read", ExecutionMode.AUTO), ("/sync-read", ExecutionMode.AUTO), ("/sync-read", ExecutionMode.THREADED)],
    ids=["async", "sync", "sync-threaded"],
)
def test_body_read_after_disconnect_raises(serve, path, mode):
    probe = Probe()
    with serve(make_app(probe, mode), mode=mode) as srv:
        with socket.create_connection(_addr(srv), timeout=5) as s:
            # Part of a body too large to arrive with the request
            # (ServerLimits.inline_body_limit), then the client is gone.
            s.sendall(f"POST {path} HTTP/1.1\r\nHost: x\r\nContent-Length: 10000000\r\n\r\n".encode() + b"x" * 65536)
            assert probe.entered.wait(5)
        assert probe.finished.wait(10), "the handler did not finish"
        assert isinstance(probe.write_error, ConnectionClosedError), repr(probe.write_error)
