"""Adopted streams: connections of an adopted listener whose bytes pass through memory, in both forms.

What a connection does once it is adopted (requests, TLS, HTTP/2, files,
limits, shutdown) is tested in ``test_adopted_listener.py``, which runs its
tests over sockets and over streams. Here: the two stream classes themselves,
driven directly, and the life of what serves them.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import gc
import hashlib
import inspect
import itertools
import os
import socket
import ssl
import struct
import subprocess
import sys
import textwrap
import threading
import time
import weakref
from collections.abc import AsyncIterator, Callable, Iterator
from pathlib import Path
from typing import Any

import h2.config
import h2.connection
import h2.events
import pytest
from wirehawk import _core
from wirehawk._runtime.bridge import LoopBridge
from wirehawk.tls import TLSConfig
from wirehawk.web import (
    AdoptedListenConfig,
    AdoptedStream,
    Application,
    AsyncAdoptedStream,
    AsyncRequest,
    AsyncServer,
    AsyncStreamResponse,
    ExecutionConfig,
    ExecutionMode,
    FileResponse,
    ListenConfig,
    Listener,
    Response,
    ServerConfig,
    ServerLimits,
    ServerTimeouts,
    StreamResponse,
    SyncAdoptedStream,
    SyncRequest,
    SyncServer,
    SyncStreamResponse,
)
from wirehawk.web.listener import IP_LISTENER

PEER = "203.0.113.7"
BIG = bytes(range(256)) * 4096 * 8  # 8 MiB
PARTIAL = b"part of it"
DEADLINE = 10.0
MODES = [ExecutionMode.AUTO, ExecutionMode.THREADED]


@pytest.fixture(scope="module")
def ca(tmp_path_factory: pytest.TempPathFactory, pki: Any) -> dict[str, Any]:
    ctx = ssl.create_default_context(cafile=str(pki.ca))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    big = tmp_path_factory.mktemp("files") / "big.bin"
    big.write_bytes(BIG)
    return {"cert": str(pki.server_cert), "key": str(pki.server_key), "client": ctx, "file": big}


def _with_alpn(ctx: ssl.SSLContext, alpn: list[str]) -> ssl.SSLContext:
    new = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    new.minimum_version = ssl.TLSVersion.TLSv1_2
    new.load_verify_locations(cadata="".join(ssl.DER_cert_to_PEM_cert(c) for c in ctx.get_ca_certs(binary_form=True)))
    new.set_alpn_protocols(alpn)
    return new


# ---------------------------------------------------------------------------------------------------------- async form
class Wire(asyncio.Transport):
    """The peer's end: an asyncio transport for the stream, and a client that speaks through it (TLS in memory)."""

    def __init__(self, stream: AsyncAdoptedStream, ctx: ssl.SSLContext | None, alpn: list[str] | None = None) -> None:
        super().__init__()
        self.stream = stream
        self.inbox = bytearray()  # plaintext from the server
        self.raw = 0  # bytes the server wrote
        self.pieces: list[int] = []  # and how many each time
        self.arrived = asyncio.Event()
        self.closed = asyncio.Event()
        self.aborted = False
        self.reading = True  # the server wants input
        self.pauses = 0
        self.hold_output = 0  # pause_writing() once this many raw bytes arrived (0: never)
        self.paused_writing = False
        self.threads: set[int] = set()  # where the server called
        self._backlog = bytearray()  # input the server does not want yet
        self.ssl: ssl.SSLObject | None = None
        if ctx is not None:
            if alpn:
                ctx = _with_alpn(ctx, alpn)
            self._in, self._out = ssl.MemoryBIO(), ssl.MemoryBIO()
            self.ssl = ctx.wrap_bio(self._in, self._out, server_hostname="localhost")
        stream.connection_made(self)

    # -- asyncio.Transport, called by the server
    def write(self, data: bytes) -> None:  # type: ignore[override]
        assert type(data) is bytes and data
        assert len(data) <= 64 * 1024, len(data)  # one call's worth at most, whatever it is made of
        assert not self.closed.is_set(), "write() after close()"
        self.threads.add(threading.get_ident())
        self.raw += len(data)
        self.pieces.append(len(data))
        if self.ssl is None:
            self.inbox += data
        else:
            self._in.write(data)
            self._pull()
        self.arrived.set()
        if self.hold_output and self.raw >= self.hold_output and not self.paused_writing:
            self.paused_writing = True
            self.stream.pause_writing()

    def pause_reading(self) -> None:
        self.threads.add(threading.get_ident())
        self.reading = False
        self.pauses += 1

    def resume_reading(self) -> None:
        self.threads.add(threading.get_ident())
        self.reading = True
        if self._backlog:
            data, self._backlog = bytes(self._backlog), bytearray()
            self._feed(data)

    def close(self) -> None:
        self.threads.add(threading.get_ident())
        self.closed.set()
        self.arrived.set()

    def abort(self) -> None:
        self.aborted = True
        self.close()

    def is_closing(self) -> bool:
        return self.closed.is_set()

    # -- the client
    def _pull(self) -> None:
        assert self.ssl is not None
        while True:
            try:
                data = self.ssl.read(1 << 20)
            except (ssl.SSLWantReadError, ssl.SSLZeroReturnError):
                return
            if not data:
                return
            self.inbox += data

    def _feed(self, data: bytes) -> None:
        if not data:
            return
        if not self.reading:
            self._backlog += data
            return
        # In pieces: the server may say "enough" in between.
        view = memoryview(data)
        for i in range(0, len(view), 65536):
            if not self.reading:
                self._backlog += view[i:]
                return
            self.stream.data_received(bytes(view[i : i + 65536]))

    def _flush(self) -> None:
        self._feed(self._out.read())

    async def handshake(self) -> None:
        assert self.ssl is not None
        while True:
            try:
                self.ssl.do_handshake()
                break
            except ssl.SSLWantReadError:
                self._flush()
                await self._wait()
        self._flush()

    async def _wait(self) -> None:
        # What the server writes inside data_received() has arrived already.
        await asyncio.wait_for(self.arrived.wait(), DEADLINE)
        self.arrived.clear()
        if self.ssl is not None:
            self._pull()

    def send(self, data: bytes) -> None:
        if self.ssl is None:
            self._feed(data)
            return
        for i in range(0, len(data), 16384):
            self.ssl.write(data[i : i + 16384])
            self._flush()

    async def read_until(self, marker: bytes) -> bytes:
        while marker not in self.inbox:
            assert not self.closed.is_set(), bytes(self.inbox[:200])
            await self._wait()
        i = self.inbox.index(marker) + len(marker)
        out, self.inbox = bytes(self.inbox[:i]), self.inbox[i:]
        return out

    async def read_exactly(self, n: int) -> bytes:
        while len(self.inbox) < n:
            assert not self.closed.is_set(), f"closed after {len(self.inbox)} of {n}"
            await self._wait()
        out, self.inbox = bytes(self.inbox[:n]), self.inbox[n:]
        return out

    async def response(self) -> tuple[int, dict[str, str], bytes]:
        head = (await self.read_until(b"\r\n\r\n")).decode()
        lines = head.split("\r\n")
        status = int(lines[0].split()[1])
        headers = {k.lower(): v for k, v in (line.split(": ", 1) for line in lines[1:] if line)}
        body = await self.read_exactly(int(headers.get("content-length", "0")))
        return status, headers, body

    async def get(self, path: str = "/who") -> tuple[int, dict[str, str], bytes]:
        self.send(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
        return await self.response()

    async def ended(self) -> None:
        await asyncio.wait_for(self.closed.wait(), DEADLINE)

    def lose(self) -> None:
        self.stream.connection_lost(None)


class Gates:
    """What the handlers wait for, from either kind of handler."""

    def __init__(self) -> None:
        self.reading = threading.Event()  # /up reads its body
        self.reading.set()
        self.release = threading.Event()  # /hang answers
        self.entered = threading.Event()  # /hang runs


async def _until(event: threading.Event) -> None:
    for _ in range(int(DEADLINE / 0.005)):
        if event.is_set():
            return
        await asyncio.sleep(0.005)
    raise AssertionError("the handler was never released")


def make_app(mode: ExecutionMode, gates: Gates, source: Path | None = None) -> Application:
    """The same routes as ``async def`` handlers, or as plain ones for the threaded mode."""
    app = Application()

    def who(request: AsyncRequest | SyncRequest) -> Response:
        assert request.listener.name == "cloud"
        return Response(
            text=f"{request.remote_address.host} {request.client_ip} {request.scheme} {request.http_version} "
            f"{request.listener.name}"
        )

    if mode is ExecutionMode.THREADED:

        @app.get("/who")
        def who_sync(request: SyncRequest) -> Response:
            return who(request)

        @app.get("/big")
        def big_sync(request: SyncRequest) -> Response:
            return Response(body=BIG)

        @app.get("/part/{n}")
        def part_sync(request: SyncRequest) -> Response:
            return Response(body=BIG[: int(request.match_info["n"])])

        @app.get("/file")
        def file_sync(request: SyncRequest) -> StreamResponse:
            assert source is not None
            return FileResponse(source)

        @app.post("/up")
        def up_sync(request: SyncRequest) -> Response:
            gates.reading.wait(DEADLINE)
            digest, n = hashlib.sha256(), 0
            for chunk in request.iter_chunks():
                digest.update(chunk)
                n += len(chunk)
            return Response(text=f"{n} {digest.hexdigest()}")

        @app.get("/hang")
        def hang_sync(request: SyncRequest) -> Response:
            gates.entered.set()
            gates.release.wait(DEADLINE)
            return Response(text="late")

        @app.get("/http10")
        def http10_sync(request: SyncRequest) -> StreamResponse:
            resp = SyncStreamResponse()  # no Content-Length: HTTP/1.0 delimits the body by closing
            resp.prepare(request)
            resp.write(PARTIAL)
            request.abort()
            return resp

        @app.websocket("/ws")
        def ws_sync(request: SyncRequest) -> None:
            w = request.websocket()
            for m in w:
                if m.data == "burst":
                    for i in range(2000):
                        w.send_text(f"event {i}")
                else:
                    w.send_text(m.data)

        return app

    @app.get("/who")
    async def who_async(request: AsyncRequest) -> Response:
        return who(request)

    @app.get("/big")
    async def big(request: AsyncRequest) -> Response:
        return Response(body=BIG)

    @app.get("/part/{n}")
    async def part(request: AsyncRequest) -> Response:
        return Response(body=BIG[: int(request.match_info["n"])])

    @app.get("/file")
    async def file(request: AsyncRequest) -> StreamResponse:
        assert source is not None
        return FileResponse(source)

    @app.post("/up")
    async def up(request: AsyncRequest) -> Response:
        await _until(gates.reading)
        digest, n = hashlib.sha256(), 0
        async for chunk in request.iter_chunks():
            digest.update(chunk)
            n += len(chunk)
        return Response(text=f"{n} {digest.hexdigest()}")

    @app.get("/hang")
    async def hang(request: AsyncRequest) -> Response:
        gates.entered.set()
        await _until(gates.release)
        return Response(text="late")

    @app.get("/http10")
    async def http10(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse()  # no Content-Length: HTTP/1.0 delimits the body by closing
        await resp.prepare(request)
        await resp.write(PARTIAL)
        request.abort()
        return resp

    @app.websocket("/ws")
    async def ws(request: AsyncRequest) -> None:
        w = await request.websocket()
        async for m in w:
            if m.data == "burst":
                for i in range(2000):
                    await w.send_text(f"event {i}")
            else:
                await w.send_text(m.data)

    return app


def _config(mode: ExecutionMode, **config: Any) -> ServerConfig:
    config.setdefault("limits", ServerLimits(max_body_size=1 << 30))
    config.setdefault("timeouts", ServerTimeouts(shutdown_grace=0))
    return ServerConfig(
        listen=[ListenConfig(host="127.0.0.1", port=0)],
        execution=ExecutionConfig(mode=mode, io_threads=2, handler_threads=4),
        **config,
    )


def _adopted(ca: dict[str, Any], tls: bool) -> AdoptedListenConfig:
    return AdoptedListenConfig(name="cloud", tls=TLSConfig(cert_file=ca["cert"], key_file=ca["key"]) if tls else None)


class Env:
    def __init__(self, server: AsyncServer, listener: Listener, client: ssl.SSLContext | None, gates: Gates) -> None:
        self.server = server
        self.listener = listener
        self.client = client
        self.gates = gates

    async def connect(self, alpn: list[str] | None = None, peer: str = PEER) -> Wire:
        stream = await self.server.adopt_stream(self.listener, remote_address=peer)
        assert type(stream) is AsyncAdoptedStream
        assert isinstance(stream, AdoptedStream) and isinstance(stream, asyncio.Protocol)
        assert stream.listener is self.listener
        assert stream.remote_address == peer
        assert not stream.closed
        assert repr(stream) == f"<AsyncAdoptedStream {peer} on 'cloud'>"
        wire = Wire(stream, self.client, alpn)
        if self.client is not None and not wire.closed.is_set():
            await wire.handshake()
        return wire

    async def idle(self, left: int = 0) -> None:
        for _ in range(int(DEADLINE / 0.01)):
            if self.server.connection_count == left:
                return
            await asyncio.sleep(0.01)
        raise AssertionError(f"{self.server.connection_count} connections left")


class Raising(Wire):
    """A transport with a bug: ``write()`` number ``at`` or ``close()`` raises, maybe after ``connection_lost()``."""

    def __init__(self, stream: AsyncAdoptedStream, ctx: ssl.SSLContext | None) -> None:
        self.at = 0  # none yet
        self.in_close = False
        self.lose_first = False
        self.writes = 0
        self.closed_at_abort: bool | None = None
        super().__init__(stream, ctx)

    def _fail(self) -> None:
        if self.lose_first:
            self.lose()
        raise OSError("the channel is gone")

    def write(self, data: bytes) -> None:  # type: ignore[override]
        self.writes += 1
        if self.writes == self.at:
            self._fail()
        super().write(data)

    def abort(self) -> None:
        self.closed_at_abort = self.stream.closed
        super().abort()

    def close(self) -> None:
        super().close()
        if self.in_close:
            self._fail()


@pytest.fixture
def unraisable(monkeypatch: pytest.MonkeyPatch) -> list[BaseException | None]:
    seen: list[BaseException | None] = []
    monkeypatch.setattr(sys, "unraisablehook", lambda args: seen.append(args.exc_value))
    return seen


@contextlib.asynccontextmanager
async def _env(tls: bool, mode: ExecutionMode, ca: dict[str, Any], **config: Any) -> AsyncIterator[Env]:
    gates = Gates()
    server = AsyncServer(make_app(mode, gates, ca["file"]), _config(mode, **config))
    await server.start()
    listener = await server.start_adopted_listener(_adopted(ca, tls))
    try:
        yield Env(server, listener, ca["client"] if tls else None, gates)
    finally:
        gates.release.set()
        gates.reading.set()
        await server.stop()


KINDS = [
    pytest.param((tls, mode), id=f"{'tls' if tls else 'plain'}-{mode.name.lower()}")
    for tls in (False, True)
    for mode in MODES
]


@pytest.fixture(params=KINDS)
async def env(request: pytest.FixtureRequest, ca: dict[str, Any]) -> AsyncIterator[Env]:
    async with _env(*request.param, ca) as e:
        yield e


def ws_frame(payload: bytes, opcode: int = 1) -> bytes:
    mask = os.urandom(4)
    n = len(payload)
    head = bytes([0x80 | opcode])
    if n < 126:
        head += bytes([0x80 | n])
    elif n < 65536:
        head += bytes([0x80 | 126]) + struct.pack(">H", n)
    else:
        head += bytes([0x80 | 127]) + struct.pack(">Q", n)
    key = int.from_bytes((mask * (n // 4 + 1))[:n], "big")
    return head + mask + (int.from_bytes(payload, "big") ^ key).to_bytes(n, "big")


async def ws_read(wire: Wire) -> tuple[int, bytes]:
    b0, b1 = await wire.read_exactly(2)
    n = b1 & 0x7F
    if n == 126:
        (n,) = struct.unpack(">H", await wire.read_exactly(2))
    elif n == 127:
        (n,) = struct.unpack(">Q", await wire.read_exactly(8))
    return b0 & 0x0F, await wire.read_exactly(n)


async def ws_open(wire: Wire) -> None:
    key = base64.b64encode(os.urandom(16)).decode()
    wire.send(
        f"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
    )
    head = await wire.read_until(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 101"), head


async def test_requests_on_the_calling_loops_thread(env: Env) -> None:
    wire = await env.connect()
    scheme = "https" if env.client else "http"
    for _ in range(3):
        status, headers, body = await wire.get()
        assert (status, body.decode()) == (200, f"{PEER} {PEER} {scheme} HTTP/1.1 cloud")
        assert "alt-svc" not in headers
    assert env.server.connection_count == 1
    assert wire.threads == {threading.get_ident()}  # every call of the server is on the event loop's thread
    assert not wire.stream.closed
    wire.lose()
    assert wire.stream.closed
    await env.idle()


async def test_websocket_echo_small_large_and_close(env: Env) -> None:
    wire = await env.connect()
    await ws_open(wire)
    for text in (b"hi", b"x" * 70000, os.urandom(1 << 20).hex().encode()):
        wire.send(ws_frame(text))
        assert await ws_read(wire) == (1, text)
    wire.send(ws_frame(struct.pack(">H", 1000), opcode=8))
    opcode, payload = await ws_read(wire)
    assert (opcode, payload[:2]) == (8, struct.pack(">H", 1000))
    await wire.ended()  # the server closes the transport when it is done
    assert not wire.aborted
    wire.lose()
    await env.idle()


async def test_server_messages_in_a_burst_arrive_in_order(env: Env) -> None:
    wire = await env.connect()
    await ws_open(wire)
    wire.send(ws_frame(b"burst"))
    for i in range(2000):
        assert await ws_read(wire) == (1, f"event {i}".encode())
    wire.lose()
    await env.idle()


async def test_a_small_response_is_one_write(env: Env) -> None:
    """The head and the body together; a large body takes no more writes than without its head."""
    wire = await env.connect()
    for n in (0, 1, 1000, 15_000, 16_384, 50_000, 65_536, 200_000, 1_000_000):
        wire.pieces.clear()
        status, _, body = await wire.get(f"/part/{n}")
        assert (status, body) == (200, BIG[:n])
        if n <= 15_000:
            assert len(wire.pieces) == 1
        elif env.client is None:
            assert len(wire.pieces) <= 1 + -(-n // 65536)
    wire.lose()
    await env.idle()


async def test_pause_writing_inside_the_one_write(env: Env) -> None:
    """The response is out by then; the next one waits until the transport takes output again."""
    wire = await env.connect()
    wire.hold_output = 1
    assert (await wire.get("/part/1000"))[2] == BIG[:1000]
    assert wire.paused_writing
    before = wire.raw
    wire.send(b"GET /part/2000 HTTP/1.1\r\nHost: localhost\r\n\r\n")
    await asyncio.sleep(0.05)
    assert wire.raw == before
    wire.hold_output, wire.paused_writing = 0, False
    wire.stream.resume_writing()
    assert (await wire.response())[2] == BIG[:2000]
    assert (await wire.get("/part/3"))[2] == BIG[:3]
    wire.lose()
    await env.idle()


async def test_pause_writing_after_every_part_of_a_large_body(env: Env) -> None:
    """The rest follows without a gap, whenever it goes on. (A TLS record takes the first bytes with the head.)"""
    wire = await env.connect()
    wire.hold_output = 1
    wire.send(b"GET /part/200000 HTTP/1.1\r\nHost: localhost\r\n\r\n")
    while len(wire.inbox) < 200_000:
        await asyncio.sleep(0.001)
        if wire.paused_writing:
            wire.hold_output, wire.paused_writing = wire.raw + 1, False  # after every write
            wire.stream.resume_writing()
    assert (await wire.response())[2] == BIG[:200_000]
    wire.lose()
    await env.idle()


async def test_pause_writing_stops_the_output(env: Env) -> None:
    """The peer says "enough" after every 256 KiB: the write stops there and goes on when it is resumed."""
    wire = await env.connect()
    wire.hold_output = 1
    wire.send(b"GET /big HTTP/1.1\r\nHost: localhost\r\n\r\n")
    stalls = 0
    head = b""
    got = bytearray()
    while True:
        if wire.paused_writing:
            # The connection is served on this thread: nothing more comes once it was told.
            before = wire.raw
            await asyncio.sleep(0.02)
            assert wire.raw == before
            stalls += 1
            wire.hold_output = wire.raw + 256 * 1024
            wire.paused_writing = False
            wire.stream.resume_writing()
        if not head and b"\r\n\r\n" in wire.inbox:
            head = await wire.read_until(b"\r\n\r\n")
        if head:
            got += wire.inbox
            del wire.inbox[:]
            if len(got) >= len(BIG):
                break
        await asyncio.sleep(0.001)
    assert bytes(got) == BIG
    assert stalls >= 8
    wire.lose()
    await env.idle()


@pytest.mark.parametrize("mode", MODES, ids=lambda mode: mode.name.lower())
async def test_pause_writing_holds_the_tls_handshake_too(mode: ExecutionMode, ca: dict[str, Any]) -> None:
    """Paused before the first byte: the server's part of the handshake waits as a response would, then goes on."""
    async with _env(True, mode, ca) as env:
        stream = await env.server.adopt_stream(env.listener, remote_address=PEER)
        wire = Wire(stream, env.client)
        assert wire.ssl is not None
        stream.pause_writing()
        with pytest.raises(ssl.SSLWantReadError):
            wire.ssl.do_handshake()
        wire._flush()  # ClientHello
        await asyncio.sleep(0.05)
        assert wire.raw == 0
        assert not wire.closed.is_set()
        stream.resume_writing()
        assert wire.raw > 0  # on this thread: it has arrived already
        await wire.handshake()
        status, _, body = await wire.get()
        assert status == 200 and body.startswith(PEER.encode())
        # And what ends the connection: the server's close_notify comes with the close, not while it is paused.
        stream.pause_writing()
        before = wire.raw
        wire.send(b"GET /who HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        await asyncio.sleep(0.05)
        assert wire.raw == before
        assert not wire.closed.is_set()
        stream.resume_writing()
        status, _, _ = await wire.response()
        assert status == 200
        await wire.ended()
        assert wire.ssl.read(1) == b""  # close_notify: anything else raises
        await env.idle()


async def test_a_slow_handler_pauses_the_transport(env: Env) -> None:
    """The handler reads nothing at first: the server asks the transport to pause, and nothing is lost."""
    env.gates.reading.clear()
    wire = await env.connect()
    wire.send(f"POST /up HTTP/1.1\r\nHost: localhost\r\nContent-Length: {len(BIG)}\r\n\r\n".encode())
    wire.send(BIG)
    for _ in range(500):
        if wire.pauses:
            break
        await asyncio.sleep(0.01)
    assert wire.pauses >= 1, "the server never asked for a pause"
    assert not wire.reading
    assert len(wire._backlog) > len(BIG) // 2  # what the server did not want stayed with the peer
    env.gates.reading.set()
    status, _, body = await wire.response()
    assert status == 200
    assert body.decode() == f"{len(BIG)} {hashlib.sha256(BIG).hexdigest()}"
    wire.lose()
    await env.idle()


async def test_peer_lost_in_every_phase(env: Env) -> None:
    # Before any byte, in a request head, while the handler runs, in a response body, in a WebSocket.
    wire = await env.connect()
    wire.lose()
    wire = await env.connect()
    wire.send(b"GET /who HTTP/1.1\r\nHo")
    wire.lose()
    wire = await env.connect()
    wire.send(b"GET /hang HTTP/1.1\r\nHost: localhost\r\n\r\n")
    await _until(env.gates.entered)
    wire.lose()
    wire = await env.connect()
    wire.hold_output = 1
    wire.send(b"GET /big HTTP/1.1\r\nHost: localhost\r\n\r\n")
    await asyncio.sleep(0.05)
    wire.lose()
    # As on a socket, a connection whose handler runs stays until the handler is done: its answer has nowhere to go.
    await env.idle(left=1)
    env.gates.release.set()
    await env.idle()
    wire = await env.connect()
    await ws_open(wire)
    wire.send(ws_frame(b"burst"))
    wire.lose()
    await env.idle()
    # Calls after the end do nothing.
    wire.stream.data_received(b"late")
    wire.stream.resume_writing()
    wire.stream.pause_writing()
    assert wire.stream.eof_received() is True
    wire.stream.connection_lost(None)
    assert wire.stream.closed


@pytest.mark.parametrize("lose_first", [False, True], ids=["raises", "lost-and-raises"])
async def test_a_write_that_raises_ends_the_connection(env: Env, unraisable: list[Any], lose_first: bool) -> None:
    """The peer never gets what comes after bytes that are missing: neither the rest nor another response."""
    stream = await env.server.adopt_stream(env.listener, remote_address=PEER)
    wire = Raising(stream, env.client)
    if env.client is not None:
        await wire.handshake()
    wire.writes, wire.at, wire.lose_first = 0, 3, lose_first
    wire.send(b"GET /big HTTP/1.1\r\nHost: x\r\n\r\n" + b"GET /who HTTP/1.1\r\nHost: x\r\n\r\n")
    await env.idle()
    assert wire.writes == 3
    assert [str(e) for e in unraisable] == ["the channel is gone"]
    assert wire.closed_at_abort is (None if lose_first else True)
    assert wire.aborted is not lose_first  # after connection_lost() the server calls nothing any more
    assert stream.closed
    wire.lose()
    assert (await (await env.connect()).get())[0] == 200  # the others are served as before


async def test_a_close_that_raises(env: Env, unraisable: list[Any]) -> None:
    for lose_first in (False, True):
        stream = await env.server.adopt_stream(env.listener, remote_address=PEER)
        wire = Raising(stream, env.client)
        if env.client is not None:
            await wire.handshake()
        wire.in_close, wire.lose_first = True, lose_first
        wire.send(b"GET /who HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        assert (await wire.response())[0] == 200
        await wire.ended()
        assert stream.closed
        wire.lose()
        await env.idle()
    assert [str(e) for e in unraisable] == ["the channel is gone"] * 2


async def test_closed_as_soon_as_the_server_has_closed(env: Env) -> None:
    wire = await env.connect()
    wire.send(b"GET /who HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    await wire.ended()
    assert wire.stream.closed  # before connection_lost()
    wire.lose()
    assert wire.stream.closed


class Answering(Wire):
    """A peer that shares the thread and answers inside ``write()``: TLS handshake, next requests and the end."""

    requests = 0  # still to be sent
    answers = 0
    eof_at_end = False

    def write(self, data: bytes) -> None:  # type: ignore[override]
        self.stream.pause_writing()
        super().write(data)
        self.stream.resume_writing()
        if self.ssl is not None and self.ssl.version() is None:
            with contextlib.suppress(ssl.SSLWantReadError):
                self.ssl.do_handshake()
            self._flush()
        while (end := self.inbox.find(b"cloud")) >= 0:  # the end of the body of /who
            del self.inbox[: end + 5]
            self.answers += 1
            self.next()

    def next(self) -> None:
        if self.requests:
            self.requests -= 1
            self.send(b"GET /who HTTP/1.1\r\nHost: x\r\n\r\n")
        elif self.eof_at_end:
            self.stream.eof_received()
        else:
            self.lose()


async def test_eof_inside_the_write_of_the_tls_handshake(ca: dict[str, Any]) -> None:
    """The peer has its request and its end ready when the server's handshake arrives: both still count."""

    class AllAtOnce(Wire):
        asked = False

        def write(self, data: bytes) -> None:  # type: ignore[override]
            super().write(data)
            assert self.ssl is not None
            if self.ssl.version() is not None and not self.asked:  # its last part goes out with the request
                self.asked = True
                self.send(b"GET /who HTTP/1.1\r\nHost: x\r\n\r\n")
                self.stream.eof_received()

    async with _env(True, ExecutionMode.AUTO, ca) as env:
        wire = AllAtOnce(await env.server.adopt_stream(env.listener, remote_address=PEER), env.client)
        assert wire.ssl is not None
        with contextlib.suppress(ssl.SSLWantReadError):
            wire.ssl.do_handshake()
        wire._flush()
        assert (await wire.response())[0] == 200
        await wire.ended()
        assert not wire.aborted
        wire.lose()


@pytest.mark.parametrize("eof", [False, True], ids=["lost", "eof"])
async def test_a_peer_that_answers_inside_write(env: Env, eof: bool) -> None:
    wire = Answering(await env.server.adopt_stream(env.listener, remote_address=PEER), env.client)
    wire.requests, wire.eof_at_end = 50, eof
    if wire.ssl is not None:
        with contextlib.suppress(ssl.SSLWantReadError):
            wire.ssl.do_handshake()
        wire._flush()
        assert wire.ssl.version() is not None  # all of the handshake inside data_received()
    wire.next()
    await env.idle()
    assert wire.answers == 50
    assert wire.stream.closed
    wire.lose()


@pytest.mark.parametrize("inside", [False, True], ids=["after-the-call", "inside-the-call"])
@pytest.mark.parametrize("tls", [False, True], ids=["plain", "tls"])
async def test_the_loop_is_woken_after_a_burst_that_ended_with_the_stream_loop(
    tls: bool, inside: bool, ca: dict[str, Any]
) -> None:
    """What serves the streams is retired while a burst still has work to do: the event loop's
    bridge wakes it for whatever else completes, as before.

    Handlers on the event loop: only they answer inside the call that feeds the request.
    """

    class Retiring(Answering):
        retire: Callable[[], None] | None = None

        def next(self) -> None:
            if self.retire is not None and self.answers == 2:
                self.retire()  # inside a call that serves the streams: it ends them when it is done
            super().next()

    async with _env(tls, ExecutionMode.AUTO, ca) as env:
        loop = asyncio.get_running_loop()
        bridge = LoopBridge.current().native
        wire = Retiring(await env.server.adopt_stream(env.listener, remote_address=PEER), env.client)
        wire.requests = 50
        if wire.ssl is not None:
            with contextlib.suppress(ssl.SSLWantReadError):
                wire.ssl.do_handshake()
            wire._flush()
        streams = env.server._stream_loops[loop][1]
        if inside:
            wire.retire = streams.retire
        wire.next()
        assert 2 < wire.answers < 50  # the call returned with work left, for a later turn of the event loop
        streams.retire()  # as a stop does, before that turn
        assert streams.retired
        workers = _core.FileWorkers(1)
        found: asyncio.Future[Any] = loop.create_future()
        here = Path(__file__)
        workers.find_file(os.fsencode(here.parent), os.fsencode(here.name), None, 0, bridge, found)
        try:
            assert await asyncio.wait_for(found, 2.0) is not None
        finally:
            bridge.drain()  # for the end of the test, if nothing woke the event loop
            wire.lose()


async def test_eof_gets_the_response_and_then_the_close(env: Env) -> None:
    wire = await env.connect()
    wire.send(b"GET /who HTTP/1.1\r\nHost: localhost\r\n\r\n")
    assert wire.stream.eof_received() is True  # the transport stays open for the response
    assert (await wire.response())[0] == 200
    await wire.ended()
    assert not wire.aborted
    wire.lose()
    await env.idle()


@pytest.mark.parametrize("mode", MODES)
async def test_a_response_given_up_aborts_the_transport(mode: ExecutionMode, ca: dict[str, Any]) -> None:
    """A body that only the end of the connection delimits must not look complete: abort(), not close()."""
    async with _env(False, mode, ca) as env:
        wire = await env.connect()
        wire.send(b"GET /http10 HTTP/1.0\r\n\r\n")
        await wire.ended()
        assert wire.aborted
        assert bytes(wire.inbox).endswith(PARTIAL)
        wire.lose()
        # One whose end the peer can tell is closed.
        wire = await env.connect()
        wire.send(b"GET /who HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        assert (await wire.response())[0] == 200
        await wire.ended()
        assert not wire.aborted
        wire.lose()
        await env.idle()


async def test_listener_stop_closes_streams(env: Env) -> None:
    idle = await env.connect()
    busy = await env.connect()
    busy.send(b"GET /hang HTTP/1.1\r\nHost: localhost\r\n\r\n")
    sock = await env.connect()
    await ws_open(sock)
    fresh = await env.server.adopt_stream(env.listener, remote_address=PEER)  # not connected yet
    await env.server.stop_adopted_listener(env.listener, grace=0)
    for wire in (idle, busy, sock):
        await wire.ended()
        wire.lose()
    late = Wire(fresh, None)
    assert late.closed.is_set() and not late.aborted  # refused: closed at once
    assert fresh.closed
    fresh.data_received(b"GET /who HTTP/1.1\r\n\r\n")  # and deaf
    with pytest.raises(RuntimeError, match="not a running adopted listener"):
        await env.server.adopt_stream(env.listener, remote_address=PEER)
    env.gates.release.set()
    await env.idle()


async def test_server_stop_ends_streams_and_a_new_run_serves_new_ones(env: Env, ca: dict[str, Any]) -> None:
    sock = await env.connect()
    await ws_open(sock)
    busy = await env.connect()
    busy.send(b"GET /hang HTTP/1.1\r\nHost: localhost\r\n\r\n")
    await _until(env.gates.entered)
    unconnected = await env.server.adopt_stream(env.listener, remote_address=PEER)
    # A threaded server waits for its handler; the streams end without that.
    stopping = asyncio.ensure_future(env.server.stop())
    for wire in (sock, busy):
        await wire.ended()
        # Whatever the application still calls is ignored.
        wire.send(b"GET /who HTTP/1.1\r\nHost: localhost\r\n\r\n")
        wire.stream.pause_writing()
        wire.lose()
    env.gates.release.set()
    await stopping
    late = Wire(unconnected, None)
    assert late.closed.is_set()
    with pytest.raises(RuntimeError, match="not running"):
        await env.server.adopt_stream(env.listener, remote_address=PEER)
    # The same server again, on the same event loop.
    await env.server.start()
    env.listener = await env.server.start_adopted_listener(_adopted(ca, env.client is not None))
    wire = await env.connect()
    assert (await wire.get())[0] == 200
    wire.lose()
    await env.idle()


async def test_churn_leaves_nothing(env: Env) -> None:
    refs = []
    for i in range(300):
        wire = await env.connect()
        if i % 3 == 0:
            await ws_open(wire)
            wire.send(ws_frame(b"hi"))
            assert await ws_read(wire) == (1, b"hi")
        elif i % 3 == 1:
            wire.send(b"GET /who HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            assert (await wire.response())[0] == 200
            await wire.ended()
        wire.lose()
        refs.append(weakref.ref(wire.stream))
        refs.append(weakref.ref(wire))
        del wire
    await env.idle()
    for _ in range(50):
        gc.collect()
        if not any(r() for r in refs):
            break
        await asyncio.sleep(0.02)
    assert sum(1 for r in refs if r() is not None) == 0


@pytest.mark.parametrize("kind", KINDS)
async def test_limits_count_from_connection_made(kind: tuple[bool, ExecutionMode], ca: dict[str, Any]) -> None:
    async with _env(*kind, ca, limits=ServerLimits(max_connections=2)) as env:
        # Streams that nobody connects take no slot, and go with their last reference.
        spare = [await env.server.adopt_stream(env.listener, remote_address=PEER) for _ in range(20)]
        refs = [weakref.ref(s) for s in spare]
        del spare
        gc.collect()
        assert not any(r() for r in refs)
        first = await env.connect()
        second = await env.connect()
        third = Wire(await env.server.adopt_stream(env.listener, remote_address=PEER), None)
        assert third.closed.is_set() and not third.aborted
        assert third.stream.closed
        first.lose()
        again = None
        for _ in range(500):  # the slot is free once the server has seen the end
            candidate = Wire(await env.server.adopt_stream(env.listener, remote_address=PEER), None)
            if not candidate.closed.is_set():
                candidate.lose()
                again = await env.connect()
                break
            await asyncio.sleep(0.01)
        assert again is not None
        assert (await again.get())[0] == 200
        for wire in (second, again):
            wire.lose()
        await env.idle()


async def test_per_client_limit_counts_the_declared_address(ca: dict[str, Any]) -> None:
    async with _env(False, ExecutionMode.AUTO, ca, limits=ServerLimits(max_connections_per_client=1)) as env:
        first = await env.connect()
        refused = Wire(await env.server.adopt_stream(env.listener, remote_address=PEER), None)
        assert refused.closed.is_set()
        other = await env.connect(peer="203.0.113.8")
        assert (await other.get())[2].decode().startswith("203.0.113.8 203.0.113.8 ")
        for wire in (first, other):
            wire.lose()
        await env.idle()


class Timers:
    """The timers and wakeups that the server asks the event loop for (not those of the test)."""

    def __init__(self, loop: asyncio.AbstractEventLoop, monkeypatch: pytest.MonkeyPatch) -> None:
        self.delays: list[float] = []
        self.soon = 0
        later, soon = loop.call_later, loop.call_soon

        def call_later(delay: float, callback: Callable[..., object], *args: Any, **kwargs: Any) -> asyncio.Handle:
            if not inspect.isfunction(callback) and not inspect.ismethod(callback):  # the native callback
                self.delays.append(delay)
            return later(delay, callback, *args, **kwargs)

        def call_soon(callback: Callable[..., object], *args: Any, **kwargs: Any) -> asyncio.Handle:
            if not inspect.isfunction(callback) and not inspect.ismethod(callback) and not args:
                self.soon += 1
            return soon(callback, *args, **kwargs)

        monkeypatch.setattr(loop, "call_later", call_later)
        monkeypatch.setattr(loop, "call_soon", call_soon)


@pytest.mark.parametrize("tls", [False, True], ids=["plain", "tls"])
async def test_timers_are_exact_and_an_idle_server_is_quiet(
    tls: bool, ca: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    timers = Timers(asyncio.get_running_loop(), monkeypatch)  # before the server takes the loop's methods
    timeouts = ServerTimeouts(keepalive=0.4, request_header=0.3, tls_handshake=0.3, shutdown_grace=0)
    async with _env(tls, ExecutionMode.AUTO, ca, timeouts=timeouts) as env:
        # No connection: nothing is asked of the event loop once the server has started.
        await asyncio.sleep(0.1)
        before = (len(timers.delays), timers.soon)
        await asyncio.sleep(0.3)
        assert (len(timers.delays), timers.soon) == before
        timers.delays.clear()
        # Each timeout ends its connection when it is due, with one timer of the event loop for the earliest.
        stalled = Wire(await env.server.adopt_stream(env.listener, remote_address=PEER), env.client)
        slow = await env.connect()
        slow.send(b"GET /who HTTP/1.1\r\nHo")
        start = time.monotonic()
        for wire in (stalled, slow):
            await wire.ended()
            wire.lose()
        assert 0.25 <= time.monotonic() - start <= 1.0
        kept = await env.connect()
        assert (await kept.get())[0] == 200
        start = time.monotonic()
        await kept.ended()
        assert 0.35 <= time.monotonic() - start <= 1.0
        kept.lose()
        await env.idle()
        assert timers.delays and max(timers.delays) <= 0.45
        assert len(timers.delays) <= 12, timers.delays  # a few connections' worth, not a tick
        # And quiet again.
        await asyncio.sleep(0.1)
        before = (len(timers.delays), timers.soon)
        await asyncio.sleep(0.4)
        assert (len(timers.delays), timers.soon) == before


async def _h2_exchange(wire: Wire, requests: list[tuple[str, str, bytes]]) -> list[bytes]:
    """All ``requests`` (method, path, body) at once on one HTTP/2 connection; their response bodies."""
    conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True, header_encoding="utf-8"))
    conn.initiate_connection()
    scheme = "https" if wire.ssl is not None else "http"
    bodies: dict[int, bytearray] = {}
    pending: dict[int, memoryview] = {}
    for method, path, body in requests:
        sid = conn.get_next_available_stream_id()
        conn.send_headers(
            sid,
            [(":method", method), (":path", path), (":scheme", scheme), (":authority", "localhost")],
            end_stream=not body,
        )
        bodies[sid] = bytearray()
        if body:
            pending[sid] = memoryview(body)
    ended = 0
    blocked = 0  # times the server's window was empty: the upload waited for its WINDOW_UPDATE
    while ended < len(requests):
        for sid in list(pending):
            while pending.get(sid) is not None:
                n = min(conn.local_flow_control_window(sid), conn.max_outbound_frame_size, len(pending[sid]))
                if n <= 0:
                    blocked += 1
                    break
                conn.send_data(sid, bytes(pending[sid][:n]))
                pending[sid] = pending[sid][n:]
                if not len(pending[sid]):
                    conn.end_stream(sid)
                    del pending[sid]
        wire.send(conn.data_to_send())
        if ended < len(requests):
            await wire._wait()
        data, wire.inbox = bytes(wire.inbox), bytearray()
        for event in conn.receive_data(data):
            if isinstance(event, h2.events.DataReceived):
                bodies[event.stream_id] += event.data
                conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            elif isinstance(event, h2.events.StreamEnded):
                ended += 1
            elif isinstance(event, (h2.events.StreamReset, h2.events.ConnectionTerminated)):
                raise AssertionError(event)
        wire.send(conn.data_to_send())
    if any(body for _, _, body in requests):
        assert blocked > 0, "the uploads never met the flow control window"
    return [bytes(b) for b in bodies.values()]


@pytest.mark.parametrize("kind", KINDS)
async def test_http2_streams_at_once_with_big_bodies_both_ways(
    kind: tuple[bool, ExecutionMode], ca: dict[str, Any]
) -> None:
    tls, mode = kind
    async with _env(tls, mode, ca) as env:
        wire = await env.connect(alpn=["h2"]) if tls else await env.connect()
        if tls:
            assert wire.ssl is not None and wire.ssl.selected_alpn_protocol() == "h2"
        upload = BIG[: 2 << 20]
        requests = [("GET", "/who", b"")] * 8 + [("GET", "/big", b"")] * 2 + [("POST", "/up", upload)] * 3
        requests += [("GET", "/file", b"")]
        got = await _h2_exchange(wire, requests)
        scheme = "https" if tls else "http"
        assert got[:8] == [f"{PEER} {PEER} {scheme} HTTP/2 cloud".encode()] * 8
        assert got[8] == BIG and got[9] == BIG
        assert got[10:13] == [f"{len(upload)} {hashlib.sha256(upload).hexdigest()}".encode()] * 3
        assert got[13] == BIG
        wire.lose()
        await env.idle()


@pytest.mark.parametrize("kind", KINDS)
async def test_a_file_is_read_off_the_event_loop(kind: tuple[bool, ExecutionMode], ca: dict[str, Any]) -> None:
    """HTTP/1.1 here, HTTP/2 above: the file threads read, and the event loop only passes the bytes on."""
    tls, mode = kind
    async with _env(tls, mode, ca) as env:
        wire = await env.connect()
        ticks: list[float] = []

        async def tick() -> None:
            while True:
                ticks.append(time.monotonic())
                await asyncio.sleep(0.002)

        ticker = asyncio.ensure_future(tick())
        try:
            for _ in range(3):
                status, _, body = await wire.get("/file")
                assert status == 200 and body == BIG
        finally:
            ticker.cancel()
        # A read of 8 MiB on the event loop's thread would show as one long gap.
        assert max(b - a for a, b in itertools.pairwise(ticks)) < 0.25
        wire.lose()
        await env.idle()


async def test_tls_handshake_that_is_none(ca: dict[str, Any]) -> None:
    async with _env(True, ExecutionMode.AUTO, ca) as env:
        wire = Wire(await env.server.adopt_stream(env.listener, remote_address=PEER), None)
        wire.send(b"GET /who HTTP/1.1\r\nHost: localhost\r\n\r\n")  # no ClientHello
        await wire.ended()
        wire.lose()
        # The peer ends its side with close_notify: the server answers and closes.
        wire = await env.connect()
        assert (await wire.get())[0] == 200
        assert wire.ssl is not None
        with pytest.raises(ssl.SSLWantReadError):
            wire.ssl.unwrap()
        wire._flush()
        await wire.ended()
        assert not wire.aborted
        wire._pull()
        wire.lose()
        await env.idle()


class EarlyTransport:
    """Like uvloop's: no ``asyncio.Transport``, and it looks ``data_received`` up once, before ``connection_made()``."""

    def __init__(self, stream: AsyncAdoptedStream) -> None:
        self.feed = stream.data_received
        self.output = b""
        self.closed = asyncio.Event()
        self.answered = asyncio.Event()
        stream.connection_made(self)  # type: ignore[arg-type]

    def write(self, data: bytes) -> None:
        self.output += data
        self.answered.set()

    def pause_reading(self) -> None:
        pass

    def resume_reading(self) -> None:
        pass

    def close(self) -> None:
        self.closed.set()

    def abort(self) -> None:
        self.close()


async def test_transport_that_binds_the_protocol_early(ca: dict[str, Any]) -> None:
    async with _env(False, ExecutionMode.AUTO, ca) as env:
        stream = await env.server.adopt_stream(env.listener, remote_address=PEER)
        transport = EarlyTransport(stream)
        for _ in range(2):  # keep-alive
            transport.answered.clear()
            transport.output = b""
            transport.feed(b"GET /who HTTP/1.1\r\nHost: x\r\n\r\n")
            await asyncio.wait_for(transport.answered.wait(), DEADLINE)
            assert transport.output.startswith(b"HTTP/1.1 200")
        stream.connection_lost(None)
        transport.feed(b"late")  # ignored, as for any transport
        assert stream.closed
        await env.idle()


async def test_early_transport_of_a_refused_connection(ca: dict[str, Any]) -> None:
    async with _env(False, ExecutionMode.AUTO, ca) as env:
        stream = await env.server.adopt_stream(env.listener, remote_address=PEER)
        await env.server.stop_adopted_listener(env.listener)
        transport = EarlyTransport(stream)
        assert transport.closed.is_set() and stream.closed
        transport.feed(b"GET /who HTTP/1.1\r\nHost: x\r\n\r\n")
        assert transport.output == b""


def test_uvloop_connects_a_stream() -> None:
    """``create_connection(lambda: stream)`` works with the transports of uvloop too."""
    uvloop = pytest.importorskip("uvloop")

    async def main() -> None:
        app = Application()

        async def echo(request: AsyncRequest) -> Response:
            return Response(body=await request.read())

        app.add_route("POST", "/", echo)
        server = AsyncServer(app, ServerConfig(listen=[ListenConfig(port=0)]))
        await server.start()
        try:
            listener = await server.start_adopted_listener(AdoptedListenConfig(name="uv"))
            peer, own = socket.socketpair()
            with peer:
                peer.setblocking(False)
                own.setblocking(False)
                stream = await server.adopt_stream(listener, remote_address=PEER)
                loop = asyncio.get_running_loop()
                await loop.create_connection(lambda: stream, sock=own)
                body = b"x" * 1_000_000  # more than one read, and more than the transport takes at once
                head = f"POST / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {len(body)}\r\n\r\n"
                await asyncio.wait_for(loop.sock_sendall(peer, head.encode() + body), DEADLINE / 2)
                answer = b""
                while part := await asyncio.wait_for(loop.sock_recv(peer, 1 << 16), DEADLINE / 2):
                    answer += part
                assert answer.startswith(b"HTTP/1.1 200") and answer.endswith(b"\r\n\r\n" + body)
        finally:
            await server.stop()

    asyncio.run(main(), loop_factory=uvloop.new_event_loop)


async def test_misuse(ca: dict[str, Any]) -> None:
    with pytest.raises(TypeError, match="AsyncAdoptedStream and SyncAdoptedStream"):
        AdoptedStream(None, PEER)  # type: ignore[arg-type]
    async with _env(False, ExecutionMode.AUTO, ca) as env:
        with pytest.raises(ValueError):
            await env.server.adopt_stream(env.listener, remote_address="0.0.0.0")
        with pytest.raises(ValueError):
            await env.server.adopt_stream(env.listener, remote_address="relay.example")
        with pytest.raises(TypeError, match="Listener"):
            await env.server.adopt_stream("cloud", remote_address=PEER)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            await env.server.adopt_stream(env.listener, PEER)  # type: ignore[call-arg]
        with pytest.raises(RuntimeError, match="not an adopted listener"):
            await env.server.adopt_stream(IP_LISTENER, remote_address=PEER)
        stream = await env.server.adopt_stream(env.listener, remote_address=PEER)
        with pytest.raises(RuntimeError, match="before connection_made"):
            stream.data_received(b"x")
        # Not on another thread, nor on another event loop: the connection is served where it was adopted.
        errors: list[BaseException] = []

        def elsewhere() -> None:
            async def connect() -> None:
                Wire(stream, None)

            for attempt in (lambda: Wire(stream, None), lambda: asyncio.run(connect())):
                try:
                    attempt()
                except RuntimeError as exc:
                    errors.append(exc)

        thread = threading.Thread(target=elsewhere)
        thread.start()
        thread.join(DEADLINE)
        assert len(errors) == 2 and all("event loop that awaited adopt_stream()" in str(e) for e in errors)
        with pytest.raises(TypeError, match=r"takes an asyncio transport, not object: it has no write\(\)"):
            stream.connection_made(object())  # type: ignore[arg-type]
        assert not stream.closed  # as if it had not been called
        wire = Wire(stream, None)
        with pytest.raises(RuntimeError, match="already"):
            stream.connection_made(wire)
        assert (await wire.get())[0] == 200
        wire.lose()
        with pytest.raises(RuntimeError, match="already"):
            stream.connection_made(wire)
        await env.idle()


# -- the life of the event loop that serves streams
def _native_threads() -> int:
    """The threads of the process that are none of Python's: those of the servers' engines."""
    return len(os.listdir("/proc/self/task")) - threading.active_count()


class OtherLoop:
    """An event loop on a thread of its own, as an application's second loop."""

    def __init__(self) -> None:
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()

    async def run(self, coro: Any) -> Any:
        return await asyncio.wrap_future(asyncio.run_coroutine_threadsafe(coro, self.loop))

    def end(self) -> None:
        """Stop and close it, without a word to anybody."""
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(DEADLINE)
        self.loop.close()


@pytest.mark.parametrize("mode", MODES)
async def test_streams_of_a_second_event_loop(mode: ExecutionMode, ca: dict[str, Any]) -> None:
    """Each event loop serves the streams that were adopted on it, whichever loop the server was started on."""
    async with _env(False, mode, ca) as env:
        other = OtherLoop()
        try:

            async def there() -> tuple[int, set[int]]:
                wire = await env.connect()
                status = (await wire.get())[0]
                wire.lose()
                return status, wire.threads

            status, threads = await other.run(there())
            assert status == 200 and threads == {other.thread.ident}
            here = await env.connect()
            assert (await here.get())[0] == 200
            assert here.threads == {threading.get_ident()}
            here.lose()
            await env.idle()
        finally:
            other.end()


@pytest.mark.skipif(not os.path.isdir("/proc/self/task"), reason="counts the threads of the process")
@pytest.mark.parametrize("mode", MODES)
async def test_an_event_loop_that_is_closed_without_a_word(mode: ExecutionMode, ca: dict[str, Any]) -> None:
    """Its connections are given up when the server next looks, their slots are free, and nothing is left behind."""
    baseline = _native_threads()
    async with _env(False, mode, ca, limits=ServerLimits(max_connections=2)) as env:
        other = OtherLoop()

        async def there() -> list[Wire]:
            idle = await env.connect()
            assert (await idle.get())[0] == 200
            busy = await env.connect()
            busy.send(b"GET /hang HTTP/1.1\r\nHost: localhost\r\n\r\n")  # its handler holds the request
            return [idle, busy]

        wires = await other.run(there())
        await _until(env.gates.entered)
        refs = [weakref.ref(w.stream) for w in wires]
        other.end()
        del wires
        assert env.server.connection_count == 2
        # Both slots are taken, until an adoption finds the closed loop.
        wire = await env.connect()
        assert not wire.closed.is_set()
        assert (await wire.get())[0] == 200
        assert env.server.connection_count == 1
        wire.lose()
        env.gates.release.set()  # the handler's answer has nowhere to go
        await env.idle()
        for _ in range(50):
            gc.collect()
            if not any(r() for r in refs):
                break
            await asyncio.sleep(0.02)
        assert not any(r() for r in refs)
    for _ in range(200):  # the engine of the run, and its threads
        gc.collect()
        if _native_threads() <= baseline:
            break
        await asyncio.sleep(0.02)
    assert _native_threads() <= baseline


@pytest.mark.parametrize("mode", MODES)
async def test_feeds_racing_with_the_stop(mode: ExecutionMode, ca: dict[str, Any]) -> None:
    """Another event loop feeds its streams while the server stops: every one ends, and nothing is served after it."""
    for round_ in range(6):
        async with _env(False, mode, ca) as env:
            other = OtherLoop()
            done: list[int] = []

            async def there(env: Env = env, done: list[int] = done) -> list[Wire]:
                wires = [await env.connect() for _ in range(8)]

                async def hammer(wire: Wire) -> None:
                    try:
                        while not wire.closed.is_set():
                            wire.send(b"GET /who HTTP/1.1\r\nHost: localhost\r\n\r\n")
                            await asyncio.wait_for(wire.arrived.wait(), DEADLINE)
                            wire.arrived.clear()
                            done.append(1)
                    finally:
                        await wire.ended()
                        wire.send(b"GET /who HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        wire.lose()

                await asyncio.gather(*(hammer(w) for w in wires))
                return wires

            task = asyncio.ensure_future(other.run(there()))
            try:
                for _ in range(2000):
                    if len(done) > 50:
                        break
                    await asyncio.sleep(0.001)
                await asyncio.sleep(0.002 * round_)
                await env.server.stop()
                wires = await asyncio.wait_for(task, DEADLINE)
                assert all(w.closed.is_set() and w.stream.closed for w in wires)
                assert len(done) > 50
            finally:
                other.end()


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork()")
@pytest.mark.parametrize("form", ["async", "sync"])
def test_fork_with_open_streams(form: str) -> None:
    """The child has the stream objects but no server: their methods do nothing there, and it exits."""
    script = textwrap.dedent(
        """
        import asyncio, os, signal, sys, threading, time, warnings
        warnings.simplefilter("ignore", DeprecationWarning)  # fork() with threads
        from wirehawk.web import (AdoptedListenConfig, Application, AsyncServer, ListenConfig, Response,
                                  ServerConfig, SyncServer)

        REQUEST = b"GET / HTTP/1.1\\r\\nHost: localhost\\r\\n\\r\\n"
        app = Application()
        app.get("/")(lambda request: Response(text="ok"))
        config = ServerConfig(listen=[ListenConfig(host="127.0.0.1", port=0)])

        def forked(child, leave):
            pid = os.fork()
            if pid == 0:
                try:
                    child()
                except BaseException as exc:
                    print("child failed:", repr(exc), flush=True)
                    os._exit(1)
                leave(0)
            deadline = time.monotonic() + 30
            while True:
                done, status = os.waitpid(pid, os.WNOHANG)
                if done:
                    break
                if time.monotonic() > deadline:
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)
                    raise AssertionError("child did not exit within 30 s")
                time.sleep(0.01)
            assert os.waitstatus_to_exitcode(status) == 0, status

        class Wire(asyncio.Transport):
            def __init__(self):
                super().__init__()
                self.got = b""
            def write(self, data):
                self.got += data
            def pause_reading(self): pass
            def resume_reading(self): pass
            def close(self): pass
            def abort(self): pass

        async def run_async():
            server = AsyncServer(app, config)
            await server.start()
            listener = await server.start_adopted_listener(AdoptedListenConfig(name="cloud"))
            stream = await server.adopt_stream(listener, remote_address="203.0.113.7")
            wire = Wire()
            stream.connection_made(wire)
            stream.data_received(REQUEST)
            while b"ok" not in wire.got:
                await asyncio.sleep(0.01)

            def child():
                before = wire.got
                stream.data_received(REQUEST)
                stream.pause_writing()
                stream.resume_writing()
                stream.eof_received()
                stream.connection_lost(None)
                assert wire.got == before

            # Not through the event loop that the child inherited while it runs: its end would take the
            # parent's descriptors out of the epoll set that the two share.
            forked(child, os._exit)
            wire.got = b""
            stream.data_received(REQUEST)  # the parent's goes on
            while b"ok" not in wire.got:
                await asyncio.sleep(0.01)
            stream.connection_lost(None)
            await server.stop()

        def answered(stream):
            got = b""
            while not got.endswith(b"ok"):  # the head and the body may come one after the other
                data = stream.read()
                assert data, got
                got += data

        def run_sync():
            server = SyncServer(app, config)
            server.start()
            listener = server.start_adopted_listener(AdoptedListenConfig(name="cloud"))
            stream = server.adopt_stream(listener, remote_address="203.0.113.7")
            stream.write(REQUEST)
            answered(stream)

            def child():
                stream.write_eof()
                stream.close()
                assert stream.read() == b""

            forked(child, sys.exit)  # a normal exit: no hook may hang
            stream.write(REQUEST)
            answered(stream)
            stream.close()
            server.stop()

        asyncio.run(run_async()) if sys.argv[1] == "async" else run_sync()
        print("done")
        """
    )
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    proc = subprocess.run(
        [sys.executable, "-c", script, form], capture_output=True, text=True, timeout=90, env=env, check=False
    )
    assert proc.returncode == 0 and proc.stdout.strip() == "done", proc.stdout + proc.stderr


# ----------------------------------------------------------------------------------------------------------- sync form
class SyncEnv:
    def __init__(self, mode: ExecutionMode, ca: dict[str, Any], tls: bool = False, **config: Any) -> None:
        self.gates = Gates()
        self.server = SyncServer(make_app(mode, self.gates, ca["file"]), _config(mode, **config))
        self.server.start()
        self.listener = self.server.start_adopted_listener(_adopted(ca, tls))

    def connect(self, peer: str = PEER) -> SyncAdoptedStream:
        stream = self.server.adopt_stream(self.listener, remote_address=peer)
        assert type(stream) is SyncAdoptedStream
        assert isinstance(stream, AdoptedStream) and not isinstance(stream, asyncio.Protocol)
        assert stream.listener is self.listener
        assert stream.remote_address == peer
        assert repr(stream) == f"<SyncAdoptedStream {peer} on 'cloud'>"
        return stream

    def idle(self, left: int = 0) -> None:
        deadline = time.monotonic() + DEADLINE
        while self.server.connection_count != left:
            assert time.monotonic() < deadline, f"{self.server.connection_count} connections left"
            time.sleep(0.01)

    def close(self) -> None:
        self.gates.release.set()
        self.gates.reading.set()
        self.server.stop()


@pytest.fixture(params=MODES, ids=lambda mode: mode.name.lower())
def sync_env(request: pytest.FixtureRequest, ca: dict[str, Any]) -> Iterator[SyncEnv]:
    env = SyncEnv(request.param, ca)
    try:
        yield env
    finally:
        env.close()


def read_response(stream: SyncAdoptedStream, buffered: bytes = b"") -> tuple[int, bytes, bytes]:
    """One response with a Content-Length: its status, its body, and what was read beyond it."""
    data = bytearray(buffered)
    while b"\r\n\r\n" not in data:
        part = stream.read()
        assert part, bytes(data[:200])
        data += part
    head, _, rest = bytes(data).partition(b"\r\n\r\n")
    lines = head.decode().split("\r\n")
    headers = {k.lower(): v for k, v in (line.split(": ", 1) for line in lines[1:])}
    length = int(headers["content-length"])
    body = bytearray(rest)
    while len(body) < length:
        part = stream.read()
        assert part, f"ended after {len(body)} of {length}"
        body += part
    return int(lines[0].split()[1]), bytes(body[:length]), bytes(body[length:])


def in_thread(target: Callable[[], Any]) -> tuple[threading.Thread, list[Any]]:
    """Run ``target`` on a thread; what it returned or raised is in the list afterwards."""
    result: list[Any] = []

    def run() -> None:
        try:
            result.append(target())
        except BaseException as exc:
            result.append(exc)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread, result


def test_sync_requests_and_the_context_manager(sync_env: SyncEnv) -> None:
    with sync_env.connect() as stream:
        assert not stream.closed
        for _ in range(3):
            stream.write(b"GET /who HTTP/1.1\r\nHost: localhost\r\n\r\n")
            assert read_response(stream) == (200, f"{PEER} {PEER} http HTTP/1.1 cloud".encode(), b"")
        # bytes-like input, in pieces.
        stream.write(bytearray(b"GET /who HTTP/1.1\r\n"))
        stream.write(memoryview(b"Host: localhost\r\n\r\n"))
        assert read_response(stream)[0] == 200
        assert sync_env.server.connection_count == 1
    assert stream.closed
    assert stream.read() == b""
    with pytest.raises(BrokenPipeError):
        stream.write(b"GET /who HTTP/1.1\r\nHost: localhost\r\n\r\n")
    stream.write_eof()
    stream.close()  # idempotent
    sync_env.idle()


def test_sync_a_small_response_is_read_at_once(sync_env: SyncEnv) -> None:
    """``test_memory_stream.cpp`` counts the calls: here two could look like one."""
    with sync_env.connect() as stream:
        for n in (0, 1000, 15_000):
            stream.write(f"GET /part/{n} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
            head, _, body = stream.read().partition(b"\r\n\r\n")
            assert head.startswith(b"HTTP/1.1 200")
            assert body == BIG[:n]
        stream.write(b"GET /part/200000 HTTP/1.1\r\nHost: localhost\r\n\r\n")
        assert read_response(stream) == (200, BIG[:200_000], b"")
    sync_env.idle()


def test_sync_tls_is_ended_by_the_server(ca: dict[str, Any]) -> None:
    env = SyncEnv(ExecutionMode.AUTO, ca, tls=True)
    try:
        with env.connect() as stream:
            inbox, outbox = ssl.MemoryBIO(), ssl.MemoryBIO()
            tls = _with_alpn(ca["client"], ["http/1.1"]).wrap_bio(inbox, outbox, server_hostname="localhost")
            while True:
                try:
                    tls.do_handshake()
                    break
                except ssl.SSLWantReadError:
                    if data := outbox.read():
                        stream.write(data)
                    inbox.write(stream.read())
            tls.write(b"GET /who HTTP/1.1\r\nHost: localhost\r\n\r\n")
            stream.write(outbox.read())
            plain = b""
            while not plain.endswith(b" https HTTP/1.1 cloud"):
                inbox.write(stream.read())
                with contextlib.suppress(ssl.SSLWantReadError):
                    plain += tls.read(65536)
            assert plain.startswith(b"HTTP/1.1 200")
    finally:
        env.close()


def test_sync_one_thread_reads_while_another_writes(sync_env: SyncEnv) -> None:
    """A big upload and a big download at once on one connection, byte for byte."""
    with sync_env.connect() as stream:
        head = f"POST /up HTTP/1.1\r\nHost: localhost\r\nContent-Length: {len(BIG)}\r\n\r\n".encode()
        writer, wrote = in_thread(
            lambda: (
                stream.write(head),
                stream.write(BIG),
                stream.write(b"GET /big HTTP/1.1\r\nHost: localhost\r\n\r\n"),
            )
        )
        status, body, rest = read_response(stream)
        assert (status, body.decode()) == (200, f"{len(BIG)} {hashlib.sha256(BIG).hexdigest()}")
        status, body, rest = read_response(stream, rest)
        assert status == 200 and body == BIG and rest == b""
        writer.join(DEADLINE)
        assert not writer.is_alive() and not isinstance(wrote[0], BaseException)
    sync_env.idle()


def test_sync_calls_release_the_gil_and_wake_on_close(sync_env: SyncEnv) -> None:
    stream = sync_env.connect()
    reader, got = in_thread(stream.read)
    # Python goes on while the read waits.
    spins, deadline = 0, time.monotonic() + 0.2
    while time.monotonic() < deadline:
        spins += 1
    assert spins > 1000 and reader.is_alive()
    start = time.monotonic()
    stream.close()  # from another thread than the one that reads
    reader.join(DEADLINE)
    assert got == [b""] and time.monotonic() - start < 1.0
    assert stream.closed
    sync_env.idle()


def test_sync_write_waits_for_the_handler_and_wakes_on_close(sync_env: SyncEnv) -> None:
    """The input that waits is bounded: write() blocks while the handler does not read, and close() releases it."""
    sync_env.gates.reading.clear()
    stream = sync_env.connect()
    stream.write(f"POST /up HTTP/1.1\r\nHost: localhost\r\nContent-Length: {len(BIG)}\r\n\r\n".encode())
    sent: list[int] = []

    def upload() -> None:
        for i in range(0, len(BIG), 65536):
            stream.write(BIG[i : i + 65536])
            sent.append(i)

    writer, result = in_thread(upload)
    deadline = time.monotonic() + DEADLINE
    while True:  # until nothing more is taken
        before = len(sent)
        time.sleep(0.15)
        if len(sent) == before:
            break
        assert time.monotonic() < deadline
    assert writer.is_alive()
    assert 0 < len(sent) * 65536 < len(BIG) // 2, "the server took the body though its handler reads nothing"
    stream.close()
    writer.join(DEADLINE)
    assert isinstance(result[0], BrokenPipeError)
    sync_env.gates.reading.set()
    sync_env.idle()


def sync_handshake(stream: SyncAdoptedStream, ca: dict[str, Any]) -> tuple[ssl.SSLObject, ssl.MemoryBIO, ssl.MemoryBIO]:
    inbox, outbox = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = _with_alpn(ca["client"], ["http/1.1"]).wrap_bio(inbox, outbox, server_hostname="localhost")
    while True:
        try:
            tls.do_handshake()
            return tls, inbox, outbox
        except ssl.SSLWantReadError:
            if data := outbox.read():
                stream.write(data)
            inbox.write(stream.read())


@pytest.mark.parametrize("tls", [False, True], ids=["plain", "tls"])
@pytest.mark.parametrize("mode", MODES, ids=lambda mode: mode.name.lower())
def test_sync_output_is_bounded_and_the_write_timeout_applies(
    mode: ExecutionMode, tls: bool, ca: dict[str, Any]
) -> None:
    """Nobody reads: the server stops writing after about 256 KiB and gives the response up when its timeout is over.

    Over TLS as well, where the server has output of its own: what waited when it gave up is read still, and is whole.
    """
    env = SyncEnv(mode, ca, tls=tls, timeouts=ServerTimeouts(write=0.4, shutdown_grace=0))
    try:
        stream = env.connect()
        request = b"GET /big HTTP/1.1\r\nHost: localhost\r\n\r\n"
        if tls:
            client, inbox, outbox = sync_handshake(stream, ca)
            client.write(request)
            request = outbox.read()
        stream.write(request)
        env.idle(left=1)
        start = time.monotonic()
        env.idle()  # the write timeout ended the connection
        assert 0.3 <= time.monotonic() - start <= 3.0
        assert stream.closed
        got = bytearray()
        while part := stream.read():  # what was written before is still read
            got += part
        assert 64 * 1024 <= len(got) <= 1 << 20
        assert stream.read() == b""
        if tls:
            inbox.write(bytes(got))
            got = bytearray()
            with contextlib.suppress(ssl.SSLWantReadError):  # every record is whole: none fails to decrypt
                while part := client.read(1 << 20):
                    got += part
            assert len(got) >= 64 * 1024
        assert got.startswith(b"HTTP/1.1 200")
    finally:
        env.close()


def test_sync_a_response_given_up_is_a_reset(sync_env: SyncEnv) -> None:
    stream = sync_env.connect()
    stream.write(b"GET /http10 HTTP/1.0\r\n\r\n")
    got = bytearray()
    with pytest.raises(ConnectionResetError):  # never a clean end: that would read as complete
        while part := stream.read():
            got += part
    assert bytes(got).endswith(PARTIAL)
    with pytest.raises(ConnectionResetError):
        stream.read()
    assert stream.closed
    stream.close()
    assert stream.read() == b""  # the application said so itself
    # One whose end the peer can tell ends with b"".
    with sync_env.connect() as stream:
        stream.write(b"GET /who HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        got = bytearray()
        while part := stream.read():
            got += part
        assert got.startswith(b"HTTP/1.1 200") and stream.closed
    sync_env.idle()


def test_sync_write_eof_gets_the_response(sync_env: SyncEnv) -> None:
    stream = sync_env.connect()
    stream.write(b"GET /who HTTP/1.1\r\nHost: localhost\r\n\r\n")
    stream.write_eof()
    got = bytearray()
    while part := stream.read():
        got += part
    assert got.startswith(b"HTTP/1.1 200") and got.endswith(b" cloud")
    assert stream.closed
    sync_env.idle()


@pytest.mark.parametrize("what", ["listener", "server"])
def test_sync_stops_release_read_and_write(sync_env: SyncEnv, what: str) -> None:
    sync_env.gates.reading.clear()
    idle = sync_env.connect()
    busy = sync_env.connect()
    busy.write(f"POST /up HTTP/1.1\r\nHost: localhost\r\nContent-Length: {len(BIG)}\r\n\r\n".encode())
    reader, got = in_thread(idle.read)
    writer, wrote = in_thread(lambda: busy.write(BIG))
    time.sleep(0.2)
    assert reader.is_alive() and writer.is_alive()
    # The stop itself waits for the handler in a threaded server; the calls on the streams don't.
    if what == "listener":
        stopper, stopped = in_thread(lambda: sync_env.server.stop_adopted_listener(sync_env.listener, grace=0))
    else:
        stopper, stopped = in_thread(sync_env.server.stop)
    reader.join(DEADLINE)
    writer.join(DEADLINE)
    assert got == [b""]
    assert isinstance(wrote[0], BrokenPipeError)
    assert idle.closed and busy.closed
    sync_env.gates.reading.set()
    stopper.join(DEADLINE)
    assert stopped in ([None], [True])
    with pytest.raises(RuntimeError, match="not a running adopted listener" if what == "listener" else "not running"):
        sync_env.connect()
    if what == "listener":
        sync_env.idle()


@pytest.mark.parametrize("mode", MODES, ids=lambda mode: mode.name.lower())
def test_sync_limits_count_from_adopt_stream(mode: ExecutionMode, ca: dict[str, Any]) -> None:
    env = SyncEnv(mode, ca, limits=ServerLimits(max_connections=2, max_connections_per_client=1))
    try:
        first = env.connect()
        same = env.connect()  # the same client: refused, and ended already
        assert same.closed
        assert same.read() == b""
        with pytest.raises(BrokenPipeError):
            same.write(b"GET /who HTTP/1.1\r\n\r\n")
        same.write_eof()
        same.close()
        second = env.connect(peer="203.0.113.8")
        third = env.connect(peer="203.0.113.9")  # the server is full
        assert third.closed and not second.closed
        first.close()
        deadline = time.monotonic() + DEADLINE
        while True:  # the slot is free once the server has seen the end
            again = env.connect()
            if not again.closed:
                break
            assert time.monotonic() < deadline
            time.sleep(0.01)
        again.write(b"GET /who HTTP/1.1\r\nHost: localhost\r\n\r\n")
        assert read_response(again)[0] == 200
        again.close()
        second.close()
        env.idle()
    finally:
        env.close()


@pytest.mark.skipif(not os.path.isdir("/proc/self/task"), reason="counts the threads of the process")
@pytest.mark.parametrize("mode", MODES, ids=lambda mode: mode.name.lower())
def test_sync_streams_outlive_their_server(mode: ExecutionMode, ca: dict[str, Any]) -> None:
    """The application keeps a stream for as long as it likes: it is an ended one, and holds no thread."""
    baseline = _native_threads()
    env = SyncEnv(mode, ca)
    open_, busy, abandoned = env.connect(), env.connect(), env.connect()
    busy.write(b"GET /hang HTTP/1.1\r\nHost: localhost\r\n\r\n")
    assert env.gates.entered.wait(DEADLINE)
    reader, got = in_thread(open_.read)
    env.close()
    reader.join(DEADLINE)
    assert got == [b""]
    while busy.read():  # its handler may have answered before the stop
        pass
    del env, abandoned  # one goes without close()
    deadline = time.monotonic() + DEADLINE
    while _native_threads() > baseline:  # the engine of the run, and its threads
        gc.collect()
        assert time.monotonic() < deadline, "the streams keep the server's threads"
        time.sleep(0.02)
    for stream in (open_, busy):
        assert stream.closed
        assert stream.read() == b""
        with pytest.raises(BrokenPipeError):
            stream.write(b"GET /who HTTP/1.1\r\nHost: localhost\r\n\r\n")
        stream.write_eof()
        stream.close()


@pytest.mark.parametrize("mode", MODES, ids=lambda mode: mode.name.lower())
def test_sync_calls_racing_with_the_stop(mode: ExecutionMode, ca: dict[str, Any]) -> None:
    for round_ in range(6):
        env = SyncEnv(mode, ca)
        served: list[int] = []

        def client(env: SyncEnv = env, served: list[int] = served) -> None:
            while True:
                try:
                    stream = env.connect()
                except RuntimeError:
                    return
                try:
                    while True:
                        stream.write(b"GET /who HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        if not stream.read():
                            break
                        served.append(1)
                except BrokenPipeError:
                    pass
                finally:
                    stream.write_eof()
                    stream.close()

        threads = [in_thread(client) for _ in range(4)]
        deadline = time.monotonic() + DEADLINE
        while len(served) < 50:
            assert time.monotonic() < deadline
            time.sleep(0.001)
        time.sleep(0.002 * round_)
        env.close()
        for thread, result in threads:
            thread.join(DEADLINE)
            assert not thread.is_alive() and result == [None], result


def test_sync_misuse(sync_env: SyncEnv) -> None:
    server = sync_env.server
    with pytest.raises(ValueError):
        server.adopt_stream(sync_env.listener, remote_address="0.0.0.0")
    with pytest.raises(TypeError, match="Listener"):
        server.adopt_stream("cloud", remote_address=PEER)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        server.adopt_stream(sync_env.listener, PEER)  # type: ignore[call-arg]
    with pytest.raises(RuntimeError, match="not an adopted listener"):
        server.adopt_stream(IP_LISTENER, remote_address=PEER)
    with sync_env.connect() as stream:
        with pytest.raises(TypeError):
            stream.write("GET / HTTP/1.1\r\n\r\n")  # type: ignore[arg-type]
        stream.write(b"")  # nothing
        stream.write(b"GET /who HTTP/1.1\r\nHost: localhost\r\n\r\n")
        assert read_response(stream)[0] == 200
    sync_env.idle()
