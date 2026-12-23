"""HTTP/3 server hardening, driven by a raw aioquic peer (sends what our client never would)."""

from __future__ import annotations

import asyncio
import json
import threading
import time
from collections.abc import AsyncIterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import replace
from typing import Any
from urllib.parse import unquote

import pytest

aioquic = pytest.importorskip("aioquic")

from aioquic.asyncio import connect  # noqa: E402
from aioquic.asyncio.protocol import QuicConnectionProtocol  # noqa: E402
from aioquic.h3.connection import H3_ALPN, FrameType, H3Connection, encode_frame  # noqa: E402
from aioquic.h3.events import DataReceived, HeadersReceived  # noqa: E402
from aioquic.h3.exceptions import InvalidConnectionStateError  # noqa: E402
from aioquic.quic.configuration import QuicConfiguration  # noqa: E402
from aioquic.quic.events import ConnectionTerminated, StreamReset  # noqa: E402
from wirehawk import ConnectionClosedError, ReadTimeout, WebSocketClosed  # noqa: E402
from wirehawk.web import (  # noqa: E402
    Application,
    AsyncRequest,
    AsyncStreamResponse,
    ExecutionMode,
    HTTP2Config,
    HTTP3Config,
    HTTPRequestEntityTooLarge,
    Response,
    ServerLimits,
    ServerTimeouts,
    SyncRequest,
    SyncStreamResponse,
    WebSocketConfig,
    WSMsgType,
)

H3_EXCESSIVE_LOAD = 0x107
H3_REQUEST_CANCELLED = 0x10C


class Peer(QuicConnectionProtocol):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.h3 = H3Connection(self._quic)
        self.streams: dict[int, dict[str, Any]] = {}
        self.terminated: ConnectionTerminated | None = None

    def _s(self, sid: int) -> dict[str, Any]:
        return self.streams.setdefault(sid, {"headers": None, "data": b"", "ended": False, "reset": None})

    def quic_event_received(self, event: Any) -> None:
        if isinstance(event, ConnectionTerminated):
            self.terminated = event
        elif isinstance(event, StreamReset):
            self._s(event.stream_id)["reset"] = event.error_code
        for e in self.h3.handle_event(event):
            s = self._s(e.stream_id)
            if isinstance(e, HeadersReceived) and s["headers"] is None:
                s["headers"] = {k.decode(): v.decode() for k, v in e.headers}
            elif isinstance(e, DataReceived):
                s["data"] += e.data
            if getattr(e, "stream_ended", False):
                s["ended"] = True

    def request(self, path: str, headers: list[tuple[str, str]] = (), method: str = "GET", end: bool = True) -> int:  # type: ignore[assignment]
        sid = self._quic.get_next_available_stream_id()
        hs = [
            (b":method", method.encode()),
            (b":scheme", b"https"),
            (b":authority", b"localhost"),
            (b":path", path.encode()),
        ]
        hs += [(k.encode(), v.encode()) for k, v in headers]
        self.h3.send_headers(sid, hs, end_stream=end)
        self.transmit()
        return sid

    async def wait(self, sid: int, timeout: float = 5.0) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            s = self._s(sid)
            if s["ended"] or s["reset"] is not None or self.terminated:
                break
            await asyncio.sleep(0.02)
        return self._s(sid)


@asynccontextmanager
async def peer(port: int, ca: str) -> AsyncIterator[Peer]:
    cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name="localhost")
    cfg.load_verify_locations(ca)
    async with connect("127.0.0.1", port, configuration=cfg, create_protocol=Peer, wait_connected=True) as p:
        yield p  # type: ignore[misc]


def make_app(state: dict[str, int]) -> Application:
    app = Application()

    @app.get("/cookies")
    async def cookies(request: AsyncRequest) -> Response:
        return Response(text=repr(request.headers.get_all("cookie")))

    @app.get("/where")
    async def where(request: AsyncRequest) -> Response:
        return Response(text=request.host)

    @app.post("/chunks")
    async def chunks(request: AsyncRequest) -> Response:
        n = size = 0
        async for chunk in request.iter_chunks():
            n += 1
            size += len(chunk)
        return Response(text=f"{n} {size}")

    @app.get("/sleep")
    async def sleep(request: AsyncRequest) -> Response:
        state["active"] += 1
        state["peak"] = max(state["peak"], state["active"])
        try:
            await asyncio.sleep(1.0)
        finally:
            state["active"] -= 1
        return Response(text="done")

    return app


def h3_port(srv: Any) -> int:
    return srv.server.addresses[0].port


async def test_host_must_match_authority(serve, pki):
    with serve(make_app({}), tls=pki.server_tls(), http3=True) as srv:
        async with peer(h3_port(srv), str(pki.ca)) as p:
            ok = await p.wait(p.request("/where", [("host", "localhost")]))
            assert ok["headers"][":status"] == "200" and ok["data"] == b"localhost"
            bad = await p.wait(p.request("/where", [("host", "evil.test")]))
            assert bad["headers"][":status"] == "400"
        async with peer(h3_port(srv), str(pki.ca)) as p:
            # nghttp3 itself treats a repeated Host as a malformed message,
            # which closes the connection; either way it is never served.
            dup = await p.wait(p.request("/where", [("host", "localhost"), ("host", "localhost")]))
            assert p.terminated is not None or dup["headers"][":status"] == "400"


async def test_cookie_crumbs_are_joined(serve, pki):
    with serve(make_app({}), tls=pki.server_tls(), http3=True) as srv:
        async with peer(h3_port(srv), str(pki.ca)) as p:
            r = await p.wait(p.request("/cookies", [("cookie", "a=1"), ("cookie", "b=2")]))
            assert r["data"] == b"['a=1; b=2']"


async def test_tiny_data_frames_are_coalesced(serve, pki):
    with serve(make_app({}), tls=pki.server_tls(), http3=True) as srv:
        async with peer(h3_port(srv), str(pki.ca)) as p:
            sid = p.request("/chunks", method="POST", end=False)  # no content-length: streamed
            frames = b"".join(encode_frame(FrameType.DATA, b"x") for _ in range(20000))
            p._quic.send_stream_data(sid, frames, end_stream=True)
            p.transmit()
            r = await p.wait(sid, timeout=10)
            n, size = map(int, r["data"].split())
            assert size == 20000
            assert n < 100, f"{n} chunks for 20000 one-byte DATA frames"


async def test_rapid_reset_closes_connection(serve, pki):
    state = {"active": 0, "peak": 0}
    with serve(make_app(state), tls=pki.server_tls(), http3=True, http2=HTTP2Config(max_rst_per_second=20)) as srv:
        async with peer(h3_port(srv), str(pki.ca)) as p:
            for _ in range(60):
                if p.terminated:
                    break
                try:
                    sid = p.request("/sleep")
                    p._quic.reset_stream(sid, H3_REQUEST_CANCELLED)
                except InvalidConnectionStateError:
                    break  # the server is closing the connection
                p.transmit()
                await asyncio.sleep(0.002)
            deadline = time.monotonic() + 10  # generous: only bounds a hang
            while not p.terminated and time.monotonic() < deadline:
                await asyncio.sleep(0.02)
            assert p.terminated is not None
            assert p.terminated.error_code == H3_EXCESSIVE_LOAD


async def test_reset_requests_keep_their_stream_slot(serve, pki):
    """Cancelled requests that reached a handler still count against max_streams_bidi."""
    state = {"active": 0, "peak": 0}
    with serve(make_app(state), tls=pki.server_tls(), http3=True, http2=HTTP2Config(max_rst_per_second=100000)) as srv:
        async with peer(h3_port(srv), str(pki.ca)) as p:
            # More cancelled requests than the 100-stream limit; the handlers sleep
            # 1 s, so without the slot accounting more than 100 would run at once.
            # The deadline only bounds a hang (slow CI just takes longer).
            sent = 0
            deadline = time.monotonic() + 30
            while sent < 120 and time.monotonic() < deadline and not p.terminated:
                try:
                    sid = p.request("/sleep")
                except Exception:  # stream limit reached: wait for MAX_STREAMS
                    await asyncio.sleep(0.01)
                    continue
                p._quic.reset_stream(sid, H3_REQUEST_CANCELLED)
                p.transmit()
                sent += 1
                if sent % 20 == 0:
                    await asyncio.sleep(0.005)
            await asyncio.sleep(0.2)
            assert p.terminated is None
            assert sent >= 120, f"only {sent} requests sent before the deadline"
            assert state["peak"] <= 100, f"{state['peak']} concurrent handlers"


async def test_incomplete_header_section_times_out(serve, pki):
    with serve(make_app({}), tls=pki.server_tls(), http3=True, timeouts=ServerTimeouts(request_header=1.0)) as srv:
        async with peer(h3_port(srv), str(pki.ca)) as p:
            sid = p._quic.get_next_available_stream_id()
            hs = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"), (b":path", b"/where")]
            block = p.h3._encode_headers(sid, hs)
            frame = encode_frame(FrameType.HEADERS, block)
            # Send the frame header and only half of the field section.
            p._quic.send_stream_data(sid, frame[: len(frame) - len(block) // 2])
            p.transmit()
            # The 1 s request_header timeout resets the stream; the wait bound is
            # only a hang guard (generous for loaded CI machines).
            r = await p.wait(sid, timeout=30)
            assert r["reset"] is not None, "stream with an unfinished header section was not reset"
            assert p.terminated is None
            ok = await p.wait(p.request("/where"))
            assert ok["headers"][":status"] == "200"


def h3_server(serve: Any, app: Application, pki: Any, h3: HTTP3Config | None = None, **config: Any) -> Any:
    # serve()'s own ``http3`` argument is the listener flag: HTTP3Config goes in through app.config.
    if h3 is not None:
        app.config = replace(app.config, http3=h3)
    return serve(app, tls=pki.server_tls(), http3=True, **config)


def post(p: Peer, path: str, body: bytes) -> int:
    sid = p.request(path, [("content-length", str(len(body)))], method="POST", end=False)
    p.h3.send_data(sid, body, end_stream=True)
    p.transmit()
    return sid


async def test_unread_bodies_return_connection_credit(serve, pki):
    """Request bodies a handler never reads must not use up the connection's flow-control window."""
    app = Application()

    @app.post("/ignore")
    async def ignore(request: AsyncRequest) -> Response:
        await asyncio.sleep(0.2)  # the body arrives (and is queued), but is never read
        return Response(status=404, text="no")

    @app.post("/count")
    async def count(request: AsyncRequest) -> Response:
        return Response(text=str(len(await request.read())))

    body = b"x" * (64 * 1024)
    h3 = HTTP3Config(initial_max_data=256 * 1024, initial_max_stream_data=128 * 1024)
    with h3_server(serve, app, pki, h3, limits=ServerLimits(inline_body_limit=1024)) as srv:
        async with peer(h3_port(srv), str(pki.ca)) as p:
            for _ in range(12):  # 768 KiB of unread bodies, 3x the connection window
                r = await p.wait(post(p, "/ignore", body), timeout=10)
                assert r["headers"] is not None and r["headers"][":status"] == "404"
            r = await p.wait(post(p, "/count", body), timeout=10)
            assert r["headers"] is not None, "connection flow control exhausted by unread bodies"
            assert r["headers"][":status"] == "200" and r["data"] == str(len(body)).encode()


@pytest.mark.parametrize("declared", [True, False], ids=["content-length", "streamed"])
async def test_route_body_caps(serve, pki, declared: bool) -> None:
    """Per-route and per-request body caps, with and without a declared length."""
    app = Application()

    @app.post("/default")
    async def default(request: AsyncRequest) -> Response:
        if "x-cap" in request.headers:
            request.set_max_body_size(int(request.headers["x-cap"]))
        return Response(text=str(len(await request.read())))

    @app.post("/upload", max_body_size=100_000)
    async def upload(request: AsyncRequest) -> Response:
        return Response(text=str(len(await request.read())))

    @app.post("/tiny", max_body_size=10)
    async def tiny(request: AsyncRequest) -> Response:
        return Response(text=str(len(await request.read())))

    def send(p: Peer, path: str, size: int, headers: list[tuple[str, str]]) -> int:
        if declared:
            headers = [*headers, ("content-length", str(size))]
        sid = p.request(path, headers, method="POST", end=False)
        p.h3.send_data(sid, b"y" * size, end_stream=True)
        p.transmit()
        return sid

    cases = [
        ("/default", [], 1000, "200"),
        ("/default", [], 1001, "413"),
        ("/upload", [], 60_000, "200"),
        ("/upload", [], 100_001, "413"),
        ("/tiny", [], 11, "413"),
        ("/tiny", [], 10, "200"),
        ("/default", [("x-cap", "4000")], 3000, "200"),
    ]
    with h3_server(serve, app, pki, limits=ServerLimits(max_body_size=1000, inline_body_limit=512)) as srv:
        async with peer(h3_port(srv), str(pki.ca)) as p:
            for path, headers, size, status in cases:
                r = await p.wait(send(p, path, size, headers), timeout=10)
                assert r["headers"] is not None, (path, size)
                assert r["headers"][":status"] == status, (path, size, r["headers"])
                if status == "200":
                    assert r["data"] == str(size).encode()
            assert p.terminated is None


async def test_no_stream_credit_while_the_handler_answers_an_oversized_body(serve, pki) -> None:
    """A client cannot go on uploading to a handler that is slow to answer,
    and the bytes it did send do not take the connection's window."""
    app = Application()
    rejected, release = threading.Event(), asyncio.Event()

    @app.post("/wait", max_body_size=1000)
    async def wait(request: AsyncRequest) -> Response:
        with pytest.raises(HTTPRequestEntityTooLarge):
            await request.read()
        rejected.set()
        await release.wait()
        return Response(text="mine", status=413)

    @app.post("/echo", max_body_size=0)
    async def echo(request: AsyncRequest) -> Response:
        release.set()
        return Response(text=str(len(await request.read())))

    h3 = HTTP3Config(initial_max_stream_data=65_536, initial_max_data=100_000)
    with h3_server(serve, app, pki, h3) as srv:
        async with peer(h3_port(srv), str(pki.ca)) as p:
            slow = p.request("/wait", method="POST", end=False)
            p.h3.send_data(slow, b"y" * 1_000_000, end_stream=False)
            p.transmit()
            assert await asyncio.to_thread(rejected.wait, 5)
            await asyncio.sleep(0.3)
            assert p._quic._streams[slow].max_stream_data_remote <= 2 * 65_536
            other = p.request("/echo", method="POST", end=False)
            p.h3.send_data(other, b"y" * 300_000, end_stream=True)  # more than the connection window
            p.transmit()
            r = await p.wait(other)
            assert r["data"] == b"300000"
            r = await p.wait(slow)
            assert (r["headers"][":status"], r["data"], r["ended"]) == ("413", b"mine", True)
            assert p.terminated is None


def ws_frame(payload: bytes) -> bytes:
    """A masked text frame (client to server), payload < 64 KiB."""
    mask = b"\x01\x02\x03\x04"
    n = len(payload)
    head = bytes([0x81, 0x80 | n]) if n < 126 else bytes([0x81, 0xFE]) + n.to_bytes(2, "big")
    return head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))


def ws_texts(data: bytes) -> list[str]:
    out = []
    while len(data) >= 2 and data[0] == 0x81:
        n = data[1] & 0x7F
        out.append(data[2 : 2 + n].decode())
        data = data[2 + n :]
    return out


async def open_websocket(p: Peer, path: str) -> int:
    """The stream of an accepted extended CONNECT (RFC 9220)."""
    sid = p._quic.get_next_available_stream_id()
    hs = [
        (b":method", b"CONNECT"),
        (b":protocol", b"websocket"),
        (b":scheme", b"https"),
        (b":authority", b"localhost"),
        (b":path", path.encode()),
        (b"sec-websocket-version", b"13"),
    ]
    p.h3.send_headers(sid, hs, end_stream=False)
    p.transmit()
    deadline = time.monotonic() + 5
    while p._s(sid)["headers"] is None and time.monotonic() < deadline:
        await asyncio.sleep(0.02)
    assert p._s(sid)["headers"] is not None and p._s(sid)["headers"][":status"] == "200"
    return sid


async def test_websocket_tunnel_not_limited_by_max_body_size(serve, pki):
    """max_body_size limits request bodies, not an extended-CONNECT tunnel (as on HTTP/2)."""
    app = Application()

    @app.websocket("/ws")
    async def ws_handler(request: AsyncRequest) -> Any:
        ws = await request.websocket()
        async for msg in ws:
            if msg.type is WSMsgType.TEXT:
                await ws.send_text(str(len(msg.data)))
        return ws

    with h3_server(serve, app, pki, limits=ServerLimits(max_body_size=1000)) as srv:
        async with peer(h3_port(srv), str(pki.ca)) as p:
            sid = await open_websocket(p, "/ws")
            for _ in range(4):  # 2400 bytes through the tunnel, max_body_size is 1000
                p.h3.send_data(sid, ws_frame(b"y" * 600), end_stream=False)
                p.transmit()
            deadline = time.monotonic() + 5
            while len(ws_texts(p._s(sid)["data"])) < 4 and time.monotonic() < deadline:
                await asyncio.sleep(0.02)
            assert ws_texts(p._s(sid)["data"]) == ["600"] * 4
            assert p._s(sid)["reset"] is None


async def test_stalled_websocket_tunnel_has_the_servers_write_timeout(serve, pki):
    """WebSocketConfig.write_timeout doesn't turn off ServerTimeouts.write, which guards the HTTP/3 stream."""
    app = Application()
    ended = threading.Event()

    @app.websocket("/ws")
    async def ws_handler(request: AsyncRequest) -> None:
        config = WebSocketConfig(write_timeout=None, ping_interval=None, compression=False)
        ws = await request.websocket(config=config)
        with pytest.raises(ConnectionClosedError):
            await ws.send_bytes(bytes(8 * 1024 * 1024))
        ended.set()

    with h3_server(serve, app, pki, timeouts=ServerTimeouts(write=0.5)) as srv:
        async with peer(h3_port(srv), str(pki.ca)) as p:
            # A peer that takes 1 MiB and never raises its flow control limits.
            for limits in ("_write_connection_limits", "_write_stream_limits"):
                assert hasattr(p._quic, limits)
                setattr(p._quic, limits, lambda **kwargs: None)
            sid = await open_websocket(p, "/ws")
            assert (await p.wait(sid, 8))["reset"] == H3_REQUEST_CANCELLED
            assert p.terminated is None
        assert await asyncio.to_thread(ended.wait, 5)


class Stalled:
    """A handler whose peer goes silent: ``silent`` is set by the test, ``ended`` by the handler."""

    def __init__(self) -> None:
        self.silent, self.ended = threading.Event(), threading.Event()
        self.seen: list[Any] = []

    async def released(self) -> bool:
        """Whether the handler ended soon after its write timeout.

        Within the timeout (0.5 s), one sweep of the server's stream timer (1 s)
        and a margin: long before the QUIC idle timeout (60 s) closes the streams.
        """
        return await asyncio.to_thread(self.ended.wait, 5)


def go_silent(p: Peer) -> list[tuple[Any, ...]]:
    """The peer takes no datagram any more: it acknowledges nothing, not even a stream reset.

    Returns the list that collects what it did not take.
    """
    held: list[tuple[Any, ...]] = []
    p.datagram_received = lambda *args: held.append(args)  # type: ignore[method-assign]
    return held


def stalled_server(serve: Any, app: Application, pki: Any, mode: ExecutionMode) -> Any:
    timeouts = ServerTimeouts(write=0.5)
    return h3_server(serve, app, pki, HTTP3Config(idle_timeout=60), timeouts=timeouts, mode=mode)


BIG = bytes(8 * 1024 * 1024)  # far more than the server hands to QUIC without an acknowledgement
STALLED_WS = WebSocketConfig(write_timeout=None, ping_interval=None, compression=False)
stalled_forms = pytest.mark.parametrize(
    ("sync", "mode"),
    [(False, ExecutionMode.AUTO), (True, ExecutionMode.AUTO), (True, ExecutionMode.THREADED)],
    ids=["async", "sync", "threaded"],
)


@pytest.mark.timeout(30)
@pytest.mark.parametrize("waits_in", ["send", "receive"])
@stalled_forms
async def test_write_timeout_ends_a_websocket_of_a_silent_peer(serve, pki, sync, mode, waits_in) -> None:
    """A pending send and a waiting receive end with the write timeout, not when the peer acknowledges the reset."""
    app, st = Application(), Stalled()
    # receive() handed out the CLOSE message: the socket is known to be closed.
    next_error = ConnectionClosedError if waits_in == "send" else WebSocketClosed

    async def ws_async(request: AsyncRequest) -> None:
        ws = await request.websocket(config=STALLED_WS)
        await asyncio.to_thread(st.silent.wait, 5)
        if waits_in == "send":
            with pytest.raises(ConnectionClosedError):
                await ws.send_bytes(BIG)
        else:
            await ws.send_text("never acknowledged")
            st.seen.append((await ws.receive()).type)
        with pytest.raises(next_error):
            await ws.send_text("next")
        st.seen.append(ws.close_code)
        st.ended.set()

    def ws_sync(request: SyncRequest) -> None:
        ws = request.websocket(config=STALLED_WS)
        st.silent.wait(5)
        if waits_in == "send":
            with pytest.raises(ConnectionClosedError):
                ws.send_bytes(BIG)
        else:
            ws.send_text("never acknowledged")
            st.seen.append(ws.receive().type)
        with pytest.raises(next_error):
            ws.send_text("next")
        st.seen.append(ws.close_code)
        st.ended.set()

    app.websocket("/ws")(ws_sync if sync else ws_async)
    with stalled_server(serve, app, pki, mode) as srv:
        async with peer(h3_port(srv), str(pki.ca)) as p:
            await open_websocket(p, "/ws")
            go_silent(p)
            st.silent.set()
            assert await st.released(), "the handler still waits for the silent peer"
            assert p.terminated is None
    assert st.seen == ([1006] if waits_in == "send" else [WSMsgType.CLOSE, 1006])


@pytest.mark.timeout(30)
@pytest.mark.parametrize("stalled", ["stream", "peer"])
@stalled_forms
async def test_websocket_write_timeout_ends_only_its_stream(serve, pki, sync, mode, stalled) -> None:
    """The WebSocket's own deadline, far below the server's: the sends fail when it is over,
    whether or not the peer acknowledges the reset, and the connection's other streams go on."""
    app, st = Application(), Stalled()
    config = WebSocketConfig(write_timeout=0.5, ping_interval=None, compression=False)

    def failed(ws: Any, errors: list[Any], start: float) -> None:
        st.seen += [[type(e) for e in errors], ws.close_code, ws.close_reason, time.monotonic() - start < 3]
        st.ended.set()

    async def ws_async(request: AsyncRequest) -> None:
        ws = await request.websocket(config=config)
        await asyncio.to_thread(st.silent.wait, 5)
        start = time.monotonic()
        failed(ws, await asyncio.gather(ws.send_bytes(BIG), ws.send_bytes(b"queued"), return_exceptions=True), start)

    def ws_sync(request: SyncRequest) -> None:
        ws = request.websocket(config=config)
        st.silent.wait(5)
        start = time.monotonic()
        with ThreadPoolExecutor(2) as pool:
            sends = [pool.submit(ws.send_bytes, BIG)]
            time.sleep(0.1)  # the big message goes first
            sends.append(pool.submit(ws.send_bytes, b"queued"))
            errors = [f.exception() for f in sends]
        failed(ws, errors, start)

    app.websocket("/ws")(ws_sync if sync else ws_async)
    app.get("/ping")(lambda request: Response(text="pong"))
    timeouts = ServerTimeouts(write=60)
    with h3_server(serve, app, pki, HTTP3Config(idle_timeout=60), timeouts=timeouts, mode=mode) as srv:
        async with peer(h3_port(srv), str(pki.ca)) as p:
            if stalled == "stream":  # takes 1 MiB of a stream, and any number of streams
                assert hasattr(p._quic, "_write_stream_limits")
                p._quic._write_stream_limits = lambda **kwargs: None  # type: ignore[method-assign]
            sid = await open_websocket(p, "/ws")
            held = go_silent(p) if stalled == "peer" else []
            st.silent.set()
            assert await st.released(), "a send still waits after the WebSocket's write timeout"
            assert st.seen == [[ConnectionClosedError] * 2, 1006, "write timeout", True]
            if stalled == "peer":  # back again: late acknowledgements, then the reset
                del p.datagram_received
                for args in held:
                    p.datagram_received(*args)
            assert (await p.wait(sid))["reset"] is not None
            r = await p.wait(p.request("/ping"))
            assert (r["headers"][":status"], r["data"], r["ended"]) == ("200", b"pong", True)
            assert p.terminated is None


@pytest.mark.timeout(30)
@pytest.mark.parametrize("waits_in", ["write", "write_eof"])
@stalled_forms
async def test_write_timeout_ends_a_streamed_response_to_a_silent_peer(serve, pki, sync, mode, waits_in) -> None:
    """Every pending write (handed to QUIC or still queued) or write_eof() fails once, later ones at once."""
    app, st = Application(), Stalled()

    async def stream_async(request: AsyncRequest) -> AsyncStreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        await asyncio.to_thread(st.silent.wait, 5)
        if waits_in == "write":
            st.seen += await asyncio.gather(*(resp.write(BIG) for _ in range(3)), return_exceptions=True)
            start = time.monotonic()
            with pytest.raises(ConnectionClosedError, match="response write timeout"):
                await resp.write(b"next")
            with pytest.raises(ConnectionClosedError, match="response write timeout"):
                await resp.write_eof()
            assert time.monotonic() - start < 0.5
        else:
            await resp.write(b"never acknowledged")
            st.seen += await asyncio.gather(resp.write_eof(), return_exceptions=True)
        st.ended.set()
        return resp

    def stream_sync(request: SyncRequest) -> SyncStreamResponse:
        resp = SyncStreamResponse()
        resp.prepare(request)
        st.silent.wait(5)
        if waits_in == "write":
            with ThreadPoolExecutor(3) as pool:
                st.seen += [f.exception() for f in [pool.submit(resp.write, BIG) for _ in range(3)]]
            start = time.monotonic()
            with pytest.raises(ConnectionClosedError, match="response write timeout"):
                resp.write(b"next")
            with pytest.raises(ConnectionClosedError, match="response write timeout"):
                resp.write_eof()
            assert time.monotonic() - start < 0.5
        else:
            resp.write(b"never acknowledged")
            with pytest.raises(ConnectionClosedError) as failed:
                resp.write_eof()
            st.seen.append(failed.value)
        st.ended.set()
        return resp

    app.get("/stream")(stream_sync if sync else stream_async)
    with stalled_server(serve, app, pki, mode) as srv:
        async with peer(h3_port(srv), str(pki.ca)) as p:
            sid = p.request("/stream")
            while p._s(sid)["headers"] is None:
                await asyncio.sleep(0.02)
            go_silent(p)
            st.silent.set()
            assert await st.released(), "the handler still waits for the silent peer"
            assert p.terminated is None
    assert [(type(e), str(e)) for e in st.seen] == [(ConnectionClosedError, "response write timeout")] * (
        3 if waits_in == "write" else 1
    )


@pytest.mark.timeout(30)
@stalled_forms
async def test_write_timeout_ends_a_body_read_from_a_silent_peer(serve, pki, sync, mode) -> None:
    """A handler that waits for the request body while its response is stalled gets the write timeout as well."""
    app, st = Application(), Stalled()

    async def echo_async(request: AsyncRequest) -> AsyncStreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        await asyncio.to_thread(st.silent.wait, 5)
        await resp.write(b"never acknowledged")
        with pytest.raises(ReadTimeout, match="response write timeout"):
            await request.read()
        st.ended.set()
        return resp

    def echo_sync(request: SyncRequest) -> SyncStreamResponse:
        resp = SyncStreamResponse()
        resp.prepare(request)
        st.silent.wait(5)
        resp.write(b"never acknowledged")
        with pytest.raises(ReadTimeout, match="response write timeout"):
            request.read()
        st.ended.set()
        return resp

    app.post("/echo")(echo_sync if sync else echo_async)
    with stalled_server(serve, app, pki, mode) as srv:
        async with peer(h3_port(srv), str(pki.ca)) as p:
            sid = p.request("/echo", method="POST", end=False)
            while p._s(sid)["headers"] is None:
                await asyncio.sleep(0.02)
            go_silent(p)
            st.silent.set()
            assert await st.released(), "the handler still waits for the silent peer"
            assert p.terminated is None


@pytest.mark.timeout(30)
async def test_late_acknowledgements_after_a_write_timeout(serve, pki) -> None:
    """A peer that comes back after the write timeout acknowledges data of a stream whose
    writes already failed: the stream ends with the reset, and the connection goes on."""
    app, st = Application(), Stalled()

    @app.get("/stream")
    async def stream(request: AsyncRequest) -> AsyncStreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        await asyncio.to_thread(st.silent.wait, 5)
        st.seen += await asyncio.gather(*(resp.write(BIG) for _ in range(3)), return_exceptions=True)
        st.ended.set()
        return resp

    @app.get("/next")
    async def next_(request: AsyncRequest) -> Response:
        return Response(body=BIG[: 1024 * 1024])

    with stalled_server(serve, app, pki, ExecutionMode.AUTO) as srv:
        async with peer(h3_port(srv), str(pki.ca)) as p:
            sid = p.request("/stream")
            while p._s(sid)["headers"] is None:
                await asyncio.sleep(0.02)
            held = go_silent(p)
            st.silent.set()
            assert await st.released(), "the handler still waits for the silent peer"
            assert [type(e) for e in st.seen] == [ConnectionClosedError] * 3
            del p.datagram_received  # back again: it takes what it held first
            assert held
            for args in held:
                p.datagram_received(*args)
            assert (await p.wait(sid))["reset"] == H3_REQUEST_CANCELLED
            r = await p.wait(p.request("/next"))
            assert (r["headers"][":status"], len(r["data"]), r["ended"]) == ("200", 1024 * 1024, True)
            assert p.terminated is None


async def test_idle_connection_is_closed(serve, pki):
    """A connection without requests closes after timeouts.keepalive, however long the QUIC idle timeout."""
    app = make_app({})
    with h3_server(serve, app, pki, HTTP3Config(idle_timeout=60), timeouts=ServerTimeouts(keepalive=0.5)) as srv:
        async with peer(h3_port(srv), str(pki.ca)) as p:
            ok = await p.wait(p.request("/where"))
            assert ok["headers"][":status"] == "200"
            deadline = time.monotonic() + 10  # hang guard
            while not p.terminated and time.monotonic() < deadline:
                p._quic.send_ping(0)  # transport keep-alive must not keep it open
                p.transmit()
                await asyncio.sleep(0.1)
            assert p.terminated is not None
            assert srv.server is not None and srv.server.connection_count == 0


@pytest.mark.parametrize("ack_reset", [True, False], ids=["peer-acks-reset", "peer-ignores-stop-sending"])
async def test_partial_frame_stream_does_not_hold_the_connection(serve, pki, ack_reset):
    """A request stream with only part of a frame (no HEADERS yet), kept alive
    with PINGs: the request_header timeout covers it from its first byte, and
    the connection still goes idle, sends GOAWAY and closes (it used to stay
    open indefinitely: the stream was unknown, so no timer and no drain)."""
    app = make_app({})
    timeouts = ServerTimeouts(keepalive=0.5, request_header=1.0)
    with h3_server(serve, app, pki, HTTP3Config(idle_timeout=60), timeouts=timeouts) as srv:
        async with peer(h3_port(srv), str(pki.ca)) as p:
            if not ack_reset:
                # A peer that never answers STOP_SENDING with RESET_STREAM.
                handlers = p._quic._QuicConnection__frame_handlers  # type: ignore[attr-defined]

                def ignore_stop_sending(context: Any, frame_type: int, buf: Any) -> None:
                    buf.pull_uint_var()  # stream id
                    buf.pull_uint_var()  # error code

                handlers[0x05] = (ignore_stop_sending, handlers[0x05][1])
            sid = p._quic.get_next_available_stream_id()
            p._quic.send_stream_data(sid, b"\x01")  # a HEADERS frame type, no length yet
            p.transmit()
            deadline = time.monotonic() + 15  # hang guard
            while not p.terminated and time.monotonic() < deadline:
                p._quic.send_ping(0)  # transport keep-alive must not keep it open
                p.transmit()
                await asyncio.sleep(0.1)
            assert p.terminated is not None, "the connection was held open by a stream without HEADERS"
            assert p._s(sid)["reset"] is not None or not ack_reset
        assert srv.server is not None and srv.server.connection_count == 0


def _url_app() -> Application:
    async def unmatched(request: AsyncRequest, handler: Any) -> Response:
        if request.match_info.route is not None:
            return await handler(request)
        if request.path != "*":  # request.url would answer 400 for a target that is not origin-form
            return Response(text="no route", status=404)
        return Response(text="no route " + str(request.url), status=404)

    app = Application(middlewares=[unmatched])

    @app.get("/admin/{a}/{b}")
    async def admin(request: AsyncRequest) -> Response:
        return Response(text=json.dumps({"route": "admin", "path": request.path, "url_path": request.url.path}))

    @app.get("/{rest:.*}")
    async def echo(request: AsyncRequest) -> Response:
        u = request.url
        return Response(
            text=json.dumps(
                {
                    "route": "echo",
                    "path": request.path,
                    "url_path": u.path,
                    "url": str(u),
                    "query_string": request.query_string,
                    "url_query": u.query,
                    "query": request.query,
                }
            )
        )

    return app


def _send_raw(p: Peer, fields: dict[bytes, bytes]) -> int:
    """A request with these pseudo-header values as bytes (Peer.request only takes text)."""
    sid = p._quic.get_next_available_stream_id()
    hs = {b":method": b"GET", b":scheme": b"https", b":authority": b"localhost", **fields}
    p.h3.send_headers(sid, list(hs.items()), end_stream=True)
    p.transmit()
    return sid


@pytest.mark.parametrize(
    ("path", "route", "url_path", "request_path"),
    [
        (b"/admin/%2e%2e/public", "admin", "/admin/%2e%2e/public", "/admin/../public"),  # as sent, as routing sees it
        (b"/admin\\..\\public", "echo", "/admin\\..\\public", "/admin\\..\\public"),
        (b"//evil.example/x", "echo", "//evil.example/x", "//evil.example/x"),
        (b"/\xc3\xa9", "echo", "/%C3%A9", "/\u00e9"),  # raw UTF-8: encoded once, decoded as UTF-8
        (b"/\xff", "echo", "/%FF", "/\ufffd"),
        (b"/a#b", "echo", "/a%23b", "/a#b"),
    ],
)
async def test_request_url_path_is_the_path_routing_sees_h3(serve, pki, path, route, url_path, request_path):
    with serve(_url_app(), tls=pki.server_tls(), http3=True) as srv:
        async with peer(h3_port(srv), str(pki.ca)) as p:
            r = await p.wait(_send_raw(p, {b":path": path}))
    assert r["headers"][":status"] == "200", r
    got = json.loads(r["data"])
    assert (got["route"], got["url_path"], got["path"]) == (route, url_path, request_path)
    assert unquote(got["url_path"]) == got["path"]
    if route == "echo":
        assert got["url"] == "https://localhost" + url_path  # host from :authority, never from the path


async def test_request_query_agrees_with_request_url_h3(serve, pki):
    with serve(_url_app(), tls=pki.server_tls(), http3=True) as srv:
        async with peer(h3_port(srv), str(pki.ca)) as p:
            r = await p.wait(_send_raw(p, {b":path": b"/s?k=\xc3\xa9&x=\xff&h=a#b"}))
    assert r["headers"][":status"] == "200", r
    got = json.loads(r["data"])
    assert got["query"] == {"k": "\u00e9", "x": "\ufffd", "h": "a#b"}
    assert got["query_string"] == got["url_query"] == "k=%C3%A9&x=%FF&h=a%23b"


@pytest.mark.parametrize(
    ("authority", "status"),
    [
        (b"localhost", "200"),
        (b"LocalHost:443", "200"),  # same endpoint, other spelling
        (b"%65vil.example", "400"),  # would read as evil.example
        (b"0x7f.1", "400"),  # would read as 127.0.0.1
        (b"1", "400"),  # would read as 0.0.0.1
        (b"a:b", "400"),
        (b"1.2.3.4.5", "400"),
    ],
)
async def test_request_url_answers_400_for_a_host_it_cannot_take_as_sent_h3(serve, pki, authority, status):
    with serve(_url_app(), tls=pki.server_tls(), http3=True) as srv:
        async with peer(h3_port(srv), str(pki.ca)) as p:
            r = await p.wait(_send_raw(p, {b":authority": authority, b":path": b"/x"}))
    assert r["headers"][":status"] == status, r


@pytest.mark.parametrize(
    ("scheme", "path", "method"),
    [(b"ftp", b"x://evil.example/admin/a/b", b"GET"), (b"ftp", b"evil/x", b"GET"), (b"ftp", b"*", b"GET")],
)
async def test_request_target_that_is_no_origin_form_is_400_h3(serve, pki, scheme, path, method):
    """nghttp3 lets these through with a non-http(s) :scheme; the server refuses them before routing."""
    with serve(_url_app(), tls=pki.server_tls(), http3=True) as srv:
        async with peer(h3_port(srv), str(pki.ca)) as p:
            bad = await p.wait(_send_raw(p, {b":scheme": scheme, b":path": path, b":method": method}))
            ok = await p.wait(_send_raw(p, {b":scheme": scheme, b":path": b"/admin/a/b"}))
    assert bad["headers"][":status"] == "400", bad
    assert ok["headers"][":status"] == "200", ok


async def test_request_url_for_options_asterisk_h3(serve, pki):
    with serve(_url_app(), tls=pki.server_tls(), http3=True) as srv:
        async with peer(h3_port(srv), str(pki.ca)) as p:
            r = await p.wait(_send_raw(p, {b":method": b"OPTIONS", b":path": b"*"}))
    assert (r["headers"][":status"], r["data"]) == ("404", b"no route https://localhost"), r
