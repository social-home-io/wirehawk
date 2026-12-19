"""HTTP/3 server hardening, driven by a raw aioquic peer (sends what our client never would)."""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import pytest

aioquic = pytest.importorskip("aioquic")

from aioquic.asyncio import connect  # noqa: E402
from aioquic.asyncio.protocol import QuicConnectionProtocol  # noqa: E402
from aioquic.h3.connection import H3_ALPN, FrameType, H3Connection, encode_frame  # noqa: E402
from aioquic.h3.events import DataReceived, HeadersReceived  # noqa: E402
from aioquic.h3.exceptions import InvalidConnectionStateError  # noqa: E402
from aioquic.quic.configuration import QuicConfiguration  # noqa: E402
from aioquic.quic.events import ConnectionTerminated, StreamReset  # noqa: E402
from wirehawk.web import Application, HTTP2Config, Request, Response, ServerTimeouts  # noqa: E402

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
    async def cookies(request: Request) -> Response:
        return Response(text=repr(request.headers.get_all("cookie")))

    @app.get("/where")
    async def where(request: Request) -> Response:
        return Response(text=request.host)

    @app.post("/chunks")
    async def chunks(request: Request) -> Response:
        n = size = 0
        async for chunk in request.iter_chunks():
            n += 1
            size += len(chunk)
        return Response(text=f"{n} {size}")

    @app.get("/sleep")
    async def sleep(request: Request) -> Response:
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
