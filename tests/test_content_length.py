"""A declared Content-Length is enforced on streamed responses (HTTP/1.1, HTTP/2, HTTP/3)."""

from __future__ import annotations

import asyncio
import socket
import threading
from dataclasses import dataclass, field

import pytest
from wirehawk import WirehawkError
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion
from wirehawk.web import Application, AsyncRequest, AsyncStreamResponse, Response, StreamResponse


@dataclass
class Errors:
    """Errors the handlers saw, keyed by route; set on the server thread."""

    seen: dict[str, BaseException] = field(default_factory=dict)
    cond: threading.Condition = field(default_factory=threading.Condition)

    def record(self, key: str, exc: BaseException) -> None:
        with self.cond:
            self.seen[key] = exc
            self.cond.notify_all()

    def wait(self, key: str, timeout: float = 10) -> BaseException:
        """The client can see EOF before the handler's write_eof() raised: wait for it."""
        with self.cond:
            assert self.cond.wait_for(lambda: key in self.seen, timeout), f"handler for {key!r} saw no error"
            return self.seen[key]


def make_app(state: Errors) -> Application:
    app = Application()

    @app.get("/short")
    async def short(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse(headers={"Content-Length": "10"})
        await resp.prepare(request)
        await resp.write(b"12345")
        try:
            await resp.write_eof()
        except WirehawkError as exc:
            state.record("short", exc)
        return resp

    @app.get("/long")
    async def long(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse(headers={"Content-Length": "4"})
        await resp.prepare(request)
        await resp.write(b"abcd")
        try:
            await resp.write(b"EXTRA")
        except WirehawkError as exc:
            state.record("long", exc)
        await resp.write_eof()
        return resp

    @app.get("/exact")
    async def exact(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse(headers={"Content-Length": "6"})
        await resp.prepare(request)
        await resp.write(b"abc")
        await resp.write(b"def")
        await resp.write_eof()
        return resp

    @app.get("/next")
    async def nxt(request: AsyncRequest) -> Response:
        return Response(text="next")

    return app


def _recv_all(sock: socket.socket) -> bytes:
    sock.settimeout(5)
    out = b""
    while True:
        data = sock.recv(65536)
        if not data:
            return out
        out += data


def test_http1_short_body_closes_connection(serve):
    state = Errors()
    with serve(make_app(state)) as srv:
        port = srv.server.addresses[0].port
        with socket.create_connection(("127.0.0.1", port)) as s:
            # Pipelined: the second request must never be answered on this
            # connection (its bytes would complete the short body).
            s.sendall(b"GET /short HTTP/1.1\r\nHost: x\r\n\r\nGET /next HTTP/1.1\r\nHost: x\r\n\r\n")
            data = _recv_all(s)
        head, _, body = data.partition(b"\r\n\r\n")
        assert b"Content-Length: 10" in head
        assert body == b"12345"
        assert "declared Content-Length" in str(state.wait("short"))


def test_http1_overrun_is_refused(serve):
    state = Errors()
    with serve(make_app(state)) as srv:
        port = srv.server.addresses[0].port
        with socket.create_connection(("127.0.0.1", port)) as s:
            s.sendall(b"GET /long HTTP/1.1\r\nHost: x\r\n\r\nGET /next HTTP/1.1\r\nHost: x\r\n\r\n")
            s.settimeout(5)
            data = b""
            while data.count(b"HTTP/1.1 200") < 2 and b"next" not in data:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
        # The extra bytes never reach the wire: the next response follows the
        # declared four bytes exactly.
        assert b"EXTRA" not in data
        _, _, rest = data.partition(b"\r\n\r\n")
        assert rest.startswith(b"abcd")
        assert "declared Content-Length" in str(state.wait("long"))


@pytest.mark.parametrize("version", [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2, HTTPVersion.HTTP_3])
async def test_short_body_is_an_error_for_the_client(serve, pki, version):
    state = Errors()
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=True, http_version=version)
    with serve(make_app(state), tls=pki.server_tls(), http3=True) as srv:
        base = srv.url(host="localhost")
        async with AsyncClient(config=cfg) as c:
            with pytest.raises(WirehawkError):
                await asyncio.wait_for(c.get(base + "/short"), 10)
            r = await c.get(base + "/long")
            assert r.content == b"abcd"
            r = await c.get(base + "/exact")
            assert r.content == b"abcdef"
            assert (await c.get(base + "/next")).text == "next"
        assert "declared Content-Length" in str(state.wait("short"))
        assert "declared Content-Length" in str(state.wait("long"))
