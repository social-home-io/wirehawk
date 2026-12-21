"""Non-UTF-8 bytes from a peer (or a caller) never strand a future or leak a raw UnicodeDecodeError.

Every source quotes the bytes escaped in the error message; the conversion to
a Python exception is total anyway.
"""

from __future__ import annotations

import asyncio
import socket
import threading
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from typing import Any

import pytest
from wirehawk import DecodingError, InvalidRequestError, ProxyError, WirehawkError
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, ProxyConfig, SyncClient
from wirehawk.web import Application, AsyncRequest, AsyncStreamResponse, StreamResponse

CFG = ClientConfig(trust_env=False)


@contextmanager
def raw_server(reply: bytes) -> Iterator[int]:
    """Answer every connection's first request head with ``reply`` (then keep it open)."""
    lsock = socket.socket()
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(8)
    conns: list[socket.socket] = []
    stop = threading.Event()

    lsock.settimeout(0.1)  # closing a socket does not wake a blocked accept()

    def run() -> None:
        while not stop.is_set():
            try:
                conn, _ = lsock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            conns.append(conn)
            conn.settimeout(5)
            buf = b""
            while b"\r\n\r\n" not in buf:
                try:
                    data = conn.recv(65536)
                except OSError:
                    break
                if not data:
                    break
                buf += data
            with suppress(OSError):
                conn.sendall(reply)

    t = threading.Thread(target=run, daemon=True)
    t.start()
    try:
        yield lsock.getsockname()[1]
    finally:
        stop.set()
        lsock.close()
        for c in conns:
            c.close()
        t.join(5)


BAD_ENCODING = b"HTTP/1.1 200 OK\r\nContent-Encoding: x\xffy\r\nContent-Length: 2\r\n\r\nhi"


def _ws_reply(protocol: bytes) -> bytes:
    # The accept key cannot match (we do not read the client's key): the
    # subprotocol check must fail first, or the handshake fails as invalid.
    return (
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        b"Sec-WebSocket-Accept: x\r\nSec-WebSocket-Protocol: " + protocol + b"\r\n\r\n"
    )


async def test_content_encoding_async():
    with raw_server(BAD_ENCODING) as port:
        async with AsyncClient(config=CFG) as c:
            with pytest.raises(DecodingError, match=r"x\\xffy"):
                await asyncio.wait_for(c.get(f"http://127.0.0.1:{port}/"), 10)


def test_content_encoding_sync():
    with raw_server(BAD_ENCODING) as port, SyncClient(config=CFG) as c, pytest.raises(DecodingError, match=r"x\\xffy"):
        c.get(f"http://127.0.0.1:{port}/")


async def test_proxy_connect_status_line():
    reply = b"HTTP/1.1 407 \xff\xfe denied" + b"x" * 500 + b"\r\n\r\n"
    with raw_server(reply) as port:
        cfg = ClientConfig(trust_env=False, proxy=ProxyConfig(f"http://127.0.0.1:{port}"))
        async with AsyncClient(config=cfg) as c:
            with pytest.raises(ProxyError, match=r"\\xff\\xfe denied") as info:
                # https: tunnelled through CONNECT
                await asyncio.wait_for(c.get("https://example.invalid/"), 10)
            assert len(str(info.value)) < 400  # quoted bytes are capped
        with SyncClient(config=cfg) as sc, pytest.raises(ProxyError):
            sc.get("https://example.invalid/")


async def test_websocket_subprotocol_async():
    with raw_server(_ws_reply(b"ch\xffat")) as port:
        async with AsyncClient(config=CFG) as c:
            with pytest.raises(WirehawkError):
                await asyncio.wait_for(c.websocket(f"ws://127.0.0.1:{port}/", subprotocols=["chat"]), 10)


def test_websocket_subprotocol_sync():
    with raw_server(_ws_reply(b"ch\xffat")) as port, SyncClient(config=CFG) as c:
        with pytest.raises(WirehawkError):
            c.websocket(f"ws://127.0.0.1:{port}/", subprotocols=["chat"])


@pytest.mark.parametrize("version", [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2, HTTPVersion.HTTP_3])
async def test_latin1_header_name(serve, pki, version):
    app = Application()

    @app.get("/")
    async def index(request: AsyncRequest) -> StreamResponse:
        raise AssertionError("never sent")

    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=True, http_version=version)
    with serve(app, tls=pki.server_tls(), http3=True) as srv:
        async with AsyncClient(config=cfg) as c:
            with pytest.raises((InvalidRequestError, ValueError)):
                await asyncio.wait_for(c.get(srv.url(host="localhost") + "/", headers={"X-\xdc": "v"}), 10)
        with SyncClient(config=cfg) as sc, pytest.raises((InvalidRequestError, ValueError)):
            sc.get(srv.url(host="localhost") + "/", headers={"X-\xdc": "v"})


# ------------------------------------------------- truncated content codings
def _compressed(coding: str) -> bytes:
    from wirehawk import _core

    return _core.encode(coding, b"hello world " * 2000)


@pytest.mark.parametrize("coding", ["gzip", "deflate", "br", "zstd"])
@pytest.mark.parametrize("stream", [False, True])
def test_truncated_compressed_body_is_an_error(coding, stream):
    body = _compressed(coding)
    cut = body[: len(body) // 2]
    reply = b"HTTP/1.1 200 OK\r\nContent-Encoding: %s\r\nContent-Length: %d\r\n\r\n%s" % (
        coding.encode(),
        len(cut),
        cut,
    )
    with raw_server(reply) as port, SyncClient(config=CFG) as c:
        with pytest.raises(DecodingError, match="truncated"):
            if stream:
                with c.stream("GET", f"http://127.0.0.1:{port}/") as r:
                    r.read()
            else:
                c.get(f"http://127.0.0.1:{port}/")


@pytest.mark.parametrize("coding", ["gzip", "br", "zstd"])
def test_complete_and_empty_compressed_bodies_decode(coding):
    body = _compressed(coding)
    full = b"HTTP/1.1 200 OK\r\nContent-Encoding: %s\r\nContent-Length: %d\r\n\r\n%s" % (
        coding.encode(),
        len(body),
        body,
    )
    with raw_server(full) as port, SyncClient(config=CFG) as c:
        assert c.get(f"http://127.0.0.1:{port}/").content == b"hello world " * 2000
    empty = b"HTTP/1.1 200 OK\r\nContent-Encoding: %s\r\nContent-Length: 0\r\n\r\n" % coding.encode()
    with raw_server(empty) as port, SyncClient(config=CFG) as c:
        assert c.get(f"http://127.0.0.1:{port}/").content == b""


# ------------------------------------------------------------------ HTTP/3
aioquic = pytest.importorskip("aioquic")

from aioquic.asyncio import connect, serve  # noqa: E402
from aioquic.asyncio.protocol import QuicConnectionProtocol  # noqa: E402
from aioquic.h3.connection import H3_ALPN, H3Connection  # noqa: E402
from aioquic.quic.configuration import QuicConfiguration  # noqa: E402


class BadReason(str):
    """A close reason aioquic sends as raw (invalid UTF-8) bytes."""

    def encode(self, *args: Any, **kwargs: Any) -> bytes:  # type: ignore[override]
        return b"bye \xff\xfe"


class Closer(QuicConnectionProtocol):
    """Closes the connection with a non-UTF-8 reason as soon as a request arrives."""

    def quic_event_received(self, event: Any) -> None:
        from aioquic.quic.events import StreamDataReceived

        if isinstance(event, StreamDataReceived) and event.stream_id % 4 == 0:
            self._quic.close(error_code=0x101, reason_phrase=BadReason("x"))
            self.transmit()


async def test_quic_close_reason_client(pki):
    cfg = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    cfg.load_cert_chain(str(pki.server_cert), str(pki.server_key))
    server = await serve("127.0.0.1", 0, configuration=cfg, create_protocol=Closer)
    port = server._transport.get_extra_info("sockname")[1]
    try:
        ccfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=True, http_version=HTTPVersion.HTTP_3)
        async with AsyncClient(config=ccfg) as c:
            with pytest.raises(WirehawkError, match=r"bye \\xff\\xfe"):
                await asyncio.wait_for(c.get(f"https://localhost:{port}/"), 10)
    finally:
        server.close()


async def test_quic_close_reason_server(serve, pki):
    state: dict[str, Any] = {"flag": False, "error": None}
    app = Application()

    @app.get("/stream")
    async def stream(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        state["flag"] = True
        try:
            for _ in range(10_000):
                await resp.write(b"x" * 65536)  # far beyond the flow-control window
        except Exception as exc:
            state["error"] = exc
            raise
        return resp

    async def attempt(port: int) -> BaseException:
        state.update(flag=False, error=None)
        cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name="localhost")
        cfg.load_verify_locations(str(pki.ca))
        async with connect("127.0.0.1", port, configuration=cfg, wait_connected=True) as p:
            h3 = H3Connection(p._quic)
            sid = p._quic.get_next_available_stream_id()
            hs = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"), (b":path", b"/stream")]
            h3.send_headers(sid, hs, end_stream=True)
            p.transmit()
            for _ in range(200):
                if state["flag"]:
                    break
                await asyncio.sleep(0.01)
            p._quic.close(error_code=0x101, reason_phrase=BadReason("x"))
            p.transmit()
        for _ in range(500):  # the handler's write() must resume with an error
            if state["error"] is not None:
                break
            await asyncio.sleep(0.01)
        assert isinstance(state["error"], WirehawkError), state["error"]
        return state["error"]

    with serve(app, tls=pki.server_tls(), http3=True) as srv:
        port = srv.server.addresses[0].port
        # Whether the close lands on a parked write or between two writes,
        # the handler's error carries the (escaped) peer reason.
        for _ in range(3):
            assert r"bye \xff\xfe" in str(await attempt(port))


def test_reason_phrase_is_bounded_and_clean():
    reply = b"HTTP/1.1 403 A\tB\x80\xff" + b"x" * 400 + b"\r\nContent-Length: 0\r\n\r\n"
    with raw_server(reply) as port, SyncClient(CFG) as client:
        assert client.get(f"http://127.0.0.1:{port}/").reason_phrase == "ABÿ" + "x" * 253


def test_refusal_timeout_preserves_status():
    from wirehawk import WebSocketHandshakeError

    with raw_server(b"HTTP/1.1 403 No\r\nContent-Length: 10\r\n\r\nabc") as port, SyncClient(CFG) as client:
        with pytest.raises(WebSocketHandshakeError) as exc:
            client.websocket(f"http://127.0.0.1:{port}/", timeout=0.3)
        assert exc.value.status_code == 403
        assert exc.value.body == b"abc"
