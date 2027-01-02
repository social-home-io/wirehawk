"""Regressions for the security review findings (raw sockets + client)."""

from __future__ import annotations

import asyncio
import gzip
import os
import socket
import time
from pathlib import Path

import pytest
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, Limits, ProxyConfig, SyncClient
from wirehawk.client.cookies import CookieJar
from wirehawk.exceptions import WirehawkError
from wirehawk.http import URL
from wirehawk.http.url import encode_query
from wirehawk.web import Application, AsyncRequest, HTTPFound, Response, WebSocketConfig


def raw(port: int, *chunks: bytes, timeout: float = 2.0) -> bytes:
    """Send ``chunks`` and read until the server closes (or ``timeout``)."""
    out = b""
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        for c in chunks:
            try:
                s.sendall(c)
            except OSError:
                break
            time.sleep(0.05)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data = s.recv(65536)
            except (TimeoutError, ConnectionResetError):
                break
            if not data:
                break
            out += data
    return out


def make_app() -> Application:
    app = Application()

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        return Response(text="ok")

    @app.post("/headers")
    async def headers(request: AsyncRequest) -> Response:
        await request.read()
        return Response(text=repr(sorted(k.lower() for k in request.headers)))

    @app.get("/where")
    async def where(request: AsyncRequest) -> Response:
        return Response(text=f"{request.host}|{request.path}|{request.secure}|{request.headers.get('host')}")

    @app.websocket("/ws")
    async def ws(request: AsyncRequest) -> None:
        sock = await request.websocket()
        await sock.close()

    return app


def port_of(srv) -> int:
    return srv.server.addresses[0].port


# ----------------------------------------------------------------- server
def test_pipelined_request_after_refused_upgrade_does_not_crash(serve):
    with serve(make_app()) as srv:
        p = port_of(srv)
        r = raw(
            p,
            b"GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: foo\r\n\r\n"
            b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
        )
        assert r.startswith(b"HTTP/1.1 200")
        assert r.count(b"HTTP/1.1") == 1  # connection closed after the refused upgrade
        assert raw(p, b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").startswith(b"HTTP/1.1 200")


@pytest.mark.parametrize(
    "framing", [b"Content-Length: 1000\r\n\r\n" + b"A" * 100, b"Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n"]
)
def test_websocket_upgrade_with_body_rejected(serve, framing):
    hs = (
        b"GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
    )
    with serve(make_app()) as srv:
        p = port_of(srv)
        assert raw(p, hs + framing, b"B" * 100).startswith(b"HTTP/1.1 400")
        assert raw(p, b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").startswith(b"HTTP/1.1 200")


def test_chunked_trailers_are_not_request_headers(serve):
    with serve(make_app()) as srv:
        r = raw(
            port_of(srv),
            b"POST /headers HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n"
            b"Connection: close\r\n\r\n5\r\nhello\r\n0\r\nX-Admin: yes\r\n"
            b"Authorization: Basic Zm9v\r\n\r\n",
        )
        assert r.startswith(b"HTTP/1.1 200")
        assert b"x-admin" not in r and b"authorization" not in r


@pytest.mark.parametrize(
    ("request_bytes", "status"),
    [
        (b"GET /\r\n\r\n", b"505"),  # HTTP/0.9
        (b"GET / HTTP/2.0\r\nHost: x\r\n\r\n", b"505"),
        (b"POST /headers HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n", b"501"),
        (b"POST /headers HTTP/1.0\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", b"400"),
        (b"GET / HTTP/1.1\r\nHost: a/b?c#d@e\r\n\r\n", b"400"),
    ],
)
def test_lenient_http1_inputs_rejected(serve, request_bytes, status):
    with serve(make_app()) as srv:
        assert raw(port_of(srv), request_bytes).startswith(b"HTTP/1.1 " + status)


@pytest.mark.parametrize("scheme", [b"http", b"HTTP", b"Https"])
def test_absolute_form_target(serve, scheme):
    with serve(make_app()) as srv:
        r = raw(
            port_of(srv),
            b"GET " + scheme + b"://example.test:8080/where HTTP/1.1\r\nHost: other\r\nConnection: close\r\n\r\n",
        )
        assert r.startswith(b"HTTP/1.1 200")
        # The Host header is rewritten too, so nothing can route on the stale value.
        assert r.endswith(b"example.test:8080|/where|False|example.test:8080")


def test_tiny_chunks_are_coalesced(serve):
    app = Application()

    @app.post("/count")
    async def count(request: AsyncRequest) -> Response:
        n = 0
        async for _chunk in request.iter_chunks():
            n += 1
        return Response(text=str(n))

    body = b"".join(b"1\r\nx\r\n" for _ in range(20000)) + b"0\r\n\r\n"
    with serve(app) as srv:
        r = raw(
            port_of(srv),
            b"POST /count HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n" + body,
            timeout=10,
        )
        assert r.startswith(b"HTTP/1.1 200")
        assert int(r.rsplit(b"\r\n\r\n", 1)[1]) < 200  # not one delivery per 1-byte chunk


# ----------------------------------------------------------------- client
def test_auth_not_sent_to_cross_origin_redirect(serve):
    target = Application()

    @target.get("/")
    async def show(request: AsyncRequest) -> Response:
        return Response(text=request.headers.get("authorization", "<none>"))

    with serve(target) as b:
        origin = Application()

        @origin.get("/")
        async def go(request: AsyncRequest) -> Response:
            raise HTTPFound(b.url() + "/")

        with serve(origin) as a, SyncClient(config=ClientConfig(trust_env=False)) as c:
            assert c.get(a.url() + "/", auth=("alice", "s3cret")).text == "<none>"
            # same origin keeps working
            assert c.get(b.url() + "/", auth=("alice", "s3cret")).text.startswith("Basic ")


def test_decompression_limits(serve):
    app = Application()
    zeros = gzip.compress(b"\0" * (4 * 1024 * 1024))

    @app.get("/bomb")
    async def bomb(request: AsyncRequest) -> Response:
        return Response(body=zeros, headers={"content-encoding": "gzip"})

    @app.get("/stacked")
    async def stacked(request: AsyncRequest) -> Response:
        return Response(
            body=gzip.compress(gzip.compress(gzip.compress(b"x"))), headers={"content-encoding": "gzip, gzip, gzip"}
        )

    cfg = ClientConfig(trust_env=False, limits=Limits(max_decompressed_body=1024 * 1024))
    with serve(app) as srv, SyncClient(config=cfg) as c:
        with pytest.raises(WirehawkError):
            c.get(srv.url() + "/bomb")
        with pytest.raises(WirehawkError), c.stream("GET", srv.url() + "/bomb") as r:
            for _ in r.iter_bytes():
                pass
        with pytest.raises(WirehawkError):
            c.get(srv.url() + "/stacked")


def test_bytes_codec_charset_falls_back(serve):
    app = Application()

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        return Response(body=b"hi", headers={"content-type": "text/plain; charset=bz2"})

    with serve(app) as srv, SyncClient(config=ClientConfig(trust_env=False)) as c:
        assert c.get(srv.url() + "/").text == "hi"


def test_request_line_injection_rejected():
    assert "\r" not in encode_query("a=1 HTTP/1.1\r\nX-Injected: yes")
    with pytest.raises(WirehawkError):
        URL.parse("http://exa\u2003mple.test/")


def test_cookie_jar_scoping():
    jar = CookieJar()
    jar.extract(
        URL.parse("https://evil.co.uk/"),
        ["super=1; Domain=co.uk", "ok=1; Domain=evil.co.uk", 'oct="a\\073 injected=1"', "__Secure-y=1"],
    )
    jar.extract(URL.parse("http://evil.co.uk/"), ["__Secure-z=1; Secure"])
    jar.extract(URL.parse("https://bank.example/"), ["sid=good; Secure; Path=/"])
    jar.extract(URL.parse("http://bank.example/"), ["sid=evil; Path=/"])
    # The octal escape is kept verbatim (RFC 6265, no legacy decoding): it cannot become a ';'.
    assert jar.header_for(URL.parse("https://evil.co.uk/")) == 'ok=1; oct="a\\073 injected=1"'
    assert jar.header_for(URL.parse("https://victim.co.uk/")) is None
    assert jar.header_for(URL.parse("https://bank.example/")) == "sid=good"


# ----------------------------------------------------------------- static
def test_static_index_symlink_outside_root(tmp_path: Path):
    from wirehawk.web.exceptions import HTTPNotFound
    from wirehawk.web.static import StaticFiles

    root, secret = tmp_path / "www", tmp_path / "secret.txt"
    (root / "idx").mkdir(parents=True)
    secret.write_text("secret")
    (root / "a.txt").write_text("a")
    os.symlink(secret, root / "idx" / "index.html")
    s = StaticFiles(root)
    for tail in ("idx/", "idx", "a.txt/"):
        with pytest.raises(HTTPNotFound):
            s.resolve(tail)
    assert s.resolve("a.txt").name == "a.txt"


# ----------------------------------------------------------------- client
def test_forced_http3_through_proxy_is_refused():
    cfg = ClientConfig(
        trust_env=False, http3=True, http_version=HTTPVersion.HTTP_3, proxy=ProxyConfig("http://127.0.0.1:9")
    )
    with SyncClient(config=cfg) as c, pytest.raises(WirehawkError, match="proxy"):
        c.get("https://localhost:9/")


# -------------------------------------------------------------- websocket
async def test_keepalive_survives_receive_backpressure(serve):
    """Unread pongs behind a full inbox must not count as a dead peer."""
    app = Application()

    @app.websocket("/ws")
    async def slow(request: AsyncRequest) -> None:
        ws = await request.websocket()
        await asyncio.sleep(1.5)  # about twice ping_interval + ping_timeout while the inbox is full
        n = 0
        async for msg in ws:
            n += 1
            if msg.data == b"end":
                await ws.send_text(str(n))
                break

    # A short interval makes several pings fall into the stall; the 0.75 s timeout leaves
    # a slow CI runner room to answer each ping once the peer is reachable.
    ws_cfg = WebSocketConfig(ping_interval=0.1, ping_timeout=0.75, max_queue=4, max_queue_bytes=64 * 1024)
    with serve(app, websocket=ws_cfg) as srv:
        async with AsyncClient(config=ClientConfig(trust_env=False)) as c:
            async with await c.websocket(srv.url().replace("http", "ws") + "/ws") as ws:
                for _ in range(64):
                    await ws.send_bytes(b"x" * 8192)
                await ws.send_bytes(b"end")
                assert await asyncio.wait_for(ws.receive_text(), 10) == "65"


@pytest.mark.parametrize(
    ("spelling", "path"),
    [
        ("127.1:{port}", "/x"),  # legacy IPv4 form: a browser connects to 127.0.0.1
        ("0x7f.0.0.1:{port}", "/x"),
        ("127.0.0.1:{port}\\@evil.example", "/@evil.example/x"),  # backslash ends the authority
    ],
)
def test_client_connects_to_the_host_it_parsed(serve, spelling, path):
    """No host confusion: the host the client connects to and sends is the one URL.parse (and a browser) reads."""
    app = Application()

    @app.get("/{rest:.*}")
    async def echo(request: AsyncRequest) -> Response:
        return Response(body=f"{request.host} {request.path}".encode())

    with serve(app) as srv, SyncClient(config=ClientConfig(trust_env=False)) as c:
        port = srv.server.addresses[0].port
        url = "http://" + spelling.format(port=port) + "/x"
        assert URL.parse(url).host == "127.0.0.1"
        r = c.get(url)
        assert r.text == f"127.0.0.1:{port} {path}"
        assert str(r.request.url) == f"http://127.0.0.1:{port}{path}"


def _stacked_app(body: bytes) -> Application:
    app = Application()

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        return Response(body=body, headers={"content-encoding": "gzip, gzip"})

    return app


READS = pytest.mark.parametrize("read", ["sync", "sync stream", "async", "async stream"])


def _read(read: str, url: str, limit: int) -> bytes:
    """The body, with a client whose ``max_decompressed_body`` is ``limit``."""
    cfg = ClientConfig(trust_env=False, limits=Limits(max_decompressed_body=limit))

    async def with_async_client() -> bytes:
        async with AsyncClient(config=cfg) as c:
            if read == "async":
                return (await c.get(url)).content
            async with c.stream("GET", url) as r:
                return b"".join([chunk async for chunk in r.iter_bytes()])

    if read.startswith("async"):
        return asyncio.run(with_async_client())
    with SyncClient(config=cfg) as c:
        if read == "sync":
            return c.get(url).content
        with c.stream("GET", url) as r:
            return b"".join(r.iter_bytes())


@READS
def test_stacked_codings_count_what_is_between_them(serve, read: str):
    """A gzip stream of empty blocks decodes to nothing: only the one around it shows how long that takes."""
    blocks = b"\0\0\0\xff\xff" * (4 * 2**20 // 5)
    inner = b"\x1f\x8b\x08\0\0\0\0\0\0\xff" + blocks + b"\1\0\0\xff\xff" + bytes(8)
    assert gzip.decompress(inner) == b""
    # Not compressed, so that it arrives in many pieces: each one alone is far below the limit.
    with serve(_stacked_app(gzip.compress(inner, 0))) as srv:
        with pytest.raises(WirehawkError, match="exceeds limit"):
            _read(read, srv.url() + "/", 2**20)
        assert _read(read, srv.url() + "/", 8 * 2**20) == b""


@READS
@pytest.mark.parametrize("size", [1, 100, 2**20])
def test_stacked_codings_of_a_body_at_the_limit(serve, size: int, read: str):
    """It doesn't compress, so that it is larger between the two."""
    body = os.urandom(size)
    with serve(_stacked_app(gzip.compress(gzip.compress(body)))) as srv:
        assert _read(read, srv.url() + "/", size) == body
        if size > 1:  # 0 is no limit
            with pytest.raises(WirehawkError, match="exceeds limit"):
                _read(read, srv.url() + "/", size - 1)
