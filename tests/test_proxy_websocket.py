"""ProxyResponse passes WebSockets on."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
import socket
import ssl
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from test_cov_web_websocket import _h2_connect, _h2_open
from test_http3_hardening import h3_port, h3_server, open_websocket, peer, ws_frame, ws_texts
from test_proxy_response import FORMS, TRAIL, mark, proxied, raw_request, raw_upstream, read_head, with_trail
from wirehawk import WebSocketHandshakeError, _core
from wirehawk.client import AsyncClient, ClientConfig, ProxyConfig, SyncClient, Timeout
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncStreamResponse,
    ProxyResponse,
    Response,
    ServerLimits,
    ServerTimeouts,
    StreamResponse,
    SyncRequest,
    WebSocketConfig,
)
from wirehawk.websocket import WSMsgType

UPGRADE = (
    b"Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
    b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
)
QUIET = WebSocketConfig(ping_interval=None, close_timeout=1)


@pytest.fixture(params=FORMS)
def form(request: pytest.FixtureRequest) -> str:
    return str(request.param)


@pytest.fixture
def browser() -> Iterator[SyncClient]:
    with SyncClient(trust_env=False, websocket=QUIET) as c:
        yield c


class Upstream:
    def __init__(self) -> None:
        self.handshakes: list[AsyncRequest] = []
        self.closed: list[tuple[int | None, str | None]] = []
        self.ended = threading.Event()
        self.sent = 0

    def app(self) -> Application:
        app = Application()

        @app.websocket("/{path:.*}")
        async def ws(request: AsyncRequest) -> None:
            self.handshakes.append(request)
            path = request.match_info["path"]
            ws = await request.websocket(
                subprotocols=["b", "a"],
                headers={"Set-Cookie": "up=1", "X-Up": "yes"},
                config=WebSocketConfig(max_message_size=64 << 20, close_timeout=1),
            )
            try:
                if path == "h2ws":
                    await ws.send_text("hi")
                    await ws.close()
                elif path == "bye":
                    await ws.send_text("last")
                    await ws.close(4001, "bye")
                elif path == "drop":
                    await ws.send_text("last")
                    ws.abort()
                elif path == "flood":
                    data = hashlib.shake_128(b"flood").digest(64 * 1024)  # can't be compressed
                    while True:
                        await ws.send_bytes(data)
                        self.sent += 64 * 1024
                else:
                    async for msg in ws:
                        if msg.type is WSMsgType.TEXT:
                            await ws.send_text(str(msg.data))
                        else:
                            await ws.send_bytes(msg.data)  # type: ignore[arg-type]
            finally:
                self.closed.append((ws.close_code, ws.close_reason))
                self.ended.set()

        return app


@pytest.fixture
def upstream() -> Iterator[Upstream]:
    upstream = Upstream()
    yield upstream
    # The application holds this object and the requests hold the server: neither would ever be freed.
    upstream.handshakes.clear()


@pytest.fixture
def up(serve: Any, upstream: Upstream) -> Iterator[str]:
    with serve(upstream.app()) as srv:
        yield srv.url()


def test_messages_pass_in_both_directions(serve, form, up, browser):
    with proxied(serve, form, up) as srv, browser.websocket(srv.url() + "/echo") as ws:
        for i in range(200):
            ws.send_text(f"t{i} ä")
            ws.send_bytes(bytes([i]) * i)
        for i in range(200):
            assert ws.receive_text(5) == f"t{i} ä"
            assert ws.receive_bytes(5) == bytes([i]) * i


BURST = 300


def read_texts(conn: socket.socket, data: bytes, count: int) -> list[str]:
    conn.settimeout(3)
    with contextlib.suppress(TimeoutError):
        while len(ws_texts(data)) < count and (part := conn.recv(65536)):
            data += part
    return ws_texts(data)


def test_many_messages_in_one_read(serve, form, up):
    """None of them waits until the client says something else."""

    def make(client: Any, request: Any) -> ProxyResponse:
        return ProxyResponse(client, up, websocket=QUIET)

    with proxied(serve, form, up, make) as srv:
        address = srv.server.addresses[0]
        with socket.create_connection((address.host, address.port), timeout=5) as s:
            s.sendall(b"GET /echo HTTP/1.1\r\nHost: x\r\n" + UPGRADE + b"\r\n")
            data = b""
            while b"\r\n\r\n" not in data:
                data += s.recv(1000)
            time.sleep(0.1)  # the relay waits for a message
            s.sendall(b"".join(ws_frame(b"%d" % i) for i in range(BURST)))
            assert read_texts(s, data.partition(b"\r\n\r\n")[2], BURST) == [str(i) for i in range(BURST)]


def test_many_messages_of_the_upstream_in_one_read(serve, form, browser):
    over = threading.Event()

    def reply(conn: socket.socket) -> None:
        conn.sendall(accepting(read_head(conn)))
        time.sleep(0.1)
        conn.sendall(b"".join(b"\x81" + bytes([len(b"%d" % i)]) + b"%d" % i for i in range(BURST)))
        over.wait(5)

    def make(client: Any, request: Any) -> ProxyResponse:
        return ProxyResponse(client, url, websocket=QUIET)

    with (
        raw_upstream(reply) as url,
        proxied(serve, form, url, make) as srv,
        browser.websocket(srv.url() + "/") as ws,
    ):
        assert [ws.receive_text(3) for _ in range(BURST)] == [str(i) for i in range(BURST)]
        over.set()


@pytest.mark.parametrize("compression", [True, False])
def test_much_data(serve, form, up, compression):
    config = WebSocketConfig(compression=compression)
    data = hashlib.shake_128(b"x").digest(300_000)
    client = ClientConfig(trust_env=False, websocket=config)
    with (
        proxied(serve, form, up, client=client) as srv,
        SyncClient(config=client) as c,
        c.websocket(srv.url() + "/echo") as ws,
    ):
        sender = threading.Thread(target=lambda: [ws.send_bytes(data) for _ in range(60)])
        sender.start()
        for _ in range(60):
            assert ws.receive_bytes(10) == data
        sender.join()


def test_the_handshake(serve, form, up, upstream):
    """What goes to the upstream, and what comes back."""

    def make(client: Any, request: Any) -> ProxyResponse:
        resp = ProxyResponse(
            client, up + "/base", path=request.path, set_headers={"X-User": "ada"}, remove_headers=["X-Secret"]
        )
        resp.headers["X-Own"] = "1"
        return resp

    client = ClientConfig(trust_env=False, headers={"X-Default": "no"})
    with proxied(serve, form, up, make, client=client) as srv:
        answer = raw_request(
            srv,
            b"GET /a%2Fb?q=%20 HTTP/1.1\r\nHost: x\r\nCookie: c=1\r\nOrigin: http://x\r\nX-Secret: s\r\n"
            b"X-User: eve\r\nSec-WebSocket-Protocol: x, a, b\r\n" + UPGRADE + b"\r\n" + ws_frame_close(),
        )
    head = answer.partition(b"\r\n\r\n")[0].decode().lower()
    assert head.startswith("http/1.1 101 ")
    for line in ("sec-websocket-protocol: b", "set-cookie: up=1", "x-up: yes", "x-own: 1"):
        assert line in head.split("\r\n")
    assert head.count("sec-websocket-accept") == head.count("upgrade: websocket") == 1
    got = upstream.handshakes[0]
    assert got.path_qs == "/base/a%2Fb?q=%20"
    assert got.headers.get_all("x-user") == ["ada"]
    assert got.headers.get_all("sec-websocket-protocol") == ["x, a, b"]
    assert got.headers["cookie"] == "c=1" and got.headers["origin"] == "http://x"
    assert got.headers["x-forwarded-for"] == "127.0.0.1" and got.headers["x-forwarded-host"] == "x"
    assert "x-default" not in got.headers and "x-secret" not in got.headers


def ws_frame_close(payload: bytes = b"") -> bytes:
    return bytes([0x88, 0x80 | len(payload), 0, 0, 0, 0]) + payload


@pytest.mark.parametrize("allowed", [True, False])
def test_the_clients_callbacks_see_the_context_variables(serve, form, up, browser, allowed):
    """Those of the request; and what they set is there afterwards, also if they refuse."""
    make, client, setup, found = with_trail(form, up, allowed)
    with proxied(serve, form, up, make, client=client, setup=setup) as srv:
        if allowed:
            with browser.websocket(srv.url() + "/echo") as ws:
                ws.send_text("hi")
                assert ws.receive_text(5) == "hi"
        else:
            with pytest.raises(WebSocketHandshakeError) as refusal:
                browser.websocket(srv.url() + "/echo")
            assert refusal.value.status_code == 502
    assert found == [("handler", "resolver", "filter")]


def test_hooks_see_the_answer(serve, form, up):
    seen: list[int] = []

    def setup(app: Application) -> None:
        async def hook(request: Any, response: StreamResponse) -> None:
            seen.append(response.status)
            del response.headers["Set-Cookie"]

        def sync_hook(request: Any, response: StreamResponse) -> None:
            seen.append(response.status)
            del response.headers["Set-Cookie"]

        app.on_response_prepare.append(sync_hook if form in ("sync", "threaded") else hook)

    with proxied(serve, form, up, setup=setup) as srv:
        answer = raw_request(srv, b"GET / HTTP/1.1\r\nHost: x\r\n" + UPGRADE + b"\r\n" + ws_frame_close())
    assert answer.startswith(b"HTTP/1.1 101 ") and b"up=1" not in answer
    assert seen == [101]


def test_a_hook_cannot_change_the_status(serve, up, upstream, caplog):
    """The upstream has accepted already: not a silent no-op, for the hook may mean to refuse."""

    def setup(app: Application) -> None:
        def hook(request: Any, response: StreamResponse) -> None:
            if response.status == 101:
                response.status = 403

        app.on_response_prepare.append(hook)

    with proxied(serve, "async", up, setup=setup) as srv:
        answer = raw_request(srv, b"GET / HTTP/1.1\r\nHost: x\r\n" + UPGRADE + b"\r\n")
        assert upstream.ended.wait(5)
    assert not answer.startswith(b"HTTP/1.1 101")
    assert "changed the status of a WebSocket" in caplog.text


def test_the_upstream_closes(serve, form, up, browser):
    with proxied(serve, form, up) as srv:
        ws = browser.websocket(srv.url() + "/bye")
        assert ws.receive_text(5) == "last"
        msg = ws.receive(5)
    assert (msg.type, msg.close_code, msg.reason) == (WSMsgType.CLOSE, 4001, "bye")


def test_the_client_closes(serve, form, up, browser, upstream):
    with proxied(serve, form, up) as srv:
        ws = browser.websocket(srv.url() + "/echo")
        ws.send_text("x")
        assert ws.receive_text(5) == "x"
        ws.close(4002, "enough")
        assert (ws.close_code, ws.close_reason) == (4002, "enough")
        assert upstream.ended.wait(5)
    assert upstream.closed == [(4002, "enough")]


def test_a_close_without_a_code(serve, form, up, upstream):
    with proxied(serve, form, up) as srv:
        answer = raw_request(srv, b"GET /echo HTTP/1.1\r\nHost: x\r\n" + UPGRADE + b"\r\n" + ws_frame_close())
        assert upstream.ended.wait(5)
    assert answer.endswith(b"\r\n\r\n\x88\x00")
    assert upstream.closed == [(1005, "")]


def test_a_lost_upstream(serve, form, up, browser):
    """The client sees what it would have seen: no close frame."""
    with proxied(serve, form, up) as srv:
        ws = browser.websocket(srv.url() + "/drop")
        assert ws.receive_text(5) == "last"
        assert ws.receive(5).close_code == 1006


def test_a_lost_client(serve, form, up, browser, upstream):
    with proxied(serve, form, up) as srv:
        ws = browser.websocket(srv.url() + "/echo")
        ws.send_text("x")
        assert ws.receive_text(5) == "x"
        ws.abort()
        assert upstream.ended.wait(5)
    assert upstream.closed[0][0] == 1006


@pytest.mark.parametrize("ends", ["client", "bye", "drop", "lost client"])
def test_the_servers_client_forgets_what_has_ended(serve, form, up, browser, ends):
    with proxied(serve, form, up) as srv:
        first = browser.websocket(srv.url() + "/echo")
        for _ in range(3):
            ws = browser.websocket(srv.url() + (f"/{ends}" if ends in ("bye", "drop") else "/echo"))
            if ends in ("bye", "drop"):
                assert ws.receive_text(5) == "last"
            else:
                assert len(srv.outgoing._sockets) == 2
            if ends == "lost client":
                ws.abort()
            else:
                ws.close()
            until = time.monotonic() + 5
            while len(srv.outgoing._sockets) > 1 and time.monotonic() < until:
                time.sleep(0.01)
            assert len(srv.outgoing._sockets) == 1
        first.send_text("still open")
        assert first.receive_text(5) == "still open"


def test_a_slow_client_slows_the_upstream_down(serve, form, up, browser, upstream):
    with proxied(serve, form, up) as srv:
        ws = browser.websocket(srv.url() + "/flood")
        before = -1
        while before != upstream.sent or not before:  # until nothing went out for a while
            before = upstream.sent
            assert before < 40 << 20  # queues and socket buffers of three hops
            time.sleep(0.4)
        for _ in range(before // 65536 + 50):  # and it goes on
            assert len(ws.receive_bytes(5)) == 65536
        assert upstream.sent > before
        ws.abort()
        assert upstream.ended.wait(5)


@pytest.mark.parametrize("raised", [False, True])
def test_the_message_limit(serve, form, up, upstream, raised):
    limit = WebSocketConfig(max_message_size=8 << 20) if raised else None
    big = bytes(5 << 20)
    config = WebSocketConfig(max_message_size=0, compression=False)

    def make(client: Any, request: Any) -> ProxyResponse:
        return ProxyResponse(client, up, websocket=limit)

    with proxied(serve, form, up, make) as srv, SyncClient(trust_env=False, websocket=config) as c:
        ws = c.websocket(srv.url() + "/echo")
        with contextlib.suppress(Exception):
            ws.send_bytes(big)
        msg = ws.receive(10)
        if raised:
            assert msg.data == big
            ws.close()
        else:
            assert msg.close_code in (1009, 1006)  # 1006: reset while it still sent
            assert upstream.ended.wait(5)
            assert upstream.closed[0][0] == 1006


# ---------------------------------------------------------------- refusals
def refused(srv: Any, browser: SyncClient, path: str = "/", **kw: Any) -> WebSocketHandshakeError:
    with pytest.raises(WebSocketHandshakeError) as info:
        browser.websocket(srv.url() + path, **kw)
    return info.value


@pytest.fixture
def refusing(serve: Any) -> Iterator[str]:
    app = Application()

    @app.get("/{status}/{size}")
    async def refuse(request: AsyncRequest) -> Response:
        size = int(request.match_info["size"])
        headers = {"X-Up": "1", "Set-Cookie": "a=b"}
        return Response(status=int(request.match_info["status"]), body=b"x" * size, headers=headers)

    with serve(app) as srv:
        yield srv.url()


@pytest.mark.parametrize(
    ("path", "status", "size"), [("/403/5", 403, 5), ("/401/0", 401, 0), ("/404/20000", 404, 0), ("/302/3", 302, 3)]
)
def test_the_upstream_refuses(serve, form, refusing, browser, path, status, size):
    """Its answer is passed on; without its body if that is long, for only a part is known."""
    with proxied(serve, form, refusing) as srv:
        exc = refused(srv, browser, path)
    assert (exc.status_code, exc.body) == (status, b"x" * size)
    assert exc.headers is not None
    assert exc.headers.get_all("content-length") == [str(size)]
    assert exc.headers["x-up"] == "1" and exc.headers["set-cookie"] == "a=b"


def test_hooks_see_a_refusal(serve, form, refusing, browser):
    def setup(app: Application) -> None:
        def hook(request: Any, response: StreamResponse) -> None:
            response.headers["X-Hook"] = str(response.status)

        app.on_response_prepare.append(hook)

    with proxied(serve, form, refusing, setup=setup) as srv:
        exc = refused(srv, browser, "/403/5")
    assert exc.headers is not None and exc.headers["x-hook"] == "403"


def test_a_plain_answer_is_no_websocket(serve, form, refusing, browser):
    """Over HTTP/2 a 200 would accept it."""
    with proxied(serve, form, refusing) as srv:
        assert refused(srv, browser, "/200/5").status_code == 502


def test_no_upstream(serve, form, refused_port, browser, caplog):
    caplog.set_level(logging.WARNING, "wirehawk.web")
    with proxied(serve, form, f"http://127.0.0.1:{refused_port}") as srv:
        assert refused(srv, browser, "/secret?token=1").status_code == 502
    assert "Proxying GET" in caplog.text and "secret" not in caplog.text


@pytest.mark.parametrize(
    ("answer", "status"),
    [
        (None, 504),
        (b"nonsense\r\n\r\n", 502),
        (b"HTTP/1.1 101 X\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: no\r\n\r\n", 502),
    ],
    ids=["silent", "no-http", "wrong-key"],
)
def test_a_broken_upstream(serve, form, browser, answer, status):
    def reply(conn: socket.socket) -> None:
        read_head(conn)
        if answer is not None:
            conn.sendall(answer)
        conn.recv(1)

    config = ClientConfig(trust_env=False, timeout=Timeout(read=0.3))
    with raw_upstream(reply) as url, proxied(serve, form, url, client=config) as srv:
        assert refused(srv, browser).status_code == status


def test_handshakes_the_server_refuses_itself(serve, form, up, browser, upstream):
    config = WebSocketConfig(allowed_origins={"https://good.example"})

    def make(client: Any, request: Any) -> ProxyResponse:
        return ProxyResponse(client, up, websocket=config)

    with proxied(serve, form, up, make) as srv:
        assert refused(srv, browser, headers={"Origin": "https://evil.example"}).status_code == 403
        old = UPGRADE.replace(b"13", b"8")
        answer = raw_request(srv, b"GET / HTTP/1.1\r\nHost: x\r\n" + old + b"\r\n")
        assert answer.startswith(b"HTTP/1.1 400 ")
        assert upstream.handshakes == []
        browser.websocket(srv.url() + "/echo", headers={"Origin": "https://good.example"}).close()


def test_a_route_for_every_origin(serve, form, up, browser):
    def make(client: Any, request: Any) -> ProxyResponse:
        return ProxyResponse(client, up, websocket=WebSocketConfig(allowed_origins={"*"}))

    server = {"websocket": WebSocketConfig(allowed_origins={"https://good.example"})}
    with proxied(serve, form, up, make, server=server) as srv:
        browser.websocket(srv.url() + "/echo", headers={"Origin": "https://evil.example"}).close()


@pytest.mark.parametrize("own", [None, WebSocketConfig(max_message_size=64 << 20)], ids=["default", "limits"])
def test_the_applications_origins(serve, form, up, browser, upstream, own):
    """Other limits for one route don't open it to every site."""

    def make(client: Any, request: Any) -> ProxyResponse:
        return ProxyResponse(client, up, websocket=own)

    server = {"websocket": WebSocketConfig(allowed_origins={"https://good.example"})}
    with proxied(serve, form, up, make, server=server) as srv:
        assert refused(srv, browser, headers={"Origin": "https://evil.example"}).status_code == 403
        assert upstream.handshakes == []
        browser.websocket(srv.url() + "/echo", headers={"Origin": "https://good.example"}).close()


@pytest.mark.parametrize(
    ("options", "offer"),
    [
        ({"remove_headers": ["Sec-WebSocket-Protocol"]}, []),
        ({"set_headers": {"Sec-WebSocket-Protocol": "a"}}, ["a"]),
        ({"set_headers": {"Sec-WebSocket-Key": "x", "Sec-WebSocket-Version": "8"}}, ["token.secret, b"]),
    ],
)
def test_changing_the_offered_subprotocols(serve, form, up, browser, upstream, options, offer):
    def make(client: Any, request: Any) -> ProxyResponse:
        return ProxyResponse(client, up, **options)

    with proxied(serve, form, up, make) as srv:
        browser.websocket(srv.url() + "/echo", subprotocols=["token.secret", "b"]).close()
    (handshake,) = upstream.handshakes
    assert handshake.headers.get_all("sec-websocket-protocol") == offer
    assert handshake.headers.get_all("sec-websocket-version") == ["13"]


def test_the_reason_of_a_refusal(serve, form, refusing):
    with proxied(serve, form, refusing) as srv:
        answer = raw_request(srv, b"GET /403/5 HTTP/1.1\r\nHost: x\r\n" + UPGRADE + b"\r\n", timeout=3)
    assert answer.startswith(b"HTTP/1.1 403 Forbidden\r\n")


def test_a_dot_segment_is_refused(serve, form, up, upstream):
    with proxied(serve, form, up) as srv:
        answer = raw_request(srv, b"GET /a/%2e%2e/b HTTP/1.1\r\nHost: x\r\nConnection: close\r\n" + UPGRADE + b"\r\n")
    assert answer.startswith(b"HTTP/1.1 400 ") and not upstream.handshakes


def test_an_invalid_config():
    with SyncClient(trust_env=False) as c, pytest.raises(TypeError, match="websocket"):
        ProxyResponse(c, "http://x", websocket={})  # type: ignore[arg-type]


# --------------------------------------------------------------- the ends
def accepting(head: bytes) -> bytes:
    key = next(x.split(b": ")[1] for x in head.split(b"\r\n") if x.lower().startswith(b"sec-websocket-key"))
    accept = _core.ws_accept_key(key.decode()).encode()
    return (
        b"HTTP/1.1 101 X\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n"
    )


def test_a_client_that_sends_faster_than_the_upstream_reads_and_closes(serve, form):
    """The upstream gets every message once, in order and whole, and then the close frame."""
    size, count = 8 * 1024, 400
    messages = [b"%08d" % i + bytes([i % 251]) * (size - 8) for i in range(count)]
    reads, received = threading.Event(), bytearray()

    def upstream(conn: socket.socket) -> None:
        conn.sendall(accepting(read_head(conn)))
        assert reads.wait(10)
        while len(received) < count * (8 + size) + 8 and (part := conn.recv(16 * 1024)):
            received.extend(part)
            time.sleep(0.001)  # slower than the proxy
        conn.sendall(b"\x88\x02\x0f\xa1")

    def make(client: Any, request: Any) -> ProxyResponse:
        return ProxyResponse(client, url, websocket=WebSocketConfig(ping_interval=None, close_timeout=5))

    def send() -> None:
        for message in messages:
            s.sendall(b"\x82\xfe" + size.to_bytes(2, "big") + bytes(4) + message)
        s.sendall(ws_frame_close(b"\x0f\xa1"))

    with raw_upstream(upstream, receive_buffer=64 * 1024) as url, proxied(serve, form, url, make) as srv:
        with socket.create_connection((srv.server.addresses[0].host, srv.server.addresses[0].port), timeout=10) as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n" + UPGRADE + b"\r\n")
            assert read_head(s).startswith(b"HTTP/1.1 101 ")
            sending = threading.Thread(target=send, daemon=True)
            sending.start()
            time.sleep(0.3)  # everything is full up to the client
            reads.set()
            assert s.recv(100) == b"\x88\x02\x0f\xa1"
            sending.join(5)

    at = 0
    for i, message in enumerate(messages):
        head, key = received[at : at + 4], received[at + 4 : at + 8]
        assert head == b"\x82\xfe" + size.to_bytes(2, "big"), i
        pad = int.from_bytes(key * (size // 4))
        assert int.from_bytes(received[at + 8 : at + 8 + size]) ^ pad == int.from_bytes(message), i
        at += 8 + size
    assert received[at : at + 2] == b"\x88\x82" and len(received) == at + 8


@pytest.mark.parametrize("form", ["async", "threaded"])
@pytest.mark.parametrize("closing", ["upstream", "client"])
def test_who_closes_first_gets_the_answer(serve, form, closing):
    """Also if it doesn't read yet and the other side has answered: the proxy drops neither before.

    The pongs fill every buffer on the way to the side that closes, one for each read of the
    proxy. The relay is idle meanwhile, so that the other side sees the close at once.
    """
    answered = threading.Event()
    received = bytearray()

    def close(conn: socket.socket, masked: bool) -> None:
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        ping = b"\x89\xfd\0\0\0\0" + bytes(125) if masked else b"\x89\x7d" + bytes(125)
        for _ in range(200_000):
            conn.sendall(ping)
        time.sleep(0.1)
        conn.sendall(ws_frame_close(b"\x0f\xa1") if masked else b"\x88\x02\x0f\xa1")
        assert answered.wait(5)
        time.sleep(0.2)  # the proxy has seen the answer
        with contextlib.suppress(ConnectionResetError):
            while part := conn.recv(1 << 20):
                received.extend(part)

    def answer(conn: socket.socket, masked: bool) -> None:
        data = b""
        while b"\x0f\xa1" not in data and (masked or len(data) < 8):
            data += conn.recv(100)
        conn.sendall(ws_frame_close(b"\x0f\xa1") if masked else b"\x88\x02\x0f\xa1")
        answered.set()
        while conn.recv(100):
            pass

    def upstream(conn: socket.socket) -> None:
        conn.sendall(accepting(read_head(conn)))
        (close if closing == "upstream" else answer)(conn, masked=False)

    def make(client: Any, request: Any) -> ProxyResponse:
        return ProxyResponse(client, url, websocket=WebSocketConfig(ping_interval=None, close_timeout=5))

    small = 64 * 1024  # set before there is a connection: a window can't shrink
    with raw_upstream(upstream, receive_buffer=small) as url, proxied(serve, form, url, make) as srv:
        with socket.socket() as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, small)
            s.settimeout(10)
            s.connect((srv.server.addresses[0].host, srv.server.addresses[0].port))
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n" + UPGRADE + b"\r\n")
            assert read_head(s).startswith(b"HTTP/1.1 101 ")
            (close if closing == "client" else answer)(s, masked=True)
    if closing == "client":
        assert received[-4:] == b"\x88\x02\x0f\xa1"
    else:  # masked
        assert received[-8:-6] == b"\x88\x82"
        assert bytes(received[-2 + i] ^ received[-6 + i] for i in range(2)) == b"\x0f\xa1"


def test_the_client_leaves_before_the_upstream_answers(serve, form):
    asked, go, gone = threading.Event(), threading.Event(), threading.Event()

    def reply(conn: socket.socket) -> None:
        head = read_head(conn)
        asked.set()
        go.wait(5)
        with contextlib.suppress(OSError):
            conn.sendall(accepting(head))
            while conn.recv(1000):
                pass
        gone.set()

    with raw_upstream(reply) as url, proxied(serve, form, url) as srv:
        address = srv.server.addresses[0]
        with socket.create_connection((address.host, address.port)) as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n" + UPGRADE + b"\r\n")
            assert asked.wait(5)
        go.set()
        assert gone.wait(5)


@pytest.mark.parametrize("path", ["client", "server"])
def test_leaving_a_silent_upstream(serve, form, path):
    """The upstream is let go at once, not after ``Timeout(read=)``."""
    asked, gone = threading.Event(), threading.Event()

    def reply(conn: socket.socket) -> None:
        read_head(conn)
        asked.set()
        if conn.recv(1) == b"":
            gone.set()

    server = {"timeouts": ServerTimeouts(shutdown_grace=0.2)}
    with raw_upstream(reply) as url:
        with proxied(serve, form, url, server=server) as srv:
            address = srv.server.addresses[0]
            with socket.create_connection((address.host, address.port)) as s:
                s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n" + UPGRADE + b"\r\n")
                assert asked.wait(5)
                if path == "client":
                    s.close()
                    assert gone.wait(3)
        assert gone.wait(3)


@pytest.mark.parametrize("tls", [False, True], ids=["plain", "tls"])
def test_messages_before_and_after_the_handshake(serve, form, pki, up, tls):
    """The server watches for the client's end meanwhile: what it reads then belongs to the WebSocket."""
    options = {"tls": pki.server_tls()} if tls else {}
    with proxied(serve, form, up, server=options) as srv:
        address = srv.server.addresses[0]
        for early in (b"", ws_frame(b"early")):
            with socket.create_connection((address.host, address.port), timeout=5) as raw:
                context = ssl.create_default_context(cafile=str(pki.ca))
                context.minimum_version = ssl.TLSVersion.TLSv1_2
                s = context.wrap_socket(raw, server_hostname="localhost") if tls else raw
                s.sendall(b"GET /echo HTTP/1.1\r\nHost: x\r\n" + UPGRADE + b"\r\n")
                s.sendall(early)
                data = b""
                while b"\r\n\r\n" not in data:
                    data += s.recv(1000)
                time.sleep(0.05)
                s.sendall(ws_frame(b"one") + ws_frame(b"two"))
                want = ["early"] * bool(early) + ["one", "two"]
                frames = data.partition(b"\r\n\r\n")[2]
                while len(ws_texts(frames)) < len(want):
                    frames += s.recv(1000)
                assert ws_texts(frames) == want
                s.close()  # wrap_socket() took the connection over: the server need not wait for it


def test_another_response_started_meanwhile(serve, up, upstream):
    def setup(app: Application) -> None:
        async def hook(request: Any, response: StreamResponse) -> None:
            if isinstance(response, ProxyResponse):
                await AsyncStreamResponse().prepare(request)

        app.on_response_prepare.append(hook)

    with proxied(serve, "async", up, setup=setup) as srv:
        assert not raw_request(srv, b"GET / HTTP/1.1\r\nHost: x\r\n" + UPGRADE + b"\r\n").startswith(b"HTTP/1.1 101")
        assert upstream.ended.wait(5)


def test_a_blocking_clients_late_answer(serve):
    """The client leaves and the server stops while a thread waits for the upstream."""
    asked, gone = threading.Event(), threading.Event()

    def reply(conn: socket.socket) -> None:
        head = read_head(conn)
        asked.set()
        time.sleep(0.8)
        conn.sendall(accepting(head))
        with contextlib.suppress(OSError):
            while conn.recv(1000):
                pass
        gone.set()

    app = Application()
    with raw_upstream(reply) as url, SyncClient(trust_env=False) as client:

        @app.get("/")
        async def proxy(request: AsyncRequest) -> ProxyResponse:
            return ProxyResponse(client, url)

        with (
            serve(app, timeouts=ServerTimeouts(shutdown_grace=0.1)) as srv,
            socket.create_connection(("127.0.0.1", srv.server.addresses[0].port)) as s,
        ):
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n" + UPGRADE + b"\r\n")
            assert asked.wait(5)
        assert gone.wait(5)


async def test_a_blocking_client_connects_for_nobody():
    """The handler is cancelled while a thread connects: the late WebSocket is closed, not leaked."""
    asked, go, gone = threading.Event(), threading.Event(), threading.Event()

    def reply(conn: socket.socket) -> None:
        head = read_head(conn)
        asked.set()
        go.wait(5)
        conn.sendall(accepting(head))
        with contextlib.suppress(OSError):
            while conn.recv(1000):
                pass
        gone.set()

    with raw_upstream(reply) as url, SyncClient(trust_env=False) as client:
        opening = client._websocket_open(url, None, (), None, 5)
        connecting = asyncio.create_task(ProxyResponse._connect_in_thread(client, opening))
        assert await asyncio.to_thread(asked.wait, 5)
        connecting.cancel()
        with pytest.raises(asyncio.CancelledError):
            await connecting
        go.set()
        assert await asyncio.to_thread(gone.wait, 5)
        async with asyncio.timeout(5):
            while client._sockets:
                await asyncio.sleep(0.01)


async def test_a_cancelled_connect_sets_no_context_variables():
    """Its thread goes on, and may be setting them at that moment."""
    asked, go = threading.Event(), threading.Event()
    found: list[tuple[str, ...]] = []

    def resolver(host: str, port: int) -> list[str]:
        mark("resolver")
        asked.set()
        go.wait(5)
        raise OSError("no such host")

    async def connect(client: SyncClient) -> None:
        opening = client._websocket_open("ws://up.test/", None, (), None, 5)
        try:
            await ProxyResponse._connect_in_thread(client, opening)
        finally:
            found.append(TRAIL.get())

    with SyncClient(trust_env=False, resolver=resolver) as client:
        connecting = asyncio.create_task(connect(client))
        try:
            assert await asyncio.to_thread(asked.wait, 5)
            connecting.cancel()
            with pytest.raises(asyncio.CancelledError):
                await connecting
        finally:
            go.set()
    assert found == [()]


def test_the_client_leaves_before_it_is_told(serve, form, up, upstream):
    """After the upstream has accepted, while a hook runs."""
    prepared, left = threading.Event(), threading.Event()

    def sync_hook(request: Any, response: StreamResponse) -> None:
        prepared.set()
        assert left.wait(5)
        time.sleep(0.2)  # until the server has noticed

    async def hook(request: Any, response: StreamResponse) -> None:
        await asyncio.to_thread(sync_hook, request, response)

    def setup(app: Application) -> None:
        app.on_response_prepare.append(sync_hook if form in ("sync", "threaded") else hook)

    with proxied(serve, form, up, setup=setup) as srv:
        with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port)) as s:
            s.sendall(b"GET /echo HTTP/1.1\r\nHost: x\r\n" + UPGRADE + b"\r\n")
            assert prepared.wait(5)
        left.set()
        assert upstream.ended.wait(5)
        until = time.monotonic() + 5
        while srv.outgoing._sockets:
            assert time.monotonic() < until
            time.sleep(0.01)
    assert upstream.closed[0][0] == 1006


@contextlib.contextmanager
def closable(serve: Any, form: str, url: str, config: WebSocketConfig = QUIET) -> Iterator[Any]:
    """A proxy, and ``srv.close_client()`` that closes its outgoing client in the way of ``form``."""
    clients: list[Any] = []

    def make(client: Any, request: Any) -> ProxyResponse:
        clients.append(client)
        return ProxyResponse(client, url, websocket=config)

    async def aclose(request: AsyncRequest) -> Response:
        await clients[0].close()
        return Response()

    def close(request: SyncRequest) -> Response:
        clients[0].close()
        return Response()

    def setup(app: Application) -> None:
        app.get("/close-client")(aclose if form == "async" else close)  # type: ignore[type-var]

    with proxied(serve, form, url, make, setup=setup) as srv, SyncClient(trust_env=False) as admin:
        srv.close_client = lambda: admin.get(srv.url() + "/close-client").raise_for_status()
        yield srv


def test_the_servers_client_is_closed(serve, form, up, browser, upstream):
    with closable(serve, form, up) as srv:
        ws = browser.websocket(srv.url() + "/echo")
        ws.send_text("x")
        assert ws.receive_text(5) == "x"
        srv.close_client()
        assert ws.receive(5).close_code == 1001
        assert upstream.ended.wait(5)
    assert upstream.closed == [(1001, "")]


def test_the_servers_client_was_already_closed(serve, form, up, browser, upstream, caplog):
    """An error of the application (500), not of the upstream (502), for every kind of request."""
    with closable(serve, form, up) as srv:
        assert browser.get(srv.url() + "/refused").status_code != 500
        srv.close_client()
        asked = len(upstream.handshakes)
        assert browser.get(srv.url() + "/x").status_code == 500
        assert refused(srv, browser, "/echo").status_code == 500
        assert len(upstream.handshakes) == asked
    assert caplog.text.count("RuntimeError: client is closed") == 2


def test_the_servers_client_is_closed_before_the_upstream_accepts(serve, form, browser):
    asked, over = threading.Event(), threading.Event()

    def silent(conn: socket.socket) -> None:
        read_head(conn)
        asked.set()
        over.wait(8)

    with raw_upstream(silent) as url, closable(serve, form, url) as srv, ThreadPoolExecutor(1) as threads:
        opening = threads.submit(refused, srv, browser)
        assert asked.wait(5)
        srv.close_client()
        assert opening.result(5).status_code == 502
        over.set()


@pytest.mark.parametrize("step", ["_pool_for", "_proxy_for"])
def test_the_servers_client_is_closed_before_the_handshake_starts(serve, form, browser, monkeypatch, step):
    """While it looks for its connection pool: another thread closes it, or a finalizer."""
    with proxied(serve, form, "http://127.0.0.1:9") as srv:
        client = srv.outgoing
        real = getattr(client, step)

        def closing(*args: Any) -> Any:
            for group in client._detach_pools():
                group.close_sync()
            return real(*args)

        monkeypatch.setattr(client, step, closing)
        assert refused(srv, browser).status_code == 502


def test_the_browser_leaves_while_the_upstream_connects(serve, form):
    """The handler ends at once, not with the connection attempt: here a proxy doesn't answer."""
    asked, ended, over = threading.Event(), threading.Event(), threading.Event()
    url = "http://upstream.test"

    def silent(conn: socket.socket) -> None:
        assert read_head(conn).startswith(b"CONNECT ")
        asked.set()
        over.wait(10)

    class Watched(ProxyResponse):
        async def _join_async(self, request: Any, outgoing: Any) -> None:
            try:
                await super()._join_async(request, outgoing)
            finally:
                ended.set()

        def _join_sync(self, request: Any, outgoing: Any) -> None:
            try:
                super()._join_sync(request, outgoing)
            finally:
                ended.set()

    with raw_upstream(silent) as via:
        config = ClientConfig(trust_env=False, proxy=ProxyConfig(via), timeout=Timeout(connect=8, read=8))
        with proxied(serve, form, url, lambda c, _: Watched(c, url), client=config) as srv:
            with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port)) as s:
                s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n" + UPGRADE + b"\r\n")
                assert asked.wait(5)
            assert ended.wait(3)
            over.set()


def test_a_cancelled_relay_closes_the_socket_of_the_request(serve, up, browser):
    """At once, for whoever still holds the request."""
    closed: list[bool] = []

    async def handler(request: AsyncRequest) -> Response:
        relay = asyncio.create_task(ProxyResponse(client, up)._send_async(request))
        while request._websocket is None and not relay.done():
            await asyncio.sleep(0.01)
        relay.cancel()
        await asyncio.wait([relay])
        closed.append(request._websocket.closed)
        return Response()

    client = AsyncClient(trust_env=False)
    app = Application()
    app.get("/echo")(handler)
    with serve(app) as srv:
        for _ in range(10):
            assert browser.websocket(srv.url() + "/echo").receive(5).type is WSMsgType.CLOSE
    client._close_pools()
    assert closed == [True] * 10


def test_the_servers_client_is_closed_without_an_answer(serve, form, browser):
    over = threading.Event()

    def reply(conn: socket.socket) -> None:
        conn.sendall(accepting(read_head(conn)))
        over.wait(8)

    with raw_upstream(reply) as url, closable(serve, form, url) as srv:
        ws = browser.websocket(srv.url() + "/")
        srv.close_client()
        assert ws.receive(5).close_code == 1001
        over.set()


def test_the_servers_client_is_closed_before_a_slow_browser(serve, form):
    """What was passed on arrives whole, and then the 1001."""
    size, count = 64 * 1024, 640  # more than all buffers on the way hold

    def reply(conn: socket.socket) -> None:
        conn.sendall(accepting(read_head(conn)))
        with contextlib.suppress(OSError):
            for i in range(count):
                conn.sendall(b"\x82\x7f" + size.to_bytes(8, "big") + i.to_bytes(4, "big") + bytes(size - 4))
        conn.settimeout(3)
        with contextlib.suppress(OSError):
            if conn.recv(1000):  # the close frame
                conn.sendall(b"\x88\x02\x03\xe9")

    patient = WebSocketConfig(ping_interval=None, close_timeout=5)  # the upstream answers once all is sent
    with raw_upstream(reply) as url, closable(serve, form, url, patient) as srv, socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 64 * 1024)
        s.settimeout(5)
        s.connect(("127.0.0.1", srv.server.addresses[0].port))
        s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n" + UPGRADE + b"\r\n")
        data = bytearray(s.recv(1000))
        assert data.startswith(b"HTTP/1.1 101 ")
        time.sleep(0.5)
        srv.close_client()
        time.sleep(0.2)
        while part := s.recv(1 << 20):
            data += part
            if data.endswith(b"\x88\x02\x03\xe9"):
                break
    messages = data.partition(b"\r\n\r\n")[2][:-4]
    assert data.endswith(b"\x88\x02\x03\xe9")
    n, rest = divmod(len(messages), size + 10)
    assert rest == 0 and 0 < n < count
    assert all(messages[i * (size + 10) + 10 :][:4] == i.to_bytes(4, "big") for i in range(n))


def test_the_server_stops(serve, form, up, browser, upstream):
    with proxied(serve, form, up, server={"timeouts": ServerTimeouts(shutdown_grace=0.3)}) as srv:
        ws = browser.websocket(srv.url() + "/echo")
        ws.send_text("x")
        assert ws.receive_text(5) == "x"
    assert ws.receive(5).type is WSMsgType.CLOSE
    assert upstream.ended.wait(5)


def test_a_blocking_client_in_an_async_handler(serve, up, browser):
    app = Application()
    with SyncClient(trust_env=False) as client:

        @app.route("*", "/{path:.*}")
        async def proxy(request: AsyncRequest) -> ProxyResponse:
            return ProxyResponse(client, up)

        with serve(app) as srv:
            with browser.websocket(srv.url() + "/echo") as ws:
                ws.send_text("x")
                assert ws.receive_text(5) == "x"


# ------------------------------------------------------ HTTP/2 and HTTP/3
def test_over_http2(serve, form, up, upstream):
    with proxied(serve, form, up) as srv:
        headers, data = _h2_connect(srv.server.addresses[0].port, "websocket")
    assert headers[0] == 0x88  # :status 200
    assert upstream.handshakes[0].method == "GET"
    assert data == b"\x81\x02hi"


def test_a_refusal_over_http2(serve, form, refusing):
    def make(client: Any, request: Any) -> ProxyResponse:
        return ProxyResponse(client, refusing, path="404/5")

    with proxied(serve, form, refusing, make) as srv:
        headers, data = _h2_connect(srv.server.addresses[0].port, "websocket")
    assert headers[0] == 0x8D  # :status 404
    assert data == b"xxxxx"


def test_a_close_code_over_http2(serve, form, up):
    def make(client: Any, request: Any) -> ProxyResponse:
        return ProxyResponse(client, up, path="bye")

    with (
        proxied(serve, form, up, make) as srv,
        socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=3) as s,
    ):
        s.sendall(_h2_open("websocket"))
        data = b""
        while b"\x88\x05\x0f\xa1bye" not in data and (part := s.recv(65536)):
            data += part
        assert b"\x81\x04last" in data and b"\x88\x05\x0f\xa1bye" in data


async def test_over_http3(serve, pki, up):
    """The tunnel isn't bound by the limit for request bodies."""
    app = Application()
    client = AsyncClient(trust_env=False)

    @app.route("*", "/{path:.*}")
    async def proxy(request: AsyncRequest) -> ProxyResponse:
        return ProxyResponse(client, up)

    with h3_server(serve, app, pki, limits=ServerLimits(max_body_size=1000)) as srv:
        async with peer(h3_port(srv), str(pki.ca)) as p:
            sid = await open_websocket(p, "/echo")
            for _ in range(4):
                p.h3.send_data(sid, ws_frame(b"y" * 100), end_stream=False)
                p.transmit()
            end = time.monotonic() + 5
            while len(ws_texts(p._s(sid)["data"])) < 4 and time.monotonic() < end:
                await asyncio.sleep(0.02)
            assert ws_texts(p._s(sid)["data"]) == ["y" * 100] * 4
    client._close_pools()


def test_connect_without_a_websocket(serve, up):
    with proxied(serve, "async", up) as srv:
        headers, data = _h2_connect(srv.server.addresses[0].port, "chat")
    assert headers and b"501" in data


def test_a_stop_that_nobody_answers(serve, form):
    """The upstream isn't waited for once the client is given up."""
    joined, over = threading.Event(), threading.Event()

    def reply(conn: socket.socket) -> None:
        conn.sendall(accepting(read_head(conn)))
        joined.set()
        over.wait(8)

    with raw_upstream(reply) as url:
        with proxied(serve, form, url, server={"timeouts": ServerTimeouts(shutdown_grace=0.3)}) as srv:
            address = srv.server.addresses[0]
            s = socket.create_connection((address.host, address.port), timeout=5)
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n" + UPGRADE + b"\r\n")
            assert joined.wait(5)
            time.sleep(0.1)
            start = time.monotonic()
        assert time.monotonic() - start < 2.5
        over.set()
        s.close()


def test_a_client_that_answers_no_ping(serve, form, up, upstream):
    """Both WebSockets end with it."""

    def make(client: Any, request: Any) -> ProxyResponse:
        return ProxyResponse(client, up, websocket=WebSocketConfig(ping_interval=0.2, ping_timeout=1))

    with proxied(serve, form, up, make) as srv:
        address = srv.server.addresses[0]
        with socket.create_connection((address.host, address.port), timeout=5) as s:
            s.sendall(b"GET /echo HTTP/1.1\r\nHost: x\r\n" + UPGRADE + b"\r\n")
            assert upstream.ended.wait(5)
    assert upstream.closed == [(1006, "connection lost")]
