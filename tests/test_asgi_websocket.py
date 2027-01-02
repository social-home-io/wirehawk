"""``wirehawk.asgi``: WebSockets of ASGI applications."""

from __future__ import annotations

import asyncio
import json
import logging
import socket
import threading
import time
from collections.abc import Awaitable, Callable
from typing import Any

import hpack
import pytest
from test_cov_web_websocket import _h2_frame, _h2_frames, _h2_open
from test_http3_hardening import h3_port, h3_server, open_websocket, peer, ws_frame, ws_texts
from wirehawk.asgi import ASGIConfig, Lifespan, Message, Receive, Scope, Send, mount_asgi
from wirehawk.client import ClientConfig, SyncClient
from wirehawk.exceptions import WebSocketHandshakeError, WirehawkError
from wirehawk.web import Application, Request, StreamResponse, WebSocketConfig
from wirehawk.websocket import WSMsgType

WAIT = 5.0
Talk = Callable[[Scope, Receive, Send], Awaitable[None]]


class Seen:
    def __init__(self) -> None:
        self.scope: Scope = {}
        self.messages: list[Message] = []
        self.errors: list[BaseException] = []
        self.over = threading.Event()


def mounted(seen: Seen, talk: Talk, path: str = "/", root_path: str = "") -> Application:
    async def asgi(scope: Scope, receive: Receive, send: Send) -> None:
        seen.scope = scope

        async def noted() -> Message:
            message = await receive()
            seen.messages.append(message)
            return message

        try:
            await talk(scope, noted, send)
        except BaseException as exc:
            seen.errors.append(exc)
            raise
        finally:
            seen.over.set()

    app = Application()
    mount_asgi(app, asgi, path, config=ASGIConfig(root_path=root_path, lifespan=Lifespan.OFF))
    return app


def client() -> SyncClient:
    return SyncClient(config=ClientConfig(trust_env=False))


def address(srv: Any, path: str = "/") -> str:
    return str(srv.url(host="localhost")).replace("http", "ws", 1) + path


def errors_logged(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]


async def echo(scope: Scope, receive: Receive, send: Send) -> None:
    assert await receive() == {"type": "websocket.connect"}
    await send({"type": "websocket.accept"})
    while (message := await receive())["type"] == "websocket.receive":
        await send({**message, "type": "websocket.send"})


def test_an_echo(serve: Any, caplog: pytest.LogCaptureFixture) -> None:
    seen = Seen()
    with serve(mounted(seen, echo)) as srv, client() as c:
        with c.websocket(address(srv, "/chat/%C3%BC?room=1")) as ws:
            ws.send_text("h\u00e9")
            assert ws.receive_text() == "h\u00e9"
            ws.send_bytes(b"\x00\xff")
            assert ws.receive_bytes() == b"\x00\xff"
            ws.close(4001, "bye")
        assert seen.over.wait(WAIT)
    scope = seen.scope
    assert scope["type"] == "websocket"
    assert scope["asgi"] == {"version": "3.0", "spec_version": "2.4"}
    assert scope["http_version"] == "1.1"
    assert scope["scheme"] == "ws"
    assert (scope["path"], scope["raw_path"], scope["query_string"]) == ("/chat/\u00fc", b"/chat/%C3%BC", b"room=1")
    assert scope["subprotocols"] == []
    assert "method" not in scope
    assert b"host" in dict(scope["headers"])
    assert seen.messages == [
        {"type": "websocket.connect"},
        {"type": "websocket.receive", "text": "h\u00e9"},
        {"type": "websocket.receive", "bytes": b"\x00\xff"},
        {"type": "websocket.disconnect", "code": 4001, "reason": "bye"},
    ]
    assert seen.errors == []
    assert errors_logged(caplog) == []


def test_over_http2(serve: Any) -> None:
    seen = Seen()
    with serve(mounted(seen, echo)) as srv:
        with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=WAIT) as sock:
            sock.sendall(_h2_open("websocket", "/chat") + _h2_frame(0, 0, 1, ws_frame(b"hi")))
            data = b""
            for kind, _stream, payload in _h2_frames(sock):
                if kind == 0:
                    data += payload
                    break
        assert ws_texts(data) == ["hi"]
        assert seen.over.wait(WAIT)
    assert (seen.scope["type"], seen.scope["http_version"], seen.scope["path"]) == ("websocket", "2", "/chat")
    assert (b"host", b"x") in seen.scope["headers"]
    assert seen.messages[-1]["type"] == "websocket.disconnect"


@pytest.mark.parametrize("status", [403, 401])
def test_a_refusal_over_http2(serve: Any, status: int) -> None:
    async def talk(scope: Scope, receive: Receive, send: Send) -> None:
        if status == 403:
            await send({"type": "websocket.close"})
            return
        await send({"type": "websocket.http.response.start", "status": status})
        await send({"type": "websocket.http.response.body", "body": b"log in"})

    with serve(mounted(Seen(), talk)) as srv:
        with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=WAIT) as sock:
            sock.sendall(_h2_open("websocket", "/"))
            head = next(payload for kind, _stream, payload in _h2_frames(sock) if kind == 1)
    assert dict(hpack.Decoder().decode(head))[":status"] == str(status)


async def test_over_http3(serve: Any, pki: Any) -> None:
    seen = Seen()
    with h3_server(serve, mounted(seen, echo), pki) as srv:
        async with peer(h3_port(srv), pki.ca) as p:
            sid = await open_websocket(p, "/chat")
            p.h3.send_data(sid, ws_frame(b"hi"), end_stream=False)
            p.transmit()
            deadline = time.monotonic() + WAIT
            while not p._s(sid)["data"] and time.monotonic() < deadline:
                await asyncio.sleep(0.01)
            assert ws_texts(p._s(sid)["data"]) == ["hi"]
        assert await asyncio.to_thread(seen.over.wait, WAIT)
    assert (seen.scope["http_version"], seen.scope["scheme"]) == ("3", "wss")


def accepting(then: Talk, **accept: Any) -> Talk:
    async def talk(scope: Scope, receive: Receive, send: Send) -> None:
        await receive()
        await send({"type": "websocket.accept", **accept})
        await then(scope, receive, send)

    return talk


async def nothing(scope: Scope, receive: Receive, send: Send) -> None: ...


def test_subprotocol_and_headers(serve: Any) -> None:
    seen = Seen()
    headers = [(b"x-one", b"1"), (b"set-cookie", b"a=1"), (b"set-cookie", b"b=2")]
    talk = accepting(nothing, subprotocol="v2", headers=headers)
    with serve(mounted(seen, talk, "/ws", "/shop")) as srv, client() as c:
        with c.websocket(address(srv, "/ws"), subprotocols=["v1", "v2"]) as ws:
            assert ws.subprotocol == "v2"
            assert ws.receive().close_code == 1000  # the application returned
        with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=WAIT) as sock:
            sock.sendall(
                b"GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            )
            head = sock.recv(65536).partition(b"\r\n\r\n")[0].lower()
    assert head.count(b"set-cookie: ") == 2
    assert b"x-one: 1" in head
    assert b"sec-websocket-protocol" not in head  # this client offered none
    assert (seen.scope["path"], seen.scope["root_path"]) == ("/shop/ws", "/shop/ws")


@pytest.mark.parametrize("how", ["close", "response", "parts", "raise", "return", "bad header"])
def test_a_refused_handshake(serve: Any, how: str, caplog: pytest.LogCaptureFixture) -> None:
    async def talk(scope: Scope, receive: Receive, send: Send) -> None:
        assert "websocket.http.response" in scope["extensions"]
        await receive()
        if how == "close":
            await send({"type": "websocket.close", "code": 4000})
            assert (await receive())["type"] == "websocket.disconnect"
        elif how in ("response", "parts"):
            await send({"type": "websocket.http.response.start", "status": 401, "headers": [(b"x-why", b"login")]})
            await send({"type": "websocket.http.response.body", "body": b"log", "more_body": how == "parts"})
            if how == "parts":
                await send({"type": "websocket.http.response.body", "body": b" in"})
        elif how == "raise":
            raise LookupError("a bug")
        elif how == "bad header":
            await send({"type": "websocket.accept", "headers": [(b":status", b"500")]})

    with serve(mounted(Seen(), talk)) as srv, client() as c:
        with pytest.raises(WebSocketHandshakeError) as info, c.websocket(address(srv)):
            pass
    status = {"close": 403, "response": 401, "parts": 401}.get(how, 500)
    assert info.value.status_code == status
    assert bool(errors_logged(caplog)) is (status == 500)


def test_an_encoded_slash_does_not_lead_past_another_mount(serve: Any) -> None:
    seen = Seen()
    app = Application()
    lifespan = ASGIConfig(lifespan=Lifespan.OFF)

    async def asgi(scope: Scope, receive: Receive, send: Send) -> None:
        seen.scope = scope
        await echo(scope, receive, send)

    mount_asgi(app, asgi, "/lan", config=lifespan, networks=["192.0.2.0/24"])
    mount_asgi(app, asgi, config=lifespan)
    with serve(app) as srv, client() as c:
        for path, status in (("/lan/x", 403), ("/lan%2Fx", 404)):
            with pytest.raises(WebSocketHandshakeError) as info, c.websocket(address(srv, path)):
                pass
            assert info.value.status_code == status
        with c.websocket(address(srv, "/a%2Fb")) as ws:  # no other mount has it
            ws.send_text("hi")
            assert ws.receive_text() == "hi"
    assert seen.scope["path"] == "/a/b"


def test_a_refusal_that_fails_ends_a_waiting_receive(serve: Any) -> None:
    """A hook of the server's application raises: nobody will answer the handshake any more."""
    told: list[str] = []

    async def hook(_request: Request, response: StreamResponse) -> None:
        if response.status == 403:
            raise LookupError("a hook failed")

    async def talk(scope: Scope, receive: Receive, send: Send) -> None:
        await receive()

        async def listen() -> None:
            told.append((await receive())["type"])

        listening = asyncio.create_task(listen())
        await asyncio.sleep(0)
        with pytest.raises(LookupError):
            await send({"type": "websocket.close"})
        await asyncio.wait_for(listening, 1)

    seen = Seen()
    app = mounted(seen, talk)
    app.on_response_prepare.append(hook)
    with serve(app) as srv, client() as c:
        with pytest.raises(WebSocketHandshakeError), c.websocket(address(srv)):
            pass
        assert seen.over.wait(WAIT)
    assert told == ["websocket.disconnect"]
    assert seen.errors == []


def test_an_origin_that_is_not_allowed(serve: Any, caplog: pytest.LogCaptureFixture) -> None:
    """The server's own rule: the application is told that nobody is there, and the client gets the 403."""
    seen = Seen()

    async def talk(scope: Scope, receive: Receive, send: Send) -> None:
        await receive()
        with pytest.raises(OSError, match="closed"):
            await send({"type": "websocket.accept"})
        assert (await receive())["code"] == 1006
        await send({"type": "websocket.send", "text": "x"})

    config = WebSocketConfig(allowed_origins={"https://app.example"})
    with serve(mounted(seen, talk), websocket=config) as srv, client() as c:
        with pytest.raises(WebSocketHandshakeError) as info:
            c.websocket(address(srv), headers={"Origin": "https://evil.example"}).__enter__()
    assert info.value.status_code == 403
    assert [type(e) for e in seen.errors] == [ConnectionResetError]
    assert errors_logged(caplog) == []


@pytest.mark.parametrize(
    ("message", "code"),
    [
        ({}, 1000),
        ({"code": 4001, "reason": "bye"}, 4001),
        ({"code": 1005}, 1000),
        ({"code": 1006, "reason": None}, 1011),
    ],
)
def test_the_application_closes(serve: Any, message: Message, code: int) -> None:
    async def then(scope: Scope, receive: Receive, send: Send) -> None:
        await send({"type": "websocket.close", **message})
        assert (await receive())["type"] == "websocket.disconnect"
        with pytest.raises(RuntimeError, match="a message after"):
            await send({"type": "websocket.send", "text": "x"})
        with pytest.raises(RuntimeError, match="twice"):
            await send({"type": "websocket.close"})

    seen = Seen()
    with serve(mounted(seen, accepting(then))) as srv, client() as c, c.websocket(address(srv)) as ws:
        end = ws.receive()
        assert (end.type, end.close_code) == (WSMsgType.CLOSE, code)
        assert end.reason == (message.get("reason") or "")
        ws.close()
        assert seen.over.wait(WAIT)
    assert seen.errors == []


def test_a_close_without_a_code(serve: Any) -> None:
    async def then(scope: Scope, receive: Receive, send: Send) -> None:
        with pytest.raises(TypeError):
            await send({"type": "websocket.close", "code": "1000"})
        await send({"type": "websocket.close", "code": None, "reason": None})

    with serve(mounted(Seen(), accepting(then))) as srv, client() as c:
        with c.websocket(address(srv)) as ws:
            assert ws.receive().close_code == 1000


def test_a_disconnect_is_told_as_often_as_asked(serve: Any) -> None:
    seen = Seen()

    async def then(scope: Scope, receive: Receive, send: Send) -> None:
        for _ in range(20):
            assert (await receive())["type"] == "websocket.disconnect"

    with serve(mounted(seen, accepting(then))) as srv, client() as c:
        with c.websocket(address(srv)) as ws:
            ws.close(4001, "bye")
        assert seen.over.wait(WAIT)
    assert seen.errors == []
    assert seen.messages[-20:] == [{"type": "websocket.disconnect", "code": 4001, "reason": "bye"}] * 20


def test_a_wrong_close_code_can_be_corrected(serve: Any) -> None:
    async def then(scope: Scope, receive: Receive, send: Send) -> None:
        with pytest.raises(ValueError, match="close code"):
            await send({"type": "websocket.close", "code": 99})
        await send({"type": "websocket.close", "code": 1008})

    with serve(mounted(Seen(), accepting(then))) as srv, client() as c:
        with c.websocket(address(srv)) as ws:
            assert ws.receive().close_code == 1008


def test_an_error_closes_with_1011(serve: Any, caplog: pytest.LogCaptureFixture) -> None:
    async def then(scope: Scope, receive: Receive, send: Send) -> None:
        raise LookupError("a bug")

    with serve(mounted(Seen(), accepting(then))) as srv, client() as c:
        with c.websocket(address(srv)) as ws:
            assert ws.receive().close_code == 1011
    assert len(errors_logged(caplog)) == 1


@pytest.mark.parametrize("wrapped", [False, True])
def test_sending_to_a_client_that_left(serve: Any, caplog: pytest.LogCaptureFixture, wrapped: bool) -> None:
    """An OSError, as ASGI says. Let pass, also as the error that a framework makes of it, it is no bug."""

    async def then(scope: Scope, receive: Receive, send: Send) -> None:
        while (await receive())["type"] != "websocket.disconnect":
            pass
        try:
            while True:
                await send({"type": "websocket.send", "text": "x"})
        except OSError:
            if wrapped:
                raise LookupError("disconnected")  # noqa: B904
            raise

    seen = Seen()
    with serve(mounted(seen, accepting(then))) as srv, client() as c:
        with c.websocket(address(srv)) as ws:
            ws.abort()
        assert seen.over.wait(WAIT)
    assert seen.messages[-1]["code"] == 1006
    assert len(seen.errors) == 1
    assert errors_logged(caplog) == []


def test_a_client_that_leaves_during_the_handshake(serve: Any, caplog: pytest.LogCaptureFixture) -> None:
    entered = threading.Event()

    async def talk(scope: Scope, receive: Receive, send: Send) -> None:
        await receive()
        entered.set()
        assert (await receive())["type"] == "websocket.disconnect"

    seen = Seen()
    with serve(mounted(seen, talk)) as srv:
        with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=WAIT) as sock:
            sock.sendall(
                b"GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            )
            assert entered.wait(WAIT)
        assert seen.over.wait(WAIT)
    assert seen.errors == []
    assert errors_logged(caplog) == []


def test_receiving_while_another_task_accepts(serve: Any) -> None:
    async def talk(scope: Scope, receive: Receive, send: Send) -> None:
        await receive()
        listener = asyncio.ensure_future(receive())
        await asyncio.sleep(0.05)
        await send({"type": "websocket.accept"})
        message = await listener
        await send({"type": "websocket.send", "text": message["text"]})

    with serve(mounted(Seen(), talk)) as srv, client() as c, c.websocket(address(srv)) as ws:
        ws.send_text("early")
        assert ws.receive_text() == "early"


@pytest.mark.parametrize("how", ["close", "origin", "response"])
def test_receiving_while_another_task_refuses(serve: Any, how: str) -> None:
    """The client has its answer while the application goes on, and the task that waits is told."""
    seen = Seen()
    go_on = threading.Event()

    async def talk(scope: Scope, receive: Receive, send: Send) -> None:
        await receive()
        listener = asyncio.ensure_future(receive())
        await asyncio.sleep(0.05)
        if how == "close":
            await send({"type": "websocket.close"})
        elif how == "response":
            await send({"type": "websocket.http.response.start", "status": 403})
            await send({"type": "websocket.http.response.body", "body": b"no"})
        else:
            with pytest.raises(OSError, match="closed"):
                await send({"type": "websocket.accept"})
        assert (await asyncio.wait_for(listener, WAIT))["code"] == 1006
        if how != "origin":  # that is the server's own answer, once the application returned
            assert await asyncio.to_thread(go_on.wait, WAIT)

    config = WebSocketConfig(allowed_origins={"https://app.example"} if how == "origin" else None)
    with serve(mounted(seen, talk), websocket=config) as srv, client() as c:
        with pytest.raises(WebSocketHandshakeError) as info:
            c.websocket(address(srv), headers={"Origin": "https://evil.example"}).__enter__()
        go_on.set()
        assert seen.over.wait(WAIT)
    assert info.value.status_code == 403
    assert seen.errors == []


def test_a_client_that_leaves_during_a_streamed_refusal(serve: Any, caplog: pytest.LogCaptureFixture) -> None:
    seen = Seen()
    started = threading.Event()

    async def talk(scope: Scope, receive: Receive, send: Send) -> None:
        await receive()
        await send({"type": "websocket.http.response.start", "status": 401})
        await send({"type": "websocket.http.response.body", "body": b"part", "more_body": True})
        started.set()
        assert (await receive())["type"] == "websocket.disconnect"
        await send({"type": "websocket.http.response.body", "body": b"rest"})

    with serve(mounted(seen, talk)) as srv:
        with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=WAIT) as sock:
            sock.sendall(
                b"GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
            )
            assert started.wait(WAIT)
        assert seen.over.wait(WAIT)
    assert [type(e) for e in seen.errors] == [ConnectionResetError]
    assert errors_logged(caplog) == []


@pytest.mark.parametrize(
    "messages",
    [
        [{"type": "websocket.send", "text": "x"}],
        [{"type": "websocket.accept"}, {"type": "websocket.accept"}],
        [{"type": "websocket.close"}, {"type": "websocket.accept"}],
        [{"type": "websocket.close"}, {"type": "websocket.http.response.start", "status": 200}],
        [{"type": "websocket.http.response.start", "status": 200}, {"type": "websocket.accept"}],
        [{"type": "websocket.http.response.start", "status": 200}, {"type": "websocket.close"}],
        [{"type": "http.response.start", "status": 200}],
    ],
)
def test_messages_out_of_order(serve: Any, messages: list[Message]) -> None:
    async def talk(scope: Scope, receive: Receive, send: Send) -> None:
        await receive()
        *first, last = messages
        for message in first:
            await send(message)
        with pytest.raises(RuntimeError, match="ASGI"):
            await send(last)
        raise LookupError("end")

    seen = Seen()
    with serve(mounted(seen, talk)) as srv, client() as c:
        with pytest.raises(WirehawkError), c.websocket(address(srv)) as ws:
            ws.receive_text()
        assert seen.over.wait(WAIT)
    assert [type(e) for e in seen.errors] == [LookupError]


def test_two_receives_at_once(serve: Any) -> None:
    async def then(scope: Scope, receive: Receive, send: Send) -> None:
        first = asyncio.ensure_future(receive())
        await asyncio.sleep(0.05)
        with pytest.raises(RuntimeError, match="receive"):
            await receive()
        await send({"type": "websocket.send", "text": "go"})
        await first

    seen = Seen()
    with serve(mounted(seen, accepting(then))) as srv, client() as c:
        with c.websocket(address(srv)) as ws:
            assert ws.receive_text() == "go"
            ws.send_text("x")
            assert seen.over.wait(WAIT)
    assert seen.errors == []


def test_frameworks(serve: Any, caplog: pytest.LogCaptureFixture) -> None:
    starlette = pytest.importorskip("starlette.applications")
    quart = pytest.importorskip("quart")
    from starlette.responses import PlainTextResponse
    from starlette.routing import WebSocketRoute
    from starlette.websockets import WebSocket, WebSocketDisconnect

    left = threading.Event()

    async def chat(ws: WebSocket) -> None:
        if "token" not in ws.query_params:
            await ws.send_denial_response(PlainTextResponse("log in", 401))
            return
        await ws.accept(subprotocol="json")
        try:
            while True:
                await ws.send_json({"got": await ws.receive_json()})
        except WebSocketDisconnect as exc:
            assert exc.code == 1001
            left.set()

    other = quart.Quart(__name__)

    @other.websocket("/ws")
    async def quart_chat() -> None:
        while True:
            await quart.websocket.send(await quart.websocket.receive())

    app = Application()
    mount_asgi(app, starlette.Starlette(routes=[WebSocketRoute("/chat", chat)]), "/star")
    mount_asgi(app, other, "/quart")
    with serve(app) as srv, client() as c:
        with pytest.raises(WebSocketHandshakeError) as info, c.websocket(address(srv, "/star/chat")):
            pass
        assert info.value.status_code == 401
        with c.websocket(address(srv, "/star/chat?token=1"), subprotocols=["json"]) as ws:
            assert ws.subprotocol == "json"
            ws.send_text(json.dumps([1]))
            assert ws.receive_json() == {"got": [1]}
            ws.close(1001)
        assert left.wait(WAIT)
        with c.websocket(address(srv, "/quart/ws")) as ws:
            ws.send_text("hi")
            assert ws.receive_text() == "hi"
    assert errors_logged(caplog) == []
