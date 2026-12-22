"""Dispatch: route decorators, middlewares (async + threaded), lifecycle hooks, error handling, access log."""

from __future__ import annotations

import logging
import socket
import subprocess
import sys
import textwrap

import pytest
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient
from wirehawk.json import JSONCodec, JSONEncodeError
from wirehawk.web import (
    AccessLogConfig,
    Application,
    AsyncMiddleware,
    AsyncRequest,
    ExecutionMode,
    HTTPForbidden,
    Response,
    RouteTableDef,
    ServerConfig,
    SyncMiddleware,
    SyncRequest,
    WSMsgType,
    json_response,
    log_safe,
)

CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)


def method_app(sync: bool) -> Application:
    app = Application()

    def make(tag: str):
        if sync:

            def h(request: SyncRequest) -> Response:
                return Response(text=f"{tag}:{request.method}:{request.read().decode()}")

        else:

            async def h(request: AsyncRequest) -> Response:
                return Response(text=f"{tag}:{request.method}:{(await request.read()).decode()}")

        return h

    app.get("/r")(make("get"))
    app.post("/r")(make("post"))
    app.put("/r")(make("put"))
    app.patch("/r")(make("patch"))
    app.delete("/r")(make("delete"))
    app.route("OPTIONS", "/r")(make("options"))
    app.route("*", "/any")(make("any"))
    return app


@pytest.mark.parametrize(
    ("sync", "mode"),
    [(False, ExecutionMode.AUTO), (True, ExecutionMode.AUTO), (True, ExecutionMode.THREADED)],
    ids=["async", "sync-auto", "sync-threaded"],
)
def test_route_decorators_for_every_method(serve, sync, mode):
    with serve(method_app(sync), mode=mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get("/r").text == "get:GET:"
        assert c.post("/r", content=b"b").text == "post:POST:b"
        assert c.put("/r", content=b"b").text == "put:PUT:b"
        assert c.patch("/r", content=b"b").text == "patch:PATCH:b"
        assert c.delete("/r").text == "delete:DELETE:"
        assert c.options("/r").text == "options:OPTIONS:"
        r = c.head("/r")  # HEAD falls back to the GET handler (body "get:HEAD:" is dropped)
        assert (r.status_code, r.content, r.headers["content-length"]) == (200, b"", "9")
        assert c.request("TRACE", "/any").text == "any:TRACE:"
        r = c.request("TRACE", "/r")
        assert r.status_code == 405
        assert set(r.headers["allow"].split(", ")) == {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
        assert c.get("/missing").status_code == 404


def test_websocket_decorator_registers_get_and_connect():
    app = Application()

    @app.websocket("/ws", name="ws")
    async def ws(request: AsyncRequest) -> None:
        return None

    assert sorted(r.method for r in app.router) == ["CONNECT", "GET"]
    assert app.url_for("ws") == "/ws"


@pytest.mark.parametrize("kind", ["app", "table"])
def test_route_decorators_are_symmetric(kind):
    """Application and RouteTableDef offer the same decorators, all returning the handler unchanged."""
    app = Application()
    target = app if kind == "app" else RouteTableDef()

    async def h(request: AsyncRequest) -> Response:
        return Response()

    for verb in ("get", "head", "post", "put", "patch", "delete", "options"):
        assert getattr(target, verb)(f"/{verb}")(h) is h
    assert target.view("/view", name="v")(h) is h
    assert target.websocket("/ws", name="ws")(h) is h
    assert target.route("TRACE", "/trace")(h) is h
    if isinstance(target, RouteTableDef):
        app.add_routes(target)
    assert sorted((r.method, r.path) for r in app.router) == [
        ("*", "/view"),
        ("CONNECT", "/ws"),
        ("DELETE", "/delete"),
        ("GET", "/get"),
        ("GET", "/ws"),
        ("HEAD", "/head"),
        ("OPTIONS", "/options"),
        ("PATCH", "/patch"),
        ("POST", "/post"),
        ("PUT", "/put"),
        ("TRACE", "/trace"),
    ]
    assert app.url_for("v") == "/view" and app.url_for("ws") == "/ws"


def test_lifecycle_hooks_run_with_server(serve):
    app = Application()
    events: list[str] = []

    async def startup(a: Application) -> None:
        a["db"] = "connected"
        events.append("startup")

    app.on_startup.append(startup)
    app.on_shutdown.append(lambda a: events.append("shutdown"))
    app.on_cleanup.append(lambda a: events.append("cleanup"))

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        return Response(text=request.app["db"])

    with serve(app) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get("/").text == "connected"
        assert events == ["startup"]
    assert events == ["startup", "shutdown", "cleanup"]


def test_lifecycle_hooks_threaded(serve):
    app = Application()
    events: list[str] = []
    app.on_startup.append(lambda a: events.append("startup"))
    app.on_shutdown.append(lambda a: events.append("shutdown"))
    app.on_cleanup.append(lambda a: events.append("cleanup"))
    app.get("/")(lambda request: Response(text="t"))
    with serve(app, mode=ExecutionMode.THREADED) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get("/").text == "t"
    assert events == ["startup", "shutdown", "cleanup"]


# ------------------------------------------------------------------ middlewares
async def test_async_middlewares_order_short_circuit_and_unmatched(serve):
    order: list[str] = []

    class Outer(AsyncMiddleware):
        async def __call__(self, request, handler):
            order.append("outer>")
            if request.path == "/deny":
                raise HTTPForbidden(text="denied")
            resp = await handler(request)
            order.append("<outer")
            resp.headers["X-Outer"] = "1"
            return resp

    async def inner(request, handler):
        order.append("inner>")
        request.state["user"] = "alice"
        resp = await handler(request)
        order.append("<inner")
        return resp

    app = Application(middlewares=[Outer(), inner])

    @app.get("/a")
    async def a(request: AsyncRequest) -> Response:
        order.append("handler")
        return Response(text=request.state["user"])

    @app.get("/s")
    def s(request: SyncRequest) -> Response:
        return Response(text="sync:" + request.state["user"])

    @app.post("/only-post")
    async def only_post(request: AsyncRequest) -> Response:
        return Response(text="p")

    with serve(app) as srv:
        async with AsyncClient(config=CFG, base_url=srv.url()) as c:
            r = await c.get("/a")
            assert (r.text, r.headers["x-outer"]) == ("alice", "1")
            assert order == ["outer>", "inner>", "handler", "<inner", "<outer"]
            assert (await c.get("/s")).text == "sync:alice"
            r = await c.get("/deny")
            assert (r.status_code, r.text) == (403, "denied")
            r = await c.get("/only-post")  # unmatched inside the middleware chain -> 405
            assert (r.status_code, r.headers["allow"]) == (405, "POST")
            assert (await c.get("/nothing")).status_code == 404


def test_threaded_sync_middlewares(serve):
    seen: list[str] = []

    class Tag(SyncMiddleware):
        def __call__(self, request, handler):
            seen.append(request.path)
            resp = handler(request)
            resp.headers["X-Tag"] = "t"
            return resp

    def timing(request, handler):
        request.state["mw"] = "plain"
        return handler(request)

    app = Application(middlewares=[Tag(), timing])

    @app.get("/")
    def index(request: SyncRequest) -> Response:
        return Response(text=request.state["mw"])

    @app.post("/p")
    def p(request: SyncRequest) -> Response:
        return Response(text="p")

    with serve(app, mode=ExecutionMode.THREADED) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        r = c.get("/")
        assert (r.text, r.headers["x-tag"]) == ("plain", "t")
        assert c.get("/missing").status_code == 404
        r = c.get("/p")
        assert (r.status_code, r.headers["allow"]) == (405, "POST")
    assert seen == ["/", "/missing", "/p"]


@pytest.mark.parametrize(
    ("mode", "mw", "message"),
    [
        (ExecutionMode.AUTO, lambda request, handler: handler(request), "async mode needs async middlewares"),
        (ExecutionMode.THREADED, None, "threaded mode needs blocking middlewares"),
    ],
)
def test_middleware_kind_must_match_mode(serve, mode, mw, message):
    async def amw(request, handler):
        return await handler(request)

    app = Application(middlewares=[mw or amw])
    app.get("/")(lambda request: Response())
    with pytest.raises(TypeError, match=message), serve(app, mode=mode):
        pass


# ------------------------------------------------------------------ errors
def error_app() -> Application:
    app = Application()

    @app.get("/a/none")
    async def a_none(request: AsyncRequest) -> None:
        return None

    @app.get("/a/str")
    async def a_str(request: AsyncRequest) -> str:
        return "not a response"

    @app.get("/a/boom")
    async def a_boom(request: AsyncRequest) -> Response:
        raise ValueError("async secret")

    @app.get("/s/none")
    def s_none(request: SyncRequest) -> None:
        return None

    @app.get("/s/str")
    def s_str(request: SyncRequest) -> dict:
        return {"a": 1}

    @app.get("/s/boom")
    def s_boom(request: SyncRequest) -> Response:
        raise ValueError("sync secret")

    @app.get("/s/http")
    def s_http(request: SyncRequest) -> Response:
        raise HTTPForbidden(text="no", headers={"X-Why": "policy"})

    return app


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
@pytest.mark.parametrize("debug", [False, True])
def test_handler_errors_become_500(serve, caplog, mode, debug):
    app = error_app()
    sides = ["s"] if mode is ExecutionMode.THREADED else ["a", "s"]
    if mode is ExecutionMode.THREADED:
        app = Application()
        for route in error_app().router:
            if not route.is_async:
                app.add_route(route.method, route.path, route.handler)
    with caplog.at_level(logging.ERROR, logger="wirehawk.web"):
        with serve(app, mode=mode, debug=debug) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
            for side in sides:
                for path, detail in (("none", "returned None"), ("str", "expected a Response"), ("boom", "secret")):
                    r = c.get(f"/{side}/{path}")
                    assert r.status_code == 500, path
                    if debug:
                        assert "Traceback" in r.text and detail in r.text
                    else:
                        assert r.text == "500: Internal Server Error"
            r = c.get("/s/http")
            assert (r.status_code, r.text, r.headers["x-why"]) == (403, "no", "policy")
    logged = [rec.getMessage() for rec in caplog.records if rec.name == "wirehawk.web"]
    assert sum(m.startswith("Error handling GET /") for m in logged) == 3 * len(sides)


@pytest.mark.parametrize("scenario", ["async-midstream", "sync-midstream", "explicit-abort"])
def test_abort_after_response_started_does_not_crash_process(scenario):
    script = textwrap.dedent(
        """
        import asyncio, socket, sys
        from wirehawk.web import Application, AsyncServer, ListenConfig, ServerConfig, StreamResponse

        app = Application()
        scenario = sys.argv[1]

        @app.get("/a")
        async def a(request):
            if scenario == "explicit-abort":
                request._channel.abort()
                return None
            resp = AsyncStreamResponse()
            await resp.prepare(request)
            await resp.write(b"partial")
            raise RuntimeError("fail mid-stream")

        @app.get("/s")
        def s(request):
            def body():
                yield b"partial"
                raise RuntimeError("fail mid-stream")
            return StreamResponse(content=body())

        async def main():
            srv = AsyncServer(app, ServerConfig(listen=(ListenConfig(host="127.0.0.1", port=0),)))
            await srv.start()
            port = srv.addresses[0].port
            path = "/s" if scenario == "sync-midstream" else "/a"

            def fetch():
                with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                    s.sendall(f"GET {path} HTTP/1.1\\r\\nHost: x\\r\\nConnection: close\\r\\n\\r\\n".encode())
                    out = b""
                    while d := s.recv(65536):
                        out += d
                    return out

            out = await asyncio.to_thread(fetch)
            await srv.stop()
            print("clean", len(out))

        asyncio.run(main())
        """
    )
    proc = subprocess.run(
        [sys.executable, "-c", script, scenario], check=False, capture_output=True, text=True, timeout=10
    )
    assert proc.returncode == 0, proc.stderr[-500:]
    assert proc.stdout.startswith("clean")


# ------------------------------------------------------------------ websocket handler failures / access log
def ws_fail_app() -> Application:
    app = Application()

    @app.websocket("/a")
    async def a(request: AsyncRequest) -> None:
        ws = await request.websocket()
        await ws.send_text("hello")
        raise RuntimeError("async ws handler failed")

    @app.websocket("/s")
    def s(request: SyncRequest) -> None:
        ws = request.websocket()
        ws.send_text("hello")
        raise RuntimeError("sync ws handler failed")

    @app.websocket("/ok")
    async def ok(request: AsyncRequest) -> None:
        ws = await request.websocket()
        await ws.close()

    @app.get("/plain")
    async def plain(request: AsyncRequest) -> Response:
        return json_response({"ok": True})

    return app


def test_websocket_handler_failure_is_logged_not_answered(serve, caplog):
    with caplog.at_level(logging.ERROR, logger="wirehawk.web"):
        with serve(ws_fail_app()) as srv, SyncClient(config=ClientConfig(trust_env=False)) as c:
            base = srv.url().replace("http", "ws")
            for side in ("a", "s"):
                ws = c.websocket(f"{base}/{side}")
                assert ws.receive_text() == "hello"
                ws.abort()
    # Logged once per failure (the server stop above waits for the handlers to finish).
    failures = [r for r in caplog.records if r.getMessage() == "WebSocket handler failed"]
    assert sorted(str(r.exc_info[1]) for r in failures) == ["async ws handler failed", "sync ws handler failed"]
    assert not any(r.getMessage().startswith("Error handling") for r in caplog.records)


def _ws_handshake(port: int, path: str) -> tuple[socket.socket, bytes]:
    """Upgrade a raw socket; returns it with any frame bytes read past the 101 head."""
    s = socket.create_connection(("127.0.0.1", port), timeout=2)
    s.sendall(
        f"GET {path} HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n".encode()
    )
    buf = b""
    while b"\r\n\r\n" not in buf:
        buf += s.recv(4096)
    head, _, rest = buf.partition(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 101"), head
    # The first frames can arrive in the same read as the 101 head: keep them.
    return s, rest


@pytest.mark.parametrize(("path", "code"), [("/a", 1011), ("/s", 1011), ("/leak", 1000)])
def test_websocket_closed_when_handler_exits(serve, path, code):
    app = ws_fail_app()

    @app.websocket("/leak")
    async def leak(request: AsyncRequest) -> None:
        ws = await request.websocket()
        await ws.send_text("hello")

    with serve(app) as srv:
        s, data = _ws_handshake(srv.server.addresses[0].port, path)
        with s:
            s.settimeout(0.5)  # bounded wait for the close frame / EOF that should follow "hello"
            chunk = b"?"
            try:
                while len(data) < 9:  # 7-byte "hello" frame + at least a 2-byte close frame header
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            except TimeoutError:
                pass
            assert data[:7] == b"\x81\x05hello"
            assert len(data) > 7 or chunk == b"", "connection left open after the handler exited"
            # close frame: 1011 when the handler raised, 1000 when it returned without closing
            assert data[7:11] == b"\x88\x02" + code.to_bytes(2, "big")


@pytest.mark.parametrize(("path", "code"), [("/a", 1011), ("/s", 1011)])
def test_websocket_closed_when_handler_behind_middleware_exits(serve, path, code):
    app = ws_fail_app()

    async def passthrough(request, handler):
        return await handler(request)

    app.middlewares.append(passthrough)
    with serve(app) as srv:
        s, data = _ws_handshake(srv.server.addresses[0].port, path)
        with s:
            s.settimeout(2)
            while len(data) < 11 and (chunk := s.recv(4096)):
                data += chunk
        assert data[:11] == b"\x81\x05hello\x88\x02" + code.to_bytes(2, "big")


def test_access_log(serve, caplog):
    app = ws_fail_app()

    @app.get("/sync")
    def sync(request: SyncRequest) -> Response:
        return Response(status=204)

    with caplog.at_level(logging.INFO, logger="wirehawk.access"):
        with (
            serve(app, access_log=AccessLogConfig(enabled=True)) as srv,
            SyncClient(config=ClientConfig(trust_env=False)) as c,
        ):
            assert c.get(srv.url() + "/plain?q=1").status_code == 200
            assert c.get(srv.url() + "/sync").status_code == 204
            assert c.get(srv.url() + "/missing").status_code == 404  # no-route fast path: logged too
            with c.websocket(srv.url().replace("http", "ws") + "/ok") as ws:
                assert ws.receive().type is WSMsgType.CLOSE
    lines = sorted(r.getMessage() for r in caplog.records if r.name == "wirehawk.access")
    assert len(lines) == 4, lines
    expected = [("/missing", 404), ("/ok", 101), ("/plain", 200), ("/sync", 204)]
    for line, (path, status) in zip(lines, expected, strict=True):
        assert line.startswith(f'127.0.0.1 "GET {path} HTTP/1.1" {status} '), line
        assert line.endswith("ms")
    assert all(r.levelno == logging.INFO for r in caplog.records if r.name == "wirehawk.access")


@pytest.mark.parametrize(
    ("raw", "logged"),
    [
        ("/plain/path?q=1", "/plain/path?q=1"),
        ('/a"b\\c', '/a\\"b\\\\c'),
        ("/a\x1b[31mred", "/a\\x1b[31mred"),
        ("/a\r\nforged 200", "/a\\x0d\\x0aforged 200"),
        ("/del\x7f/c1\x85\x9b", "/del\\x7f/c1\\x85\\x9b"),
        ("/caf\u00e9/\u2028\u00a0", "/caf\u00e9/\\u2028\\xa0"),
        ("/bad\udcff/\U000e0001", "/bad\\udcff/\\U000e0001"),
    ],
)
def test_log_safe_escapes_request_paths(raw, logged):
    assert log_safe(raw) == logged


def test_access_log_escapes_and_error_log_omits_the_path(serve, caplog):
    app = Application()

    @app.get("/{tail:.*}")
    async def boom(request: AsyncRequest) -> Response:
        raise RuntimeError("boom")

    with caplog.at_level(logging.INFO), serve(app, access_log=AccessLogConfig(enabled=True)) as srv:
        with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port)) as s:
            s.settimeout(5)
            s.sendall(b'GET /x"y\\z HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n')
            while s.recv(4096):
                pass
    messages = [r.getMessage() for r in caplog.records if r.name in ("wirehawk.access", "wirehawk.web")]
    assert any(m.startswith('127.0.0.1 "GET /x\\"y\\\\z HTTP/1.1" 500 ') for m in messages), messages
    assert "Error handling GET /{tail:.*}" in messages


class _Point:
    def __init__(self, x: int) -> None:
        self.x = x


def _codec_app() -> Application:
    """``json_response`` without ``codec=`` must use ``ServerConfig.json`` (it can encode _Point)."""
    app = Application(config=ServerConfig(json=JSONCodec(default=lambda o: {"x": o.x})))

    @app.get("/async")
    async def handle_async(request: AsyncRequest) -> Response:
        return json_response(_Point(1))

    @app.get("/sync")
    def handle_sync(request: SyncRequest) -> Response:
        return json_response(_Point(2))

    @app.get("/explicit")
    async def explicit(request: AsyncRequest) -> Response:
        return json_response([3], codec=JSONCodec())

    return app


@pytest.mark.parametrize(
    ("mode", "middleware", "paths"),
    [
        (ExecutionMode.AUTO, False, ["/async", "/sync", "/explicit"]),
        (ExecutionMode.AUTO, True, ["/async", "/sync", "/explicit"]),
        (ExecutionMode.THREADED, False, ["/sync"]),
    ],
    ids=["auto", "auto-middleware", "threaded"],
)
def test_json_response_uses_the_app_codec(serve, mode, middleware, paths):
    app = _codec_app()
    if middleware:

        async def passthrough(request, handler):
            return await handler(request)

        app.middlewares.append(passthrough)
    if mode is ExecutionMode.THREADED:
        app = Application(config=app.config)
        app.get("/sync")(lambda request: json_response(_Point(2)))
    expected = {"/async": {"x": 1}, "/sync": {"x": 2}, "/explicit": [3]}
    with serve(app, mode=mode) as srv, SyncClient(CFG, base_url=srv.url()) as c:
        for path in paths:
            r = c.get(path)
            assert (r.status_code, r.json()) == (200, expected[path]), path


def test_json_response_outside_a_request_uses_the_default_codec():
    assert json_response({"a": 1}).body == b'{"a":1}'
    with pytest.raises(JSONEncodeError):
        json_response(_Point(1))
