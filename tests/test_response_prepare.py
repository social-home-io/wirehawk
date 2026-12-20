"""``Application.on_response_prepare``: a hook on every response, right before its head is sent."""

from __future__ import annotations

import asyncio
import gzip
import logging
import socket
import threading
from pathlib import Path

import pytest
from wirehawk.client import AsyncClient, Client, ClientConfig, HTTPVersion
from wirehawk.web import (
    Application,
    BaseRequest,
    CompressionConfig,
    ExecutionMode,
    FileResponse,
    HTTPConflict,
    HTTPForbidden,
    Request,
    Response,
    ServerConfig,
    ServerLimits,
    StreamResponse,
    SyncRequest,
)

CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)
BIG = 300 * 1024 + 7  # above FileResponse.INLINE_LIMIT: streamed in chunks


def raw_request(port: int, data: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(data)
        out = b""
        while chunk := s.recv(65536):
            out += chunk
    return out


class Recorder:
    """An async hook (``async_hook``) and a plain one (``sync_hook``) recording what they saw."""

    def __init__(self) -> None:
        self.seen: list[tuple[str, str, int, str]] = []  # (kind, request type, status, path)
        self.lock = threading.Lock()

    def _record(self, kind: str, request: BaseRequest, response: StreamResponse) -> None:
        assert not response.prepared  # nothing was sent yet
        with self.lock:
            self.seen.append((kind, type(request).__name__, response.status, request.path))

    async def async_hook(self, request: BaseRequest, response: StreamResponse) -> None:
        self._record("async", request, response)
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers["X-Async-Hook"] = str(response.status)

    def sync_hook(self, request: BaseRequest, response: StreamResponse) -> None:
        self._record("sync", request, response)
        response.headers["X-Sync-Hook"] = response.headers.get("content-type", "-")


def hooked(app: Application) -> Recorder:
    rec = Recorder()
    app.on_response_prepare.append(rec.async_hook)
    app.on_response_prepare.append(rec.sync_hook)
    return rec


def route_app(files: Path | None = None) -> Application:
    app = Application()

    @app.get("/async")
    async def a(request: Request) -> Response:
        return Response(text="a", headers={"X-Frame-Options": "SAMEORIGIN"})

    @app.get("/sync")
    def s(request: SyncRequest) -> Response:
        return Response(text="s")

    @app.get("/stream")
    async def stream(request: Request) -> StreamResponse:
        resp = StreamResponse(content_type="text/event-stream")
        await resp.prepare(request)
        # The hooks ran inside prepare(): their headers are already on the wire.
        assert resp.headers["X-Sync-Hook"] == "text/event-stream"
        await resp.write(b"chunk")
        await resp.write_eof()
        return resp

    @app.get("/iter")
    async def iter_(request: Request) -> StreamResponse:
        return StreamResponse(content=[b"i", b"j"], content_type="text/plain")

    @app.get("/sync-iter")
    def sync_iter(request: SyncRequest) -> StreamResponse:
        return StreamResponse(content=[b"k"], content_type="text/x-sync")

    @app.get("/boom")
    async def boom(request: Request) -> Response:
        raise RuntimeError("handler failed")

    @app.get("/sync-boom")
    def sync_boom(request: SyncRequest) -> Response:
        raise RuntimeError("handler failed")

    @app.get("/teapot")
    async def teapot(request: Request) -> Response:
        raise HTTPConflict()

    @app.post("/only-post")
    async def only_post(request: Request) -> Response:
        return Response(text="post")

    if files is not None:

        @app.get("/file/{name}")
        async def file(request: Request) -> FileResponse:
            return FileResponse(files / request.match_info["name"])

        @app.get("/sync-file/{name}")
        def sync_file(request: SyncRequest) -> FileResponse:
            return FileResponse(files / request.match_info["name"])

        app.add_static("/static", files)
    return app


@pytest.fixture
def files(tmp_path: Path) -> Path:
    (tmp_path / "small.html").write_text("<p>hi</p>")
    (tmp_path / "big.bin").write_bytes(b"x" * BIG)
    return tmp_path


# ------------------------------------------------------------------ async mode: every response path
@pytest.mark.parametrize("middleware", [False, True], ids=["plain", "middleware"])
async def test_every_response_path_async_mode(serve, files, middleware):
    app = route_app(files)
    if middleware:

        async def passthrough(request: Request, handler):
            return await handler(request)

        app.middlewares.append(passthrough)
    rec = hooked(app)
    with serve(app) as srv:
        base = srv.url()
        async with AsyncClient(config=CFG) as c:
            cases = {
                "/async": 200,
                "/sync": 200,
                "/stream": 200,
                "/iter": 200,
                "/sync-iter": 200,
                "/boom": 500,
                "/sync-boom": 500,
                "/teapot": 409,
                "/missing": 404,
                "/only-post": 405,
                "/file/small.html": 200,
                "/file/big.bin": 200,
                "/file/nope": 404,
                "/sync-file/small.html": 200,
                "/sync-file/big.bin": 200,
                "/static/small.html": 200,
                "/static/big.bin": 200,
                "/static/nope": 404,
            }
            for path, status in cases.items():
                rec.seen.clear()
                r = await c.get(base + path)
                assert r.status_code == status, path
                assert r.headers["x-async-hook"] == str(status), path
                assert "x-sync-hook" in r.headers, path
                # The handler's explicit value wins over the hook's setdefault.
                assert r.headers["x-frame-options"] == ("SAMEORIGIN" if path == "/async" else "DENY"), path
                assert [s[0] for s in rec.seen] == ["async", "sync"], (path, rec.seen)  # once per response
                assert {s[2] for s in rec.seen} == {status}
                assert {s[3] for s in rec.seen} == {path}
            # Sync handlers without middlewares send from a worker thread: hooks get the SyncRequest.
            rec.seen.clear()
            await c.get(base + "/sync")
            assert {s[1] for s in rec.seen} == {"Request" if middleware else "SyncRequest"}
            rec.seen.clear()
            await c.get(base + "/async")
            assert {s[1] for s in rec.seen} == {"Request"}


async def test_file_response_hooks_see_the_final_headers(serve, files):
    app = route_app(files)
    seen: list[dict[str, str | None]] = []

    def hook(request: BaseRequest, response: StreamResponse) -> None:
        seen.append({k: response.headers.get(k) for k in ("content-type", "etag", "content-length", "content-range")})
        seen[-1]["status"] = str(response.status)

    app.on_response_prepare.append(hook)
    with serve(app) as srv:
        base = srv.url()
        async with AsyncClient(config=CFG) as c:
            r = await c.get(base + "/file/small.html")
            assert seen[-1]["content-type"] == "text/html"
            assert seen[-1]["content-length"] == str(len(r.content))
            etag = r.headers["etag"]
            assert seen[-1]["etag"] == etag
            r = await c.get(base + "/file/small.html", headers={"If-None-Match": etag})
            assert r.status_code == 304
            assert seen[-1]["status"] == "304"
            r = await c.get(base + "/sync-file/big.bin", headers={"Range": "bytes=10-19"})
            assert r.status_code == 206
            assert seen[-1]["status"] == "206"
            assert seen[-1]["content-range"] == f"bytes 10-19/{BIG}"
            r = await c.head(base + "/static/small.html")
            assert r.status_code == 200
            assert seen[-1]["content-type"] == "text/html"
            # 416: the error response goes through the hooks too.
            r = await c.get(base + "/file/small.html", headers={"Range": "bytes=999-"})
            assert r.status_code == 416
            assert seen[-1]["status"] == "416"


# ------------------------------------------------------------------ middlewares
async def test_middleware_short_circuits_and_exceptions(serve):
    app = Application()

    @app.get("/x")
    async def x(request: Request) -> Response:
        return Response(text="handler")

    async def guard(request: Request, handler):
        if request.query.get("deny"):
            raise HTTPForbidden()
        if request.query.get("short"):
            return Response(text="short", status=202)
        if request.query.get("stream"):
            resp = StreamResponse()
            await resp.prepare(request)
            await resp.write(b"mw-stream")
            await resp.write_eof()
            return resp
        if request.query.get("crash"):
            raise RuntimeError("middleware failed")
        return await handler(request)

    app.middlewares.append(guard)
    rec = hooked(app)
    with serve(app) as srv:
        async with AsyncClient(config=CFG) as c:
            for query, status in (("deny=1", 403), ("short=1", 202), ("stream=1", 200), ("crash=1", 500), ("", 200)):
                rec.seen.clear()
                r = await c.get(f"{srv.url()}/x?{query}")
                assert r.status_code == status
                assert r.headers["x-async-hook"] == str(status)
                assert [s[0] for s in rec.seen] == ["async", "sync"]


# ------------------------------------------------------------------ threaded mode
def test_every_response_path_threaded_mode(serve, files):
    app = Application()

    @app.get("/ok")
    def ok(request: SyncRequest) -> Response:
        return Response(text="ok")

    @app.get("/iter")
    def iter_(request: SyncRequest) -> StreamResponse:
        return StreamResponse(content=[b"a"], content_type="text/plain")

    @app.get("/boom")
    def boom(request: SyncRequest) -> Response:
        raise RuntimeError("x")

    @app.get("/file")
    def file(request: SyncRequest) -> FileResponse:
        return FileResponse(files / "big.bin")

    def short(request: SyncRequest, handler):
        if request.query.get("short"):
            return Response(text="short", status=202)
        return handler(request)

    app.middlewares.append(short)
    app.add_static("/static", files)
    rec = hooked(app)
    with serve(app, mode=ExecutionMode.THREADED) as srv, Client(config=CFG) as c:
        for path, status in (
            ("/ok", 200),
            ("/iter", 200),
            ("/boom", 500),
            ("/file", 200),
            ("/static/small.html", 200),
            ("/missing", 404),
            ("/ok?short=1", 202),
        ):
            rec.seen.clear()
            r = c.get(srv.url() + path)
            assert r.status_code == status, path
            assert "x-sync-hook" in r.headers
            assert r.headers["x-async-hook"] == str(status)
            assert [(s[0], s[1], s[2]) for s in rec.seen] == [
                ("async", "SyncRequest", status),
                ("sync", "SyncRequest", status),
            ]


def test_threaded_mode_async_hooks_run_on_the_lifecycle_loop(serve):
    app = Application()

    @app.get("/")
    def index(request: SyncRequest) -> Response:
        return Response()

    loops: list[asyncio.AbstractEventLoop] = []

    async def on_startup(app: Application) -> None:
        loops.append(asyncio.get_running_loop())

    async def hook(request: BaseRequest, response: StreamResponse) -> None:
        loops.append(asyncio.get_running_loop())
        await asyncio.sleep(0)
        response.headers["X-Hook"] = "async"

    app.on_startup.append(on_startup)
    app.on_response_prepare.append(hook)
    with serve(app, mode=ExecutionMode.THREADED) as srv, Client(config=CFG) as c:
        assert c.get(srv.url()).headers["x-hook"] == "async"
    assert len(loops) == 2 and loops[0] is loops[1]


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
@pytest.mark.parametrize("handler_kind", ["async", "sync"])
@pytest.mark.parametrize("hook_kind", ["async", "sync"])
def test_sync_and_async_hooks_have_the_same_semantics(serve, mode, handler_kind, hook_kind):
    """Sync/async parity: every hook kind x handler kind x dispatcher gives the same wire result."""
    if mode is ExecutionMode.THREADED and handler_kind == "async":
        pytest.skip("threaded mode serves plain handlers only")
    app = Application()

    if handler_kind == "async":

        @app.get("/")
        async def index(request: Request) -> Response:
            return Response(text="ok", headers={"X-Keep": "handler"})

        @app.get("/fail")
        async def fail(request: Request) -> Response:
            raise RuntimeError("x")

    else:

        @app.get("/")
        def index_sync(request: SyncRequest) -> Response:
            return Response(text="ok", headers={"X-Keep": "handler"})

        @app.get("/fail")
        def fail_sync(request: SyncRequest) -> Response:
            raise RuntimeError("x")

    def apply(request: BaseRequest, response: StreamResponse) -> None:
        response.headers.setdefault("X-Keep", "hook")
        response.headers["X-Status"] = str(response.status)
        if request.query.get("bad") and response.status == 200:
            response.headers["X-Bad"] = "a\r\nInjected: 1"

    if hook_kind == "async":

        async def hook(request: BaseRequest, response: StreamResponse) -> None:
            apply(request, response)

        app.on_response_prepare.append(hook)
    else:
        app.on_response_prepare.append(apply)
    results = []
    with serve(app, mode=mode) as srv, Client(config=CFG) as c:
        for path in ("/", "/fail", "/missing", "/?bad=1"):
            r = c.get(srv.url() + path)
            results.append((r.status_code, r.headers.get("x-keep"), r.headers.get("x-status")))
    assert results == [
        (200, "handler", "200"),
        (500, "hook", "500"),
        (404, "hook", "404"),
        (500, "hook", "500"),  # the invalid header is refused: a clean 500 instead
    ]


# ------------------------------------------------------------------ compression
async def test_hooks_run_before_compression(serve):
    app = Application()
    body = "compress me " * 500

    @app.get("/")
    async def index(request: Request) -> Response:
        return Response(text=body)

    seen = []

    def hook(request: BaseRequest, response: StreamResponse) -> None:
        assert isinstance(response, Response)
        seen.append((len(response.body), response.headers.get("content-encoding")))
        response.headers["Vary"] = "Origin"  # a CORS hook: compression still adds Accept-Encoding

    app.on_response_prepare.append(hook)
    with serve(app, compression=CompressionConfig(enabled=True, codings=("gzip",))) as srv:
        async with AsyncClient(config=CFG) as c:
            r = await c.get(srv.url(), headers={"Accept-Encoding": "gzip"})
    assert seen == [(len(body), None)]
    assert r.headers["content-encoding"] == "gzip"
    assert r.headers["vary"] == "Origin, Accept-Encoding"
    assert r.text == body or gzip.decompress(r.content).decode() == body


# ------------------------------------------------------------------ failing hooks
async def test_failing_hook_answers_500_without_its_changes(serve, caplog):
    app = Application()

    @app.get("/")
    async def index(request: Request) -> Response:
        return Response(text="secret body")

    @app.get("/stream")
    async def stream(request: Request) -> StreamResponse:
        resp = StreamResponse()
        try:
            await resp.prepare(request)
        except RuntimeError as exc:
            assert str(exc) == "hook failed"
        # A response whose hooks failed is never sent half-prepared.
        with pytest.raises(RuntimeError, match="on_response_prepare"):
            await resp.prepare(request)
        raise HTTPForbidden(text="gave up")

    def hook(request: BaseRequest, response: StreamResponse) -> None:
        response.headers["X-Half"] = "1"
        if response.status == 200:
            raise RuntimeError("hook failed")
        response.headers["X-Error-Seen"] = "1"

    app.on_response_prepare.append(hook)
    with caplog.at_level(logging.ERROR, "wirehawk.web"), serve(app) as srv:
        async with AsyncClient(config=CFG) as c:
            r = await c.get(srv.url())
            assert r.status_code == 500
            assert r.text == "500: Internal Server Error"
            assert r.headers["x-error-seen"] == "1"
            r = await c.get(srv.url() + "/stream")
            assert r.status_code == 403
            assert r.text == "gave up"
    assert any("hook failed" in str(rec.exc_info[1]) for rec in caplog.records if rec.exc_info)


async def test_hook_may_answer_with_an_http_exception(serve):
    app = Application()

    @app.get("/")
    async def index(request: Request) -> Response:
        return Response(text="ok")

    async def deny(request: BaseRequest, response: StreamResponse) -> None:
        if response.status == 200 and request.query.get("deny"):
            raise HTTPForbidden(text="denied by hook")

    app.on_response_prepare.append(deny)
    with serve(app) as srv:
        async with AsyncClient(config=CFG) as c:
            assert (await c.get(srv.url())).text == "ok"
            r = await c.get(srv.url() + "/?deny=1")
            assert (r.status_code, r.text) == (403, "denied by hook")


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_hook_failing_on_the_error_response_drops_the_connection(serve, caplog, mode):
    app = Application()

    @app.get("/")
    def index(request: SyncRequest) -> Response:
        return Response(text="ok")

    def hook(request: BaseRequest, response: StreamResponse) -> None:
        raise RuntimeError("always")

    app.on_response_prepare.append(hook)
    with caplog.at_level(logging.ERROR, "wirehawk.web"), serve(app, mode=mode) as srv:
        out = raw_request(srv.server.addresses[0].port, b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    assert out == b""  # nothing half-mutated, no response at all
    assert any("on_response_prepare" in rec.getMessage() for rec in caplog.records)


@pytest.mark.parametrize(
    ("name", "value"),
    [("X-Bad", "a\r\nInjected: 1"), ("X-Bad", "nul\0"), ("Bad Name", "v"), ("X-Bad", "lf\n")],
)
@pytest.mark.parametrize("sync", [False, True])
async def test_hook_set_headers_are_validated(serve, name, value, sync):
    app = Application()
    if sync:

        @app.get("/")
        def index_sync(request: SyncRequest) -> Response:
            return Response(text="ok")

    else:

        @app.get("/")
        async def index(request: Request) -> Response:
            return Response(text="ok")

    def hook(request: BaseRequest, response: StreamResponse) -> None:
        if response.status == 200:
            response.headers[name] = value

    app.on_response_prepare.append(hook)
    with serve(app) as srv:
        out = raw_request(srv.server.addresses[0].port, b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    assert out.startswith(b"HTTP/1.1 500 "), out
    assert b"Injected" not in out


async def test_hook_set_reason_is_validated(serve):
    app = Application()

    @app.get("/")
    async def index(request: Request) -> Response:
        return Response(text="ok")

    def hook(request: BaseRequest, response: StreamResponse) -> None:
        if response.status == 200:
            response.reason = "OK\r\nInjected: 1"

    app.on_response_prepare.append(hook)
    with serve(app) as srv:
        out = raw_request(srv.server.addresses[0].port, b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    assert out.startswith(b"HTTP/1.1 500 "), out


# ------------------------------------------------------------------ misc
async def test_hooks_may_change_status_cookies_and_body(serve):
    app = Application()

    @app.get("/")
    async def index(request: Request) -> Response:
        return Response(text="original")

    async def hook(request: BaseRequest, response: StreamResponse) -> None:
        response.set_cookie("seen", "1")
        if isinstance(response, Response):
            response.body = b"rewritten"
            response.status = 203

    app.on_response_prepare.append(hook)
    with serve(app) as srv:
        async with AsyncClient(config=CFG) as c:
            r = await c.get(srv.url())
    assert (r.status_code, r.text) == (203, "rewritten")
    assert "seen=1" in r.headers["set-cookie"]


async def test_websocket_handshake_does_not_run_hooks(serve):
    app = Application()

    @app.websocket("/ws")
    async def ws_handler(request: Request) -> None:
        ws = await request.websocket()
        await ws.send_text("hi")
        await ws.close()

    calls = []
    app.on_response_prepare.append(lambda request, response: calls.append(response))
    with serve(app) as srv:
        async with AsyncClient(config=ClientConfig(trust_env=False)) as c:
            async with await c.websocket(srv.url().replace("http", "ws") + "/ws") as ws:
                assert (await ws.receive()).data == "hi"
    assert calls == []


def test_hooks_are_snapshotted_at_startup_and_free_without_hooks(serve):
    app = Application()

    @app.get("/")
    async def index(request: Request) -> Response:
        return Response(text="ok")

    with serve(app):
        assert app._response_prepare is None  # no hooks, no compression: nothing runs per response

    app2 = Application()
    app2.get("/")(index)
    calls: list[int] = []

    async def late(request: BaseRequest, response: StreamResponse) -> None:
        calls.append(2)

    async def on_startup(app: Application) -> None:
        app.on_response_prepare.append(late)  # registered by a startup hook: still used

    app2.on_startup.append(on_startup)
    app2.on_response_prepare.append(lambda request, response: calls.append(1))
    with serve(app2) as srv, Client(config=CFG) as c:
        app2.on_response_prepare.append(lambda request, response: calls.append(3))  # too late: ignored
        assert c.get(srv.url()).status_code == 200
    assert calls == [1, 2]


async def test_sync_handler_async_hook_runs_on_the_loop(serve):
    app = Application()

    @app.get("/")
    def index(request: SyncRequest) -> Response:
        return Response(text="ok")

    loops = []

    async def hook(request: BaseRequest, response: StreamResponse) -> None:
        loops.append(asyncio.get_running_loop())
        await asyncio.sleep(0)

    app.on_response_prepare.append(hook)
    with serve(app) as srv:
        async with AsyncClient(config=CFG) as c:
            assert (await c.get(srv.url())).text == "ok"
        assert loops == [srv._loop]


# ------------------------------------------------------------------ native error responses: ServerConfig.error_headers
SECURITY = {"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff"}


def error_headers_app() -> tuple[Application, list[int]]:
    app = Application(config=ServerConfig(error_headers=SECURITY))
    calls: list[int] = []

    @app.post("/")
    async def index(request: Request) -> Response:
        return Response(body=await request.read())

    app.on_response_prepare.append(lambda request, response: calls.append(response.status))
    return app, calls


@pytest.mark.parametrize(
    ("raw", "status"),
    [
        (b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5000\r\n\r\n", 413),
        (b"GET / HTTP/1.1\r\nHost: x\r\nX-Big: " + b"a" * 2000 + b"\r\n\r\n", 431),
        (b"GET / HTTP/1.1\r\n\r\n", 400),  # no Host
        (b"GET / HTTP/2.0\r\nHost: x\r\n\r\n", 505),
    ],
)
def test_native_http1_errors_carry_error_headers(serve, raw, status):
    app, calls = error_headers_app()
    with serve(app, limits=ServerLimits(max_body_size=1024, max_header_size=1024)) as srv:
        out = raw_request(srv.server.addresses[0].port, raw)
    head, _, body = out.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    assert lines[0].startswith(b"HTTP/1.1 %d " % status), out
    assert b"X-Frame-Options: DENY" in lines and b"X-Content-Type-Options: nosniff" in lines
    assert b"Content-Type: text/plain" in lines and b"Connection: close" in lines
    assert int(next(v for k, _, v in (ln.partition(b": ") for ln in lines) if k == b"Content-Length")) == len(body)
    assert calls == []  # the application never saw the request: the Python hook cannot run


async def test_native_http2_errors_carry_error_headers(serve):
    app, calls = error_headers_app()
    cfg = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_2)
    with serve(app, limits=ServerLimits(max_body_size=1024)) as srv:
        async with AsyncClient(config=cfg) as c:
            r = await c.post(srv.url(), content=b"x" * 4096)
    assert (r.http_version, r.status_code) == ("HTTP/2", 413)
    assert r.headers["x-frame-options"] == "DENY" and r.headers["x-content-type-options"] == "nosniff"
    assert calls == []


async def test_native_http3_errors_carry_error_headers(serve, pki):
    app, calls = error_headers_app()
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=True, http_version=HTTPVersion.HTTP_3)
    with serve(app, tls=pki.server_tls(), http3=True, limits=ServerLimits(max_body_size=1024)) as srv:
        async with AsyncClient(config=cfg) as c:
            r = await c.post(srv.url(host="localhost"), content=b"x" * 4096)
    assert (r.http_version, r.status_code) == ("HTTP/3", 413)
    assert r.headers["x-frame-options"] == "DENY"
    assert calls == []


def test_error_headers_do_not_touch_application_responses(serve):
    app, calls = error_headers_app()
    with serve(app) as srv, Client(config=CFG) as c:
        r = c.post(srv.url(), content=b"ok")
    assert r.status_code == 200 and "x-frame-options" not in r.headers
    assert calls == [200]


def test_error_headers_validation():
    assert ServerConfig(error_headers=[("A", "1"), ("A", "2")]).error_headers == (("A", "1"), ("A", "2"))
    assert ServerConfig(error_headers={"B": "x"}).error_headers == (("B", "x"),)
    assert ServerConfig().error_headers == ()
    for bad, err in (
        ({"X": "a\r\nInjected: 1"}, ValueError),
        ({"X": "nul\0"}, ValueError),
        ({"X": "caf\u00e9"}, ValueError),
        ({"Bad Name": "v"}, ValueError),
        ({"": "v"}, ValueError),
        ({"Content-Length": "0"}, ValueError),
        ({"connection": "keep-alive"}, ValueError),
        ({"Transfer-Encoding": "chunked"}, ValueError),
        ({"X": "v" * 9000}, ValueError),
        ([("only-one",)], TypeError),
        ({"X": 1}, ValueError),
    ):
        with pytest.raises(err):
            ServerConfig(error_headers=bad)  # type: ignore[arg-type]
