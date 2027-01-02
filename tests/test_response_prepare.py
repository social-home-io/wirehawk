"""``Application.on_response_prepare``: a hook on every response, right before its head is sent."""

from __future__ import annotations

import asyncio
import contextvars
import gzip
import logging
import socket
import threading
import time
from dataclasses import replace
from pathlib import Path

import pytest
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient
from wirehawk.exceptions import PayloadTooLargeError
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncStreamResponse,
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
from wirehawk.web.exceptions import HTTPRequestEntityTooLarge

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

    def _record(self, kind: str, request: Request, response: StreamResponse) -> None:
        assert not response.prepared  # nothing was sent yet
        with self.lock:
            self.seen.append((kind, type(request).__name__, response.status, request.path))

    async def async_hook(self, request: Request, response: StreamResponse) -> None:
        self._record("async", request, response)
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers["X-Async-Hook"] = str(response.status)

    def sync_hook(self, request: Request, response: StreamResponse) -> None:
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
    async def a(request: AsyncRequest) -> Response:
        return Response(text="a", headers={"X-Frame-Options": "SAMEORIGIN"})

    @app.get("/sync")
    def s(request: SyncRequest) -> Response:
        return Response(text="s")

    @app.get("/stream")
    async def stream(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse(content_type="text/event-stream")
        await resp.prepare(request)
        # The hooks ran inside prepare(): their headers are already on the wire.
        assert resp.headers["X-Sync-Hook"] == "text/event-stream"
        await resp.write(b"chunk")
        await resp.write_eof()
        return resp

    @app.get("/iter")
    async def iter_(request: AsyncRequest) -> StreamResponse:
        return StreamResponse(content=[b"i", b"j"], content_type="text/plain")

    @app.get("/sync-iter")
    def sync_iter(request: SyncRequest) -> StreamResponse:
        return StreamResponse(content=[b"k"], content_type="text/x-sync")

    @app.get("/boom")
    async def boom(request: AsyncRequest) -> Response:
        raise RuntimeError("handler failed")

    @app.get("/sync-boom")
    def sync_boom(request: SyncRequest) -> Response:
        raise RuntimeError("handler failed")

    @app.get("/teapot")
    async def teapot(request: AsyncRequest) -> Response:
        raise HTTPConflict()

    @app.post("/only-post")
    async def only_post(request: AsyncRequest) -> Response:
        return Response(text="post")

    if files is not None:

        @app.get("/file/{name}")
        async def file(request: AsyncRequest) -> FileResponse:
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

        async def passthrough(request: AsyncRequest, handler):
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
            assert {s[1] for s in rec.seen} == {"AsyncRequest" if middleware else "SyncRequest"}
            rec.seen.clear()
            await c.get(base + "/async")
            assert {s[1] for s in rec.seen} == {"AsyncRequest"}


async def test_file_response_hooks_see_the_final_headers(serve, files):
    app = route_app(files)
    seen: list[dict[str, str | None]] = []

    def hook(request: Request, response: StreamResponse) -> None:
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
    async def x(request: AsyncRequest) -> Response:
        return Response(text="handler")

    async def guard(request: AsyncRequest, handler):
        if request.query.get("deny"):
            raise HTTPForbidden()
        if request.query.get("short"):
            return Response(text="short", status=202)
        if request.query.get("stream"):
            resp = AsyncStreamResponse()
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
    with serve(app, mode=ExecutionMode.THREADED) as srv, SyncClient(config=CFG) as c:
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

    async def hook(request: Request, response: StreamResponse) -> None:
        loops.append(asyncio.get_running_loop())
        await asyncio.sleep(0)
        response.headers["X-Hook"] = "async"

    app.on_startup.append(on_startup)
    app.on_response_prepare.append(hook)
    with serve(app, mode=ExecutionMode.THREADED) as srv, SyncClient(config=CFG) as c:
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
        async def index(request: AsyncRequest) -> Response:
            return Response(text="ok", headers={"X-Keep": "handler"})

        @app.get("/fail")
        async def fail(request: AsyncRequest) -> Response:
            raise RuntimeError("x")

    else:

        @app.get("/")
        def index_sync(request: SyncRequest) -> Response:
            return Response(text="ok", headers={"X-Keep": "handler"})

        @app.get("/fail")
        def fail_sync(request: SyncRequest) -> Response:
            raise RuntimeError("x")

    def apply(request: Request, response: StreamResponse) -> None:
        response.headers.setdefault("X-Keep", "hook")
        response.headers["X-Status"] = str(response.status)
        if request.query.get("bad") and response.status == 200:
            response.headers["X-Bad"] = "a\r\nInjected: 1"

    if hook_kind == "async":

        async def hook(request: Request, response: StreamResponse) -> None:
            apply(request, response)

        app.on_response_prepare.append(hook)
    else:
        app.on_response_prepare.append(apply)
    results = []
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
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
    async def index(request: AsyncRequest) -> Response:
        return Response(text=body)

    seen = []

    def hook(request: Request, response: StreamResponse) -> None:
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


async def test_compression_keeps_every_vary_field(serve):
    app = Application()

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        return Response(text="compress me", headers=[("Vary", "Cookie"), ("Vary", "Origin")])

    with serve(app, compression=CompressionConfig(enabled=True, min_size=1)) as srv:
        async with AsyncClient(config=CFG) as c:
            r = await c.get(srv.url(), headers={"Accept-Encoding": "gzip"})
    assert r.headers["content-encoding"] == "gzip"
    assert r.headers.get_all("vary") == ["Cookie, Origin, Accept-Encoding"]


# ------------------------------------------------------------------ failing hooks
async def test_failing_hook_answers_500_without_its_changes(serve, caplog):
    app = Application()

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        return Response(text="secret body")

    @app.get("/stream")
    async def stream(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse()
        try:
            await resp.prepare(request)
        except RuntimeError as exc:
            assert str(exc) == "hook failed"
        # A response whose hooks failed is never sent half-prepared.
        with pytest.raises(RuntimeError, match="on_response_prepare"):
            await resp.prepare(request)
        raise HTTPForbidden(text="gave up")

    def hook(request: Request, response: StreamResponse) -> None:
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
    async def index(request: AsyncRequest) -> Response:
        return Response(text="ok")

    async def deny(request: Request, response: StreamResponse) -> None:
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

    def hook(request: Request, response: StreamResponse) -> None:
        raise RuntimeError("always")

    app.on_response_prepare.append(hook)
    with caplog.at_level(logging.ERROR, "wirehawk.web"), serve(app, mode=mode) as srv:
        out = raw_request(srv.server.addresses[0].port, b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    assert out == b""  # nothing half-mutated, no response at all
    assert any("on_response_prepare" in rec.getMessage() for rec in caplog.records)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("X-Bad", "a\r\nInjected: 1"),
        ("X-Bad", "nul\0"),
        ("Bad Name", "v"),
        ("X-Bad", "lf\n"),
        ("X-Bad", "ctl\x01"),
        ("X-Bad", "del\x7f"),
        ("X-Bad", "c1\x85"),
        ("X-Frame-Options", " DENY"),  # HTTP/2 and HTTP/3 would drop it silently
        ("X-Bad", "trailing\t"),
    ],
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
        async def index(request: AsyncRequest) -> Response:
            return Response(text="ok")

    def hook(request: Request, response: StreamResponse) -> None:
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
    async def index(request: AsyncRequest) -> Response:
        return Response(text="ok")

    def hook(request: Request, response: StreamResponse) -> None:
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
    async def index(request: AsyncRequest) -> Response:
        return Response(text="original")

    async def hook(request: Request, response: StreamResponse) -> None:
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
    async def ws_handler(request: AsyncRequest) -> None:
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
    async def index(request: AsyncRequest) -> Response:
        return Response(text="ok")

    with serve(app):
        assert app._response_prepare is None  # no hooks, no compression: nothing runs per response

    app2 = Application()
    app2.get("/")(index)
    calls: list[int] = []

    async def late(request: Request, response: StreamResponse) -> None:
        calls.append(2)

    async def on_startup(app: Application) -> None:
        app.on_response_prepare.append(late)  # registered by a startup hook: still used

    app2.on_startup.append(on_startup)
    app2.on_response_prepare.append(lambda request, response: calls.append(1))
    with serve(app2) as srv, SyncClient(config=CFG) as c:
        app2.on_response_prepare.append(lambda request, response: calls.append(3))  # too late: ignored
        assert c.get(srv.url()).status_code == 200
    assert calls == [1, 2]


async def test_sync_handler_async_hook_runs_on_the_loop(serve):
    app = Application()

    @app.get("/")
    def index(request: SyncRequest) -> Response:
        return Response(text="ok")

    loops = []

    async def hook(request: Request, response: StreamResponse) -> None:
        loops.append(asyncio.get_running_loop())
        await asyncio.sleep(0)

    app.on_response_prepare.append(hook)
    with serve(app) as srv:
        async with AsyncClient(config=CFG) as c:
            assert (await c.get(srv.url())).text == "ok"
        assert loops == [srv._loop]


# ------------------------------------------------------------------ native error responses: ServerConfig.error_headers
SECURITY = {"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff"}


TOO_MANY = {f"x-h{i}": "v" for i in range(40)}  # refused with a native 431 on every protocol


def error_headers_app() -> tuple[Application, list[int]]:
    app = Application(config=ServerConfig(error_headers=SECURITY))
    calls: list[int] = []

    @app.post("/")
    async def index(request: AsyncRequest) -> Response:
        return Response(body=await request.read())

    app.on_response_prepare.append(lambda request, response: calls.append(response.status))
    return app, calls


@pytest.mark.parametrize(
    ("raw", "status"),
    [
        (b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 9223372036854775808\r\n\r\n", 413),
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
    assert calls == []  # the application never saw the request


async def test_native_http2_errors_carry_error_headers(serve):
    app, calls = error_headers_app()
    cfg = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_2)
    with serve(app, limits=ServerLimits(max_headers=20)) as srv:
        async with AsyncClient(config=cfg) as c:
            r = await c.get(srv.url(), headers=TOO_MANY)
    assert (r.http_version, r.status_code) == ("HTTP/2", 431)
    assert r.headers["x-frame-options"] == "DENY" and r.headers["x-content-type-options"] == "nosniff"
    assert calls == []


async def test_native_http3_errors_carry_error_headers(serve, pki):
    app, calls = error_headers_app()
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=True, http_version=HTTPVersion.HTTP_3)
    with serve(app, tls=pki.server_tls(), http3=True, limits=ServerLimits(max_headers=20)) as srv:
        async with AsyncClient(config=cfg) as c:
            r = await c.get(srv.url(host="localhost"), headers=TOO_MANY)
    assert (r.http_version, r.status_code) == ("HTTP/3", 431)
    assert r.headers["x-frame-options"] == "DENY"
    assert calls == []


def test_error_headers_do_not_touch_application_responses(serve):
    app, calls = error_headers_app()
    with serve(app) as srv, SyncClient(config=CFG) as c:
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


# ------------------------------------------------------------------ review fixes
def status_line(port: int, target: str = "/", extra: bytes = b"") -> bytes:
    out = raw_request(
        port, b"GET " + target.encode() + b" HTTP/1.1\r\nHost: x\r\nConnection: close\r\n" + extra + b"\r\n"
    )
    return out.split(b"\r\n", 1)[0]


@pytest.mark.parametrize("with_hook", [False, True])
def test_reason_phrase_follows_the_status(serve, files, with_hook):
    app = route_app(files)

    @app.get("/to-404")
    async def to_404(request: AsyncRequest) -> Response:
        return Response(text="x")

    @app.get("/custom")
    async def custom(request: AsyncRequest) -> Response:
        return Response(text="x", reason="Fine Indeed")

    @app.get("/http-exc")
    async def http_exc(request: AsyncRequest) -> Response:
        raise HTTPForbidden()

    def hook(request: Request, response: StreamResponse) -> None:
        if request.path in ("/to-404", "/custom", "/http-exc"):
            response.status = 404

    if with_hook:
        app.on_response_prepare.append(hook)
    with serve(app) as srv:
        port = srv.server.addresses[0].port
        etag = raw_request(port, b"GET /file/small.html HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        etag_value = next(ln.split(b": ", 1)[1] for ln in etag.split(b"\r\n") if ln.lower().startswith(b"etag:"))
        assert status_line(port, "/file/big.bin", b"Range: bytes=0-9\r\n") == b"HTTP/1.1 206 Partial Content"
        assert status_line(port, "/sync-file/big.bin", b"Range: bytes=0-9\r\n") == b"HTTP/1.1 206 Partial Content"
        assert status_line(port, "/file/small.html", b"If-None-Match: " + etag_value + b"\r\n") == (
            b"HTTP/1.1 304 Not Modified"
        )
        if with_hook:
            assert status_line(port, "/to-404") == b"HTTP/1.1 404 Not Found"
            assert status_line(port, "/custom") == b"HTTP/1.1 404 Fine Indeed"  # explicit phrase kept
            assert status_line(port, "/http-exc") == b"HTTP/1.1 404 Not Found"


def test_reason_property():
    r = Response(status=200)
    assert r.reason == "OK"
    r.status = 404
    assert r.reason == "Not Found" and all(k != ":reason" for k, _ in r._wire_headers())
    r.reason = "Gone Fishing"
    assert r.reason == "Gone Fishing" and (":reason", "Gone Fishing") in r._wire_headers()
    r.reason = None  # type: ignore[assignment]
    assert r.reason == "Not Found"


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_shared_response_object_runs_the_hooks_per_request(serve, mode):
    app = Application()
    shared = Response(text="shared")

    @app.get("/")
    def index(request: SyncRequest) -> Response:
        return shared

    counter = {"n": 0}
    lock = threading.Lock()

    def hook(request: Request, response: StreamResponse) -> None:
        with lock:
            counter["n"] += 1
        response.headers["X-Hooked"] = "1"

    app.on_response_prepare.append(hook)
    with serve(app, mode=mode, handler_threads=8) as srv:
        port = srv.server.addresses[0].port
        results: list[bytes] = []

        def one() -> None:
            out = raw_request(port, b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            results.append(out)

        threads = [threading.Thread(target=one) for _ in range(32)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        results.append(raw_request(port, b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
    assert all(r.startswith(b"HTTP/1.1 200 ") and b"X-Hooked: 1" in r for r in results), results
    assert counter["n"] == 33


@pytest.mark.parametrize("form", ["async", "sync", "threaded"])
def test_a_shared_response_is_compressed_for_each_request(serve, form):
    """What the first client accepts doesn't decide for the others."""
    app = Application()
    page = b"<p>the page</p>" * 200
    shared = Response(body=page, content_type="text/html", headers=[("Vary", "Origin"), ("Vary", "Cookie")])
    if form == "async":

        @app.get("/")
        async def index(request: AsyncRequest) -> Response:
            return shared
    else:

        @app.get("/")
        def sync_index(request: SyncRequest) -> Response:
            return shared

    mode = ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO
    config = replace(CFG, decompress=False)
    with (
        serve(app, mode=mode, compression=CompressionConfig(enabled=True)) as srv,
        SyncClient(config=config) as c,
    ):
        for accept, coding in (
            ("zstd", "zstd"),
            ("identity", None),
            ("gzip", "gzip"),
            ("identity;q=1, *;q=0", None),
            ("br", "br"),
            ("zstd", "zstd"),
        ):
            r = c.get(srv.url(), headers={"Accept-Encoding": accept})
            assert r.headers.get("content-encoding") == coding, accept
            if coding is None:
                assert r.content == page and r.headers.get_all("vary") == ["Origin", "Cookie"]
            else:
                assert len(r.content) < len(page)
                assert r.headers.get_all("vary") == ["Origin, Cookie, Accept-Encoding"]
                if coding == "gzip":
                    assert gzip.decompress(r.content) == page
    assert shared.body == page and "content-encoding" not in shared.headers


def test_hook_does_not_tighten_handler_headers(serve):
    """Only fields a hook adds or changes are validated: registering a hook changes nothing else."""
    app = Application()

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        return Response(text="ok", headers={"X-Handler": "trailing "})

    app.on_response_prepare.append(lambda request, response: None)
    with serve(app) as srv:
        assert status_line(srv.server.addresses[0].port).startswith(b"HTTP/1.1 200 ")


REQUEST_VAR: contextvars.ContextVar[str] = contextvars.ContextVar("REQUEST_VAR", default="unset")


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_async_hook_for_a_worker_thread_sees_its_context(serve, mode):
    app = Application()

    @app.get("/")
    def index(request: SyncRequest) -> Response:
        REQUEST_VAR.set(request.query.get("v", "none"))
        return Response(text="ok")

    async def hook(request: Request, response: StreamResponse) -> None:
        response.headers["X-Var"] = REQUEST_VAR.get()

    app.on_response_prepare.append(hook)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/?v=abc").headers["x-var"] == "abc"


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_shutdown_cancels_a_hanging_async_hook_after_the_grace_period(serve, mode):
    app = Application()

    @app.get("/")
    def index(request: SyncRequest) -> Response:
        return Response(text="ok")

    started = threading.Event()
    cancelled = threading.Event()

    async def hook(request: Request, response: StreamResponse) -> None:
        if response.status != 200:
            return
        started.set()
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            cancelled.set()
            raise

    app.on_response_prepare.append(hook)
    timeouts = replace(app.config.timeouts, shutdown_grace=0.5)
    srv = serve(app, mode=mode, timeouts=timeouts)
    srv.__enter__()
    sock = socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5)
    try:
        sock.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        assert started.wait(5)
        t0 = time.monotonic()
        srv.__exit__(None, None, None)
        assert time.monotonic() - t0 < 10
    finally:
        sock.close()
    assert cancelled.is_set()


def test_compression_only_keeps_the_unmatched_fast_path_and_stop_clears_the_snapshot(serve):
    app = Application()

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        return Response(text="ok")

    with serve(app, compression=CompressionConfig(enabled=True)) as srv, SyncClient(config=CFG) as c:
        dispatcher = srv.server._dispatcher
        assert dispatcher is not None and not dispatcher.hooked and app._response_prepare is not None
        assert c.get(srv.url() + "/missing").status_code == 404
    assert app._response_prepare is None  # cleared when the server stopped


@pytest.mark.parametrize(
    "bad",
    [
        [("a", "")] * 65,  # too many fields
        [("x" * 257, "v")],  # name too long
        [(f"h{i}", "v" * 200) for i in range(50)],  # > 8 KiB on the wire
        {"X-Frame-Options": " DENY"},
        {"X": "DENY "},
        {"X": "ctl\x01"},
        {"X": "del\x7f"},
        {"Content-Encoding": "gzip"},
        {"Content-Range": "bytes */1"},
    ],
)
def test_error_headers_bounds_and_strict_values(bad):
    with pytest.raises(ValueError):
        ServerConfig(error_headers=bad)


MAX_ERROR_HEADERS = [(f"X-Sec-{i:02d}", "v" * 100) for i in range(64)]  # 64 fields, just under 8 KiB


@pytest.mark.parametrize("version", ["1.1", "2", "3"])
async def test_largest_allowed_error_headers_work_on_every_protocol(serve, pki, version):
    assert ServerConfig(error_headers=MAX_ERROR_HEADERS)
    app = Application(config=ServerConfig(error_headers=MAX_ERROR_HEADERS))

    @app.post("/")
    async def index(request: AsyncRequest) -> Response:
        return Response(body=await request.read())

    http_version = {"1.1": HTTPVersion.HTTP_1_1, "2": HTTPVersion.HTTP_2, "3": HTTPVersion.HTTP_3}[version]
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=version == "3", http_version=http_version)
    with serve(app, tls=pki.server_tls(), http3=version == "3", limits=ServerLimits(max_headers=20)) as srv:
        async with AsyncClient(config=cfg) as c:
            r = await c.get(srv.url(host="localhost"), headers=TOO_MANY)
    assert r.status_code == 431
    assert r.headers["x-sec-63"] == "v" * 100


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
@pytest.mark.parametrize("size", [11, 4096])
@pytest.mark.parametrize("precheck", [True, False])
def test_route_body_cap_prepare(serve, mode, size, precheck):
    """The 413 runs the hooks once, raised by the handler's own check or by its read."""
    app = Application()

    def check(request: Request) -> None:
        if precheck and (request.content_length or 0) > request.max_body_size:
            raise HTTPRequestEntityTooLarge()

    if mode is ExecutionMode.AUTO:

        @app.post("/", max_body_size=10)
        async def upload(request: AsyncRequest) -> Response:
            check(request)
            return Response(body=await request.read())

    else:

        @app.post("/", max_body_size=10)
        def upload_sync(request: SyncRequest) -> Response:
            check(request)
            return Response(body=request.read())

    rec = Recorder()
    app.on_response_prepare.append(rec.async_hook)
    with serve(app, mode=mode, limits=ServerLimits(inline_body_limit=512)) as srv, SyncClient(config=CFG) as c:
        response = c.post(srv.url(), content=b"x" * size)
    assert response.status_code == 413
    assert response.headers["x-async-hook"] == "413"
    assert rec.seen == [("async", "AsyncRequest" if mode is ExecutionMode.AUTO else "SyncRequest", 413, "/")]


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_unmatched_body_cap_runs_prepare_once(serve, mode):
    app = Application()
    rec = Recorder()
    app.on_response_prepare.append(rec.async_hook)
    with serve(app, mode=mode, limits=ServerLimits(max_body_size=10)) as srv, SyncClient(config=CFG) as c:
        response = c.post(srv.url(), content=b"x" * 11)
    assert response.status_code == 413
    assert response.headers["x-async-hook"] == "413"
    assert len(rec.seen) == 1


def capped_upload_app(sync: bool) -> Application:
    app = Application()
    if sync:

        @app.post("/", max_body_size=10)
        def upload_sync(request: SyncRequest) -> Response:
            return Response(body=request.read())

    else:

        @app.post("/", max_body_size=10)
        async def upload(request: AsyncRequest) -> Response:
            return Response(body=await request.read())

    return app


@pytest.mark.parametrize("sync", [False, True])
@pytest.mark.parametrize("version", [HTTPVersion.HTTP_2, HTTPVersion.HTTP_3])
def test_body_rejection_during_upload(serve, pki, sync, version):
    """Incoming data can cross the cap before the I/O thread processes the reader's rejection: still one answer."""
    app = capped_upload_app(sync)
    rec = hooked(app)
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=True, http_version=version)
    with serve(app, tls=pki.server_tls(), http3=True, limits=ServerLimits(inline_body_limit=512)) as srv:
        for _ in range(25):
            with SyncClient(config=cfg) as c:
                r = c.post(srv.url(host="localhost"), content=b"x" * 300_000)
            assert r.http_version == ("HTTP/3" if version is HTTPVersion.HTTP_3 else "HTTP/2")
            assert r.status_code == 413
            assert r.headers["x-async-hook"] == "413"
    assert [kind for kind, *_ in rec.seen] == ["async", "sync"] * 25


@pytest.mark.parametrize("sync", [False, True])
def test_chunked_body_rejection_runs_hooks(serve, sync):
    app = capped_upload_app(sync)
    rec = hooked(app)
    with serve(app) as srv:
        out = raw_request(
            srv.server.addresses[0].port,
            b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nb\r\n01234567890\r\n0\r\n\r\n",
        )
    head = out.partition(b"\r\n\r\n")[0].lower().split(b"\r\n")
    assert head[0].startswith(b"http/1.1 413 ")
    assert b"x-async-hook: 413" in head and b"connection: close" in head
    assert [kind for kind, *_ in rec.seen] == ["async", "sync"]


@pytest.mark.parametrize(
    ("mode", "sync"),
    [(ExecutionMode.AUTO, False), (ExecutionMode.AUTO, True), (ExecutionMode.THREADED, True)],
)
def test_chained_413_from_other_operation_runs_hooks(serve, mode, sync):
    """A client-side limit failure says nothing about the incoming request body."""
    app = Application()
    if sync:

        @app.get("/")
        def index_sync(request: SyncRequest) -> Response:
            raise HTTPRequestEntityTooLarge() from PayloadTooLargeError("upstream response too large")

    else:

        @app.get("/")
        async def index(request: AsyncRequest) -> Response:
            raise HTTPRequestEntityTooLarge() from PayloadTooLargeError("upstream response too large")

    rec = hooked(app)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        response = c.get(srv.url(), timeout=2)
    assert response.status_code == 413
    assert response.headers["x-async-hook"] == "413"
    assert "x-sync-hook" in response.headers
    assert [kind for kind, *_ in rec.seen] == ["async", "sync"]


def test_body_rejection_in_sync_handler_behind_async_middleware(serve):
    async def passthrough(request, handler):
        return await handler(request)

    app = capped_upload_app(sync=True)
    app.middlewares.append(passthrough)
    rec = hooked(app)
    with serve(app) as srv, SyncClient(config=CFG) as c:
        response = c.post(srv.url(), content=b"x" * 11)
    assert response.status_code == 413
    assert response.headers["x-async-hook"] == "413"
    assert [kind for kind, *_ in rec.seen] == ["async", "sync"]


@pytest.mark.parametrize(
    ("mode", "sync"),
    [(ExecutionMode.AUTO, False), (ExecutionMode.AUTO, True), (ExecutionMode.THREADED, True)],
)
@pytest.mark.parametrize("operation", ["content", "multipart", "retry", "upstream"])
def test_streaming_413_prepare_hooks(serve, mode: ExecutionMode, sync: bool, operation: str) -> None:
    """A 413 from any way of reading, also a retried read, runs the hooks once."""
    app = Application()
    rec = hooked(app)

    async def upload(request: AsyncRequest) -> Response:
        if operation == "multipart":
            reader = await request.multipart()
            async for part in reader:
                await part.read()
        elif operation == "retry":
            with pytest.raises(HTTPRequestEntityTooLarge):
                await request.content.read()
            await request.content.readany()
        else:
            await request.content.readexactly(1 if operation == "upstream" else 11)
            if operation == "upstream":
                raise HTTPRequestEntityTooLarge() from PayloadTooLargeError("upstream response too large")
        return Response(text="unexpected")

    def sync_upload(request: SyncRequest) -> Response:
        if operation == "multipart":
            for part in request.multipart():
                part.read()
        elif operation == "retry":
            with pytest.raises(HTTPRequestEntityTooLarge):
                request.content.read()
            request.content.readany()
        else:
            request.content.readexactly(1 if operation == "upstream" else 11)
            if operation == "upstream":
                raise HTTPRequestEntityTooLarge() from PayloadTooLargeError("upstream response too large")
        return Response(text="unexpected")

    app.post("/", max_body_size=10)(sync_upload if sync else upload)
    if sync and mode is ExecutionMode.AUTO:

        async def passthrough(request, handler):
            return await handler(request)

        app.middlewares.append(passthrough)

    with serve(app, mode=mode) as srv:
        if operation == "upstream":
            with SyncClient(config=CFG) as client:
                response = client.post(srv.url(), content=b"x", timeout=2)
            assert response.status_code == 413
            assert response.headers["x-async-hook"] == "413"
            assert "x-sync-hook" in response.headers
            assert [kind for kind, *_ in rec.seen] == ["async", "sync"]
            return
        body = b"--b\r\n\r\n01234567890\r\n--b--\r\n"
        out = raw_request(
            srv.server.addresses[0].port,
            b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n"
            b"Content-Type: multipart/form-data; boundary=b\r\n\r\n"
            + f"{len(body):x}\r\n".encode()
            + body
            + b"\r\n0\r\n\r\n",
        )
    head = out.partition(b"\r\n\r\n")[0].lower().split(b"\r\n")
    assert head[0].startswith(b"http/1.1 413 ")
    assert b"x-async-hook: 413" in head and b"connection: close" in head
    assert [kind for kind, *_ in rec.seen] == ["async", "sync"]


@pytest.mark.parametrize(
    ("sync", "mode"), [(False, ExecutionMode.AUTO), (True, ExecutionMode.AUTO), (True, ExecutionMode.THREADED)]
)
@pytest.mark.parametrize("kind", ["raise", "return", "unmatched"])
@pytest.mark.parametrize("error", [RuntimeError, HTTPForbidden])
def test_http_error_hook_failure_retries_once(serve, sync, mode, kind, error):
    app = Application()
    statuses = []

    def hook(request: Request, response: StreamResponse) -> None:
        statuses.append(response.status)
        if response.status != 500:
            response.headers["X-Discard"] = "yes"
            raise error()

    def conflict(request: SyncRequest) -> HTTPConflict:
        if kind == "raise":
            raise HTTPConflict()
        return HTTPConflict()

    async def async_conflict(request: AsyncRequest) -> HTTPConflict:
        if kind == "raise":
            raise HTTPConflict()
        return HTTPConflict()

    app.on_response_prepare.append(hook)
    if kind != "unmatched":
        app.get("/")(conflict if sync else async_conflict)
    with serve(app, mode=mode) as srv:
        out = raw_request(srv.server.addresses[0].port, b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    assert statuses == [404 if kind == "unmatched" else 409, 500]
    assert out.startswith(b"HTTP/1.1 500") and out.endswith(b"500: Internal Server Error")
    assert b"x-discard" not in out.lower()


@pytest.mark.parametrize("sync", [False, True])
async def test_prepare_after_release_does_not_retain_stream(sync):
    import gc
    import weakref
    from unittest.mock import Mock

    from wirehawk._runtime.bridge import LoopBridge
    from wirehawk.exceptions import ConnectionClosedError
    from wirehawk.testing import make_mocked_async_request
    from wirehawk.web import SyncStreamResponse
    from wirehawk.web._dispatch import AsyncDispatcher, _sync_view

    request = make_mocked_async_request("GET", "/")
    statuses = []

    def hook(request: Request, response: StreamResponse) -> None:
        statuses.append(response.status)

    request.app.on_response_prepare.append(hook)
    dispatcher = AsyncDispatcher(request.app, LoopBridge.current(), Mock(), Mock())
    request._prepare = dispatcher.prepare
    worker = _sync_view(request)

    class SyncProbe(SyncStreamResponse):
        pass

    class AsyncProbe(AsyncStreamResponse):
        pass

    async def timeout(request: AsyncRequest) -> Response:
        return Response(status=504)

    # The timeout response has already been sent and logged when the worker wakes.
    await dispatcher._run(request, timeout)
    enabled = gc.isenabled()
    gc.disable()
    try:

        def late_prepare():
            stream = SyncProbe()
            with pytest.raises(ConnectionClosedError):
                stream.prepare(worker)
            return weakref.ref(stream)

        if sync:
            ref = await asyncio.wait_for(asyncio.to_thread(late_prepare), 5)
        else:
            stream = AsyncProbe()
            ref = weakref.ref(stream)
            with pytest.raises(ConnectionClosedError):
                await stream.prepare(request)
            del stream
        assert statuses == [504]
        assert request._channel.prepare_state is request._channel.response is None
        assert ref() is None
    finally:
        if enabled:
            gc.enable()
        dispatcher.close()


@pytest.mark.parametrize(
    ("sync", "mode"), [(False, ExecutionMode.AUTO), (True, ExecutionMode.AUTO), (True, ExecutionMode.THREADED)]
)
def test_returned_http_exception_reaches_middleware_as_response(serve, sync, mode):
    def decorate(response: Response) -> Response:
        response.headers["X-Status"] = str(response.status)
        return response

    async def middleware(request, handler):
        return decorate(await handler(request))

    def sync_middleware(request, handler):
        return decorate(handler(request))

    app = Application(middlewares=[sync_middleware if mode == ExecutionMode.THREADED else middleware])

    def conflict(request: SyncRequest) -> HTTPConflict:
        return HTTPConflict(text="conflict")

    async def async_conflict(request: AsyncRequest) -> HTTPConflict:
        return HTTPConflict(text="conflict")

    app.get("/")(conflict if sync else async_conflict)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as client:
        response = client.get(srv.url())
        assert (response.status_code, response.text, response.headers["X-Status"]) == (409, "conflict", "409")


@pytest.mark.parametrize("sync", [False, True])
async def test_release_during_prepare_does_not_restore_hook_state(sync):
    from unittest.mock import Mock

    from wirehawk._runtime.bridge import LoopBridge
    from wirehawk.exceptions import ConnectionClosedError
    from wirehawk.testing import make_mocked_async_request
    from wirehawk.web import SyncStreamResponse
    from wirehawk.web._dispatch import AsyncDispatcher, _release, _sync_view

    request = make_mocked_async_request("GET", "/")

    def hook(req: Request, response: StreamResponse) -> None:
        _release(request)

    request.app.on_response_prepare.append(hook)
    dispatcher = AsyncDispatcher(request.app, LoopBridge.current(), Mock(), Mock())
    request._prepare = dispatcher.prepare
    try:
        with pytest.raises(ConnectionClosedError):
            if sync:
                SyncStreamResponse().prepare(_sync_view(request))
            else:
                await AsyncStreamResponse().prepare(request)
        assert request._channel.prepare_state is request._channel.response is None
    finally:
        dispatcher.close()
