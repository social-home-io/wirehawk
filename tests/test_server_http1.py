"""Server behaviour over HTTP/1.1, exercised with the sync and async clients."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

import pytest
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncStreamResponse,
    CompressionConfig,
    EventSourceResponse,
    ExecutionMode,
    FileResponse,
    HTTPBadRequest,
    HTTPFound,
    Response,
    RouteTableDef,
    ServerLimits,
    StreamResponse,
    SyncRequest,
    json_response,
)

routes = RouteTableDef()


@routes.get("/")
async def index(request: AsyncRequest) -> Response:
    return Response(text="hello")


@routes.get("/users/{id:\\d+}", name="user")
async def user(request: AsyncRequest) -> Response:
    return json_response({"id": int(request.match_info["id"]), "q": request.query})


@routes.get("/sync/{name}")
def sync_handler(request: SyncRequest) -> Response:
    return json_response({"name": request.match_info["name"], "version": request.http_version})


@routes.post("/echo")
async def echo(request: AsyncRequest) -> Response:
    return Response(body=await request.read(), content_type=request.content_type or "application/octet-stream")


@routes.post("/sync-echo")
def sync_echo(request: SyncRequest) -> Response:
    return Response(body=request.read())


@routes.post("/count")
async def count(request: AsyncRequest) -> Response:
    total = 0
    async for chunk in request.iter_chunks():
        total += len(chunk)
    return json_response({"total": total})


@routes.post("/form")
async def form(request: AsyncRequest) -> Response:
    data = await request.post()
    out = {}
    for name in data:
        v = data[name]
        out[name] = v if isinstance(v, str) else {"filename": v.filename, "size": v.size}
    return json_response(out)


@routes.post("/json")
async def json_echo(request: AsyncRequest) -> Response:
    return json_response({"got": await request.json()})


@routes.get("/cookies")
async def cookies(request: AsyncRequest) -> Response:
    resp = json_response(dict(request.cookies))
    resp.set_cookie("session", "abc", httponly=True)
    return resp


@routes.get("/redirect")
async def redirect(request: AsyncRequest) -> Response:
    raise HTTPFound("/")


@routes.get("/bad")
async def bad(request: AsyncRequest) -> Response:
    raise HTTPBadRequest(text="nope")


@routes.get("/boom")
async def boom(request: AsyncRequest) -> Response:
    raise RuntimeError("secret detail")


@routes.get("/stream")
async def stream(request: AsyncRequest) -> StreamResponse:
    resp = AsyncStreamResponse(content_type="text/plain")
    await resp.prepare(request)
    for i in range(5):
        await resp.write(f"chunk{i};")
    await resp.write_eof()
    return resp


@routes.get("/sync-stream")
def sync_stream(request: SyncRequest) -> StreamResponse:
    return StreamResponse(content=(f"s{i};" for i in range(4)))


@routes.get("/sse")
async def sse(request: AsyncRequest) -> EventSourceResponse:
    async def events():
        for i in range(3):
            yield f"event {i}"
            await asyncio.sleep(0)

    return EventSourceResponse(events())


@routes.get("/big")
async def big(request: AsyncRequest) -> Response:
    return Response(body=b"z" * (3 * 1024 * 1024))


@routes.get("/text")
async def text(request: AsyncRequest) -> Response:
    return Response(text="compress me " * 500)


def make_app(tmp: Path | None = None, **config) -> Application:
    app = Application()
    app.add_routes(routes)
    if tmp is not None:
        (tmp / "static").mkdir(exist_ok=True)
        (tmp / "static" / "hello.txt").write_bytes(b"0123456789" * 10)
        (tmp / "static" / ".hidden").write_text("x")
        (tmp / "secret.txt").write_text("secret")
        (tmp / "big.bin").write_bytes(os.urandom(600 * 1024))
        app.add_static("/static", tmp / "static")

        @app.get("/file")
        async def file(request: AsyncRequest) -> FileResponse:
            return FileResponse(tmp / "big.bin")

    return app


@pytest.fixture
def cfg() -> ClientConfig:
    return ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO])
async def test_basic_routes_async_client(serve, cfg, mode):
    with serve(make_app(), mode=mode) as srv:
        async with AsyncClient(config=cfg, base_url=srv.url()) as c:
            r = await c.get("/")
            assert (r.status_code, r.text, r.http_version) == (200, "hello", "HTTP/1.1")
            assert r.headers["server"] == "wirehawk"
            assert "date" in r.headers
            r = await c.get("/users/42?x=1&x=2&y=")
            assert r.json() == {"id": 42, "q": {"x": "1", "y": ""}}
            assert (await c.get("/users/abc")).status_code == 404
            r = await c.delete("/")
            assert r.status_code == 405 and r.headers["allow"] == "GET"
            r = await c.head("/")
            assert r.status_code == 200 and r.content == b"" and r.headers["content-length"] == "5"
            r = await c.get("/sync/bob")
            assert r.json() == {"name": "bob", "version": "HTTP/1.1"}


def test_basic_routes_sync_client(serve, cfg):
    with serve(make_app()) as srv, SyncClient(config=cfg, base_url=srv.url()) as c:
        assert c.get("/").text == "hello"
        assert c.get("/sync/x").json()["name"] == "x"
        assert c.post("/sync-echo", content=b"abc").content == b"abc"


async def test_bodies(serve, cfg):
    with serve(make_app()) as srv:
        async with AsyncClient(config=cfg, base_url=srv.url()) as c:
            payload = os.urandom(5 * 1024 * 1024)  # above inline_body_limit: streamed
            r = await c.post("/echo", content=payload)
            assert r.content == payload
            r = await c.post("/count", content=payload)
            assert r.json() == {"total": len(payload)}
            r = await c.post("/sync-echo", content=payload)
            assert r.content == payload
            r = await c.post("/json", json={"a": [1, 2, 3]})
            assert r.json() == {"got": {"a": [1, 2, 3]}}
            r = await c.post("/form", data={"a": "1", "b": "two"})
            assert r.json() == {"a": "1", "b": "two"}
            r = await c.post("/form", data={"a": "1"}, files={"up": ("f.bin", b"\x00" * 1000, "application/x")})
            assert r.json() == {"a": "1", "up": {"filename": "f.bin", "size": 1000}}
            r = await c.get("/big")
            assert len(r.content) == 3 * 1024 * 1024


async def test_errors_redirects_cookies(serve, cfg):
    with serve(make_app()) as srv:
        async with AsyncClient(config=cfg, base_url=srv.url()) as c:
            r = await c.get("/bad")
            assert (r.status_code, r.text) == (400, "nope")
            r = await c.get("/boom")
            assert r.status_code == 500 and "secret" not in r.text
            r = await c.get("/redirect")
            assert r.status_code == 200 and r.text == "hello" and len(r.history) == 1
            r = await c.get("/redirect", follow_redirects=False)
            assert r.status_code == 302 and r.headers["location"] == "/"
            r = await c.get("/cookies")
            assert "HttpOnly" in r.headers["set-cookie"]
            r = await c.get("/cookies")
            assert r.json() == {"session": "abc"}


async def test_streaming_responses(serve, cfg):
    with serve(make_app()) as srv:
        async with AsyncClient(config=cfg, base_url=srv.url()) as c:
            assert (await c.get("/stream")).text == "".join(f"chunk{i};" for i in range(5))
            assert (await c.get("/sync-stream")).text == "s0;s1;s2;s3;"
            r = await c.get("/sse")
            assert r.headers["content-type"] == "text/event-stream"
            assert r.text == "".join(f"data: event {i}\n\n" for i in range(3))
            async with c.stream("GET", "/big") as r:
                n = 0
                async for chunk in r.iter_bytes():
                    n += len(chunk)
            assert n == 3 * 1024 * 1024


async def test_files_and_static(serve, cfg, tmp_path):
    with serve(make_app(tmp_path)) as srv:
        async with AsyncClient(config=cfg, base_url=srv.url()) as c:
            r = await c.get("/static/hello.txt")
            assert r.status_code == 200 and r.content == b"0123456789" * 10
            assert r.headers["content-type"].startswith("text/plain")
            r2 = await c.get("/static/hello.txt", headers={"If-None-Match": r.headers["etag"]})
            assert r2.status_code == 304
            r = await c.get("/static/hello.txt", headers={"Range": "bytes=2-5"})
            assert (r.status_code, r.content, r.headers["content-range"]) == (206, b"2345", "bytes 2-5/100")
            r = await c.get("/static/hello.txt", headers={"Range": "bytes=500-"})
            assert r.status_code == 416
            for path in (
                "/static/../secret.txt",
                "/static/%2e%2e/secret.txt",
                "/static/..%2fsecret.txt",
                "/static/.hidden",
                "/static/nope",
            ):
                r = await c.get(path)
                assert r.status_code in (403, 404), path
                assert b"secret" not in r.content
            data = (tmp_path / "big.bin").read_bytes()
            r = await c.get("/file")
            assert r.content == data


async def test_compression(serve, cfg):
    app = make_app()
    with serve(app, compression=CompressionConfig(enabled=True)) as srv:
        async with AsyncClient(config=cfg, base_url=srv.url()) as c:
            for coding in ("gzip", "br", "zstd"):
                r = await c.get("/text", headers={"Accept-Encoding": coding})
                assert r.headers["content-encoding"] == coding
                assert r.text == "compress me " * 500
            r = await c.get("/", headers={"Accept-Encoding": "gzip"})
            assert "content-encoding" not in r.headers  # below min_size


async def test_limits(serve, cfg):
    with serve(make_app(), limits=ServerLimits(max_body_size=1024, max_header_size=4096)) as srv:
        async with AsyncClient(config=cfg, base_url=srv.url()) as c:
            r = await c.post("/echo", content=b"x" * 2048)
            assert r.status_code == 413
            r = await c.get("/", headers={"X-Big": "a" * 8192})
            assert r.status_code == 431


def test_threaded_mode(serve, cfg):
    app = Application()

    @app.get("/")
    def index(request: SyncRequest) -> Response:
        return Response(text="threaded")

    @app.post("/echo")
    def echo(request: SyncRequest) -> Response:
        return Response(body=request.read())

    with serve(app, mode=ExecutionMode.THREADED) as srv, SyncClient(config=cfg, base_url=srv.url()) as c:
        assert c.get("/").text == "threaded"
        payload = os.urandom(2 * 1024 * 1024)
        assert c.post("/echo", content=payload).content == payload


def test_threaded_mode_rejects_async_handlers(serve):
    app = make_app()
    with pytest.raises(TypeError, match="threaded mode"), serve(app, mode=ExecutionMode.THREADED):
        pass


async def test_middleware(serve, cfg):
    calls = []

    async def mw(request, handler):
        calls.append(request.path)
        resp = await handler(request)
        resp.headers["X-Mw"] = "1"
        return resp

    app = make_app()
    app.middlewares.append(mw)
    with serve(app) as srv:
        async with AsyncClient(config=cfg, base_url=srv.url()) as c:
            r = await c.get("/")
            assert r.headers["x-mw"] == "1"
            r = await c.get("/sync/a")
            assert r.headers["x-mw"] == "1" and r.json()["name"] == "a"
            r = await c.get("/missing")
            assert r.status_code == 404
    assert calls == ["/", "/sync/a", "/missing"]


async def test_concurrency(serve, cfg):
    with serve(make_app()) as srv:
        async with AsyncClient(config=cfg, base_url=srv.url()) as c:
            rs = await asyncio.gather(*(c.get(f"/users/{i}") for i in range(200)))
            assert [r.json()["id"] for r in rs] == list(range(200))
