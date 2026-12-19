"""Responses: manual streaming, iterable bodies, SSE and FileResponse (conditional + range requests)."""

from __future__ import annotations

import asyncio
import gzip
import os
import socket
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from pathlib import Path

import pytest
from wirehawk.client import AsyncClient, Client, ClientConfig, HTTPVersion
from wirehawk.web import (
    Application,
    EventSourceResponse,
    FileResponse,
    Request,
    Response,
    ServerSentEvent,
    StreamResponse,
    SyncRequest,
    json_response,
)

CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)
SMALL = b"0123456789" * 10  # 100 bytes
BIG_SIZE = 300 * 1024 + 7  # above FileResponse.INLINE_LIMIT: streamed in chunks


def raw_request(srv, data: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=2) as s:
        s.sendall(data)
        out = b""
        while chunk := s.recv(65536):
            out += chunk
    return out


# ------------------------------------------------------------------ manual streaming
def streaming_app() -> Application:
    app = Application()

    @app.get("/misuse")
    async def misuse(request: Request) -> StreamResponse:
        resp = StreamResponse(content_type="text/plain")
        errors = []
        for op in (resp.write(b"x"), resp.write_eof()):
            try:
                await op
            except RuntimeError as exc:
                errors.append(str(exc))
        assert not resp.prepared
        await resp.prepare(request)
        await resp.prepare(request)  # second call is a no-op
        assert resp.prepared
        await resp.write("")  # empty writes are skipped
        await resp.write("|".join(errors))
        await resp.write_eof()
        await resp.write_eof()  # idempotent
        try:
            await resp.write(b"late")
        except RuntimeError as exc:
            assert str(exc) == "response already finished"
        return resp

    @app.get("/trailers")
    async def trailers(request: Request) -> StreamResponse:
        resp = StreamResponse(headers={"Trailer": "X-Checksum"})
        await resp.prepare(request)
        await resp.write(b"data")
        await resp.write_eof(trailers={"X-Checksum": "abc"})
        return resp

    @app.get("/iter")
    async def iter_body(request: Request) -> StreamResponse:
        return StreamResponse(content=[b"a", "", "b", "c"], content_type="text/plain")

    @app.get("/sync-iter")
    def sync_iter(request: SyncRequest) -> StreamResponse:
        return StreamResponse(content=["x", b"", b"y"], status=201, headers={"X-S": "1"})

    @app.get("/sync-empty")
    def sync_empty(request: SyncRequest) -> StreamResponse:
        return StreamResponse()

    @app.get("/sync-async-iter")
    def sync_async_iter(request: SyncRequest) -> StreamResponse:
        async def gen():
            yield b"never"

        return StreamResponse(content=gen())

    @app.get("/sync-prepare")
    def sync_prepare(request: SyncRequest) -> Response:
        resp = StreamResponse()
        try:
            asyncio.run(resp.prepare(request))  # type: ignore[arg-type]
        except TypeError as exc:
            return Response(text=str(exc))
        return Response(text="unexpected")

    @app.get("/sse-sync")
    def sse_sync(request: SyncRequest) -> EventSourceResponse:
        return EventSourceResponse(
            ["plain", ServerSentEvent("multi\nline", event="tick", id="1", retry=10)], headers={"Cache-Control": "x"}
        )

    return app


def test_stream_response_misuse_and_idempotence(serve):
    with serve(streaming_app()) as srv, Client(config=CFG, base_url=srv.url()) as c:
        r = c.get("/misuse")
        assert r.status_code == 200
        assert r.text == "call prepare() before write()|call prepare() before write_eof()"


def test_stream_response_trailers_on_the_wire(serve):
    with serve(streaming_app()) as srv:
        out = raw_request(srv, b"GET /trailers HTTP/1.1\r\nHost: x\r\nTE: trailers\r\nConnection: close\r\n\r\n")
    head, _, body = out.partition(b"\r\n\r\n")
    assert b"transfer-encoding: chunked" in head.lower()
    assert body == b"4\r\ndata\r\n0\r\nX-Checksum: abc\r\n\r\n"


def test_iterable_bodies_and_sse(serve):
    with serve(streaming_app()) as srv, Client(config=CFG, base_url=srv.url()) as c:
        assert c.get("/iter").text == "abc"
        r = c.get("/sync-iter")
        assert (r.status_code, r.text, r.headers["x-s"]) == (201, "xy", "1")
        r = c.get("/sync-empty")
        assert (r.status_code, r.content) == (200, b"")
        r = c.get("/sync-async-iter")
        assert r.status_code == 500
        r = c.get("/sync-prepare")
        assert r.text == "StreamResponse.prepare() needs an async Request; pass content= in sync handlers"
        r = c.get("/sse-sync")
        assert r.headers["content-type"] == "text/event-stream"
        assert r.headers["cache-control"] == "x"  # caller's header kept
        assert r.text == "data: plain\n\nevent: tick\nid: 1\nretry: 10\ndata: multi\ndata: line\n\n"


# ------------------------------------------------------------------ FileResponse
@pytest.fixture
def files(tmp_path: Path) -> Path:
    (tmp_path / "small.txt").write_bytes(SMALL)
    (tmp_path / "big.bin").write_bytes(os.urandom(BIG_SIZE))
    (tmp_path / "doc.json.gz").write_bytes(gzip.compress(b"{}"))
    (tmp_path / "blob.zzunknown").write_bytes(b"?")
    (tmp_path / "sub").mkdir()
    return tmp_path


def file_app(root: Path) -> Application:
    app = Application()

    @app.route("*", "/a/{name}")
    async def a_file(request: Request) -> FileResponse:
        return _file_for(root, request)

    @app.route("*", "/s/{name}")
    def s_file(request: SyncRequest) -> FileResponse:
        return _file_for(root, request)

    return app


def _file_for(root: Path, request) -> FileResponse:
    q = request.query
    kw = {}
    if "status" in q:
        kw["status"] = int(q["status"])
    if "ctype" in q:
        kw["content_type"] = q["ctype"]
    return FileResponse(root / request.match_info["name"], chunk_size=64 * 1024, **kw)


@pytest.fixture(params=["a", "s"], ids=["async", "sync"])
def side(request) -> str:
    return request.param


def test_file_basic_metadata(serve, files, side):
    with serve(file_app(files)) as srv, Client(config=CFG, base_url=srv.url()) as c:
        r = c.get(f"/{side}/small.txt")
        assert r.status_code == 200 and r.content == SMALL
        assert r.headers["content-type"].startswith("text/plain")
        assert r.headers["accept-ranges"] == "bytes"
        assert r.headers["content-length"] == "100"
        mtime = datetime.fromtimestamp(int((files / "small.txt").stat().st_mtime), UTC)
        assert r.headers["last-modified"] == format_datetime(mtime, usegmt=True)
        assert r.headers["etag"].startswith('"') and r.headers["etag"].endswith('-64"')

        r = c.get(f"/{side}/doc.json.gz")
        assert r.headers["content-type"] == "application/json"
        assert r.headers["content-encoding"] == "gzip"

        r = c.get(f"/{side}/blob.zzunknown")
        assert r.headers["content-type"] == "application/octet-stream"
        r = c.get(f"/{side}/small.txt?ctype=application/x-custom")
        assert r.headers["content-type"] == "application/x-custom"

        assert c.get(f"/{side}/missing.txt").status_code == 404
        assert c.get(f"/{side}/sub").status_code == 404  # a directory is not a file


def test_file_head_sends_metadata_without_body(serve, files, side):
    with serve(file_app(files)) as srv, Client(config=CFG, base_url=srv.url()) as c:
        get = c.get(f"/{side}/big.bin")
        r = c.head(f"/{side}/big.bin")
        assert r.status_code == 200 and r.content == b""
        assert r.headers["etag"] == get.headers["etag"]
        assert r.headers["last-modified"] == get.headers["last-modified"]
        assert r.headers["accept-ranges"] == "bytes"


@pytest.mark.xfail(
    strict=True,
    reason="response.py:370-371/394-395 respond(..., None) for HEAD; the native layer then rewrites "
    "Content-Length to 0 instead of the file size a GET would return (RFC 9110 9.3.2)",
)
def test_file_head_content_length_matches_get(serve, files, side):
    with serve(file_app(files)) as srv, Client(config=CFG, base_url=srv.url()) as c:
        assert c.head(f"/{side}/small.txt").headers["content-length"] == "100"


def test_file_conditional_requests(serve, files, side):
    with serve(file_app(files)) as srv, Client(config=CFG, base_url=srv.url()) as c:
        url = f"/{side}/small.txt"
        first = c.get(url)
        etag, lm = first.headers["etag"], first.headers["last-modified"]
        mtime = datetime.fromtimestamp(int((files / "small.txt").stat().st_mtime), UTC)
        cases = [
            ({"If-None-Match": etag}, 304),
            ({"If-None-Match": f'"nope", W/{etag}'}, 304),
            ({"If-None-Match": "*"}, 304),
            ({"If-None-Match": '"nope"'}, 200),
            ({"If-None-Match": '"nope"', "If-Modified-Since": lm}, 200),  # INM takes precedence
            ({"If-Modified-Since": lm}, 304),
            ({"If-Modified-Since": format_datetime(mtime - timedelta(hours=1), usegmt=True)}, 200),
            ({"If-Modified-Since": "not a date"}, 200),
        ]
        for headers, status in cases:
            r = c.get(url, headers=headers)
            assert r.status_code == status, headers
            if status == 304:
                assert r.content == b"" and r.headers["etag"] == etag
            else:
                assert r.content == SMALL


def test_file_ranges(serve, files, side):
    with serve(file_app(files)) as srv, Client(config=CFG, base_url=srv.url()) as c:
        url = f"/{side}/small.txt"
        etag = c.get(url).headers["etag"]
        old = format_datetime(datetime(2000, 1, 1, tzinfo=UTC), usegmt=True)
        cases = [
            ({"Range": "bytes=2-5"}, 206, SMALL[2:6], "bytes 2-5/100"),
            ({"Range": "bytes=-3"}, 206, SMALL[-3:], "bytes 97-99/100"),
            ({"Range": "bytes=95-"}, 206, SMALL[95:], "bytes 95-99/100"),
            ({"Range": "bytes=0-1,4-5"}, 200, SMALL, None),  # multi-range: whole file
            ({"Range": "bytes=5-2"}, 200, SMALL, None),  # invalid: ignored
            ({"Range": "bytes=1-2", "If-Range": etag}, 206, SMALL[1:3], "bytes 1-2/100"),
            ({"Range": "bytes=1-2", "If-Range": '"stale"'}, 200, SMALL, None),
            ({"Range": "bytes=1-2", "If-Range": old}, 200, SMALL, None),
        ]
        for headers, status, body, crange in cases:
            r = c.get(url, headers=headers)
            assert (r.status_code, r.content) == (status, body), headers
            assert r.headers.get("content-range") == crange
        for bad in ("bytes=100-", "bytes=-0"):
            r = c.get(url, headers={"Range": bad})
            assert r.status_code == 416
            assert r.headers["content-range"] == "bytes */100"
        r = c.get(url + "?status=203", headers={"Range": "bytes=0-0"})  # ranges only apply to 200
        assert (r.status_code, r.content) == (203, SMALL)


async def test_big_file_streamed_full_and_ranged(serve, files, side):
    data = (files / "big.bin").read_bytes()
    with serve(file_app(files)) as srv:
        async with AsyncClient(config=CFG, base_url=srv.url()) as c:
            r = await c.get(f"/{side}/big.bin")
            assert r.status_code == 200 and r.content == data
            r = await c.get(f"/{side}/big.bin", headers={"Range": "bytes=10-"})
            assert r.status_code == 206 and r.content == data[10:]
            assert r.headers["content-range"] == f"bytes 10-{BIG_SIZE - 1}/{BIG_SIZE}"
            r = await c.get(f"/{side}/big.bin", headers={"Range": "bytes=1000-2000"})
            assert r.status_code == 206 and r.content == data[1000:2001]  # small range: inline


def test_json_response_from_sync_and_async(serve):
    app = Application()

    @app.get("/a")
    async def a(request: Request) -> Response:
        return json_response({"x": [1, 2]}, status=202, headers={"X-A": "1"})

    @app.get("/s")
    def s(request: SyncRequest) -> Response:
        return Response(text="ok", status=203, reason="Fine")

    with serve(app) as srv, Client(config=CFG, base_url=srv.url()) as c:
        r = c.get("/a")
        assert (r.status_code, r.json(), r.headers["x-a"]) == (202, {"x": [1, 2]}, "1")
        r = c.get("/s")
        assert (r.status_code, r.text, r.headers["content-type"]) == (203, "ok", "text/plain; charset=utf-8")


@pytest.mark.xfail(
    strict=True,
    reason="response.py:219/133: the reason= argument is never passed to the channel; "
    "HTTP/1.1 status lines always carry the standard phrase",
)
def test_custom_reason_phrase_on_the_wire(serve):
    app = Application()

    @app.get("/")
    def s(request: SyncRequest) -> Response:
        return Response(text="ok", status=203, reason="Fine")

    with serve(app) as srv:
        out = raw_request(srv, b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    assert out.startswith(b"HTTP/1.1 203 Fine\r\n")
