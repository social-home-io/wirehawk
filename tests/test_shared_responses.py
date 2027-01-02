"""Responses that several requests share: what each client gets, and what the access log says about it."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import pytest
from wirehawk.client import ClientConfig, SyncClient
from wirehawk.web import (
    AccessLogConfig,
    Application,
    AsyncRequest,
    CompressionConfig,
    ExecutionMode,
    FileResponse,
    Request,
    Response,
    StreamResponse,
    SyncRequest,
)
from wirehawk.web.compression import ResponseCompressor

TEXT = "hello world " * 1000
FORMS = pytest.mark.parametrize("form", ["async", "sync", "threaded"])


def mode_of(form: str) -> ExecutionMode:
    return ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO


def client(srv: Any) -> SyncClient:
    return SyncClient(config=ClientConfig(trust_env=False, decompress=False), base_url=srv.url())


def add(app: Application, form: str, path: str, response: StreamResponse, respond: bool = False) -> None:
    """A route that answers each request with the same response."""
    if form == "async":

        async def handler(request: AsyncRequest) -> StreamResponse:
            if respond:
                await request.respond(response)
            return response

        app.get(path)(handler)
    else:

        def sync_handler(request: SyncRequest) -> StreamResponse:
            if respond:
                request.respond(response)
            return response

        app.get(path)(sync_handler)


@FORMS
@pytest.mark.parametrize("size", [1000, 600_000])
@pytest.mark.parametrize("hooked", [False, True])
@pytest.mark.parametrize("path", ["/static/file.bin", "/kept", "/respond"])
def test_the_access_log_shows_what_the_client_got_of_a_file(
    serve: Any, tmp_path: Path, caplog: pytest.LogCaptureFixture, form: str, size: int, hooked: bool, path: str
) -> None:
    caplog.set_level(logging.INFO, logger="wirehawk.access")
    lines: list[tuple[Any, ...]] = []

    def formatter(request: Request, response: StreamResponse | None, duration: float) -> None:
        assert response is not None
        h = response.headers
        lines.append((response.status, h.get("content-range"), h.get("etag"), h.get("x-for"), response.prepared))

    def hook(request: Request, response: StreamResponse) -> None:
        response.headers["X-For"] = request.headers["x-client"]

    (tmp_path / "file.bin").write_bytes(b"x" * size)
    kept = FileResponse(tmp_path / "file.bin")
    app = Application()
    if hooked:
        app.on_response_prepare.append(hook)
    app.add_static("/static", tmp_path)
    add(app, form, "/kept", kept)
    add(app, form, "/respond", kept, respond=True)
    got: list[tuple[Any, ...]] = []
    log = AccessLogConfig(enabled=True, formatter=formatter)
    with serve(app, mode=mode_of(form), access_log=log) as srv, client(srv) as c:
        etag = c.get(path, headers={"X-Client": "0"}).headers["etag"]
        for n, headers in enumerate(({"Range": "bytes=5-9"}, {"If-None-Match": etag}, {}), 1):
            r = c.get(path, headers={"X-Client": str(n), **headers})
            got.append((r.status_code, r.headers.get("content-range"), r.headers["etag"], r.headers.get("x-for"), True))
    assert [line[0] for line in lines] == [200, 206, 304, 200]
    assert lines[1:] == got
    assert (kept.status, kept.headers.get("etag")) == (200, None)


@FORMS
@pytest.mark.parametrize("respond", [False, True])
def test_the_access_log_shows_how_a_body_was_compressed(
    serve: Any, caplog: pytest.LogCaptureFixture, form: str, respond: bool
) -> None:
    caplog.set_level(logging.INFO, logger="wirehawk.access")
    lines: list[tuple[Any, ...]] = []

    def formatter(request: Request, response: StreamResponse | None, duration: float) -> None:
        assert isinstance(response, Response)
        h = response.headers
        lines.append((h.get("content-encoding"), h.get("vary"), bytes(response.body)))

    kept = Response(text=TEXT, headers={"Vary": "Origin"})
    app = Application()
    add(app, form, "/", kept, respond)
    log = AccessLogConfig(enabled=True, formatter=formatter)
    got: list[tuple[Any, ...]] = []
    with (
        serve(app, mode=mode_of(form), access_log=log, compression=CompressionConfig(enabled=True)) as srv,
        client(srv) as c,
    ):
        for accept in ("gzip", "br", "identity"):
            r = c.get("/", headers={"Accept-Encoding": accept})
            got.append((r.headers.get("content-encoding"), r.headers.get("vary"), r.content))
    assert [coding for coding, *_ in got] == ["gzip", "br", None]
    assert lines == got
    assert kept.headers["vary"] == "Origin"


@FORMS
def test_hooks_get_the_copy_of_a_response_that_is_false(serve: Any, tmp_path: Path, form: str) -> None:
    class False_(FileResponse):
        def __bool__(self) -> bool:
            return False

    (tmp_path / "file").write_bytes(b"content")
    kept = False_(tmp_path / "file")
    app = Application()

    @app.on_response_prepare.append
    def hook(request: Request, response: StreamResponse) -> None:
        response.headers["X-For"] = request.headers["x-client"]

    add(app, form, "/", kept)
    with serve(app, mode=mode_of(form)) as srv, client(srv) as c:
        assert [c.get("/", headers={"X-Client": n}).headers["x-for"] for n in "12"] == ["1", "2"]
    assert "x-for" not in kept.headers


@FORMS
@pytest.mark.parametrize("kind", ["text", "file"])
@pytest.mark.parametrize("respond", [False, True])
def test_a_repaired_response_is_prepared_as_well(
    serve: Any, tmp_path: Path, form: str, kind: str, respond: bool
) -> None:
    """Its head was refused, so nothing was sent: the handler can send it again."""
    (tmp_path / "file").write_text(TEXT)
    hooked: list[int] = []
    app = Application()

    @app.on_response_prepare.append
    def hook(request: Request, response: StreamResponse) -> None:
        hooked.append(1)
        response.headers["X-Hook"] = "yes"

    def make() -> Response | FileResponse:
        response = Response(text=TEXT) if kind == "text" else FileResponse(tmp_path / "file", content_type="text/plain")
        response.headers["X-Bad"] = "a\nb"
        return response

    if form == "async":

        async def handler(request: AsyncRequest) -> StreamResponse:
            response = make()
            with pytest.raises(ValueError, match="header"):
                await request.respond(response)
            del response.headers["X-Bad"]
            if respond:
                await request.respond(response)
            return response

        app.get("/")(handler)
    else:

        def sync_handler(request: SyncRequest) -> StreamResponse:
            response = make()
            with pytest.raises(ValueError, match="header"):
                request.respond(response)
            del response.headers["X-Bad"]
            if respond:
                request.respond(response)
            return response

        app.get("/")(sync_handler)
    compression = CompressionConfig(enabled=True)
    with serve(app, mode=mode_of(form), compression=compression) as srv, client(srv) as c:
        r = c.get("/", headers={"Accept-Encoding": "gzip"})
    assert (r.status_code, r.headers.get_all("x-hook")) == (200, ["yes"])
    assert r.headers.get("content-encoding") == ("gzip" if kind == "text" else None)
    assert len(hooked) == (1 if kind == "text" else 2)  # of a file, each copy goes through them


def test_a_replaced_body_is_not_kept() -> None:
    compressor = ResponseCompressor(CompressionConfig(enabled=True, min_size=10))
    response = Response(text=TEXT)
    for body in (b"small", bytearray(TEXT, "ascii"), TEXT.encode()):
        response.body = bytes(TEXT, "ascii")
        old = compressor.apply(response, "gzip")
        assert old is not None
        assert compressor.apply(response, "gzip") == old
        kept = response._compressed
        response.body = body
        compressor.apply(response, "gzip")
        assert response._compressed is not kept
