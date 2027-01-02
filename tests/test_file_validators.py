"""FileResponse and static files: the validators belong to the bytes sent, and preconditions follow RFC 9110."""

from __future__ import annotations

import os
import socket
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import (
    Application,
    AsyncRequest,
    ExecutionMode,
    FileResponse,
    SyncRequest,
)
from wirehawk.web.response import ByteRange

CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)
DATA = b"0123456789"
MTIME = 1_700_000_000  # Tue, 14 Nov 2023 22:13:20 GMT
MODIFIED, EARLIER, LATER = (
    "Tue, 14 Nov 2023 22:13:20 GMT",
    "Tue, 14 Nov 2023 22:13:19 GMT",
    "Tue, 14 Nov 2023 22:13:21 GMT",
)
SIDES = ["async", "sync", "static", "threaded"]


@pytest.fixture
def root(tmp_path: Path) -> Path:
    path = tmp_path / "root"
    path.mkdir()
    (path / "a.png").write_bytes(DATA)
    os.utime(path / "a.png", (MTIME, MTIME))
    return path


@pytest.fixture(params=SIDES)
def side(request) -> str:
    return request.param


def start(serve, side: str, root: Path, make: Callable[[Path], FileResponse] = FileResponse, **static: Any):
    """A server that sends the files of ``root`` at ``/{name}``."""
    app = Application()
    if side == "static":
        app.add_static("/", root, **static)
    elif side == "async":

        async def handler(request: AsyncRequest) -> FileResponse:
            return make(root / request.match_info["name"])

        app.router.add_route("GET", "/{name}", handler)
        app.router.add_route("POST", "/{name}", handler)
    else:

        def sync_handler(request: SyncRequest) -> FileResponse:
            return make(root / request.match_info["name"])

        app.router.add_route("GET", "/{name}", sync_handler)
        app.router.add_route("POST", "/{name}", sync_handler)
    return serve(app, mode=ExecutionMode.THREADED if side == "threaded" else ExecutionMode.AUTO)


# ------------------------------------------------------------ one file for the head and the body
@pytest.mark.parametrize("size", [1000, 600_000])
@pytest.mark.parametrize("conditional", [False, True])
def test_a_replaced_file_never_mixes_with_the_old_one(serve, root, side, monkeypatch, size, conditional):
    """The file is replaced as soon as its metadata is known."""
    path = root / "a.bin"
    path.write_bytes(b"A" * size)
    plan = FileResponse._plan
    replaced = []

    def replace(self: FileResponse, *args: Any) -> Any:
        result = plan(self, *args)
        if not replaced:
            replaced.append(True)
            new = root / "new"
            new.write_bytes(b"B" * (size // 2))
            new.replace(path)
        return result

    with start(serve, side, root) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        old = c.head("/a.bin").headers["etag"]
        monkeypatch.setattr(FileResponse, "_plan", replace)
        r = c.get("/a.bin", headers={"If-None-Match": '"other"'} if conditional else {})
        assert replaced
        assert (r.status_code, r.headers["etag"], r.content) == (200, old, b"A" * size)
        r = c.get("/a.bin")
        assert r.headers["etag"] != old and r.content == b"B" * (size // 2)


def test_a_file_replaced_after_the_comparison_is_looked_at_again(serve, root, side, monkeypatch):
    """It is compared by its path first; the open file then decides, also if that one is the client's."""
    path = root / "a.bin"
    path.write_bytes(b"old")
    new = root / "new"
    new.write_bytes(b"newer")
    opened = FileResponse._open

    def replace(self: FileResponse, *args: Any) -> int:
        new.replace(path)
        return opened(self, *args)

    with start(serve, side, root) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        etag = c.head("/new").headers["etag"]
        monkeypatch.setattr(FileResponse, "_open", replace)
        r = c.get("/a.bin", headers={"If-None-Match": etag})
        assert (r.status_code, r.headers["etag"], r.content) == (304, etag, b"")


@pytest.mark.parametrize("name", ["missing", "directory", "pipe", "socket", "loop"])
def test_what_is_no_file_is_not_found(serve, root, side, name):
    (root / "directory").mkdir()
    os.mkfifo(root / "pipe")  # opening it must not wait for a writer
    (root / "loop").symlink_to(root / "loop")
    with socket.socket(socket.AF_UNIX) as s:
        cwd = os.getcwd()
        os.chdir(root)  # the path of a socket is short
        try:
            s.bind("socket")
        finally:
            os.chdir(cwd)
        with start(serve, side, root) as srv, SyncClient(config=CFG, base_url=srv.url(), timeout=5) as c:
            assert c.get(f"/{name}").status_code == 404
            assert c.head(f"/{name}").status_code == 404
            assert c.get(f"/{name}", headers={"If-None-Match": '"x"'}).status_code == 404


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file")
def test_an_unreadable_file_is_an_error_of_the_server(serve, root, side):
    (root / "a.png").chmod(0)
    with start(serve, side, root) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get("/a.png").status_code == 500


def test_a_file_that_would_block_is_opened_again(root, monkeypatch):
    """A lease on it, e.g. of Samba: the open without waiting fails."""
    real, flags = os.open, []

    def leased(path: Any, flag: int, *args: Any, **kw: Any) -> int:
        flags.append(flag)
        if flag & os.O_NONBLOCK:
            raise BlockingIOError
        return real(path, flag, *args, **kw)

    monkeypatch.setattr(os, "open", leased)
    fd = FileResponse(root / "a.png")._open()
    monkeypatch.undo()
    os.close(fd)
    assert len(flags) == 2


# ------------------------------------------------------------ validators of the handler
@pytest.mark.parametrize("side", ["async", "sync", "threaded"])
def test_the_etag_of_the_handler_counts(serve, root, side):
    def make(path: Path) -> FileResponse:
        return FileResponse(path, headers={"ETag": '"v1,a"', "Last-Modified": EARLIER})

    with start(serve, side, root, make) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        computed = f'"{MTIME * 10**9:x}-{len(DATA):x}"'
        part = {"Range": "bytes=0-1"}
        for headers, status in [
            ({"If-None-Match": '"v1,a"'}, 304),
            ({"If-None-Match": '"x", W/"v1,a"'}, 304),
            ({"If-None-Match": '"v1'}, 200),
            ({"If-None-Match": computed}, 200),
            ({"If-Modified-Since": EARLIER}, 304),
            ({**part, "If-Range": '"v1,a"'}, 206),
            ({**part, "If-Range": computed}, 200),
            ({**part, "If-Range": EARLIER}, 206),
            ({**part, "If-Range": MODIFIED}, 200),
            ({"If-Match": '"v1,a"'}, 200),
            ({"If-Match": computed}, 412),
        ]:
            r = c.get("/a.png", headers=headers)
            assert (r.status_code, r.headers["etag"]) == (status, '"v1,a"'), headers


@pytest.mark.parametrize("side", ["async", "sync", "threaded"])
def test_a_weak_etag_is_only_compared_weakly(serve, root, side):
    def make(path: Path) -> FileResponse:
        return FileResponse(path, headers={"ETag": 'W/"v1"'})

    with start(serve, side, root, make) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get("/a.png", headers={"If-None-Match": '"v1"'}).status_code == 304
        assert c.get("/a.png", headers={"If-None-Match": 'W/"v1"'}).status_code == 304
        assert c.get("/a.png", headers={"If-Match": 'W/"v1"'}).status_code == 412
        assert c.get("/a.png", headers={"If-Match": '"v1"'}).status_code == 412
        assert c.get("/a.png", headers={"Range": "bytes=0-1", "If-Range": 'W/"v1"'}).status_code == 200


@pytest.mark.parametrize("side", ["async", "sync", "threaded"])
def test_a_response_that_is_sent_again_has_the_validators_of_the_file_now(serve, root, side):
    kept = FileResponse(root / "a.png")
    with start(serve, side, root, lambda path: kept) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        first = c.get("/a.png")
        (root / "a.png").write_bytes(b"changed")
        r = c.get("/a.png", headers={"If-None-Match": first.headers["etag"]})
        assert (r.status_code, r.content) == (200, b"changed")
        assert r.headers["etag"] != first.headers["etag"]
        assert r.headers["last-modified"] != first.headers["last-modified"]


# ------------------------------------------------------------ RFC 9110
def test_preconditions(serve, root, side):
    with start(serve, side, root) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        etag = c.get("/a.png").headers["etag"]
        part = {"Range": "bytes=0-1"}
        for headers, status in [
            ({"If-Match": etag}, 200),
            ({"If-Match": f'"x", {etag}'}, 200),
            ({"If-Match": "*"}, 200),
            ({"If-Match": '"x"'}, 412),
            ({"If-Match": f"W/{etag}"}, 412),  # compared strongly
            ({"If-Match": '"x"', "If-None-Match": etag}, 412),  # first
            ({"If-Match": etag, "If-None-Match": etag}, 304),
            ({"If-Match": '"x"', **part}, 412),
            ({"If-Unmodified-Since": EARLIER}, 412),
            ({"If-Unmodified-Since": MODIFIED}, 200),
            ({"If-Unmodified-Since": LATER}, 200),
            ({"If-Unmodified-Since": "not a date"}, 200),
            ({"If-Match": etag, "If-Unmodified-Since": EARLIER}, 200),  # If-Match replaces it
            ({"If-Modified-Since": MODIFIED}, 304),
            ({"If-Modified-Since": "Tue, 14 Nov 2023 22:13:20 -0000"}, 304),
            ({"If-Modified-Since": LATER}, 304),
            ({"If-Modified-Since": EARLIER}, 200),
            ({**part, "If-Range": MODIFIED}, 206),
            ({**part, "If-Range": LATER}, 200),
            ({**part, "If-Range": EARLIER}, 200),
            ({**part, "If-Range": f"W/{etag}"}, 200),
            ({**part, "If-None-Match": etag}, 304),
        ]:
            r = c.get("/a.png", headers=headers)
            assert r.status_code == status, headers
            assert r.headers["etag"] == etag
            if status == 200:
                assert r.content == DATA


def test_range_is_for_get_only(serve, root, side):
    with start(serve, side, root) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        for value in ("bytes=2-4", "bytes=99-"):
            r = c.head("/a.png", headers={"Range": value})
            assert (r.status_code, r.headers["content-length"]) == (200, "10")
            assert "content-range" not in r.headers


@pytest.mark.parametrize("side", ["async", "sync", "threaded"])
def test_conditions_do_not_apply_after_a_post(serve, root, side):
    """The handler did its work already."""
    with start(serve, side, root) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        for headers in ({"If-None-Match": "*"}, {"If-Match": '"x"'}, {"Range": "bytes=0-1"}):
            r = c.post("/a.png", headers=headers)
            assert (r.status_code, r.content) == (200, DATA)


@pytest.mark.parametrize("side", ["async", "sync", "threaded"])
def test_an_error_page_has_no_preconditions(serve, root, side):
    def make(path: Path) -> FileResponse:
        return FileResponse(path, status=404)

    with start(serve, side, root, make) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        etag = c.get("/a.png").headers["etag"]
        for headers in ({"If-None-Match": etag}, {"If-Modified-Since": LATER}, {"If-Match": '"x"'}):
            r = c.get("/a.png", headers=headers)
            assert (r.status_code, r.content) == (404, DATA)


@pytest.mark.parametrize("side", ["async", "sync", "threaded"])
@pytest.mark.parametrize(("headers", "status"), [({"Range": "bytes=99-"}, 416), ({"If-Match": '"x"'}, 412)])
def test_an_error_does_not_describe_the_file(serve, root, side, headers, status):
    def make(path: Path) -> FileResponse:
        own = {
            "Content-Encoding": "gzip",
            "Content-Disposition": "attachment",
            "Cache-Control": "max-age=9",
            "X-A": "1",
        }
        return FileResponse(path, headers=own)

    with start(serve, side, root, make) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        r = c.get("/a.png", headers=headers)
        assert r.status_code == status
        assert r.headers["content-type"].startswith("text/plain")
        assert "content-encoding" not in r.headers and "content-disposition" not in r.headers
        assert (r.headers["cache-control"], r.headers["x-a"]) == ("no-store", "1")
        assert r.headers.get("content-range") == ("bytes */10" if status == 416 else None)


@pytest.mark.parametrize(
    "value",
    ["bytes=+2-4", "bytes= 2 - 4", "bytes=2 -4", "bytes=1_0-", "bytes=--5", "bytes=\u0662-\u0664", "bytes=1-2-3"],
)
def test_a_malformed_range_is_ignored(value):
    assert ByteRange.parse(value, 10) is None


def test_a_number_that_is_too_long_is_ignored():
    assert ByteRange.parse(f"bytes={'9' * 5000}-", 10) is None


def test_a_file_that_comes_in_pieces_is_read_whole(root, monkeypatch):
    real = os.pread
    monkeypatch.setattr(os, "pread", lambda fd, n, offset: real(fd, min(n, 3), offset))
    fd = os.open(root / "a.png", os.O_RDONLY)
    try:
        assert FileResponse._read(fd, 1, 8) == DATA[1:9]
        assert FileResponse._read(fd, 5, 100) == DATA[5:]  # truncated meanwhile
    finally:
        os.close(fd)
