"""Static files: what the worker thread finds out about a file is used when the response is sent."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

import pytest
from wirehawk.client import ClientConfig, SyncClient
from wirehawk.web import (
    Application,
    AsyncMiddleware,
    AsyncRequest,
    ExecutionMode,
    FileResponse,
    HTTPNotFound,
    StaticFiles,
    StreamResponse,
)

CFG = ClientConfig(trust_env=False)
SMALL, LARGE = b"0123456789", bytes(range(256)) * 2048
MODES = pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    root = tmp_path / "root"
    root.mkdir()
    (root / "small.txt").write_bytes(SMALL)
    (root / "large.bin").write_bytes(LARGE)
    (root / "empty.txt").touch()
    (tmp_path / "outside.txt").write_text("outside")
    return root


@pytest.fixture
def trips(monkeypatch) -> list[str]:
    """The files that needed the file system again when they were sent."""
    names: list[str] = []
    prepare = FileResponse._prepare_file

    def spy(self: FileResponse, *args: Any) -> Any:
        names.append(self.path.name)
        return prepare(self, *args)

    monkeypatch.setattr(FileResponse, "_prepare_file", spy)
    return names


@MODES
def test_a_small_file_needs_the_file_system_once(serve, tree, trips, mode):
    app = Application()
    app.add_static("/s", tree)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        r = c.get("/s/small.txt")
        assert (r.status_code, r.content) == (200, SMALL)
        assert r.headers["content-type"] == "text/plain"
        assert c.get("/s/empty.txt").content == b""
        head = c.head("/s/large.bin")
        assert (head.headers["content-length"], head.headers["etag"]) == (
            str(len(LARGE)),
            c.head("/s/large.bin").headers["etag"],
        )
        for name in ("small.txt", "large.bin"):
            tags = c.head(f"/s/{name}").headers
            for headers in ({"If-None-Match": tags["etag"]}, {"If-Modified-Since": tags["last-modified"]}):
                r = c.get(f"/s/{name}", headers=headers)
                assert (r.status_code, r.content, r.headers["etag"]) == (304, b"", tags["etag"])
        r = c.get("/s/small.txt", headers={"Range": "bytes=2-4"})
        assert (r.status_code, r.content, r.headers["content-range"]) == (206, b"234", "bytes 2-4/10")
        r = c.get("/s/small.txt", headers={"Range": "bytes=20-"})
        assert (r.status_code, r.headers["content-range"]) == (416, "bytes */10")
        assert trips == []
        # A changed file and a large one are read when they are sent.
        assert c.get("/s/small.txt", headers={"If-None-Match": '"old"'}).content == SMALL
        assert c.get("/s/large.bin").content == LARGE
        r = c.get("/s/large.bin", headers={"Range": "bytes=300000-300009"})
        assert (r.status_code, r.content) == (206, LARGE[300000:300010])
        assert trips == ["small.txt", "large.bin", "large.bin"]


class Change(AsyncMiddleware):
    def __init__(self, change: Any) -> None:
        self.change = change

    async def __call__(self, request: AsyncRequest, handler: Any) -> StreamResponse:
        response = await handler(request)
        assert isinstance(response, FileResponse)
        self.change(response)
        return response


def test_a_middleware_may_still_change_the_response(serve, tree):
    def change(response: FileResponse) -> None:
        response.headers["ETag"] = '"own"'
        response.headers["Content-Type"] = "text/x-own"
        response.status = 203

    app = Application(middlewares=[Change(change)])
    app.add_static("/s", tree)
    with serve(app) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        r = c.get("/s/small.txt", headers={"Range": "bytes=2-4"})  # only a 200 has ranges
        assert (r.status_code, r.content) == (203, SMALL)
        assert (r.headers["etag"], r.headers["content-type"]) == ('"own"', "text/x-own")


def test_a_middleware_may_send_another_file(serve, tree):
    def change(response: FileResponse) -> None:
        response.path = tree / "large.bin"

    app = Application(middlewares=[Change(change)])
    app.add_static("/s", tree)
    with serve(app) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        r = c.get("/s/small.txt")
        assert (r.content, r.headers["content-type"]) == (LARGE, "application/octet-stream")


def test_a_subclass_with_its_own_rules(serve, tree):
    class NoText(StaticFiles):
        def resolve(self, tail: str) -> Path:
            if tail.endswith(".txt"):
                raise HTTPNotFound()
            return StaticFiles.resolve(self, tail)

    app = Application()
    app.router.add_route("GET", "/s/{tail:.*}", NoText(tree))
    with serve(app) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get("/s/small.txt").status_code == 404
        assert c.get("/s/large.bin").content == LARGE


@pytest.mark.parametrize("change", ["longer", "shorter", "gone", "symlink"])
def test_a_file_that_changes_meanwhile(serve, tree, monkeypatch, change):
    """Between the check of the path and the read."""
    file = tree / "small.txt"
    found = FileResponse._found

    def change_first(self: FileResponse, request: Any, st: os.stat_result) -> None:
        if change == "longer":
            file.write_bytes(SMALL * 2)
        elif change == "shorter":
            file.write_bytes(b"x")
        else:
            file.unlink()
            if change == "symlink":
                file.symlink_to(tree.parent / "outside.txt")
        found(self, request, st)

    monkeypatch.setattr(FileResponse, "_found", change_first)
    app = Application()
    app.add_static("/s", tree)
    with serve(app) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        r = c.get("/s/small.txt")
        assert (r.status_code, r.content if r.status_code == 200 else None) == {
            "longer": (200, SMALL * 2),
            "shorter": (200, b"x"),
            "gone": (404, None),
            "symlink": (404, None),
        }[change]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX files")
def test_what_is_no_file(serve, tree):
    os.mkfifo(tree / "pipe")
    (tree / "dir").mkdir()
    (tree / "dir" / "to-root").symlink_to(tree)
    files = StaticFiles(tree)
    for tail in ("pipe", "dir", "missing/x", "small.txt/x", "dir/to-root/small.txt", "x" * 5000, "\udcff\ud800"):
        with pytest.raises(HTTPNotFound):
            files.resolve(tail)
    app = Application()
    app.add_static("/s", tree)
    with serve(app) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get("/s/pipe").status_code == 404


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root reads everything")
def test_a_file_without_permission(serve, tree):
    (tree / "small.txt").chmod(0)
    app = Application()
    app.add_static("/s", tree)
    with serve(app) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get("/s/small.txt").status_code == 500
