"""Static files: what the worker thread finds out about a file is used when the response is sent."""

from __future__ import annotations

import asyncio
import contextlib
import errno
import mimetypes
import os
import socket
import sys
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from concurrent.futures.thread import BrokenThreadPool
from datetime import UTC, datetime
from email.utils import format_datetime
from pathlib import Path
from typing import Any

import pytest
from wirehawk import _core
from wirehawk._runtime.bridge import LoopBridge
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.testing import make_mocked_async_request, make_mocked_sync_request
from wirehawk.web import (
    Application,
    AsyncMiddleware,
    AsyncRequest,
    ExecutionMode,
    FileResponse,
    HTTPNotFound,
    HTTPRequestRangeNotSatisfiable,
    Response,
    StaticFiles,
    StreamResponse,
    SyncMiddleware,
    SyncRequest,
    _dispatch,
)
from wirehawk.web import response as _response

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
def test_a_file_needs_the_file_system_once(serve, tree, trips, mode):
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
        assert c.get("/s/large.bin").content == LARGE
        r = c.get("/s/large.bin", headers={"Range": "bytes=300000-300009"})
        assert (r.status_code, r.content) == (206, LARGE[300000:300010])
        r = c.get("/s/large.bin", headers={"Range": "bytes=9999999-"})
        assert (r.status_code, r.headers["content-range"]) == (416, f"bytes */{len(LARGE)}")
        assert trips == []
        # One that the client has another version of is read when it is sent.
        assert c.get("/s/small.txt", headers={"If-None-Match": '"old"'}).content == SMALL
        assert trips == ["small.txt"]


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


def find(root: Path, path: str, index: str | None = None, max_read: int = 100) -> _core.FoundFile | None:
    return _core.find_file(os.fsencode(root), os.fsencode(path), None if index is None else index.encode(), max_read)


def content(found: _core.FoundFile) -> bytes | None:
    return None if found.content is None else bytes(found.content)


# States of _core._openat2(); a positive one is the error that the call answers with.
UNTRIED, WORKS, UNAVAILABLE = 0, -1, -2
HAS_OPENAT2 = _core._openat2() is not None
needs_openat2 = pytest.mark.skipif(not HAS_OPENAT2, reason="built without openat2()")


@pytest.fixture
def openat2() -> Iterator[None]:
    """The test may change the state."""
    before = _core._openat2(UNTRIED)
    yield
    _core._openat2(before)


@pytest.fixture(params=["flat", "nested", "nested-openat2"])
def base(request, tree, openat2) -> str:
    """Where the test puts its files: nested directories are opened one by one, or with openat2()."""
    if request.param == "flat":
        return ""
    (tree / "x" / "y").mkdir(parents=True)
    if request.param == "nested":
        _core._openat2(UNAVAILABLE)
    elif not HAS_OPENAT2:
        pytest.skip("built without openat2()")
    return "x/y/"


def test_what_is_found_in_directories(tree, base):
    """The same with and without openat2()."""
    top = tree / base
    (top / "a" / "b").mkdir(parents=True)
    (top / "a" / "b" / "index.html").write_bytes(b"index")
    (top / "a" / "f").write_bytes(b"f")
    for path in ("a/f", "a//f", "./a/./f", "/a/f", "//a/f"):
        found = find(tree, base + path, "index.html")
        assert found is not None
        assert (content(found), found.is_index) == (b"f", False)
    for path, index in (("a/b", "index.html"), ("a//b/", "index.html"), ("a", "b/index.html"), ("", "a/b/index.html")):
        found = find(tree, base + path, index)
        assert found is not None
        assert (content(found), found.is_index) == (b"index", True)
    assert find(tree, f"{base}a/b", "../b/index.html") is None
    for path in (
        "a/b",
        "a/missing",
        "missing/b/f",
        "a/f/f",
        "a/f/f/f",
        "../a/f",
        "a/../a/f",
        "a/f\0",
        "a/b/" + "n" * 300,
    ):
        assert find(tree, base + path) is None


@pytest.mark.skipif(sys.platform != "linux", reason="Linux")
def test_linux_has_openat2(tree, openat2):
    """The fallback would hide it if the call were missing or wrong."""
    assert HAS_OPENAT2, "built without <linux/openat2.h>: find_file() opens directories one by one"
    (tree / "a" / "b").mkdir(parents=True)
    (tree / "a" / "b" / "f").write_bytes(b"f")
    assert find(tree, "a/b/f") is not None
    state = _core._openat2()
    if state == UNAVAILABLE and not (os.environ.get("CI") or os.environ.get("CIBUILDWHEEL")):
        pytest.skip("the system doesn't allow openat2()")
    assert state == WORKS


@needs_openat2
@pytest.mark.parametrize("path", ["f", "a/f", "/./a//f"])
def test_openat2_is_for_nested_directories(tree, openat2, path):
    (tree / "a").mkdir()
    for file in (tree / "f", tree / "a" / "f"):
        file.write_bytes(b"f")
    _core._openat2(errno.ENOENT)
    assert find(tree, path) is not None
    assert find(tree, "", path) is not None
    (tree / "a" / "b").mkdir()
    (tree / "a" / "b" / "f").write_bytes(b"f")
    assert find(tree, "a/b/f") is None
    assert find(tree, "", "a/b/f") is None


@needs_openat2
@pytest.mark.parametrize(
    "name", ["ENOSYS", "EPERM", "EACCES", "EXDEV", "EAGAIN", "EINVAL", "E2BIG", "EMFILE", "ENOMEM"]
)
def test_openat2_that_fails(tree, openat2, name):
    """The directories are opened one by one then, and that decides."""
    (tree / "a" / "b").mkdir(parents=True)
    (tree / "a" / "b" / "f").write_bytes(b"f")
    (tree / "l").symlink_to(tree / "a")
    code = getattr(errno, name)
    for path, expected in (("a/b/f", b"f"), ("a/b/missing", None), ("a/x/f", None), ("l/b/f", None)):
        _core._openat2(code)
        for _ in range(2):
            found = find(tree, path)
            assert (None if found is None else content(found)) == expected
        # Not tried again if the system doesn't have it.
        assert _core._openat2() == (UNAVAILABLE if name in ("ENOSYS", "EPERM") else code)


@needs_openat2
@pytest.mark.parametrize("name", ["ENOENT", "ENOTDIR", "ELOOP"])
def test_openat2_that_finds_nothing(tree, openat2, name):
    (tree / "a" / "b").mkdir(parents=True)
    (tree / "a" / "b" / "f").write_bytes(b"f")
    _core._openat2(getattr(errno, name))
    assert find(tree, "a/b/f") is None


@needs_openat2
def test_openat2_stays_unavailable(tree, openat2):
    """Also if it still worked for a lookup at the same time."""
    (tree / "a" / "b").mkdir(parents=True)
    (tree / "a" / "b" / "f").write_bytes(b"f")
    results: list[bool] = []

    def look() -> None:
        results.append(all(find(tree, "a/b/f") is not None for _ in range(500)))

    for _ in range(20):
        _core._openat2(UNTRIED)
        threads = [threading.Thread(target=look) for _ in range(4)]
        for thread in threads:
            thread.start()
        _core._openat2(errno.ENOSYS)
        for thread in threads:
            thread.join()
        find(tree, "a/b/f")
        assert _core._openat2() == UNAVAILABLE
    assert results == [True] * 80


def test_a_path_that_is_too_long_for_one_call(tree, base):
    (tree / base / "a" / "b").mkdir(parents=True)
    (tree / base / "a" / "b" / "f").write_bytes(b"f")
    long = "a/" + "./" * 5000 + "b/f"
    found = find(tree, base + long)
    assert found is not None
    assert content(found) == b"f"
    assert find(tree, base + long + "/f") is None


async def test_nested_files_on_the_worker_threads(tree, base):
    (tree / base / "f").write_bytes(b"f")
    (tree / base / "l").symlink_to(tree / base)
    loop = asyncio.get_running_loop()
    bridge, workers = LoopBridge.for_loop(loop), _core.FileWorkers(1)
    for path, expected in (("f", b"f"), ("missing", None), ("l/f", None), ("l/l/f", None)):
        future: asyncio.Future[_core.FoundFile | None] = loop.create_future()
        workers.find_file(os.fsencode(tree), os.fsencode(base + path), None, 100, bridge.native, future)
        found = await future
        assert (None if found is None else content(found)) == expected


@MODES
def test_nested_files_are_served(serve, tree, base, mode):
    (tree / base / "f").write_bytes(b"f")
    (tree / base / "l").symlink_to(".")
    app = Application()
    app.add_static("/s", tree)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get(f"/s/{base}f").content == b"f"
        for path in ("missing", "l/f", "l/l/f"):
            assert c.get(f"/s/{base}{path}").status_code == 404


def test_what_is_found(tree):
    (tree / "a" / "b").mkdir(parents=True)
    (tree / "a" / "b" / "index.html").write_bytes(b"index")
    st = (tree / "small.txt").stat()
    found = find(tree, "small.txt", "index.html")
    assert found is not None
    assert (found.st_mode, found.st_size, found.st_mtime_ns) == (st.st_mode, st.st_size, st.st_mtime_ns)
    assert (content(found), found.is_index) == (SMALL, False)
    for path in ("a/b", "a//b/", "./a/./b"):
        found = find(tree, path, "index.html")
        assert found is not None
        assert (content(found), found.is_index) == (b"index", True)
    found = find(tree / "a" / "b", "", "index.html")
    assert found is not None
    assert found.is_index
    found = find(tree, "a", "b/index.html")  # the index may be further below
    assert found is not None
    assert content(found) == b"index"
    for path, index in (("a/b", None), ("", None), ("a", "index.html"), ("a/b/x", "index.html"), ("a", "../small.txt")):
        assert find(tree, path, index) is None
    for path in ("..", "a/../small.txt", "small.txt\0", "a/b/index.html/", "/etc/passwd"):
        assert (find(tree, path) is None) is (path != "a/b/index.html/")  # StaticFiles refuses the slash
    assert find(tree / "missing", "small.txt") is None


def test_how_much_is_read(tree):
    for limit, expected, is_open in ((10, SMALL, False), (9, None, True), (-1, None, False)):
        found = find(tree, "small.txt", max_read=limit)
        assert found is not None
        assert (found.st_size, content(found)) == (len(SMALL), expected)
        fd = found.detach()
        assert (fd is not None) is is_open
        if fd is not None:
            with open(fd, "rb") as file:
                assert file.read() == SMALL
            assert found.detach() is None  # the caller has it
        assert not found.is_open
    empty = find(tree, "empty.txt", max_read=0)
    assert empty is not None
    assert content(empty) == b""


@pytest.mark.parametrize("where", ["file", "directory", "above", "index"])
def test_symlinks_are_not_followed(tree, base, where):
    """Relative ones neither: they don't leave the root, so openat2() would follow them if it were allowed to."""
    root, tree = tree, tree / base
    inside = tree / "a" / "b"
    inside.mkdir(parents=True)
    (inside / "f").write_bytes(b"f")
    link = {"file": tree / "l", "directory": tree / "l", "above": tree / "l", "index": inside / "l"}[where]
    target = {"file": inside / "f", "directory": inside, "above": tree / "a", "index": inside / "f"}[where]
    link.symlink_to(target)
    path, index = {"file": ("l", None), "directory": ("l", "f"), "above": ("l/b/f", None), "index": ("a/b", "l")}[where]
    assert find(root, base + path, index) is None
    link.unlink()
    link.symlink_to(os.path.relpath(target, link.parent))
    assert link.resolve() == target.resolve()
    assert find(root, base + path, index) is None


def test_a_directory_that_is_swapped_for_a_symlink_never_leads_out(tree, base):
    """Whenever it happens: the content is that of the file inside, or there is none."""
    root, tree = tree, tree / base
    (tree / "d").mkdir()
    (tree / "d" / "f").write_bytes(b"inside")
    outside = tree.parent / "outside"
    outside.mkdir()
    (outside / "f").write_bytes(b"secret")
    (tree / "link").symlink_to(outside)
    stop = threading.Event()

    def swap() -> None:
        while not stop.is_set():
            (tree / "d").rename(tree / "kept")
            (tree / "link").rename(tree / "d")
            (tree / "d").rename(tree / "link")
            (tree / "kept").rename(tree / "d")

    thread = threading.Thread(target=swap)
    thread.start()
    try:
        seen = {None if (found := find(root, f"{base}d/f")) is None else content(found) for _ in range(20_000)}
    finally:
        stop.set()
        thread.join()
    assert seen <= {None, b"inside"}
    assert b"inside" in seen


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX files")
@pytest.mark.parametrize("other", ["symlink", "pipe", "sizes"])
def test_a_file_that_changes_during_the_lookup(tree, other):
    """The content is all of the file, with its size, or there is none; and a pipe is no wait."""
    file, spare = tree / "small.txt", tree / "spare"
    if other == "symlink":
        spare.symlink_to(tree.parent / "outside.txt")
    elif other == "pipe":
        os.mkfifo(spare)
    stop = threading.Event()

    def change() -> None:
        while not stop.is_set():
            if other == "sizes":
                file.write_bytes(b"x" * 50)
                file.write_bytes(b"y" * 7)
            else:
                file.rename(tree / "kept")
                spare.rename(file)
                file.rename(spare)
                (tree / "kept").rename(file)

    thread = threading.Thread(target=change)
    thread.start()
    seen = set()
    try:
        for _ in range(20_000):
            found = find(tree, "small.txt")
            if found is not None and found.content is not None:
                assert len(found.content) == found.st_size
                seen.add(bytes(found.content))
    finally:
        stop.set()
        thread.join()
    if other != "sizes":
        assert seen == {SMALL}


@pytest.mark.parametrize(
    "ns", [-1_500_000_000, 1_000_000_000_999_999_999, 9_300_000_000 * 10**9], ids=["1969", "fraction", "2264"]
)
def test_the_time_of_a_file(serve, tree, ns):
    """Also outside of what 64 bits of nanoseconds can hold, and the same for a FileResponse without StaticFiles."""
    try:
        os.utime(tree / "small.txt", ns=(ns, ns))
    except (OSError, OverflowError):
        pytest.skip("the file system has no such time")
    if (tree / "small.txt").stat().st_mtime_ns != ns:
        pytest.skip("the file system has no such time")
    app = Application()
    app.add_static("/s", tree)

    @app.get("/direct")
    async def direct(request: AsyncRequest) -> FileResponse:
        return FileResponse(tree / "small.txt")

    with serve(app) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        for path in ("/s/small.txt", "/direct"):
            headers = c.get(path).headers
            assert headers["etag"] == f'"{ns:x}-a"'
            assert headers["last-modified"] == format_datetime(datetime.fromtimestamp(ns // 10**9, UTC), usegmt=True)
            assert c.get(path, headers={"If-None-Match": headers["etag"]}).status_code == 304


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX limits")
async def test_without_a_free_descriptor_nothing_is_missing(tree, base):
    """It is an error, not a 404, and the same one in every mode."""
    import resource

    limits = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, limits)  # fails here, not at the end
    loop = asyncio.get_running_loop()
    bridge, workers = LoopBridge.for_loop(loop), _core.FileWorkers(1)
    future: asyncio.Future[_core.FoundFile | None] = loop.create_future()
    (tree / base / "f").write_bytes(b"f")

    def lowest_free() -> int:
        """The descriptor that the next open() gets. Only good until something else opens or closes one:
        asked for directly before the limit is set, with no await in between."""
        with open(tree / "small.txt", "rb") as file:
            return file.fileno()

    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (lowest_free(), limits[1]))
        with pytest.raises(OSError) as at_once:
            find(tree, f"{base}f")
        workers.find_file(os.fsencode(tree), os.fsencode(f"{base}f"), None, 100, bridge.native, future)
        with pytest.raises(OSError) as later:
            await future
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, limits)
    if base:  # with a descriptor for the root, but none for the directory of the file
        try:
            # Asked for again: the await above let other code run, which may have closed a lower one.
            resource.setrlimit(resource.RLIMIT_NOFILE, (lowest_free() + 1, limits[1]))
            with pytest.raises(OSError) as nested:
                find(tree, f"{base}f")
        finally:
            resource.setrlimit(resource.RLIMIT_NOFILE, limits)
        assert nested.value.errno == errno.EMFILE
    # The number, as the text depends on the C library.
    assert (at_once.value.errno, later.value.errno) == (errno.EMFILE, errno.EMFILE)


async def test_the_threads_never_wait_for_the_gil(tree):
    """One of them finishes all lookups while the event loop keeps the GIL."""
    loop = asyncio.get_running_loop()
    bridge = LoopBridge.for_loop(loop)
    workers = _core.FileWorkers(1)
    interval = sys.getswitchinterval()
    futures: list[asyncio.Future[_core.FoundFile | None]] = [loop.create_future() for _ in range(5)]
    sys.setswitchinterval(100)
    try:
        for future in futures:
            workers.find_file(os.fsencode(tree), b"small.txt", None, 100, bridge.native, future)
        end = time.monotonic() + 5
        while time.monotonic() < end and not futures[-1].done():
            bridge.native.drain()
        done = [f.done() for f in futures]
    finally:
        sys.setswitchinterval(interval)
    assert done == [True] * 5
    for future in futures:
        found = future.result()
        assert found is not None
        assert content(found) == SMALL


async def test_a_lookup_whose_request_is_cancelled(tree):
    loop = asyncio.get_running_loop()
    bridge, workers = LoopBridge.for_loop(loop), _core.FileWorkers(1)
    cancelled: asyncio.Future[_core.FoundFile | None] = loop.create_future()
    workers.find_file(os.fsencode(tree), b"small.txt", None, 100, bridge.native, cancelled)
    cancelled.cancel()
    missing: asyncio.Future[_core.FoundFile | None] = loop.create_future()
    workers.find_file(os.fsencode(tree), b"missing", None, 100, bridge.native, missing)
    assert await missing is None
    assert cancelled.cancelled()


@pytest.mark.parametrize("version", [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2, HTTPVersion.HTTP_3])
@MODES
def test_all_protocols(serve, tree, pki, version, mode):
    medium = LARGE[:100_003]  # read, and sent in several pieces
    (tree / "medium.bin").write_bytes(medium)
    app = Application()
    app.add_static("/s", tree)
    config = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=True, http_version=version)
    with (
        serve(app, mode=mode, tls=pki.server_tls(), http3=True) as srv,
        SyncClient(config=config, base_url=srv.url()) as c,
    ):
        r = c.get("/s/small.txt")
        assert r.http_version.startswith(f"HTTP/{int(version)}")
        assert r.content == SMALL
        assert c.get("/s/small.txt", headers={"If-None-Match": r.headers["etag"]}).status_code == 304
        assert c.get("/s/medium.bin").content == medium
        r = c.get("/s/medium.bin", headers={"Range": "bytes=1001-90000"})
        assert (r.status_code, r.content) == (206, medium[1001:90001])
        assert c.head("/s/large.bin").headers["content-length"] == str(len(LARGE))
        assert c.get("/s/large.bin").content == LARGE
        assert c.get("/s/large.bin", headers={"Range": "bytes=5-300004"}).content == LARGE[5:300005]
        assert c.get("/s/missing").status_code == 404


def test_the_server_stops_during_lookups(serve, tree):
    """And its clients are gone."""
    app = Application()
    app.add_static("/s", tree)
    for _ in range(5):
        with serve(app) as srv:
            address = ("127.0.0.1", int(srv.url().rsplit(":", 1)[1].strip("/")))
            clients = [socket.create_connection(address) for _ in range(20)]
            for sock in clients:
                sock.sendall(b"GET /s/small.txt HTTP/1.1\r\nHost: x\r\n\r\n" * 10)
            for sock in clients[::2]:
                sock.close()
        for sock in clients:
            sock.close()


def test_an_index_that_no_file_can_have(tree):
    with pytest.raises(ValueError, match="surrogates"):
        StaticFiles(tree, index="\ud800")


@pytest.mark.skipif(not os.path.exists("/proc/version"), reason="needs a file with a wrong size")
def test_a_file_with_more_than_its_size_is_not_taken():
    found = find(Path("/proc"), "version")
    assert found is not None
    assert (found.st_size, content(found)) == (0, None)


def test_a_part_of_the_content(tree):
    found = find(tree, "small.txt")
    assert found is not None
    whole = found.content
    assert whole is not None
    assert len(whole) == 10
    part = whole.part(2, 5)
    assert (len(part), bytes(part), bytes(part.part(1, 4))) == (5, SMALL[2:7], SMALL[3:7])
    assert bytes(whole.part(10, 0)) == bytes(part.part(5, 0)) == b""
    for piece, offset, length in ((whole, 0, 11), (whole, 11, 0), (part, 1, 5), (whole, 5, 2**64 - 1)):
        with pytest.raises(ValueError, match="not a part"):
            piece.part(offset, length)
    with pytest.raises(TypeError):
        whole.part(-1, 5)
    del found, whole
    assert bytes(part) == SMALL[2:7]  # it owns the memory, too


@pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="needs /proc")
def test_who_closes_an_open_file(tree):
    def large() -> _core.FoundFile:
        found = find(tree, "large.bin")
        assert found is not None
        assert found.is_open
        assert len(open_files(tree)) == 1
        return found

    found = large()
    for _ in range(2):
        found.close()
        assert (found.is_open, found.detach(), open_files(tree)) == (False, None, [])
    with pytest.raises(ValueError, match="not open"):
        found.range(0, 10, 10)
    found = large()
    for wrong in ((-1, 10, 10), (0, -1, 10), (0, 10, 0)):
        with pytest.raises(ValueError, match="invalid file range"):
            found.range(*wrong)
        assert found.is_open
    part = found.range(5, 10, 10)
    assert not found.is_open
    found.close()
    assert len(open_files(tree)) == 1  # that of the range, without a duplicate
    del part
    assert open_files(tree) == []
    found = large()
    del found
    assert open_files(tree) == []


@pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="needs /proc")
def test_no_descriptor_stays_open(tree, base):
    root, tree = tree, tree / base
    (tree / "a" / "b").mkdir(parents=True)
    (tree / "a" / "b" / "index.html").write_bytes(b"index")
    (tree / "a" / "l").symlink_to(tree)
    (tree / "large.bin").write_bytes(LARGE)
    before = len(os.listdir("/proc/self/fd"))
    for path in ("small.txt", "a/b", "a/b/index.html", "a/l/small.txt", "a/b/missing", "large.bin", "a/../x"):
        for _ in range(50):
            find(root, base + path, "index.html")
    assert len(os.listdir("/proc/self/fd")) < before + 50


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root reads everything")
def test_a_directory_that_can_not_be_listed(tree, base):
    root, tree = tree, tree / base
    (tree / "d").mkdir()
    (tree / "d" / "f").write_bytes(b"f")
    (tree / "d").chmod(0o311)
    try:
        found = find(root, f"{base}d/f")
        assert found is not None
        assert content(found) == b"f"
        (tree / "d").chmod(0o600)  # nor searched
        assert find(root, f"{base}d/f") is None
        assert find(root, f"{base}d/d/f") is None
    finally:
        (tree / "d").chmod(0o755)


@pytest.mark.parametrize("is_async", [False, True])
def test_symlinks_inside_the_tree(serve, tree, is_async):
    (tree / "d").mkdir()
    (tree / "d" / "index.html").symlink_to(tree / "small.txt")
    (tree / "l").symlink_to(tree / "d")
    (tree / "out").symlink_to(tree.parent)
    (tree / "e").mkdir()
    (tree / "e" / "index.html").symlink_to(tree.parent / "outside.txt")
    files = StaticFiles(tree, follow_symlinks=True)

    async def async_handler(request: AsyncRequest) -> StreamResponse:
        return files(request)

    def handler(request: SyncRequest) -> StreamResponse:
        return files(request)

    app = Application()
    app.router.add_route("GET", "/s/{tail:.*}", async_handler if is_async else handler)
    with serve(app) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        for path in ("l", "l/", "d/index.html", "small.txt"):
            r = c.get(f"/s/{path}")
            assert (r.status_code, r.content) == (200, SMALL), path
        assert {p: c.get(f"/s/{p}").status_code for p in ("out/outside.txt", "e", "small.txt/", "missing", "")} == {
            "out/outside.txt": 403,
            "e": 403,
            "small.txt/": 404,
            "missing": 404,
            "": 404,
        }
    assert files.resolve("l") == tree / "small.txt"
    with pytest.raises(HTTPNotFound):
        files.resolve("\udcff\ud800")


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


def after_the_handler(mode: ExecutionMode, change: Callable[[FileResponse], None]) -> AsyncMiddleware | SyncMiddleware:
    if mode is ExecutionMode.AUTO:
        return Change(change)

    class ChangeSync(SyncMiddleware):
        def __call__(self, request: SyncRequest, handler: Any) -> StreamResponse:
            response = handler(request)
            assert isinstance(response, FileResponse)
            change(response)
            return response

    return ChangeSync()


CONDITIONAL = {"If-None-Match": '"old"'}


@MODES
@pytest.mark.parametrize("follow", [False, True])
@pytest.mark.parametrize("what", ["file", "directory"])
@pytest.mark.parametrize("name", ["f.txt", "empty.txt"])
def test_a_symlink_that_takes_the_place_of_a_file_is_not_followed(serve, tree, base, mode, follow, what, name):
    """A conditional request opens the file when it is sent: under the same rules as when it was found."""
    place = tree / base / "d"
    place.mkdir()
    (place / name).write_bytes(b"inside" if name == "f.txt" else b"")
    outside = tree.parent / "d"
    outside.mkdir()
    (outside / name).write_bytes(b"secret")

    def change(response: FileResponse) -> None:
        if what == "file":
            (place / name).unlink()
            (place / name).symlink_to(outside / name)
        else:
            place.rename(tree / "moved")
            place.symlink_to(outside)

    app = Application(middlewares=[after_the_handler(mode, change)])
    app.add_static("/s", tree, follow_symlinks=follow)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        r = c.get(f"/s/{base}d/{name}", headers=CONDITIONAL)
        if what == "file":
            assert (r.status_code, b"secret" in r.content) == (404, False)
        else:  # the file is still where it was found
            assert (r.status_code, r.content) == (200, b"inside" if name == "f.txt" else b"")


@MODES
@pytest.mark.parametrize("headers", [{}, CONDITIONAL])
@pytest.mark.parametrize("name", ["small.txt", "large.bin"])
@pytest.mark.parametrize("how", ["super", "super, links", "own"])
def test_a_subclass_does_not_follow_a_symlink_either(serve, tree, mode, headers, name, how):
    """Its own rules choose the file, those of the directory still apply to it."""

    class Own(StaticFiles):
        def resolve(self, tail: str) -> Path:
            return self.directory / tail if tail == "link" or how == "own" else StaticFiles.resolve(self, tail)

    (tree.parent / "secret").write_bytes(b"secret")
    (tree / "link").symlink_to(tree.parent / "secret")
    content = (tree / name).read_bytes()
    swapped: list[bool] = []

    def change(response: FileResponse) -> None:
        if swapped:
            (tree / name).unlink()
            (tree / name).symlink_to(tree.parent / "secret")

    app = Application(middlewares=[after_the_handler(mode, change)])
    app.router.add_route("GET", "/s/{tail:.*}", Own(tree, follow_symlinks=how == "super, links"))
    with serve(app, mode=mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get(f"/s/{name}", headers=headers).content == content
        if how != "super, links":
            assert c.get("/s/link", headers=headers).status_code == 404
        swapped.append(True)
        r = c.get(f"/s/{name}", headers=headers)
        if headers:
            assert r.status_code == 404
        else:  # it was read, or opened, when it was found
            assert (r.status_code, r.content) == (200, content)


@MODES
def test_what_a_subclass_may_still_choose(serve, tree, mode):
    """A file elsewhere, and a symlink if it follows them."""

    class Own(StaticFiles):
        def resolve(self, tail: str) -> Path:
            return self.directory / tail

    outside = tree.parent / "chosen"
    outside.write_bytes(b"chosen")

    class Chosen(StaticFiles):
        def resolve(self, tail: str) -> Path:
            return self.directory / ".." / "chosen"

    class Elsewhere(StaticFiles):
        def resolve(self, tail: str) -> Path:
            return StaticFiles(outside.parent).resolve("chosen")  # of other files

    (tree / "link").symlink_to(outside)
    app = Application()
    app.router.add_route("GET", "/s/{tail:.*}", Own(tree))
    app.router.add_route("GET", "/links/{tail:.*}", Own(tree, follow_symlinks=True))
    app.router.add_route("GET", "/up", Chosen(tree))
    app.router.add_route("GET", "/else", Elsewhere(tree))
    with serve(app, mode=mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        for path, status in (("/s/link", 404), ("/s/missing", 404), ("/links/link", 200), ("/up", 200), ("/else", 200)):
            r = c.get(path)
            assert (r.status_code, r.content == b"chosen") == (status, status == 200), path


def test_a_response_that_is_sent_again_does_not_follow_a_symlink(serve, tree):
    """It looks at the file again, for HEAD as well."""
    (tree.parent / "secret").write_bytes(b"secret")
    files, sent = StaticFiles(tree), []
    app = Application()

    @app.route("*", "/s/{tail:.*}")
    def handler(request: SyncRequest) -> StreamResponse:
        if not sent:
            sent.append(files(request))
        return sent[0]

    with serve(app) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get("/s/small.txt").content == SMALL
        assert c.get("/s/small.txt").content == SMALL
        assert c.head("/s/small.txt").headers["content-length"] == str(len(SMALL))
        (tree / "small.txt").unlink()
        (tree / "small.txt").symlink_to(tree.parent / "secret")
        for method in ("GET", "HEAD"):
            for headers in ({}, CONDITIONAL):
                assert c.request(method, "/s/small.txt", headers=headers).status_code == 404


def test_open_file(tree, base, monkeypatch):
    top = tree / base
    (top / "f").write_bytes(b"f")
    (top / "l").symlink_to("f")
    (top / "up").symlink_to(tree.parent)
    os.mkfifo(top / "pipe")
    monkeypatch.chdir(top)  # the path of a socket must be short
    with socket.socket(socket.AF_UNIX) as s:
        s.bind("socket")

    def opened(path: str) -> bytes | None:
        fd = _core.open_file(os.fsencode(tree), os.fsencode(base + path))
        if fd is None:
            return None
        assert not os.get_inheritable(fd)
        with open(fd, "rb") as file:
            return file.read()

    assert opened("f") == b"f"
    for path in (
        "",
        "missing",
        "missing/f",
        "f/f",
        "l",
        "up/outside.txt",
        "../outside.txt",
        "f\0",
        "pipe",
        "socket",
        "n" * 300,
    ):
        assert opened(path) is None, path
    assert _core.open_file(os.fsencode(tree / "missing"), b"f") is None


@pytest.mark.parametrize("name", ["small.txt", "app.js"])
def test_a_found_file_is_opened_where_it_was_found(tree, name):
    (tree / "d").mkdir()
    (tree / "d" / name).write_bytes(b"original")
    (tree / "d" / "app.js.gz").write_bytes(b"coded")

    def find() -> _core.FoundFile:
        found = _core.find_file(os.fsencode(tree), b"d/" + name.encode(), None, -1, [".gz"])
        assert found is not None
        return found

    found, late, closed = find(), find(), find()
    (tree / "d").rename(tree / "moved")
    fd = found.open()
    assert fd is not None and not os.get_inheritable(fd)
    with open(fd, "rb") as file:
        assert file.read() == (b"coded" if name == "app.js" else b"original")
    with pytest.raises(ValueError, match="already"):  # once
        found.open()
    for path in (tree / "moved").iterdir():
        path.unlink()
        path.symlink_to(tree / "small.txt")
    assert late.open() is None
    closed.close()
    with pytest.raises(ValueError, match="already"):
        closed.open()
    read = _core.find_file(os.fsencode(tree), b"small.txt", None, 1000)
    with pytest.raises(ValueError, match="already"):
        read.open()


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root may read everything")
def test_open_file_says_why_a_file_cannot_be_opened(tree):
    (tree / "small.txt").chmod(0)
    with pytest.raises(PermissionError):
        _core.open_file(os.fsencode(tree), b"small.txt")


@MODES
@pytest.mark.parametrize(
    ("name", "headers", "opened"),
    [("small.txt", {"If-None-Match": '"old"'}, False), ("large.bin", {}, True)],
    ids=["conditional", "large"],
)
@pytest.mark.parametrize("content", [b"n" * 3_000_000, b"n" * 5, None], ids=["longer", "shorter", "gone"])
def test_a_file_that_is_replaced_after_the_handler(serve, tree, mode, name, headers, opened, content):
    """What is sent is described as it was when it was opened: by the handler, or later."""
    before = (tree / name).stat()

    def change(response: FileResponse) -> None:
        if content is None:
            (tree / name).unlink()
        else:
            (tree / "new").write_bytes(content)
            (tree / "new").replace(tree / name)

    app = Application(middlewares=[after_the_handler(mode, change)])
    app.add_static("/s", tree)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        r = c.get(f"/s/{name}", headers=headers)
        if opened:
            assert (r.status_code, r.content) == (200, LARGE)
            assert r.headers["etag"] == f'"{before.st_mtime_ns:x}-{len(LARGE):x}"'
            return
        if content is None:
            assert r.status_code == 404
            return
        st = (tree / name).stat()
        assert (r.status_code, r.content) == (200, content)
        assert r.headers["etag"] == f'"{st.st_mtime_ns:x}-{len(content):x}"'


def open_files(below: Path) -> list[str]:
    names = []
    for fd in os.listdir("/proc/self/fd"):
        with contextlib.suppress(OSError):
            names.append(os.readlink(f"/proc/self/fd/{fd}"))
    return [n for n in names if n.startswith(str(below))]


@pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="needs /proc")
@MODES
@pytest.mark.parametrize("fate", ["sent", "streamed", "other response", "other path", "hook fails", "status 304"])
def test_a_large_file_is_closed(serve, tree, monkeypatch, mode, fate):
    """Whatever becomes of the response that has it open. Python gets it only if it has to read it."""
    opened = []
    open_found = FileResponse._open_found

    def spy(*args: Any) -> Any:
        opened.append(args)
        return open_found(*args)

    monkeypatch.setattr(FileResponse, "_open_found", staticmethod(spy))

    def change(response: FileResponse) -> None:
        if fate == "other response":
            raise HTTPNotFound()
        if fate == "other path":
            response.path = tree / "small.txt"

    def hook(request: Any, response: StreamResponse) -> None:
        if fate == "hook fails" and isinstance(response, FileResponse):
            raise RuntimeError("hook")
        if fate == "streamed":
            response.headers.pop("Content-Length", None)
        if fate == "status 304":
            response.status = 304

    app = Application(middlewares=[after_the_handler(mode, change)])
    app.on_response_prepare.append(hook)
    app.add_static("/s", tree)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        for headers in ({}, {"Range": "bytes=5-300004"}, {"Range": "bytes=9999999-"}):
            r = c.get("/s/large.bin", headers=headers)
            if fate in {"sent", "streamed"}:
                assert r.content == (LARGE if not headers else LARGE[5:300005]) or r.status_code == 416
        deadline = time.monotonic() + 5
        while open_files(tree) and time.monotonic() < deadline:
            time.sleep(0.01)
        assert open_files(tree) == []
        assert len(opened) == (2 if fate == "streamed" else 0)


@pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="needs /proc")
def test_an_error_does_not_keep_a_large_file_open(tree, monkeypatch):
    """Not even while somebody keeps the error, and the frames of its traceback."""
    path = tree / "large.bin"

    def response() -> tuple[FileResponse, _core.FoundFile]:
        found = find(tree, "large.bin")
        assert found is not None
        r = FileResponse(path)
        r._known = (r.path, found)
        return r, found

    r, found = response()
    request = make_mocked_sync_request("GET", "/", headers={"Range": "bytes=9999999-"})
    with pytest.raises(HTTPRequestRangeNotSatisfiable) as kept:
        r._at_hand(request)
    assert (found.is_open, open_files(tree)) == (False, [])
    del kept

    def fail(*args: Any) -> None:
        raise OSError("no")

    _, found = response()
    monkeypatch.setattr(os, "lseek", fail)
    with pytest.raises(OSError, match="no"):
        r._open_found(found, 5)
    assert open_files(tree) == []


@pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="needs /proc")
@pytest.mark.parametrize("caller", ["waits", "is cancelled"])
@pytest.mark.parametrize("how", ["refused", "cancelled", "broken"])
async def test_an_executor_that_does_not_run_keeps_no_descriptor(tree, how, caller):
    """Also while somebody keeps the error, and with it the frames of its traceback."""
    jobs: list[Future[Any]] = []

    class Executor(ThreadPoolExecutor):
        def submit(self, *args: Any, **kwargs: Any) -> Future[Any]:
            if how == "refused":
                raise RuntimeError("no more")
            jobs.append(Future())
            if caller == "waits":
                end(jobs[0])
            return jobs[0]

    def end(job: Future[Any]) -> None:
        if how == "cancelled":
            job.cancel()
        else:  # as with an initializer that fails
            job.set_exception(BrokenThreadPool("no threads"))

    found = find(tree, "small.txt", max_read=-1)
    assert found is not None
    response = FileResponse(tree / "small.txt")
    response._known, response._below = (response.path, found), (response.path, tree)
    assert open_files(tree) == [str(tree)]
    request = make_mocked_async_request("GET", "/", headers={"If-None-Match": '"old"'})
    with Executor() as executor:
        asyncio.get_running_loop().set_default_executor(executor)
        sending = asyncio.ensure_future(response._send_async(request))
        await asyncio.sleep(0)
        if caller == "is cancelled" and jobs:
            sending.cancel()
        with pytest.raises((RuntimeError, asyncio.CancelledError)) as kept:
            await sending
        if caller == "is cancelled" and jobs:
            end(jobs[0])
        await asyncio.sleep(0.01)
    assert open_files(tree) == []
    del kept


@pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="needs /proc")
@MODES
@pytest.mark.parametrize("what", ["hook", "changed", "no directory", "subclass fails", "subclass chooses another"])
def test_a_kept_error_keeps_no_descriptor(serve, tree, monkeypatch, mode, what):
    """Somebody may keep it, such as in a log record, and with it the frames of its traceback."""

    class Own(StaticFiles):
        def resolve(self, tail: str) -> Path:
            path = super().resolve(tail)
            if what == "subclass fails":
                raise RuntimeError("no")
            return path.with_name("empty.txt") if what == "subclass chooses another" else path

    def hook(request: Any, response: StreamResponse) -> None:
        if what in {"hook", "subclass chooses another"} and isinstance(response, FileResponse):
            raise RuntimeError("no")

    kept: list[BaseException] = []
    answer = _dispatch._DispatchBase.error_response

    def spy(self: Any, request: Any, error: BaseException) -> Response:
        kept.append(error)
        return answer(self, request, error)

    monkeypatch.setattr(_dispatch._DispatchBase, "error_response", spy)
    app = Application()
    app.on_response_prepare.append(hook)
    if what.startswith("subclass"):
        app.router.add_route("GET", "/s/{tail:.*}", Own(tree))
    else:
        app.add_static("/s", tree)
    path, status = {"no directory": ("/s/{}/", 404), "changed": ("/s/{}", 412)}.get(what, ("/s/{}", 500))
    headers = {"If-Match": '"other"'} if what == "changed" else {}
    with serve(app, mode=mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        for name in ("small.txt", "large.bin"):
            for more in ({}, {"If-None-Match": "*"}, {"If-None-Match": '"old"'}):
                assert c.get(path.format(name), headers={**headers, **more}).status_code == status
            assert c.head(path.format(name), headers=headers).status_code == status
        deadline = time.monotonic() + 5
        while open_files(tree) and time.monotonic() < deadline:
            time.sleep(0.01)
        assert open_files(tree) == []
    assert len(kept) == 8


def test_a_large_file_is_never_closed_on_the_loop(serve, tree, monkeypatch):
    threads: list[threading.Thread] = []
    closing = threading.Event()
    close = _response._close_quietly

    def spy(file: Any) -> None:
        if isinstance(file, _core.FoundFile):
            threads.append(threading.current_thread())
            closing.set()
        close(file)

    monkeypatch.setattr(_response, "_close_quietly", spy)
    app = Application()
    app.add_static("/s", tree)
    loops: list[threading.Thread] = []

    @app.on_response_prepare.append
    def hook(request: Any, response: StreamResponse) -> None:
        loops.append(threading.current_thread())
        response.status = 304

    with serve(app) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get("/s/large.bin").status_code == 304
        assert closing.wait(5)
    assert len(threads) == 1
    assert threads[0] is not loops[0]


@MODES
def test_a_large_file_over_tls(serve, tree, trips, pki, mode):
    app = Application()
    app.add_static("/s", tree)
    config = ClientConfig(trust_env=False, tls=pki.client_tls())
    with serve(app, mode=mode, tls=pki.server_tls()) as srv, SyncClient(config=config, base_url=srv.url()) as c:
        assert c.get("/s/large.bin").content == LARGE
        r = c.get("/s/large.bin", headers={"Range": "bytes=5-300004"})
        assert (r.status_code, r.content) == (206, LARGE[5:300005])
    assert trips == []


@MODES
def test_a_response_that_is_sent_again_reads_the_file_again(serve, tree, mode):
    kept: list[FileResponse] = []

    def again(response: FileResponse) -> StreamResponse:
        kept.append(response)
        return kept[0]

    class Again(AsyncMiddleware):
        async def __call__(self, request: AsyncRequest, handler: Any) -> StreamResponse:
            return again(await handler(request))

    class AgainSync(SyncMiddleware):
        def __call__(self, request: SyncRequest, handler: Any) -> StreamResponse:
            return again(handler(request))

    app = Application(middlewares=[Again() if mode is ExecutionMode.AUTO else AgainSync()])
    app.add_static("/s", tree)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get("/s/small.txt").content == SMALL
        assert kept[0]._known is None  # nor is the content kept
        (tree / "small.txt").write_bytes(b"second")
        assert c.get("/s/small.txt").content == b"second"


def spy_on_the_reads(monkeypatch) -> list[int]:
    """The ``max_read`` of each call that StaticFiles makes."""
    limits: list[int] = []
    locate = StaticFiles._locate

    def spy(self: StaticFiles, tail: str, max_read: int = -1, *args: Any) -> Any:
        limits.append(max_read)
        return locate(self, tail, max_read, *args)

    monkeypatch.setattr(StaticFiles, "_locate", spy)
    return limits


def test_an_async_handler_reads_nothing_on_its_loop(serve, tree, monkeypatch):
    files = StaticFiles(tree)
    readers: list[bool] = []
    read = FileResponse._read
    limits = spy_on_the_reads(monkeypatch)
    loops: list[int] = []

    def spy(*args: Any) -> bytes:
        readers.append(threading.get_ident() in loops)
        return read(*args)

    monkeypatch.setattr(FileResponse, "_read", staticmethod(spy))

    async def handler(request: AsyncRequest) -> StreamResponse:
        loops.append(threading.get_ident())
        return files(request)

    app = Application()
    app.router.add_route("GET", "/s/{tail:.*}", handler)
    with serve(app) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get("/s/small.txt").content == SMALL
    assert readers == [False]
    assert limits == [-1]


@MODES
def test_a_head_request_reads_no_content(serve, tree, monkeypatch, mode):
    limits: list[int] = []
    read_ahead = FileResponse._read_ahead

    def spy(*args: Any) -> int:
        limits.append(read_ahead(*args))
        return limits[-1]

    monkeypatch.setattr(FileResponse, "_read_ahead", spy)
    app = Application()
    app.add_static("/s", tree)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.head("/s/small.txt").headers["content-length"] == str(len(SMALL))
    assert limits == [-1]


def test_static_files_need_no_handler_thread(serve, tree):
    busy, done = threading.Event(), threading.Event()

    def block(request: SyncRequest) -> Response:
        busy.set()
        done.wait(10)
        return Response()

    app = Application()
    app.add_static("/s", tree)
    app.router.add_route("GET", "/block", block)
    with serve(app, handler_threads=1) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        blocked = threading.Thread(target=c.get, args=("/block",))
        blocked.start()
        try:
            assert busy.wait(10)
            assert c.get("/s/small.txt", timeout=5).content == SMALL
            assert c.get("/s/missing", timeout=5).status_code == 404
        finally:
            done.set()
            blocked.join()


def test_hooks_of_both_forms_see_a_static_file(serve, tree):
    async def async_hook(request: Any, response: StreamResponse) -> None:
        response.headers["X-Async"] = response.headers["ETag"]

    def hook(request: Any, response: StreamResponse) -> None:
        response.headers["X-Sync"] = str(response.status)

    app = Application()
    app.on_response_prepare += [async_hook, hook]
    app.add_static("/s", tree)
    with serve(app) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        r = c.get("/s/small.txt")
        assert (r.content, r.headers["x-async"], r.headers["x-sync"]) == (SMALL, r.headers["etag"], "200")


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX files")
def test_a_pipe_is_no_wait(tree):
    (tree / "small.txt").unlink()
    os.mkfifo(tree / "small.txt")
    assert find(tree, "small.txt") is None


def test_the_types_are_loaded_before_the_first_response(tree, monkeypatch):
    """That reads files, and a small file is sent on the event loop."""
    monkeypatch.setattr(mimetypes, "inited", False)
    StaticFiles(tree)
    assert mimetypes.inited


@MODES
def test_static_cache_control(serve, tree, mode):
    app = Application()
    policy = "public, max-age=31536000, immutable"
    app.add_static("/assets", tree, cache_control=policy)
    app.add_static("/plain", tree)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        url = "/assets/small.txt"
        full = c.get(url)
        assert full.headers["cache-control"] == policy
        assert c.head(url).headers["cache-control"] == policy
        partial = c.get(url, headers={"Range": "bytes=0-2"})
        assert (partial.status_code, partial.headers["cache-control"]) == (206, policy)
        cached = c.get(url, headers={"If-None-Match": full.headers["etag"]})
        assert (cached.status_code, cached.headers["cache-control"]) == (304, policy)
        assert "cache-control" not in c.get("/plain/small.txt").headers
        assert "cache-control" not in c.get("/assets/missing.txt").headers
        invalid = c.get(url, headers={"Range": "bytes=500-"})
        assert invalid.status_code == 416
        assert invalid.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("value", ["", " public", "max-age=0\r\nBad: value", True])
def test_invalid_static_cache_control(tree, value):
    with pytest.raises(ValueError, match="cache_control"):
        Application().add_static("/assets", tree, cache_control=value)


class OwnRules(StaticFiles):
    def resolve(self, tail: str) -> Path:
        return self.directory / "small.txt"


@MODES
def test_static_cache_control_off_the_native_path(serve, tree, mode):
    """Symlinks and a subclass with its own rules are served by a worker thread, with the same policy."""
    app = Application()
    app.add_static("/links", tree, follow_symlinks=True, cache_control="no-cache")
    app.router.add_route("GET", "/own/{tail}", OwnRules(tree, cache_control="no-store"))
    with serve(app, mode=mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get("/links/small.txt").headers["cache-control"] == "no-cache"
        assert c.get("/own/anything").headers["cache-control"] == "no-store"
