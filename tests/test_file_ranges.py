"""Several ranges of a file in one response: ``multipart/byteranges`` (RFC 9110, 14.6)."""

from __future__ import annotations

import asyncio
import os
import re
import socket
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from test_sendfile import eventually, open_files
from wirehawk import _core
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.exceptions import WirehawkError
from wirehawk.http import Headers
from wirehawk.testing import make_mocked_async_request, make_mocked_sync_request
from wirehawk.web import (
    Application,
    AsyncRequest,
    ExecutionMode,
    FileResponse,
    Request,
    StreamResponse,
    SyncRequest,
)
from wirehawk.web.response import ByteRange, RangeNotSatisfiableError

CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)
SMALL = b"0123456789" * 10
LARGE = bytes(range(256)) * 4096  # 1 MiB
SIDES = ["async", "sync", "threaded", "static", "static threaded"]
MULTIPART = "multipart/byteranges; boundary="

Part = tuple[str, str, bytes]


@pytest.fixture
def root(tmp_path: Path) -> Path:
    path = tmp_path / "root"
    path.mkdir()
    (path / "small.txt").write_bytes(SMALL)
    (path / "large.bin").write_bytes(LARGE)
    (path / "empty.txt").touch()
    return path


@pytest.fixture(params=SIDES)
def side(request: pytest.FixtureRequest) -> str:
    return request.param


def start(
    serve: Any,
    side: str,
    root: Path,
    make: Callable[[Path], FileResponse] = FileResponse,
    hook: Callable[[Request, StreamResponse], None] | None = None,
    **options: Any,
) -> Any:
    app = Application()
    if hook is not None:
        app.on_response_prepare.append(hook)
    if side.startswith("static"):
        app.add_static("/", root)
    elif side == "async":

        @app.get("/{name}")
        async def handler(request: AsyncRequest) -> FileResponse:
            return make(root / request.match_info["name"])
    else:

        @app.get("/{name}")
        def sync_handler(request: SyncRequest) -> FileResponse:
            return make(root / request.match_info["name"])

    return serve(app, mode=ExecutionMode.THREADED if "threaded" in side else ExecutionMode.AUTO, **options)


@pytest.fixture
def heads(monkeypatch: pytest.MonkeyPatch) -> list[Headers]:
    """The headers of each file response that is sent. They are not stored on the response."""
    sent: list[Headers] = []
    head = FileResponse._head

    def noted(self: FileResponse, *args: Any) -> Any:
        items = head(self, *args)
        sent.append(Headers(items))
        return items

    monkeypatch.setattr(FileResponse, "_head", noted)
    return sent


def parts(content_type: str, body: bytes) -> list[Part]:
    """The parts of the body, whose framing has to be exact: type, Content-Range and content."""
    assert content_type.startswith(MULTIPART)
    boundary = content_type.removeprefix(MULTIPART).encode()
    assert re.fullmatch(rb"[0-9a-f]{32}", boundary)
    assert body.startswith(b"--" + boundary + b"\r\n")
    assert body.endswith(b"\r\n--" + boundary + b"--\r\n")
    found = []
    for part in (b"\r\n" + body).removesuffix(b"--\r\n").split(b"\r\n--" + boundary)[1:-1]:
        head, _, content = part.removeprefix(b"\r\n").partition(b"\r\n\r\n")
        ctype, crange = head.decode().split("\r\n")
        found.append((ctype.removeprefix("Content-Type: "), crange.removeprefix("Content-Range: "), content))
    return found


def ranges_of(data: bytes, ctype: str, *spans: tuple[int, int]) -> list[Part]:
    return [(ctype, f"bytes {a}-{b}/{len(data)}", data[a : b + 1]) for a, b in spans]


# ------------------------------------------------------------ parsing
@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("bytes=0-1,4-5", [(0, 1), (4, 5)]),
        ("bytes=4-5, 0-1", [(4, 5), (0, 1)]),  # as asked for
        ("Bytes = 0-1 ,\t-2", [(0, 1), (8, 9)]),
        ("bytes=0-0,8-", [(0, 0), (8, 9)]),
        ("bytes=,0-1,,4-5,", [(0, 1), (4, 5)]),  # empty elements of a list don't count
        ("bytes=0-1,99-", [(0, 1)]),  # what isn't there is left out
        ("bytes=-0,3-4", [(3, 4)]),
        ("bytes=0-1,8-" + "9" * 30, [(0, 1), (8, 9)]),
        ("bytes=" + "9" * 30 + "-,8-", [(8, 9)]),
        ("bytes=0-4,5-9", [(0, 4), (5, 9)]),  # the whole file, and no more
        ("bytes=0-1,0-1", [(0, 1), (0, 1)]),
        ("bytes=0-1", [(0, 1)]),
        ("bytes=0-5,5-9", None),  # more than the file
        ("bytes=0-,0-,0-", None),
        ("bytes=0-1,x", None),
        ("bytes=0-1,5-4", None),
        ("bytes=0-1,-", None),
        ("bytes=0-1,2 - 4", None),
        ("bytes=99-,x", None),
        ("bytes=0-1," + "9" * 5000 + "-", None),
        ("bytes=,", None),
        ("bytes=", None),
        ("lines=0-1,4-5", None),
        ("0-1,4-5", None),
    ],
)
def test_parse_set(value: str, expected: list[tuple[int, int]] | None) -> None:
    ranges = ByteRange.parse_set(value, 10, 32)
    assert (ranges if ranges is None else [(r.start, r.end) for r in ranges]) == expected


def test_parse_set_without_a_satisfiable_range() -> None:
    for value, size in (("bytes=10-,99-100", 10), ("bytes=-0,10-", 10), ("bytes=0-,1-", 0)):
        with pytest.raises(RangeNotSatisfiableError):
            ByteRange.parse_set(value, size, 32)
    assert ByteRange.parse_set("bytes=-1,-2", 0, 32) is None  # as for one


def test_parse_set_limits_the_number_of_ranges() -> None:
    assert len(ByteRange.parse_set("bytes=" + ",".join(["0-0"] * 3), 10, 3) or ()) == 3
    assert ByteRange.parse_set("bytes=" + ",".join(["0-0"] * 4), 10, 3) is None
    assert ByteRange.parse_set("bytes=0-0,,,", 10, 3) is None  # empty ones are work, too


# ------------------------------------------------------------ over the wire
@pytest.mark.parametrize("chunk_size", [1000, 1 << 20])
def test_the_parts_are_exact(serve, root, side, chunk_size) -> None:
    with start(serve, side, root, file_chunk_size=chunk_size) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        etag = c.get("/small.txt").headers["etag"]
        r = c.get("/small.txt", headers={"Range": "bytes=90-,2-5,-1", "If-Range": etag})
        assert r.status_code == 206
        assert parts(r.headers["content-type"], r.content) == ranges_of(SMALL, "text/plain", (90, 99), (2, 5), (99, 99))
        assert r.headers["content-length"] == str(len(r.content))
        assert "content-range" not in r.headers
        assert (r.headers["etag"], r.headers["accept-ranges"]) == (etag, "bytes")
        for spans in ([(5, 9), (700_000, 700_999)], [(1, 300_000), (400_000, 1_000_000)], [(900_000, 999_999), (0, 0)]):
            value = "bytes=" + ",".join(f"{a}-{b}" for a, b in spans)
            r = c.get("/large.bin", headers={"Range": value})
            assert r.status_code == 206
            assert parts(r.headers["content-type"], r.content) == ranges_of(LARGE, "application/octet-stream", *spans)
            assert r.headers["content-length"] == str(len(r.content))
        assert c.get("/small.txt").content == SMALL
    assert eventually(lambda: open_files(root / "large.bin") == 0)


@pytest.mark.parametrize("proto", ["h1-tls", "h2", "h3"])
def test_all_protocols(serve, pki, root, side, proto) -> None:
    version = {"h2": HTTPVersion.HTTP_2, "h3": HTTPVersion.HTTP_3}.get(proto, HTTPVersion.HTTP_1_1)
    config = ClientConfig(trust_env=False, http_version=version, http3=proto == "h3", tls=pki.client_tls())
    with (
        start(serve, side, root, tls=pki.server_tls(), http3=proto == "h3") as srv,
        SyncClient(config=config, base_url=srv.url()) as c,
    ):
        for name, data, ctype, spans in (
            ("small.txt", SMALL, "text/plain", [(0, 1), (5, 50)]),
            ("large.bin", LARGE, "application/octet-stream", [(0, 1), (100_000, 900_000)]),
        ):
            r = c.get(f"/{name}", headers={"Range": "bytes=" + ",".join(f"{a}-{b}" for a, b in spans)})
            assert r.status_code == 206
            assert parts(r.headers["content-type"], r.content) == ranges_of(data, ctype, *spans)
        assert c.get("/large.bin").content == LARGE


def test_when_there_is_no_multipart(serve, root, side) -> None:
    with start(serve, side, root) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        several = "bytes=0-1,4-5"
        for headers, status, body, crange in [
            ({"Range": "bytes=2-5,100-"}, 206, SMALL[2:6], "bytes 2-5/100"),  # one is left
            ({"Range": "bytes=0-60,50-99"}, 200, SMALL, None),  # more than the file
            ({"Range": "bytes=" + ",".join(["0-0"] * 33)}, 200, SMALL, None),
            ({"Range": "bytes=0-1,x"}, 200, SMALL, None),
            ({"Range": several, "If-Range": '"stale"'}, 200, SMALL, None),
        ]:
            r = c.get("/small.txt", headers=headers)
            assert (r.status_code, r.content, r.headers.get("content-range")) == (status, body, crange), headers
            assert r.headers["content-type"] == "text/plain"
        r = c.get("/small.txt", headers={"Range": "bytes=" + ",".join(["0-0"] * 32)})
        assert len(parts(r.headers["content-type"], r.content)) == 32
        r = c.get("/small.txt", headers={"Range": "bytes=100-,200-"})
        assert (r.status_code, r.headers["content-range"]) == (416, "bytes */100")
        assert not r.headers["content-type"].startswith("multipart")
        r = c.head("/small.txt", headers={"Range": several})
        assert (r.status_code, r.headers["content-length"]) == (200, "100")
        r = c.get("/empty.txt", headers={"Range": "bytes=-1,-2"})
        assert (r.status_code, r.content) == (200, b"")


def test_each_response_has_its_own_boundary(serve, root, side) -> None:
    with start(serve, side, root) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        types = {c.get("/small.txt", headers={"Range": "bytes=0-1,4-5"}).headers["content-type"] for _ in range(3)}
    assert len(types) == 3


@pytest.mark.parametrize("side", ["async", "sync", "threaded"])
def test_the_type_of_the_parts(serve, root, side) -> None:
    def make(path: Path) -> FileResponse:
        return FileResponse(path, content_type="text/x-own; charset=utf-8")

    with start(serve, side, root, make) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        r = c.get("/small.txt", headers={"Range": "bytes=0-1,4-5"})
        assert parts(r.headers["content-type"], r.content) == ranges_of(
            SMALL, "text/x-own; charset=utf-8", (0, 1), (4, 5)
        )


@pytest.mark.parametrize("side", ["async", "sync", "threaded"])
def test_an_odd_type_is_sent_whole(serve, root, side) -> None:
    """What is no field value can't be one in a part."""

    def make(path: Path) -> FileResponse:
        return FileResponse(path, headers={"Content-Type": "text/pl\u00e4in"})

    with start(serve, side, root, make) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        r = c.get("/small.txt", headers={"Range": "bytes=0-1,4-5"})
        assert (r.status_code, r.content) == (200, SMALL)
        assert "content-range" not in r.headers


@pytest.mark.parametrize("side", ["async", "sync", "threaded"])
@pytest.mark.parametrize("proto", ["h1", "h1-tls", "h2", "h3"])
def test_parts_of_a_coded_file(serve, pki, root, side, proto) -> None:
    """The coding stays on the response, as for one range: the parts are of the coded file."""

    def make(path: Path) -> FileResponse:
        return FileResponse(path, headers={"Content-Encoding": "gzip"})

    version = {"h2": HTTPVersion.HTTP_2, "h3": HTTPVersion.HTTP_3}.get(proto, HTTPVersion.HTTP_1_1)
    tls = {} if proto == "h1" else {"tls": pki.client_tls()}
    config = ClientConfig(trust_env=False, http_version=version, http3=proto == "h3", decompress=False, **tls)
    options = {} if proto == "h1" else {"tls": pki.server_tls(), "http3": proto == "h3"}
    with start(serve, side, root, make, **options) as srv, SyncClient(config=config, base_url=srv.url()) as c:
        for name, data, ctype in (
            ("small.txt", SMALL, "text/plain"),
            ("large.bin", LARGE, "application/octet-stream"),
        ):
            last = len(data) - 1
            r = c.get(f"/{name}", headers={"Range": f"bytes=50-{last},0-9"})
            assert (r.status_code, r.headers["content-encoding"]) == (206, "gzip")
            assert parts(r.headers["content-type"], r.content) == ranges_of(data, ctype, (50, last), (0, 9))


def test_hooks_see_the_multipart_response(serve, root, side) -> None:
    seen: list[tuple[int, str | None, str | None, bool]] = []

    def hook(request: Request, response: StreamResponse) -> None:
        h = response.headers
        seen.append((response.status, h.get("content-type"), h.get("content-length"), "content-range" in h))

    with start(serve, side, root, hook=hook) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        for name in ("small.txt", "large.bin"):
            r = c.get(f"/{name}", headers={"Range": "bytes=0-1,4-5"})
            assert seen.pop() == (206, r.headers["content-type"], str(len(r.content)), False)


@pytest.mark.parametrize("chunk_size", [1000, 1 << 20])
def test_a_hook_that_changed_the_framing(serve, root, side, chunk_size) -> None:
    """The parts are then read here and sent as a stream, as is a whole file."""

    def hook(request: Request, response: StreamResponse) -> None:
        response.headers.pop("Content-Length", None)

    with (
        start(serve, side, root, hook=hook, file_chunk_size=chunk_size) as srv,
        SyncClient(config=CFG, base_url=srv.url()) as c,
    ):
        r = c.get("/large.bin", headers={"Range": "bytes=700000-999999,5-9,0-0"})
        assert (r.status_code, r.headers.get("content-length")) == (206, None)
        assert parts(r.headers["content-type"], r.content) == ranges_of(
            LARGE, "application/octet-stream", (700_000, 999_999), (5, 9), (0, 0)
        )
    assert eventually(lambda: open_files(root / "large.bin") == 0)


def test_a_connection_is_kept_after_parts_of_a_large_file(serve, root, side) -> None:
    with (
        start(serve, side, root) as srv,
        socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), 10) as s,
    ):
        ask = "GET /large.bin HTTP/1.1\r\nHost: x\r\nRange: bytes=0-299999,400000-999999\r\n\r\n"
        s.sendall((ask * 3 + "GET /small.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").encode())
        with s.makefile("rb") as stream:
            for n in range(4):
                status, fields = stream.readline(), {}
                while line := stream.readline().strip():
                    name, _, value = line.decode().partition(": ")
                    fields[name.lower()] = value
                body = stream.read(int(fields["content-length"]))
                if n == 3:
                    assert (status[9:12], body, stream.read()) == (b"200", SMALL, b"")
                else:
                    assert status[9:12] == b"206"
                    assert parts(fields["content-type"], body) == ranges_of(
                        LARGE, "application/octet-stream", (0, 299_999), (400_000, 999_999)
                    )


def test_split_checks_the_parts(root) -> None:
    with (root / "small.txt").open("rb") as f:
        body = _core.FileRange(f.fileno(), 0, 1, 1000)
    for wrong in ([], [(b"", -1, 5)], [(b"", 0, 0)], [(b"", 0, 1), (b"", 0, -1)]):
        with pytest.raises(ValueError, match="part"):
            body.split(wrong, b"")


# ------------------------------------------------------------ a response that is kept
@pytest.mark.parametrize("side", ["async", "sync", "threaded"])
@pytest.mark.parametrize("name", ["small.txt", "large.bin"])
@pytest.mark.parametrize("coding", [None, "gzip"])
def test_a_response_that_is_sent_again_starts_afresh(serve, root, side, name, coding) -> None:
    kept = FileResponse(root / name, headers={"Content-Encoding": coding} if coding else None)
    data = (root / name).read_bytes()
    config = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1, decompress=False)
    with start(serve, side, root, lambda path: kept) as srv, SyncClient(config=config, base_url=srv.url()) as c:
        first = c.get("/x")
        for headers, status in (
            ({"Range": "bytes=2-5"}, 206),
            ({"If-None-Match": first.headers["etag"]}, 304),
            ({"Range": "bytes=0-1,4-5"}, 206),
            ({"Range": "bytes=0-1,4-5"}, 206),
            ({"If-None-Match": first.headers["etag"]}, 304),
        ):
            r = c.get("/x", headers=headers)
            assert r.status_code == status
            if status == 304:
                assert "content-range" not in r.headers and r.headers["content-type"] == first.headers["content-type"]
            r = c.get("/x")
            assert (r.status_code, r.content) == (200, data), headers
            assert "content-range" not in r.headers
            assert r.headers["content-type"] == first.headers["content-type"]
            assert r.headers.get("content-encoding") == coding


async def test_what_was_changed_after_a_send_is_kept(root) -> None:
    kept = FileResponse(root / "small.txt")
    kept._send_sync(make_mocked_sync_request("GET", "/", headers={"Range": "bytes=0-1,4-5"}))
    assert kept.status == 200 and not {"content-range", "content-length", "etag"} & {k.lower() for k in kept.headers}
    kept.status, kept.headers["Content-Type"] = 404, "text/own"
    request = make_mocked_async_request("GET", "/")
    await kept._send_async(request)
    assert (kept.status, kept.headers["content-type"]) == (404, "text/own")


@pytest.mark.parametrize("side", ["async", "sync", "threaded"])
@pytest.mark.parametrize("name", ["small.txt", "large.bin"])
@pytest.mark.parametrize("asked", ["range", "ranges", "etag"])
def test_requests_that_overlap_share_a_response(serve, root, side, name, asked) -> None:
    """Each gets its own answer, and the response stays what it was for those that come later."""
    kept, data = FileResponse(root / name), (root / name).read_bytes()
    wrong: list[Any] = []
    with start(serve, side, root, lambda path: kept) as srv:
        with SyncClient(config=CFG, base_url=srv.url()) as c:
            first = c.get("/x")
        special = {
            "range": {"Range": "bytes=2-5"},
            "ranges": {"Range": "bytes=0-1,4-5"},
            "etag": {"If-None-Match": first.headers["etag"]},
        }[asked]

        def check(r: Any, plain: bool) -> None:
            ctype, crange, body = r.headers["content-type"], r.headers.get("content-range"), r.content
            if plain:
                right = (r.status_code, ctype, crange, body) == (200, first.headers["content-type"], None, data)
            elif asked == "range":
                right = (r.status_code, crange, body) == (206, f"bytes 2-5/{len(data)}", data[2:6])
            elif asked == "ranges":
                right = r.status_code == 206 and ctype.startswith(MULTIPART) and b"bytes 4-5/" in body
            else:
                right = (r.status_code, crange, body) == (304, None, b"")
            if not right:
                wrong.append((plain, r.status_code, dict(r.headers), len(body)))

        def ask(plain: bool) -> None:
            try:
                with SyncClient(config=CFG, base_url=srv.url()) as c:
                    for _ in range(40):
                        check(c.get("/x", headers=None if plain else special), plain)
            except Exception as exc:
                wrong.append(exc)

        threads = [threading.Thread(target=ask, args=(i % 2 == 0,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert not wrong, (len(wrong), wrong[:3])
        with SyncClient(config=CFG, base_url=srv.url()) as c:
            for plain in (True, False, True):
                check(c.get("/x", headers=None if plain else special), plain)
    assert not wrong, wrong


async def test_a_request_during_the_hooks_of_another_one(serve, root) -> None:
    """The same without luck: the range request waits in its hook while the plain one is answered."""
    kept = FileResponse(root / "small.txt")
    waits, goes_on = threading.Event(), threading.Event()

    def hook(request: Request, response: StreamResponse) -> None:
        response.headers["X-Path"] = request.query_string
        response.set_cookie(f"c{request.query_string}", "1")
        if "range" in request.headers:
            waits.set()
            assert goes_on.wait(10)

    with start(serve, "threaded", root, lambda path: kept, hook) as srv:

        def ask(query: str, headers: dict[str, str] | None = None) -> Any:
            with SyncClient(config=CFG, base_url=srv.url()) as c:
                return c.get(f"/x?{query}", headers=headers)

        part = asyncio.create_task(asyncio.to_thread(ask, "part", {"Range": "bytes=2-5"}))
        try:
            assert await asyncio.to_thread(waits.wait, 10)
            whole = await asyncio.to_thread(ask, "whole")
        finally:
            goes_on.set()
        r = await part
    assert (whole.status_code, whole.content, whole.headers.get("content-range")) == (200, SMALL, None)
    assert (r.status_code, r.content, r.headers["content-range"]) == (206, SMALL[2:6], "bytes 2-5/100")
    for response, query in ((whole, "whole"), (r, "part")):
        assert response.headers["x-path"] == query
        assert [v.split("=")[0] for v in response.headers.get_all("set-cookie")] == [f"c{query}"]
    assert not kept.cookies and "x-path" not in kept.headers


@pytest.mark.parametrize("side", ["async", "sync", "threaded"])
def test_a_shared_response_of_a_subclass(serve, root, side) -> None:
    class Named(FileResponse):
        def __init__(self, path: Path, label: str) -> None:
            super().__init__(path, status=200, headers={"X-Own": "1"})
            self.label = label

    seen = []
    kept = Named(root / "small.txt", "logo")
    kept.set_cookie("own", "1")
    kept.write_timeout = 7
    hook = lambda request, response: seen.append((type(response), response.label, response.write_timeout))  # noqa: E731
    with (
        start(serve, side, root, lambda path: kept, hook) as srv,
        SyncClient(config=CFG, base_url=srv.url()) as c,
    ):
        for headers, status in (({"Range": "bytes=2-5"}, 206), (None, 200)):
            r = c.get("/x", headers=headers)
            assert r.status_code == status and r.headers["x-own"] == "1"
            assert r.headers["set-cookie"].startswith("own=1")
    assert seen == [(Named, "logo", 7)] * 2


# ------------------------------------------------------------ when it fails
@pytest.mark.parametrize("form", ["async", "sync"])
async def test_a_file_that_shrinks_ends_the_response(root, monkeypatch, heads, form) -> None:
    """No part follows an incomplete one: its bytes would be taken for the rest of that."""
    path = root / "large.bin"
    response = FileResponse(path, chunk_size=50_000)
    prepare = FileResponse._prepare_file

    def shrink(self: FileResponse, *args: Any) -> Any:
        planned = prepare(self, *args)
        with path.open("r+b") as f:
            f.truncate(200_000)
        return planned

    monkeypatch.setattr(FileResponse, "_prepare_file", shrink)
    headers = {"Range": "bytes=100000-499999,0-9"}
    written: list[bytes] = []
    if form == "async":

        async def write(self: Any, data: bytes) -> None:
            written.append(data)

        request = make_mocked_async_request("GET", "/", headers=headers)
        monkeypatch.setattr(type(request._channel), "write", write)
        await response._send_async(request)
    else:
        sync_request = make_mocked_sync_request("GET", "/", headers=headers)
        monkeypatch.setattr(type(sync_request._channel), "write", lambda self, data: written.append(data))
        response._send_sync(sync_request)
    body = b"".join(written)
    assert body.partition(b"\r\n\r\n")[2] == LARGE[100_000:200_000]
    assert len(body) < int(heads[0]["content-length"])
    assert eventually(lambda: open_files(path) == 0)


@pytest.mark.parametrize("side", ["async", "sync", "threaded"])
@pytest.mark.parametrize("value", ["bytes=50-89", "bytes=50-89,0-9"])
def test_a_small_file_that_shrinks_ends_the_connection(serve, root, side, monkeypatch, value) -> None:
    """Never a complete response with less than its Content-Range says."""
    path = root / "small.txt"
    plan = FileResponse._plan

    def shrink(self: FileResponse, *args: Any) -> Any:
        planned = plan(self, *args)
        os.truncate(path, 60)
        return planned

    monkeypatch.setattr(FileResponse, "_plan", shrink)
    with start(serve, side, root) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        with pytest.raises(WirehawkError):
            c.get("/small.txt", headers={"Range": value})
        assert c.get("/small.txt").content == SMALL[:60]


@pytest.mark.parametrize("proto", ["h1", "h1-tls", "h2"])
def test_a_large_file_that_shrinks_ends_the_response(serve, pki, root, side, monkeypatch, proto) -> None:
    path = root / "large.bin"
    plan = FileResponse._plan

    def shrink(self: FileResponse, *args: Any) -> Any:
        planned = plan(self, *args)
        if self.path.name == path.name:
            os.truncate(path, 600_000)
        return planned

    monkeypatch.setattr(FileResponse, "_plan", shrink)
    version = HTTPVersion.HTTP_2 if proto == "h2" else HTTPVersion.HTTP_1_1
    tls = {} if proto == "h1" else {"tls": pki.client_tls()}
    config = ClientConfig(trust_env=False, http_version=version, **tls)
    server_tls = {} if proto == "h1" else {"tls": pki.server_tls()}
    with start(serve, side, root, **server_tls) as srv, SyncClient(config=config, base_url=srv.url()) as c:
        with pytest.raises(WirehawkError):
            c.get("/large.bin", headers={"Range": "bytes=0-299999,400000-899999,5-9"})
        assert c.get("/small.txt").content == SMALL
        assert eventually(lambda: open_files(path) == 0)


def test_a_client_that_leaves(serve, root, side) -> None:
    big = root / "big.bin"
    with big.open("wb") as f:
        f.truncate(200 << 20)
    with start(serve, side, root) as srv:
        host, port = srv.url().removeprefix("http://").strip("/").split(":")
        with socket.create_connection((host, int(port)), 10) as s:
            s.sendall(b"GET /big.bin HTTP/1.1\r\nHost: x\r\nRange: bytes=0-99999999,100000000-199999999\r\n\r\n")
            with s.makefile("rb") as answer:
                assert answer.readline().startswith(b"HTTP/1.1 206")
            assert open_files(big) == 1  # for all parts
        assert eventually(lambda: open_files(big) == 0)
        with SyncClient(config=CFG, base_url=srv.url()) as c:
            assert c.get("/small.txt").content == SMALL


@pytest.mark.parametrize("form", ["async", "sync"])
async def test_what_goes_between_the_parts_is_not_waited_for(root, monkeypatch, heads, form) -> None:
    """Only the content is: the rest is small, and a wait for each of up to 32 parts takes time."""
    response = FileResponse(root / "large.bin", chunk_size=400_000)
    headers = {"Range": "bytes=0-399999,500000-899999"}
    sent: list[bytes] = []
    waited: list[int] = []

    def write_ahead(self: Any, data: bytes) -> bool:
        if len(data) > 1000:
            return False
        sent.append(data)
        return True

    def write(self: Any, data: bytes) -> None:
        sent.append(data)
        waited.append(len(data))

    async def async_write(self: Any, data: bytes) -> None:
        write(self, data)

    if form == "async":
        request = make_mocked_async_request("GET", "/", headers=headers)
        monkeypatch.setattr(type(request._channel), "write", async_write)
        monkeypatch.setattr(type(request._channel), "write_ahead", write_ahead)
        await response._send_async(request)
    else:
        sync_request = make_mocked_sync_request("GET", "/", headers=headers)
        monkeypatch.setattr(type(sync_request._channel), "write", write)
        monkeypatch.setattr(type(sync_request._channel), "write_ahead", write_ahead)
        response._send_sync(sync_request)
    assert waited == [400_000, 400_000]
    assert parts(heads[0]["content-type"], b"".join(sent)) == ranges_of(
        LARGE, "application/octet-stream", (0, 399_999), (500_000, 899_999)
    )


async def test_a_cancelled_response_closes_the_file(root, monkeypatch) -> None:
    path = root / "large.bin"
    request = make_mocked_async_request("GET", "/", headers={"Range": "bytes=0-399999,500000-899999"})
    stuck = asyncio.Event()

    async def write(data: bytes) -> None:
        stuck.set()
        await asyncio.sleep(60)

    monkeypatch.setattr(type(request._channel), "write", lambda self, data: write(data))
    monkeypatch.setattr(type(request._channel), "write_ahead", lambda self, data: False)
    task = asyncio.create_task(FileResponse(path)._send_async(request))
    await asyncio.wait_for(stuck.wait(), 5)
    assert open_files(path) == 1
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    end = time.monotonic() + 5
    while open_files(path) and time.monotonic() < end:
        await asyncio.sleep(0.01)
    assert open_files(path) == 0
