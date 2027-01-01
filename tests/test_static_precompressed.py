"""``precompressed=`` of static files: ``app.js.br`` instead of ``app.js`` for clients that accept it."""

from __future__ import annotations

import gzip
import os
import socket
from pathlib import Path
from typing import Any

import pytest
from test_file_ranges import parts, ranges_of
from wirehawk import _core
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import (
    Application,
    AsyncRequest,
    CORSConfig,
    ExecutionMode,
    FileResponse,
    StaticFiles,
    StreamResponse,
    SyncRequest,
)

CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)
PLAIN = b"let a = 1;\n" * 100
GZ, BR = gzip.compress(PLAIN), b"stands for brotli"
LARGE = os.urandom(600_000)
MTIME = 1_700_000_000


@pytest.fixture
def root(tmp_path: Path) -> Path:
    path = tmp_path / "root"
    (path / "sub").mkdir(parents=True)
    for name, data in {
        "app.js": PLAIN,
        "app.js.gz": GZ,
        "app.js.br": BR,
        "only.css": PLAIN,
        "only.css.gz": GZ,
        "none.txt": PLAIN,
        "orphan.js.gz": GZ,
        "sub/index.html": b"<p>",
        "sub/index.html.gz": GZ,
        "large.js": PLAIN,
        "large.js.gz": LARGE,
    }.items():
        (path / name).write_bytes(data)
        os.utime(path / name, (MTIME, MTIME))  # as "gzip -k" does
    return path


WAYS = ["native", "threaded", "symlinks", "async handler", "def handler"]


def start(serve: Any, way: str, root: Path, **options: Any) -> Any:
    app = Application()
    options = {"precompressed": ("br", "gzip"), **options}
    files = StaticFiles(root, **options)
    if way == "async handler":

        async def handler(request: AsyncRequest) -> StreamResponse:
            return files(request)

        app.router.add_route("GET", "/s/{tail:.*}", handler)
    elif way == "def handler":

        def sync_handler(request: SyncRequest) -> StreamResponse:
            return files(request)

        app.router.add_route("GET", "/s/{tail:.*}", sync_handler)
    else:
        app.add_static("/s", root, follow_symlinks=way == "symlinks", **options)
    return serve(app, mode=ExecutionMode.THREADED if way == "threaded" else ExecutionMode.AUTO)


@pytest.fixture(params=WAYS)
def srv(request, serve, root):
    with start(serve, request.param, root) as server:
        yield server


def get(srv: Any, path: str, method: str = "GET", **headers: str) -> tuple[int, dict[str, str], bytes]:
    """The response as it is on the wire, not decompressed."""
    lines = [f"{method} {path} HTTP/1.1", "Host: x", "Connection: close"]
    lines += [f"{name.replace('_', '-')}: {value}" for name, value in headers.items()]
    with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5) as s:
        s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        out = b""
        while chunk := s.recv(1 << 16):
            out += chunk
    head, _, body = out.partition(b"\r\n\r\n")
    status, *fields = head.decode().split("\r\n")
    return int(status.split()[1]), {k.lower(): v for k, v in (f.split(": ", 1) for f in fields)}, body


@pytest.mark.parametrize(
    ("accept", "coding"),
    [
        ("br, gzip", "br"),
        ("gzip, br", "br"),  # the server's order
        ("gzip, deflate, br;q=0.1", "br"),
        ("gzip", "gzip"),
        ("GZIP", "gzip"),
        ("br;q=0, gzip", "gzip"),
        ("*", "br"),
        ("*, br;q=0", "gzip"),
        ("deflate, zstd", None),
        ("identity", None),
        ("gzip;q=0", None),
        ("gzip;q=nonsense", None),
        ("", None),
        (None, None),
        ("gzip, " + "x" * 2000, "gzip"),
    ],
)
def test_the_client_gets_a_file_that_it_accepts(srv, accept, coding):
    status, headers, body = get(srv, "/s/app.js", **({} if accept is None else {"Accept_Encoding": accept}))
    assert status == 200
    assert headers.get("content-encoding") == coding
    assert body == {"br": BR, "gzip": GZ, None: PLAIN}[coding]
    assert headers["content-type"] == "text/javascript"
    assert headers["vary"] == "Accept-Encoding"
    assert headers["content-length"] == str(len(body))
    head = get(srv, "/s/app.js", "HEAD", **({} if accept is None else {"Accept_Encoding": accept}))
    assert {k: v for k, v in head[1].items() if k != "date"} == {k: v for k, v in headers.items() if k != "date"}


def test_the_next_coding_if_there_is_no_file_for_the_first(srv):
    assert get(srv, "/s/only.css", Accept_Encoding="br, gzip")[1]["content-encoding"] == "gzip"
    status, headers, body = get(srv, "/s/none.txt", Accept_Encoding="br, gzip")
    assert (status, body, headers["vary"]) == (200, PLAIN, "Accept-Encoding")
    assert "content-encoding" not in headers


def test_a_variant_alone_is_no_file(srv):
    """Clients that don't accept it would get a 404."""
    assert get(srv, "/s/orphan.js", Accept_Encoding="gzip")[0] == 404


def test_the_compressed_file_itself_is_an_archive(srv):
    status, headers, body = get(srv, "/s/app.js.gz", Accept_Encoding="gzip")
    assert (status, headers["content-type"], body) == (200, "application/gzip", GZ)
    assert "content-encoding" not in headers


def test_an_index_file(srv):
    _, headers, body = get(srv, "/s/sub/", Accept_Encoding="gzip")
    assert (headers["content-encoding"], headers["content-type"], body) == ("gzip", "text/html", GZ)
    status, headers, _ = get(srv, "/s/sub", Accept_Encoding="gzip")
    assert (status, headers["location"]) == (301, "./sub/")


def test_each_variant_has_its_own_etag(srv):
    accept = {"br": "br", "gzip": "gzip", "": "identity"}
    etags = {name: get(srv, "/s/app.js", Accept_Encoding=value)[1]["etag"] for name, value in accept.items()}
    assert len(set(etags.values())) == 3
    for name, etag in etags.items():
        for other, value in accept.items():
            status, headers, body = get(srv, "/s/app.js", Accept_Encoding=value, If_None_Match=etag)
            assert status == (304 if name == other else 200)
            assert (headers["etag"], headers["vary"]) == (etags[other], "Accept-Encoding")
            assert bool(body) == (name != other)


def test_variants_of_the_same_size_and_time_have_different_etags(serve, root):
    for name in ("app.js.br", "app.js.gz", "app.js"):
        (root / name).write_bytes(b"same size")
        os.utime(root / name, (MTIME, MTIME))
    with start(serve, "native", root) as srv:
        assert len({get(srv, "/s/app.js", Accept_Encoding=a)[1]["etag"] for a in ("br", "gzip", "x")}) == 3


def test_ranges_are_of_the_compressed_bytes(srv):
    etag = get(srv, "/s/app.js", Accept_Encoding="gzip")[1]["etag"]
    status, headers, body = get(srv, "/s/app.js", Accept_Encoding="gzip", Range="bytes=2-5", If_Range=etag)
    assert (status, body, headers["content-encoding"]) == (206, GZ[2:6], "gzip")
    assert headers["content-range"] == f"bytes 2-5/{len(GZ)}"
    status, headers, _ = get(srv, "/s/app.js", Range="bytes=2-5", If_Range=etag)  # the start of the other variant
    assert (status, "content-encoding" in headers) == (200, False)
    status, headers, _ = get(srv, "/s/app.js", Accept_Encoding="gzip", Range="bytes=99999-")
    assert (status, headers["vary"], "content-encoding" in headers) == (416, "Accept-Encoding", False)


@pytest.mark.parametrize(("name", "data"), [("app.js", GZ), ("large.js", LARGE)], ids=["small", "large"])
def test_several_ranges_are_parts_of_the_compressed_file(srv, name, data):
    last = len(data) - 1
    value = f"bytes=2-5,{last // 3}-{last},0-0"
    _, whole, _ = get(srv, f"/s/{name}", Accept_Encoding="gzip")
    status, headers, body = get(srv, f"/s/{name}", Accept_Encoding="gzip", Range=value, If_Range=whole["etag"])
    assert (status, headers["content-encoding"], headers["vary"]) == (206, "gzip", "Accept-Encoding")
    assert (headers["etag"], headers["content-length"]) == (whole["etag"], str(len(body)))
    assert "content-range" not in headers
    # parts() allows no other header in a part, such as another Content-Encoding
    assert parts(headers["content-type"], body) == ranges_of(data, "text/javascript", (2, 5), (last // 3, last), (0, 0))


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
@pytest.mark.parametrize("proto", ["h1-tls", "h2", "h3"])
def test_several_ranges_with_all_protocols(serve, pki, root, mode, proto):
    app = Application()
    app.add_static("/s", root, precompressed=("br", "gzip"))
    version = {"h2": HTTPVersion.HTTP_2, "h3": HTTPVersion.HTTP_3}.get(proto, HTTPVersion.HTTP_1_1)
    h3 = proto == "h3"
    config = ClientConfig(trust_env=False, http_version=version, http3=h3, tls=pki.client_tls(), decompress=False)
    with (
        serve(app, mode=mode, tls=pki.server_tls(), http3=h3) as server,
        SyncClient(config=config, base_url=server.url()) as c,
    ):
        for name, data in (("app.js", GZ), ("large.js", LARGE)):
            last = len(data) - 1
            etag = c.get(f"/s/{name}", headers={"Accept-Encoding": "gzip"}).headers["etag"]
            headers = {"Accept-Encoding": "gzip", "Range": f"bytes={last // 3}-{last},2-5", "If-Range": etag}
            r = c.get(f"/s/{name}", headers=headers)
            assert (r.status_code, r.headers["content-encoding"]) == (206, "gzip")
            assert parts(r.headers["content-type"], r.content) == ranges_of(
                data, "text/javascript", (last // 3, last), (2, 5)
            )
            r = c.get(f"/s/{name}", headers={"Accept-Encoding": "gzip", "Range": "bytes=2-5,900-909"})
            assert (r.status_code, "content-encoding" in r.headers) == (206, False)
            assert parts(r.headers["content-type"], r.content) == ranges_of(
                PLAIN, "text/javascript", (2, 5), (900, 909)
            )


def test_several_ranges_of_another_variant(srv):
    """Parts of two variants can't be put together."""
    etag = get(srv, "/s/app.js", Accept_Encoding="gzip")[1]["etag"]
    for accept, coding, data in (("br", "br", BR), ("", None, PLAIN)):
        status, headers, body = get(srv, "/s/app.js", Accept_Encoding=accept, Range="bytes=2-5,8-9", If_Range=etag)
        assert (status, headers.get("content-encoding"), body) == (200, coding, data)


def test_several_ranges_are_parts_of_the_original_for_who_names_no_variant(srv):
    """So a client that decompresses by itself can use them: it couldn't decode parts of a compressed file."""
    plain = get(srv, "/s/app.js")[1]["etag"]
    for extra in ({}, {"If_Modified_Since": "Thu, 01 Jan 1970 00:00:00 GMT"}):
        status, headers, body = get(srv, "/s/app.js", Accept_Encoding="gzip, br", Range="bytes=2-5,900-909", **extra)
        assert (status, headers["etag"], headers["vary"]) == (206, plain, "Accept-Encoding")
        assert "content-encoding" not in headers
        assert parts(headers["content-type"], body) == ranges_of(PLAIN, "text/javascript", (2, 5), (900, 909))
    # One range is of the compressed file also without a validator: a client may go on with a download.
    status, headers, body = get(srv, "/s/app.js", Accept_Encoding="gzip", Range="bytes=2-5")
    assert (status, headers["content-encoding"], body) == (206, "gzip", GZ[2:6])


def test_several_ranges_for_who_has_a_part_of_a_variant(srv):
    """It may go on with what it has."""
    _, whole, _ = get(srv, "/s/app.js", Accept_Encoding="gzip")
    etag, date = whole["etag"], whole["last-modified"]
    for name, value in (
        ("If_Range", etag),
        ("If_Range", date),
        ("If_Match", etag),
        ("If_Match", f'"x", {etag}'),
        ("If_None_Match", '"x-gzip"'),
        ("If_Unmodified_Since", date),
    ):
        condition = {name: value}
        status, headers, body = get(srv, "/s/app.js", Accept_Encoding="gzip", Range="bytes=2-5,8-9", **condition)
        assert (status, headers["content-encoding"], headers["etag"]) == (206, "gzip", etag), condition
        assert parts(headers["content-type"], body) == ranges_of(GZ, "text/javascript", (2, 5), (8, 9))
    status, _, body = get(srv, "/s/app.js", Accept_Encoding="gzip", Range="bytes=2-5,8-9", If_None_Match=etag)
    assert (status, body) == (304, b"")


def test_several_ranges_again_with_the_etag_of_the_first_answer(srv):
    ask = {"Accept_Encoding": "gzip", "Range": "bytes=2-5,900-909"}
    etag = get(srv, "/s/app.js", **ask)[1]["etag"]
    for name in ("If_Range", "If_Match"):
        status, headers, body = get(srv, "/s/app.js", **ask, **{name: etag})
        assert (status, headers["etag"], "content-encoding" in headers) == (206, etag, False), name
        assert parts(headers["content-type"], body) == ranges_of(PLAIN, "text/javascript", (2, 5), (900, 909))
    assert get(srv, "/s/app.js", **ask, If_None_Match=etag)[0] == 304
    date = get(srv, "/s/app.js")[1]["last-modified"]
    for dated, named in (
        ("If_Unmodified_Since", "If_Match"),
        ("If_Range", "If_Match"),
        ("If_Unmodified_Since", "If_Range"),
    ):
        status, headers, _ = get(srv, "/s/app.js", **ask, **{dated: date, named: etag})  # the ETag decides
        assert (status, headers["etag"]) == (206, etag), (dated, named)


@pytest.mark.parametrize(
    "value", ["bytes=0-5,x", "items=1,2", "bytes=0-,0-", "bytes=" + ",".join(["0-0"] * 33), "bytes=-0,-0"]
)
def test_what_is_no_set_of_ranges_does_not_choose_the_original(srv, value):
    status, headers, body = get(srv, "/s/app.js", Accept_Encoding="gzip", Range=value)
    if value == "bytes=-0,-0":
        assert (status, headers["content-range"]) == (416, f"bytes */{len(GZ)}")
    else:
        assert (status, headers["content-encoding"], body) == (200, "gzip", GZ)


@pytest.mark.parametrize(
    ("accept", "coding"),
    [
        ("gzip, identity;q=0", "gzip"),
        ("gzip, *;q=0", "gzip"),
        ("gzip, Identity;q=0", "gzip"),
        ("gzip, identity;q=0.5", None),
        ("*", None),
    ],
)
def test_several_ranges_if_the_original_is_refused(srv, accept, coding):
    status, headers, _ = get(srv, "/s/app.js", Accept_Encoding=accept, Range="bytes=2-5,8-9")
    assert (status, headers.get("content-encoding")) == (206, coding)


def test_one_range_as_a_list_and_none(srv):
    status, headers, body = get(srv, "/s/app.js", Accept_Encoding="gzip", Range="bytes=2-5,")
    assert (status, headers["content-encoding"], body) == (206, "gzip", GZ[2:6])
    status, headers, _ = get(srv, "/s/app.js", Accept_Encoding="gzip", Range="bytes=5000-5001,6000-6001")
    assert (status, headers["content-range"], "content-encoding" in headers) == (416, f"bytes */{len(PLAIN)}", False)


def test_a_client_that_decompresses_can_use_several_ranges(serve, root):
    with start(serve, "native", root) as server, SyncClient(config=CFG, base_url=server.url()) as c:
        r = c.get("/s/app.js", headers={"Accept-Encoding": "gzip", "Range": "bytes=2-5,8-9"})
        assert r.status_code == 206
        assert parts(r.headers["content-type"], r.content) == ranges_of(PLAIN, "text/javascript", (2, 5), (8, 9))
        r = c.get("/s/app.js", headers={"Accept-Encoding": "gzip"})
        assert (r.headers["content-encoding"], r.content) == ("gzip", PLAIN)


def test_several_ranges_that_are_not_all_there(srv):
    """The size that counts is that of the compressed file."""
    assert len(GZ) < 500 < len(PLAIN)
    etag = get(srv, "/s/app.js", Accept_Encoding="gzip")[1]["etag"]
    status, headers, body = get(srv, "/s/app.js", Accept_Encoding="gzip", Range="bytes=2-5,500-", If_Range=etag)
    assert (status, headers["content-encoding"], body) == (206, "gzip", GZ[2:6])
    assert headers["content-range"] == f"bytes 2-5/{len(GZ)}"
    status, headers, _ = get(srv, "/s/app.js", Accept_Encoding="gzip", Range="bytes=500-,600-", If_Range=etag)
    assert (status, headers["content-range"]) == (416, f"bytes */{len(GZ)}")
    assert (headers["vary"], "content-encoding" in headers) == ("Accept-Encoding", False)
    status, headers, body = get(srv, "/s/app.js", "HEAD", Accept_Encoding="gzip", Range="bytes=2-5,8-9")
    assert (status, headers["content-length"], body) == (200, str(len(GZ)), b"")


def test_a_large_variant(srv):
    status, headers, body = get(srv, "/s/large.js", Accept_Encoding="gzip")
    assert (status, headers["content-encoding"], body == LARGE) == (200, "gzip", True)
    _, headers, body = get(srv, "/s/large.js", Accept_Encoding="gzip", If_None_Match='"x"')
    assert (headers["content-encoding"], body == LARGE) == ("gzip", True)


def test_what_is_no_regular_file_is_passed_over(srv, root):
    (root / "app.js.br").unlink()
    (root / "app.js.br").mkdir()
    assert get(srv, "/s/app.js", Accept_Encoding="br, gzip")[1]["content-encoding"] == "gzip"
    (root / "app.js.gz").unlink()
    os.mkfifo(root / "app.js.gz")
    assert get(srv, "/s/app.js", Accept_Encoding="br, gzip")[2] == PLAIN


def test_a_symlink_is_no_variant(srv, root, tmp_path):
    (tmp_path / "secret").write_bytes(b"secret")
    (root / "app.js.br").unlink()
    (root / "app.js.br").symlink_to(tmp_path / "secret")
    assert get(srv, "/s/app.js", Accept_Encoding="br")[2] == PLAIN


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file")
@pytest.mark.parametrize("way", ["native", "threaded", "symlinks", "def handler"])
def test_an_unreadable_variant_is_passed_over(serve, root, way):
    (root / "app.js.br").chmod(0)
    with start(serve, way, root) as srv:
        assert get(srv, "/s/app.js", Accept_Encoding="br, gzip")[1]["content-encoding"] == "gzip"


def test_content_types_go_by_the_name_of_the_original(serve, root):
    types = {".js": "text/x-own", ".gz": "application/x-wrong"}
    with start(serve, "native", root, content_types=types) as srv:
        assert get(srv, "/s/app.js", Accept_Encoding="gzip")[1]["content-type"] == "text/x-own"


def test_it_is_off_by_default(serve, root):
    with start(serve, "native", root, precompressed=()) as srv:
        _, headers, body = get(srv, "/s/app.js", Accept_Encoding="gzip, br")
        assert body == PLAIN and "vary" not in headers and "content-encoding" not in headers


def test_vary_with_cors(serve, root):
    app = Application()
    app.add_static("/s", root, precompressed=["gzip"], cors=CORSConfig(allowed_origins=["https://a.example"]))
    with serve(app) as srv:
        headers = get(srv, "/s/app.js", Accept_Encoding="gzip", Origin="https://a.example")[1]
        assert headers["vary"] == "Accept-Encoding, Origin"


def test_a_client_decompresses_it(serve, root):
    with start(serve, "native", root, precompressed=["gzip"]) as srv, SyncClient(config=CFG) as c:
        r = c.get(srv.url() + "/s/app.js", headers={"Accept-Encoding": "gzip"})
        assert (r.headers["content-encoding"], r.content) == ("gzip", PLAIN)


def test_another_path_has_no_coding(serve, root):
    """A middleware may set another file."""
    files = StaticFiles(root, precompressed=["gzip"])

    def handler(request: SyncRequest) -> FileResponse:
        response = files(request)
        response.path = root / "none.txt"
        return response

    app = Application()
    app.router.add_route("GET", "/s/{tail:.*}", handler)
    with serve(app) as srv:
        _, headers, body = get(srv, "/s/app.js", Accept_Encoding="gzip")
        assert (headers["content-type"], body) == ("text/plain", PLAIN)
        assert "content-encoding" not in headers


@pytest.mark.parametrize(
    ("value", "error"),
    [("br", TypeError), (["deflate"], ValueError), (["br", "br"], ValueError), ([".gz"], ValueError)],
)
def test_invalid_codings_are_refused_at_once(root, value, error):
    with pytest.raises(error, match="precompressed"):
        Application().add_static("/s", root, precompressed=value)


def test_a_subclass_with_its_own_rules_is_refused(root):
    class Own(StaticFiles):
        def resolve(self, tail: str) -> Path:
            return self.directory / tail

    Own(root)
    with pytest.raises(TypeError, match=r"resolve\(\)"):
        Own(root, precompressed=["gzip"])


def test_zstd(serve, root):
    (root / "app.js.zst").write_bytes(b"stands for zstd")
    with start(serve, "native", root, precompressed=["zstd", "gzip"]) as srv:
        assert get(srv, "/s/app.js", Accept_Encoding="gzip, zstd")[2] == b"stands for zstd"


def test_a_suffix_leads_nowhere_else(root):
    args = os.fsencode(root / "sub"), b"index.html", None, 100
    assert _core.find_file(*args, variants=["/../../app.js", "\0", ".gz"]).variant == 2
    assert _core.find_file(*args, variants=[".br"]).variant == -1
    assert _core.find_file(*args).variant == -1


def test_a_name_too_long_for_a_suffix(serve, root):
    name = "n" * 254
    (root / name).write_bytes(PLAIN)
    with start(serve, "native", root) as srv:
        assert get(srv, f"/s/{name}", Accept_Encoding="gzip")[2] == PLAIN
