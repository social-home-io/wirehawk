"""A directory with an index file has one URL, with a slash at the end: relative links in the page depend on it."""

from __future__ import annotations

import socket
from pathlib import Path
from urllib.parse import urljoin

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import (
    Application,
    AsyncRequest,
    ExecutionMode,
    SignedLinks,
    StaticFiles,
    StreamResponse,
    SyncRequest,
)


@pytest.fixture
def root(tmp_path: Path) -> Path:
    for name in ("", "sub", "sub/deep", "a b", "a:b", "\u00fc", "evil.example"):
        (tmp_path / name).mkdir(exist_ok=True)
        (tmp_path / name / "index.html").write_text(f"index of {name}")
    (tmp_path / "large").mkdir()
    (tmp_path / "large" / "index.html").write_bytes(b"x" * 600_000)
    (tmp_path / "empty").mkdir()
    (tmp_path / "a.txt").write_text("A")
    return tmp_path


def get(srv, target: str, method: str = "GET") -> tuple[int, str | None, bytes]:
    """The status, ``Location`` and body for exactly this target."""
    with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5) as s:
        s.sendall(f"{method} {target} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
        out = b""
        while chunk := s.recv(65536):
            out += chunk
    head, _, body = out.partition(b"\r\n\r\n")
    lines = head.decode().split("\r\n")
    location = [line.split(": ", 1)[1] for line in lines if line.lower().startswith("location: ")]
    return int(lines[0].split()[1]), location[0] if location else None, body


@pytest.fixture(params=["native", "symlinks", "threaded", "async handler", "def handler"])
def srv(request, serve, root):
    """Files at ``/s``, in each way that they can be served."""
    app = Application()
    files = StaticFiles(root)
    if request.param == "async handler":

        async def handler(request: AsyncRequest) -> StreamResponse:
            return files(request)

        app.router.add_route("GET", "/s/{tail:.*}", handler)
    elif request.param == "def handler":

        def sync_handler(request: SyncRequest) -> StreamResponse:
            return files(request)

        app.router.add_route("GET", "/s/{tail:.*}", sync_handler)
    else:
        app.add_static("/s", root, follow_symlinks=request.param == "symlinks")
    mode = ExecutionMode.THREADED if request.param == "threaded" else ExecutionMode.AUTO
    with serve(app, mode=mode) as server:
        yield server


@pytest.mark.parametrize(
    ("target", "location"),
    [
        ("/s/sub", "./sub/"),
        ("/s/sub/deep", "./deep/"),
        ("/s/large", "./large/"),
        ("/s/sub?a=1&b=/x?y", "./sub/?a=1&b=/x?y"),
        ("/s/sub?", "./sub/"),
        ("/s/a%20b", "./a%20b/"),
        ("/s/a:b", "./a:b/"),  # not the scheme "a"
        ("/s/%C3%BC", "./%C3%BC/"),
        ("/s//evil.example", "./evil.example/"),
        ("/s/sub/.", "././"),
    ],
)
def test_a_directory_is_redirected_to_its_slash(srv, target, location):
    for method in ("GET", "HEAD"):
        status, got, body = get(srv, target, method)
        assert (status, got, body) == (301, location, b"")
    where = urljoin("http://x" + target, location)
    assert where.startswith("http://x/s/")
    status, got, body = get(srv, where.removeprefix("http://x"))
    assert (status, got) == (200, None) and body


@pytest.mark.parametrize(
    ("target", "status"), [("/s/sub/", 200), ("/s/", 200), ("/s/a.txt", 200), ("/s/sub/index.html", 200)]
)
def test_what_is_no_directory_without_a_slash_is_served(srv, target, status):
    assert get(srv, target)[:2] == (status, None)


@pytest.mark.parametrize("target", ["/s/empty", "/s/missing", "/s/a.txt/", "/s/.hidden"])
def test_a_directory_without_an_index_is_not_told(srv, target):
    assert get(srv, target)[:2] == (404, None)


def test_the_prefix_itself(serve, root):
    app = Application()
    app.add_static("/s", root)
    app.add_static("/v1/files", root)
    with serve(app) as srv:
        assert get(srv, "/s?q=1")[:2] == (301, "./s/?q=1")
        assert get(srv, "/v1/files")[:2] == (301, "./files/")


def test_files_at_the_root_never_lead_to_another_host(serve, root):
    app = Application()
    app.add_static("/", root)
    with serve(app) as srv:
        assert get(srv, "/")[0] == 200
        assert get(srv, "//evil.example")[:2] == (301, "./evil.example/")
        assert urljoin("http://x//evil.example", "./evil.example/").startswith("http://x/")


def test_without_an_index_nothing_is_redirected(serve, root):
    app = Application()
    app.add_static("/s", root, index=None)
    with serve(app) as srv:
        assert get(srv, "/s/sub")[:2] == (404, None)


def test_a_signed_link_works_without_the_redirect(serve, root):
    """Its signature is for this path only."""
    links = SignedLinks(b"k" * 32)
    app = Application()
    app.add_static("/s", root, signed=links)
    with serve(app) as srv:
        assert get(srv, links.sign("/s/sub", 60)) == (200, None, b"index of sub")
        assert get(srv, links.sign("/s/sub/", 60)) == (200, None, b"index of sub")


def test_a_subclass_with_its_own_rules_decides_itself(serve, root):
    class Own(StaticFiles):
        def resolve(self, tail: str) -> Path:
            return self.directory / tail / "index.html"

    app = Application()
    app.router.add_route("GET", "/s/{tail:.*}", Own(root))
    with serve(app) as srv:
        assert get(srv, "/s/sub") == (200, None, b"index of sub")
    assert StaticFiles(root).resolve("sub") == root / "sub" / "index.html"


def test_a_client_follows_it(serve, root):
    app = Application()
    app.add_static("/s", root)
    cfg = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)
    with serve(app) as srv, SyncClient(config=cfg, base_url=srv.url()) as c:
        r = c.get("/s/sub?a=1", follow_redirects=True)
        assert (r.text, str(r.url)) == ("index of sub", srv.url() + "/s/sub/?a=1")
