"""StaticFiles: index files, hidden files, symlink policy and path validation."""

from __future__ import annotations

import socket
from pathlib import Path

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import Application, Route, StaticFiles

CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    root = tmp_path / "root"
    (root / "sub").mkdir(parents=True)
    (root / "index.html").write_text("root index")
    (root / "sub" / "index.html").write_text("sub index")
    (root / "a.txt").write_text("A")
    (root / ".env").write_text("hidden")
    (root / "noindex").mkdir()
    (tmp_path / "outside.txt").write_text("outside")
    (root / "link-in.txt").symlink_to(root / "a.txt")
    (root / "link-out.txt").symlink_to(tmp_path / "outside.txt")
    (root / "linkdir").mkdir()
    (root / "linkdir" / "index.html").symlink_to(root / "a.txt")
    return root


def status_of(srv, path: str) -> tuple[int, bytes]:
    with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=2) as s:
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
        out = b""
        while chunk := s.recv(65536):
            out += chunk
    head, _, body = out.partition(b"\r\n\r\n")
    return int(head.split(b" ")[1]), body


def test_default_policy(serve, tree):
    app = Application()
    app.add_static("/static", tree)
    with serve(app) as srv:
        cases = {
            "/static": (200, b"root index"),
            "/static/": (200, b"root index"),
            "/static/sub/": (200, b"sub index"),
            "/static/sub": (200, b"sub index"),
            "/static/./a.txt": (200, b"A"),
            "/static//a.txt": (200, b"A"),
            "/static/a.txt/": (404, None),  # a file is not a directory
            "/static/.env": (404, None),  # hidden
            "/static/link-in.txt": (404, None),  # symlinks are not followed
            "/static/link-out.txt": (404, None),
            "/static/linkdir/": (404, None),  # the index file is checked for symlinks too
            "/static/a%5C..%5Cindex.html": (403, None),  # backslash
            "/static/a%00.txt": (403, None),  # NUL
            "/static/sub/../../outside.txt": (403, None),
            "/static/missing": (404, None),
        }
        for path, (status, body) in cases.items():
            got_status, got_body = status_of(srv, path)
            assert got_status == status, path
            if body is not None:
                assert got_body == body, path
            assert b"outside" not in got_body and b"hidden" not in got_body


def test_permissive_options(serve, tree):
    app = Application()
    app.add_static("/s", tree, show_hidden=True, follow_symlinks=True, index=None, chunk_size=1024)
    with serve(app) as srv:
        assert status_of(srv, "/s/.env") == (200, b"hidden")
        assert status_of(srv, "/s/link-in.txt") == (200, b"A")
        assert status_of(srv, "/s/linkdir/index.html") == (200, b"A")
        assert status_of(srv, "/s/link-out.txt")[0] == 403  # resolved target escapes the root
        assert status_of(srv, "/s/sub/")[0] == 404  # index disabled
        assert status_of(srv, "/s/noindex")[0] == 404


def test_custom_index_name(serve, tree):
    (tree / "sub" / "home.txt").write_text("home")
    app = Application()
    app.add_static("/s", tree, index="home.txt")
    with serve(app) as srv:
        assert status_of(srv, "/s/sub/") == (200, b"home")
        assert status_of(srv, "/s/")[0] == 404  # no home.txt in the root


def test_static_files_only_answer_get_and_head(serve, tree):
    app = Application()
    app.router.add(Route("*", "/any", StaticFiles(tree), prefix=True))
    with serve(app) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get("/any/a.txt").text == "A"
        r = c.head("/any/a.txt")
        assert (r.status_code, r.content) == (200, b"")
        assert c.post("/any/a.txt", content=b"x").status_code == 404
        assert c.delete("/any/a.txt").status_code == 404
