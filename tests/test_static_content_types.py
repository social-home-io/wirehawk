"""``content_types=`` of static files: the types of the application instead of those of the system."""

from __future__ import annotations

import mimetypes
import threading
from pathlib import Path
from typing import Any

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import Application, ExecutionMode, StaticFiles
from wirehawk.web import response as _response
from wirehawk.web.response import _guess_type

CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)
TYPES = {".ts": "video/mp2t", ".HTML": "text/html; charset=utf-8", ".gz": "application/x-own"}
MODES = pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])


@pytest.fixture
def root(tmp_path: Path) -> Path:
    for name in ("a.ts", "B.TS", "index.html", "a.json", "a.json.gz", "ts", "a.ts.json"):
        (tmp_path / name).write_text("x")
    return tmp_path


@MODES
@pytest.mark.parametrize("follow_symlinks", [False, True])
def test_the_types_of_the_application_win(serve, root, mode, follow_symlinks):
    app = Application()
    app.add_static("/s", root, content_types=TYPES, follow_symlinks=follow_symlinks)
    app.add_static("/plain", root)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        for name, expected in {
            "a.ts": "video/mp2t",
            "B.TS": "video/mp2t",
            "": "text/html; charset=utf-8",
            "a.json": "application/json",  # not named: as before
            "a.json.gz": "application/x-own",
            "a.ts.json": "application/json",
            "ts": "application/octet-stream",
        }.items():
            assert c.get(f"/s/{name}").headers["content-type"] == expected, name
        assert c.head("/s/a.ts").headers["content-type"] == "video/mp2t"
        assert c.get("/s/a.ts", headers={"Range": "bytes=0-0"}).headers["content-type"] == "video/mp2t"
        assert c.get("/plain/").headers["content-type"] == "text/html"


def test_a_subclass_with_its_own_rules_has_the_types_too(serve, root):
    class Own(StaticFiles):
        def resolve(self, tail: str) -> Path:
            return self.directory / "a.ts"

    app = Application()
    app.router.add_route("GET", "/s/{tail:.*}", Own(root, content_types=TYPES))
    with serve(app) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get("/s/any").headers["content-type"] == "video/mp2t"


def test_the_types_are_a_copy(root):
    types = {".ts": "video/mp2t"}
    files = StaticFiles(root, content_types=types)
    types[".ts"] = "text/plain"
    assert files.content_types == {".ts": "video/mp2t"}
    with pytest.raises(TypeError):
        files.content_types[".ts"] = "text/plain"  # type: ignore[index]
    assert hash(files) == hash(StaticFiles(root, content_types={".ts": "video/mp2t"}))


@pytest.mark.parametrize(
    ("types", "error"),
    [
        ({"ts": "video/mp2t"}, "extension"),
        ({".": "video/mp2t"}, "extension"),
        ({".tar.gz": "application/gzip"}, "extension"),
        ({".a/b": "video/mp2t"}, "extension"),
        ({1: "video/mp2t"}, "extension"),
        ({".ts": "video"}, "content type"),
        ({".ts": ""}, "content type"),
        ({".ts": "video/mp2t\r\nX: y"}, "content type"),
        ({".ts": "video/\u00fc"}, "content type"),
        ({".ts": None}, "content type"),
        ({".ts": "video/mp2t", ".TS": "text/plain"}, "twice"),
    ],
)
def test_invalid_types_are_refused_at_once(root, types: Any, error):
    with pytest.raises(ValueError, match=error):
        Application().add_static("/s", root, content_types=types)


def test_only_a_mapping(root):
    with pytest.raises(TypeError, match="content_types"):
        StaticFiles(root, content_types=[(".ts", "video/mp2t")])  # type: ignore[arg-type]


@pytest.mark.parametrize("loaded", [False, True])
def test_the_type_is_that_of_mimetypes(monkeypatch, loaded):
    """Also in the cases that FileResponse doesn't look up itself, and for a type that is added late."""
    mimetypes.init()
    monkeypatch.setitem(mimetypes.types_map, ".late", "text/late")
    monkeypatch.setattr(_response._Types, "loaded", loaded)
    names = [
        "a.txt",
        "A.HTML",
        "a.b.css",
        "a.tar.gz",
        "a.tgz",
        "a.svgz",
        "a.js.br",
        "a.Z",
        "a.z",
        ".txt",
        "..txt",
        "a",
        "a.",
    ]
    names += [
        "a.unknown",
        "http:a.txt",
        "data:text/x,a.png",
        "a.txt?b.css",
        "a b.png",
        "\u00e9.pdf",
        "a.late",
        "a.LATE",
    ]
    for name in names:
        assert _guess_type(name) == mimetypes.guess_type(name), name


def test_types_are_right_while_another_thread_loads_the_tables(monkeypatch, tmp_path):
    """``mimetypes.inited`` is true from the moment that starts."""
    table = tmp_path / "mime.types"
    table.write_text("application/x-own own\n")
    loading, go_on = threading.Event(), threading.Event()
    read = mimetypes.MimeTypes.read

    def slow(self: Any, *args: Any) -> None:
        if threading.current_thread() is first:
            loading.set()
            assert go_on.wait(5)
        read(self, *args)

    for name in ("suffix_map", "encodings_map", "types_map", "common_types"):
        monkeypatch.setattr(mimetypes, name, getattr(mimetypes, name).copy())
    monkeypatch.setattr(mimetypes, "_db", None)
    monkeypatch.setattr(mimetypes, "inited", False)
    monkeypatch.setattr(mimetypes, "knownfiles", [str(table)])
    monkeypatch.setattr(mimetypes.MimeTypes, "read", slow)
    monkeypatch.setattr(_response._Types, "loaded", False)
    first = threading.Thread(target=mimetypes.init)
    first.start()
    try:
        assert loading.wait(5)
        assert mimetypes.inited
        assert [_guess_type("a.own") for _ in range(2)] == [("application/x-own", None)] * 2
    finally:
        go_on.set()
        first.join()
    assert _guess_type("a.own") == ("application/x-own", None)
