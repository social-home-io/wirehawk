"""Request objects: metadata properties and body helpers for async and sync handlers."""

from __future__ import annotations

import json
import os
import socket

import pytest
from wirehawk.client import AsyncClient, Client, ClientConfig, HTTPVersion
from wirehawk.http import URL
from wirehawk.web import Application, Request, Response, SyncRequest, json_response

CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)


def raw_request(srv, data: bytes) -> tuple[bytes, bytes]:
    """Send one raw HTTP/1.x request (must close the connection); return (head, body)."""
    with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=2) as s:
        s.sendall(data)
        out = b""
        while chunk := s.recv(65536):
            out += chunk
    head, _, body = out.partition(b"\r\n\r\n")
    return head, body


def _info(request) -> dict:
    tls = request.tls
    return {
        "method": request.method,
        "path": request.path,
        "raw_path": request.raw_path,
        "query_string": request.query_string,
        "query": request.query,
        "x_all": request.query_all("x"),
        "scheme": request.scheme,
        "host": request.host,
        "url": str(request.url),
        "version": request.http_version,
        "secure": request.secure,
        "content_type": request.content_type,
        "charset": request.charset,
        "content_length": request.content_length,
        "keep_alive": request.keep_alive,
        "cookies": dict(request.cookies),
        "remote_ip": request.remote_address.host,
        "tls": None if tls is None else {"alpn": tls.alpn, "version": tls.version},
        "is_websocket": request.is_websocket,
        "repr": repr(request),
        "match": dict(request.match_info),
    }


def make_app() -> Application:
    app = Application()

    @app.route("GET", "/info/{name}")
    async def info(request: Request) -> Response:
        return json_response(_info(request))

    @app.route("GET", "/sync-info/{name}")
    def sync_info(request: SyncRequest) -> Response:
        return json_response(_info(request))

    # ---- async body helpers
    @app.post("/a/text")
    async def a_text(request: Request) -> Response:
        return json_response({"text": await request.text(), "again": await request.text()})

    @app.post("/a/json")
    async def a_json(request: Request) -> Response:
        return json_response(await request.json())

    @app.post("/a/form")
    async def a_form(request: Request) -> Response:
        form = await request.post()
        return json_response({k: form.getall(k) for k in form})

    @app.post("/a/read-then-chunks")
    async def a_read_then_chunks(request: Request) -> Response:
        body = await request.read()
        chunks = [c async for c in request.iter_chunks()]
        return json_response({"read": len(body), "chunks": [len(c) for c in chunks]})

    @app.post("/a/chunks-then-read")
    async def a_chunks_then_read(request: Request) -> Response:
        total = sum([len(c) async for c in request.iter_chunks()])
        again = [c async for c in request.iter_chunks()]
        return json_response({"total": total, "again": len(again), "read": len(await request.read())})

    # ---- sync body helpers
    @app.post("/s/text")
    def s_text(request: SyncRequest) -> Response:
        return json_response({"text": request.text(), "again": request.text()})

    @app.post("/s/json")
    def s_json(request: SyncRequest) -> Response:
        return json_response(request.json())

    @app.post("/s/form")
    def s_form(request: SyncRequest) -> Response:
        form = request.post()
        return json_response({k: form.getall(k) for k in form})

    @app.post("/s/read-then-chunks")
    def s_read_then_chunks(request: SyncRequest) -> Response:
        body = request.read()
        chunks = list(request.iter_chunks())
        return json_response({"read": len(body), "chunks": [len(c) for c in chunks]})

    @app.post("/s/chunks-then-read")
    def s_chunks_then_read(request: SyncRequest) -> Response:
        total = sum(len(c) for c in request.iter_chunks())
        again = list(request.iter_chunks())
        return json_response({"total": total, "again": len(again), "read": len(request.read())})

    @app.post("/s/stream-read")
    def s_stream_read(request: SyncRequest) -> Response:
        return Response(body=request.read())

    return app


@pytest.mark.parametrize("prefix", ["/info", "/sync-info"])
def test_request_metadata(serve, prefix):
    target = f"{prefix}/a%20b?x=1&y=&x=2&z=%26"
    with serve(make_app()) as srv:
        head, body = raw_request(
            srv,
            f"GET {target} HTTP/1.1\r\nHost: example.test:81\r\n"
            'Cookie: bad="1\tb"; ok=1\r\n'  # control character: that pair is skipped, the rest kept
            "Cookie: sid=abc; theme=dark\r\n"
            "Cookie: sid=second\r\n"  # first value wins
            "Content-Type: text/plain; charset=ISO-8859-1\r\n"
            "Connection: close\r\n\r\n".encode(),
        )
    assert head.startswith(b"HTTP/1.1 200"), head
    assert json.loads(body) == {
        "method": "GET",
        "path": f"{prefix}/a b",
        "raw_path": f"{prefix}/a%20b",
        "query_string": "x=1&y=&x=2&z=%26",
        "query": {"x": "1", "y": "", "z": "&"},
        "x_all": ["1", "2"],
        "scheme": "http",
        "host": "example.test:81",
        "url": f"http://example.test:81{target}",
        "version": "HTTP/1.1",
        "secure": False,
        "content_type": "text/plain",
        "charset": "ISO-8859-1",
        "content_length": None,
        "keep_alive": False,
        "cookies": {"ok": "1", "sid": "abc", "theme": "dark"},
        "remote_ip": "127.0.0.1",
        "tls": None,
        "is_websocket": False,
        "repr": f"<{'Request' if prefix == '/info' else 'SyncRequest'} GET {target}>",
        "match": {"name": "a b"},
    }


def test_request_metadata_over_tls_and_without_query(serve, pki):
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http_version=HTTPVersion.HTTP_2)
    with serve(make_app(), tls=pki.server_tls()) as srv, Client(config=cfg) as c:
        info = c.get(srv.url(host="localhost") + "/info/x").json()
    assert info["secure"] is True and info["scheme"] == "https" and info["version"] == "HTTP/2"
    assert info["tls"]["alpn"] == "h2" and info["tls"]["version"].startswith("TLS")
    assert info["query_string"] == "" and info["query"] == {} and info["cookies"] == {}
    assert info["content_type"] == "" and info["charset"] is None


def test_request_content_length_and_keep_alive_close(serve):
    app = Application()

    @app.post("/")
    async def h(request: Request) -> Response:
        await request.read()
        return json_response({"len": request.content_length, "ka": request.keep_alive})

    with serve(app) as srv:
        with Client(config=CFG, base_url=srv.url()) as c:
            assert c.post("/", content=b"12345").json() == {"len": 5, "ka": True}
        _, body = raw_request(srv, b"POST / HTTP/1.0\r\nHost: x\r\nContent-Length: 2\r\n\r\nab")
        assert json.loads(body) == {"len": 2, "ka": False}


@pytest.mark.parametrize("side", ["a", "s"])
def test_body_helpers(serve, side):
    with serve(make_app()) as srv, Client(config=CFG, base_url=srv.url()) as c:
        r = c.post(
            f"/{side}/text", content="é".encode("latin-1"), headers={"Content-Type": "text/plain; charset=latin-1"}
        )
        assert r.json() == {"text": "é", "again": "é"}
        r = c.post(f"/{side}/text", content=b"\xff")  # default utf-8, invalid bytes replaced
        assert r.json()["text"] == "\ufffd"
        assert c.post(f"/{side}/json", json={"k": [1, None]}).json() == {"k": [1, None]}
        r = c.post(f"/{side}/json", content=b"{nope", headers={"Content-Type": "application/json"})
        assert (r.status_code, r.text) == (400, "invalid JSON body")
        assert c.post(f"/{side}/form", data={"a": "1", "b": "x y"}).json() == {"a": ["1"], "b": ["x y"]}
        r = c.post(f"/{side}/form", content=b"a=1")  # no content type at all
        assert (r.status_code, r.text) == (415, "expected a form body")
        r = c.post(f"/{side}/form", content=b"a=1", headers={"Content-Type": "application/json"})
        assert (r.status_code, r.text) == (400, "not a form content type: application/json")
        r = c.post(f"/{side}/form", content=b"garbage", headers={"Content-Type": "multipart/form-data; boundary=zz"})
        assert (r.status_code, r.text) == (400, "multipart boundary not found")
        # Unknown or non-text charsets: 415 for the body, 400 inside a multipart part; never a 500.
        for charset in ("bogus", "undefined", "base64"):
            ctype = f"text/plain; charset={charset}"
            r = c.post(f"/{side}/text", content=b"x", headers={"Content-Type": ctype})
            assert (r.status_code, r.text) == (415, f"unsupported charset: {charset!r}")
            ctype = f"application/x-www-form-urlencoded; charset={charset}"
            r = c.post(f"/{side}/form", content=b"a=1", headers={"Content-Type": ctype})
            assert r.status_code == 415
        part = (
            b'--zz\r\nContent-Disposition: form-data; name="a"\r\n'
            b"Content-Type: text/plain; charset=nope\r\n\r\nx\r\n--zz--"
        )
        r = c.post(f"/{side}/form", content=part, headers={"Content-Type": "multipart/form-data; boundary=zz"})
        assert (r.status_code, r.text) == (400, "unsupported charset: 'nope'")


@pytest.mark.parametrize("side", ["a", "s"])
@pytest.mark.parametrize("size", [0, 10, 1024 * 1024])  # 1 MiB > inline_body_limit: streamed
def test_read_and_iter_chunks_interplay(serve, side, size):
    payload = os.urandom(size)
    with serve(make_app()) as srv, Client(config=CFG, base_url=srv.url()) as c:
        r = c.post(f"/{side}/read-then-chunks", content=payload).json()
        assert r["read"] == size
        assert r["chunks"] == ([size] if size else [])  # buffered body replayed as one chunk
        r = c.post(f"/{side}/chunks-then-read", content=payload).json()
        assert r == {"total": size, "again": 0, "read": 0}  # iterating consumes the body


async def test_async_client_streamed_sync_read(serve):
    payload = os.urandom(600 * 1024)
    with serve(make_app()) as srv:
        async with AsyncClient(config=CFG, base_url=srv.url()) as c:
            r = await c.post("/s/stream-read", content=payload)
            assert r.content == payload


@pytest.mark.parametrize(
    ("target", "url"),
    [
        ("//evil.example/x", "http://good.example:81//evil.example/x"),
        ("/\\evil.example/x", "http://good.example:81//evil.example/x"),
        ("/@evil.example/x", "http://good.example:81/@evil.example/x"),
        ("/a/../b?q=1", "http://good.example:81/b?q=1"),
    ],
)
def test_request_url_host_comes_from_the_authority_only(serve, target, url):
    """A peer-chosen target never becomes the host of request.url (browsers would read "//h" as a host)."""
    app = Application()

    @app.get("/{rest:.*}")
    async def echo(request: Request) -> Response:
        u = request.url
        return json_response({"url": str(u), "host": u.host, "port": u.port})

    with serve(app) as srv:
        head, body = raw_request(
            srv, f"GET {target} HTTP/1.1\r\nHost: GOOD.example:81\r\nConnection: close\r\n\r\n".encode()
        )
    assert head.startswith(b"HTTP/1.1 200"), head
    assert json.loads(body) == {"url": url, "host": "good.example", "port": 81}


@pytest.mark.parametrize(
    ("request_head", "url"),
    [
        ("GET //evil.example/x HTTP/1.0\r\n", "http:/.//evil.example/x"),
        ("GET /a/..//evil.example/x HTTP/1.0\r\n", None),
        ("GET //evil.example/x HTTP/1.1\r\nHost:\r\n", "http:/.//evil.example/x"),
    ],
)
def test_request_url_without_host_does_not_serialise_a_host(serve, request_head, url):
    """Without Host, request.url has no host, and str() must not invent one from the path."""
    app = Application()

    @app.get("/{rest:.*}")
    async def echo(request: Request) -> Response:
        u = request.url
        return json_response({"url": str(u), "host": u.host})

    with serve(app) as srv:
        head, body = raw_request(srv, f"{request_head}Connection: close\r\n\r\n".encode())
    assert head.split(b"\r\n")[0].endswith(b" 200 OK"), head
    got = json.loads(body)
    assert got["host"] == ""
    if url is not None:
        assert got["url"] == url
    assert URL._parse(got["url"]).host != "evil.example"
