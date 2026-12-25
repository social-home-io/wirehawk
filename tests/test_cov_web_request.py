"""Request objects: metadata properties and body helpers for async and sync handlers."""

from __future__ import annotations

import json
import os
import socket
from urllib.parse import unquote

import pytest
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient
from wirehawk.http import URL
from wirehawk.web import Application, AsyncRequest, Response, SyncRequest, json_response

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
        "path_qs": request.path_qs,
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
    async def info(request: AsyncRequest) -> Response:
        return json_response(_info(request))

    @app.route("GET", "/sync-info/{name}")
    def sync_info(request: SyncRequest) -> Response:
        return json_response(_info(request))

    # ---- async body helpers
    @app.post("/a/text")
    async def a_text(request: AsyncRequest) -> Response:
        return json_response({"text": await request.text(), "again": await request.text()})

    @app.post("/a/json")
    async def a_json(request: AsyncRequest) -> Response:
        return json_response(await request.json())

    @app.post("/a/form")
    async def a_form(request: AsyncRequest) -> Response:
        form = await request.post()
        return json_response({k: form.getall(k) for k in form})

    @app.post("/a/read-then-chunks")
    async def a_read_then_chunks(request: AsyncRequest) -> Response:
        body = await request.read()
        chunks = [c async for c in request.iter_chunks()]
        return json_response({"read": len(body), "chunks": [len(c) for c in chunks]})

    @app.post("/a/chunks-then-read")
    async def a_chunks_then_read(request: AsyncRequest) -> Response:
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
        "path_qs": target,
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
        "repr": f"<{'AsyncRequest' if prefix == '/info' else 'SyncRequest'} GET {prefix}/a%20b>",  # no query
        "match": {"name": "a b"},
    }


def test_request_metadata_over_tls_and_without_query(serve, pki):
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http_version=HTTPVersion.HTTP_2)
    with serve(make_app(), tls=pki.server_tls()) as srv, SyncClient(config=cfg) as c:
        info = c.get(srv.url(host="localhost") + "/info/x").json()
    assert info["secure"] is True and info["scheme"] == "https" and info["version"] == "HTTP/2"
    assert info["tls"]["alpn"] == "h2" and info["tls"]["version"].startswith("TLS")
    assert info["query_string"] == "" and info["query"] == {} and info["cookies"] == {}
    assert info["content_type"] == "" and info["charset"] is None


def test_request_content_length_and_keep_alive_close(serve):
    app = Application()

    @app.post("/")
    async def h(request: AsyncRequest) -> Response:
        await request.read()
        return json_response({"len": request.content_length, "ka": request.keep_alive})

    with serve(app) as srv:
        with SyncClient(config=CFG, base_url=srv.url()) as c:
            assert c.post("/", content=b"12345").json() == {"len": 5, "ka": True}
        _, body = raw_request(srv, b"POST / HTTP/1.0\r\nHost: x\r\nContent-Length: 2\r\n\r\nab")
        assert json.loads(body) == {"len": 2, "ka": False}


@pytest.mark.parametrize("side", ["a", "s"])
def test_body_helpers(serve, side):
    with serve(make_app()) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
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
        # Extended parameters (RFC 2231), too.
        ctype = "text/plain; charset*=utf-8''latin-1"
        r = c.post(f"/{side}/text", content=b"\xe9", headers={"Content-Type": ctype})
        assert (r.status_code, r.json()["text"]) == (200, "\u00e9")
        r = c.post(f"/{side}/text", content=b"x", headers={"Content-Type": f"{ctype}%00"})
        assert (r.status_code, r.text) == (415, "unsupported charset: 'latin-1\\x00'")
        ctype = "application/x-www-form-urlencoded; charset*=utf-8''latin-1"
        r = c.post(f"/{side}/form", content=b"a=%E9", headers={"Content-Type": ctype})
        assert (r.status_code, r.json()) == (200, {"a": ["\u00e9"]})
        part = b'--zz\r\nContent-Disposition: form-data; name="a"\r\n\r\nx\r\n--zz--'
        ctype = "multipart/form-data; boundary*=utf-8''zz"
        r = c.post(f"/{side}/form", content=part, headers={"Content-Type": ctype})
        assert (r.status_code, r.json()) == (200, {"a": ["x"]})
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
    with serve(make_app()) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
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
        ("/\\evil.example/x", "http://good.example:81/\\evil.example/x"),
        ("/@evil.example/x", "http://good.example:81/@evil.example/x"),
        ("/a/../b?q=1", "http://good.example:81/a/../b?q=1"),
    ],
)
def test_request_url_host_comes_from_the_authority_only(serve, target, url):
    """A peer-chosen target never becomes the host of request.url (browsers would read "//h" as a host)."""
    app = Application()

    @app.get("/{rest:.*}")
    async def echo(request: AsyncRequest) -> Response:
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
    async def echo(request: AsyncRequest) -> Response:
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


def _url_echo_app() -> Application:
    app = Application()

    @app.get("/admin/{a}/{b}")
    async def admin(request: AsyncRequest) -> Response:
        u = request.url
        return json_response({"route": "admin", "match": dict(request.match_info), "path": request.path, "url": u.path})

    @app.get("/{rest:.*}")
    async def echo(request: AsyncRequest) -> Response:
        u = request.url
        return json_response({"route": "echo", "path": request.path, "url": u.path, "query": u.query, "host": u.host})

    return app


@pytest.mark.parametrize(
    ("target", "route", "path", "url_path"),
    [
        (b"/admin/%2e%2e/public", "admin", "/admin/../public", "/admin/%2e%2e/public"),
        (b"/admin/%2E%2E/public", "admin", "/admin/../public", "/admin/%2E%2E/public"),
        (b"/admin\\..\\public", "echo", "/admin\\..\\public", "/admin\\..\\public"),
        (b"/admin/./x/../public", "echo", "/admin/./x/../public", "/admin/./x/../public"),
        (b"/%C3%A9", "echo", "/\u00e9", "/%C3%A9"),
    ],
)
def test_request_url_path_is_the_path_routing_sees(serve, target, route, path, url_path):
    """request.url.path is the target's path as sent: unquote(url.path) == request.path, which routing uses."""
    with serve(_url_echo_app()) as srv:
        head, body = raw_request(srv, b"GET " + target + b" HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 200"), head
    got = json.loads(body)
    assert (got["route"], got["path"], got["url"]) == (route, path, url_path)
    assert unquote(got["url"]) == got["path"]


@pytest.mark.parametrize(
    "request_head",
    [
        b"GET / HTTP/1.1\r\nHost: %65vil.example\r\n",  # would read as evil.example
        b"GET / HTTP/1.1\r\nHost: 0x7f.1\r\n",  # would read as 127.0.0.1
        b"GET / HTTP/1.1\r\nHost: 1\r\n",  # would read as 0.0.0.1
        b"GET / HTTP/1.1\r\nHost: a:b\r\n",
        b"GET / HTTP/1.1\r\nHost: 1.2.3.4.5\r\n",
        b"GET http://[/ HTTP/1.1\r\nHost: h\r\n",
    ],
)
def test_request_url_answers_400_for_a_host_it_cannot_take_as_sent_h1(serve, request_head):
    with serve(_url_echo_app()) as srv:
        head, body = raw_request(srv, request_head + b"Connection: close\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 400"), head
    assert body == b"invalid Host or request target"


def _h2c_get(
    port: int, authority: bytes, path: bytes = b"/", *, scheme: bytes = b"http", method: bytes = b"GET"
) -> tuple[int, bytes]:
    """One request over h2c (prior knowledge, raw frames); return the response :status and body."""
    fields = ((b":method", method), (b":scheme", scheme), (b":path", path), (b":authority", authority))
    # Literal header fields without indexing, new name, no Huffman (RFC 7541 6.2.2).
    block = b"".join(b"\x00" + bytes([len(k)]) + k + bytes([len(v)]) + v for k, v in fields)

    def frame(ftype: int, flags: int, stream: int, payload: bytes = b"") -> bytes:
        return len(payload).to_bytes(3, "big") + bytes([ftype, flags]) + stream.to_bytes(4, "big") + payload

    preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
        s.sendall(preface + frame(4, 0, 0) + frame(1, 0x5, 1, block))  # SETTINGS, HEADERS(END_STREAM|END_HEADERS)
        buf = body = b""
        status = 0
        while chunk := s.recv(65536):
            buf += chunk
            while len(buf) >= 9 and len(buf) >= 9 + int.from_bytes(buf[:3], "big"):
                length = int.from_bytes(buf[:3], "big")
                ftype, flags, stream = buf[3], buf[4], int.from_bytes(buf[5:9], "big") & 0x7FFFFFFF
                payload, buf = buf[9 : 9 + length], buf[9 + length :]
                if stream != 1:
                    continue
                if ftype == 1:  # HPACK static table: 0x88 :status 200, 0x8c 400, 0x8d 404, 0x8e 500
                    status = {0x88: 200, 0x8C: 400, 0x8D: 404, 0x8E: 500}[payload[0]]
                elif ftype == 0:
                    body += payload
                if ftype in (0, 1) and flags & 0x1:  # END_STREAM
                    return status, body
    raise AssertionError("no response")


@pytest.mark.parametrize(
    ("authority", "status"),
    [
        (b"h", 200),
        (b"%65vil.example", 400),
        (b"0x7f.1", 400),
        (b"1", 400),
        (b"a:b", 400),
        (b"1.2.3.4.5", 400),
    ],
)
def test_request_url_answers_400_for_a_host_it_cannot_take_as_sent_h2(serve, authority, status):
    with serve(_url_echo_app()) as srv:
        assert _h2c_get(srv.server.addresses[0].port, authority)[0] == status


@pytest.mark.parametrize(
    ("path", "url_path", "request_path", "query"),
    [
        (b"/\xc3\xa9?\xc3\xa9", "/%C3%A9", "/\u00e9", "%C3%A9"),  # raw UTF-8: encoded once, decoded as UTF-8
        (b"/\xff", "/%FF", "/\ufffd", ""),  # no UTF-8: replaced, as a %FF would be
        (b"/a#b", "/a%23b", "/a#b", ""),
        (b"/admin/%2e%2e/public", "/admin/%2e%2e/public", "/admin/../public", ""),
    ],
)
def test_request_url_path_is_the_path_routing_sees_h2(serve, path, url_path, request_path, query):
    with serve(_url_echo_app()) as srv:
        status, body = _h2c_get(srv.server.addresses[0].port, b"h", path)
    assert status == 200, body
    got = json.loads(body)
    assert (got["url"], got["path"]) == (url_path, request_path)
    assert unquote(got["url"]) == got["path"]
    if got["route"] == "echo":
        assert got["query"] == query


def test_absolute_form_target_authority_replaces_host(serve):
    """As documented: for an absolute-form target, request.host and request.url use its authority (RFC 9112 3.2.2)."""
    app = Application()

    @app.get("/{rest:.*}")
    async def echo(request: AsyncRequest) -> Response:
        u = request.url
        return json_response({"host": request.host, "header": request.headers["host"], "url": str(u)})

    with serve(app) as srv:
        head, body = raw_request(
            srv, b"GET http://other.example:99/p/../q?x HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n"
        )
    assert head.startswith(b"HTTP/1.1 200"), head
    assert json.loads(body) == {
        "host": "other.example:99",
        "header": "other.example:99",
        "url": "http://other.example:99/p/../q?x",
    }


def _query_echo_app() -> Application:
    app = Application()

    @app.get("/{rest:.*}")
    async def echo(request: AsyncRequest) -> Response:
        u = request.url
        return json_response(
            {
                "path": request.path,
                "path_qs": request.path_qs,
                "url_target": u.target,
                "url_path": u.path,
                "query_string": request.query_string,
                "url_query": u.query,
                "query": request.query,
                "k_all": request.query_all("k"),
            }
        )

    return app


@pytest.mark.parametrize(
    ("path", "query_string", "query", "k_all"),
    [
        # raw UTF-8 bytes: encoded once as in request.url.query, values decoded as UTF-8 (not Latin-1 mojibake)
        (b"/s?k=\xc3\xa9", "k=%C3%A9", {"k": "\u00e9"}, ["\u00e9"]),
        (
            b"/s?k=\xc3\xa9&k=\xff&\xc3\xa9=1",
            "k=%C3%A9&k=%FF&%C3%A9=1",
            {"k": "\u00e9", "\u00e9": "1"},
            ["\u00e9", "\ufffd"],
        ),
        (b"/s?k=a#b", "k=a%23b", {"k": "a#b"}, ["a#b"]),  # "#" starts no fragment in a target
        (b"/s?k=%C3%A9", "k=%C3%A9", {"k": "\u00e9"}, ["\u00e9"]),  # ASCII: as sent
        (b"/\xc3\xa9", "", {}, []),
    ],
)
def test_request_query_agrees_with_request_url_h2(serve, path, query_string, query, k_all):
    """request.query_string is request.url.query, also for raw non-ASCII bytes (HTTP/1 refuses them)."""
    with serve(_query_echo_app()) as srv:
        status, body = _h2c_get(srv.server.addresses[0].port, b"h", path)
    assert status == 200, body
    got = json.loads(body)
    assert (got["query_string"], got["query"], got["k_all"]) == (query_string, query, k_all)
    assert got["query_string"] == got["url_query"]
    assert got["path_qs"] == got["url_target"]
    assert unquote(got["url_path"]) == got["path"]


def test_request_query_hash_is_escaped_h1(serve):
    """HTTP/1 passes "#" in a query too: escaped as in request.url.query, decoded in request.query."""
    with serve(_query_echo_app()) as srv:
        head, body = raw_request(srv, b"GET /s?k=a#b HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 200"), head
    got = json.loads(body)
    assert (got["query_string"], got["url_query"], got["query"]) == ("k=a%23b", "k=a%23b", {"k": "a#b"})
    assert got["path_qs"] == "/s?k=a%23b"


@pytest.mark.parametrize("target", ["/a/%2e%2e/b?n=../c&u=%26", "/a/../b", "//evil.example/x?y", "/a?", "/a?b?c"])
def test_path_qs_is_the_target_as_sent(serve, target):
    with serve(_query_echo_app()) as srv:
        head, body = raw_request(srv, f"GET {target} HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n".encode())
    assert head.startswith(b"HTTP/1.1 200"), head
    assert json.loads(body)["path_qs"] == target


@pytest.mark.parametrize(
    "request_line",
    [
        b"GET ftp://evil.example/x HTTP/1.1",
        b"GET x://evil.example/admin/a/b HTTP/1.1",
        b"GET evil.example/x HTTP/1.1",
        b"GET * HTTP/1.1",  # asterisk-form is for OPTIONS only (RFC 9112 3.2.4)
    ],
)
def test_request_target_that_is_no_origin_form_is_400_h1(serve, request_line):
    """Only http(s) absolute-form is rewritten; another form would route as a path request.url cannot hold."""
    with serve(_url_echo_app()) as srv:
        head, _ = raw_request(srv, request_line + b"\r\nHost: h\r\nConnection: close\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 400"), head


@pytest.mark.parametrize(
    ("scheme", "path", "method"),
    [(b"ftp", b"x://evil.example/admin/a/b", b"GET"), (b"ftp", b"evil/x", b"GET"), (b"ftp", b"*", b"GET")],
)
def test_request_target_that_is_no_origin_form_is_400_h2(serve, scheme, path, method):
    """nghttp2 checks :path only for http(s) :scheme; the server refuses it for any scheme."""
    with serve(_url_echo_app()) as srv:
        port = srv.server.addresses[0].port
        assert _h2c_get(port, b"h", path, scheme=scheme, method=method)[0] == 400
        assert _h2c_get(port, b"h", b"/admin/a/b", scheme=scheme)[0] == 200


def _asterisk_app() -> Application:
    async def url_of(request: AsyncRequest, handler) -> Response:  # sees requests no route matches
        u = request.url
        assert request.path_qs == request.path
        return json_response({"method": request.method, "path": request.path, "url_path": u.path, "url": str(u)})

    return Application(middlewares=[url_of])


def test_request_url_for_options_asterisk_h1(serve):
    with serve(_asterisk_app()) as srv:
        head, body = raw_request(srv, b"OPTIONS * HTTP/1.1\r\nHost: h:81\r\nConnection: close\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 200"), head
    assert json.loads(body) == {"method": "OPTIONS", "path": "*", "url_path": "*", "url": "http://h:81"}


def test_request_url_for_options_asterisk_h2(serve):
    with serve(_asterisk_app()) as srv:
        status, body = _h2c_get(srv.server.addresses[0].port, b"h", b"*", method=b"OPTIONS")
    assert status == 200, body
    assert json.loads(body) == {"method": "OPTIONS", "path": "*", "url_path": "*", "url": "http://h"}
