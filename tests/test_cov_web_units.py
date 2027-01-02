"""Unit tests (no sockets) for the web layer's pure-Python helpers.

Covers forms parsing, routing, configuration validation, compression choice,
middleware classification, response helpers, Application state and the
shared WebSocket config / message types.
"""

from __future__ import annotations

import asyncio
import functools
import re
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from wirehawk import WebSocketError
from wirehawk.http import Headers
from wirehawk.web import (
    Application,
    AsyncMiddleware,
    AsyncStreamResponse,
    CompressionConfig,
    ExecutionConfig,
    ExecutionMode,
    FormData,
    HTTP1Config,
    HTTP2Config,
    HTTP3Config,
    HTTPFound,
    ListenConfig,
    Response,
    Route,
    Router,
    RouteTableDef,
    ServerConfig,
    ServerLimits,
    ServerSentEvent,
    ServerTimeouts,
    StreamResponse,
    SyncMiddleware,
    SyncStreamResponse,
    UploadedFile,
    WebSocketConfig,
    WorkersConfig,
    WSMessage,
    WSMsgType,
    json_response,
)
from wirehawk.web.compression import ResponseCompressor
from wirehawk.web.config import ListenerTLS
from wirehawk.web.forms import MultipartParser
from wirehawk.web.middleware import _is_async_middleware
from wirehawk.web.response import ByteRange, RangeNotSatisfiableError, _if_range_ok
from wirehawk.web.routing import MatchInfo
from wirehawk.web.server import AsyncServer, SyncServer
from wirehawk.web.static import StaticFiles


# ------------------------------------------------------------------ forms
def _multipart(*parts: bytes, boundary: str = "XyZ") -> bytes:
    out = b""
    for p in parts:
        out += b"--" + boundary.encode() + b"\r\n" + p + b"\r\n"
    return out + b"--" + boundary.encode() + b"--\r\n"


def test_formdata_mapping_api():
    up = UploadedFile("f", "a.txt", "text/plain", b"abc")
    form = FormData([("a", "1"), ("b", "2"), ("a", "3"), ("f", up)])
    assert form["a"] == "1"
    assert form.getall("a") == ["1", "3"]
    assert form.get("missing") is None
    assert form.get("missing", "dflt") == "dflt"
    assert "b" in form and "zz" not in form
    assert list(form) == ["a", "b", "f"]  # unique names, in order
    assert len(form) == 4  # counts every value
    assert up.size == 3
    with pytest.raises(KeyError):
        form["zz"]


def test_formdata_urlencoded_with_charset_and_blank_values():
    form = FormData.parse(b"x=\xe9&y=&x=2+3", "application/x-www-form-urlencoded", charset="latin-1")
    assert form.getall("x") == ["é", "2 3"] and form["y"] == ""


def test_formdata_urlencoded_percent_escapes_use_charset():
    form = FormData.parse(b"x=%E9", "application/x-www-form-urlencoded", charset="latin-1")
    assert form["x"] == "é"


def test_formdata_multipart_text_and_file_parts():
    body = _multipart(
        b'Content-Disposition: form-data; name="t"\r\n\r\nhello',
        b'Content-Disposition: form-data; name="l"\r\nContent-Type: text/plain; charset=latin-1\r\n\r\n\xe9',
        b'Content-Disposition: form-data; name="f"; filename="a.bin"\r\nContent-Type: application/x\r\n\r\n\x00\x01',
        b'Content-Disposition: form-data; name="g"; filename="b"\r\n\r\nraw',
    )
    form = FormData.parse(body, "multipart/form-data; boundary=XyZ")
    assert form["t"] == "hello"
    assert form["l"] == "é"
    assert form["f"] == UploadedFile("f", "a.bin", "application/x", b"\x00\x01")
    assert form["g"].content_type == "application/octet-stream"


@pytest.mark.parametrize(
    ("body", "ctype", "message"),
    [
        (b"", "text/plain", "not a form content type: text/plain"),
        (b"", "", "not a form content type"),
        (b"", "multipart/form-data", "without boundary"),
        (b"--" + b"b" * 71, "multipart/form-data; boundary=" + "b" * 71, "invalid multipart boundary"),
        (b"nothing here", "multipart/form-data; boundary=XyZ", "boundary not found"),
        (b"--XyZjunk", "multipart/form-data; boundary=XyZ", "malformed multipart delimiter"),
        (
            b"--XyZ\r\nContent-Disposition: form-data; name=a\r\n\r\nv",
            "multipart/form-data; boundary=XyZ",
            "unterminated",
        ),
        (
            _multipart(b"Content-Disposition: form-data; name=a"),
            "multipart/form-data; boundary=XyZ",
            "header terminator",
        ),
        (
            _multipart(b"Content-Disposition: attachment; name=a\r\n\r\nv"),
            "multipart/form-data; boundary=XyZ",
            "not form-data",
        ),
        (_multipart(b"Content-Type: text/plain\r\n\r\nv"), "multipart/form-data; boundary=XyZ", "not form-data"),
        (_multipart(b"Content-Disposition: form-data\r\n\r\nv"), "multipart/form-data; boundary=XyZ", "without name"),
    ],
)
def test_formdata_parse_errors(body, ctype, message):
    with pytest.raises(ValueError, match=message):
        FormData.parse(body, ctype)


def test_multipart_max_parts():
    body = _multipart(*[b'Content-Disposition: form-data; name="a"\r\n\r\nv'] * 3)
    assert len(list(MultipartParser("XyZ", max_parts=3).parse(body))) == 3
    with pytest.raises(ValueError, match="too many multipart parts"):
        list(MultipartParser("XyZ", max_parts=2).parse(body))


# ------------------------------------------------------------------ routing
def test_route_validation():
    with pytest.raises(ValueError, match="invalid HTTP method"):
        Route("BAD METHOD", "/", lambda r: None)
    with pytest.raises(ValueError, match="must start with '/'"):
        Route("GET", "x", lambda r: None)
    with pytest.raises(ValueError, match="duplicate route parameter"):
        Route("GET", "/{a}/{a}", lambda r: None)
    assert Route("get", "/", lambda r: None).method == "GET"


def test_route_async_detection():
    async def ah(request):
        return None

    class CallableAsync:
        async def __call__(self, request):
            return None

    class CallableSync:
        def __call__(self, request):
            return None

    assert Route("GET", "/", ah).is_async
    assert Route("GET", "/", functools.partial(functools.partial(ah))).is_async
    assert Route("GET", "/", CallableAsync()).is_async
    assert not Route("GET", "/", CallableSync()).is_async
    assert not Route("GET", "/", lambda r: None).is_async


def test_route_match_and_url_for():
    static = Route("GET", "/a/b", lambda r: None)
    assert static.match("/a/b") == {} and static.match("/a") is None
    assert static.url_for() == "/a/b" and not static.dynamic
    dyn = Route("GET", r"/u/{id:\d+}/{name}", lambda r: None)
    assert dyn.dynamic
    assert dyn.match("/u/12/bob") == {"id": "12", "name": "bob"}
    assert dyn.match("/u/x/bob") is None
    assert dyn.url_for(id="7", name="a b/c") == "/u/7/a%20b%2Fc"
    pre = Route("GET", "/static/", lambda r: None, prefix=True)
    assert pre.match("/static") == {"tail": ""}
    assert pre.match("/static/x/y") == {"tail": "x/y"}
    assert pre.match("/staticx") is None


def test_router_registration_errors_and_iteration():
    router = Router()
    h = lambda r: None  # noqa: E731
    router.add_route("GET", "/", h, name="root")
    router.add_route("GET", "/{x}", h)
    with pytest.raises(ValueError, match="duplicate route name"):
        router.add_route("POST", "/", h, name="root")
    with pytest.raises(ValueError, match="duplicate route GET /"):
        router.add_route("GET", "/", h)
    assert len(router) == 2
    assert [r.path for r in router] == ["/", "/{x}"]
    assert router.named("root").path == "/"
    router.freeze()
    with pytest.raises(RuntimeError, match="after the server started"):
        router.add_route("PUT", "/", h)


def test_router_resolve_head_wildcard_and_405():
    router = Router()
    get = lambda r: "get"  # noqa: E731
    anym = lambda r: "any"  # noqa: E731
    router.add_route("GET", "/s", get)
    router.add_route("*", "/any", anym)
    router.add_route("GET", "/d/{x}", get)
    router.add_route("POST", "/p/{x}", get)
    assert router.resolve("HEAD", "/s").route.handler is get
    assert router.resolve("DELETE", "/any").route.handler is anym
    m = router.resolve("HEAD", "/d/1")
    assert m.route.handler is get and m.params == {"x": "1"}
    m = router.resolve("GET", "/p/1")
    assert m.route is None and m.allowed == frozenset({"POST"})
    m = router.resolve("PUT", "/s")
    assert m.route is None and m.allowed == frozenset({"GET"})
    assert router.resolve("GET", "/nope").allowed == frozenset()


@pytest.mark.parametrize("path", ["/x", "/x/{id}"], ids=["static", "dynamic"])
def test_router_precedence_on_one_path(path):
    """On static paths and dynamic patterns alike: the method, then GET for HEAD, then ``*``."""
    router = Router()
    get, head, anym, post = (lambda r: "get"), (lambda r: "head"), (lambda r: "any"), (lambda r: "post")
    router.add_route("GET", path, get)
    router.add_route("HEAD", path, head)  # registered after GET: still wins for HEAD
    router.add_route("*", path, anym)
    router.add_route("POST", path, post)  # registered after "*": wins for POST
    url = path.replace("{id}", "1")
    assert router.resolve("HEAD", url).route.handler is head
    assert router.resolve("GET", url).route.handler is get
    assert router.resolve("POST", url).route.handler is post
    m = router.resolve("PUT", url)  # "*" carries the method routes beside it (for a view's 405)
    assert m.route.handler is anym and m.allowed == frozenset({"GET", "HEAD", "POST"})
    assert router.resolve("GET", url).allowed == frozenset()  # only "*" matches carry them

    router = Router()
    router.add_route("*", path, anym)
    router.add_route("GET", path, get)
    assert router.resolve("HEAD", url).route.handler is get  # GET for HEAD before "*"
    assert router.resolve("DELETE", url).allowed == frozenset({"GET"})


def test_router_dynamic_patterns_keep_registration_order():
    """Same-pattern precedence never lets one pattern jump ahead of an earlier one."""
    router = Router()
    by_slug_post, by_id, by_slug = (lambda r: "p"), (lambda r: "id"), (lambda r: "slug")
    router.add_route("POST", "/items/{slug}", by_slug_post)
    router.add_route("GET", r"/items/{id:\d+}", by_id)
    router.add_route("GET", "/items/{slug}", by_slug)
    m = router.resolve("GET", "/items/42")
    assert (m.route.handler, m.params) == (by_id, {"id": "42"})
    m = router.resolve("HEAD", "/items/42")
    assert (m.route.handler, m.params) == (by_id, {"id": "42"})
    m = router.resolve("GET", "/items/abc")
    assert (m.route.handler, m.params) == (by_slug, {"slug": "abc"})
    assert router.resolve("POST", "/items/42").route.handler is by_slug_post

    router = Router()  # a "*" route of a later pattern does not win over an earlier one either
    router.add_route("*", "/v/{slug}", by_slug)
    router.add_route("GET", r"/v/{id:\d+}", by_id)
    assert router.resolve("GET", "/v/1").route.handler is by_slug


def test_match_info_raise_unmatched():
    from wirehawk.web import HTTPMethodNotAllowed, HTTPNotFound

    with pytest.raises(HTTPNotFound):
        MatchInfo()._raise_unmatched("GET")
    with pytest.raises(HTTPMethodNotAllowed) as info:
        MatchInfo(allowed=frozenset({"POST"}))._raise_unmatched("GET")
    assert info.value.headers["allow"] == "POST"


def test_route_table_def_all_methods():
    routes = RouteTableDef()
    for deco in (routes.get, routes.post, routes.put, routes.patch, routes.delete, routes.view):
        deco("/x", name=f"n{len(routes.routes)}")(lambda r: None)
    assert [r.method for r in routes] == ["GET", "POST", "PUT", "PATCH", "DELETE", "*"]
    app = Application()
    app.add_routes(routes)
    assert {r.method for r in app.router} == {"GET", "POST", "PUT", "PATCH", "DELETE", "*"}
    assert app.url_for("n0") == "/x"


# ------------------------------------------------------------------ application
def test_application_state_and_item_shortcuts():
    app = Application()
    assert bool(app) and app.state == {}
    app["db"] = 1
    app.state["cache"] = 2
    assert app["db"] == 1 and app["cache"] == 2 and list(app.state) == ["db", "cache"]
    assert "db" in app and "nope" not in app
    del app["db"]
    assert "db" not in app and app.state == {"cache": 2}
    with pytest.raises(KeyError):
        app["db"]


def test_application_is_not_a_mapping():
    from collections.abc import Mapping

    app = Application()
    app["db"] = "conn"
    assert not isinstance(app, Mapping)
    # app.get is the GET route decorator, never Mapping.get
    decorator = app.get("/db")
    assert callable(decorator) and decorator is not app["db"]
    with pytest.raises(TypeError):
        iter(app)


def test_application_lifecycle_hooks_sync_and_async():
    app = Application()
    calls: list[str] = []

    async def a_start(a):
        calls.append("async-start")

    app.on_startup += [lambda a: calls.append("sync-start"), a_start]
    app.on_shutdown.append(lambda a: calls.append("shutdown"))
    app.on_cleanup += [lambda a: calls.append("cleanup1"), lambda a: calls.append("cleanup2")]

    async def run():
        await app.startup()
        await app.shutdown()
        await app.cleanup()

    asyncio.run(run())
    assert calls == ["sync-start", "async-start", "shutdown", "cleanup2", "cleanup1"]


def test_application_freeze_and_make_servers(monkeypatch):
    app = Application()
    app.get("/")(lambda r: Response())
    assert not app.frozen
    app.freeze()
    app.freeze()  # idempotent
    assert app.frozen
    with pytest.raises(RuntimeError):
        app.post("/")(lambda r: Response())
    cfg = ServerConfig(debug=True)
    srv = app.make_sync_server(cfg)
    assert isinstance(srv, SyncServer) and srv.config is cfg and app.config is cfg and not srv.running
    asrv = app.make_async_server(cfg)
    assert isinstance(asrv, AsyncServer) and asrv.config is cfg and not asrv.running
    ran = []
    monkeypatch.setattr(SyncServer, "run", lambda self: ran.append(self.config))
    app.run(cfg)
    assert ran == [cfg]


def test_add_static_validates_directory(tmp_path):
    f = tmp_path / "f.txt"
    f.write_text("x")
    with pytest.raises(ValueError, match="not a directory"):
        StaticFiles(f)
    with pytest.raises(FileNotFoundError):
        StaticFiles(tmp_path / "missing")
    app = Application()
    route = app.add_static("/s/", tmp_path, name="static")
    assert route.prefix and route.path == "/s" and app.router.named("static") is route


# ------------------------------------------------------------------ config
@pytest.mark.parametrize(
    ("factory", "message"),
    [
        (lambda: ListenConfig(port=70000), "port out of range"),
        (lambda: ListenConfig(port=-1), "port out of range"),
        (lambda: ListenConfig(http3=True), "HTTP/3 requires TLS"),
        (lambda: ServerLimits(max_headers=0), "max_headers must be > 0"),
        (lambda: ServerLimits(max_body_size=-1), "max_body_size must be >= 0"),
        (lambda: ServerTimeouts(keepalive=-1.0), "keepalive must be > 0"),
        (lambda: ServerTimeouts(shutdown_grace=-1), "shutdown_grace must be >= 0"),
        (lambda: WorkersConfig(processes=0), "processes must be > 0"),
        (lambda: HTTP2Config(max_frame_size=1024), "max_frame_size"),
        (lambda: HTTP2Config(initial_window_size=2**31), "window sizes"),
        (lambda: HTTP2Config(connection_window_size=2**31), "window sizes"),
        (lambda: HTTP1Config(max_pipelined=0), "max_pipelined must be > 0"),
        (lambda: HTTP3Config(max_streams_bidi=0), "max_streams_bidi must be > 0"),
        (lambda: HTTP3Config(idle_timeout=0.0), "idle_timeout must be > 0"),
        (lambda: HTTP3Config(initial_max_data=-1), "initial_max_data must be > 0"),
        (lambda: HTTP3Config(initial_max_stream_data=0), "initial_max_stream_data must be > 0"),
        (lambda: HTTP3Config(alt_svc_max_age=-1), "alt_svc_max_age must be >= 0"),
        (lambda: HTTP3Config(initial_max_data=2**62), r"initial_max_data must be < 2\*\*62"),
        (lambda: HTTP3Config(alt_svc_max_age=2**32), r"alt_svc_max_age must be < 2\*\*32"),
        (lambda: HTTP3Config(alt_svc_port=0), "alt_svc_port out of range: 0"),
        (lambda: HTTP3Config(alt_svc_port=65536), "alt_svc_port out of range: 65536"),
        (lambda: ServerLimits(max_connections_per_client=-1), "max_connections_per_client must be >= 0"),
        (lambda: ServerLimits(client_ipv6_prefix=0), r"client_ipv6_prefix must be in \[1, 128\], got 0"),
        (lambda: ServerLimits(client_ipv6_prefix=129), r"client_ipv6_prefix must be in \[1, 128\]"),
        (lambda: CompressionConfig(codings=("gzip", "lz4")), r"unsupported codings: \['lz4'\]"),
        (lambda: ServerConfig(listen=()), "at least one ListenConfig"),
        (
            lambda: ServerConfig(workers=WorkersConfig(processes=2), listen=(ListenConfig(port=0),)),
            "fixed ports",
        ),
    ],
)
def test_config_validation_errors(factory, message):
    with pytest.raises(ValueError, match=message):
        factory()


def test_config_validation_accepts_edge_values():
    assert HTTP1Config(max_pipelined=1).max_pipelined == 1
    assert HTTP3Config(alt_svc_max_age=0, initial_max_data=2**62 - 1).alt_svc_max_age == 0


def test_execution_mode_has_no_async_alias():
    assert [m.value for m in ExecutionMode] == ["auto", "threaded"]


def test_build_tls_returns_listener_contexts(pki):
    cfg = ServerConfig()
    assert cfg.build_tls(ListenConfig()) == ListenerTLS()
    tls = cfg.build_tls(ListenConfig(tls=pki.server_tls(), http3=True))
    assert tls.tcp is not None and tls.quic is not None
    assert cfg.build_tls(ListenConfig(tls=pki.server_tls())).quic is None


def test_server_config_all_versions_disabled():
    from wirehawk.web import HTTP1Config

    with pytest.raises(ValueError, match="all HTTP versions are disabled"):
        ServerConfig(http1=HTTP1Config(enabled=False), http2=HTTP2Config(enabled=False))


def test_listen_config_tls_without_identity_and_multiprocess_ok(pki):
    from wirehawk.tls import TLSConfig

    with pytest.raises(ValueError, match="needs a certificate"):
        ListenConfig(tls=TLSConfig(ca_file=pki.ca, use_system_store=False))
    assert ListenConfig(tls=pki.server_tls()).scheme == "https"
    cfg = ServerConfig(workers=WorkersConfig(processes=2), listen=(ListenConfig(port=8123),))
    assert cfg.workers.processes == 2 and not cfg.uses_http3


# ------------------------------------------------------------------ compression
@pytest.mark.parametrize(
    ("accept", "codings", "expected"),
    [
        ("gzip, br", ("br", "gzip"), "br"),
        ("gzip;q=1, br;q=0", ("br", "gzip"), "gzip"),
        ("br;q=abc, gzip", ("br", "gzip"), "gzip"),  # unparsable q counts as 0
        ("*", ("zstd", "gzip"), "zstd"),
        ("*;q=0, gzip", ("br", "gzip"), "gzip"),
        ("identity", ("br", "gzip"), None),
        ("GZIP", ("gzip",), "gzip"),
        ("deflate;level=1", ("deflate",), "deflate"),  # non-q params ignored
    ],
)
def test_compressor_choose(accept, codings, expected):
    assert ResponseCompressor(CompressionConfig(enabled=True, codings=codings)).choose(accept) == expected


def _big(ctype: str = "text/plain", **kw) -> Response:
    return Response(body=b"a" * 2000, content_type=ctype, **kw)


@pytest.mark.parametrize(
    ("response", "accept", "compressed"),
    [
        (_big(), "gzip", True),
        (_big(), None, False),
        (_big(), "", False),
        (Response(body=b"a" * 10, content_type="text/plain"), "gzip", False),  # below min_size
        (_big(status=206), "gzip", False),
        (_big(headers={"Content-Encoding": "br"}), "gzip", False),
        (_big("image/png"), "gzip", False),
        (_big(), "identity", False),
    ],
)
def test_compressor_apply(response, accept, compressed):
    before, headers = bytes(response.body), response.headers.multi_items()
    coded = ResponseCompressor(CompressionConfig(enabled=True)).apply(response, accept)
    assert (coded is not None) is compressed
    if coded is not None:
        import gzip

        assert coded[0] == "gzip" and gzip.decompress(coded[1]) == before
    assert (response.body, response.headers.multi_items()) == (before, headers)  # other requests may share it


def test_compressor_keeps_the_result_for_the_same_body():
    compressor, r = ResponseCompressor(CompressionConfig(enabled=True)), _big()
    first = compressor.apply(r, "gzip")
    assert compressor.apply(r, "gzip")[1] is first[1]
    assert compressor.apply(r, "br")[0] == "br"
    assert compressor.apply(r, "gzip")[1] is first[1]
    r.body = b"b" * 3000
    import gzip

    assert gzip.decompress(compressor.apply(r, "gzip")[1]) == r.body


def test_compressor_follows_a_body_that_is_changed_in_place():
    import gzip

    compressor, r = ResponseCompressor(CompressionConfig(enabled=True)), _big()
    r.body = bytearray(b"a" * 2000)
    for letter in (b"a", b"b"):
        r.body[:] = letter * 2000
        assert gzip.decompress(compressor.apply(r, "gzip")[1]) == letter * 2000


# ------------------------------------------------------------------ middleware
def test_is_async_middleware():
    class AMw(AsyncMiddleware):
        async def __call__(self, request, handler):
            return await handler(request)

    class SMw(SyncMiddleware):
        def __call__(self, request, handler):
            return handler(request)

    class Plain:
        async def __call__(self, request, handler):
            return None

    async def afn(request, handler):
        return None

    assert _is_async_middleware(AMw())
    assert not _is_async_middleware(SMw())
    assert _is_async_middleware(Plain())
    assert _is_async_middleware(afn)
    assert not _is_async_middleware(lambda request, handler: None)


# ------------------------------------------------------------------ response helpers
def test_response_constructor_variants():
    with pytest.raises(ValueError, match="either body or text"):
        Response(body=b"x", text="y")
    r = Response(text="é", charset="latin-1")
    assert r.body == b"\xe9" and r.headers["content-type"] == "text/plain; charset=latin-1"
    r = Response(body=b"{}", content_type="application/json", charset="utf-8")
    assert r.content_type == "application/json; charset=utf-8"
    r = Response(text="x", content_type="text/html; charset=utf-8")
    assert r.content_type == "text/html; charset=utf-8"
    r = Response(text="x", headers={"Content-Type": "text/csv"})
    assert r.content_type == "text/csv"
    r = Response(body=b"\xff")
    assert r.text == "\ufffd" and r.content_type is None
    r.content_type = "application/x"
    assert r.headers["content-type"] == "application/x"
    assert repr(Response(status=418)) == "<Response 418 I'm a Teapot>"
    assert Response(status=599, reason="Custom").reason == "Custom"
    j = json_response({"a": 1}, status=201, headers={"X": "1"})
    assert (j.status, j.headers["x"], j.content_type) == (201, "1", "application/json")


@pytest.mark.parametrize(
    "make",
    [
        lambda **kw: Response(body=b"x", **kw),
        StreamResponse,
        lambda **kw: json_response({}, headers=kw["headers"]),
    ],
    ids=["Response", "StreamResponse", "json_response"],
)
def test_explicit_content_type_header_wins_everywhere(make):
    r = make(headers={"Content-Type": "application/problem+json"}, content_type="text/plain")
    assert r.content_type == "application/problem+json"
    assert make(headers=None, content_type="text/plain").content_type in ("text/plain", "application/json")


@pytest.mark.parametrize(
    ("name", "ctype"),
    [("a.tar.gz", "application/gzip"), ("b.bz2", "application/x-bzip2"), ("c.xz", "application/x-xz")],
)
def test_file_response_serves_compressed_files_as_archives(tmp_path, name, ctype):
    from wirehawk.web.response import FileResponse

    (tmp_path / name).write_bytes(b"x")
    r = FileResponse(tmp_path / name)
    request = SimpleNamespace(method="GET", headers=Headers())
    r._plan(request, (tmp_path / name).stat())  # type: ignore[arg-type]
    headers = dict(r._wire_headers())
    assert headers["Content-Type"] == ctype and "Content-Encoding" not in headers


def test_set_and_delete_cookie_attributes():
    r = StreamResponse()
    assert r._wire_headers() == []
    r.set_cookie(
        "a",
        "1",
        max_age=10,
        expires=datetime(2030, 1, 2, 3, 4, 5, tzinfo=UTC),
        path="/p",
        domain="example.test",
        secure=True,
        httponly=True,
        samesite="Strict",
    )
    r.set_cookie("b", "2", samesite=None)
    r.del_cookie("c", path="/x", domain="d.test")
    cookies = {v.split("=", 1)[0]: v for k, v in r._wire_headers() if k == "Set-Cookie"}
    a = cookies["a"]
    for part in (
        "a=1",
        "Path=/p",
        "Domain=example.test",
        "Max-Age=10",
        "Expires=Wed, 02 Jan 2030 03:04:05 GMT",
        "Secure",
        "HttpOnly",
        "SameSite=Strict",
    ):
        assert part in a, part
    assert "SameSite" not in cookies["b"]
    c = cookies["c"]
    assert c.startswith("c=;") and "Max-Age=0" in c and "1970" in c and "Domain=d.test" in c and "Path=/x" in c
    assert not any(a in c for a in ("Secure", "HttpOnly", "SameSite", "Partitioned"))


@pytest.mark.parametrize("cls", [Response, AsyncStreamResponse, SyncStreamResponse])
def test_del_cookie_attributes(cls):
    r = cls()
    r.del_cookie("__Host-sid", secure=True, httponly=True, samesite="Strict", partitioned=True)
    r.del_cookie("cross", secure=True, samesite="None")
    values = [v for k, v in r._wire_headers() if k == "Set-Cookie"]
    expired = "Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; Path=/; Secure"
    assert values == [
        f"__Host-sid=; {expired}; HttpOnly; SameSite=Strict; Partitioned",
        f"cross=; {expired}; SameSite=None",
    ]


@pytest.mark.parametrize("attributes", [{"samesite": "None"}, {"partitioned": True}])
def test_del_cookie_needs_secure(attributes):
    with pytest.raises(ValueError, match="secure=True"):
        Response().del_cookie("c", **attributes)


_UNSATISFIABLE = object()


@pytest.mark.parametrize(
    ("value", "size", "expected"),
    [
        ("bytes=0-4", 10, ByteRange(0, 4)),
        ("bytes=5-", 10, ByteRange(5, 9)),
        ("bytes=5-100", 10, ByteRange(5, 9)),
        ("bytes=-3", 10, ByteRange(7, 9)),
        ("bytes=-30", 10, ByteRange(0, 9)),
        ("bytes=-0", 10, _UNSATISFIABLE),
        ("bytes=10-", 10, _UNSATISFIABLE),
        ("bytes=-3", 0, None),
        ("bytes=-", 10, None),
        ("bytes=5-2", 10, None),
        ("bytes=a-b", 10, None),
        ("bytes=5", 10, None),
        ("items=0-1", 10, None),
        ("bytes=0-1,3-4", 10, None),
        (" Bytes =1-1", 10, ByteRange(1, 1)),
    ],
)
def test_parse_range(value, size, expected):
    if expected is _UNSATISFIABLE:
        with pytest.raises(RangeNotSatisfiableError):
            ByteRange.parse(value, size)
    else:
        assert ByteRange.parse(value, size) == expected


def test_byte_range_length():
    assert ByteRange(2, 5).length == 4


def test_if_range():
    mtime = "Wed, 01 Jan 2025 00:00:00 GMT"
    assert _if_range_ok(None, '"e"', mtime)
    assert _if_range_ok(' "e" ', '"e"', mtime)
    assert not _if_range_ok('"other"', '"e"', mtime)
    assert _if_range_ok("Wed, 01 Jan 2025 00:00:00 GMT", '"e"', mtime)
    assert _if_range_ok("Wed, 01 Jan 2025 01:00:00 +0100", '"e"', mtime)
    assert not _if_range_ok("Thu, 02 Jan 2025 00:00:00 GMT", '"e"', mtime)
    assert not _if_range_ok("Tue, 31 Dec 2024 00:00:00 GMT", '"e"', mtime)
    assert not _if_range_ok("garbage", '"e"', mtime)


def test_server_sent_event_encoding():
    assert ServerSentEvent("a\nb", event="up", id="7", retry=1500).encode() == (
        b"event: up\nid: 7\nretry: 1500\ndata: a\ndata: b\n\n"
    )
    assert ServerSentEvent("").encode() == b"data: \n\n"
    for bad in ({"event": "a\nb"}, {"id": "x\r"}, {"id": "\0"}):
        with pytest.raises(ValueError, match="must not contain newlines"):
            ServerSentEvent("x", **bad).encode()


def _received(event: bytes) -> str:
    """The data a client gets, by the rules of the HTML standard: only CRLF, LF and CR end a line."""
    lines = re.split("\r\n|\n|\r", event.decode())
    return "\n".join(line.removeprefix("data: ") for line in lines if line.startswith("data"))


@pytest.mark.parametrize("char", ["\u2028", "\u2029", "\x85", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e"])
def test_server_sent_event_keeps_what_is_no_line_break(char):
    data = f'{{"text": "a{char}b"}}{char}'
    assert ServerSentEvent(data).encode() == f"data: {data}\n\n".encode()
    assert _received(ServerSentEvent(data).encode()) == data


@pytest.mark.parametrize("data", ["", "a", "a\nb", "a\n", "\n", "\na", "a\n\nb\n\n"])
def test_server_sent_event_keeps_every_line(data):
    assert _received(ServerSentEvent(data).encode()) == data
    for newline in ("\r\n", "\r"):  # the client gets "\n" for each of them
        assert _received(ServerSentEvent(data.replace("\n", newline)).encode()) == data


@pytest.mark.parametrize("charset", ["latin-1", "utf-16", "cp1252", "utf-8"])
def test_response_text_uses_its_charset(charset):
    response = Response(text="d\u00e9j\u00e0", charset=charset)
    assert response.body == "d\u00e9j\u00e0".encode(charset)
    assert response.text == "d\u00e9j\u00e0"
    header = {"Content-Type": f'text/html; Charset="{charset}"'}
    assert Response(body=response.body, headers=header).text == "d\u00e9j\u00e0"
    response.headers["Content-Type"] = f"text/plain; format=flowed; charset*=utf-8''{charset}"  # RFC 2231
    assert response.text == "d\u00e9j\u00e0"


def test_response_text_without_a_usable_charset_is_utf8():
    body = "d\u00e9j\u00e0".encode()
    assert Response(body=body).text == "d\u00e9j\u00e0"
    for params in ("", "; charset=nope", "; charset=base64", '; charset="utf-8\0"', "; charset*=utf-8''latin-1%00"):
        assert Response(body=body, headers={"Content-Type": f"text/plain{params}"}).text == "d\u00e9j\u00e0"
    assert Response(body=b"\xff").text == "\ufffd"
    assert Response().text == ""


def test_redirect_rejects_invalid_location():
    for loc in ("", "/a\r\nSet-Cookie: x=1", "/\0"):
        with pytest.raises(ValueError, match="invalid redirect location"):
            HTTPFound(loc)
    assert HTTPFound("/ok").location == "/ok"


# ------------------------------------------------------------------ websocket config / message
@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"server_max_window_bits": 8}, "server_max_window_bits"),
        ({"client_max_window_bits": 16}, "client_max_window_bits"),
        ({"max_message_size": -1}, "invalid max_message_size"),
        ({"max_queue": 0}, "invalid max_message_size"),
        ({"max_queue_bytes": -1}, "invalid max_message_size"),
        ({"max_decompressed_ratio": -1}, "max_decompressed_ratio"),
    ],
)
def test_websocket_config_validation(kwargs, message):
    with pytest.raises(ValueError, match=message):
        WebSocketConfig(**kwargs)


def test_websocket_config_to_native_maps_none_to_zero():
    n = WebSocketConfig(write_timeout=None, ping_interval=None, compression=False, compression_threshold=7).to_native()
    assert (n.write_timeout, n.ping_interval, n.compress, n.compress_threshold) == (0.0, 0.0, False, 7)


def test_ws_message_json_and_native_conversion():
    assert WSMessage(WSMsgType.TEXT, '{"a": 1}').json() == {"a": 1}
    assert WSMessage(WSMsgType.BINARY, b"[1]").json() == [1]
    with pytest.raises(WebSocketError, match="no payload"):
        WSMessage(WSMsgType.CLOSE, None, 1000).json()
    assert WSMessage._from_native((8, b"ignored", 1001, "bye")) == WSMessage(WSMsgType.CLOSE, None, 1001, "bye")
    assert WSMessage._from_native((-1, None, 0, "boom")) == WSMessage(WSMsgType.ERROR, None, None, "boom")
    assert WSMessage._from_native((1, "t", 0, "")) == WSMessage(WSMsgType.TEXT, "t")


def test_running_loop_helper_outside_and_inside_a_loop():
    from wirehawk.web._prepare import _running_loop

    assert _running_loop() is None

    async def inside() -> bool:
        return _running_loop() is asyncio.get_running_loop()

    assert asyncio.run(inside())


@pytest.mark.parametrize("hooks", ["on_shutdown", "on_cleanup"])
@pytest.mark.parametrize("failing", [1, 2])
def test_a_failing_lifecycle_hook_does_not_keep_the_others_from_running(hooks: str, failing: int) -> None:
    app = Application()
    calls: list[str] = []

    def works(name: str) -> None:
        getattr(app, hooks).append(lambda _app: calls.append(name))

    def fails(_app: Application) -> None:
        calls.append("def fails")
        raise ValueError("def")

    async def async_fails(_app: Application) -> None:
        calls.append("async def fails")
        raise OSError("async def")

    works("first")
    getattr(app, hooks).extend([fails, async_fails][:failing])
    works("last")
    run = app.shutdown if hooks == "on_shutdown" else app.cleanup
    order = ["first", *["def fails", "async def fails"][:failing], "last"]
    with pytest.raises(ValueError if failing == 1 else ExceptionGroup) as info:
        asyncio.run(run())
    assert calls == (order if hooks == "on_shutdown" else order[::-1])
    if isinstance(info.value, ExceptionGroup):
        assert {type(exc) for exc in info.value.exceptions} == {ValueError, OSError}
        assert hooks in str(info.value)


def test_a_failing_startup_hook_ends_the_startup() -> None:
    app = Application()
    calls: list[str] = []

    def fails(_app: Application) -> None:
        raise ValueError("no database")

    app.on_startup += [fails, lambda _app: calls.append("next")]
    with pytest.raises(ValueError, match="no database"):
        asyncio.run(app.startup())
    assert not calls


async def test_a_cancelled_cleanup_hook_ends_the_cleanup() -> None:
    app = Application()
    calls: list[str] = []
    waiting = asyncio.Event()

    async def waits(_app: Application) -> None:
        waiting.set()
        await asyncio.Event().wait()

    app.on_cleanup += [lambda _app: calls.append("next"), waits]
    task = asyncio.create_task(app.cleanup())
    await waiting.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert not calls


async def test_a_cancelled_cleanup_ends_also_if_its_hook_raises_something_else() -> None:
    """The cancellation is used up then: without an end here, a caller's timeout would wait for the other hooks."""
    app = Application()
    calls: list[str] = []
    waiting = asyncio.Event()

    def fails(_app: Application) -> None:
        raise ValueError("before")

    async def converts(_app: Application) -> None:
        waiting.set()
        try:
            await asyncio.Event().wait()
        finally:
            raise OSError("cannot close")

    app.on_cleanup += [lambda _app: calls.append("next"), converts, fails]
    task = asyncio.create_task(app.cleanup())
    await waiting.wait()
    task.cancel()
    with pytest.raises(ExceptionGroup) as info:
        await task
    assert [type(exc) for exc in info.value.exceptions] == [ValueError, OSError]
    assert not calls


async def test_errors_of_earlier_hooks_are_logged_if_a_cancellation_ends_the_cleanup(
    caplog: pytest.LogCaptureFixture,
) -> None:
    app = Application()

    def fails(_app: Application) -> None:
        raise ValueError("before")

    def cancelled(_app: Application) -> None:
        raise asyncio.CancelledError

    app.on_cleanup += [cancelled, fails]
    with pytest.raises(asyncio.CancelledError):
        await app.cleanup()
    (record,) = caplog.records
    assert "on_cleanup" in record.getMessage()
    assert record.exc_info is not None and str(record.exc_info[1]) == "before"


@pytest.mark.parametrize("mode", list(ExecutionMode))
@pytest.mark.parametrize("form", ["async", "sync"])
async def test_a_stop_runs_every_hook_and_raises_their_errors(form: str, mode: ExecutionMode) -> None:
    app = Application()
    calls: list[str] = []

    def fails(_app: Application) -> None:
        calls.append("def")
        raise ValueError("def")

    async def async_fails(_app: Application) -> None:
        calls.append("async def")
        raise OSError("async def")

    app.on_cleanup += [lambda _app: calls.append("last"), fails, async_fails]
    config = ServerConfig(listen=[ListenConfig(host="127.0.0.1", port=0)], execution=ExecutionConfig(mode=mode))
    with pytest.raises(ExceptionGroup, match="2 on_cleanup hooks failed"):
        if form == "async":
            server = AsyncServer(app, config)
            await server.start()
            await server.stop()
        else:
            sync_server = SyncServer(app, config)
            await asyncio.to_thread(sync_server.start)
            await asyncio.to_thread(sync_server.stop)
    assert calls == ["async def", "def", "last"]
