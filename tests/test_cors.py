"""``CORSConfig``: route-aware CORS headers and preflight answers, the same in both execution modes."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient, SyncResponse
from wirehawk.web import (
    AccessLogConfig,
    Application,
    AsyncRequest,
    AsyncStreamResponse,
    AsyncView,
    CompressionConfig,
    CORSConfig,
    ExecutionConfig,
    ExecutionMode,
    FileResponse,
    HTTPConflict,
    HTTPUnauthorized,
    ProxyResponse,
    Request,
    Response,
    RouteTableDef,
    SecurityHeadersConfig,
    ServerConfig,
    ServerLimits,
    StreamResponse,
    SyncRequest,
    SyncStreamResponse,
    SyncView,
)

APP = "https://app.example"
ADMIN = "https://admin.example"
EVIL = "https://evil.example"
CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)
MODES = [ExecutionMode.AUTO, ExecutionMode.THREADED]
ACAO = "access-control-allow-origin"
CORS_FIELDS = (ACAO, "access-control-allow-credentials", "access-control-expose-headers")

pytestmark = pytest.mark.parametrize("mode", MODES, ids=["auto", "threaded"])


def make_app(mode: ExecutionMode, cors: CORSConfig | None, **config: Any) -> Application:
    return Application(config=ServerConfig(execution=ExecutionConfig(mode=mode), **config), cors=cors)


def passthrough(mode: ExecutionMode, before: Callable[[Request], None] = lambda request: None) -> Any:
    """A middleware of the mode's form."""

    async def async_mw(request: AsyncRequest, handler: Any) -> StreamResponse:
        before(request)
        return await handler(request)

    def sync_mw(request: SyncRequest, handler: Any) -> StreamResponse:
        before(request)
        return handler(request)

    return async_mw if mode is ExecutionMode.AUTO else sync_mw


def add(app: Application, method: str, path: str, calls: list[str] | None = None, **options: Any) -> None:
    """A handler in the app's form that records its call."""

    def run(request: Request) -> Response:
        if calls is not None:
            calls.append(f"{request.method} {path}")
        return Response(text="ok")

    async def async_handler(request: AsyncRequest) -> Response:
        return run(request)

    threaded = app.config.execution.mode is ExecutionMode.THREADED
    app.add_route(method, path, run if threaded else async_handler, **options)


def preflight(
    c: SyncClient, url: str, method: str = "PUT", *, origin: str = APP, headers: str | None = None
) -> SyncResponse:
    fields = {"Origin": origin, "Access-Control-Request-Method": method}
    if headers is not None:
        fields["Access-Control-Request-Headers"] = headers
    return c.request("OPTIONS", url, headers=fields)


def vary(response: SyncResponse) -> set[str]:
    assert len(response.headers.get_all("vary")) <= 1
    return {v.strip().lower() for v in response.headers.get("vary", "").split(",") if v.strip()}


# ------------------------------------------------------------------ actual requests
def test_only_exact_origins_get_the_headers(serve, mode):
    app = make_app(mode, CORSConfig(allowed_origins=[APP], allow_credentials=True, expose_headers=["ETag", "X-Id"]))
    add(app, "GET", "/")
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        r = c.get(srv.url() + "/", headers={"Origin": APP})
        assert [r.headers.get(f) for f in CORS_FIELDS] == [APP, "true", "etag, x-id"]
        assert vary(r) == {"origin"}
        for headers in ({}, {"Origin": EVIL}, {"Origin": "null"}, {"Origin": APP + ":8443"}, {"Origin": APP.upper()}):
            r = c.get(srv.url() + "/", headers=headers)
            assert r.status_code == 200  # CORS never refuses the request itself
            assert not any(f in r.headers for f in CORS_FIELDS)
            assert vary(r) == {"origin"}  # a cache must not serve this one to an allowed origin
        r = c.get(srv.url() + "/", headers=[("Origin", APP), ("Origin", EVIL)])
        assert ACAO not in r.headers


def test_wildcard_needs_no_vary(serve, mode):
    app = make_app(mode, CORSConfig(allowed_origins=["*"]))
    add(app, "GET", "/")
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        for headers in ({}, {"Origin": EVIL}):
            r = c.get(srv.url() + "/", headers=headers)
            assert r.headers[ACAO] == "*" and "vary" not in r.headers
            assert "access-control-allow-credentials" not in r.headers


def test_without_a_policy_nothing_changes(serve, mode):
    calls: list[str] = []
    app = make_app(mode, None)
    add(app, "GET", "/", calls)
    add(app, "OPTIONS", "/", calls)
    add(app, "GET", "/shared", calls, cors=CORSConfig(allowed_origins=[APP]))
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        r = c.get(srv.url() + "/", headers={"Origin": APP})
        assert ACAO not in r.headers and "vary" not in r.headers
        assert preflight(c, srv.url() + "/", "GET").text == "ok"  # the application's own OPTIONS handler
        assert calls == ["GET /", "OPTIONS /"]
        # opt-in for a single route
        assert c.get(srv.url() + "/shared", headers={"Origin": APP}).headers[ACAO] == APP
        assert preflight(c, srv.url() + "/shared", "GET").status_code == 204
        assert ACAO not in c.get(srv.url() + "/missing", headers={"Origin": APP}).headers


def test_route_overrides(serve, mode):
    app = make_app(mode, CORSConfig(allowed_origins=[APP]))
    admin = CORSConfig(allowed_origins=[ADMIN], allow_credentials=True)
    add(app, "GET", "/item/{id}")
    add(app, "PUT", "/item/{id}", cors=admin)  # another policy for one method of the path
    add(app, "GET", "/closed", cors=CORSConfig(allowed_origins=[]))
    routes = RouteTableDef()

    @routes.get("/table", cors=admin)
    def table(request: SyncRequest) -> Response:
        return Response(text="ok")

    app.add_routes(routes)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/item/1", headers={"Origin": APP}).headers[ACAO] == APP
        assert ACAO not in c.get(srv.url() + "/item/1", headers={"Origin": ADMIN}).headers
        assert c.put(srv.url() + "/item/1", headers={"Origin": ADMIN}).headers[ACAO] == ADMIN
        assert ACAO not in c.put(srv.url() + "/item/1", headers={"Origin": APP}).headers
        assert c.get(srv.url() + "/table", headers={"Origin": ADMIN}).headers[ACAO] == ADMIN
        r = c.get(srv.url() + "/closed", headers={"Origin": APP})
        assert r.text == "ok" and ACAO not in r.headers and "vary" not in r.headers

        # The preflight takes the policy of the route for the *requested* method.
        assert preflight(c, srv.url() + "/item/1", "GET", origin=APP).status_code == 204
        assert preflight(c, srv.url() + "/item/1", "PUT", origin=APP).status_code == 403
        r = preflight(c, srv.url() + "/item/1", "PUT", origin=ADMIN)
        assert r.status_code == 204 and r.headers["access-control-allow-credentials"] == "true"
        assert preflight(c, srv.url() + "/closed", "GET").status_code == 403


def test_vary_is_merged_and_the_policy_owns_its_fields(serve, mode):
    app = make_app(mode, CORSConfig(allowed_origins=[APP]), compression=CompressionConfig(enabled=True, min_size=1))
    fields = {
        "/plain": [("Vary", "Cookie"), ("Vary", "Accept-Language")],
        "/has-origin": [("Vary", "Cookie, origin")],
        "/star": [("Vary", "*")],
        "/own": [(ACAO, "*"), ("Access-Control-Allow-Credentials", "true"), ("Access-Control-Expose-Headers", "X")],
    }
    shared = {path: Response(text="x" * 100, headers=headers) for path, headers in fields.items()}

    def handler(request: SyncRequest) -> Response:
        if request.path == "/own":
            return shared["/own"]
        return Response(text="x" * 100, headers=fields[request.path])

    for path in fields:
        app.add_route("GET", path, handler)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:

        def get(path: str, origin: str = APP) -> SyncResponse:
            return c.get(srv.url() + path, headers={"Origin": origin, "Accept-Encoding": "gzip"})

        r = get("/plain")
        assert vary(r) == {"cookie", "accept-language", "accept-encoding", "origin"}
        assert r.headers["content-encoding"] == "gzip"
        assert r.headers["vary"].lower().count("origin") == 1
        r = get("/has-origin")
        assert vary(r) == {"cookie", "origin", "accept-encoding"} and r.headers["vary"].lower().count("origin") == 1
        assert "*" in vary(get("/star")) and "origin" not in vary(get("/star"))
        for origin in (EVIL, APP, EVIL):  # also with one response object sent to different origins
            r = get("/own", origin)
            assert r.headers.get_all(ACAO) == ([APP] if origin == APP else [])
            assert "access-control-allow-credentials" not in r.headers
            assert "access-control-expose-headers" not in r.headers
        assert shared["/own"].headers[ACAO] == "*"  # the application's object stays as it was


# ------------------------------------------------------------------ every response, errors included
def response_routes(app: Application, files: Path) -> None:
    @app.get("/boom")
    def boom(request: SyncRequest) -> Response:
        raise RuntimeError("handler failed")

    @app.get("/conflict")
    def conflict(request: SyncRequest) -> Response:
        raise HTTPConflict()

    @app.get("/stream")
    def stream(request: SyncRequest) -> StreamResponse:
        resp = SyncStreamResponse()
        resp.prepare(request)
        resp.write(b"chunk")
        resp.write_eof()
        return resp

    @app.get("/iter")
    def iterate(request: SyncRequest) -> StreamResponse:
        return StreamResponse(content=[b"a", b"b"])

    @app.get("/file/{name}")
    def file(request: SyncRequest) -> FileResponse:
        return FileResponse(files / request.match_info["name"])

    @app.post("/small", max_body_size=1)
    def small(request: SyncRequest) -> Response:
        return Response(body=request.read())

    app.add_static("/static", files)
    if app.config.execution.mode is ExecutionMode.THREADED:
        return

    @app.get("/async-boom")
    async def async_boom(request: AsyncRequest) -> Response:
        raise RuntimeError("handler failed")

    @app.get("/async-stream")
    async def async_stream(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        await resp.write(b"chunk")
        await resp.write_eof()
        return resp

    @app.get("/async-file/{name}")
    async def async_file(request: AsyncRequest) -> FileResponse:
        return FileResponse(files / request.match_info["name"])


@pytest.mark.parametrize("extras", ["plain", "middleware", "hooks"])
def test_every_response_gets_the_headers(serve, mode, extras, tmp_path, caplog):
    caplog.set_level(logging.CRITICAL, logger="wirehawk.web")
    (tmp_path / "small.txt").write_text("hi")
    (tmp_path / "big.bin").write_bytes(b"x" * (300 * 1024))
    app = make_app(mode, CORSConfig(allowed_origins=[APP]), strict_paths=True)
    response_routes(app, tmp_path)
    if extras == "middleware":
        app.middlewares.append(passthrough(mode))
    if extras == "hooks":  # a hook that replaces Vary does not lose the policy's
        app.on_response_prepare.append(lambda request, response: response.headers.update({"Vary": "Cookie"}))
    cases = {
        "/boom": 500,
        "/conflict": 409,
        "/stream": 200,
        "/iter": 200,
        "/file/small.txt": 200,
        "/file/big.bin": 200,
        "/file/missing": 404,
        "/static/small.txt": 200,
        "/static/missing": 404,
        "/small": 405,
        "/missing": 404,
        "/a%2Fb": 404,
    }
    if mode is ExecutionMode.AUTO:
        cases |= {"/async-boom": 500, "/async-stream": 200, "/async-file/small.txt": 200, "/async-file/big.bin": 200}
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:

        def check(r: SyncResponse, status: int) -> None:
            assert (r.status_code, r.headers.get_all(ACAO)) == (status, [APP]), r.url
            assert vary(r) == ({"cookie", "origin"} if extras == "hooks" else {"origin"}), r.url

        for path, status in cases.items():
            check(c.get(srv.url() + path, headers={"Origin": APP}), status)
            r = c.get(srv.url() + path, headers={"Origin": EVIL})
            assert r.status_code == status and ACAO not in r.headers and "origin" in vary(r)
        big = srv.url() + "/file/big.bin"
        check(c.get(big, headers={"Origin": APP, "Range": "bytes=0-9"}), 206)
        r = c.get(big, headers={"Origin": APP, "Range": "bytes=999999-"})
        check(r, 416)
        check(c.get(big, headers={"Origin": APP, "If-None-Match": "*"}), 304)
        check(c.post(srv.url() + "/small", content=b"too large", headers={"Origin": APP}), 413)


def test_the_policy_replaces_the_headers_of_a_proxied_response(serve, mode):
    upstream = Application()
    fields = {"Access-Control-Allow-Origin": "*", "Vary": "Accept"}

    @upstream.get("/")
    def up(request: SyncRequest) -> Response:
        return Response(text="up", headers=fields)

    app = make_app(mode, CORSConfig(allowed_origins=[APP]))

    @app.get("/")
    def proxy(request: SyncRequest) -> ProxyResponse:
        return ProxyResponse(client, up_srv.url())

    with (
        serve(upstream) as up_srv,
        SyncClient(config=CFG) as client,
        serve(app, mode=mode) as srv,
        SyncClient(config=CFG) as c,
    ):
        r = c.get(srv.url() + "/", headers={"Origin": APP})
        assert (r.text, r.headers.get_all(ACAO), vary(r)) == ("up", [APP], {"accept", "origin"})
        assert ACAO not in c.get(srv.url() + "/", headers={"Origin": EVIL}).headers


# ------------------------------------------------------------------ preflight
def test_preflight_answers_without_the_application(serve, mode):
    """Neither handler, OPTIONS handler nor middleware (which would miss the credentials) runs."""
    calls: list[str] = []

    def require_login(request: Request) -> None:
        calls.append("middleware")
        if "Authorization" not in request.headers:
            raise HTTPUnauthorized()

    app = make_app(mode, CORSConfig(allowed_origins=[APP], allowed_headers=["Authorization", "X-Id"], max_age=600))
    app.middlewares.append(passthrough(mode, require_login))
    add(app, "PUT", "/item/{id}", calls)
    add(app, "OPTIONS", "/item/{id}", calls)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        r = preflight(c, srv.url() + "/item/1", headers="authorization,x-id")
        assert (r.status_code, r.content, calls) == (204, b"", [])
        assert r.headers[ACAO] == APP
        assert r.headers["access-control-allow-methods"] == "PUT"
        assert r.headers["access-control-allow-headers"] == "authorization, x-id"
        assert r.headers["access-control-max-age"] == "600"
        assert vary(r) == {"origin", "access-control-request-method", "access-control-request-headers"}

        r = c.put(srv.url() + "/item/1", headers={"Origin": APP})
        assert r.status_code == 401 and r.headers[ACAO] == APP  # an error of a middleware is readable, too


def test_preflight_refusals(serve, mode):
    calls: list[str] = []
    app = make_app(mode, CORSConfig(allowed_origins=[APP], allowed_methods=["GET", "PUT"], allowed_headers=["X-Id"]))
    for method in ("GET", "PUT", "DELETE"):
        add(app, method, "/", calls)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        url = srv.url() + "/"
        for r in (
            preflight(c, url, origin=EVIL),
            preflight(c, url, "DELETE"),
            preflight(c, url, headers="x-id, x-other"),
            preflight(c, url, headers="x-id, bad name"),
        ):
            assert r.status_code == 403 and r.text.startswith("403: CORS preflight refused")
            assert "access-control-allow-methods" not in r.headers
            assert "access-control-allow-headers" not in r.headers
        assert ACAO not in preflight(c, url, origin=EVIL).headers
        r = preflight(c, url, "POST")
        assert (r.status_code, r.headers["allow"]) == (405, "DELETE, GET, PUT")
        assert preflight(c, url, "put").status_code == 405  # methods are case-sensitive, as in routing
        assert preflight(c, srv.url() + "/missing").status_code == 404
        # Every field line of the header counts.
        split = [("Origin", APP), ("Access-Control-Request-Method", "PUT")]
        names = [("Access-Control-Request-Headers", "x-id"), ("Access-Control-Request-Headers", "x-other")]
        assert c.request("OPTIONS", url, headers=split + names).status_code == 403
        assert c.request("OPTIONS", url, headers=split + names[:1]).status_code == 204
        for ok in ("X-ID", "", " , x-id ,"):
            assert preflight(c, url, headers=ok).status_code == 204
        assert preflight(c, url, "HEAD").headers["access-control-allow-methods"] == "HEAD"  # served by GET
        assert calls == []


def test_preflight_of_views_static_files_and_any_method_routes(serve, mode):
    class AsyncItem(AsyncView):
        async def get(self) -> Response:
            raise AssertionError("never called")

    class SyncItem(SyncView):
        def get(self) -> Response:
            raise AssertionError("never called")

    class Custom(SyncView):
        def dispatch(self) -> Response:
            return Response(text=self.request.method)

    app = make_app(mode, CORSConfig(allowed_origins=[APP]))
    app.add_view("/view", AsyncItem if mode is ExecutionMode.AUTO else SyncItem)
    app.add_view("/custom", Custom)
    add(app, "POST", "/view")
    add(app, "*", "/any")
    app.add_static("/static", ".")
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        for path, method, status in [
            ("/view", "GET", 204),
            ("/view", "HEAD", 204),
            ("/view", "POST", 204),
            ("/view", "DELETE", 405),
            ("/custom", "DELETE", 204),
            ("/any", "PATCH", 204),
            ("/static/x", "GET", 204),
            ("/static/x", "PUT", 405),
        ]:
            assert preflight(c, srv.url() + path, method).status_code == status, (path, method)
        assert preflight(c, srv.url() + "/view", "DELETE").headers["allow"] == "GET, POST"


def test_ordinary_options_requests_reach_the_application(serve, mode):
    calls: list[str] = []
    app = make_app(mode, CORSConfig(allowed_origins=[APP]))
    add(app, "OPTIONS", "/", calls)
    add(app, "PUT", "/", calls)
    add(app, "PUT", "/put", calls)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        ordinary: list[dict[str, str]] = [
            {},
            {"Origin": APP},
            {"Access-Control-Request-Method": "PUT"},
            {"Origin": APP, "Access-Control-Request-Method": ""},
            {"Origin": APP, "Access-Control-Request-Method": "PUT, GET"},
        ]
        for headers in ordinary:
            r = c.request("OPTIONS", srv.url() + "/", headers=headers)
            assert (r.status_code, r.text) == (200, "ok")
            assert r.headers.get(ACAO) == headers.get("Origin")
        assert calls == ["OPTIONS /"] * len(ordinary)
        assert c.request("OPTIONS", srv.url() + "/put").status_code == 405
        # The method header alone does not make another request a preflight.
        r = c.put(srv.url() + "/", headers={"Origin": APP, "Access-Control-Request-Method": "PUT"})
        assert r.text == "ok"


def test_preflight_passes_hooks_and_the_access_log(serve, mode, caplog):
    caplog.set_level(logging.INFO, logger="wirehawk.access")
    seen: list[Any] = []
    logged = threading.Event()

    def hook(request: Request, response: StreamResponse) -> None:
        route = request.match_info.route
        seen.append((request.method, route.method if route else None, request.match_info["id"]))
        response.headers["X-Hook"] = "1"

    def line(request: Request, response: StreamResponse | None, duration: float) -> None:
        seen.append(response.status if response else None)
        logged.set()

    app = make_app(mode, CORSConfig(allowed_origins=[APP]), access_log=AccessLogConfig(enabled=True, formatter=line))
    app.on_response_prepare.append(hook)
    add(app, "PUT", "/item/{id}")
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        r = preflight(c, srv.url() + "/item/7")
        assert r.status_code == 204 and r.headers["x-hook"] == "1" and r.headers[ACAO] == APP
        assert logged.wait(5)
    assert seen == [("OPTIONS", "PUT", "7"), 204]


def test_strict_paths_refuses_a_preflight_first(serve, mode):
    app = make_app(mode, CORSConfig(allowed_origins=[APP]), strict_paths=True)
    add(app, "PUT", "/{name}")
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        assert preflight(c, srv.url() + "/a%2Fb").status_code == 404


def test_over_http2(serve, mode, pki):
    app = make_app(mode, CORSConfig(allowed_origins=[APP]))
    add(app, "PUT", "/")
    cfg = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_2, tls=pki.client_tls())
    with serve(app, mode=mode, tls=pki.server_tls()) as srv, SyncClient(config=cfg) as c:
        r = preflight(c, srv.url() + "/")
        assert (r.status_code, r.http_version, r.headers[ACAO]) == (204, "HTTP/2", APP)
        assert c.put(srv.url() + "/", headers={"Origin": APP}).headers[ACAO] == APP


def test_cors_with_security_headers(serve, mode):
    app = make_app(mode, CORSConfig(allowed_origins=[APP]), security_headers=SecurityHeadersConfig())
    add(app, "GET", "/")
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        url = srv.url() + "/"
        for response in (preflight(c, url, "GET"), c.get(url, headers={"Origin": APP})):
            assert response.headers.get_all(ACAO) == [APP]
            assert response.headers.get_all("x-content-type-options") == ["nosniff"]


def test_unrouted_preflight_respects_body_limit(serve, mode):
    app = make_app(mode, CORSConfig(allowed_origins=[APP]), limits=ServerLimits(max_body_size=4))
    add(app, "GET", "/")
    headers = {"Origin": APP, "Access-Control-Request-Method": "PUT"}
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        for path, status in [("/", 405), ("/missing", 404)]:
            url = srv.url() + path
            r = c.request("OPTIONS", url, headers=headers, content=b"large")
            assert r.status_code == 413
            r = preflight(c, url)
            assert r.status_code == status
            assert {"access-control-request-method", "access-control-request-headers"} <= vary(r)
