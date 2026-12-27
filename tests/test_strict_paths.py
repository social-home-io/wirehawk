"""``ServerConfig.strict_paths``: ambiguous paths get a 404 before the application sees them."""

from __future__ import annotations

import logging
from dataclasses import replace

import pytest
from wirehawk import URL
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import (
    AccessLogConfig,
    Application,
    AsyncRequest,
    ExecutionMode,
    Response,
    StreamResponse,
    SyncRequest,
)

MODES = pytest.mark.parametrize("mode", ExecutionMode)
CFG = ClientConfig(trust_env=False)

REFUSED = [
    "/a%2Fb",
    "/a%2fb",
    "/a%5Cb",
    "/a%5cb",
    "/a\\b",
    "/a//b",
    "//a/b",
    "/a//",
    "/..",
    "/../x",
    "/a/../b",
    "/a/..",
    "/a/./b",
    "/.",
    "/a/.",
    "/%2e%2e/x",
    "/%2E./x",
    "/.%2e/x",
    "/a/%2e",
]
ACCEPTED = [
    "/",
    "/a/b",
    "/a/b/",
    "/...",
    "/..a",
    "/a..",
    "/a../b",
    "/.well-known/x",
    "/%2ehidden",
    "/a%20b",
    "/a%252Fb",  # decodes to the text "%2F", once
    "/%2",
    "/%C3%A9",
    "/a?next=//x%2Fy/../z\\",  # the query is not checked
]


def make_app(mode: ExecutionMode, seen: list[str]) -> Application:
    """Answers every path; ``seen`` lists what got past the check."""
    app = Application()
    if mode is ExecutionMode.AUTO:

        async def mw(request: AsyncRequest, handler) -> StreamResponse:
            seen.append("middleware")
            return await handler(request)

        @app.route("*", "/{path:.*}")
        async def index(request: AsyncRequest) -> Response:
            seen.append("handler")
            return Response(text="ok")
    else:

        def mw(request: SyncRequest, handler) -> StreamResponse:
            seen.append("middleware")
            return handler(request)

        @app.route("*", "/{path:.*}")
        def sync_index(request: SyncRequest) -> Response:
            seen.append("handler")
            return Response(text="ok")

    app.middlewares.append(mw)
    return app


def target(srv, path: str, host: str | None = None) -> URL:
    """``path`` as it is: the client would resolve dot segments."""
    path, _, query = path.partition("?")
    return replace(URL.parse(srv.url(host=host) + "/"), path=path, query=query)


@MODES
def test_ambiguous_paths_are_refused_before_the_application(serve, mode: ExecutionMode) -> None:
    seen: list[str] = []
    with serve(make_app(mode, seen), mode=mode, strict_paths=True) as srv, SyncClient(config=CFG) as client:
        for path in REFUSED:
            r = client.get(target(srv, path))
            assert (path, r.status_code) == (path, 404)
        assert not seen
        for path in ACCEPTED:
            r = client.get(target(srv, path))
            assert (path, r.status_code, r.text) == (path, 200, "ok")
        assert len(seen) == 2 * len(ACCEPTED)


@MODES
async def test_off_by_default(serve, mode: ExecutionMode) -> None:
    seen: list[str] = []
    with serve(make_app(mode, seen), mode=mode) as srv:
        async with AsyncClient(config=CFG) as client:
            for path in REFUSED:
                assert (path, (await client.get(target(srv, path))).status_code) == (path, 200)
    assert len(seen) == 2 * len(REFUSED)


@MODES
@pytest.mark.parametrize("hook", [False, True])
@pytest.mark.parametrize("middleware", [False, True])
def test_refusal_is_an_ordinary_404(
    serve, caplog: pytest.LogCaptureFixture, mode: ExecutionMode, hook: bool, middleware: bool
) -> None:
    """The hooks and the access log see it, with and without middlewares; other methods get it too."""
    app = make_app(mode, [])
    if not middleware:
        app.middlewares.clear()
    if hook:
        app.on_response_prepare.append(lambda request, response: response.headers.update({"X-Hook": "1"}))
    log = AccessLogConfig(enabled=True)
    with (
        caplog.at_level(logging.INFO, "wirehawk.access"),
        serve(app, mode=mode, strict_paths=True, access_log=log) as srv,
        SyncClient(config=CFG) as client,
    ):
        r = client.post(target(srv, "/a/%2e%2e/b"), content=b"x" * 10)
        assert (r.status_code, r.headers.get("x-hook")) == (404, "1" if hook else None)
        assert client.get(srv.url() + "/a").text == "ok"  # the connection stays usable
    lines = [rec.getMessage() for rec in caplog.records if rec.name == "wirehawk.access"]
    (refused,) = [line for line in lines if '"POST ' in line]  # two worker threads log in either order
    assert '"POST /a/%2e%2e/b HTTP/1.1" 404 ' in refused


@pytest.mark.parametrize("version", [HTTPVersion.HTTP_2, HTTPVersion.HTTP_3])
def test_other_http_versions(serve, pki, version: HTTPVersion) -> None:
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http_version=version, http3=True)
    seen: list[str] = []
    app = make_app(ExecutionMode.AUTO, seen)
    with (
        serve(app, tls=pki.server_tls(), http3=True, strict_paths=True) as srv,
        SyncClient(config=cfg) as client,
    ):
        for path in ("/a%2Fb", "/a/../b", "/a//b"):
            assert (path, client.get(target(srv, path, "localhost")).status_code) == (path, 404)
        assert not seen
        assert client.get(target(srv, "/a/b", "localhost")).status_code == 200


@pytest.mark.parametrize("strict", [False, True])
def test_static_files_behind_a_check_by_path(serve, tmp_path, strict: bool) -> None:
    """Static file routes skip empty segments, a middleware that compares prefixes doesn't."""
    (tmp_path / "private").mkdir()
    (tmp_path / "private" / "key").write_text("secret")
    app = Application()
    app.add_static("/static", tmp_path)

    async def guard(request: AsyncRequest, handler) -> StreamResponse:
        return Response(status=403) if request.path.startswith("/static/private/") else await handler(request)

    app.middlewares.append(guard)
    with serve(app, strict_paths=strict) as srv, SyncClient(config=CFG) as client:
        assert client.get(target(srv, "/static/private/key")).status_code == 403
        assert client.get(target(srv, "/static//private/key")).status_code == (404 if strict else 200)


@MODES
def test_websocket_upgrade_is_refused(serve, mode: ExecutionMode) -> None:
    seen: list[str] = []
    upgrade = {
        "Connection": "Upgrade",
        "Upgrade": "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
    }
    with serve(make_app(mode, seen), mode=mode, strict_paths=True) as srv, SyncClient(config=CFG) as client:
        assert client.get(target(srv, "/a/../b"), headers=upgrade).status_code == 404
    assert not seen
