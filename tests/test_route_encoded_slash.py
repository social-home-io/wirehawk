"""An encoded slash (``%2F``) is data in a path segment, not a separator (RFC 3986 2.2)."""

from __future__ import annotations

import json
import socket

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.testing import make_mocked_sync_request
from wirehawk.web import Application, AsyncMiddleware, AsyncRequest, ExecutionMode, Response, SyncRequest, json_response
from wirehawk.web.request import _decode_path
from wirehawk.web.routing import Route

CFG = ClientConfig(trust_env=False)


class PassAsync(AsyncMiddleware):
    async def __call__(self, request, handler):
        return await handler(request)


def make_app(mode: ExecutionMode, tree, *, middleware: bool = False) -> Application:
    app = Application(middlewares=[PassAsync()] if middleware else [])

    def answer(request: AsyncRequest | SyncRequest) -> Response:
        route = request.match_info.route
        return json_response([route.path if route else None, dict(request.match_info), request.path])

    async def answer_async(request: AsyncRequest) -> Response:
        return answer(request)

    handler = answer if mode is ExecutionMode.THREADED else answer_async
    for path in (
        "/admin/login",
        "/item/{id}",
        "/item/{id}/edit",
        "/num/{n:[0-9]+}",
        "/tree/{path:[a-z/]+}",
        "/opt/{x:(?:(?P<y>q)|.)+}",
        "/any/{tail:.*}",
        "/lit%2Feral",
    ):
        app.add_route("GET", path, handler)
    app.add_static("/static", tree)
    return app


@pytest.fixture
def tree(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "a.txt").write_text("A")
    return tmp_path


def get(srv, target: str) -> tuple[int, bytes]:
    """The target is sent as it is."""
    a = srv.server.addresses[0]
    with socket.create_connection((a.host, a.port), timeout=5) as s:
        s.sendall(f"GET {target} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode("latin-1"))
        data = b"".join(iter(lambda: s.recv(65536), b""))
    head, _, body = data.partition(b"\r\n\r\n")
    return int(head.split()[1]), body


@pytest.mark.parametrize(
    ("mode", "middleware"),
    [(ExecutionMode.AUTO, False), (ExecutionMode.AUTO, True), (ExecutionMode.THREADED, False)],
    ids=["auto", "auto-middleware", "threaded"],
)
def test_encoded_slash_is_data(serve, tree, mode, middleware):
    matches = {
        "/admin/login": ("/admin/login", {}),
        "/%61dmin/log%69n": ("/admin/login", {}),  # other characters are decoded before matching
        "/item/a%2Fb": ("/item/{id}", {"id": "a/b"}),
        "/item/%2f": ("/item/{id}", {"id": "/"}),
        "/item/a%2fb%2F/edit": ("/item/{id}/edit", {"id": "a/b/"}),
        "/item/a%252Fb": ("/item/{id}", {"id": "a%2Fb"}),  # decoded once
        "/item/%C3%A4%2F%C3%A4": ("/item/{id}", {"id": "ä/ä"}),
        "/item/%2..%2": ("/item/{id}", {"id": "%2..%2"}),
        "/item/%ED%B0%AF": ("/item/{id}", {"id": "\ufffd" * 3}),  # not the router's marker
        "/tree/a/b": ("/tree/{path:[a-z/]+}", {"path": "a/b"}),
        "/opt/a%2Fb": ("/opt/{x:(?:(?P<y>q)|.)+}", {"x": "a/b", "y": None}),
        "/any/a/b%2Fc": ("/any/{tail:.*}", {"tail": "a/b/c"}),
        "/lit%252Feral": ("/lit%2Feral", {}),
    }
    missing = [
        "/admin%2Flogin",
        "/admin%2flogin",
        "/%2Fadmin/login",
        "/admin/login%2F",
        "/item%2Fa",
        "/num/1%2F2",
        "/tree/a%2Fb",
        "/lit%2Feral",
        "/static%2Fsub/a.txt",
        "/static/sub%2Fa.txt",
        "/static/sub%2f..%2fsub/a.txt",
        "/static/%2Fetc/passwd",
    ]
    with serve(make_app(mode, tree, middleware=middleware), mode=mode) as srv:
        for target, (route, params) in matches.items():
            status, body = get(srv, target)
            assert status == 200, target
            assert json.loads(body)[:2] == [route, params], target
        for target in missing:
            assert get(srv, target)[0] == 404, target
        assert get(srv, "/static/sub/a.txt") == (200, b"A")
        assert get(srv, "/static/sub%5Ca.txt")[0] == 403
        assert json.loads(get(srv, "/item/a%2Fb")[1])[2] == "/item/a/b"  # request.path is decoded as a whole


def test_url_for_round_trip_over_http2(serve, tree):
    app = make_app(ExecutionMode.AUTO, tree)

    @app.get("/file/{file}/info", name="file")
    async def info(request: AsyncRequest) -> Response:
        return Response(text=request.match_info["file"])

    name = "a/b ä%2F?#"
    cfg = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_2)
    with serve(app) as srv, SyncClient(config=cfg) as c:
        r = c.get(srv.url() + app.url_for("file", file=name))
        assert (r.status_code, r.text, r.http_version) == (200, name, "HTTP/2")


def test_raw_utf8_bytes_from_http2_and_http3():
    """These peers can send unencoded UTF-8, which the engine passes on as Latin-1."""
    request = make_mocked_sync_request("GET", "/")
    route = Route("GET", "/item/{id}", lambda request: Response())
    for raw, name in (("ä%2Fb%2fä", "ä/b/ä"), ("ä%252F", "ä%2F"), ("ä", "ä")):
        request._raw_path = "/item/" + raw.encode().decode("latin-1")
        request._path = _decode_path(request._raw_path)
        assert request.path == "/item/" + name
        assert route.match(request._routing_path()) == {"id": name}
