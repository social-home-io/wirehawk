"""HEAD advertises the GET body length on every protocol (RFC 9110 9.3.2)."""

from __future__ import annotations

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import Application, AsyncRequest, Response


def make_app() -> Application:
    app = Application()

    @app.get("/doc")  # HEAD falls back to the GET route
    async def doc(request: AsyncRequest) -> Response:
        if request.method == "HEAD":
            return Response(status=200, headers={"Content-Length": "1234", "Alt-Svc": "clear"})
        return Response(body=b"x" * 1234)

    @app.get("/reason")
    async def reason(request: AsyncRequest) -> Response:
        return Response(text="ok", status=203, reason="Fine")

    return app


@pytest.mark.parametrize("version", [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2, HTTPVersion.HTTP_3])
def test_head_keeps_handler_content_length(serve, pki, version):
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=True, http_version=version)
    with serve(make_app(), tls=pki.server_tls(), http3=True) as srv, SyncClient(config=cfg) as c:
        url = srv.url(host="localhost") + "/doc"
        get = c.get(url)
        head = c.head(url)
        assert get.headers["content-length"] == "1234"
        assert head.headers["content-length"] == "1234"
        assert head.content == b""
        # A handler-supplied Alt-Svc is not duplicated by the server's own.
        assert head.headers.get_all("alt-svc") == ["clear"]


@pytest.mark.parametrize("version", [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2, HTTPVersion.HTTP_3])
def test_overlong_path_is_414_on_every_protocol(serve, pki, version):
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=True, http_version=version)
    with serve(make_app(), tls=pki.server_tls(), http3=True) as srv, SyncClient(config=cfg) as c:
        r = c.get(srv.url(host="localhost") + "/doc?q=" + "a" * 9000)
        assert r.status_code == 414


@pytest.mark.parametrize("version", [HTTPVersion.HTTP_2, HTTPVersion.HTTP_3])
def test_custom_reason_is_dropped_without_error_on_h2_h3(serve, pki, version):
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=True, http_version=version)
    with serve(make_app(), tls=pki.server_tls(), http3=True) as srv, SyncClient(config=cfg) as c:
        r = c.get(srv.url(host="localhost") + "/reason")
        assert (r.status_code, r.text) == (203, "ok")
        assert ":reason" not in r.headers
