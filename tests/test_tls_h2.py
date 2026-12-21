"""TLS, mutual TLS and HTTP/2 negotiation."""

from __future__ import annotations

import os
from dataclasses import replace

import pytest
from wirehawk import ConnectError, TLSError
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient
from wirehawk.tls import ClientAuth
from wirehawk.web import Application, AsyncRequest, Response, json_response


def make_app() -> Application:
    app = Application()

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        tls = request.tls
        return json_response(
            {
                "version": request.http_version,
                "scheme": request.scheme,
                "tls": tls.version if tls else None,
                "client_cert": bool(tls and tls.peer_certificate),
            }
        )

    @app.post("/echo")
    async def echo(request: AsyncRequest) -> Response:
        return Response(body=await request.read())

    @app.get("/sync")
    def sync(request) -> Response:
        return Response(text=f"sync over {request.http_version}")

    return app


async def test_https_h2_by_default(serve, pki):
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls())
    with serve(make_app(), tls=pki.server_tls()) as srv:
        async with AsyncClient(config=cfg) as c:
            r = await c.get(srv.url(host="localhost") + "/")
            assert r.http_version == "HTTP/2"
            assert r.json() == {"version": "HTTP/2", "scheme": "https", "tls": "TLSv1.3", "client_cert": False}
            assert r.tls is not None and r.tls.alpn == "h2"
            payload = os.urandom(4 * 1024 * 1024)
            r = await c.post(srv.url(host="localhost") + "/echo", content=payload)
            assert r.content == payload
            assert (await c.get(srv.url(host="localhost") + "/sync")).text == "sync over HTTP/2"


async def test_https_forced_http1(serve, pki):
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http_version=HTTPVersion.HTTP_1_1)
    with serve(make_app(), tls=pki.server_tls()) as srv:
        async with AsyncClient(config=cfg) as c:
            r = await c.get(srv.url(host="localhost") + "/")
            assert r.http_version == "HTTP/1.1" and r.json()["version"] == "HTTP/1.1"


def test_untrusted_certificate_rejected(serve, pki):
    with serve(make_app(), tls=pki.server_tls()) as srv, SyncClient(config=ClientConfig(trust_env=False)) as c:
        with pytest.raises((TLSError, ConnectError)):
            c.get(srv.url(host="localhost") + "/")


def test_hostname_mismatch_rejected(serve, pki):
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls())
    with serve(make_app(), tls=pki.server_tls()) as srv, SyncClient(config=cfg) as c:
        # The certificate covers localhost/127.0.0.1: the IP SAN matches.
        assert c.get(srv.url(host="localhost").replace("localhost", "127.0.0.1") + "/").status_code == 200
    # A certificate from the trusted CA, but issued for another name only.
    with serve(make_app(), tls=pki.server_tls(other_host=True)) as srv, SyncClient(config=cfg) as c:
        with pytest.raises(TLSError, match="mismatch"):
            c.get(srv.url(host="localhost").replace("localhost", "127.0.0.1") + "/")


def test_verify_false(serve, pki):
    cfg = ClientConfig(trust_env=False)
    with serve(make_app(), tls=pki.server_tls()) as srv, SyncClient(config=cfg, verify=False) as c:
        assert c.get(srv.url() + "/").status_code == 200


@pytest.mark.parametrize("version", [HTTPVersion.HTTP_1_1, HTTPVersion.AUTO])
def test_mutual_tls(serve, pki, version):
    server_tls = pki.server_tls(client_auth=ClientAuth.REQUIRED)
    with serve(make_app(), tls=server_tls) as srv:
        base = srv.url(host="localhost")
        no_cert = ClientConfig(trust_env=False, tls=pki.client_tls(), http_version=version)
        with SyncClient(config=no_cert) as c, pytest.raises((TLSError, ConnectError, Exception)):
            c.get(base + "/")
        with_cert = replace(no_cert, tls=pki.client_tls(with_cert=True))
        with SyncClient(config=with_cert) as c:
            r = c.get(base + "/")
            assert r.json()["client_cert"] is True


def test_requests_style_cert_argument(serve, pki):
    with serve(make_app(), tls=pki.server_tls(client_auth=ClientAuth.REQUIRED)) as srv:
        with SyncClient(
            config=ClientConfig(trust_env=False), verify=str(pki.ca), cert=(str(pki.client_cert), str(pki.client_key))
        ) as c:
            assert c.get(srv.url(host="localhost") + "/").json()["client_cert"] is True


async def test_h2c_prior_knowledge(serve):
    cfg = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_2)
    with serve(make_app()) as srv:
        async with AsyncClient(config=cfg) as c:
            r = await c.get(srv.url() + "/")
            assert r.http_version == "HTTP/2" and r.json()["version"] == "HTTP/2"
