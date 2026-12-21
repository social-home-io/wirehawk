"""SyncClient behaviour: auth, redirects, cookies, timeouts, errors, module-level API."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import re
import socket
import time
from dataclasses import replace

import pytest
import wirehawk
from wirehawk import ConnectError, ReadTimeout
from wirehawk.client import (
    AsyncClient,
    BasicAuth,
    BearerAuth,
    ClientConfig,
    DigestAuth,
    HTTPStatusError,
    Limits,
    SyncClient,
    TooManyRedirects,
)
from wirehawk.web import Application, AsyncRequest, HTTPFound, Response, json_response

REALM, NONCE, USER, PASSWORD = "test", "abc123nonce", "alice", "s3cret"


def _h(s: str) -> str:
    return hashlib.md5(s.encode()).hexdigest()


def make_app(other_origin: list[str]) -> Application:
    app = Application()

    @app.get("/headers")
    async def headers(request: AsyncRequest) -> Response:
        return json_response({k.lower(): v for k, v in request.headers.items()})

    @app.get("/basic")
    async def basic(request: AsyncRequest) -> Response:
        expected = "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
        if request.headers.get("authorization") != expected:
            return Response(status=401, headers={"WWW-Authenticate": 'Basic realm="x"'})
        return Response(text="ok")

    @app.get("/digest")
    async def digest(request: AsyncRequest) -> Response:
        auth = request.headers.get("authorization", "")
        challenge = f'Digest realm="{REALM}", nonce="{NONCE}", qop="auth", algorithm=MD5'
        if not auth.startswith("Digest "):
            return Response(status=401, headers={"WWW-Authenticate": challenge})
        p = dict(re.findall(r'(\w+)="?([^",]*)"?', auth[7:]))
        ha1 = _h(f"{USER}:{REALM}:{PASSWORD}")
        ha2 = _h(f"GET:{p['uri']}")
        expected = _h(f"{ha1}:{NONCE}:{p['nc']}:{p['cnonce']}:auth:{ha2}")
        if p.get("response") != expected or p.get("username") != USER:
            return Response(status=401, headers={"WWW-Authenticate": challenge})
        return Response(text="digest ok")

    @app.get("/to-other")
    async def to_other(request: AsyncRequest) -> Response:
        raise HTTPFound(other_origin[0] + "/headers")

    @app.get("/loop")
    async def loop(request: AsyncRequest) -> Response:
        raise HTTPFound("/loop")

    @app.get("/slow")
    async def slow(request: AsyncRequest) -> Response:
        await asyncio.sleep(2)
        return Response(text="late")

    @app.get("/status/{code}")
    async def status(request: AsyncRequest) -> Response:
        return Response(status=int(request.match_info["code"]))

    @app.get("/set")
    async def set_cookie(request: AsyncRequest) -> Response:
        r = Response(text="set")
        r.set_cookie("a", "1")
        r.set_cookie("scoped", "2", path="/headers")
        return r

    return app


@pytest.fixture
def cfg() -> ClientConfig:
    return ClientConfig(trust_env=False)


def test_basic_bearer_digest(serve, cfg):
    with serve(make_app([""])) as srv, SyncClient(config=cfg, base_url=srv.url()) as c:
        assert c.get("/basic").status_code == 401
        assert c.get("/basic", auth=(USER, PASSWORD)).text == "ok"
        assert c.get("/basic", auth=BasicAuth(USER, PASSWORD)).text == "ok"
        r = c.get("/headers", auth=BearerAuth("tok"))
        assert r.json()["authorization"] == "Bearer tok"
        r = c.get("/digest", auth=DigestAuth(USER, PASSWORD))
        assert (r.status_code, r.text) == (200, "digest ok")
        assert c.get("/digest", auth=DigestAuth(USER, "wrong")).status_code == 401


def test_cross_origin_redirect_strips_credentials(serve, cfg):
    other: list[str] = []
    with serve(make_app(other)) as a, serve(make_app(other)) as b:
        other.append(b.url(host="localhost"))  # different origin (host differs)
        with SyncClient(config=cfg, base_url=a.url()) as c:
            sent = {"Authorization": "Bearer secret", "Cookie": "x=1", "Host": "a.internal"}
            r = c.get("/to-other", headers=sent)
            seen = r.json()
            assert r.status_code == 200 and len(r.history) == 1
            assert "authorization" not in seen and "cookie" not in seen
            # An explicit Host names the original origin: the target gets its own.
            assert seen["host"] == other[0].removeprefix("http://")


@pytest.mark.parametrize("prefix", ["\\\\", "/\\", "//", "\\/"])
@pytest.mark.parametrize("auth", [None, BasicAuth(USER, PASSWORD)])
def test_scheme_relative_redirect_spellings_strip_credentials(serve, cfg, prefix, auth):
    """Location "\\\\h/x", "/\\h/x" and "//h/x" all name another origin (as in a browser): nothing secret follows."""
    location: list[str] = []
    app = make_app([""])

    @app.get("/to-scheme-relative")
    async def to_scheme_relative(request: AsyncRequest) -> Response:
        raise HTTPFound(location[0])

    with serve(app) as a, serve(make_app([""])) as b:
        location.append(prefix + b.url(host="localhost").removeprefix("http://") + "/headers")
        with SyncClient(config=cfg, base_url=a.url()) as c:
            c.get("/set")  # jar cookies for the first origin
            sent = {"Cookie": "x=1"} if auth else {"Authorization": "Bearer secret", "Cookie": "x=1"}
            r = c.get("/to-scheme-relative", headers=sent, auth=auth)
            assert r.status_code == 200 and len(r.history) == 1
            assert str(r.url) == b.url(host="localhost") + "/headers"
            seen = r.json()
            assert "authorization" not in seen and "cookie" not in seen, seen


def test_redirect_limit(serve, cfg):
    with serve(make_app([""])) as srv, SyncClient(config=cfg, base_url=srv.url(), max_redirects=3) as c:
        with pytest.raises(TooManyRedirects):
            c.get("/loop")


def test_cookie_jar(serve, cfg):
    with serve(make_app([""])) as srv, SyncClient(config=cfg, base_url=srv.url()) as c:
        c.get("/set")
        sent = c.get("/headers").json()["cookie"]
        assert "a=1" in sent and "scoped=2" in sent
        sent = c.get("/status/200").request.headers.get("cookie", "")
        assert "scoped" not in sent


def test_raise_for_status(serve, cfg):
    with serve(make_app([""])) as srv, SyncClient(config=cfg, base_url=srv.url()) as c:
        assert c.get("/status/204").raise_for_status().status_code == 204
        with pytest.raises(HTTPStatusError) as info:
            c.get("/status/503").raise_for_status()
        assert info.value.response.status_code == 503


async def test_read_timeout(serve, cfg):
    with serve(make_app([""])) as srv:
        async with AsyncClient(config=cfg, base_url=srv.url(), timeout=0.3) as c:
            with pytest.raises(ReadTimeout):
                await c.get("/slow")
            # The client remains usable afterwards.
            assert (await c.get("/status/200")).status_code == 200


def test_connect_error(cfg):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    with SyncClient(config=cfg) as c, pytest.raises(ConnectError):
        c.get(f"http://127.0.0.1:{port}/")


def test_module_level_api(serve):
    with serve(make_app([""])) as srv:
        r = wirehawk.get(srv.url() + "/status/200")
        assert r.status_code == 200
        assert wirehawk.post(srv.url() + "/status/200").status_code == 405


async def test_async_cancellation(serve, cfg):
    # One connection only: the next request must not queue behind the
    # cancelled one (which would wait for /slow to finish).
    one = replace(cfg, limits=Limits(max_connections=1))
    with serve(make_app([""])) as srv:
        async with AsyncClient(config=one, base_url=srv.url()) as c:
            task = asyncio.create_task(c.get("/slow"))
            await asyncio.sleep(0.1)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            start = time.perf_counter()
            assert (await c.get("/status/200")).status_code == 200
            assert time.perf_counter() - start < 1.0
