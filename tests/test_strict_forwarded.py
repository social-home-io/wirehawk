"""``ServerConfig.strict_forwarded``: unexpected and malformed forwarding headers get a 400 before the application."""

from __future__ import annotations

import logging
import socket

import pytest
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient
from wirehawk.http import Headers
from wirehawk.web import (
    AccessLogConfig,
    Application,
    AsyncRequest,
    CORSConfig,
    ExecutionMode,
    Response,
    ServerConfig,
    StreamResponse,
    SyncRequest,
)

MODES = pytest.mark.parametrize("mode", ExecutionMode)
CFG = ClientConfig(trust_env=False)
TRUSTED = {"trusted_proxies": ["127.0.0.0/8", "10.0.0.0/8"], "strict_forwarded": True}
XFF, PROTO, HOST = "X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host"

UNEXPECTED = "400: forwarding header from a peer that is no trusted proxy"
CHAIN = "400: malformed X-Forwarded-For"
FEWER = "400: the request passed fewer proxies than expected"
BAD_PROTO = "400: invalid X-Forwarded-Proto"
BAD_HOST = "400: invalid X-Forwarded-Host"


def make_app(mode: ExecutionMode, seen: list[str], **kwargs) -> Application:
    """Answers with the client's address; ``seen`` lists what got past the check."""
    app = Application(**kwargs)
    if mode is ExecutionMode.AUTO:

        async def mw(request: AsyncRequest, handler) -> StreamResponse:
            seen.append("middleware")
            return await handler(request)

        @app.route("*", "/{path:.*}")
        async def index(request: AsyncRequest) -> Response:
            seen.append("handler")
            return Response(text=str(request.client_ip))
    else:

        def mw(request: SyncRequest, handler) -> StreamResponse:
            seen.append("middleware")
            return handler(request)

        @app.route("*", "/{path:.*}")
        def sync_index(request: SyncRequest) -> Response:
            seen.append("handler")
            return Response(text=str(request.client_ip))

    app.middlewares.append(mw)
    return app


def warnings(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.name == "wirehawk.web"]


def check(serve, mode: ExecutionMode, options: dict, cases) -> None:
    """Each case: header fields, and the client's address or the text of the 400."""
    seen: list[str] = []
    with serve(make_app(mode, seen), mode=mode, **options) as srv, SyncClient(config=CFG) as client:
        for fields, want in cases:
            seen.clear()
            r = client.get(srv.url(), headers=Headers(fields))  # pairs would lose repeated fields
            refused = want.startswith("400: ")
            assert (fields, r.status_code, r.text) == (fields, 400 if refused else 200, want)
            assert seen == ([] if refused else ["middleware", "handler"])


# ---------------------------------------------------------------- configuration


def test_config() -> None:
    assert ServerConfig().strict_forwarded is False
    assert ServerConfig(strict_forwarded=True).trusted_proxies == ()  # a server that clients reach directly
    for wrong in (1, "yes", None):
        with pytest.raises(TypeError, match="strict_forwarded must be a bool"):
            ServerConfig(strict_forwarded=wrong)  # type: ignore[arg-type]


@MODES
@pytest.mark.parametrize("trusted", [(), ("127.0.0.0/8",)])
async def test_off_by_default(serve, caplog: pytest.LogCaptureFixture, mode: ExecutionMode, trusted) -> None:
    fields = [(XFF, "unknown, junk"), (PROTO, "a,b"), (PROTO, "c"), (HOST, "%65vil"), ("Forwarded", "for=x")]
    with serve(make_app(mode, []), mode=mode, trusted_proxies=trusted, proxy_hops=3) as srv:
        async with AsyncClient(config=CFG) as client:
            r = await client.get(srv.url(), headers=Headers(fields))
            assert (r.status_code, r.text) == (200, "127.0.0.1")
    assert not warnings(caplog)


# ---------------------------------------------------------------- untrusted peers


@MODES
@pytest.mark.parametrize("trusted", [(), ("10.0.0.0/8",)])
def test_forwarding_headers_of_an_untrusted_peer(serve, mode: ExecutionMode, trusted) -> None:
    options = {"trusted_proxies": trusted, "strict_forwarded": True}
    names = (XFF, PROTO, HOST, "x-forwarded-for", "X-Forwarded-Port", "X-FORWARDED-anything", "Forwarded", "X-Real-IP")
    check(
        serve,
        mode,
        options,
        [
            ([], "127.0.0.1"),
            ([("Via", "1.1 x"), ("X-Forward", "a"), ("X-Forwarded", "b")], "127.0.0.1"),
            *(([(name, "203.0.113.7")], UNEXPECTED) for name in names),
            ([(XFF, "")], UNEXPECTED),  # present, whatever it says
            ([(XFF, "1.1.1.1"), (XFF, "2.2.2.2")], UNEXPECTED),
        ],
    )


@MODES
def test_an_untrusted_peer_without_headers_is_served_despite_proxy_hops(serve, mode: ExecutionMode) -> None:
    options = {"trusted_proxies": ["10.0.0.0/8"], "proxy_hops": 2, "strict_forwarded": True}
    check(serve, mode, options, [([], "127.0.0.1"), ([(XFF, "1.1.1.1, 10.0.0.2")], UNEXPECTED)])


# ---------------------------------------------------------------- trusted proxies


@MODES
def test_chain_of_a_trusted_proxy(serve, mode: ExecutionMode) -> None:
    check(
        serve,
        mode,
        TRUSTED,
        [
            ([], "127.0.0.1"),  # missing: the proxy's own request, such as a health check
            ([(XFF, "203.0.113.7")], "203.0.113.7"),
            ([(XFF, "203.0.113.7:4711, [2001:db8::1]:4711 ,\t10.0.0.2")], "2001:db8::1"),
            ([(XFF, "1.1.1.1"), (XFF, "203.0.113.7")], "203.0.113.7"),  # several lines are one list
            ([(XFF, "")], CHAIN),
            ([(XFF, "unknown")], CHAIN),
            ([(XFF, "203.0.113.7,")], CHAIN),
            ([(XFF, "1.1.1.1,, 203.0.113.7")], CHAIN),
            ([(XFF, "203.0.113.7:port")], CHAIN),
            ([(XFF, "203.0.113.7"), (XFF, "")], CHAIN),
            ([(XFF, "app.example, 10.0.0.2")], CHAIN),
            ([(XFF, "junk, 203.0.113.7")], CHAIN),  # also left of the client: the whole chain is checked
            # Not evaluated, so not checked either.
            ([("Forwarded", "junk"), ("X-Real-IP", "junk"), ("X-Forwarded-Port", "junk")], "127.0.0.1"),
            ([(PROTO, "https, http"), (HOST, "a"), (HOST, "b")], "127.0.0.1"),
        ],
    )


@MODES
def test_proxy_hops(serve, mode: ExecutionMode) -> None:
    check(
        serve,
        mode,
        {**TRUSTED, "proxy_hops": 2},
        [
            ([], FEWER),
            ([(XFF, "203.0.113.7")], FEWER),
            ([(XFF, "10.0.0.2")], FEWER),
            ([(XFF, "1.2.3.4, 203.0.113.7")], FEWER),  # 203.0.113.7 is no proxy: it went around the edge
            ([(XFF, "203.0.113.7, 10.0.0.2")], "203.0.113.7"),
            ([(XFF, "203.0.113.7"), (XFF, "10.0.0.2")], "203.0.113.7"),
            ([(XFF, "1.2.3.4, 10.0.0.9, 10.0.0.2")], "10.0.0.9"),  # the edge appends to what clients send
            ([(XFF, "junk, 10.0.0.9, 10.0.0.2")], CHAIN),
        ],
    )


@MODES
def test_forwarded_origin(serve, mode: ExecutionMode) -> None:
    """Checked for every request, also if the handler doesn't read the public origin."""
    chain = (XFF, "203.0.113.7")
    check(
        serve,
        mode,
        {**TRUSTED, "forwarded_origin": True},
        [
            ([chain], "203.0.113.7"),
            ([chain, (PROTO, "https")], "203.0.113.7"),
            ([chain, (HOST, "app.example:8443")], "203.0.113.7"),
            ([chain, (PROTO, "https"), (PROTO, "https")], BAD_PROTO),
            ([chain, (PROTO, "https, https")], BAD_PROTO),
            ([chain, (PROTO, "")], BAD_PROTO),
            ([chain, (HOST, "a.example"), (HOST, "a.example")], BAD_HOST),
            ([chain, (HOST, "%65vil.example")], BAD_HOST),
            ([(PROTO, "https"), (HOST, "app.example")], "127.0.0.1"),
        ],
    )


# ---------------------------------------------------------------- the answer


@MODES
@pytest.mark.parametrize("hook", [False, True])
@pytest.mark.parametrize("middleware", [False, True])
def test_refusal_is_an_ordinary_400(
    serve, caplog: pytest.LogCaptureFixture, mode: ExecutionMode, hook: bool, middleware: bool
) -> None:
    """The hooks and the access log see it, and the connection stays usable."""
    app = make_app(mode, [])
    if not middleware:
        app.middlewares.clear()
    if hook:
        app.on_response_prepare.append(lambda request, response: response.headers.update({"X-Hook": "1"}))
    log = AccessLogConfig(enabled=True)
    with (
        caplog.at_level(logging.INFO, "wirehawk.access"),
        serve(app, mode=mode, access_log=log, **TRUSTED) as srv,
        SyncClient(config=CFG) as client,
    ):
        r = client.post(srv.url() + "/a", content=b"x" * 10, headers={XFF: "junk, 10.0.0.2"})
        assert (r.status_code, r.headers.get("x-hook")) == (400, "1" if hook else None)
        assert client.get(srv.url() + "/a").text == "127.0.0.1"
    lines = [rec.getMessage() for rec in caplog.records if rec.name == "wirehawk.access"]
    (refused,) = [line for line in lines if '"POST ' in line]  # two worker threads log in either order
    assert refused.startswith('10.0.0.2 "POST /a HTTP/1.1" 400 ')


@MODES
def test_comes_before_other_checks(serve, mode: ExecutionMode) -> None:
    app = make_app(mode, [], cors=CORSConfig(allowed_origins=["https://app.example"]))
    preflight = {"Origin": "https://app.example", "Access-Control-Request-Method": "GET"}
    upgrade = {
        "Connection": "Upgrade",
        "Upgrade": "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
    }
    with serve(app, mode=mode, strict_forwarded=True, strict_paths=True) as srv, SyncClient(config=CFG) as client:
        assert client.options(srv.url(), headers=preflight).status_code == 204
        for method, path, headers in (("OPTIONS", "/", preflight), ("GET", "/", upgrade), ("GET", "/a%2Fb", {})):
            r = client.request(method, srv.url() + path, headers={**headers, XFF: "1.1.1.1"})
            assert (r.status_code, r.text) == (400, UNEXPECTED)
        assert client.get(srv.url() + "/a%2Fb").status_code == 404


@pytest.mark.parametrize("version", [HTTPVersion.HTTP_2, HTTPVersion.HTTP_3])
def test_other_http_versions(serve, pki, version: HTTPVersion) -> None:
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http_version=version, http3=True)
    seen: list[str] = []
    app = make_app(ExecutionMode.AUTO, seen)
    with serve(app, tls=pki.server_tls(), http3=True, **TRUSTED) as srv, SyncClient(config=cfg) as client:
        url = srv.url(host="localhost")
        assert client.get(url, headers={XFF: "junk"}).text == CHAIN
        assert not seen
        assert client.get(url, headers={XFF: "203.0.113.7"}).text == "203.0.113.7"


@MODES
def test_bytes_that_are_no_text(serve, mode: ExecutionMode) -> None:
    with (
        serve(make_app(mode, []), mode=mode, **TRUSTED) as srv,
        socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5) as conn,
    ):
        conn.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nX-Forwarded-For: 1.1.1.\xb9\r\n\r\n")
        with conn.makefile("rb") as response:
            answer = response.read()
    assert answer.startswith(b"HTTP/1.1 400 ") and answer.endswith(CHAIN.encode())


# ---------------------------------------------------------------- diagnosis


@MODES
def test_the_log_names_the_reason_and_the_peer_only(
    serve, caplog: pytest.LogCaptureFixture, mode: ExecutionMode
) -> None:
    options = {**TRUSTED, "forwarded_origin": True}
    with serve(make_app(mode, []), mode=mode, **options) as srv, SyncClient(config=CFG) as client:
        for _ in range(3):
            client.get(srv.url() + "/path-secret?query-secret", headers={XFF: "chain-secret, 10.0.0.2"})
        client.get(srv.url(), headers={HOST: "host secret"})  # another reason has its own limit
        client.get(srv.url())
    with serve(make_app(mode, []), mode=mode, strict_forwarded=True) as srv, SyncClient(config=CFG) as client:
        client.get(srv.url(), headers={"X-Forwarded-Secret": "value-secret"})
    assert warnings(caplog) == [
        "Refused a request from 127.0.0.1 (strict_forwarded): malformed X-Forwarded-For",
        "Refused a request from 127.0.0.1 (strict_forwarded): invalid X-Forwarded-Host",
        "Refused a request from 127.0.0.1 (strict_forwarded): forwarding header from a peer that is no trusted proxy",
    ]
    assert all(r.levelno == logging.WARNING for r in caplog.records if r.name == "wirehawk.web")
    assert "secret" not in caplog.text


@MODES
def test_the_log_is_rate_limited_per_reason(
    serve, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch, mode: ExecutionMode
) -> None:
    from wirehawk.web import _dispatch

    now = [0.0]
    limiter = _dispatch._ErrorRateLimit
    monkeypatch.setattr(_dispatch, "_ErrorRateLimit", lambda interval: limiter(interval, clock=lambda: now[0]))
    with serve(make_app(mode, []), mode=mode, **TRUSTED) as srv, SyncClient(config=CFG) as client:
        for at in (0.0, 1.0, 59.0, 60.0, 121.0):
            now[0] = at
            assert client.get(srv.url(), headers={XFF: "junk"}).status_code == 400
    line = "Refused a request from 127.0.0.1 (strict_forwarded): malformed X-Forwarded-For"
    assert warnings(caplog) == [line, f"{line} (2 more suppressed)", line]
