"""``Request.public_origin`` and ``public_url``: configured, or from ``X-Forwarded-Proto`` and ``X-Forwarded-Host``."""

from __future__ import annotations

import socket

import pytest
from wirehawk.client import AsyncClient, ClientConfig, SyncClient
from wirehawk.http import URL
from wirehawk.testing import make_mocked_async_request, make_mocked_sync_request
from wirehawk.web import (
    Application,
    AsyncRequest,
    ExecutionMode,
    HTTPBadRequest,
    ProxyResponse,
    Request,
    Response,
    ServerConfig,
    SyncRequest,
)

PROXY = "10.0.0.1"
FORMS = pytest.mark.parametrize("make", [make_mocked_async_request, make_mocked_sync_request], ids=["async", "sync"])
FORWARDED = [("X-Forwarded-Proto", "https"), ("X-Forwarded-Host", "app.example")]


def mocked(
    make,
    headers=(),
    *,
    remote: str = PROXY,
    scheme: str = "http",
    target: str = "/a%2Fb?x=1",
    host="internal:8080",
    **c,
) -> Request:
    config = ServerConfig(**({"trusted_proxies": ["10.0.0.0/8"], "forwarded_origin": True} | c))
    items = [*([("Host", host)] if host is not None else []), *headers]
    return make("GET", target, items, app=Application(config=config), remote=remote, scheme=scheme)


def assert_refused(request: Request, match: str) -> None:
    for name in ("public_origin", "public_url"):
        with pytest.raises(HTTPBadRequest) as info:
            getattr(request, name)
        assert match in str(info.value.body)


# ---------------------------------------------------------------- direct


@FORMS
@pytest.mark.parametrize("scheme", ["http", "https"])
def test_direct_requests_use_the_connection(make, scheme: str) -> None:
    request = make("GET", "/p?q=1", {"Host": "App.example:8443"}, scheme=scheme)
    assert request.public_origin == f"{scheme}://app.example:8443"
    assert request.public_url == request.url == URL(scheme, "app.example", 8443, "/p", "q=1")


@FORMS
def test_headers_are_ignored_by_default_even_from_a_trusted_proxy(make) -> None:
    assert ServerConfig().forwarded_origin is False
    assert ServerConfig().public_origin is None
    request = mocked(make, FORWARDED, forwarded_origin=False)
    assert request.public_origin == "http://internal:8080"


@FORMS
@pytest.mark.parametrize("bad", [[], [("X-Forwarded-Host", "a,b"), ("X-Forwarded-Proto", "junk")]])
def test_headers_of_anyone_else_are_ignored(make, bad) -> None:
    request = mocked(make, [*FORWARDED, *bad], remote="192.0.2.1")
    assert request.public_origin == "http://internal:8080"


@FORMS
def test_no_public_origin_without_a_valid_host(make) -> None:
    assert_refused(mocked(make, host=""), "no Host")
    assert_refused(mocked(make, host="%65vil"), "invalid Host")
    # Not needed if the origin is known otherwise.
    assert mocked(make, FORWARDED, host="").public_origin == "https://app.example"
    configured = mocked(make, host="", public_origin="https://a.example", forwarded_origin=False)
    assert configured.public_origin == "https://a.example"


# ---------------------------------------------------------------- forwarded


@FORMS
def test_tls_termination(make) -> None:
    request = mocked(make, FORWARDED)
    assert request.public_origin == "https://app.example"
    assert str(request.public_url) == "https://app.example/a%2Fb?x=1"
    # What the connection is stays what it is.
    assert (request.scheme, request.secure, request.host) == ("http", False, "internal:8080")
    assert str(request.url) == "http://internal:8080/a%2Fb?x=1"


@FORMS
def test_a_missing_header_leaves_the_connections_value(make) -> None:
    assert mocked(make).public_origin == "http://internal:8080"
    assert mocked(make, FORWARDED[:1], host="app.example").public_origin == "https://app.example"
    assert mocked(make, FORWARDED[1:]).public_origin == "http://app.example"


@FORMS
def test_a_plain_public_side_of_a_tls_hop(make) -> None:
    request = mocked(make, [("X-Forwarded-Proto", "http"), ("X-Forwarded-Host", "app.example")], scheme="https")
    assert request.public_origin == "http://app.example"
    assert request.secure


@FORMS
@pytest.mark.parametrize(
    ("proto", "scheme"), [("https", "https"), ("HTTPS", "https"), ("http", "http"), ("wss", "https"), ("ws", "http")]
)
def test_proto(make, proto: str, scheme: str) -> None:
    assert mocked(make, [("X-Forwarded-Proto", proto)]).public_origin == f"{scheme}://internal:8080"


@FORMS
@pytest.mark.parametrize(
    "proto", ["", " ", "ftp", "https:", "https,http", "https, https", "on", "https\u017f".encode().decode("latin-1")]
)
def test_invalid_proto(make, proto: str) -> None:
    assert_refused(mocked(make, [("X-Forwarded-Proto", proto), FORWARDED[1]]), "X-Forwarded-Proto")


@FORMS
@pytest.mark.parametrize(
    ("host", "netloc"),
    [
        ("App.Example", "app.example"),
        ("app.example:443", "app.example"),
        ("app.example:80", "app.example:80"),
        ("app.example:8443", "app.example:8443"),
        ("192.0.2.1:8443", "192.0.2.1:8443"),
        ("[2001:DB8:0::1]", "[2001:db8::1]"),
        ("[2001:db8::1]:8443", "[2001:db8::1]:8443"),
        ("xn--mnchen-3ya.example", "xn--mnchen-3ya.example"),
        ("my_host-1.example.", "my_host-1.example."),
    ],
)
def test_host(make, host: str, netloc: str) -> None:
    assert mocked(make, [FORWARDED[0], ("X-Forwarded-Host", host)]).public_origin == f"https://{netloc}"


@FORMS
@pytest.mark.parametrize(
    "host",
    [
        "",
        " ",
        "a.example, b.example",
        "a.example,a.example",
        "a.example,",
        "user@a.example",
        "a.example/path",
        "a.example?q",
        "a.example#f",
        "a.example\\b",
        "https://a.example",
        "a.example b",
        "a.example:",
        "a.example:080",
        "a.example:65536",
        "a.example:x",
        ":443",
        ".",
        "a..example",
        ".example",
        "%65vil.example",
        "0x7f.1",
        "127.1",
        "1",
        "2001:db8::1",
        "[2001:db8::1",
        "[2001:db8::1%eth0]",
        "[]",
        "[::1]x",
        "a'onclick=.example",
        "a;b.example",
        '"a.example"',
        "münchen.example".encode().decode("latin-1"),
    ],
)
def test_invalid_host(make, host: str) -> None:
    assert_refused(mocked(make, [FORWARDED[0], ("X-Forwarded-Host", host)]), "X-Forwarded-Host")


@FORMS
@pytest.mark.parametrize("header", FORWARDED)
def test_repeated_header_lines_are_ambiguous(make, header: tuple[str, str]) -> None:
    assert_refused(mocked(make, [*FORWARDED, header]), header[0])


@FORMS
def test_the_error_does_not_repeat_the_header(make) -> None:
    with pytest.raises(HTTPBadRequest) as info:
        _ = mocked(make, [("X-Forwarded-Host", "secret value")]).public_origin
    assert "secret" not in str(info.value.body)


# ---------------------------------------------------------------- several proxies


@FORMS
@pytest.mark.parametrize(
    "chain",
    [
        ["203.0.113.7, 10.0.0.2"],
        ["203.0.113.7", "10.0.0.2"],
        ["1.1.1.1, 203.0.113.7, 10.0.0.2"],  # the client's claim, left of what the proxies wrote
        ["10.0.0.9, 10.0.0.2"],  # a client in a trusted network
    ],
)
def test_the_edge_value_through_two_proxies(make, chain: list[str]) -> None:
    headers = [*FORWARDED, *(("X-Forwarded-For", v) for v in chain)]
    for hops in (None, 1, 2):
        assert mocked(make, headers, proxy_hops=hops).public_origin == "https://app.example"


@FORMS
@pytest.mark.parametrize(
    "chain",
    [
        [],
        ["203.0.113.7"],  # reached the inner proxy directly: the edge did not write the headers
        ["1.1.1.1, 203.0.113.7"],
        ["1.1.1.1, unknown, 10.0.0.2"],
        ["203.0.113.7, unknown"],
    ],
)
def test_a_request_that_passed_fewer_proxies_than_proxy_hops(make, chain: list[str]) -> None:
    sent = [("X-Forwarded-For", v) for v in chain]
    assert_refused(mocked(make, [*FORWARDED, *sent], proxy_hops=2), "proxies")
    assert_refused(mocked(make, [FORWARDED[0], *sent], proxy_hops=2), "proxies")
    # Nothing to believe: a health check from the inner network, for example.
    assert mocked(make, sent, proxy_hops=2).public_origin == "http://internal:8080"
    # Without the number there is nothing to compare with.
    assert mocked(make, [*FORWARDED, *sent]).public_origin == "https://app.example"


# ---------------------------------------------------------------- configured


@FORMS
@pytest.mark.parametrize("remote", [PROXY, "192.0.2.1"])
def test_a_configured_origin_ignores_every_header(make, remote: str) -> None:
    junk = [("X-Forwarded-Host", "evil.example, b"), ("X-Forwarded-Proto", "junk")]
    request = mocked(
        make, junk, remote=remote, host="evil.example", public_origin="https://App.example:443/", forwarded_origin=False
    )
    assert request.public_origin == "https://app.example"
    assert str(request.public_url) == "https://app.example/a%2Fb?x=1"
    assert (request.scheme, request.secure, request.host) == ("http", False, "evil.example")


@FORMS
def test_the_target_never_names_the_host(make) -> None:
    request = mocked(make, FORWARDED, target="//evil.example/x")
    assert request.public_url.host == "app.example"
    assert request.public_url.path == "//evil.example/x"


@pytest.mark.parametrize(
    ("given", "origin"),
    [
        ("https://app.example", "https://app.example"),
        ("HTTP://App.Example:80/", "http://app.example"),
        ("https://app.example:8443", "https://app.example:8443"),
        ("https://[2001:DB8::1]:443", "https://[2001:db8::1]"),
        ("https://münchen.example", "https://xn--mnchen-3ya.example"),
    ],
)
def test_public_origin_config(given: str, origin: str) -> None:
    assert ServerConfig(public_origin=given).public_origin == origin


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "app.example",
        "//app.example",
        "wss://app.example",
        "ftp://app.example",
        "https://",
        "https://app.example/path",
        "https://app.example//",
        "https://app.example/.",
        "https://app.example?",
        "https://app.example/?q",
        "https://app.example#",
        "https://user:hunter2@app.example",
        "https://app.example ",
        "https://0x7f.1",
        "https://app.example:",
        "https://a,b",
    ],
)
def test_invalid_public_origin_config(bad: str) -> None:
    with pytest.raises(ValueError, match="public_origin") as info:
        ServerConfig(public_origin=bad)
    assert "hunter2" not in str(info.value)


def test_config_that_would_silently_not_apply() -> None:
    with pytest.raises(ValueError, match="forwarded_origin needs trusted_proxies"):
        ServerConfig(forwarded_origin=True)
    with pytest.raises(ValueError, match="public_origin and forwarded_origin"):
        ServerConfig(public_origin="https://a.example", forwarded_origin=True, trusted_proxies=[PROXY])
    with pytest.raises(TypeError, match="forwarded_origin must be a bool"):
        ServerConfig(forwarded_origin="no", trusted_proxies=[PROXY])  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="public_origin must be a str or None"):
        ServerConfig(public_origin=URL.parse("https://a.example"))  # type: ignore[arg-type]


# ---------------------------------------------------------------- on the wire


def make_app(mode: ExecutionMode) -> Application:
    app = Application()

    def answer(request: Request) -> Response:
        return Response(text=f"{request.public_origin} {request.public_url} {request.scheme} {request.secure}")

    if mode is ExecutionMode.AUTO:

        @app.get("/x")
        async def index(request: AsyncRequest) -> Response:
            return answer(request)
    else:

        @app.get("/x")
        def sync_index(request: SyncRequest) -> Response:
            return answer(request)

    return app


@pytest.mark.parametrize("mode", ExecutionMode)
async def test_served_in_every_mode(serve, mode: ExecutionMode) -> None:
    config = ClientConfig(trust_env=False)
    options = {"trusted_proxies": ["127.0.0.1"], "forwarded_origin": True}
    want = "https://app.example https://app.example/x?q=1 http False"
    with serve(make_app(mode), mode=mode, **options) as srv:
        url = f"{srv.url()}/x?q=1"
        with SyncClient(config=config) as client:
            assert client.get(url, headers=dict(FORWARDED)).text == want
            assert client.get(url, headers={"X-Forwarded-Host": "a, b"}).status_code == 400
        async with AsyncClient(config=config) as aclient:
            assert (await aclient.get(url, headers=dict(FORWARDED))).text == want
            assert (await aclient.get(url, headers={"X-Forwarded-Host": "a, b"})).status_code == 400


def test_direct_tls(serve, pki) -> None:
    with (
        serve(make_app(ExecutionMode.AUTO), tls=pki.server_tls()) as srv,
        SyncClient(config=ClientConfig(trust_env=False, tls=pki.client_tls())) as client,
    ):
        port = srv.server.addresses[0].port
        text = client.get(f"https://localhost:{port}/x", headers={"X-Forwarded-Proto": "http"}).text
    assert text == f"https://localhost:{port} https://localhost:{port}/x https True"


def test_two_header_lines_on_the_wire(serve) -> None:
    options = {"trusted_proxies": ["127.0.0.1"], "forwarded_origin": True}
    with (
        serve(make_app(ExecutionMode.AUTO), **options) as srv,
        socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5) as conn,
    ):
        conn.sendall(
            b"GET /x HTTP/1.1\r\nHost: x\r\nConnection: close\r\n"
            b"X-Forwarded-Host: a.example\r\nX-Forwarded-Host: a.example\r\n\r\n"
        )
        with conn.makefile("rb") as response:
            assert response.readline().startswith(b"HTTP/1.1 400 ")


async def test_through_two_real_proxies(serve) -> None:
    """TLS ends at an edge that replaces the headers; a wirehawk proxy passes them on and extends the chain."""
    trusted = {"trusted_proxies": ["127.0.0.1"]}
    async with AsyncClient(config=ClientConfig(trust_env=False)) as upstream:
        with serve(make_app(ExecutionMode.AUTO), **trusted, forwarded_origin=True, proxy_hops=2) as srv:
            inner = Application()

            @inner.get("/x")
            async def forward(request: AsyncRequest) -> ProxyResponse:
                return ProxyResponse(upstream, srv.url(), path="x")

            with (
                serve(inner, **trusted) as proxy,
                SyncClient(config=ClientConfig(trust_env=False)) as edge,
            ):
                url = f"{proxy.url()}/x"
                headers = {**dict(FORWARDED), "X-Forwarded-For": "203.0.113.7"}
                assert edge.get(url, headers=headers).text.startswith("https://app.example https://app.example/x ")
                # Around the edge: only the inner proxy's entry is there.
                assert edge.get(url, headers=dict(FORWARDED)).status_code == 400
                # The inner proxy must preserve ambiguity for the application to reject.
                for name, value in FORWARDED:
                    fields = "".join(f"{k}: {v}\r\n" for k, v in [*headers.items(), (name, value)])
                    with socket.create_connection(("127.0.0.1", proxy.server.addresses[0].port), timeout=5) as conn:
                        conn.sendall(f"GET /x HTTP/1.1\r\nHost: inner\r\n{fields}\r\n".encode())
                        with conn.makefile("rb") as response:
                            assert response.readline().startswith(b"HTTP/1.1 400 ")
                    combined = {**headers, name: f"{value}, {value}"}
                    assert edge.get(url, headers=combined).status_code == 400
