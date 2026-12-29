"""``ProxyCredentials``: which logins and cookies a ``ProxyResponse`` passes on."""

from __future__ import annotations

import dataclasses
import socket
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from test_proxy_response import FORMS, names, protocol, proxied, raw_request, raw_upstream, read_head
from wirehawk import WebSocketHandshakeError
from wirehawk.client import AsyncClient, SyncClient
from wirehawk.testing import MockResponse, MockRouter
from wirehawk.web import Application, AsyncRequest, ProxyCredentials, ProxyResponse, Response

ADDON = ProxyCredentials(request_cookies={"addon"}, response_cookies={"addon"})
#: What an upstream may send to change the login of the application before it.
ANSWER = [
    ("Set-Cookie", "addon=1; Path=/x"),
    ("Set-Cookie", "login=evil; Path=/"),
    ("Clear-Site-Data", '"cookies"'),
    ("WWW-Authenticate", "Basic"),
    ("Authentication-Info", "x"),
    ("X-Up", "1"),
]


@pytest.fixture(params=FORMS)
def form(request: pytest.FixtureRequest) -> str:
    return str(request.param)


@pytest.fixture
def heads() -> list[dict[str, list[str]]]:
    """The headers the upstream got."""
    return []


@pytest.fixture
def up(serve: Any, heads: list[dict[str, list[str]]]) -> Iterator[str]:
    app = Application()

    @app.websocket("/ws")
    async def ws(request: AsyncRequest) -> None:
        heads.append(names(request.headers.multi_items()))
        # Two spellings, because a mapping has each name once.
        ws = await request.websocket(headers={**dict(ANSWER), "set-cookie": ANSWER[0][1]})
        await ws.send_text("hi")
        await ws.close()

    @app.route("*", "/{path:.*}")
    async def echo(request: AsyncRequest) -> Response:
        heads.append(names(request.headers.multi_items()))
        return Response(text="no", status=401 if request.path == "/refused" else 200, headers=ANSWER)

    with serve(app) as srv:
        yield srv.url()


@pytest.fixture
def browser() -> Iterator[SyncClient]:
    with SyncClient(trust_env=False, cookie_jar=False) as c:
        yield c


def keeping(url: str, credentials: ProxyCredentials | None, **options: Any) -> Callable[[Any, Any], ProxyResponse]:
    return lambda client, request: ProxyResponse(client, url, credentials=credentials, **options)


SENT = {"Cookie": "login=secret; addon=2", "Authorization": "Bearer secret"}
DROPPED = {"clear-site-data", "www-authenticate", "authentication-info"}


def test_everything_passes_without_it(serve, form, up, heads, browser):
    with proxied(serve, form, up) as srv:
        r = browser.get(srv.url() + "/", headers=SENT)
    assert heads[0]["cookie"] == ["login=secret; addon=2"]
    assert heads[0]["authorization"] == ["Bearer secret"]
    got = names(r.headers.multi_items())
    assert got["set-cookie"] == ["addon=1; Path=/x", "login=evil; Path=/"]
    assert got.keys() >= DROPPED


def test_nothing_passes_by_default(serve, form, up, heads, browser):
    with proxied(serve, form, up, keeping(up, ProxyCredentials())) as srv:
        r = browser.get(srv.url() + "/", headers=SENT)
    assert not {"cookie", "authorization"} & heads[0].keys()
    got = names(r.headers.multi_items())
    assert not ({"set-cookie"} | DROPPED) & got.keys()
    assert got["x-up"] == ["1"]


def test_only_the_named_cookies_pass(serve, form, up, heads, browser):
    with proxied(serve, form, up, keeping(up, ADDON)) as srv:
        r = browser.get(srv.url() + "/", headers=SENT)
    assert heads[0]["cookie"] == ["addon=2"]
    assert names(r.headers.multi_items())["set-cookie"] == ["addon=1; Path=/x"]


def test_each_direction_has_its_own_names(serve, form, up, heads, browser):
    one_way = ProxyCredentials(request_cookies=["login"], response_cookies=("addon",))
    with proxied(serve, form, up, keeping(up, one_way)) as srv:
        r = browser.get(srv.url() + "/", headers=SENT)
    assert heads[0]["cookie"] == ["login=secret"]
    assert names(r.headers.multi_items())["set-cookie"] == ["addon=1; Path=/x"]


def test_the_login_of_the_upstream_itself(serve, form, up, heads, browser):
    with proxied(serve, form, up, keeping(up, ProxyCredentials(authorization=True))) as srv:
        r = browser.get(srv.url() + "/refused", headers=SENT)
    assert heads[0]["authorization"] == ["Bearer secret"]
    assert "cookie" not in heads[0]
    got = names(r.headers.multi_items())
    assert r.status_code == 401
    assert got["www-authenticate"] == ["Basic"]
    assert got["authentication-info"] == ["x"]
    assert not {"set-cookie", "clear-site-data"} & got.keys()


def test_what_the_application_sets_is_kept(serve, form, up, heads, browser):
    def make(client: Any, request: Any) -> ProxyResponse:
        resp = keeping(up, ProxyCredentials(), set_headers={"Authorization": "Bearer ours", "Cookie": "ours=1"})(
            client, request
        )
        resp.set_cookie("login", "new")
        resp.headers["Clear-Site-Data"] = '"cache"'
        return resp

    with proxied(serve, form, up, make) as srv:
        r = browser.get(srv.url() + "/", headers=SENT)
    assert heads[0]["authorization"] == ["Bearer ours"]
    assert heads[0]["cookie"] == ["ours=1"]
    got = names(r.headers.multi_items())
    assert [c.split(";")[0] for c in got["set-cookie"]] == ["login=new"]
    assert got["clear-site-data"] == ['"cache"']


def test_remove_headers_still_removes(serve, form, up, heads, browser):
    passing = ProxyCredentials(authorization=True, request_cookies={"addon"})
    with proxied(serve, form, up, keeping(up, passing, remove_headers=["Cookie", "Authorization"])) as srv:
        browser.get(srv.url() + "/", headers=SENT)
    assert not {"cookie", "authorization"} & heads[0].keys()


@pytest.mark.parametrize("version", ["h1", "h2", "h3"])
def test_every_http_version(serve, form, up, heads, pki, version):
    server = {"tls": pki.server_tls(), "http3": version == "h3"}
    with (
        proxied(serve, form, up, keeping(up, ADDON), server=server) as srv,
        SyncClient(config=protocol(pki, version)) as browser,
    ):
        r = browser.get(srv.url() + "/", headers=SENT)
    assert heads[0]["cookie"] == ["addon=2"]
    assert "authorization" not in heads[0]
    assert names(r.headers.multi_items())["set-cookie"] == ["addon=1; Path=/x"]


# ------------------------------------------------------------ spellings
@pytest.mark.parametrize(
    ("lines", "want"),
    [
        (b"Cookie: login=1\r\nCookie: addon=2\r\n", ["addon=2"]),
        (b"Cookie: addon=1;login=2;addon=3\r\n", ["addon=1; addon=3"]),
        (b"Cookie:  \t addon = 1 ;login=2\r\n", ["addon = 1"]),
        (b"Cookie: addon=a=b\r\n", ["addon=a=b"]),
        (b'Cookie: addon="a; login=2; b"\r\n', ['addon="a']),  # ";" ends a cookie also in quotes
        (b"Cookie: Addon=1; addon2=1; xaddon=1; addon; =addon; =addon=1; ; login\r\n", None),
        (b"Cookie: addon,login=1; addon\x0b=1\r\n", None),
        (b"cOOkie: login=1\r\nCOOKIE: addon=2\r\n", ["addon=2"]),
        (b"Cookie: addon\xa0=1; \xa0addon=1\r\n", None),  # a blank only to Unicode
        (b"Authorization: a\r\naUTHORIZATION: b\r\n", None),
        (b"Cookie: \r\n", None),
    ],
)
def test_request_spellings(serve, form, up, heads, lines, want):
    with proxied(serve, form, up, keeping(up, ADDON)) as srv:
        raw_request(srv, b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n" + lines + b"\r\n")
    got = heads[0] if heads else {}  # the server may refuse a line itself
    assert got.get("cookie") == want
    assert "authorization" not in got


@pytest.mark.parametrize("name", ["X_Cookie", "Cookie", "Authorization"])
def test_underscore_spellings(serve, form, up, heads, name):
    """Servers that read ``_`` as ``-`` find no login either."""
    with proxied(serve, form, up, keeping(up, ProxyCredentials(), remove_headers=["X-Cookie"])) as srv:
        raw_request(srv, f"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{name}: login=1\r\n\r\n".encode())
    assert "login=1" not in str(heads)


def test_response_spellings(serve, form, browser):
    lines = [
        "set-cookie: login=1",
        "SET-COOKIE:  \t login =1",
        "Set-Cookie: =login=1",  # a cookie without a name is sent as "login=1"
        "Set-Cookie: login",
        "Set-Cookie: addon",
        "Set-Cookie: =addon=1",
        "Set-Cookie: Addon=1",
        "Set-Cookie: x; addon=1",  # an attribute, not a name
        "Set-Cookie: addon,login=1",
        "Set-Cookie: \xa0addon=1",
        "Set-Cookie: addon\xa0=1",
        "Set-Cookie:",
        "Set_Cookie: login=1",
        "clear-site-data: *",
        "Clear_Site_Data: *",
        "Set-Cookie:  \t addon =1; HttpOnly",
        "Set-Cookie: addon=2, login=1",  # one cookie to a browser
        "Set-Cookie: addon=",
    ]

    def answer(conn: socket.socket) -> None:
        read_head(conn)
        conn.sendall("\r\n".join(["HTTP/1.1 200 OK", *lines, "Content-Length: 0", "", ""]).encode("latin-1"))

    with raw_upstream(answer) as url, proxied(serve, form, url, keeping(url, ADDON)) as srv:
        r = browser.get(srv.url() + "/")
    got = names(r.headers.multi_items())
    assert got["set-cookie"] == ["addon =1; HttpOnly", "addon=2, login=1", "addon="]
    assert not {"set_cookie", "clear-site-data", "clear_site_data"} & got.keys()


# ------------------------------------------------------------ WebSockets
def test_a_websocket_handshake(serve, form, up, heads, browser):
    with proxied(serve, form, up, keeping(up, ADDON)) as srv, browser.websocket(srv.url() + "/ws", headers=SENT) as ws:
        assert ws.receive_text(5) == "hi"
    assert heads[0]["cookie"] == ["addon=2"]
    assert "authorization" not in heads[0]


def test_the_answer_to_a_websocket_handshake(serve, form, up):
    upgrade = (
        b"GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    )
    with proxied(serve, form, up, keeping(up, ADDON)) as srv:
        address = srv.server.addresses[0]
        with socket.create_connection((address.host, address.port), timeout=10) as s:
            s.sendall(upgrade)
            head = read_head(s).partition(b"\r\n\r\n")[0].decode("latin-1")
    lines = [tuple(line.split(": ", 1)) for line in head.split("\r\n")[1:]]
    assert head.startswith("HTTP/1.1 101 ")
    got = names(lines)  # type: ignore[arg-type]
    assert got["set-cookie"] == ["addon=1; Path=/x"]
    assert got["x-up"] == ["1"]
    assert not DROPPED & got.keys()


def test_a_refused_websocket_handshake(serve, form, up, heads, browser):
    with (
        proxied(serve, form, up, keeping(up, ADDON)) as srv,
        pytest.raises(WebSocketHandshakeError) as refused,
        browser.websocket(srv.url() + "/refused", headers=SENT),
    ):
        pass  # pragma: no cover
    assert refused.value.status_code == 401
    assert heads[0]["cookie"] == ["addon=2"]
    assert "authorization" not in heads[0]
    assert refused.value.headers is not None
    got = names(refused.value.headers.multi_items())
    assert got["set-cookie"] == ["addon=1; Path=/x"]
    assert not DROPPED & got.keys()


# ------------------------------------------------------------ the configuration
def test_the_configuration():
    names_ = {"a"}
    config = ProxyCredentials(request_cookies=names_)
    names_.add("b")
    assert config == ProxyCredentials(authorization=False, request_cookies=["a", "a"], response_cookies=())
    assert config.request_cookies == frozenset({"a"})
    assert hash(config)
    with pytest.raises(dataclasses.FrozenInstanceError):
        config.authorization = True  # type: ignore[misc]
    ProxyCredentials(request_cookies={"a[b]", "__Host-x", "a b"})  # not all applications keep to RFC 6265


@pytest.mark.parametrize("field", ["request_cookies", "response_cookies"])
@pytest.mark.parametrize(
    ("value", "error"),
    [
        ("addon", TypeError),
        (None, TypeError),
        (1, TypeError),
        ([1], TypeError),
        ([""], ValueError),
        (["a=b"], ValueError),
        (["a;b"], ValueError),
        ([" a"], ValueError),
        (["a\n"], ValueError),
        (["ä"], ValueError),
    ],
)
def test_invalid_names(field, value, error):
    with pytest.raises(error, match=field):
        ProxyCredentials(**{field: value})


@pytest.mark.parametrize("value", [None, 1, "yes"])
def test_an_invalid_authorization(value):
    with pytest.raises(TypeError, match="authorization"):
        ProxyCredentials(authorization=value)


@pytest.mark.parametrize("client", [AsyncClient, SyncClient])
def test_an_invalid_argument(client):
    with pytest.raises(TypeError, match="credentials must be a ProxyCredentials"):
        ProxyResponse(client(), "http://up", credentials={"authorization": False})


def test_a_mocked_upstream(serve, form, browser):
    seen: list[list[str]] = []

    def answer(request: Any) -> MockResponse:
        seen.append(request.headers.get_all("cookie"))
        return MockResponse(200, headers=ANSWER)

    with MockRouter() as mock:
        mock.get("http://up.test/", callback=answer)
        with proxied(serve, form, "http://up.test", keeping("http://up.test", ADDON)) as srv:
            r = browser.get(srv.url() + "/", headers=SENT)
    assert seen == [["addon=2"]]
    assert names(r.headers.multi_items())["set-cookie"] == ["addon=1; Path=/x"]
