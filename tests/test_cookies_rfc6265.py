"""RFC 6265 cookies: Set-Cookie parsing and serializing, the client jar's origin binding, caps and merging."""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import UTC, datetime

import pytest
from wirehawk.client import AsyncClient, ClientConfig, CookieJar, Response, SyncClient
from wirehawk.http import URL
from wirehawk.http.cookies import MAX_AGE_LIMIT, SetCookie, parse_cookie_date
from wirehawk.testing import MockRouter
from wirehawk.web import Response as ServerResponse


def U(s: str) -> URL:
    return URL.parse(s)


# ================================================================== parsing (user agent side)


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        # Unknown attributes (Priority) are ignored; Secure/Path still apply; no phantom cookie.
        (
            "sid=abc; Priority=High; Secure; HttpOnly; Path=/app",
            {"name": "sid", "value": "abc", "secure": True, "http_only": True, "path": "/app"},
        ),
        ("sid=abc; Secure; Partitioned; Path=/", {"name": "sid", "secure": True, "partitioned": True, "path": "/"}),
        ("sid=abc; Path=/; SameParty", {"name": "sid", "value": "abc", "path": "/"}),
        ('a={"x":1}; Path=/', {"name": "a", "value": '{"x":1}', "path": "/"}),
        ("  k = v w ;path=/p", {"name": "k", "value": "v w", "path": "/p"}),
        ("k=a=b", {"name": "k", "value": "a=b"}),  # the first '=' splits
        ("k=", {"name": "k", "value": ""}),
        ('k="quoted"', {"name": "k", "value": '"quoted"'}),  # kept verbatim
        ("k=v; SECURE; hTtPoNlY; DOMAIN=.Example.COM", {"secure": True, "http_only": True, "domain": "example.com"}),
        ("k=v; Path=/a; Path=/b", {"path": "/b"}),  # the last attribute wins
        ("k=v; Path=relative", {"path": None}),  # default path
        ("k=v; Path=", {"path": None}),
        ("k=v; Domain=", {"domain": None}),
        ("k=v; Domain=.", {"domain": None}),
        ("k=v; SameSite=lax", {"same_site": "Lax"}),
        ("k=v; SameSite=bogus", {"same_site": None}),
        ("k=v; Max-Age=60", {"max_age": 60}),
        ("k=v; Max-Age=-5", {"max_age": 0}),
        ("k=v; Max-Age=0", {"max_age": 0}),
        ("k=v; Max-Age=1e3", {"max_age": None}),  # not delta-seconds: ignored
        ("k=v; Max-Age=+5", {"max_age": None}),
        ("k=v; Max-Age=" + "9" * 400, {"max_age": MAX_AGE_LIMIT}),  # clamped, no OverflowError
        ("k=v; Max-Age=" + "9" * 1000, {"max_age": MAX_AGE_LIMIT}),
        ("k=v; Max-Age=" + "9" * 5000, {"max_age": None}),  # attribute value over 1024 octets: ignored
        ("k=v; Max-Age=60; Max-Age=bad", {"max_age": 60}),  # an invalid repeat is ignored
        ("k=v; Expires=Wed, 09 Jun 2021 10:18:14 GMT", {"expires": datetime(2021, 6, 9, 10, 18, 14, tzinfo=UTC)}),
        ("k=v; Expires=garbage", {"expires": None}),
        ("k=v; Domain=" + "a" * 1100, {"domain": None}),  # attribute value over 1024 octets: ignored
    ],
)
def test_set_cookie_parse(header: str, expected: dict[str, object]) -> None:
    parsed = SetCookie.parse(header)
    assert parsed is not None
    for attr, value in expected.items():
        assert getattr(parsed, attr) == value, attr


@pytest.mark.parametrize(
    "header",
    [
        "noequals",
        "=value",
        " =value",
        "",
        "k=v\x00x",
        "k\x7f=v",
        "k=" + "x" * 5000,  # name + value over 4096 octets
    ],
)
def test_set_cookie_parse_ignored(header: str) -> None:
    assert SetCookie.parse(header) is None


def test_set_cookie_parse_allows_tab_in_value() -> None:
    parsed = SetCookie.parse("k=a\tb")
    assert parsed is not None and parsed.value == "a\tb"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("Sun, 06 Nov 1994 08:49:37 GMT", datetime(1994, 11, 6, 8, 49, 37, tzinfo=UTC)),
        ("Sunday, 06-Nov-94 08:49:37 GMT", datetime(1994, 11, 6, 8, 49, 37, tzinfo=UTC)),
        ("Sun Nov  6 08:49:37 1994", datetime(1994, 11, 6, 8, 49, 37, tzinfo=UTC)),
        ("6 november 2030 1:2:3", datetime(2030, 11, 6, 1, 2, 3, tzinfo=UTC)),
        ("06 Nov 69 08:49:37", datetime(2069, 11, 6, 8, 49, 37, tzinfo=UTC)),
        ("06 Nov 70 08:49:37", datetime(1970, 11, 6, 8, 49, 37, tzinfo=UTC)),
        ("Thu, 01 Jan 1970 00:00:00 GMT", datetime(1970, 1, 1, tzinfo=UTC)),
        ("31 Feb 2030 00:00:00", None),  # not a calendar date
        ("06 Nov 1500 08:49:37", None),  # before 1601
        ("06 Nov 2030 24:00:00", None),
        ("06 Nov 2030 23:60:00", None),
        ("06 Nov 2030 23:00:60", None),
        ("06 Nov 2030", None),  # no time
        ("08:49:37 Nov 2030", None),  # no day
        ("06 08:49:37 2030", None),  # no month
        ("06 Nov 08:49:37", None),  # no year
        ("", None),
    ],
)
def test_parse_cookie_date(value: str, expected: datetime | None) -> None:
    assert parse_cookie_date(value) == expected


# ================================================================== serializing (server side)


def test_set_cookie_serialize_all_attributes() -> None:
    c = SetCookie(
        name="sid",
        value="abc",
        expires=datetime(2030, 1, 2, 3, 4, 5, tzinfo=UTC),
        max_age=10,
        domain="example.test",
        path="/p",
        secure=True,
        http_only=True,
        same_site="None",
        partitioned=True,
    )
    assert c.header_value() == (
        "sid=abc; Expires=Wed, 02 Jan 2030 03:04:05 GMT; Max-Age=10; Domain=example.test; Path=/p; "
        "Secure; HttpOnly; SameSite=None; Partitioned"
    )
    assert SetCookie(name="q", value='"quoted"').header_value() == 'q="quoted"'
    assert SetCookie(name="e", value="").header_value() == "e="


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"name": "bad name"}, "invalid cookie name"),
        ({"name": ""}, "invalid cookie name"),
        ({"value": "a b"}, "cookie-octets"),
        ({"value": "a;b"}, "cookie-octets"),
        ({"value": 'a"b'}, "cookie-octets"),
        ({"value": '"a'}, "cookie-octets"),
        ({"value": "caf\u00e9"}, "cookie-octets"),
        ({"max_age": -1}, "Max-Age"),
        ({"domain": ""}, "domain"),
        ({"domain": "a;b"}, "domain"),
        ({"path": "rel"}, "path"),
        ({"path": "/a\r\nb"}, "path"),
        ({"same_site": "None"}, "SameSite=None needs secure"),
        ({"same_site": "Bogus", "secure": True}, "SameSite"),
        ({"partitioned": True}, "Partitioned"),
    ],
)
def test_set_cookie_serialize_rejects(kwargs: dict[str, object], message: str) -> None:
    fields: dict[str, object] = {"name": "k", "value": "v", **kwargs}
    with pytest.raises(ValueError, match=message):
        SetCookie(**fields).header_value()  # type: ignore[arg-type]


def test_response_set_cookie_validates_and_replaces() -> None:
    r = ServerResponse()
    with pytest.raises(ValueError, match="cookie-octets"):
        r.set_cookie("k", "has space")
    with pytest.raises(ValueError, match="secure"):
        r.set_cookie("k", "v", samesite="None")
    r.set_cookie("k", "1")
    r.set_cookie("k", "2")  # same name/domain/path: replaced
    r.set_cookie("k", "3", path="/other")
    r.set_cookie("p", "v", secure=True, partitioned=True, samesite="None")
    values = [v for n, v in r._wire_headers() if n == "Set-Cookie"]
    assert values == [
        "k=2; Path=/; SameSite=Lax",
        "k=3; Path=/other; SameSite=Lax",
        "p=v; Path=/; Secure; SameSite=None; Partitioned",
    ]


def test_server_cookie_round_trip() -> None:
    """What the server writes, the client parses back unchanged."""
    r = ServerResponse()
    r.set_cookie("sid", "abc", max_age=60, path="/app", secure=True, httponly=True, samesite="Strict")
    (header,) = [v for n, v in r._wire_headers() if n == "Set-Cookie"]
    parsed = SetCookie.parse(header)
    assert parsed == SetCookie(
        name="sid", value="abc", max_age=60, path="/app", secure=True, http_only=True, same_site="Strict"
    )


# ================================================================== jar: storage


def test_jar_clamps_lifetime() -> None:
    jar = CookieJar()
    jar.extract(U("http://h.test/"), ["a=1; Max-Age=" + "9" * 400, "b=2; Expires=Fri, 01 Jan 9999 00:00:00 GMT"])
    limit = time.time() + MAX_AGE_LIMIT + 5
    for c in jar:
        assert c.expires is not None and c.expires <= limit


def test_jar_caps_per_domain_and_total() -> None:
    jar = CookieJar(max_per_domain=3, max_total=5)
    for i in range(5):
        jar.extract(U("http://a.test/"), [f"a{i}=1"])
    assert sorted(c.name for c in jar) == ["a2", "a3", "a4"]  # the oldest were evicted
    jar.header_for(U("http://a.test/"))  # refreshes last access of a2..a4
    for i in range(3):
        jar.extract(U("http://b.test/"), [f"b{i}=1"])
    assert len(jar) == 5
    assert {c.domain for c in jar} == {"a.test", "b.test"}
    assert sum(c.domain == "b.test" for c in jar) == 3  # the newest survive the total cap


def test_jar_evicts_expired_first() -> None:
    jar = CookieJar(max_per_domain=2)
    jar.extract(U("http://a.test/"), ["old=1", "short=1"])
    for c in jar:
        if c.name == "short":
            c.expires = time.time() - 1
    jar.extract(U("http://a.test/"), ["new=1"])
    assert sorted(c.name for c in jar) == ["new", "old"]


def test_jar_replacing_keeps_creation_time() -> None:
    jar = CookieJar()
    jar.extract(U("http://a.test/"), ["k=1"])
    (first,) = list(jar)
    jar.extract(U("http://a.test/"), ["k=2"])
    (second,) = list(jar)
    assert second.value == "2" and second.created == first.created


def test_jar_rejects_non_mapping() -> None:
    with pytest.raises(TypeError, match="mapping"):
        CookieJar(False)  # type: ignore[arg-type]


# ================================================================== jar: domain-less cookies bind to one origin


def test_loose_cookies_bind_to_first_url() -> None:
    jar = CookieJar({"sid": "s"})
    assert jar.origin is None and jar.get("sid") == "s"
    assert jar.header_for(U("https://api.example.com/x")) == "sid=s"
    assert jar.origin == U("https://api.example.com/x")
    assert jar.header_for(U("https://attacker.example/")) is None  # another host
    assert jar.header_for(U("http://api.example.com/")) is None  # https origin: Secure
    assert jar.header_for(U("https://sub.api.example.com/")) is None  # host-only
    jar.set("later", "1")  # after binding: stored for the origin right away
    assert jar.header_for(U("https://api.example.com/")) == "sid=s; later=1"
    jar.bind(U("https://other.example/"))  # first bind wins
    assert jar.header_for(U("https://other.example/")) is None


def test_loose_cookies_for_http_origin_are_not_secure() -> None:
    jar = CookieJar()
    jar.bind(U("http://h.test:8080/"))
    jar.set("k", "v", path="/p")
    jar.set("s", "v", secure=True)
    (k,) = [c for c in jar if c.name == "k"]
    assert (k.domain, k.path, k.host_only, k.secure) == ("h.test", "/p", True, False)
    assert jar.header_for(U("http://h.test:8080/p/x")) == "k=v"


def test_client_binds_loose_cookies_to_base_url() -> None:
    with SyncClient(base_url="https://api.example.com/v1", cookies={"sid": "s"}, trust_env=False) as c:
        assert c.cookies.origin == U("https://api.example.com/v1")
        assert c.cookies.header_for(U("https://elsewhere.example/")) is None


def _scoped(jar: CookieJar) -> list[tuple[object, ...]]:
    return sorted((c.domain, c.path, c.name, c.value, c.host_only, c.secure) for c in jar)


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_cookies_set_before_and_after_binding_are_the_same(scheme: str) -> None:
    origin = U(f"{scheme}://api.example.com/")

    def fill(jar: CookieJar) -> None:
        jar.set("sid", "root")
        jar.set("sid", "replaced", path="/app")
        jar.set("dom", "d", domain="example.com", path="/app", secure=True)
        jar.set("only", "s", secure=True)
        jar.set("sid", "app", path="/app", secure=True)

    before, after = CookieJar(), CookieJar()
    fill(before)
    assert before.origin is None and len(before) == 4
    unbound = before.get("sid")
    before.bind(origin)
    after.bind(origin)
    fill(after)

    tls = scheme == "https"
    host = "api.example.com"
    assert _scoped(before) == [
        (host, "/", "only", "s", True, True),
        (host, "/", "sid", "root", True, tls),
        (host, "/app", "sid", "app", True, True),
        ("example.com", "/app", "dom", "d", False, True),
    ]
    assert _scoped(after) == _scoped(before)
    assert len(before) == len(after) == 4
    assert unbound == before.get("sid") == after.get("sid") == "root"  # the first one stored
    for url in ("http://api.example.com/app", "https://api.example.com/app/x", "https://api.example.com/application"):
        assert before.header_for(U(url)) == after.header_for(U(url))
    assert before.header_for(U("https://api.example.com/app")) == "sid=app; dom=d; sid=root; only=s"


def test_clear_drops_cookies_that_wait_for_an_origin() -> None:
    jar = CookieJar({"a": "1"})
    jar.set("a", "2", path="/app", secure=True)
    assert len(jar) == 2
    jar.clear()
    assert len(jar) == 0 and jar.get("a") is None
    assert jar.header_for(U("https://api.example.com/app")) is None


API = "https://api.example.com"


@pytest.fixture
def mock():
    with MockRouter() as router:
        yield router


@pytest.mark.parametrize(
    "target",
    [
        "http://attacker.example/steal",  # another origin, cleartext
        "https://attacker.example/steal",  # another origin
        "http://api.example.com/plain",  # same host, https -> http
    ],
)
def test_redirect_never_leaks_loose_cookies(mock: MockRouter, target: str) -> None:
    mock.get(f"{API}/start", status=302, headers={"Location": target})
    landing = mock.get(target, text="landed")
    with SyncClient(cookies={"session": "secret"}, trust_env=False) as client:
        r = client.get(f"{API}/start", cookies={"extra": "1"}, headers={"Authorization": "Bearer t"})
    assert r.text == "landed"
    sent = landing.calls[0].request.headers
    assert "cookie" not in sent and "authorization" not in sent


def test_redirect_same_origin_keeps_explicit_and_jar_cookies(mock: MockRouter) -> None:
    mock.get(f"{API}/start", status=302, headers={"Location": "/next", "Set-Cookie": "jar=1"})
    landing = mock.get(f"{API}/next", text="ok")
    with SyncClient(cookies={"loose": "l"}, trust_env=False) as client:
        client.get(f"{API}/start", cookies={"explicit": "e"})
    assert landing.calls[0].request.headers["cookie"] == "explicit=e; loose=l; jar=1"


def test_explicit_cookies_merge_with_jar_and_win(mock: MockRouter) -> None:
    route = mock.get(f"{API}/x", text="ok")
    with SyncClient(cookies={"a": "jar", "b": "jar"}, trust_env=False) as client:
        request = client.build_request("GET", f"{API}/x", cookies={"a": "explicit"})
        client.send(request)
        client.send(request)  # the request is reusable: never modified by sending
        assert request.headers.get_all("cookie") == ["a=explicit"]
    for call in route.calls:
        assert call.request.headers.get_all("cookie") == ["a=explicit; b=jar"]


def test_explicit_cookie_header_alone_when_jar_empty(mock: MockRouter) -> None:
    route = mock.get(f"{API}/x", text="ok")
    with SyncClient(trust_env=False) as client:
        client.get(f"{API}/x", headers={"Cookie": "a=1"})
    assert route.calls[0].request.headers.get_all("cookie") == ["a=1"]


def test_cookie_jar_disabled(mock: MockRouter) -> None:
    mock.get(f"{API}/set", headers={"Set-Cookie": "k=v"})
    route = mock.get(f"{API}/x", text="ok")
    with SyncClient(cookie_jar=False, trust_env=False) as client:
        client.get(f"{API}/set")
        client.get(f"{API}/x", cookies={"only": "1"})
        assert len(client.cookies) == 0
    assert route.calls[0].request.headers.get_all("cookie") == ["only=1"]


def test_cookie_jar_constructor_is_unambiguous() -> None:
    with pytest.raises(TypeError, match="cookie_jar=False"):
        SyncClient(cookies=False)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="cookie jar"):
        SyncClient(cookies={"a": "1"}, cookie_jar=False)
    assert ClientConfig(cookie_jar=False).cookie_jar is False


async def _get_each(
    form: type[SyncClient | AsyncClient], fill: Callable[[CookieJar], None], *urls: str
) -> list[Response]:
    """The responses to ``urls``, requested in order by one client whose jar ``fill`` prepared."""
    if issubclass(form, SyncClient):
        with form(trust_env=False) as client:
            fill(client.cookies)
            return [client.get(url) for url in urls]
    async with form(trust_env=False) as client:
        fill(client.cookies)
        return [await client.get(url) for url in urls]


@pytest.mark.parametrize("form", [SyncClient, AsyncClient])
@pytest.mark.parametrize(
    ("first", "sent"),
    [
        # The first request's host owns the cookies, whichever scheme it used.
        ("http://api.example.com/app", ["root=r", "root=r", "app=a; root=r", "root=r", None]),
        ("https://api.example.com/app", ["app=a; root=r", None, "app=a; root=r", "root=r", None]),
    ],
)
async def test_restrictions_of_cookies_set_before_the_first_request(
    mock: MockRouter, form: type[SyncClient | AsyncClient], first: str, sent: list[str | None]
) -> None:
    def fill(jar: CookieJar) -> None:
        jar.set("app", "a", path="/app", secure=True)
        jar.set("root", "r")

    urls = [first, "http://api.example.com/app", f"{API}/app/x", f"{API}/other", "https://other.example/app"]
    for url in dict.fromkeys(urls):
        mock.get(url, text="ok")
    await _get_each(form, fill, *urls)
    assert [call.request.headers.get("cookie") for call in mock.calls] == sent
