"""RFC 6265 cookies: Set-Cookie parsing and serializing, the client jar's origin binding, caps and merging."""

from __future__ import annotations

import ipaddress
import random
import threading
import time
from collections.abc import Callable
from dataclasses import astuple
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from wirehawk.client import AsyncClient, ClientConfig, Cookie, CookieJar, Request, Response, SyncClient
from wirehawk.client import cookies as cookies_module
from wirehawk.http import URL, Headers
from wirehawk.http.cookies import MAX_AGE_LIMIT, SetCookie, parse_cookie_date
from wirehawk.testing import MockRouter, UnmatchedRequestError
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


@pytest.mark.parametrize(
    ("value", "max_age"),
    [
        ("0", 0),
        ("00", 0),
        ("0" * 10, 0),
        ("0" * 1024, 0),
        ("0000000001", 1),
        ("-0", 0),
        ("-1", 0),
        ("-0000000001", 0),
        ("-" + "0" * 10, 0),
        ("-" + "9" * 1000, 0),
        (str(MAX_AGE_LIMIT), MAX_AGE_LIMIT),
        (str(MAX_AGE_LIMIT - 1).zfill(20), MAX_AGE_LIMIT - 1),
        (str(MAX_AGE_LIMIT + 1), MAX_AGE_LIMIT),
        ("999999999", MAX_AGE_LIMIT),
        ("1000000000", MAX_AGE_LIMIT),
        ("0" * 1000 + "5", 5),
        ("9" * 1000, MAX_AGE_LIMIT),
        ("0" * 1023 + "5", 5),  # 1024 octets: the longest value that counts
        ("0" * 1024 + "5", None),
        ("-", None),
        ("--1", None),
        ("+1", None),
        ("+0000000001", None),
        ("0x1", None),
        ("0 1", None),
        ("\u0660", None),  # a digit, but not an ASCII one
        ("", None),
    ],
    ids=lambda v: v if isinstance(v, str) and len(v) <= 20 else None,
)
def test_max_age_counts_the_number_not_its_digits(value: str, max_age: int | None) -> None:
    assert MAX_AGE_LIMIT == 34_560_000
    parsed = SetCookie.parse(f"k=v; Max-Age={value}")
    assert parsed is not None and parsed.max_age == max_age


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
    assert jar.origin == U("https://api.example.com/")  # only scheme, host and port
    assert jar.header_for(U("https://attacker.example/")) is None  # another host
    assert jar.header_for(U("http://api.example.com/")) is None  # https origin: Secure
    assert jar.header_for(U("https://sub.api.example.com/")) is None  # host-only
    jar.set("later", "1")  # after binding: stored for the origin right away
    assert jar.header_for(U("https://api.example.com/")) == "sid=s; later=1"
    jar.bind(U("https://other.example/"))  # first bind wins
    assert jar.header_for(U("https://other.example/")) is None


@pytest.mark.parametrize("cookies", [None, {"sid": "s"}])
@pytest.mark.parametrize("lookup", [CookieJar.cookies_for, CookieJar.header_for])
@pytest.mark.parametrize("url", ["", "/x", "api.example.com", "file:///x", "mailto:a@b.example", "http://./"])
def test_lookup_without_a_host_does_not_bind(cookies: dict[str, str] | None, lookup, url: str) -> None:
    jar = CookieJar(cookies)
    jar.set("app", "a", path="/app", secure=True)
    jar.set("dom", "d", domain="example.com")
    for _ in range(2):
        assert not lookup(jar, U(url))
        assert jar.origin is None and len(jar) == 2 + len(cookies or {})
    jar.set("late", "l")
    # The first URL with a host binds the jar, as if nothing had been looked up before.
    assert jar.header_for(U("http://api.example.com/")) == ("sid=s; " if cookies else "") + "dom=d; late=l"
    assert jar.origin == U("http://api.example.com/")
    assert jar.header_for(U("https://api.example.com/app/x")).startswith("app=a; ")  # its path and Secure were kept
    assert jar.header_for(U("http://api.example.com/app/x")) == jar.header_for(U("http://api.example.com/"))
    assert jar.header_for(U("https://other.example/app")) is None
    # Nor does such a lookup change or show anything in a bound jar.
    assert not lookup(jar, U(url)) and jar.origin == U("http://api.example.com/")


@pytest.mark.parametrize(
    ("host", "domain", "sent"),
    [
        ("127.0.0.1", "0.0.1", False),  # no parent domains
        ("127.0.0.1.", "0.0.1", False),
        ("[::ffff:1.2.3.4]", "2.3.4", False),
        ("[2001:db8::1.2.3.4]", "2.3.4", False),
        ("api.example.com", "example.com", True),
        ("api.v2", "v2", True),  # ends like an address, but is a name
        ("1.2.3.v4", "3.v4", True),
    ],
)
def test_an_address_has_no_parent_domains(host: str, domain: str, sent: bool) -> None:
    cookie = Cookie("a", "1", domain=domain, path="/", host_only=False)
    assert cookie.matches(U(f"http://{host}/")) is sent
    assert (cookies_module._is_ip(U(f"http://{host}/").host.rstrip("."))) is not sent


def test_a_name_is_not_parsed_as_an_address_for_each_cookie(monkeypatch: pytest.MonkeyPatch) -> None:
    jar = CookieJar()
    for i in range(5):
        jar.set(f"c{i}", "v", domain="example.com")
    monkeypatch.setattr(cookies_module.ipaddress, "ip_address", None)  # a call would be a TypeError
    assert jar.header_for(U("http://api.example.com/")) == "; ".join(f"c{i}=v" for i in range(5))


@pytest.mark.parametrize("url", ["api.example.com", "http://./"])
def test_bind_without_a_host_sends_the_cookies_nowhere(url: str) -> None:
    """E.g. the scheme was forgotten: the first request must not choose the host instead."""
    jar = CookieJar({"sid": "s"})
    jar.bind(U(url))
    jar.set("late", "l")
    assert jar.header_for(U("https://attacker.example/")) is None
    jar.bind(U("https://attacker.example/"))  # the first binding stays
    assert jar.header_for(U("https://attacker.example/")) is None
    assert jar.header_for(U("api.example.com")) is None
    assert jar.header_for(U("http://./")) is None


def test_lookup_of_a_fully_qualified_host_binds() -> None:
    """Only a host that is nothing but the trailing dot counts as none."""
    jar = CookieJar({"sid": "s"})
    assert jar.header_for(U("http://api.example.com./")) == "sid=s"
    assert jar.origin == U("http://api.example.com./")
    assert jar.header_for(U("http://api.example.com/")) == "sid=s"
    assert jar.header_for(U("http://./")) is None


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
        assert c.cookies.origin == U("https://api.example.com/")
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


# ================================================================== lookup: the rules, one by one


def _applies(c: Cookie, url: URL) -> bool:
    """RFC 6265 5.4 step 1 as it is written, for one cookie."""
    host = url.host.removesuffix(".")
    try:
        ipaddress.ip_address(host)
        is_address = True
    except ValueError:
        is_address = False
    in_domain = host == c.domain or (not c.host_only and not is_address and host.endswith(f".{c.domain}"))
    path = url.path or "/"
    under = c.path if c.path.endswith("/") else c.path + "/"
    return in_domain and (path == c.path or path.startswith(under)) and (not c.secure or url.scheme in ("https", "wss"))


@pytest.mark.parametrize("seed", range(10))
def test_lookup_goes_by_the_rfc_for_every_cookie(seed: int, monkeypatch: pytest.MonkeyPatch) -> None:
    rng = random.Random(seed)
    now = 1_800_000_000.0
    monkeypatch.setattr(cookies_module.time, "time", lambda: now)
    hosts = ["example.com", "a.example.com", "b.a.example.com", "ample.com", "10.0.0.1", "0.0.1", "[::1]", "localhost"]
    paths = ["/", "/a", "/a/", "/a/b", "/ab", "/a//b", ""]
    cookie_paths = [*paths[:-1], "a", "/a/b/"]
    found = 0
    for _ in range(40):
        jar = CookieJar(max_per_domain=8, max_total=25)
        jar.bind(U("https://bound.test/"))
        for i in range(rng.randrange(40)):
            now += rng.choice((0.0, 1.0))
            host, name = rng.choice(hosts), f"k{rng.randrange(8)}"
            attributes = [f"Path={rng.choice(cookie_paths)}"]
            if rng.random() < 0.5:
                attributes.append(f"Domain={rng.choice(hosts)}")
            if rng.random() < 0.3:
                attributes.append("Secure")
            if rng.random() < 0.3:
                attributes.append(f"Max-Age={rng.randrange(30)}")
            jar.extract(U(f"{rng.choice(('http', 'https'))}://{host}/a/b"), ["; ".join([f"{name}={i}", *attributes])])
        stored = [c for bucket in jar._domains.values() for c in bucket.values()]
        for c in stored:  # the cookies of a jar are the application's to change
            if rng.random() < 0.05:
                c.domain = rng.choice(hosts)
        for _ in range(10):
            now += rng.choice((0.0, 5.0))
            scheme, dot = rng.choice(("http", "https", "wss")), rng.choice(("", "", "."))
            host = rng.choice(hosts)
            url = U(f"{scheme}://{host}{dot if host[0] != '[' else ''}{rng.choice(paths)}")
            known = {url.host.removesuffix(".")}
            if not cookies_module._is_ip(url.host.removesuffix(".")):
                labels = url.host.removesuffix(".").split(".")
                known = {".".join(labels[i:]) for i in range(len(labels))}
            kept = [b for d, b in jar._domains.items() if d in known]
            expected = [
                c for b in kept for c in b.values() if (c.expires is None or c.expires > now) and _applies(c, url)
            ]
            got = jar.cookies_for(url)
            assert {id(c) for c in got} == {id(c) for c in expected}, url
            assert [(-len(c.path), c.created) for c in got] == sorted((-len(c.path), c.created) for c in got)
            assert all(c.last_access == now for c in got)
            found += len(got)
    assert found > 100


def test_the_host_is_worked_out_once_for_all_cookies(monkeypatch: pytest.MonkeyPatch) -> None:
    jar = CookieJar()
    url = U("https://api.example.com./v1")
    jar.bind(url)
    for i in range(50):
        jar.set(f"k{i}", "v", domain="example.com")
    calls: list[str] = []
    canonical = cookies_module._canonical
    monkeypatch.setattr(cookies_module, "_canonical", lambda host: calls.append(host) or canonical(host))
    assert len(jar.cookies_for(url)) == 50
    assert calls == ["api.example.com."]


def test_a_cookie_moved_by_the_application_goes_only_to_its_new_domain() -> None:
    jar = CookieJar()
    jar.set("k", "v", domain="example.com")
    (cookie,) = jar
    cookie.domain = "elsewhere.com"
    assert jar.header_for(U("https://api.example.com/")) is None
    cookie.domain = "api.example.com"
    assert jar.header_for(U("https://example.com/")) is None
    assert jar.header_for(U("https://api.example.com/")) == "k=v"


# ================================================================== the first request binds the jar, whatever it holds

OTHER = "https://other.example"
BOTH = pytest.mark.parametrize("form", [SyncClient, AsyncClient])
Step = str | Callable[[CookieJar], None]


def _set_sid(jar: CookieJar) -> None:
    jar.set("sid", "s")


def _set_for_other(jar: CookieJar) -> None:
    jar.set("dom", "d", domain="other.example")


async def _run(form: type[SyncClient | AsyncClient], *steps: Step, base_url: str | None = None) -> URL | None:
    """One client's requests (URLs) and changes of its jar (callables), in order; the jar's origin afterwards."""
    if issubclass(form, SyncClient):
        with form(trust_env=False, base_url=base_url) as client:
            for step in steps:
                if isinstance(step, str):
                    client.get(step)
                else:
                    step(client.cookies)
            return client.cookies.origin
    async with form(trust_env=False, base_url=base_url) as client:
        for step in steps:
            if isinstance(step, str):
                await client.get(step)
            else:
                step(client.cookies)
        return client.cookies.origin


@BOTH
@pytest.mark.parametrize("zero", ["0", "0" * 10, "0" * 1000, "-0", "-0000000001"])
async def test_padded_zero_max_age_deletes_the_cookie(
    mock: MockRouter, form: type[SyncClient | AsyncClient], zero: str
) -> None:
    mock.get(f"{API}/login", headers={"Set-Cookie": "sid=s; Path=/"})
    mock.get(f"{API}/logout", headers={"Set-Cookie": f"sid=gone; Path=/; Max-Age={zero}"})
    mock.get(f"{API}/x", text="ok")
    _, logout, _ = await _get_each(form, lambda jar: None, f"{API}/login", f"{API}/logout", f"{API}/x")
    assert logout.cookies["sid"].max_age == 0
    assert _sent(mock) == [(f"{API}/login", None), (f"{API}/logout", "sid=s"), (f"{API}/x", None)]


@BOTH
async def test_padded_one_max_age_lasts_one_second(
    mock: MockRouter, form: type[SyncClient | AsyncClient], monkeypatch: pytest.MonkeyPatch
) -> None:
    now = time.time()

    def at(offset: float) -> Step:
        return lambda jar: monkeypatch.setattr(cookies_module, "time", SimpleNamespace(time=lambda: now + offset))

    mock.get(f"{API}/set", headers={"Set-Cookie": "sid=s; Path=/; Max-Age=0000000001"})
    mock.get(f"{API}/x", text="ok")
    await _run(form, at(0), f"{API}/set", at(0.9), f"{API}/x", at(1.1), f"{API}/x")
    assert [cookie for _, cookie in _sent(mock)] == [None, "sid=s", None]


def _sent(mock: MockRouter) -> list[tuple[str, str | None]]:
    return [(str(call.request.url), call.request.headers.get("cookie")) for call in mock.calls]


@BOTH
@pytest.mark.parametrize("prepare", [None, _set_for_other], ids=["empty", "explicit-domain-only"])
@pytest.mark.parametrize("following", [f"{OTHER}/", "http://api.example.com/"], ids=["cross-host", "downgrade"])
async def test_first_request_binds_a_jar_without_loose_cookies(
    mock: MockRouter, form: type[SyncClient | AsyncClient], prepare: Step | None, following: str
) -> None:
    for url in (f"{API}/", following):
        mock.get(url, text="ok")
    before = [prepare] if prepare else []
    origin = await _run(form, *before, f"{API}/", _set_sid, following, f"{API}/")
    assert origin == U(f"{API}/")
    other = "dom=d" if prepare and following.startswith(OTHER) else None
    assert _sent(mock) == [(f"{API}/", None), (following, other), (f"{API}/", "sid=s")]


@BOTH
async def test_first_hop_binds_the_jar_when_the_first_request_is_redirected(
    mock: MockRouter, form: type[SyncClient | AsyncClient]
) -> None:
    mock.get(f"{API}/", status=302, headers={"Location": f"{OTHER}/"})
    mock.get(f"{API}/next", text="ok")
    mock.get(f"{OTHER}/", text="ok")
    origin = await _run(form, f"{API}/", _set_sid, f"{OTHER}/", f"{API}/next")
    assert origin == U(f"{API}/")
    assert _sent(mock) == [(f"{API}/", None), (f"{OTHER}/", None), (f"{OTHER}/", None), (f"{API}/next", "sid=s")]


def _look_up_dot(jar: CookieJar) -> None:
    """Unlike a request, a lookup of a host that is only a dot leaves the jar unbound."""
    assert jar.header_for(U("http://./")) is None and jar.origin is None


def _set_theme(jar: CookieJar) -> None:
    jar.set("theme", "dark")


def _set_lang(jar: CookieJar) -> None:
    jar.set("lang", "en")


@BOTH
@pytest.mark.parametrize("before", [[], [_look_up_dot], [_set_theme, _look_up_dot]], ids=["empty", "lookup", "loose"])
@pytest.mark.parametrize("first", ["http://.", "https://.:8443"])
async def test_first_request_to_a_dot_binds_before_its_redirect(
    mock: MockRouter, form: type[SyncClient | AsyncClient], before: list[Step], first: str
) -> None:
    mock.get(f"{first}/", status=302, headers={"Location": f"{OTHER}/"})
    mock.get(f"{first}/next", text="ok")
    mock.get(f"{OTHER}/", text="ok")
    origin = await _run(form, *before, f"{first}/", _set_lang, f"{OTHER}/", f"{first}/next")
    assert origin == U(f"{first}/")  # the literal host and port; no host matches it
    assert _sent(mock) == [(f"{first}/", None), (f"{OTHER}/", None), (f"{OTHER}/", None), (f"{first}/next", None)]


@BOTH
@pytest.mark.parametrize("before", [[], [_set_theme]], ids=["empty", "loose"])
async def test_first_request_to_a_fully_qualified_host_binds_before_its_redirect(
    mock: MockRouter, form: type[SyncClient | AsyncClient], before: list[Step]
) -> None:
    dotted = "https://api.example.com."
    mock.get(f"{dotted}/", status=302, headers={"Location": f"{OTHER}/"})
    mock.get(f"{OTHER}/", text="ok")
    mock.get(f"{API}/", text="ok")
    origin = await _run(form, *before, f"{dotted}/", _set_lang, f"{OTHER}/", f"{API}/")
    assert origin == U(f"{dotted}/")  # as given, with the dot
    theme = "theme=dark" if before else None
    both = "theme=dark; lang=en" if before else "lang=en"
    assert _sent(mock) == [(f"{dotted}/", theme), (f"{OTHER}/", None), (f"{OTHER}/", None), (f"{API}/", both)]


@BOTH
async def test_request_to_a_dot_leaves_a_disabled_jar_unbound(
    mock: MockRouter, form: type[SyncClient | AsyncClient]
) -> None:
    mock.get("http://./", status=302, headers={"Location": f"{OTHER}/"})
    mock.get(f"{OTHER}/", text="ok")
    client = form(trust_env=False, cookie_jar=False)
    _set_theme(client.cookies)
    if isinstance(client, SyncClient):
        with client:
            client.get("http://./")
    else:
        async with client:
            await client.get("http://./")
    assert client.cookies.origin is None and client.cookies.get("theme") == "dark"
    assert _sent(mock) == [("http://./", None), (f"{OTHER}/", None)]


@BOTH
async def test_prepared_request_without_a_host_does_not_bind(
    mock: MockRouter, form: type[SyncClient | AsyncClient]
) -> None:
    """No server gets it; the client's cookies still belong to the first URL that has a host."""
    mock.assert_all_matched_on_exit = False
    mock.get(f"{API}/", text="ok")
    request = Request("GET", URL(scheme="http", host="", path="/x"), Headers())
    client = form(trust_env=False, cookies={"theme": "dark"})
    if isinstance(client, SyncClient):
        with client:
            with pytest.raises(UnmatchedRequestError):
                client.send(request)
            assert client.cookies.origin is None
            client.get(f"{API}/")
    else:
        async with client:
            with pytest.raises(UnmatchedRequestError):
                await client.send(request)
            assert client.cookies.origin is None
            await client.get(f"{API}/")
    assert client.cookies.origin == U(f"{API}/")
    assert _sent(mock)[-1] == (f"{API}/", "theme=dark")


@BOTH
async def test_first_response_with_set_cookie_keeps_the_origin(
    mock: MockRouter, form: type[SyncClient | AsyncClient]
) -> None:
    mock.get(f"{API}/", headers={"Set-Cookie": "own=1"})
    mock.get(f"{OTHER}/", text="ok")
    await _run(form, f"{API}/", _set_sid, f"{OTHER}/", f"{API}/")
    assert _sent(mock) == [(f"{API}/", None), (f"{OTHER}/", None), (f"{API}/", "own=1; sid=s")]


@BOTH
@pytest.mark.parametrize("prepare", [None, _set_sid], ids=["empty", "loose"])
async def test_clear_keeps_the_origin(
    mock: MockRouter, form: type[SyncClient | AsyncClient], prepare: Step | None
) -> None:
    mock.get(f"{API}/", text="ok")
    mock.get(f"{OTHER}/", text="ok")
    before = [prepare] if prepare else []
    origin = await _run(form, *before, f"{API}/", CookieJar.clear, _set_sid, f"{OTHER}/", f"{API}/")
    assert origin == U(f"{API}/")
    assert _sent(mock)[1:] == [(f"{OTHER}/", None), (f"{API}/", "sid=s")]


@BOTH
@pytest.mark.parametrize("how", ["base_url", "bind"])
async def test_base_url_or_an_earlier_bind_wins_over_the_first_request(
    mock: MockRouter, form: type[SyncClient | AsyncClient], how: str
) -> None:
    mock.get(f"{API}/", text="ok")
    mock.get(f"{OTHER}/", text="ok")
    before: list[Step] = [] if how == "base_url" else [lambda jar: jar.bind(U(f"{API}/"))]
    base_url = f"{API}/v1" if how == "base_url" else None
    origin = await _run(form, *before, f"{OTHER}/", _set_sid, f"{OTHER}/", f"{API}/", base_url=base_url)
    assert origin == U(f"{API}/")
    assert _sent(mock) == [(f"{OTHER}/", None), (f"{OTHER}/", None), (f"{API}/", "sid=s")]


@BOTH
async def test_only_a_request_that_uses_the_jar_binds_it(
    mock: MockRouter, form: type[SyncClient | AsyncClient]
) -> None:
    route = mock.get(f"{API}/", text="ok")
    client = form(trust_env=False)
    off = form(trust_env=False, cookie_jar=False)
    try:
        client.build_request("GET", f"{OTHER}/")
        assert client.cookies.origin is None
        for c in (client, off):
            if isinstance(c, SyncClient):
                c.get(f"{API}/")
                _set_sid(c.cookies)
                c.get(f"{API}/")
            else:
                await c.get(f"{API}/")
                _set_sid(c.cookies)
                await c.get(f"{API}/")
        assert client.cookies.origin == U(f"{API}/") and off.cookies.origin is None
    finally:
        for c in (client, off):
            if isinstance(c, SyncClient):
                c.close()
            else:
                await c.close()
    assert [call.request.headers.get("cookie") for call in route.calls] == [None, "sid=s", None, None]


@BOTH
@pytest.mark.parametrize("cookies", [None, {"sid": "s"}])
async def test_client_binds_after_a_lookup_without_a_host(
    mock: MockRouter, form: type[SyncClient | AsyncClient], cookies: dict[str, str] | None
) -> None:
    mock.get(f"{API}/", text="ok")
    mock.get(f"{OTHER}/", text="ok")
    client = form(trust_env=False, cookies=cookies)
    try:
        assert client.cookies.header_for(U("/x")) is None
        client.cookies.set("late", "l")
        for url in (f"{API}/", f"{OTHER}/"):
            if isinstance(client, SyncClient):
                client.get(url)
            else:
                await client.get(url)
        assert client.cookies.origin == U(f"{API}/")
    finally:
        if isinstance(client, SyncClient):
            client.close()
        else:
            await client.close()
    assert _sent(mock) == [(f"{API}/", "sid=s; late=l" if cookies else "late=l"), (f"{OTHER}/", None)]


@pytest.mark.parametrize(
    ("authority", "origin"),
    [
        ("api.example.com", U("https://api.example.com/")),
        ("api.example.com:443", U("https://api.example.com/")),
        ("api.example.com:8443", U("https://api.example.com:8443/")),
        ("[2001:DB8::1]:8443", U("https://[2001:db8::1]:8443/")),
    ],
)
@BOTH
@pytest.mark.parametrize("how", ["base_url", "bind", "request"])
async def test_origin_keeps_only_scheme_host_and_port(
    mock: MockRouter, form: type[SyncClient | AsyncClient], how: str, authority: str, origin: URL
) -> None:
    url = f"https://MARKER:MARKER@{authority}/MARKER?q=MARKER"
    if how == "base_url":
        bound = await _run(form, base_url=url)
    elif how == "bind":
        bound = await _run(form, lambda jar: jar.bind(U(f"{url}#MARKER")))
    else:
        mock.get(f"https://{authority}/MARKER", text="ok")
        bound = await _run(form, f"{url}#MARKER")
    assert bound == origin
    assert "MARKER" not in str(astuple(bound))  # nor in the text the URL was parsed from


def test_lookup_during_the_binding_waits_for_the_loose_cookies(monkeypatch: pytest.MonkeyPatch) -> None:
    jar = CookieJar({"sid": "s"})
    store = CookieJar._store
    found: list[str | None] = []
    other = threading.Thread(target=lambda: found.append(jar.header_for(U(f"{API}/"))))

    def slow_store(self: CookieJar, cookie: Cookie) -> None:
        other.start()
        other.join(0.2)  # it must not finish: no cookie is stored yet
        store(self, cookie)

    monkeypatch.setattr(CookieJar, "_store", slow_store)
    assert jar.header_for(U(f"{API}/")) == "sid=s"
    other.join(10)
    assert found == ["sid=s"]


# ================================================================== the caps count from the binding on


@BOTH
@pytest.mark.parametrize("base_url", [None, API])
async def test_supplied_cookies_are_capped_once_bound(
    mock: MockRouter, form: type[SyncClient | AsyncClient], base_url: str | None
) -> None:
    """All cookies given without a domain wait for the origin; then the host keeps the 50 newest."""
    mock.get(f"{API}/x", text="ok")
    names = [f"c{i}" for i in range(60)]
    client = form(trust_env=False, base_url=base_url, cookies=dict.fromkeys(names, "v"))
    assert len(client.cookies) == (60 if base_url is None else 50)
    assert client.cookies.get("c0") == ("v" if base_url is None else None)
    if isinstance(client, SyncClient):
        with client:
            client.get(f"{API}/x")
    else:
        async with client:
            await client.get(f"{API}/x")
    assert len(client.cookies) == 50
    ((_, sent),) = _sent(mock)
    assert sent == "; ".join(f"{name}=v" for name in names[10:])


@pytest.mark.parametrize("scheme", ["http", "https"])
@pytest.mark.parametrize(
    ("caps", "waiting", "host_only", "with_domain"),
    [
        # One name with two paths is two cookies, for the caps as well. The oldest go first.
        ({"max_per_domain": 3}, 5 + 3, {"/ c", "/app a", "/app b"}, {"y", "z", "w"}),
        # The total cap takes them from any domain; it doesn't count those that wait either.
        ({"max_per_domain": 3, "max_total": 4}, 5 + 3, {"/ c"}, {"y", "z", "w"}),
        ({"max_total": 2}, 5 + 2, set(), {"z", "w"}),
    ],
)
def test_small_caps_before_and_after_the_binding(
    scheme: str, caps: dict[str, int], waiting: int, host_only: set[str], with_domain: set[str]
) -> None:
    def fill(jar: CookieJar) -> None:
        jar.set("a", "1")
        jar.set("b", "1", secure=True)
        jar.set("a", "2", path="/app")
        jar.set("b", "2", path="/app", secure=True)
        jar.set("c", "1")
        for name in ("x", "y", "z", "w"):  # these have a domain: stored, and capped, at once
            jar.set(name, "1", domain="example.com", secure=name == "z")

    origin = U(f"{scheme}://api.example.com/")
    before, after = CookieJar(**caps), CookieJar(**caps)
    fill(before)
    assert len(before) == waiting
    before.bind(origin)
    after.bind(origin)
    fill(after)
    assert _scoped(before) == _scoped(after)
    own = [c for c in before if c.host_only]
    assert {f"{c.path} {c.name}" for c in own} == host_only
    assert {c.name for c in own if c.secure} == {c.name for c in own if scheme == "https" or c.name == "b"}
    assert {c.name for c in before if not c.host_only} == with_domain
    assert {c.name for c in before if not c.host_only and c.secure} == {"z"}  # as given, whatever the origin
