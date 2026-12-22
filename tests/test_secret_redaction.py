"""Secrets stay out of request URLs, HTTP error messages and object representations, and are otherwise unchanged."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import asdict, dataclass, replace

import pytest
from wirehawk.client import (
    AsyncClient,
    BasicAuth,
    ClientConfig,
    HTTPStatusError,
    ProxyConfig,
    Request,
    Response,
    SyncClient,
)
from wirehawk.client.cookies import Cookie
from wirehawk.http import URL, Headers, SetCookie
from wirehawk.http.url import _display_url
from wirehawk.testing import MockRouter
from wirehawk.tls import TLSConfig

MARK = "MARKER"  # part of every dummy secret below
API = "https://api.example.com"
BOTH = pytest.mark.parametrize("form", [SyncClient, AsyncClient])
Form = type[SyncClient] | type[AsyncClient]


@pytest.fixture
def mock() -> Iterator[MockRouter]:
    with MockRouter() as router:
        yield router


async def _send(form: Form, request: Request | str, **options: object) -> Response:
    """Send ``request`` (a :class:`Request`, or a URL to get) with a new client of ``form``."""
    if issubclass(form, SyncClient):
        with form(trust_env=False) as client:
            return client.send(request) if isinstance(request, Request) else client.get(request, **options)
    async with form(trust_env=False) as client:
        return await (client.send(request) if isinstance(request, Request) else client.get(request, **options))


# ================================================================== credentials in URLs


@BOTH
@pytest.mark.parametrize("explicit", [None, "Bearer explicit"])
async def test_url_credentials_never_stay_in_the_request(mock: MockRouter, form: Form, explicit: str | None) -> None:
    mock.get(f"{API}/x", text="ok")
    headers = {"authorization": explicit} if explicit else None
    r = await _send(form, f"https://user:{MARK}@api.example.com/x?q=1#frag", headers=headers)
    assert r.request.headers.get_all("authorization") == [explicit or BasicAuth("user", MARK).header]
    assert r.url == URL.parse(f"{API}/x?q=1")


@BOTH
@pytest.mark.parametrize(
    "location", [f"https://user:{MARK}@api.example.com/next", f"//user:{MARK}@api.example.com/next"]
)
@pytest.mark.parametrize("explicit", [None, "Bearer explicit"])
async def test_same_origin_redirect_ignores_credentials_in_location(
    mock: MockRouter, form: Form, location: str, explicit: str | None
) -> None:
    mock.get(f"{API}/start", status=302, headers={"Location": location})
    mock.get(f"{API}/next", text="ok")
    r = await _send(form, f"{API}/start", headers={"Authorization": explicit} if explicit else None)
    assert str(r.url) == f"{API}/next"
    assert r.request.headers.get("authorization") == explicit  # kept, never made from Location


@BOTH
async def test_cross_origin_redirect_ignores_credentials_in_location(mock: MockRouter, form: Form) -> None:
    mock.get(f"{API}/start", status=302, headers={"Location": f"https://user:{MARK}@other.example/next"})
    mock.get("https://other.example/next", text="ok")
    r = await _send(form, f"{API}/start", headers={"Authorization": "Bearer explicit", "Cookie": "a=1"})
    assert str(r.url) == "https://other.example/next"
    assert "authorization" not in r.request.headers and "cookie" not in r.request.headers


@BOTH
async def test_relative_redirect_does_not_inherit_credentials(mock: MockRouter, form: Form) -> None:
    """A hand-built request keeps its URL as given; a relative ``Location`` would resolve to the same userinfo."""
    mock.get(f"{API}/start", status=302, headers={"Location": "/next"})
    mock.get(f"{API}/next", text="ok")
    first = Request("GET", URL.parse(f"https://user:{MARK}@api.example.com/start"))
    r = await _send(form, first)
    assert str(r.url) == f"{API}/next" and "authorization" not in r.request.headers
    assert r.history[0].request is first and first.url.password == MARK


# ================================================================== raise_for_status()


@BOTH
@pytest.mark.parametrize("status", [404, 503])
async def test_http_error_shows_no_credentials_query_or_fragment(mock: MockRouter, form: Form, status: int) -> None:
    mock.get(f"{API}/items", status=status)
    url = URL.parse(f"https://user{MARK}:{MARK}@api.example.com:443/items?token={MARK}#{MARK}")
    r = await _send(form, Request("GET", url))
    with pytest.raises(HTTPStatusError) as info:
        r.raise_for_status()
    assert MARK not in str(info.value) and MARK not in repr(info.value)
    assert str(info.value).endswith(f"for url '{API}/items'")
    # The caller still gets everything.
    assert info.value.request.url is info.value.response.url is url
    assert str(url) == f"https://user{MARK}:{MARK}@api.example.com/items?token={MARK}#{MARK}"


# ================================================================== the URL shown


@pytest.mark.parametrize(
    ("url", "shown"),
    [
        (URL.parse("http://h:81/p?q=1#f"), "http://h:81/p"),
        (URL.parse("https://u:p@[::1]:444/p"), "https://[::1]:444/p"),
        (URL.parse("/relative?q=1"), "/relative"),
        ("https://api.example.com/v1", "https://api.example.com/v1"),
        ("https://u:p@api.example.com/v1?q=1#f", "https://***@api.example.com/v1"),
        ("proxy.local:3128", "proxy.local:3128"),
        ("socks5h://[::1]:1080", "socks5h://[::1]:1080"),
        ("", ""),
    ],
)
def test_display_url_keeps_what_is_useful(url: URL | str, shown: str) -> None:
    assert _display_url(url) == shown


@pytest.mark.parametrize(
    "url",
    [
        f"http://{MARK}:{MARK}@h/",
        f"{MARK}:{MARK}@proxy.local:3128",  # no scheme: the user name is none either
        f"http:{MARK}:{MARK}@h/",
        f"http:\\\\{MARK}:{MARK}@h/",
        f"http://u:{MARK}/{MARK}@h/",  # characters that should have been encoded
        f"http://u:{MARK}?{MARK}@h/",
        f"http://u:{MARK}#{MARK}@h/",
        f"http://u:{MARK}@{MARK}@h/",
        f"http://u:{MARK}",  # the host is missing
        f"http://u:{MARK}%40h/",
        f"http://[{MARK}/",
        f"http://h/p?t={MARK}@{MARK}",
        f"http://h/p#{MARK}@{MARK}",
        f"http://u:{MARK}@h/p?t={MARK}@{MARK}",
        f"//u:{MARK}@h/?{MARK}",
        f"?{MARK}",
        f"@{MARK}?{MARK}@",
        f"http://h:{MARK}\n/",
    ],
)
def test_display_url_of_malformed_text_shows_no_secret(url: str) -> None:
    assert MARK not in _display_url(url)
    assert MARK not in repr(ProxyConfig(url)) and MARK not in repr(ClientConfig(base_url=url))


@pytest.mark.parametrize("url", [None, 7, b"http://u:MARKER@h/", ["MARKER"]])
def test_config_repr_survives_a_url_of_the_wrong_type(url: object) -> None:
    for config in (ProxyConfig(url), ClientConfig(base_url=url)):  # type: ignore[arg-type]
        assert MARK not in repr(config)


# ================================================================== representations


def test_headers_repr_masks_credentials_only() -> None:
    items = [
        ("Accept", "*/*"),
        ("AUTHORIZATION", f"Bearer {MARK}"),
        ("proxy-Authorization", f"Basic {MARK}"),
        ("Cookie", f"a={MARK}"),
        ("cookie", f"b={MARK}"),
        ("Set-Cookie", f"a={MARK}; Path=/"),
        ("set-cookie", f"b={MARK}"),
        ("X-Id", "it's"),
    ]
    headers = Headers(items)
    assert repr(headers) == (
        "Headers([('Accept', '*/*'), ('AUTHORIZATION', '***'), ('proxy-Authorization', '***'), ('Cookie', '***'), "
        "('cookie', '***'), ('Set-Cookie', '***'), ('set-cookie', '***'), ('X-Id', \"it's\")])"
    )
    assert headers.multi_items() == items and headers["authorization"] == f"Bearer {MARK}"
    assert headers == Headers(items)


def test_cookie_reprs_hide_the_value() -> None:
    cookie = Cookie("sid", MARK, "example.com", "/app", secure=True)
    shown = repr(cookie)
    assert MARK not in shown and "name='sid'" in shown and "path='/app'" in shown and "secure=True" in shown
    assert cookie.value == asdict(cookie)["value"] == MARK
    assert cookie != replace(cookie, value="other")

    parsed = SetCookie.parse(f"sid={MARK}; Path=/app; Secure")
    assert parsed is not None
    shown = repr(parsed)
    assert MARK not in shown and "name='sid'" in shown and "path='/app'" in shown and "secure=True" in shown
    assert parsed.value == asdict(parsed)["value"] == MARK and parsed.header_value().startswith(f"sid={MARK}")
    assert parsed != replace(parsed, value="other") and hash(parsed) != hash(replace(parsed, value="other"))


def test_tls_config_repr_hides_key_material() -> None:
    """``cert_data`` may hold the private key too (a combined PEM)."""
    tls = TLSConfig(cert_data=MARK, key_data=MARK, key_password=MARK, pkcs12_password=MARK, ca_file="ca.pem")
    shown = repr(tls)
    assert MARK not in shown and "cert_data" not in shown and "ca_file='ca.pem'" in shown
    assert tls.cert_data == asdict(tls)["cert_data"] == MARK
    assert tls != replace(tls, cert_data="other") and tls.to_native(server=False).cert_data == MARK


def test_request_repr() -> None:
    """One class for both client forms."""
    url = URL.parse(f"{API}/login?token={MARK}")
    request = Request("POST", url, Headers({"Authorization": MARK, "X-Id": "7"}), content=MARK.encode())
    shown = repr(request)
    assert MARK not in shown and "content" not in shown
    assert shown.startswith(f"Request(method='POST', url='{API}/login', headers=Headers([")
    assert "('X-Id', '7')" in shown and shown.endswith("timeout=None, http_version=None, fresh_connection=False)")
    assert request.content == MARK.encode() and request.url.query == f"token={MARK}"
    assert request == replace(request) and request != replace(request, content=b"")


def test_proxy_config_repr() -> None:
    headers = {"Proxy-Authorization": f"Bearer {MARK}"}
    proxy = ProxyConfig(f"http://{MARK}:{MARK}@proxy.local:3128", headers=headers)
    assert repr(proxy) == "ProxyConfig(url='http://***@proxy.local:3128')"
    assert asdict(proxy) == {"url": f"http://{MARK}:{MARK}@proxy.local:3128", "headers": headers}
    assert proxy != ProxyConfig("http://proxy.local:3128") and proxy.to_native().authorization == f"Bearer {MARK}"


@pytest.mark.parametrize(
    "headers",
    [
        {"X-Api-Key": MARK},
        [("X-Api-Key", MARK)],
        Headers({"X-Api-Key": MARK}),
        iter([("X-Api-Key", MARK)]),  # can be read only once: by the client, not by repr()
    ],
    ids=["mapping", "pairs", "headers", "iterator"],
)
def test_client_config_repr(headers: object) -> None:
    config = ClientConfig(
        base_url=f"https://u:{MARK}@api.example.com/v1?t={MARK}",
        headers=headers,  # type: ignore[arg-type]
        proxy=ProxyConfig(f"http://u:{MARK}@proxy.local", headers={"Proxy-Authorization": MARK}),
        tls=TLSConfig(cert_data=MARK),
        user_agent="agent/1",
    )
    shown = repr(config)
    assert MARK not in shown and " headers=" not in shown
    assert shown.startswith("ClientConfig(base_url='https://***@api.example.com/v1', timeout=Timeout(")
    assert "proxy=ProxyConfig(url='http://***@proxy.local')" in shown and "user_agent='agent/1'" in shown
    assert config.headers is headers and config.default_headers()["x-api-key"] == MARK


def test_config_repr_without_urls() -> None:
    assert repr(ClientConfig()).startswith("ClientConfig(base_url=None, timeout=")


def test_dataclass_subclass_repr_hides_the_url_too() -> None:
    """``@dataclass`` writes a new ``__repr__`` for a subclass from the inherited fields."""

    @dataclass(frozen=True, kw_only=True)
    class Tenant(ClientConfig):
        tenant: str = "t"

    shown = repr(Tenant(base_url=f"https://u:{MARK}@h/?{MARK}", headers={"X-Api-Key": MARK}))
    assert MARK not in shown and "tenant='t'" in shown
