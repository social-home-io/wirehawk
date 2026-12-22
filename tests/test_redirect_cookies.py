"""Cross-origin redirects: what the caller passed is dropped, the jar's cookies are matched against the new URL."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from wirehawk.client import AsyncClient, SyncClient
from wirehawk.http import Headers
from wirehawk.testing import MockRouter

Form = type[SyncClient] | type[AsyncClient]

#: Set by the origin of the first request. Cookies ignore the port, as in browsers (RFC 6265 section 8.5).
SET_COOKIES = [
    ("Set-Cookie", "host=jar; Path=/"),  # host-only
    ("Set-Cookie", "sub=jar; Path=/; Domain=example.com"),
    ("Set-Cookie", "app=jar; Path=/app"),
]
SECURE = ("Set-Cookie", "sec=jar; Path=/; Secure")


@pytest.fixture
def mock() -> Iterator[MockRouter]:
    with MockRouter() as router:
        yield router


async def _follow(form: Form, mock: MockRouter, start: str, target: str, **options: object) -> Headers:
    """Fill the jar at ``start``'s origin, then get ``start``, which redirects to ``target``: the headers sent there."""
    login = start.replace("/start", "/login")
    mock.get(login, headers=[*SET_COOKIES, *([SECURE] if start.startswith("https:") else [])])
    first = mock.get(start, status=302, headers={"Location": target})
    landing = mock.get(target, text="ok")
    if issubclass(form, SyncClient):
        with form(trust_env=False) as client:
            client.get(login)
            client.get(start, **options)
    else:
        async with form(trust_env=False) as client:
            await client.get(login)
            await client.get(start, **options)
    # The first origin got everything the caller passed.
    sent = first.calls[0].request.headers
    assert sent["authorization"] == "Bearer explicit" or sent["authorization"].startswith("Basic ")
    assert "passed=1" in sent["cookie"] and "host=passed" in sent["cookie"]
    assert "host=jar" not in sent["cookie"]  # of one name, the one passed is sent
    return landing.calls[0].request.headers


@pytest.mark.parametrize("form", [SyncClient, AsyncClient])
@pytest.mark.parametrize(
    "options",
    [
        {"headers": {"Authorization": "Bearer explicit", "Cookie": "passed=1; host=passed"}},
        {"headers": {"Authorization": "Bearer explicit"}, "cookies": {"passed": "1", "host": "passed"}},
        {"auth": ("user", "dummy"), "cookies": {"passed": "1", "host": "passed"}},
    ],
    ids=["header", "cookies", "auth"],
)
@pytest.mark.parametrize(
    ("start", "target", "cookie"),
    [
        # Another port of the host: another origin, but the same cookies.
        ("https://api.example.com/start", "https://api.example.com:8443/x", "host=jar; sub=jar; sec=jar"),
        ("https://api.example.com:8443/start", "https://api.example.com/x", "host=jar; sub=jar; sec=jar"),
        ("http://api.example.com/start", "http://api.example.com:8080/x", "host=jar; sub=jar"),
        # The path counts, too.
        ("https://api.example.com/start", "https://api.example.com:8443/app/x", "app=jar; host=jar; sub=jar; sec=jar"),
        # Secure cookies are not sent over http, on any port.
        ("https://api.example.com/start", "http://api.example.com/x", "host=jar; sub=jar"),
        ("https://api.example.com/start", "http://api.example.com:443/x", "host=jar; sub=jar"),
        ("http://api.example.com/start", "https://api.example.com/x", "host=jar; sub=jar"),
        # Other hosts get no host-only cookie, subdomains the ones with a Domain.
        ("https://api.example.com/start", "https://www.example.com/x", "sub=jar"),
        ("https://api.example.com/start", "https://v2.api.example.com/x", "sub=jar"),
        ("https://api.example.com/start", "https://example.com/x", "sub=jar"),
        ("https://api.example.com/start", "https://other.example/x", None),
        ("https://api.example.com/start", "https://notexample.com/x", None),
    ],
)
async def test_cross_origin_redirect(
    mock: MockRouter, form: Form, options: dict[str, object], start: str, target: str, cookie: str | None
) -> None:
    headers = await _follow(form, mock, start, target, **options)
    assert "authorization" not in headers
    assert headers.get("cookie") == cookie


@pytest.mark.parametrize("form", [SyncClient, AsyncClient])
async def test_other_headers_follow_a_cross_origin_redirect(mock: MockRouter, form: Form) -> None:
    passed = {"Authorization": "Bearer explicit", "Cookie": "passed=1; host=passed", "X-Api-Key": "dummy"}
    start = "https://api.example.com/start"
    headers = await _follow(form, mock, start, "https://api.example.com:8443/x", headers=passed)
    assert headers["x-api-key"] == "dummy" and "authorization" not in headers


@pytest.mark.parametrize("form", [SyncClient, AsyncClient])
async def test_same_origin_redirect_keeps_what_was_passed(mock: MockRouter, form: Form) -> None:
    options = {"headers": {"Authorization": "Bearer explicit"}, "cookies": {"passed": "1", "host": "passed"}}
    # The default port, spelled out, is the same origin.
    headers = await _follow(form, mock, "https://api.example.com/start", "https://api.example.com:443/x", **options)
    assert headers["authorization"] == "Bearer explicit"
    assert headers["cookie"] == "passed=1; host=passed; sub=jar; sec=jar"


@pytest.mark.parametrize("form", [SyncClient, AsyncClient])
@pytest.mark.parametrize(
    ("target", "cookie"),
    [
        ("https://api.example.com:8443/x", "own=jar; dom=jar"),
        ("http://api.example.com:8080/x", "dom=jar"),  # given for an https origin: Secure
        ("https://v2.api.example.com/x", "dom=jar"),
        ("https://other.example/x", None),
    ],
)
async def test_cookies_set_on_the_client(mock: MockRouter, form: Form, target: str, cookie: str | None) -> None:
    """``cookies=`` of the client and ``client.cookies.set()`` fill the jar, so the same rules hold for them."""
    mock.get("https://api.example.com/start", status=302, headers={"Location": target})
    landing = mock.get(target, text="ok")
    client = form(trust_env=False, base_url="https://api.example.com", cookies={"own": "jar"})
    client.cookies.set("dom", "jar", domain="example.com")
    if isinstance(client, SyncClient):
        with client:
            client.get("/start")
    else:
        async with client:
            await client.get("/start")
    assert landing.calls[0].request.headers.get("cookie") == cookie
