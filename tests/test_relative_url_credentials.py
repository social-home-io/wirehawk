"""A relative URL with credentials (``//user:password@host/``) is refused: ``base_url`` would make them its path."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import replace

import pytest
from wirehawk import InvalidRequestError
from wirehawk.client import AsyncClient, BasicAuth, SyncClient
from wirehawk.http import URL
from wirehawk.testing import MockRouter

MARK = "MARKER"  # part of every dummy secret below
BASE = "https://api.example.com/v1"
Form = type[SyncClient] | type[AsyncClient]
BOTH = pytest.mark.parametrize("form", [SyncClient, AsyncClient])

#: Every spelling WHATWG reads as an authority with userinfo.
WITH_CREDENTIALS = [
    f"//user:{MARK}@h.example/x",
    f"//{MARK}@h.example/x",  # a user name only
    f"//:{MARK}@h.example/x",  # a password only
    f"//user:{MARK}@api.example.com/x",  # the host of base_url
    f"//user:{MARK}@h.example:8443/x?q=1#f",
    f"//user:{MARK}@[::1]:8443/x",
    f"//user%3A:{MARK}%40@h.example/x",
    f"\\\\user:{MARK}@h.example/x",
    f"/\\user:{MARK}@h.example/x",
    f"\\/user:{MARK}@h.example/x",
    f"///user:{MARK}@h.example/x",
    f"//user:{MARK}@h.example\\x",
    f"//user:{MARK}@evil@h.example/x",
]


@pytest.fixture
def mock() -> Iterator[MockRouter]:
    with MockRouter() as router:
        yield router


async def _call(form: Form, how: str, url: str | URL, *, base_url: str | None = BASE, **options: object) -> None:
    """``get``, ``stream`` or ``websocket`` to ``url`` with a new client; no lookup and no connection happens."""
    lookups = []

    def resolver(host: str, port: int) -> list[str]:
        lookups.append((host, port))
        raise OSError("no network in this test")

    if issubclass(form, SyncClient):
        with form(trust_env=False, base_url=base_url, resolver=resolver) as client:
            try:
                if how == "stream":
                    with client.stream("GET", url, **options):
                        pass
                else:
                    getattr(client, how)(url, **options)
            finally:
                assert lookups == [] and not client._pool._groups
        return
    async with form(trust_env=False, base_url=base_url, resolver=resolver) as client:
        try:
            if how == "stream":
                async with client.stream("GET", url, **options):
                    pass
            else:
                await getattr(client, how)(url, **options)
        finally:
            assert lookups == [] and not client._pool._groups


@BOTH
@pytest.mark.parametrize("how", ["get", "stream", "websocket"])
@pytest.mark.parametrize("url", WITH_CREDENTIALS)
async def test_credentials_in_a_relative_url_are_refused(mock: MockRouter, form: Form, how: str, url: str) -> None:
    for given in (url, URL.parse(url)):
        for headers in (None, {"Authorization": "Bearer explicit"}):
            with pytest.raises(InvalidRequestError, match="credentials") as info:
                await _call(form, how, given, headers=headers)
            assert MARK not in str(info.value) and MARK not in repr(info.value)
            assert info.value.__cause__ is None and info.value.__context__ is None
    assert mock.calls == []


@BOTH
@pytest.mark.parametrize("change", [{"username": MARK}, {"password": MARK}])
async def test_derived_url_with_credentials_is_refused(mock: MockRouter, form: Form, change: dict[str, str]) -> None:
    for text in ("//h.example/x", "/x"):  # with and without a host: the fields count, not the text
        with pytest.raises(InvalidRequestError, match="credentials") as info:
            await _call(form, "get", replace(URL.parse(text), **change))
        assert MARK not in str(info.value) and MARK not in repr(info.value)
    assert mock.calls == []


@BOTH
@pytest.mark.parametrize("how", ["get", "websocket"])
@pytest.mark.parametrize("url", WITH_CREDENTIALS)
async def test_without_base_url_the_error_is_the_usual_one(mock: MockRouter, form: Form, how: str, url: str) -> None:
    for given in (url, URL.parse(url)):
        with pytest.raises(InvalidRequestError, match="without base_url") as info:
            await _call(form, how, given, base_url=None)
        assert MARK not in str(info.value) and MARK not in repr(info.value)
    assert mock.calls == []


@BOTH
@pytest.mark.parametrize("parsed", [False, True])
@pytest.mark.parametrize(
    ("url", "sent"),
    [
        ("users/me@h.example", "/v1/users/me@h.example"),
        ("/@me", "/v1/@me"),
        ("user:pw@h.example/x", "/v1/user:pw@h.example/x"),  # no authority: reads as the scheme "user:"
        ("./user:pw@h.example/x", "/v1/user:pw@h.example/x"),
        ("/user:pw@h.example/x", "/v1/user:pw@h.example/x"),
        ("?mail=a@b.example", "/v1/?mail=a@b.example"),
        ("x?next=//user:pw@h.example/", "/v1/x?next=//user:pw@h.example/"),
        ("//h.example/x", "/v1/h.example/x"),  # base_url is a prefix, whatever the reference looks like
        ("//h:8443/x", "/v1/h:8443/x"),
        ("//h.example/a@b?c=d@e", "/v1/h.example/a@b?c=d@e"),
    ],
)
async def test_other_relative_urls_stay_under_base_url(
    mock: MockRouter, form: Form, parsed: bool, url: str, sent: str
) -> None:
    mock.get(text="ok")  # any URL
    await _call(form, "get", URL.parse(url) if parsed else url)
    (call,) = mock.calls
    assert str(call.request.url) == f"https://api.example.com{sent}"
    assert "authorization" not in call.request.headers


@BOTH
@pytest.mark.parametrize("parsed", [False, True])
async def test_absolute_url_and_redirect_are_as_before(mock: MockRouter, form: Form, parsed: bool) -> None:
    absolute = f"https://user:{MARK}@h.example/x"
    mock.get("https://h.example/x", status=302, headers={"Location": f"//user:{MARK}@h.example/next"})
    mock.get("https://h.example/next", text="ok")
    await _call(form, "get", URL.parse(absolute) if parsed else absolute)
    first, second = (call.request for call in mock.calls)
    assert str(first.url) == "https://h.example/x" and str(second.url) == "https://h.example/next"
    assert first.headers["authorization"] == BasicAuth("user", MARK).header
