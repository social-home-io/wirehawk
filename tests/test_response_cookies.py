"""Client ``response.cookies``: the cookies this response sets, in both forms."""

from __future__ import annotations

import pytest
from wirehawk.client import AsyncClient, ClientConfig, SyncClient
from wirehawk.http import SetCookie
from wirehawk.testing import AsyncTestClient, MockRouter, SyncTestClient
from wirehawk.web import Application, AsyncRequest, Response

SESSION = SetCookie(
    name="sid", value="abc", max_age=60, path="/", secure=True, http_only=True, same_site="Strict", partitioned=True
)


def make_app() -> Application:
    app = Application()

    @app.get("/login")
    async def login(request: AsyncRequest) -> Response:
        resp = Response(text="ok")
        resp.set_cookie("sid", "abc", max_age=60, secure=True, httponly=True, samesite="Strict", partitioned=True)
        resp.set_cookie("theme", "dark", samesite=None)
        return resp

    @app.get("/plain")
    async def plain(request: AsyncRequest) -> Response:
        return Response(text=request.headers.get("cookie", ""))

    @app.get("/redirect")
    async def redirect(request: AsyncRequest) -> Response:
        resp = Response(status=302, headers={"Location": "/plain"})
        resp.set_cookie("hop", "1")
        return resp

    return app


async def test_async_response_cookies() -> None:
    async with AsyncTestClient(make_app()) as client:
        r = await client.get("/login")
        assert dict(r.cookies) == {"sid": SESSION, "theme": SetCookie(name="theme", value="dark", path="/")}
        r = await client.get("/plain")
        assert r.text == "theme=dark"  # the jar sends it, this response sets nothing
        assert dict(r.cookies) == {}
        r = await client.get("/redirect")
        assert dict(r.cookies) == {}
        assert r.history[0].cookies["hop"].value == "1"
        async with client.stream("GET", "/login") as s:
            assert s.cookies["sid"] == SESSION  # before the body is read


def test_sync_response_cookies() -> None:
    with SyncTestClient(make_app()) as client:
        r = client.get("/login")
        assert dict(r.cookies) == {"sid": SESSION, "theme": SetCookie(name="theme", value="dark", path="/")}
        r = client.get("/plain")
        assert r.text == "theme=dark"
        assert dict(r.cookies) == {}
        r = client.get("/redirect")
        assert dict(r.cookies) == {}
        assert r.history[0].cookies["hop"].value == "1"
        with client.stream("GET", "/login") as s:
            assert s.cookies["sid"] == SESSION


def _malformed(mock: MockRouter) -> None:
    mock.get(
        "https://api.test/",
        headers=[
            ("Set-Cookie", "a=1; Path=/x"),
            ("Set-Cookie", "no-equals-sign"),
            ("Set-Cookie", "a=2; Path=/y; Priority=High"),
            ("Set-Cookie", "gone=; Max-Age=0"),
        ],
    )


async def test_async_malformed_and_repeated_cookies_without_a_jar() -> None:
    with MockRouter() as mock:
        _malformed(mock)
        async with AsyncClient(config=ClientConfig(cookie_jar=False)) as client:
            cookies = (await client.get("https://api.test/")).cookies
    assert list(cookies) == ["a", "gone"]
    assert (cookies["a"].value, cookies["a"].path) == ("2", "/y")  # the last one wins
    assert cookies["gone"].max_age == 0  # deletions are listed


def test_sync_malformed_and_repeated_cookies_without_a_jar() -> None:
    with MockRouter() as mock:
        _malformed(mock)
        with SyncClient(config=ClientConfig(cookie_jar=False)) as client:
            cookies = client.get("https://api.test/").cookies
    assert list(cookies) == ["a", "gone"]
    assert (cookies["a"].value, cookies["a"].path) == ("2", "/y")
    assert cookies["gone"].max_age == 0


def test_cookies_are_read_only() -> None:
    with SyncTestClient(make_app()) as client:
        r = client.get("/login")
        with pytest.raises(TypeError):
            r.cookies["x"] = SESSION  # type: ignore[index]
        with pytest.raises(AttributeError):
            r.cookies = {}  # type: ignore[misc]
