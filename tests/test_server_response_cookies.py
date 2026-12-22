"""Server ``response.cookies``: the cookies set on a response before it is sent, for both handler forms."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

import pytest
from wirehawk.http import SetCookie
from wirehawk.testing import AsyncTestClient, SyncTestClient
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncStreamResponse,
    ExecutionConfig,
    ExecutionMode,
    Response,
    ServerConfig,
    StreamResponse,
    SyncRequest,
    SyncStreamResponse,
)


@pytest.mark.parametrize("cls", [Response, StreamResponse, AsyncStreamResponse, SyncStreamResponse])
def test_cookies_set_so_far(cls: type[StreamResponse]) -> None:
    resp = cls()
    assert dict(resp.cookies) == {}
    resp.set_cookie("a", "1", httponly=True)
    before = resp.cookies
    resp.del_cookie("b")
    assert resp.cookies["a"] == SetCookie(name="a", value="1", path="/", http_only=True, same_site="Lax")
    assert resp.cookies["b"].value == ""
    assert resp.cookies["b"].max_age == 0
    assert list(before) == ["a"]  # a snapshot


def test_cookies_are_read_only() -> None:
    resp = Response()
    resp.set_cookie("a", "1")
    with pytest.raises(TypeError):
        resp.cookies["a"] = SetCookie(name="a", value="2")  # type: ignore[index]
    with pytest.raises(AttributeError):
        resp.cookies = {}  # type: ignore[misc, assignment]


def test_the_last_cookie_of_a_name_counts() -> None:
    resp = Response()
    resp.set_cookie("a", "root")
    resp.set_cookie("a", "app", path="/app")
    assert resp.cookies["a"].value == "app"
    resp.set_cookie("a", "again")  # replaces the first and is sent last
    assert resp.cookies["a"].value == "again"


def test_cookies_in_the_headers_count() -> None:
    resp = Response(headers=[("Set-Cookie", "a=1; Path=/; Secure"), ("Set-Cookie", "=;"), ("Set-Cookie", "b=2")])
    assert resp.cookies["a"].secure
    assert resp.cookies["b"].value == "2"
    resp.set_cookie("a", "3")  # sent after the headers
    assert resp.cookies["a"].value == "3"


# A session middleware that extends its cookie unless the handler set or deleted it.
def make_app(mode: ExecutionMode) -> Application:
    app = Application(config=ServerConfig(execution=ExecutionConfig(mode=mode)))

    if mode is ExecutionMode.AUTO:

        async def extend(
            request: AsyncRequest, handler: Callable[[AsyncRequest], Awaitable[StreamResponse]]
        ) -> StreamResponse:
            resp = await handler(request)
            if "sid" not in resp.cookies:
                resp.set_cookie("sid", "extended")
            return resp

        @app.get("/login")
        async def login(request: AsyncRequest) -> Response:
            resp = Response(text="in")
            resp.set_cookie("sid", "new")
            return resp

        @app.get("/logout")
        async def logout(request: AsyncRequest) -> Response:
            resp = Response(status=302, headers={"Location": "/"})
            resp.del_cookie("sid")
            return resp

        @app.get("/")
        async def index(request: AsyncRequest) -> Response:
            return Response(text="index")

        app.middlewares.append(extend)
    else:

        def sync_extend(request: SyncRequest, handler: Callable[[SyncRequest], StreamResponse]) -> StreamResponse:
            resp = handler(request)
            if "sid" not in resp.cookies:
                resp.set_cookie("sid", "extended")
            return resp

        @app.get("/login")
        def sync_login(request: SyncRequest) -> Response:
            resp = Response(text="in")
            resp.set_cookie("sid", "new")
            return resp

        @app.get("/logout")
        def sync_logout(request: SyncRequest) -> Response:
            resp = Response(status=302, headers={"Location": "/"})
            resp.del_cookie("sid")
            return resp

        @app.get("/")
        def sync_index(request: SyncRequest) -> Response:
            return Response(text="index")

        app.middlewares.append(sync_extend)
    return app


async def test_async_middleware_sees_the_handlers_cookie() -> None:
    async with AsyncTestClient(make_app(ExecutionMode.AUTO)) as client:
        assert (await client.get("/login")).headers.get_all("set-cookie") == ["sid=new; Path=/; SameSite=Lax"]
        r = await client.get("/")
        assert r.cookies["sid"].value == "extended"
        r = await client.get("/logout", follow_redirects=False)
        assert len(r.headers.get_all("set-cookie")) == 1
        assert r.cookies["sid"].max_age == 0


def test_sync_middleware_sees_the_handlers_cookie() -> None:
    with SyncTestClient(make_app(ExecutionMode.THREADED)) as client:
        assert client.get("/login").headers.get_all("set-cookie") == ["sid=new; Path=/; SameSite=Lax"]
        assert client.get("/").cookies["sid"].value == "extended"
        r = client.get("/logout", follow_redirects=False)
        assert len(r.headers.get_all("set-cookie")) == 1
        assert r.cookies["sid"].max_age == 0
