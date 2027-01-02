"""``auth=`` with a function: plain for both clients, ``async def`` for ``AsyncClient``."""

from __future__ import annotations

import asyncio
import functools
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import pytest
from wirehawk import TotalTimeout
from wirehawk.client import AsyncClient, Auth, ClientConfig, FunctionAuth, Request, SyncClient, Timeout
from wirehawk.client.auth import AuthFlow
from wirehawk.http import URL, Headers
from wirehawk.testing import MockResponse, MockRouter
from wirehawk.web import Application, Response, SyncRequest

CFG = ClientConfig(trust_env=False)


def make_app(other: str = "") -> Application:
    """Answers with the token, and redirects within the server or to ``other``."""
    app = Application()

    @app.get("/")
    def index(request: SyncRequest) -> Response:
        return Response(text=request.headers.get("authorization", "none"))

    @app.get("/redirect")
    def redirect(request: SyncRequest) -> Response:
        return Response(status=302, headers={"Location": "/"})

    @app.get("/away")
    def away(request: SyncRequest) -> Response:
        return Response(status=302, headers={"Location": other})

    return app


class Tokens:
    """Signs with a new token each time, on the request itself or a copy."""

    def __init__(self) -> None:
        self.made = 0

    async def sign(self, request: Request) -> Request:
        await asyncio.sleep(0)
        self.made += 1
        request.headers["Authorization"] = f"Bearer {self.made}"
        return request


def forms(function: Callable[[Request], Any]) -> list[Any]:
    class Signer:
        async def __call__(self, request: Request) -> Request:
            signed: Request = await function(request)
            return signed

    def plain(request: Request) -> Any:
        return function(request)

    return [function, functools.partial(function), Signer(), plain, FunctionAuth(function)]


@pytest.mark.parametrize("form", range(5))
async def test_an_async_function(serve, form: int) -> None:
    tokens = Tokens()
    sign = forms(tokens.sign)[form]
    with serve(make_app()) as srv:
        async with AsyncClient(CFG, auth=sign) as c:
            assert (await c.get(srv.url() + "/")).text == "Bearer 1"
            async with c.stream("GET", srv.url() + "/") as r:
                assert await r.read() == b"Bearer 2"
            assert (await c.get(srv.url() + "/", auth=None)).text == "none"
        async with AsyncClient(CFG) as c:
            assert (await c.get(srv.url() + "/", auth=sign)).text == "Bearer 3"


async def test_redirects(serve) -> None:
    """Signed again within the origin. Another one gets no credentials: the function is not even asked."""
    tokens = Tokens()
    with serve(make_app()) as other, serve(make_app(other.url() + "/")) as srv:
        async with AsyncClient(CFG, auth=tokens.sign) as c:
            assert (await c.get(srv.url() + "/redirect", follow_redirects=True)).text == "Bearer 2"
            tokens.made = 0
            assert (await c.get(srv.url() + "/away", follow_redirects=True)).text == "none"
            assert tokens.made == 1


class Seen:
    """An application that notes the headers of each request, and where ``/away`` and ``/hop`` lead."""

    def __init__(self, other: str = "") -> None:
        self.headers: list[dict[str, str]] = []
        self.app = Application()
        for path, location in (("/", None), ("/hop", "/away"), ("/away", other)):
            self.app.get(path)(self.handler(location))

    def handler(self, location: str | None) -> Callable[[SyncRequest], Response]:
        def handle(request: SyncRequest) -> Response:
            self.headers.append({name.lower(): value for name, value in request.headers.items()})
            return Response(text="fine") if location is None else Response(status=307, headers={"Location": location})

        return handle


def with_key(request: Request) -> Request:
    request.headers["X-Api-Key"] = "secret"
    request.headers.add("X-Signature", "signature")
    return request


async def async_with_key(request: Request) -> Request:
    return with_key(request)


class KeyAuth(Auth):
    def auth_flow(self, request: Request) -> AuthFlow:
        yield with_key(request)


@pytest.mark.parametrize("path", ["/away", "/hop"])
@pytest.mark.parametrize("auth", [with_key, KeyAuth()], ids=["function", "class"])
def test_another_origin_gets_nothing_that_the_auth_added(serve, auth: Any, path: str) -> None:
    there = Seen()
    with serve(there.app) as other:
        here = Seen(other.url() + "/")
        with serve(here.app) as srv, SyncClient(CFG, auth=auth, headers={"X-Own": "kept"}) as c:
            assert c.get(srv.url() + path, follow_redirects=True).text == "fine"
    for headers in here.headers:  # once, also after a redirect within the origin
        assert (headers["x-api-key"], headers["x-signature"]) == ("secret", "signature")
    (headers,) = there.headers
    assert headers["x-own"] == "kept"
    assert not headers.keys() & {"x-api-key", "x-signature"}


@pytest.mark.parametrize("path", ["/away", "/hop"])
@pytest.mark.parametrize("auth", [async_with_key, with_key, KeyAuth()], ids=["async", "function", "class"])
async def test_another_origin_gets_nothing_that_the_auth_added_async(serve, auth: Any, path: str) -> None:
    there = Seen()
    with serve(there.app) as other:
        here = Seen(other.url() + "/")
        with serve(here.app) as srv:
            async with AsyncClient(CFG, auth=auth, headers={"X-Own": "kept"}) as c:
                assert (await c.get(srv.url() + path, follow_redirects=True)).text == "fine"
    for headers in here.headers:
        assert (headers["x-api-key"], headers["x-signature"]) == ("secret", "signature")
    (headers,) = there.headers
    assert headers["x-own"] == "kept"
    assert not headers.keys() & {"x-api-key", "x-signature"}


def test_a_request_that_is_sent_again_is_signed_anew(serve) -> None:
    """The function gets a copy: what it adds doesn't stay on the caller's request."""
    there = Seen()
    with serve(there.app) as other:
        here = Seen(other.url() + "/")
        with serve(here.app) as srv, SyncClient(CFG) as c:
            request = c.build_request("GET", srv.url() + "/away")
            for _ in range(2):
                assert c.send(request, auth=with_key, follow_redirects=True).text == "fine"
            assert "x-api-key" not in request.headers
    assert [headers["x-signature"] for headers in here.headers] == ["signature"] * 2
    assert not any("x-api-key" in headers for headers in there.headers)


async def test_an_error_of_the_function_is_the_error_of_the_request(serve) -> None:
    async def fail(request: Request) -> Request:
        raise LookupError("no token")

    async def times_out(request: Request) -> Request:
        raise TimeoutError("token service")

    async with AsyncClient(CFG) as c:
        with pytest.raises(LookupError, match="no token"):
            await c.get("http://127.0.0.1:1/", auth=fail)
        for timeout in (None, Timeout(total=5)):
            with pytest.raises(TimeoutError, match="token service"):
                await c.get("http://127.0.0.1:1/", auth=times_out, timeout=timeout)


async def test_the_total_timeout_includes_the_function() -> None:
    cancelled = False

    async def slow(request: Request) -> Request:
        nonlocal cancelled
        try:
            await asyncio.sleep(30)
        except asyncio.CancelledError:
            cancelled = True
            raise
        return request

    async with AsyncClient(CFG) as c:
        with pytest.raises(TotalTimeout):
            await c.get("http://127.0.0.1:1/", auth=slow, timeout=Timeout(total=0.1))
    assert cancelled


@pytest.mark.parametrize("result", [None, "token"])
async def test_only_a_request_is_an_answer(result: Any) -> None:
    async def wrong(request: Request) -> Any:
        return result

    async with AsyncClient(CFG) as c:
        for sign in (wrong, lambda request: result):
            with pytest.raises(TypeError, match="auth must provide a Request, not"):
                await c.get("http://127.0.0.1:1/", auth=sign)
    with SyncClient(CFG) as c, pytest.raises(TypeError, match="auth must provide a Request, not"):
        c.get("http://127.0.0.1:1/", auth=lambda request: result)


@pytest.mark.filterwarnings("error")
def test_the_sync_client_needs_a_plain_function() -> None:
    sign = Tokens().sign
    *known, wrapped, auth = forms(sign)
    with SyncClient(CFG) as c:
        for function in (*known, auth):
            with pytest.raises(TypeError, match="async auth function needs AsyncClient"):
                SyncClient(CFG, auth=function)
            with pytest.raises(TypeError, match="async auth function needs AsyncClient"):
                c.get("http://127.0.0.1:1/", auth=function)
        with pytest.raises(TypeError, match="auth must provide a Request, not coroutine"):  # only the call shows it
            c.get("http://127.0.0.1:1/", auth=wrapped)


async def test_a_flow_that_uses_a_function(serve) -> None:
    class Both(Auth):
        def auth_flow(self, request: Request) -> AuthFlow:
            yield from FunctionAuth(tokens.sign).auth_flow(request)

    tokens = Tokens()
    with serve(make_app()) as srv:
        async with AsyncClient(CFG, auth=Both()) as c:
            assert (await c.get(srv.url() + "/")).text == "Bearer 1"


def test_a_plain_function(serve) -> None:
    def sign(request: Request) -> Request:
        request.headers["Authorization"] = "plain"
        return request

    with serve(make_app()) as srv, SyncClient(CFG, auth=sign) as c:
        assert c.get(srv.url() + "/").text == "plain"
        assert c.get(srv.url() + "/redirect", follow_redirects=True).text == "plain"


async def test_mocked_requests() -> None:
    router = MockRouter()
    route = router.add("GET", "https://api.example/", callback=lambda request: MockResponse(200))
    with router:
        async with AsyncClient(CFG, auth=Tokens().sign) as c:
            await c.get("https://api.example/")
    assert route.calls[0].request.headers["authorization"] == "Bearer 1"


@dataclass(slots=True)
class TaggedRequest(Request):
    tag: str = ""


class Plain(Request):  # without slots
    pass


@pytest.mark.parametrize("form", ["sync", "async"])
async def test_a_subclass_of_request_stays_one(serve: Any, form: str) -> None:
    """The function gets the request that the application made, with what it added."""
    seen: list[Any] = []

    def sign(request: Request) -> Request:
        seen.append(request)
        request.headers["X-Api-Key"] = "secret"
        return request

    with serve(make_app()) as srv:
        tagged = TaggedRequest("GET", URL.parse(srv.url() + "/"), Headers({"X-Own": "1"}), tag="report")
        plain = Plain("GET", tagged.url)
        plain.note = "kept"  # type: ignore[attr-defined]
        for request in (tagged, plain):
            if form == "async":
                async with AsyncClient(CFG) as c:
                    response: Any = await c.send(request, auth=sign)
            else:
                with SyncClient(CFG) as sync_client:
                    response = sync_client.send(request, auth=sign)
            assert response.status_code == 200
            assert type(response.request) is type(request)
            assert "x-api-key" not in request.headers  # it stays as the caller made it
    assert [type(r) for r in seen] == [TaggedRequest, Plain]
    assert seen[0].tag == "report" and seen[0].headers["x-own"] == "1" and seen[1].note == "kept"
