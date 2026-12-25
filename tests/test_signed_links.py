"""``SignedLinks``: expiring links for GET and HEAD, the same in both execution modes."""

from __future__ import annotations

import logging
import math
from collections.abc import Callable
from typing import Any
from urllib.parse import quote, urlencode

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.exceptions import WebSocketHandshakeError
from wirehawk.testing import make_mocked_async_request, make_mocked_sync_request
from wirehawk.web import (
    AccessLogConfig,
    Application,
    AsyncRequest,
    AuthConfig,
    AuthPolicy,
    ExecutionMode,
    HTTPForbidden,
    Request,
    RequestKey,
    Response,
    SignedLinks,
    SyncRequest,
)

#: Synthetic keys, for these tests only.
KEY = bytes(range(32))
OTHER_KEY = bytes(range(1, 33))
CFG = ClientConfig(trust_env=False)
WS_HEADERS = {
    "Connection": "Upgrade",
    "Upgrade": "websocket",
    "Sec-WebSocket-Version": "13",
    "Sec-WebSocket-Key": "AAAAAAAAAAAAAAAAAAAAAA==",
}


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def links(clock: Clock) -> SignedLinks:
    return SignedLinks(KEY, clock=clock)


@pytest.fixture(params=[make_mocked_async_request, make_mocked_sync_request], ids=["async", "sync"])
def make(request: pytest.FixtureRequest) -> Callable[..., Request]:
    make: Callable[..., Request] = request.param
    return make


# ---------------------------------------------------------------- signing
@pytest.mark.parametrize(
    "target",
    [
        "/",
        "/files/report.pdf",
        "/files/" + quote("naïve / name?#.pdf", safe=""),
        "/search?" + urlencode({"q": "a b&c='d'", "lang": "é"}),
        "/x?flag&a=1&a=2&empty=",
        "/x//y;v=1?next=//host/?a",
    ],
)
@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_round_trip(links: SignedLinks, make: Callable[..., Request], target: str, method: str) -> None:
    link = links.sign(target, 60)
    assert link.startswith(target + ("&" if "?" in target else "?") + "link_expires=1060&link_signature=")
    request = make(method, link)
    assert links.is_valid(request)
    links.check(request)


def test_known_signature(links: SignedLinks) -> None:
    """The format is stable: links stay valid when wirehawk is updated. Computed with ``openssl dgst``."""
    assert links.sign("/files/a?v=1", 60) == (
        "/files/a?v=1&link_expires=1060&link_signature=fe6i4e9IaV9xJOax0AZn3fI8WahmG_7qxf5PEy6oQuA"
    )


@pytest.mark.parametrize(
    "target",
    [
        "",
        "files/a",
        "*",
        "https://app.example/a",
        "//app.example/a",
        "/a b",
        "/a\n",
        "/é",
        "/a?q=é",
        "/a?q='",
        "/a#top",
        "/a?",
        "/files/../admin",
        "/files/%2e%2E/admin",
        "/files/.",
        "/a\\b",
        "/\ud800",
        "/a?link_expires=1",
        "/a?x=1&link%5Fsignature=2",
    ],
)
def test_a_target_that_would_not_arrive_as_signed_is_refused(links: SignedLinks, target: str) -> None:
    with pytest.raises(ValueError, match="target") as info:
        links.sign(target, 60)
    assert not target or target not in str(info.value)  # it may hold a secret


def test_a_link_is_not_signed_again(links: SignedLinks) -> None:
    with pytest.raises(ValueError, match="link_expires"):
        links.sign(links.sign("/a", 60), 60)


def test_sign_needs_text(links: SignedLinks) -> None:
    with pytest.raises(TypeError, match="target must be a str, not bytes"):
        links.sign(b"/a", 60)  # type: ignore[arg-type]


# ---------------------------------------------------------------- key
@pytest.mark.parametrize("key", ["0" * 32, bytearray(32), None])
def test_key_type(key: Any) -> None:
    with pytest.raises(TypeError, match="key must be bytes"):
        SignedLinks(key)


def test_short_key() -> None:
    with pytest.raises(ValueError, match="at least 32 bytes, got 31"):
        SignedLinks(KEY[:31])


def test_key_is_not_shown(links: SignedLinks) -> None:
    assert repr(KEY) not in repr(links) and KEY.hex() not in repr(links)
    assert not hasattr(links, "__dict__")


def test_another_key(links: SignedLinks, clock: Clock, make: Callable[..., Request]) -> None:
    other = SignedLinks(OTHER_KEY, clock=clock)
    request = make("GET", links.sign("/a", 60))
    assert not other.is_valid(request)
    assert any(each.is_valid(request) for each in (other, links))  # how a key is replaced


# ---------------------------------------------------------------- expiry
def test_expiry(links: SignedLinks, clock: Clock, make: Callable[..., Request]) -> None:
    request = make("GET", links.sign("/a", 60))
    clock.now = 1059.999
    links.check(request)
    clock.now = 1060
    assert not links.is_valid(request)
    with pytest.raises(HTTPForbidden):
        links.check(request)


def test_a_fraction_of_a_second_is_rounded_up(links: SignedLinks, clock: Clock, make: Callable[..., Request]) -> None:
    clock.now = 1000.25
    request = make("GET", links.sign("/a", 0.5))
    clock.now = 1000.9
    assert links.is_valid(request)
    clock.now = 1001
    assert not links.is_valid(request)


@pytest.mark.parametrize("seconds", [0, -1, math.inf, math.nan])
def test_lifetime_has_to_be_positive_and_finite(links: SignedLinks, seconds: float) -> None:
    with pytest.raises(ValueError, match="expires_in must be a finite number of seconds > 0"):
        links.sign("/a", seconds)


def test_latest_expiry(links: SignedLinks, make: Callable[..., Request]) -> None:
    assert links.is_valid(make("GET", links.sign("/a", 9_999_999_999 - 1000)))
    for seconds in (9_999_999_999 - 999, 1e300):
        with pytest.raises(ValueError, match="expires_in"):
            links.sign("/a", seconds)


def test_default_clock(make: Callable[..., Request]) -> None:
    links = SignedLinks(KEY)
    assert links.is_valid(make("GET", links.sign("/a", 60)))
    assert not SignedLinks(KEY, clock=lambda: 4e9).is_valid(make("GET", links.sign("/a", 60)))


# ---------------------------------------------------------------- what a link allows
@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "QUERY", "get"])
def test_other_methods(links: SignedLinks, make: Callable[..., Request], method: str) -> None:
    request = make(method, links.sign("/a", 60))
    assert not links.is_valid(request)
    with pytest.raises(HTTPForbidden):
        links.check(request)


def test_a_websocket_is_not_read_only(links: SignedLinks, make: Callable[..., Request]) -> None:
    link = links.sign("/a", 60)
    assert not links.is_valid(make("GET", link, WS_HEADERS))
    # Some clients offer HTTP/2 with a plain GET.
    assert links.is_valid(make("GET", link, {"Connection": "Upgrade", "Upgrade": "h2c"}))


@pytest.mark.parametrize(
    "change",
    [
        lambda link: link.replace("/files/a", "/files/b"),
        lambda link: link.replace("/files/a", "/files/%61"),  # the same path, spelled differently
        lambda link: link.replace("/files/a", "//files/a"),
        lambda link: link.replace("v=1", "v=2"),
        lambda link: link.replace("v=1&", ""),
        lambda link: link.replace("v=1&w=2", "w=2&v=1"),
        lambda link: link.replace("?v=1", "?v=0&v=1"),
        lambda link: link.replace("?v", "&v"),
        lambda link: link.replace("&link_expires", "?link_expires"),
        lambda link: link.replace("=1060", "=1061"),
        lambda link: link.replace("=1060", "=01060"),
        lambda link: link.replace("=1060", "=+1060"),
        lambda link: link.replace("=1060", "="),
        lambda link: link.replace("=1060", "=" + "9" * 5000),
        lambda link: link.replace("link_expires=1060&", ""),
        lambda link: link.partition("&link_signature")[0],
        lambda link: link.partition("&link_expires")[0],
        lambda link: link[:-1],
        lambda link: link + "=",
        lambda link: link + "&utm_source=mail",
        lambda link: link + "&link_expires=2000",
        lambda link: link[:-43] + "A" * 43,
        lambda link: link[:-43] + "\xe9" * 43,
        lambda link: "/files/a",
        lambda link: "*",
    ],
)
def test_a_changed_link(links: SignedLinks, make: Callable[..., Request], change: Callable[[str], str]) -> None:
    link = links.sign("/files/a?v=1&w=2", 60)
    changed = change(link)
    assert changed != link
    assert links.is_valid(make("GET", link))
    assert not links.is_valid(make("GET", changed))


# ---------------------------------------------------------------- logging
def test_refusals_are_logged_without_the_link(
    links: SignedLinks, clock: Clock, make: Callable[..., Request], caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, "wirehawk.web")
    link = links.sign("/files/secret-name?token=hidden", 60)
    links.check(make("GET", link))
    assert not links.is_valid(make("GET", "/files/secret-name?token=hidden"))  # no link at all: nothing to say
    assert not caplog.records
    links.is_valid(make("POST", link))
    links.is_valid(make("GET", link, WS_HEADERS))
    links.is_valid(make("GET", link.replace("1060", "1061")))
    links.is_valid(make("GET", link + "&utm_source=mail"))
    clock.now += 60
    links.is_valid(make("GET", link))
    assert [(r.levelname, r.getMessage()) for r in caplog.records] == [
        ("DEBUG", "Refused signed link for POST (no route): only GET and HEAD are allowed"),
        ("DEBUG", "Refused signed link for GET (no route): a WebSocket handshake"),
        ("DEBUG", "Refused signed link for GET (no route): wrong signature"),
        ("DEBUG", "Refused signed link for GET (no route): malformed"),
        ("DEBUG", "Refused signed link for GET (no route): expired"),
    ]


# ---------------------------------------------------------------- in a server
VISITOR = RequestKey("visitor", str)


def file_app(mode: ExecutionMode, links: SignedLinks) -> Application:
    """``/files/{name}`` for signed links, ``/either`` for a link or a login."""

    def verify(request: Request) -> str | None:
        if links.is_valid(request):
            return "link"
        return request.headers.get("x-test-user")

    async def verify_async(request: AsyncRequest) -> str | None:
        return verify(request)

    if mode is ExecutionMode.AUTO:
        app = Application(auth=AuthConfig(principal=VISITOR, verify=verify_async, challenges=["Test"]))

        async def file(request: AsyncRequest) -> Response:
            links.check(request)
            return Response(text=request.match_info["name"] + request.query.get("v", ""))

        async def either(request: AsyncRequest) -> Response:
            return Response(text=request[VISITOR])

        app.add_route("*", "/files/{name}", file, auth_policy=AuthPolicy.PUBLIC)
        app.add_route("*", "/either", either)
    else:
        app = Application(auth=AuthConfig(principal=VISITOR, verify=verify, challenges=["Test"]))

        def sync_file(request: SyncRequest) -> Response:
            links.check(request)
            return Response(text=request.match_info["name"] + request.query.get("v", ""))

        def sync_either(request: SyncRequest) -> Response:
            return Response(text=request[VISITOR])

        app.add_route("*", "/files/{name}", sync_file, auth_policy=AuthPolicy.PUBLIC)
        app.add_route("*", "/either", sync_either)
    return app


modes = pytest.mark.parametrize("mode", ExecutionMode)


@modes
@pytest.mark.parametrize("version", [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2])
def test_served(
    serve, mode: ExecutionMode, version: HTTPVersion, clock: Clock, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    links = SignedLinks(KEY, clock=clock)
    name = "a b/ü.txt"
    link = links.sign(f"/files/{quote(name, safe='')}?" + urlencode({"v": "é'"}), 60)
    with (
        serve(file_app(mode, links), mode=mode, access_log=AccessLogConfig(enabled=True)) as srv,
        SyncClient(config=ClientConfig(trust_env=False, http_version=version), base_url=srv.url()) as client,
    ):
        assert client.get(link).text == name + "é'"
        head = client.head(link)
        assert (head.status_code, head.content) == (200, b"")
        for method in ("POST", "PUT", "DELETE", "OPTIONS"):
            assert client.request(method, link).status_code == 403, method
        assert client.get(link.replace("/files/a", "/files/b")).status_code == 403
        assert client.get("/files/a").status_code == 403
        clock.now += 60
        for method in ("GET", "HEAD"):
            assert client.request(method, link).status_code == 403
    messages = [r.getMessage() for r in caplog.records if r.name.startswith("wirehawk")]
    assert "Refused signed link for GET /files/{name}: expired" in messages
    assert "Refused signed link for POST /files/{name}: only GET and HEAD are allowed" in messages
    assert any(m.startswith('127.0.0.1 "GET /files/') for m in messages)  # the access log
    assert not any("link_signature" in m or link[-43:] in m for m in messages)


@modes
def test_a_link_as_an_alternative_to_a_login(serve, mode: ExecutionMode, clock: Clock) -> None:
    links = SignedLinks(KEY, clock=clock)
    link = links.sign("/either", 60)
    ann = {"X-Test-User": "ann"}
    with (
        serve(file_app(mode, links), mode=mode) as srv,
        SyncClient(config=CFG, base_url=srv.url()) as client,
    ):
        assert client.get(link).text == "link"
        assert client.get("/either").status_code == 401
        assert client.post("/either", headers=ann).text == "ann"
        assert client.post(link).status_code == 401
        clock.now += 60
        assert client.get(link).status_code == 401
        assert client.get(link, headers=ann).text == "ann"


@modes
def test_a_websocket_handshake_is_refused(serve, mode: ExecutionMode, clock: Clock) -> None:
    links = SignedLinks(KEY, clock=clock)
    app = Application()
    if mode is ExecutionMode.AUTO:

        @app.websocket("/ws")
        async def ws(request: AsyncRequest) -> None:
            links.check(request)
            await request.websocket()
    else:

        @app.websocket("/ws")
        def sync_ws(request: SyncRequest) -> None:
            links.check(request)
            request.websocket()

    with (
        serve(app, mode=mode) as srv,
        SyncClient(config=CFG, base_url=srv.url()) as client,
        pytest.raises(WebSocketHandshakeError, match="403"),
        client.websocket(links.sign("/ws", 60)),
    ):
        pytest.fail("connected")
