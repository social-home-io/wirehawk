"""``SignedLinks``: expiring links for GET and HEAD, the same in both execution modes."""

from __future__ import annotations

import asyncio
import functools
import gc
import hmac
import logging
import math
import time
from base64 import urlsafe_b64encode
from collections.abc import Callable
from typing import Any
from urllib.parse import quote, urlencode

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.exceptions import WebSocketHandshakeError, WirehawkError
from wirehawk.testing import make_mocked_async_request, make_mocked_sync_request
from wirehawk.web import (
    AccessLogConfig,
    ActiveRequests,
    Application,
    AsyncRequest,
    AsyncStreamResponse,
    AuthConfig,
    AuthPolicy,
    ExecutionMode,
    HTTPForbidden,
    Request,
    RequestKey,
    Response,
    SignedLinks,
    SyncRequest,
    SyncStreamResponse,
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


# ---------------------------------------------------------------- subject
def with_subjects(clock: Clock, *valid: str) -> SignedLinks:
    return SignedLinks(KEY, clock=clock, check_subject=lambda request, subject: subject in valid)


@pytest.mark.parametrize("target", ["/a", "/a?v=1", "/a?next=/b?link_x=1"])
@pytest.mark.parametrize("subject", ["ann", "a b&c=d/é?#%25+'\n", "link_expires=1", ".", "0"])
def test_subject(clock: Clock, make: Callable[..., Request], target: str, subject: str) -> None:
    asked: list[tuple[Request, str]] = []
    valid = True

    def check(request: Request, subject: str) -> bool:
        asked.append((request, subject))
        return valid

    links = SignedLinks(KEY, clock=clock, check_subject=check)
    link = links.sign(target, 60, subject=subject)
    assert link.startswith(target + ("&" if "?" in target else "?") + "link_subject=")
    request = make("GET", link)
    assert links.is_valid(request)
    links.check(request)
    assert asked == [(request, subject)] * 2
    valid = False
    assert not links.is_valid(request)
    with pytest.raises(HTTPForbidden):
        links.check(request)
    assert links.subject(request) == subject  # doesn't ask
    assert len(asked) == 4


def test_a_subject_that_nothing_checks_is_refused(
    links: SignedLinks, clock: Clock, make: Callable[..., Request]
) -> None:
    """Otherwise a forgotten check_subject would keep the links of ended sessions alive."""
    request = make("GET", links.sign("/a", 60, subject="ann"))
    assert not links.is_valid(request)
    with pytest.raises(HTTPForbidden):
        links.check(request)
    assert links.subject(request) == "ann"  # for a check of the handler's own


def test_a_link_without_a_subject_is_not_asked_about(clock: Clock, make: Callable[..., Request]) -> None:
    links = with_subjects(clock)
    request = make("GET", links.sign("/a", 60))
    assert links.is_valid(request)
    assert links.subject(request) is None


@pytest.mark.parametrize(
    "change",
    [
        lambda link: link.replace("=ann", "=bob"),
        lambda link: link.replace("=ann", "=%61nn"),
        lambda link: link.replace("=ann", "="),
        lambda link: link.replace("link_subject=ann&", ""),
        lambda link: link.replace("link_subject=ann&", "link_subject=ann&link_subject=bob&"),
        lambda link: link.replace("link_subject", "link%5Fsubject"),
        lambda link: link.replace("&link_expires", "&x=1&link_expires"),
        lambda link: link + "&link_subject=bob",
    ],
)
def test_a_changed_subject(clock: Clock, make: Callable[..., Request], change: Callable[[str], str]) -> None:
    links = with_subjects(clock, "ann", "bob", "")
    link = links.sign("/a", 60, subject="ann")
    request = make("GET", change(link))
    assert change(link) != link
    assert links.is_valid(make("GET", link))
    assert not links.is_valid(request)
    assert links.subject(request) is None


def test_the_subject_of_an_invalid_link_is_not_told(clock: Clock, make: Callable[..., Request]) -> None:
    """And check_subject isn't asked about it: what it does may cost something."""

    def check(request: Request, subject: str) -> bool:
        raise AssertionError("asked")

    links = SignedLinks(KEY, clock=clock, check_subject=check)
    link = links.sign("/a", 60, subject="ann")
    refused = [make("POST", link), make("GET", link, WS_HEADERS), make("GET", link[:-43] + "A" * 43), make("GET", "/a")]
    clock.now += 60
    for request in (*refused, make("GET", link)):
        assert links.subject(request) is None
        assert not links.is_valid(request)


@pytest.mark.parametrize("subject", [7, b"ann", True])
def test_subject_type(links: SignedLinks, subject: Any) -> None:
    with pytest.raises(TypeError, match="subject must be a str or None"):
        links.sign("/a", 60, subject=subject)


@pytest.mark.parametrize("subject", ["", "\ud800"])
def test_subject_value(links: SignedLinks, subject: str) -> None:
    """An empty one is an id that is missing, not a link without a subject."""
    with pytest.raises(ValueError, match="subject"):
        links.sign("/a", 60, subject=subject)


@pytest.mark.parametrize("name", ["link_subject", "link%5Fsubject"])
def test_the_target_has_no_subject_of_its_own(links: SignedLinks, name: str) -> None:
    with pytest.raises(ValueError, match="link_subject"):
        links.sign(f"/a?{name}=ann", 60)


@pytest.mark.parametrize("target", ["/a?next=/b?link_subject=ann", "/a/link_subject=ann", "/a?xlink_subject=ann"])
def test_what_only_looks_like_a_subject(clock: Clock, make: Callable[..., Request], target: str) -> None:
    """Such a value may come from a client, who must not choose the subject with it."""
    links = with_subjects(clock)
    request = make("GET", links.sign(target, 60))
    assert links.subject(request) is None
    assert links.is_valid(request)
    assert links.subject(make("GET", links.sign(target, 60, subject="bob"))) == "bob"


@pytest.mark.parametrize("target", ["/a?link_subject=ann", "/a?x=1&link_subject=ann", "/a?link_subject="])
def test_a_link_from_before_there_were_subjects_has_none(
    clock: Clock, make: Callable[..., Request], target: str
) -> None:
    """``sign()`` once took a target with this parameter, whose value may be a client's: it must not count now."""
    signed = f"{target}&link_expires=1060"
    digest = hmac.digest(KEY, b"wirehawk signed link 1\n" + signed.encode(), "sha256")
    signature = urlsafe_b64encode(digest).rstrip(b"=").decode()
    links = with_subjects(clock, "ann", "")
    request = make("GET", f"{signed}&link_signature={signature}")
    assert links.subject(request) is None
    assert not links.is_valid(request)


def test_known_signature_with_a_subject(links: SignedLinks) -> None:
    """Stable as well. Computed with ``openssl dgst``."""
    assert links.sign("/files/a?v=1", 60, subject="s 1") == (
        "/files/a?v=1&link_subject=s%201&link_expires=1060&link_signature=2jcuP7nRr-1W2cLA74gTQ7wjp1IAwqKb6vo4VAazJhA"
    )


class Later:
    async def __call__(self, request: AsyncRequest, subject: str) -> bool:
        raise AssertionError("asked")


#: What counts as an ``async def``.
ASYNC_CHECKS = [Later(), Later().__call__, functools.partial(Later().__call__)]


def test_check_subject_must_be_callable() -> None:
    with pytest.raises(TypeError, match="check_subject must be callable"):
        SignedLinks(KEY, check_subject="ann")  # type: ignore[arg-type]


@pytest.mark.filterwarnings("error")
@pytest.mark.parametrize("check", ASYNC_CHECKS)
@pytest.mark.parametrize("target", ["with", "without", "none"])
def test_plain_methods_cannot_ask_an_async_check(
    clock: Clock, make: Callable[..., Request], check: Any, target: str
) -> None:
    """The error comes with every link, so that it shows in the first test of a handler."""
    links = SignedLinks(KEY, clock=clock, check_subject=check)
    with_subject = links.sign("/a", 60, subject="ann")
    request = make("GET", {"with": with_subject, "without": links.sign("/a", 60), "none": "/a"}[target])
    for method in (links.is_valid, links.check):
        with pytest.raises(TypeError, match=r"check_subject is an async def.*signed=.*subject\(\)"):
            method(request)
    assert links.subject(request) == ("ann" if target == "with" else None)  # doesn't ask


def test_overrides_need_a_plain_check() -> None:
    """A route awaits an async one past ``check()`` and ``is_valid()``: what an override adds would not count."""

    class OnlyTLS(SignedLinks):
        def is_valid(self, request: Request) -> bool:
            return request.secure and super().is_valid(request)

    class Counted(SignedLinks):
        def check(self, request: Request) -> None:
            super().check(request)

    class Named(SignedLinks):
        name = "files"

    for cls in (OnlyTLS, Counted):
        cls(KEY, check_subject=lambda request, subject: True)
        with pytest.raises(TypeError, match=rf"{cls.__name__} overrides.*plain def"):
            cls(KEY, check_subject=Later())
    Named(KEY, check_subject=Later())


@pytest.mark.parametrize("answer", [None, "ann", 1, object()])
def test_only_a_bool_is_an_answer(clock: Clock, make: Callable[..., Request], answer: Any) -> None:
    """A coroutine, for example, is true, and would let everybody in."""
    links = SignedLinks(KEY, clock=clock, check_subject=lambda request, subject: answer)
    with pytest.raises(TypeError, match="check_subject must return a bool"):
        links.is_valid(make("GET", links.sign("/a", 60, subject="ann")))


@pytest.mark.filterwarnings("error")
def test_a_coroutine_is_no_answer(clock: Clock, make: Callable[..., Request]) -> None:
    """Only the call shows it here. There is no warning that it was never awaited: the error says it all."""

    async def later() -> bool:
        return False

    links = SignedLinks(KEY, clock=clock, check_subject=lambda request, subject: later())  # type: ignore[arg-type, return-value]
    with pytest.raises(TypeError, match="check_subject must return a bool, not coroutine"):
        links.is_valid(make("GET", links.sign("/a", 60, subject="ann")))
    gc.collect()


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
    caplog.clear()
    link = links.sign("/files/secret-name", 60, subject="hidden-subject")
    links.is_valid(make("GET", link))
    with_subjects(clock).is_valid(make("GET", link))
    assert [r.getMessage() for r in caplog.records] == [
        "Refused signed link for GET (no route): it has a subject, and there is no check_subject",
        "Refused signed link for GET (no route): check_subject refused its subject",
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
@pytest.mark.parametrize("version", [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2])
def test_a_route_ends_its_links_and_downloads_with_the_session(
    serve, mode: ExecutionMode, version: HTTPVersion, clock: Clock
) -> None:
    """``check_subject`` gets the request, so that ActiveRequests knows what a link has running."""
    sessions = {"s1", "s2"}
    active = ActiveRequests()

    def check(request: Request, session: str) -> bool:
        active.add(request, session)
        return session in sessions

    links = SignedLinks(KEY, clock=clock, check_subject=check)
    app = Application()
    if mode is ExecutionMode.AUTO:

        @app.get("/feed", signed=links)
        async def feed(request: AsyncRequest) -> AsyncStreamResponse:
            response = AsyncStreamResponse()
            await response.prepare(request)
            await response.write(b"x")
            while not request.disconnected:
                await asyncio.sleep(0.01)
            return response
    else:

        @app.get("/feed", signed=links)
        def sync_feed(request: SyncRequest) -> SyncStreamResponse:
            response = SyncStreamResponse()
            response.prepare(request)
            response.write(b"x")
            while not request.disconnected:
                time.sleep(0.01)
            return response

    config = ClientConfig(trust_env=False, http_version=version)
    with (
        serve(app, mode=mode) as srv,
        SyncClient(config=config, base_url=srv.url()) as client,
        client.stream("GET", links.sign("/feed", 60, subject="s1")) as first,
        client.stream("GET", links.sign("/feed", 60, subject="s2")) as second,
    ):
        chunks = first.iter_bytes()
        assert next(chunks) == b"x"
        assert next(second.iter_bytes()) == b"x"
        sessions.remove("s1")
        assert active.close("s1") == 1
        with pytest.raises(WirehawkError):
            next(chunks)
        assert client.get(links.sign("/feed", 60, subject="s1")).status_code == 403
        assert active.count("s2") == 1


@modes
def test_a_check_that_fails_lets_nobody_in(serve, mode: ExecutionMode, clock: Clock) -> None:
    ran: list[str] = []

    def check(request: Request, subject: str) -> bool:
        raise RuntimeError("the session store is broken")

    links = SignedLinks(KEY, clock=clock, check_subject=check)
    app = Application()

    @app.get("/sync", signed=links)
    def sync_handler(request: SyncRequest) -> Response:
        ran.append("sync")
        return Response()

    if mode is ExecutionMode.AUTO:

        @app.get("/async", signed=links)
        async def async_handler(request: AsyncRequest) -> Response:
            ran.append("async")
            return Response()

    with serve(app, mode=mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as client:
        for path in ("/sync", "/async") if mode is ExecutionMode.AUTO else ("/sync",):
            assert client.get(links.sign(path, 60, subject="ann")).status_code == 500
    assert not ran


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
