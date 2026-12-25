"""``networks``, of a route or the application, and ``signed``: the network, then the link, then the login."""

from __future__ import annotations

import functools
import logging
from collections.abc import Callable
from dataclasses import dataclass
from ipaddress import IPv4Network
from typing import Any

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.exceptions import WebSocketHandshakeError
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncView,
    AuthConfig,
    AuthPolicy,
    CORSConfig,
    ExecutionMode,
    NetworkList,
    Request,
    RequestKey,
    Response,
    RouteTableDef,
    SecurityEvent,
    SecurityEventKind,
    SecurityEventReason,
    ServerConfig,
    SignedLinks,
    StreamResponse,
    SyncRequest,
    SyncView,
)

AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)
H2 = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_2)
LAN = ("192.168.0.0/16",)
#: The test client connects from 127.0.0.1, which is the proxy.
PROXIED = ServerConfig(trusted_proxies=["127.0.0.1"])
ANYWHERE = ("0.0.0.0/0", "::/0")
INSIDE, OUTSIDE = {"X-Forwarded-For": "192.168.1.20"}, {"X-Forwarded-For": "203.0.113.7"}
ANN, BOB = {"X-Test-User": "ann"}, {"X-Test-User": "bob"}
APP = "https://app.example"
USER = RequestKey("user", str)


class RecordingLinks(SignedLinks):
    """Writes each check to ``steps``."""

    __slots__ = ("steps",)

    def __init__(self, steps: list[str]) -> None:
        super().__init__(bytes(range(32)))  # a synthetic key, for these tests only
        self.steps = steps

    def check(self, request: Request) -> None:
        self.steps.append("link")
        super().check(request)


@dataclass(frozen=True)
class Form:
    mode: ExecutionMode
    async_handler: bool
    middleware: bool = False


forms = pytest.mark.parametrize(
    "form",
    [
        pytest.param(Form(AUTO, True), id="auto-async"),
        pytest.param(Form(AUTO, False), id="auto-sync"),
        pytest.param(Form(AUTO, True, True), id="auto-async-middleware"),
        pytest.param(Form(AUTO, False, True), id="auto-sync-middleware"),
        pytest.param(Form(THREADED, False), id="threaded"),
        pytest.param(Form(THREADED, False, True), id="threaded-middleware"),
    ],
)


#: Whose networks they are.
sources = pytest.mark.parametrize(
    ("default", "own"), [pytest.param(None, LAN, id="route"), pytest.param(LAN, None, id="application")]
)


@pytest.fixture
def steps() -> list[str]:
    """What ran, in order."""
    return []


@pytest.fixture
def links(steps: list[str]) -> RecordingLinks:
    return RecordingLinks(steps)


async def async_pass(request: AsyncRequest, handler: Any) -> StreamResponse:
    response: StreamResponse = await handler(request)
    return response


def sync_pass(request: SyncRequest, handler: Any) -> StreamResponse:
    response: StreamResponse = handler(request)
    return response


def as_async(function: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(function)
    async def call(*args: Any) -> Any:
        return function(*args)

    return call


def make_app(form: Form, **options: Any) -> Application:
    middlewares = [sync_pass if form.mode is THREADED else async_pass] if form.middleware else []
    return Application(middlewares=middlewares, **{"config": PROXIED, **options})


def make_handler(form: Form, steps: list[str]) -> Any:
    def run(request: Request) -> Response:
        steps.append("handler")
        return Response(text=request.get(USER) or "anonymous")

    return as_async(run) if form.async_handler else run


def login(steps: list[str], *, is_async: bool) -> AuthConfig[str]:
    """Knows ann, who may do everything, and bob."""

    def verify(request: Request) -> str | None:
        steps.append("verify")
        return request.headers.get("x-test-user")

    def authorize(request: Request, user: str, permissions: frozenset[str]) -> bool:
        steps.append("authorize")
        return user == "ann"

    wrap = as_async if is_async else lambda function: function
    return AuthConfig(principal=USER, verify=wrap(verify), authorize=wrap(authorize), challenges=["Test"])


# ------------------------------------------------------------------ the order
@forms
@pytest.mark.parametrize("policy", [AuthPolicy.PUBLIC, AuthPolicy.REQUIRED])
@pytest.mark.parametrize("cfg", [CFG, H2], ids=["h1", "h2"])
def test_without_an_auth_config(serve, form, policy, cfg, steps, links) -> None:
    app = make_app(form)
    app.get("/a", auth_policy=policy, networks=LAN, signed=links)(make_handler(form, steps))
    link = links.sign("/a", 60)
    with serve(app, mode=form.mode) as srv, SyncClient(config=cfg, base_url=srv.url()) as c:
        for method in ("GET", "HEAD"):
            for headers, target, status, ran in (
                (OUTSIDE, "/a", 403, []),
                (OUTSIDE, link, 403, []),  # a link opens no other network, and isn't even looked at
                (INSIDE, "/a", 403, ["link"]),  # the network replaces no link
                (INSIDE, link + "0", 403, ["link"]),
                (INSIDE, link, 200, ["link", "handler"]),
            ):
                steps.clear()
                assert c.request(method, target, headers=headers).status_code == status
                assert steps == ran


@forms
@pytest.mark.parametrize("async_auth", [True, False], ids=["async-auth", "sync-auth"])
def test_with_a_login_and_permissions(serve, form, async_auth, steps, links) -> None:
    if async_auth and form.mode is THREADED:
        pytest.skip("threaded mode needs plain functions")
    app, handler = make_app(form, auth=login(steps, is_async=async_auth)), make_handler(form, steps)
    app.get("/public", auth_policy=AuthPolicy.PUBLIC, networks=LAN, signed=links)(handler)
    app.get("/login", networks=LAN, signed=links)(handler)
    app.get("/admin", permissions=["admin"], networks=LAN, signed=links)(handler)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:

        def get(target: str, *headers: dict[str, str]) -> tuple[int, list[str]]:
            steps.clear()
            r = c.get(target, headers={k: v for h in headers for k, v in h.items()})
            assert ("www-authenticate" in r.headers) == (r.status_code == 401)
            return r.status_code, list(steps)

        for path in ("/public", "/login", "/admin"):
            assert get(links.sign(path, 60), OUTSIDE, ANN) == (403, [])
            assert get(path, OUTSIDE) == (403, [])
            assert get(path, INSIDE, ANN) == (403, ["link"])
        assert get(links.sign("/public", 60), INSIDE) == (200, ["link", "handler"])
        link = links.sign("/login", 60)
        assert get(link, INSIDE) == (401, ["link", "verify"])
        assert get(link, INSIDE, BOB) == (200, ["link", "verify", "handler"])
        link = links.sign("/admin", 60)
        assert get(link, INSIDE) == (401, ["link", "verify"])
        assert get(link, INSIDE, BOB) == (403, ["link", "verify", "authorize"])
        assert get(link, INSIDE, ANN) == (200, ["link", "verify", "authorize", "handler"])


@forms
def test_each_option_alone_on_the_same_application(serve, form, steps, links) -> None:
    app, handler = make_app(form), make_handler(form, steps)
    app.get("/network", networks=LAN)(handler)
    app.get("/link", signed=links)(handler)
    app.get("/open")(handler)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        for headers, target, status, ran in (
            (OUTSIDE, "/network", 403, []),
            (INSIDE, "/network", 200, ["handler"]),
            (OUTSIDE, "/link", 403, ["link"]),
            (OUTSIDE, links.sign("/link", 60), 200, ["link", "handler"]),
            (OUTSIDE, "/open", 200, ["handler"]),
        ):
            steps.clear()
            assert c.get(target, headers=headers).status_code == status
            assert steps == ran


# ------------------------------------------------------------------ the networks of the application
@forms
@pytest.mark.parametrize("shared", [False, True], ids=["static", "NetworkList"])
@pytest.mark.parametrize("cfg", [CFG, H2], ids=["h1", "h2"])
def test_the_default_comes_before_the_link(serve, form, shared, cfg, steps, links) -> None:
    """Without an ``AuthConfig``, where only the networks or the link keep a handler off the direct path."""
    events: list[SecurityEvent] = []
    app = make_app(form, networks=NetworkList(LAN) if shared else LAN, on_security_event=events.append)
    handler = make_handler(form, steps)
    app.get("/signed", signed=links)(handler)
    app.get("/public", auth_policy=AuthPolicy.PUBLIC, signed=links)(handler)
    app.get("/anywhere", networks=ANYWHERE, signed=links)(handler)
    app.get("/other", networks=["203.0.113.0/24"], signed=links)(handler)
    app.get("/plain")(handler)
    allowed = ["link", "handler"]
    with serve(app, mode=form.mode) as srv, SyncClient(config=cfg, base_url=srv.url()) as c:
        for headers, path, link_first, ran in (
            (OUTSIDE, "/signed", [], []),
            (OUTSIDE, "/public", [], []),
            (INSIDE, "/signed", ["link"], allowed),
            (INSIDE, "/public", ["link"], allowed),
            (OUTSIDE, "/anywhere", ["link"], allowed),  # opens the network, not the link
            (OUTSIDE, "/other", ["link"], allowed),  # the route's networks replace the default
            (INSIDE, "/other", [], []),
            (OUTSIDE, "/plain", [], []),
        ):
            outside = [(SecurityEventKind.NETWORK, SecurityEventReason.OUTSIDE_NETWORKS, path)]
            no_link = [(SecurityEventKind.SIGNED_LINK, SecurityEventReason.INVALID_LINK, path)]
            for method in ("GET", "HEAD"):
                for target, status, expected, refused in (
                    (path, 403, link_first, no_link if link_first else outside),
                    (links.sign(path, 60), 200 if ran else 403, ran, [] if ran else outside),
                ):
                    steps.clear()
                    events.clear()
                    assert c.request(method, target, headers=headers).status_code == status
                    assert steps == expected
                    assert [(e.kind, e.reason, e.route) for e in events] == refused
        steps.clear()
        assert c.get("/plain", headers=INSIDE).status_code == 200
        assert steps == ["handler"]


@forms
@pytest.mark.parametrize("async_auth", [True, False], ids=["async-auth", "sync-auth"])
def test_the_default_comes_before_the_link_and_the_login(serve, form, async_auth, steps, links) -> None:
    if async_auth and form.mode is THREADED:
        pytest.skip("threaded mode needs plain functions")
    events: list[SecurityEvent] = []
    auth = login(steps, is_async=async_auth)
    app = make_app(form, networks=NetworkList(LAN), auth=auth, on_security_event=events.append)
    handler = make_handler(form, steps)
    app.get("/public", auth_policy=AuthPolicy.PUBLIC, signed=links)(handler)
    app.get("/admin", permissions=["admin"], signed=links)(handler)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:

        def get(target: str, *headers: dict[str, str]) -> tuple[int, list[str], list[SecurityEventReason]]:
            steps.clear()
            events.clear()
            r = c.get(target, headers={k: v for h in headers for k, v in h.items()})
            return r.status_code, list(steps), [e.reason for e in events]

        for path in ("/public", "/admin"):
            for target in (path, links.sign(path, 60)):
                assert get(target, OUTSIDE, ANN) == (403, [], [SecurityEventReason.OUTSIDE_NETWORKS])
            assert get(path, INSIDE, ANN) == (403, ["link"], [SecurityEventReason.INVALID_LINK])
        assert get(links.sign("/public", 60), INSIDE) == (200, ["link", "handler"], [])
        link = links.sign("/admin", 60)
        assert get(link, INSIDE) == (401, ["link", "verify"], [SecurityEventReason.UNAUTHENTICATED])
        assert get(link, INSIDE, BOB) == (
            403,
            ["link", "verify", "authorize"],
            [SecurityEventReason.VERIFIED, SecurityEventReason.FORBIDDEN],
        )
        assert get(link, INSIDE, ANN) == (
            200,
            ["link", "verify", "authorize", "handler"],
            [SecurityEventReason.VERIFIED, SecurityEventReason.PERMITTED],
        )


@forms
@pytest.mark.parametrize("policy", [AuthPolicy.PUBLIC, AuthPolicy.REQUIRED])
def test_replaced_networks_apply_to_signed_routes(serve, form, policy, steps, links) -> None:
    """The same link, while the list of the application and of a route changes."""
    default, own = NetworkList(), NetworkList(LAN)
    app = make_app(form, networks=default, auth=login(steps, is_async=form.async_handler))
    handler = make_handler(form, steps)
    app.get("/default", auth_policy=policy, signed=links)(handler)
    app.get("/own", auth_policy=policy, networks=own, signed=links)(handler)
    ran = ["link", "handler"] if policy is AuthPolicy.PUBLIC else ["link", "verify", "handler"]
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:

        def check(path: str, passes: bool) -> None:
            for target, status, expected in (
                (signed[path], 200 if passes else 403, ran if passes else []),
                (path, 403, ["link"] if passes else []),
            ):
                steps.clear()
                assert c.get(target, headers=INSIDE | ANN).status_code == status
                assert steps == expected

        signed = {path: links.sign(path, 60) for path in ("/default", "/own")}
        check("/default", False)  # empty: nobody
        check("/own", True)
        default.replace(LAN)
        own.replace(["10.0.0.0/8"])
        check("/default", True)
        check("/own", False)
        with pytest.raises(ValueError, match="networks"):
            own.replace([*LAN, "10.0.0.1/8"])
        check("/own", False)  # a bad replacement opens nothing
        own.replace(ANYWHERE)
        default.replace([])
        check("/default", False)
        check("/own", True)


@forms
def test_an_unlisted_proxy_is_warned_about_before_the_link(serve, caplog, form, steps, links) -> None:
    """The proxy passes for its clients, which a missing link must not hide."""
    nets = NetworkList()
    app = make_app(form, networks=nets, config=ServerConfig())
    app.get("/a", auth_policy=AuthPolicy.PUBLIC, signed=links)(make_handler(form, steps))
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:

        def warnings() -> list[str]:
            return [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]

        assert c.get(links.sign("/a", 60), headers=OUTSIDE).status_code == 403
        assert (steps, warnings()) == ([], [])  # refused by the network: nothing to warn about
        nets.replace(["127.0.0.0/8"])
        assert c.get("/a", headers=OUTSIDE).status_code == 403
        assert steps == ["link"]
        (line,) = warnings()
        assert line.startswith("Let a request from 127.0.0.1 pass a networks check")


# ------------------------------------------------------------------ every kind of route
class AsyncPage(AsyncView):
    async def get(self) -> Response:
        return Response(text="page")


class SyncPage(SyncView):
    def get(self) -> Response:
        return Response(text="page")


@forms
@sources
def test_views_and_static_files(serve, form, default, own, steps, links, tmp_path) -> None:
    (tmp_path / "a.txt").write_text("content")
    app = make_app(form, networks=default)
    app.add_view("/page", AsyncPage if form.async_handler else SyncPage, networks=own, signed=links)
    app.add_static("/files", tmp_path, networks=own, signed=links)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.post("/page", headers=OUTSIDE).status_code == 403
        assert c.post("/page", headers=INSIDE).status_code == 405  # as without a view, before the link
        for target in ("/page", "/files/a.txt", "/files/missing"):
            assert c.get(links.sign(target, 60), headers=OUTSIDE).status_code == 403
        assert steps == []
        for target in ("/page", "/files/a.txt", "/files/missing"):
            assert c.get(target, headers=INSIDE).status_code == 403
        assert steps == ["link"] * 3
        assert c.get(links.sign("/page", 60), headers=INSIDE).text == "page"
        assert c.get(links.sign("/files/a.txt", 60), headers=INSIDE).text == "content"
        assert c.get(links.sign("/files/missing", 60), headers=INSIDE).status_code == 404


@forms
@sources
def test_websocket_handshakes_and_preflights(serve, form, default, own, steps, links) -> None:
    app = make_app(form, networks=default, cors=CORSConfig(allowed_origins=[APP]))
    app.get("/a", networks=own, signed=links)(make_handler(form, steps))
    link = links.sign("/a", 60)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        for headers, ran in ((OUTSIDE, []), (INSIDE, ["link"])):  # a link opens no WebSocket
            steps.clear()
            with pytest.raises(WebSocketHandshakeError, match="403"):
                c.websocket(link, headers=headers)
            assert steps == ran
        steps.clear()
        preflight = {"Origin": APP, "Access-Control-Request-Method": "GET"}
        assert c.request("OPTIONS", "/a", headers=preflight | OUTSIDE).status_code == 204
        refused = c.get(link, headers={"Origin": APP} | OUTSIDE)
        assert (refused.status_code, refused.headers["access-control-allow-origin"]) == (403, APP)
        assert steps == []


# ------------------------------------------------------------------ registration
def test_every_registration_keeps_both_options(links) -> None:
    def handler(request: SyncRequest) -> Response:
        return Response()

    routes = RouteTableDef()
    routes.get("/table", networks=LAN, signed=links)(handler)
    routes.view("/table-view", networks=LAN, signed=links)(AsyncPage)
    app = Application()
    app.add_routes(routes)
    app.get("/get", networks=LAN, signed=links)(handler)
    app.add_route("GET", "/add-route", handler, networks=LAN, signed=links)
    app.add_view("/add-view", SyncPage, networks=LAN, signed=links)
    app.add_static("/static", ".", networks=LAN, signed=links)
    app.router.add_route("GET", "/router", handler, networks=LAN, signed=links)
    app.router.add_view("/router-view", SyncPage, networks=LAN, signed=links)
    assert len(app.router) == 8
    assert all((r.networks, r.signed) == ((IPv4Network(LAN[0]),), links) for r in app.router)
