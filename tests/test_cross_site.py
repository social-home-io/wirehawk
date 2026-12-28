"""The guard against requests that other sites make a browser send, the same in both execution modes."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import FrozenInstanceError
from typing import Any

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.testing import make_mocked_async_request, make_mocked_sync_request
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncView,
    AuthConfig,
    BanList,
    CORSConfig,
    CrossSite,
    CrossSiteConfig,
    ExecutionMode,
    HardenedServerConfig,
    LoginCredentials,
    LoginProtection,
    RateLimiter,
    Request,
    RequestKey,
    Response,
    Route,
    RouteTableDef,
    SecurityEventKind,
    SecurityEventOutcome,
    SecurityEventReason,
    ServerConfig,
    SyncRequest,
    SyncView,
)
from wirehawk.web._dispatch import ThreadedDispatcher
from wirehawk.web.routing import RouteDef, RouteMatch

AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)
H2 = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_2)
OWN, ADMIN, EVIL = "https://app.example", "https://admin.example", "https://evil.example"
GUARD = CrossSiteConfig(trusted_origins=[ADMIN])
PUBLIC = ServerConfig(public_origin=OWN)
FOREIGN = {"Origin": EVIL, "Sec-Fetch-Site": "cross-site"}
USER = RequestKey("user", str)

forms = pytest.mark.parametrize(
    ("mode", "is_async"),
    [
        pytest.param(AUTO, True, id="auto-async"),
        pytest.param(AUTO, False, id="auto-sync"),
        pytest.param(THREADED, False, id="threaded"),
    ],
)
makers = pytest.mark.parametrize("make", [make_mocked_async_request, make_mocked_sync_request], ids=["async", "sync"])


def handler_of(is_async: bool, run: Callable[[Request], Response]) -> Any:
    async def async_handler(request: AsyncRequest) -> Response:
        return run(request)

    def sync_handler(request: SyncRequest) -> Response:
        return run(request)

    return async_handler if is_async else sync_handler


def ok(request: Request) -> Response:
    return Response(text="ok")


def passes(make: Any, app: Application, headers: Any, method: str = "POST", **options: Any) -> bool:
    """Whether the dispatcher lets the request go on, without a server."""
    route = Route(method, "/", ok, **options)
    request = make(method, "/", headers, app=app)
    refused = ThreadedDispatcher(app).barred(request, RouteMatch(route, {}))
    assert refused is None or refused.status == 403
    return refused is None


# ------------------------------------------------------------------ the decision
@makers
@pytest.mark.parametrize(
    ("headers", "allowed"),
    [
        # Not a current browser
        ([], True),
        ([("Cookie", "sid=1")], True),
        # The browser says where the request comes from.
        ([("Sec-Fetch-Site", "same-origin"), ("Origin", OWN)], True),
        ([("Sec-Fetch-Site", "same-origin")], True),
        ([("Sec-Fetch-Site", "same-origin"), ("Origin", "null")], True),  # a form under "no-referrer"
        ([("Sec-Fetch-Site", "none")], True),  # the user, not a page
        ([("Sec-Fetch-Site", "cross-site")], False),
        ([("Sec-Fetch-Site", "same-site")], False),
        ([("Sec-Fetch-Site", "cross-site"), ("Origin", EVIL)], False),
        ([("Sec-Fetch-Site", "same-site"), ("Origin", "https://other.app.example")], False),
        ([("Sec-Fetch-Site", "cross-site"), ("Origin", "null")], False),
        ([("Sec-Fetch-Site", "cross-site"), ("Origin", ADMIN)], True),
        ([("Sec-Fetch-Site", "same-site"), ("Origin", ADMIN)], True),
        # Values that no browser sends prove nothing.
        ([("Sec-Fetch-Site", "")], False),
        ([("Sec-Fetch-Site", "SAME-ORIGIN")], False),
        ([("Sec-Fetch-Site", "same-origin, cross-site")], False),
        ([("Sec-Fetch-Site", "same-origin"), ("Sec-Fetch-Site", "cross-site")], False),
        ([("Sec-Fetch-Site", "same-origin"), ("Sec-Fetch-Site", "same-origin")], False),
        # Older browsers, and all of them on plain HTTP
        ([("Origin", OWN)], True),
        ([("Origin", ADMIN)], True),
        ([("Origin", EVIL)], False),
        ([("Origin", "null")], False),
        ([("Origin", "")], False),
        ([("Origin", "http://app.example")], False),
        ([("Origin", "https://app.example:8443")], False),
        ([("Origin", "https://app.example.evil.example")], False),
        ([("Origin", "https://admin.example/")], False),
        ([("Origin", OWN), ("Origin", OWN)], False),
        ([("Origin", ADMIN), ("Origin", EVIL)], False),
        ([("Origin", f"{ADMIN}, {EVIL}")], False),
    ],
)
def test_where_a_request_comes_from(make, headers, allowed) -> None:
    assert passes(make, Application(config=PUBLIC, cross_site=GUARD), headers) is allowed


@makers
@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "PURGE"])
def test_methods_that_may_change_something_are_checked(make, method) -> None:
    app = Application(config=PUBLIC, cross_site=GUARD)
    assert not passes(make, app, FOREIGN, method)
    assert passes(make, app, {"Sec-Fetch-Site": "same-origin"}, method)


@makers
@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS", "TRACE", "CONNECT"])
def test_safe_methods_and_tunnels_are_not(make, method) -> None:
    assert passes(make, Application(config=PUBLIC, cross_site=GUARD), FOREIGN, method)


@makers
@pytest.mark.parametrize(
    ("host", "origin", "allowed"),
    [
        ("app.example", "http://app.example", True),
        ("app.example:80", "http://app.example", True),
        ("APP.example", "http://app.example", True),
        ("app.example:8080", "http://app.example:8080", True),
        ("[::1]:8080", "http://[::1]:8080", True),
        ("app.example:8080", "http://app.example", False),
        ("app.example", "https://app.example", False),  # TLS ends at a proxy: needs public_origin or forwarded_origin
        ("other.example", "http://app.example", False),
        ("bad host", "http://bad host", False),  # no valid origin of its own to compare with, and no error
    ],
)
def test_without_a_public_origin_the_host_is_compared(make, host, origin, allowed) -> None:
    assert passes(make, Application(cross_site=GUARD), {"Host": host, "Origin": origin}) is allowed


@makers
def test_only_a_public_origin_stops_a_site_that_resolves_to_the_server(make) -> None:
    """DNS rebinding over plain HTTP: the page names itself in both fields, and there is no ``Sec-Fetch-Site``."""
    rebound = {"Host": "evil.example:8080", "Origin": "http://evil.example:8080"}
    assert passes(make, Application(cross_site=CrossSiteConfig()), rebound)  # as the documentation warns
    config = ServerConfig(public_origin="http://192.168.1.5:8080")
    app = Application(config=config, cross_site=CrossSiteConfig(trusted_origins=["http://hub.local:8080"]))
    assert not passes(make, app, rebound)
    for origin in ("http://192.168.1.5:8080", "http://hub.local:8080"):
        assert passes(make, app, {"Host": origin.removeprefix("http://"), "Origin": origin})


@makers
def test_a_refusal_is_logged_for_debugging(make, caplog) -> None:
    app = Application(config=PUBLIC, cross_site=GUARD)
    with caplog.at_level("DEBUG", "wirehawk.web"):
        assert passes(make, app, {"Origin": OWN})
        assert not passes(make, app, {"Origin": "http://app.example"})
        assert not passes(make, app, [("Origin", OWN), ("Origin", OWN)])
        assert not passes(make, app, {"Sec-Fetch-Site": "cross-site"})
    # What was sent, and no claim about it: a repeated Origin can be the public one.
    assert [record.getMessage() for record in caplog.records] == [
        "Refused cross-site 'POST': Sec-Fetch-Site [], Origin ['http://app.example']",
        f"Refused cross-site 'POST': Sec-Fetch-Site [], Origin ['{OWN}', '{OWN}']",
        "Refused cross-site 'POST': Sec-Fetch-Site ['cross-site'], Origin []",
    ]


@makers
def test_the_forwarded_origin_of_a_trusted_proxy_counts(make) -> None:
    config = ServerConfig(trusted_proxies=["127.0.0.1"], forwarded_origin=True)
    app = Application(config=config, cross_site=GUARD)
    route = RouteMatch(Route("POST", "/", ok), {})
    sent = {"Host": "backend:8080", "Origin": OWN, "X-Forwarded-For": "203.0.113.7", "X-Forwarded-Proto": "https"}
    for host, status in [("app.example", None), ("evil.example", 403), ("app.example, evil.example", 403)]:
        request = make("POST", "/", {**sent, "X-Forwarded-Host": host}, app=app, remote="127.0.0.1")
        refused = ThreadedDispatcher(app).barred(request, route)
        assert (refused and refused.status) == status, host


# ------------------------------------------------------------------ on a server
@forms
def test_it_is_off_by_default(serve, mode, is_async) -> None:
    app = Application(config=HardenedServerConfig(public_origin=OWN))
    assert app.cross_site is None
    app.add_route("POST", "/", handler_of(is_async, ok))
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        assert c.post(srv.url(), headers=FOREIGN).status_code == 200


@forms
@pytest.mark.parametrize("client", [CFG, H2], ids=["h1", "h2"])
def test_a_refused_request_reaches_nothing(serve, mode, is_async, client) -> None:
    calls: list[str] = []
    events = []

    def run(request: Request) -> Response:
        calls.append(request.path)
        return ok(request)

    app = Application(config=PUBLIC, cross_site=GUARD, on_security_event=events.append)

    if mode is THREADED:

        def middleware(request, handler):
            calls.append("middleware")
            return handler(request)

        app.middlewares.append(middleware)
    else:

        async def async_middleware(request, handler):
            calls.append("middleware")
            return await handler(request)

        app.middlewares.append(async_middleware)
    app.add_route("POST", "/items/{id}", handler_of(is_async, run))
    with serve(app, mode=mode) as srv, SyncClient(config=client) as c:
        r = c.post(srv.url() + "/items/1", headers=FOREIGN, content=b"x")
        assert (r.status_code, calls) == (403, [])
        assert c.post(srv.url() + "/missing", headers=FOREIGN).status_code == 403
        assert calls == []
        (first, second) = events
        assert first.kind is SecurityEventKind.CROSS_SITE
        assert first.outcome is SecurityEventOutcome.DENIED
        assert first.reason is SecurityEventReason.FOREIGN_ORIGIN
        assert (first.method, first.route, second.route) == ("POST", "/items/{id}", None)
        assert EVIL not in repr(events)
        # The connection serves the next request, and one that passes is no event.
        r = c.post(srv.url() + "/items/2", headers={"Origin": ADMIN}, content=b"x")
        assert (r.status_code, calls) == (200, ["middleware", "/items/2"])
        assert c.get(srv.url() + "/items/1", headers=FOREIGN).status_code == 405
    assert len(events) == 2


@forms
def test_a_route_can_allow_them(serve, mode, is_async) -> None:
    app = Application(config=PUBLIC, cross_site=GUARD)
    routes = RouteTableDef()
    handler = handler_of(is_async, ok)
    routes.post("/table", cross_site=CrossSite.ALLOW)(handler)
    app.add_routes([*routes, RouteDef("POST", "/def", handler, cross_site=CrossSite.ALLOW)])
    app.post("/decorator", cross_site=CrossSite.ALLOW)(handler)
    app.add_route("POST", "/add/{x}", handler, cross_site=CrossSite.ALLOW)
    app.post("/checked", cross_site=CrossSite.CHECK)(handler)

    class Async(AsyncView):
        async def post(self) -> Response:
            return Response(text="view")

    class Sync(SyncView):
        def post(self) -> Response:
            return Response(text="view")

    app.add_view("/view", Async if is_async else Sync, cross_site=CrossSite.ALLOW)
    app.add_view("/checked-view", Async if is_async else Sync)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        for path in ("/table", "/def", "/decorator", "/add/1", "/view"):
            assert c.post(srv.url() + path, headers=FOREIGN).status_code == 200, path
        for path in ("/checked", "/checked-view"):
            assert c.post(srv.url() + path, headers=FOREIGN).status_code == 403, path


@forms
def test_other_sites_cannot_use_up_the_login_attempts_of_a_visitor(serve, mode, is_async) -> None:
    """Guesses that a page makes a visitor's browser send would get the visitor banned."""

    def identify(request: Request) -> LoginCredentials | None:
        return LoginCredentials(account="ann") if "password" in request.query else None

    def verify(request: Request) -> str | None:
        return "ann" if request.query.get("password") == "right" else None

    async def verify_async(request: AsyncRequest) -> str | None:
        return verify(request)

    def right_password_after_guesses(cross_site: CrossSiteConfig | None) -> int:
        bans = BanList(strikes=3, window=60, exempt=())
        app = Application(
            config=PUBLIC,
            auth=AuthConfig(
                principal=USER,
                verify=verify_async if is_async else verify,
                challenges=["Bearer"],
                identify=identify,
            ),
            login_protection=LoginProtection(networks=RateLimiter(100, 60), accounts=RateLimiter(100, 60), bans=bans),
            cross_site=cross_site,
        )
        app.add_route("POST", "/", handler_of(is_async, ok))
        with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
            for _ in range(5):
                c.post(srv.url() + "/?password=wrong", headers=FOREIGN)
            return c.post(srv.url() + "/?password=right").status_code

    assert right_password_after_guesses(None) == 403
    assert right_password_after_guesses(GUARD) == 200


@forms
def test_bans_and_networks_come_first(serve, mode, is_async) -> None:
    events = []
    app = Application(config=PUBLIC, cross_site=GUARD, networks=["10.0.0.0/8"], on_security_event=events.append)
    app.add_route("POST", "/", handler_of(is_async, ok))
    app.add_route("POST", "/here", handler_of(is_async, ok), networks=["127.0.0.0/8"])
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        assert c.post(srv.url(), headers=FOREIGN).status_code == 403
        assert c.post(srv.url() + "/here", headers=FOREIGN).status_code == 403
        assert c.post(srv.url() + "/here").status_code == 200
    assert [e.kind for e in events] == [SecurityEventKind.NETWORK, SecurityEventKind.CROSS_SITE]


@forms
def test_cors_does_not_open_the_guard(serve, mode, is_async) -> None:
    """The preflight is answered as before; the refusal can be read by a script of the allowed origin."""
    other = "https://spa.example"
    app = Application(config=PUBLIC, cross_site=GUARD, cors=CORSConfig(allowed_origins=[other, ADMIN]))
    app.add_route("POST", "/", handler_of(is_async, ok))
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        r = c.request("OPTIONS", srv.url(), headers={"Origin": other, "Access-Control-Request-Method": "POST"})
        assert r.status_code == 204
        r = c.post(srv.url(), headers={"Origin": other})
        assert (r.status_code, r.headers["access-control-allow-origin"]) == (403, other)
        assert c.post(srv.url(), headers={"Origin": ADMIN}).status_code == 200


def test_websockets_keep_their_own_origin_check(serve) -> None:
    """Over HTTP/2, where the handshake is a CONNECT: see test_cov_web_websocket.py."""
    app = Application(config=PUBLIC, cross_site=GUARD)

    @app.websocket("/ws")
    async def ws(request: AsyncRequest) -> None:
        await (await request.websocket()).send_text("hello")

    with serve(app) as srv, SyncClient(config=CFG) as c, c.websocket(srv.url() + "/ws", headers=FOREIGN) as socket:
        assert socket.receive_text() == "hello"


# ------------------------------------------------------------------ the options
def test_the_config_is_normalized_and_frozen() -> None:
    origins = ["HTTPS://Admin.example:443/", "https://admin.example", "https://b\u00fccher.example"]
    config = CrossSiteConfig(trusted_origins=origins)
    origins.clear()
    assert config.trusted_origins == ("https://admin.example", "https://xn--bcher-kva.example")
    assert CrossSiteConfig().trusted_origins == ()
    with pytest.raises(FrozenInstanceError):
        config.trusted_origins = ()  # type: ignore[misc]
    app = Application(cross_site=config)
    assert app.cross_site is config
    with pytest.raises(AttributeError):
        app.cross_site = None  # type: ignore[misc]


@pytest.mark.parametrize("origin", ["null", "*", "", "admin.example", "https://a.example/path", "https://*.example"])
def test_what_is_no_origin_is_refused(origin) -> None:
    with pytest.raises(ValueError, match="trusted_origins"):
        CrossSiteConfig(trusted_origins=[origin])


def test_wrong_types_are_refused_when_they_are_set() -> None:
    with pytest.raises(TypeError, match="trusted_origins must be a collection of strings"):
        CrossSiteConfig(trusted_origins=ADMIN)
    with pytest.raises(TypeError, match="trusted_origins: expected a string"):
        CrossSiteConfig(trusted_origins=[1])  # type: ignore[list-item]
    with pytest.raises(ValueError) as error:
        CrossSiteConfig(trusted_origins=["https://ann:secret@admin.example"])
    assert "secret" not in str(error.value)
    for value in (True, [ADMIN], CrossSite.CHECK):
        with pytest.raises(TypeError, match="cross_site must be a CrossSiteConfig or None"):
            Application(cross_site=value)  # type: ignore[arg-type]
    app = Application()
    for option in ("allow", True, None, GUARD):
        with pytest.raises(TypeError, match="cross_site must be a CrossSite"):
            app.post("/", cross_site=option)  # type: ignore[arg-type]
        with pytest.raises(TypeError, match="cross_site must be a CrossSite"):
            app.add_route("POST", "/", ok, cross_site=option)  # type: ignore[arg-type]
