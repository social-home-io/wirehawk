"""``NetworkList``, ``Application(networks=...)``, and the event and the warning of a network check."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from ipaddress import IPv4Network, IPv6Network, ip_network
from typing import Any

import pytest
import wirehawk
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.testing import make_mocked_async_request, make_mocked_sync_request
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
    Route,
    RouteTableDef,
    SecurityEvent,
    SecurityEventKind,
    SecurityEventOutcome,
    SecurityEventReason,
    ServerConfig,
    StreamResponse,
    SyncRequest,
    SyncView,
)
from wirehawk.web._dispatch import ThreadedDispatcher
from wirehawk.web.routing import RouteMatch

AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)
H2 = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_2)
HERE, ELSEWHERE = ["127.0.0.0/8"], ["10.0.0.0/8"]
ANYWHERE = ["0.0.0.0/0", "::/0"]
PROXIED = ServerConfig(trusted_proxies=["127.0.0.1"])
INSIDE, OUTSIDE = {"X-Forwarded-For": "10.1.2.3"}, {"X-Forwarded-For": "203.0.113.7"}
USER = RequestKey("user", str)
UNLISTED = "is not in trusted_proxies"

forms = pytest.mark.parametrize(
    ("mode", "is_async"),
    [
        pytest.param(AUTO, True, id="auto-async"),
        pytest.param(AUTO, False, id="auto-sync"),
        pytest.param(THREADED, False, id="threaded"),
    ],
)


def handler_of(is_async: bool, run: Callable[[Request], Any] = lambda request: Response(text="ok")) -> Any:
    async def async_handler(request: AsyncRequest) -> Any:
        return run(request)

    def sync_handler(request: SyncRequest) -> Any:
        return run(request)

    return async_handler if is_async else sync_handler


def warnings(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.name == "wirehawk.web" and r.levelno == logging.WARNING]


# ------------------------------------------------------------------ the list itself
def test_a_list_holds_normalized_networks() -> None:
    nets = NetworkList(["10.0.0.0/8", IPv6Network("fd00::/8"), "::ffff:192.0.2.0/120", "::1"])
    assert nets.networks == tuple(map(ip_network, ("10.0.0.0/8", "fd00::/8", "192.0.2.0/24", "::1/128")))
    assert repr(nets) == "NetworkList(['10.0.0.0/8', 'fd00::/8', '192.0.2.0/24', '::1/128'])"
    assert NetworkList().networks == NetworkList([]).networks == ()
    given = ["10.0.0.0/8"]
    nets.replace(given)
    given.append("0.0.0.0/0")
    assert nets.networks == (IPv4Network("10.0.0.0/8"),)
    nets.replace([])
    assert nets.networks == ()
    with pytest.raises(AttributeError):
        nets.networks = ()  # type: ignore[misc]


@pytest.mark.parametrize(
    ("networks", "error"),
    [
        ("10.0.0.0/8", TypeError),
        (b"10.0.0.0/8", TypeError),
        (None, TypeError),
        (NetworkList(), TypeError),
        ((n for n in HERE), TypeError),
        (["10.0.0.0/8", 1], TypeError),
        (["10.0.0.0/8", "10.0.0.1/8"], ValueError),
        (["fe80::1%eth0"], ValueError),
    ],
)
def test_a_bad_replacement_changes_nothing(networks: Any, error: type[Exception]) -> None:
    with pytest.raises(error, match="networks"):
        NetworkList(networks)
    nets = NetworkList(HERE)
    with pytest.raises(error, match="networks"):
        nets.replace(networks)
    assert nets.networks == (IPv4Network("127.0.0.0/8"),)


def test_a_request_sees_the_old_or_the_new_networks_never_a_mix() -> None:
    """Each state lets the client pass, but only by a network of its own."""
    first = ["10.0.0.0/8", *(f"172.16.{n}.0/24" for n in range(50))]
    second = [*(f"172.17.{n}.0/24" for n in range(50)), "10.1.0.0/16"]
    nets = NetworkList(first)
    app = Application()
    route = app.add_route("GET", "/", handler_of(False), networks=nets)
    dispatcher = ThreadedDispatcher(app)
    done = threading.Event()

    def replace() -> None:
        while not done.is_set():
            nets.replace(second)
            nets.replace(first)

    thread = threading.Thread(target=replace)
    thread.start()
    try:
        for _ in range(3000):
            request = make_mocked_sync_request("GET", "/", app=app, remote="10.1.2.3")
            assert dispatcher.barred(request, RouteMatch(route, {})) is None
    finally:
        done.set()
        thread.join()


# ------------------------------------------------------------------ on routes
@forms
def test_a_replacement_applies_to_all_routes_at_once(serve, mode, is_async) -> None:
    nets = NetworkList()
    app = Application()

    def admin(request: Request) -> Response:  # changed from the event loop or a worker thread
        nets.replace(ELSEWHERE)
        return Response(text="replaced")

    handler = handler_of(is_async)
    app.add_route("GET", "/a", handler, networks=nets)
    app.add_route("GET", "/b", handler, networks=nets, auth_policy=AuthPolicy.PUBLIC)
    app.add_route("GET", "/fixed", handler, networks=HERE)
    app.add_route("POST", "/admin", handler_of(is_async, admin))
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:

        def statuses() -> list[int]:
            return [c.get(srv.url() + path).status_code for path in ("/a", "/b", "/fixed")]

        assert statuses() == [403, 403, 200]  # empty: nobody
        nets.replace(HERE)
        assert statuses() == [200, 200, 200]
        assert c.post(srv.url() + "/admin").text == "replaced"
        assert statuses() == [403, 403, 200]
        nets.replace(ANYWHERE)
        assert statuses() == [200, 200, 200]
        nets.replace([])
        assert statuses() == [403, 403, 200]


def test_every_registration_shares_the_list(tmp_path) -> None:
    class V(SyncView):
        def get(self) -> Response:
            return Response()

    nets = NetworkList()
    ok = handler_of(False)
    routes = RouteTableDef()
    routes.get("/table", networks=nets)(ok)
    routes.websocket("/table-ws", networks=nets)(ok)
    app = Application()
    app.add_routes(routes)
    app.put("/app", networks=nets)(ok)
    app.websocket("/ws", networks=nets)(ok)
    app.add_route("GET", "/route", ok, networks=nets)
    app.add_view("/view", V, networks=nets)
    app.router.add_route("GET", "/router", ok, networks=nets)
    app.router.add_view("/router-view", V, networks=nets)
    app.router.add(Route("GET", "/direct", ok, networks=nets))
    app.add_static("/static", tmp_path, networks=nets)
    assert len(app.router) == 12
    assert all(r.networks is nets for r in app.router)


# ------------------------------------------------------------------ the application's networks
@pytest.mark.parametrize("shared", [False, True], ids=["static", "NetworkList"])
@forms
def test_the_default_applies_to_every_route_without_its_own(serve, mode, is_async, shared, tmp_path) -> None:
    (tmp_path / "a.txt").write_text("content")

    class AView(AsyncView):
        async def get(self) -> Response:
            return Response(text="ok")

    class SView(SyncView):
        def get(self) -> Response:
            return Response(text="ok")

    ok = handler_of(is_async)
    routes = RouteTableDef()
    routes.get("/table")(ok)
    app = Application(config=PROXIED, networks=NetworkList(ELSEWHERE) if shared else ELSEWHERE)
    app.add_routes(routes)
    app.get("/decorated")(ok)
    app.get("/public", auth_policy=AuthPolicy.PUBLIC)(ok)
    app.get("/none", networks=None)(ok)
    app.get("/item/{name}")(ok)
    app.add_view("/view", AView if is_async else SView)
    app.router.add(Route("GET", "/direct", ok))
    app.add_static("/files", tmp_path)
    app.get("/open", networks=ANYWHERE)(ok)
    app.get("/other", networks=["203.0.113.0/24"])(ok)
    app.get("/nobody", networks=NetworkList())(ok)
    guarded = ["/table", "/decorated", "/public", "/none", "/item/x", "/view", "/direct", "/files/a.txt"]
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:

        def status(path: str, headers: dict[str, str], method: str = "GET") -> int:
            return c.request(method, srv.url() + path, headers=headers).status_code

        assert [status(p, INSIDE) for p in guarded] == [200] * len(guarded)
        assert [status(p, OUTSIDE) for p in guarded] == [403] * len(guarded)
        assert status("/decorated", OUTSIDE, "HEAD") == 403
        assert [status("/open", h) for h in (INSIDE, OUTSIDE, {"X-Forwarded-For": "2001:db8::1"})] == [200] * 3
        assert (status("/other", INSIDE), status("/other", OUTSIDE)) == (403, 200)  # replaced, not combined
        assert status("/nobody", INSIDE) == 403
        # The answer doesn't depend on whether a route exists.
        others = [("/missing", "GET"), ("/decorated", "POST"), ("/view", "POST"), ("/open/x", "GET")]
        assert [status(path, OUTSIDE, method) for path, method in others] == [403] * 4
        assert [status(path, INSIDE, method) for path, method in others] == [404, 405, 405, 404]


@forms
def test_the_default_changes_at_runtime(serve, mode, is_async) -> None:
    nets = NetworkList(ELSEWHERE)
    app = Application(networks=nets)
    app.add_route("GET", "/", handler_of(is_async), auth_policy=AuthPolicy.PUBLIC)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url()).status_code == 403
        nets.replace(HERE)
        assert c.get(srv.url()).status_code == 200
        nets.replace([])
        assert c.get(srv.url()).status_code == 403


@forms
@pytest.mark.parametrize("cfg", [CFG, H2], ids=["h1", "h2"])
def test_the_default_answers_websocket_handshakes(serve, mode, is_async, cfg) -> None:
    async def async_ws(request: AsyncRequest) -> None:
        await (await request.websocket()).send_text("hello")

    def sync_ws(request: SyncRequest) -> None:
        request.websocket().send_text("hello")

    nets = NetworkList(HERE)
    events: list[SecurityEvent] = []
    app = Application(networks=nets, on_security_event=events.append)
    handler: Any = async_ws if is_async else sync_ws
    app.websocket("/ws")(handler)
    with serve(app, mode=mode) as srv, SyncClient(config=cfg) as c:
        url = srv.url().replace("http", "ws", 1) + "/ws"
        with c.websocket(url) as ws:
            assert ws.receive_text() == "hello"
        assert events == []
        nets.replace([])
        with pytest.raises(wirehawk.WirehawkError, match="403"):
            c.websocket(url)
    assert [(e.kind, e.route) for e in events] == [(SecurityEventKind.NETWORK, "/ws")]


@forms
def test_the_default_is_checked_after_preflights_and_before_middlewares(serve, mode, is_async) -> None:
    seen: list[str] = []

    async def async_mw(request: AsyncRequest, handler: Any) -> StreamResponse:
        seen.append(request.path)
        response: StreamResponse = await handler(request)
        return response

    def sync_mw(request: SyncRequest, handler: Any) -> StreamResponse:
        seen.append(request.path)
        response: StreamResponse = handler(request)
        return response

    origin = "https://app.example"
    app = Application(
        networks=ELSEWHERE,
        middlewares=[sync_mw if mode is THREADED else async_mw],
        cors=CORSConfig(allowed_origins=[origin]),
    )
    app.add_route("PUT", "/", handler_of(is_async))
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        preflight = {"Origin": origin, "Access-Control-Request-Method": "PUT"}
        assert c.request("OPTIONS", srv.url(), headers=preflight).status_code == 204
        for method, path in (("PUT", ""), ("GET", ""), ("GET", "missing")):  # nobody learns which paths exist
            r = c.request(method, srv.url() + "/" + path, headers={"Origin": origin})
            assert (r.status_code, r.headers["access-control-allow-origin"]) == (403, origin)
    assert seen == []


def test_the_option_of_the_application() -> None:
    nets = NetworkList()
    assert Application().networks is None
    assert Application(networks=nets).networks is nets
    assert Application(networks=("10.0.0.0/8",)).networks == (IPv4Network("10.0.0.0/8"),)
    with pytest.raises(AttributeError):
        Application().networks = None  # type: ignore[misc]


@pytest.mark.parametrize(
    ("networks", "error"),
    [("10.0.0.0/8", TypeError), (1, TypeError), ([], ValueError), (["10.0.0.1/8"], ValueError)],
)
def test_bad_networks_of_the_application(networks: Any, error: type[Exception]) -> None:
    with pytest.raises(error, match="networks"):
        Application(networks=networks)


# ------------------------------------------------------------------ the security event
@pytest.mark.parametrize("source", ["route", "NetworkList", "application"])
@forms
def test_a_refusal_is_a_security_event(serve, mode, is_async, source) -> None:
    events: list[SecurityEvent] = []
    verified: list[str] = []

    def verify(request: Request) -> str:
        verified.append(request.path)
        return "ann"

    networks: Any = NetworkList(ELSEWHERE) if source == "NetworkList" else ELSEWHERE
    app = Application(
        config=PROXIED,
        networks=networks if source == "application" else None,
        auth=AuthConfig(principal=USER, verify=verify, challenges=["Bearer"]),
        on_security_event=events.append,
    )
    options: dict[str, Any] = {} if source == "application" else {"networks": networks}
    app.add_route("GET", "/join/{token}", handler_of(is_async), **options)
    app.add_route("GET", "/public", handler_of(is_async), auth_policy=AuthPolicy.PUBLIC, **options)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/join/secret?q=secret", headers=OUTSIDE).status_code == 403
        assert events == [
            SecurityEvent(
                kind=SecurityEventKind.NETWORK,
                outcome=SecurityEventOutcome.DENIED,
                reason=SecurityEventReason.OUTSIDE_NETWORKS,
                method="GET",
                route="/join/{token}",
                client=IPv4Network("203.0.113.7"),
            )
        ]
        event = events[0]  # members, not strings that equal them
        assert (event.kind, event.outcome) == (SecurityEventKind.NETWORK, SecurityEventOutcome.DENIED)
        assert type(event.kind) is SecurityEventKind
        assert type(event.outcome) is SecurityEventOutcome
        assert type(event.reason) is SecurityEventReason
        assert verified == []
        assert c.get(srv.url() + "/public", headers={"X-Forwarded-For": "2001:db8::1"}).status_code == 403
        assert (events[-1].route, events[-1].client) == ("/public", IPv6Network("2001:db8::/64"))
        events.clear()
        assert c.get(srv.url() + "/public", headers=INSIDE).status_code == 200  # passing decides nothing yet
        assert events == []
        assert c.get(srv.url() + "/join/x", headers=INSIDE).status_code == 200
        assert [e.reason for e in events] == [SecurityEventReason.VERIFIED]


@forms
def test_a_failing_callback_does_not_let_anybody_in(serve, caplog, mode, is_async) -> None:
    def callback(event: SecurityEvent) -> None:
        raise LookupError("audit")

    app = Application(networks=NetworkList(), on_security_event=callback)
    app.add_route("GET", "/", handler_of(is_async))
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url()).status_code == 403
    assert "on_security_event, event dropped" in caplog.text


# ------------------------------------------------------------------ the warning about an unlisted proxy
FORWARDING = [
    "X-Forwarded-For",
    "x-forwarded-proto",
    "X-Forwarded-Host",
    "X-Forwarded-Secret",
    "Forwarded",
    "X-Real-IP",
]


@pytest.mark.parametrize("name", FORWARDING)
@pytest.mark.parametrize("trusted", [(), ("192.0.2.1",)], ids=["no-proxies", "another-proxy"])
@pytest.mark.parametrize("make", [make_mocked_async_request, make_mocked_sync_request], ids=["async", "sync"])
def test_an_unlisted_proxy_is_warned_about(caplog, make, trusted, name) -> None:
    app = Application(config=ServerConfig(trusted_proxies=trusted), networks=ELSEWHERE)
    route = app.add_route("GET", "/{secret}", handler_of(False))
    request = make("GET", "/path-secret?secret", {name: "value-secret"}, app=app, remote="10.0.0.1")
    assert ThreadedDispatcher(app).barred(request, RouteMatch(route, {})) is None
    (line,) = warnings(caplog)
    assert "10.0.0.1" in line and UNLISTED in line and "strict_forwarded" in line
    assert "secret" not in line.lower() and "x-" not in line.lower()


@pytest.mark.parametrize(
    ("remote", "headers", "config", "networks", "passes"),
    [
        pytest.param("10.0.0.1", {}, {}, ELSEWHERE, True, id="no-header"),
        pytest.param("10.0.0.1", {"X-Forwarded": "x", "Via": "x"}, {}, ELSEWHERE, True, id="other-headers"),
        pytest.param("10.0.0.1", INSIDE, {"trusted_proxies": ["10.0.0.1"]}, ELSEWHERE, True, id="trusted"),
        pytest.param(
            "10.0.0.1", {"X-Forwarded-For": "junk"}, {"trusted_proxies": ["10.0.0.1"]}, ELSEWHERE, True, id="malformed"
        ),
        pytest.param("203.0.113.7", INSIDE, {}, ELSEWHERE, False, id="refused"),
        pytest.param("203.0.113.7", INSIDE, {"trusted_proxies": ["10.0.0.1"]}, ELSEWHERE, False, id="refused-proxied"),
        pytest.param("10.0.0.1", INSIDE, {}, None, True, id="no-networks"),
    ],
)
def test_no_warning(caplog, remote, headers, config, networks, passes) -> None:
    app = Application(config=ServerConfig(**config))
    route = app.add_route("GET", "/", handler_of(False), networks=networks)
    request = make_mocked_sync_request("GET", "/", headers, app=app, remote=remote)
    dispatcher = ThreadedDispatcher(app)
    assert (dispatcher.barred(request, RouteMatch(route, {})) is None) is passes
    assert warnings(caplog) == []


@forms
def test_the_warning_is_rate_limited(serve, caplog, monkeypatch, mode, is_async) -> None:
    from wirehawk.web import _dispatch

    now = [0.0]
    limiter = _dispatch._ErrorRateLimit
    monkeypatch.setattr(_dispatch, "_ErrorRateLimit", lambda interval: limiter(interval, clock=lambda: now[0]))
    app = Application(networks=HERE)
    app.add_route("GET", "/", handler_of(is_async))
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        for at in (0.0, 1.0, 59.0, 60.0, 121.0):
            now[0] = at
            assert c.get(srv.url(), headers=OUTSIDE).status_code == 200
            assert c.get(srv.url()).status_code == 200
    first, second, third = warnings(caplog)
    assert first == third and first.startswith("Let a request from 127.0.0.1 pass") and "suppressed" not in first
    assert second == f"{first} (2 more suppressed)"


@forms
def test_strict_forwarded_refuses_before_the_network_check(serve, caplog, mode, is_async) -> None:
    events: list[SecurityEvent] = []
    app = Application(networks=HERE, on_security_event=events.append)
    app.add_route("GET", "/", handler_of(is_async))
    app.add_route("GET", "/nobody", handler_of(is_async), networks=NetworkList())
    with serve(app, mode=mode, strict_forwarded=True) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url()).status_code == 200
        assert c.get(srv.url() + "/nobody", headers=OUTSIDE).status_code == 400
        assert events == []
        assert c.get(srv.url() + "/nobody").status_code == 403
    assert [e.kind for e in events] == [SecurityEventKind.NETWORK]
    assert [UNLISTED in line for line in warnings(caplog)] == [False]
