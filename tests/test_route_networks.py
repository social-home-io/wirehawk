"""The ``networks`` of a route: which clients may call it, the same in both execution modes."""

from __future__ import annotations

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
    ExecutionConfig,
    ExecutionMode,
    ListenConfig,
    Request,
    RequestKey,
    Response,
    Route,
    RouteTableDef,
    SecurityEventKind,
    SecurityEventReason,
    ServerConfig,
    StreamResponse,
    SyncRequest,
    SyncServer,
    SyncView,
)
from wirehawk.web._dispatch import ThreadedDispatcher
from wirehawk.web.routing import RouteMatch

AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)
H2 = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_2)
LOCAL = ("10.0.0.0/8", "192.168.0.0/16", "fd00::/8")
#: The test client connects from 127.0.0.1, which is the proxy.
PROXIED = ServerConfig(trusted_proxies=["127.0.0.1"])
INSIDE, OUTSIDE = {"X-Forwarded-For": "192.168.1.20"}, {"X-Forwarded-For": "203.0.113.7"}
APP = "https://app.example"
USER = RequestKey("user", str)

forms = pytest.mark.parametrize(
    ("mode", "is_async"),
    [
        pytest.param(AUTO, True, id="auto-async"),
        pytest.param(AUTO, False, id="auto-sync"),
        pytest.param(THREADED, False, id="threaded"),
    ],
)


def handler_of(is_async: bool, run: Callable[[Request], Response]) -> Any:
    async def async_handler(request: AsyncRequest) -> Response:
        return run(request)

    def sync_handler(request: SyncRequest) -> Response:
        return run(request)

    return async_handler if is_async else sync_handler


def ok(request: Request) -> Response:
    return Response(text=request.get(USER) or "anonymous")


# ------------------------------------------------------------------ who the client is
@pytest.mark.parametrize(
    ("remote", "forwarded", "trusted", "hops", "status"),
    [
        # Direct clients
        ("192.168.1.20", None, (), None, 200),
        ("203.0.113.7", None, (), None, 403),
        ("192.169.0.0", None, (), None, 403),
        ("fd12::1", None, (), None, 200),
        ("2001:db8::1", None, (), None, 403),
        ("::ffff:192.168.1.20", None, (), None, 200),  # an IPv4 client on a "::" listener
        ("::ffff:203.0.113.7", None, (), None, 403),
        # Nobody else's header is believed.
        ("203.0.113.7", "192.168.1.20", (), None, 403),
        ("203.0.113.7", "192.168.1.20", ("10.0.0.1",), None, 403),
        ("192.168.1.20", "203.0.113.7", ("10.0.0.1",), None, 200),
        # Behind a proxy that is in the networks itself
        ("10.0.0.1", "203.0.113.7", ("10.0.0.1",), None, 403),
        ("10.0.0.1", "192.168.1.20", ("10.0.0.1",), None, 200),
        ("10.0.0.1", "2001:db8::1", ("10.0.0.1",), None, 403),
        ("10.0.0.1", "[fd12::1]:4711", ("10.0.0.1",), None, 200),
        ("10.0.0.1", "192.168.1.20, 203.0.113.7", ("10.0.0.1",), None, 403),  # the client claimed the left part
        ("10.0.0.1", "192.168.1.20, 203.0.113.7, 10.0.0.2", ("10.0.0.0/30",), None, 403),
        ("2001:db8::a", "fd12::1", ("2001:db8::a",), None, 200),
        ("2001:db8::a", "192.168.1.20", ("2001:db8::a",), None, 200),
        ("10.0.0.1", "203.0.113.7, 192.168.1.20", ("10.0.0.1", "192.168.0.0/16"), 1, 200),
        # What the guide warns about: the proxy stands for its clients.
        ("10.0.0.1", "203.0.113.7", (), None, 200),
        ("10.0.0.1", None, ("10.0.0.1",), None, 200),
        ("10.0.0.1", "unknown", ("10.0.0.1",), None, 200),
    ],
)
@pytest.mark.parametrize("make", [make_mocked_async_request, make_mocked_sync_request], ids=["async", "sync"])
def test_the_resolved_client_decides(make, remote, forwarded, trusted, hops, status) -> None:
    app = Application(config=ServerConfig(trusted_proxies=trusted, proxy_hops=hops))
    route = app.add_route("GET", "/", ok, networks=LOCAL)
    headers = {} if forwarded is None else {"X-Forwarded-For": forwarded}
    request = make("GET", "/", headers, app=app, remote=remote)
    dispatcher = ThreadedDispatcher(app)
    if status == 200:
        assert dispatcher.barred(request, RouteMatch(route, {})) is None
    else:
        refused = dispatcher.barred(request, RouteMatch(route, {}))
        assert refused is not None and refused.status == 403


@forms
def test_direct_clients(serve, mode, is_async) -> None:
    calls: list[str] = []

    def run(request: Request) -> Response:
        calls.append(request.path)
        return Response(text=str(request.client_ip))

    app = Application()
    app.add_route("GET", "/here", handler_of(is_async, run), networks=["127.0.0.0/8"])
    app.add_route("GET", "/elsewhere", handler_of(is_async, run), networks=LOCAL)
    app.add_route("GET", "/open", handler_of(is_async, run))
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/here", headers=OUTSIDE).text == "127.0.0.1"
        r = c.get(srv.url() + "/elsewhere", headers=INSIDE)  # nobody's header is believed
        assert r.status_code == 403 and "www-authenticate" not in r.headers
        assert c.request("HEAD", srv.url() + "/elsewhere").status_code == 403
        assert c.get(srv.url() + "/open").status_code == 200
        assert c.post(srv.url() + "/elsewhere").status_code == 405
        assert c.get(srv.url() + "/missing").status_code == 404
    assert calls == ["/here", "/open"]


@forms
def test_direct_ipv6_clients(mode, is_async) -> None:
    app = Application()
    app.add_route("GET", "/here", handler_of(is_async, ok), networks=["::1"])
    app.add_route("GET", "/elsewhere", handler_of(is_async, ok), networks=["127.0.0.0/8", "fd00::/8"])
    config = ServerConfig(
        listen=[ListenConfig(host="::1", port=0, ipv6_only=True)], execution=ExecutionConfig(mode=mode)
    )
    server = SyncServer(app, config)
    server.start()
    try:
        base = f"http://[::1]:{server.addresses[0].port}"
        with SyncClient(config=CFG) as c:
            assert c.get(base + "/here").status_code == 200
            assert c.get(base + "/elsewhere").status_code == 403
    finally:
        server.stop()


# ------------------------------------------------------------------ together with authentication
@forms
@pytest.mark.parametrize("async_auth", [True, False], ids=["async-auth", "sync-auth"])
def test_networks_come_before_authentication_and_permissions(serve, mode, is_async, async_auth) -> None:
    if mode is THREADED and async_auth:
        pytest.skip("threaded mode needs plain functions")
    verified: list[str] = []

    def verify(request: Request) -> str | None:
        verified.append(request.path)
        return request.headers.get("x-test-user")

    def authorize(request: Request, user: str, permissions: frozenset[str]) -> bool:
        return user == "ann"

    async def verify_async(request: AsyncRequest) -> str | None:
        return verify(request)

    async def authorize_async(request: AsyncRequest, user: str, permissions: frozenset[str]) -> bool:
        return authorize(request, user, permissions)

    auth: AuthConfig[str] = (
        AuthConfig(principal=USER, verify=verify_async, authorize=authorize_async, challenges=["Bearer"])
        if async_auth
        else AuthConfig(principal=USER, verify=verify, authorize=authorize, challenges=["Bearer"])
    )
    events = []
    app = Application(config=PROXIED, auth=auth, on_security_event=events.append)
    handler = handler_of(is_async, ok)
    app.add_route("GET", "/user", handler, networks=LOCAL)
    app.add_route("GET", "/admin", handler, networks=LOCAL, permissions=["admin"])
    app.add_route("GET", "/public", handler, networks=LOCAL, auth_policy=AuthPolicy.PUBLIC)
    ann, bob = {"X-Test-User": "ann"}, {"X-Test-User": "bob"}
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:

        def get(path: str, *headers: dict[str, str]) -> tuple[int, str]:
            r = c.get(srv.url() + path, headers={k: v for h in headers for k, v in h.items()})
            return r.status_code, r.text if r.status_code == 200 else ""

        for path in ("/user", "/admin", "/public"):
            assert get(path, OUTSIDE, ann) == (403, "")
            assert get(path, OUTSIDE) == (403, "")
        assert verified == []  # no credentials are asked for or looked at
        assert {(e.kind, e.reason) for e in events} == {
            (SecurityEventKind.NETWORK, SecurityEventReason.OUTSIDE_NETWORKS)
        }  # not a login decision
        assert get("/user", INSIDE) == (401, "")  # the network replaces no login
        assert events[-1].reason is SecurityEventReason.UNAUTHENTICATED
        assert get("/user", INSIDE, bob) == (200, "bob")
        assert get("/admin", INSIDE, bob) == (403, "")
        assert get("/admin", INSIDE, ann) == (200, "ann")
        assert get("/public", INSIDE) == (200, "anonymous")


# ------------------------------------------------------------------ every kind of route
@forms
def test_views_and_static_files(serve, mode, is_async, tmp_path) -> None:
    (tmp_path / "a.txt").write_text("content")

    class AView(AsyncView):
        async def get(self) -> Response:
            return Response(text="view")

    class SView(SyncView):
        def get(self) -> Response:
            return Response(text="view")

    app = Application(config=PROXIED)
    app.add_view("/view", AView if is_async else SView, networks=LOCAL)
    app.add_static("/files", tmp_path, networks=LOCAL)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/view", headers=INSIDE).text == "view"
        assert c.get(srv.url() + "/view", headers=OUTSIDE).status_code == 403
        assert c.post(srv.url() + "/view", headers=OUTSIDE).status_code == 403
        assert c.post(srv.url() + "/view", headers=INSIDE).status_code == 405  # as without a view
        assert c.get(srv.url() + "/files/a.txt", headers=INSIDE).text == "content"
        for name in ("a.txt", "missing"):  # does not tell which files exist
            assert c.get(srv.url() + "/files/" + name, headers=OUTSIDE).status_code == 403


@forms
@pytest.mark.parametrize("cfg", [CFG, H2], ids=["h1", "h2"])
def test_websocket_handshakes(serve, mode, is_async, cfg) -> None:
    async def async_ws(request: AsyncRequest) -> None:
        await (await request.websocket()).send_text("hello")

    def sync_ws(request: SyncRequest) -> None:
        request.websocket().send_text("hello")

    app = Application(config=PROXIED)
    handler: Any = async_ws if is_async else sync_ws
    app.websocket("/ws", networks=LOCAL)(handler)
    with serve(app, mode=mode) as srv, SyncClient(config=cfg) as c:
        url = srv.url().replace("http", "ws", 1) + "/ws"
        with c.websocket(url, headers=INSIDE) as ws:
            assert ws.receive_text() == "hello"
        with pytest.raises(wirehawk.WirehawkError, match="403"):
            c.websocket(url, headers=OUTSIDE)


@forms
def test_the_check_is_after_preflights_and_before_middlewares(serve, mode, is_async) -> None:
    seen: list[str] = []

    async def async_mw(request: AsyncRequest, handler: Any) -> StreamResponse:
        seen.append(request.path)
        response: StreamResponse = await handler(request)
        return response

    def sync_mw(request: SyncRequest, handler: Any) -> StreamResponse:
        seen.append(request.path)
        response: StreamResponse = handler(request)
        return response

    app = Application(
        config=PROXIED,
        middlewares=[sync_mw if mode is THREADED else async_mw],
        cors=CORSConfig(allowed_origins=[APP]),
    )
    app.add_route("PUT", "/", handler_of(is_async, ok), networks=LOCAL)
    preflight = {"Origin": APP, "Access-Control-Request-Method": "PUT"}
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        assert c.request("OPTIONS", srv.url() + "/", headers=preflight | OUTSIDE).status_code == 204
        r = c.put(srv.url() + "/", headers={"Origin": APP} | OUTSIDE)
        assert (r.status_code, r.headers["access-control-allow-origin"]) == (403, APP)
        assert c.put(srv.url() + "/", headers=INSIDE).status_code == 200
    assert seen == ["/"]  # of the client inside


# ------------------------------------------------------------------ registration and validation
def test_every_registration_takes_the_option() -> None:
    class V(SyncView):
        def get(self) -> Response:
            return Response()

    nets = ["10.0.0.0/8"]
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
    app.add_static("/static", ".", networks=nets)
    assert len(app.router) == 11
    assert all(r.networks == (IPv4Network("10.0.0.0/8"),) for r in app.router)
    app.get("/plain")(ok)
    assert app.router.resolve("GET", "/plain").route.networks is None  # type: ignore[union-attr]


def test_networks_are_normalized() -> None:
    values = ["10.0.0.0/8", "::1", IPv6Network("fd00::/8"), "::ffff:192.0.2.0/120", "192.0.2.7"]
    expected = tuple(map(ip_network, ("10.0.0.0/8", "::1/128", "fd00::/8", "192.0.2.0/24", "192.0.2.7/32")))
    assert Route("GET", "/", ok, networks=values).networks == expected


def test_a_decorator_keeps_the_networks_it_was_given() -> None:
    nets = ["10.0.0.0/8"]
    app = Application()
    decorate = app.get("/", networks=nets)
    nets.append("0.0.0.0/0")
    decorate(ok)
    assert [r.networks for r in app.router] == [(IPv4Network("10.0.0.0/8"),)]


@pytest.mark.parametrize(
    ("networks", "error"),
    [
        ("10.0.0.0/8", TypeError),
        (b"10.0.0.0/8", TypeError),
        (1, TypeError),
        ((n for n in LOCAL), TypeError),
        ([1], TypeError),
        ([], ValueError),  # neither nobody nor everybody by accident
        (["10.0.0.1/8"], ValueError),
        (["fe80::1%eth0"], ValueError),
        (["localhost"], ValueError),
    ],
)
def test_bad_networks_fail_at_registration(networks: Any, error: type[Exception]) -> None:
    app = Application()
    for register in (app.get, app.websocket, RouteTableDef().get, RouteTableDef().websocket):
        with pytest.raises(error, match="networks"):
            register("/", networks=networks)
    with pytest.raises(error, match="networks"):
        app.add_static("/s", ".", networks=networks)
    with pytest.raises(error, match="networks"):
        Route("GET", "/", ok, networks=networks)
