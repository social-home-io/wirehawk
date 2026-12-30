"""``RateLimitTiers``: another limit for clients at home or authenticated callers."""

from __future__ import annotations

import json
import logging
from concurrent.futures import ThreadPoolExecutor
from ipaddress import ip_network
from pathlib import Path
from typing import Any

import pytest
from test_rate_limit_option import (
    CLIENT,
    THREADED,
    USER,
    Clock,
    Service,
    eventually,
    everybody,
    forms,
    timed,
    written,
)
from wirehawk import WirehawkError
from wirehawk.client import ClientConfig, SyncClient
from wirehawk.testing import make_mocked_sync_request
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncView,
    AuthConfig,
    AuthPolicy,
    BodyDelivery,
    NetworkList,
    RateLimit,
    RateLimitKey,
    RateLimitTier,
    RateLimitTiers,
    Request,
    Response,
    RouteTableDef,
    SecurityEventOutcome,
    SecurityPolicy,
    ServerConfig,
    SignedLinks,
    SyncRequest,
    SyncView,
    _dispatch,
)
from wirehawk.web._dispatch import _DispatchBase
from wirehawk.web.rate_limit import Tiered

HOME = ["192.168.0.0/16", "fd00::/8"]
INSIDE, OUTSIDE, ELSEWHERE = "192.168.1.20", "203.0.113.7", "198.51.100.9"
PROXY = "127.0.0.1"


@pytest.fixture
def client():
    with SyncClient(config=ClientConfig(trust_env=False)) as c:
        yield c


def asker(client: SyncClient, url: str) -> Any:
    def ask(source: str, user: str | None = None, path: str = "/", method: str = "GET", **options: Any) -> int:
        headers = {"X-Forwarded-For": source} | ({} if user is None else {"X-User": user})
        return client.request(method, url + path, headers=headers, **options).status_code

    return ask


def times(ask: Any, *arguments: Any, **options: Any) -> int:
    """How many requests in a row are let through, of at most 9."""
    for n in range(9):
        if ask(*arguments, **options) == 429:
            return n
    return 9


def keys(limit: RateLimit) -> int:
    """How many keys have a count."""
    return len(limit._limiter._free) + len(limit._limiter._used_up)


def by_caller(home: int = 5, user: int = 3, others: int = 1) -> RateLimitTiers:
    return RateLimitTiers(
        [RateLimitTier(RateLimit(home, 60), networks=HOME), RateLimitTier(RateLimit(user, 60), authenticated=True)],
        default=RateLimit(others, 60),
    )


# ------------------------------------------------------------------ which tier
@forms
def test_who_gets_which_limit(serve, client, form) -> None:
    service = Service(form)
    service.add("/public", auth_policy=AuthPolicy.PUBLIC, rate_limit=by_caller())
    service.add("/optional", auth_policy=AuthPolicy.OPTIONAL, rate_limit=by_caller())
    service.add("/required", rate_limit=by_caller())
    with serve(service.app, mode=form.mode, trusted_proxies=[PROXY]) as srv:
        ask = asker(client, srv.url())
        for path, expected in (
            ("/public", [5, 1, 1]),  # nobody is verified there
            ("/optional", [5, 3, 1]),
            ("/required", [5, 3, 9]),  # 401s don't count
        ):
            found = [
                times(ask, INSIDE, "ann", path),
                times(ask, OUTSIDE, "ann", path),
                times(ask, ELSEWHERE, None, path),
            ]
            assert found == expected, path
        assert ask(ELSEWHERE, None, "/required") == 401
        assert times(ask, OUTSIDE, "bob", "/optional") == 3  # each user for themselves


@forms
def test_wrong_credentials_are_no_login(serve, client, form) -> None:
    service = Service(form)
    service.add("/", auth_policy=AuthPolicy.OPTIONAL, rate_limit=by_caller())
    with serve(service.app, mode=form.mode, trusted_proxies=[PROXY]) as srv:
        ask = asker(client, srv.url())
        assert [ask(OUTSIDE, "eve") for _ in range(3)] == [200, 429, 429]
        assert ask(OUTSIDE) == 429  # the count of the strangers
        assert times(ask, OUTSIDE, "ann") == 3
    assert service.verified[:3] == ["eve"] * 3


@forms
def test_the_first_tier_that_fits(serve, client, form) -> None:
    both, user, home = RateLimit(4, 60), RateLimit(2, 60), RateLimit(3, 60)
    tiers = RateLimitTiers(
        [
            RateLimitTier(both, networks=HOME, authenticated=True),
            RateLimitTier(user, authenticated=True),
            RateLimitTier(home, networks=HOME),
        ],
        default=RateLimit(1, 60),
    )
    service = Service(form)
    service.add("/", auth_policy=AuthPolicy.OPTIONAL, rate_limit=tiers)
    with serve(service.app, mode=form.mode, trusted_proxies=[PROXY]) as srv:
        ask = asker(client, srv.url())
        assert [times(ask, *who) for who in ((INSIDE, "ann"), (OUTSIDE, "ann"), (INSIDE,), (OUTSIDE,))] == [4, 2, 3, 1]


@forms
@pytest.mark.parametrize("source", ["fd12::7", "::ffff:192.168.3.4"])
def test_ipv6_and_mapped_addresses(serve, client, form, source) -> None:
    service = Service(form, auth=False)
    service.add(
        "/", rate_limit=RateLimitTiers([RateLimitTier(RateLimit(3, 60), networks=HOME)], default=RateLimit(1, 60))
    )
    with serve(service.app, mode=form.mode, trusted_proxies=[PROXY]) as srv:
        ask = asker(client, srv.url())
        assert [times(ask, source), times(ask, "2001:db8::1")] == [3, 1]


@forms
def test_a_network_list_that_changes(serve, client, form) -> None:
    networks = NetworkList()
    service = Service(form, auth=False)
    service.add("/", rate_limit=RateLimitTiers([RateLimitTier(None, networks=networks)], default=RateLimit(1, 60)))
    with serve(service.app, mode=form.mode, trusted_proxies=[PROXY]) as srv:
        ask = asker(client, srv.url())
        assert times(ask, INSIDE) == 1  # an empty list fits nobody
        networks.replace(HOME)
        assert times(ask, INSIDE) == 9
        networks.replace([])
        assert ask(INSIDE) == 429


# ------------------------------------------------------------------ when it counts
@forms
def test_client_limits_count_before_the_login(serve, client, form) -> None:
    tiers = RateLimitTiers([RateLimitTier(None, networks=HOME)], default=RateLimit(2, 60, key=CLIENT))
    service = Service(form)
    service.add("/", rate_limit=tiers)
    with serve(service.app, mode=form.mode, trusted_proxies=[PROXY]) as srv:
        ask = asker(client, srv.url())
        assert [ask(OUTSIDE, "eve") for _ in range(3)] == [401, 401, 429]
        assert ask(OUTSIDE, "ann") == 429
        assert service.verified == ["eve"] * 2
        assert [ask(INSIDE, "eve") for _ in range(4)] == [401] * 4


@forms
def test_client_limits_count_before_the_link(serve, client, form) -> None:
    tiers = RateLimitTiers([RateLimitTier(RateLimit(2, 60, key=CLIENT), networks=HOME)], default=None)
    service = Service(form, auth=False)
    service.add("/", signed=SignedLinks(bytes(32)), rate_limit=tiers)
    with serve(service.app, mode=form.mode, trusted_proxies=[PROXY]) as srv:
        ask = asker(client, srv.url())
        assert [ask(INSIDE) for _ in range(3)] == [403, 403, 429]
        assert ask(OUTSIDE) == 403


@forms
def test_beside_a_limit_for_everybody(serve, client, form) -> None:
    total = RateLimit(4, 60, key=everybody)
    service = Service(form)
    service.add("/", auth_policy=AuthPolicy.OPTIONAL, rate_limit=[by_caller(), total])
    with serve(service.app, mode=form.mode, trusted_proxies=[PROXY]) as srv:
        ask = asker(client, srv.url())
        assert [ask(OUTSIDE), ask(OUTSIDE)] == [200, 429]  # the second takes nothing from the total
        assert [ask(OUTSIDE, "ann") for _ in range(4)] == [200, 200, 200, 429]
        assert ask(INSIDE, "bob") == 429  # the total is used up


@forms
def test_counts_together_or_not_at_all(serve, client, form) -> None:
    clock = Clock()
    fails = True

    def key(request: Request) -> str:
        if fails:
            raise RuntimeError
        return "all"

    own, total = timed(RateLimit(1, 100), clock), timed(RateLimit(1, 60, key=key), clock)
    service = Service(form)
    service.add("/", rate_limit=[RateLimitTiers([RateLimitTier(own, authenticated=True)], default=None), total])
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        assert ask(OUTSIDE, "ann") == 500
        fails = False
        assert ask(OUTSIDE, "ann") == 200  # what failed gave its place back
        response = client.get(srv.url() + "/", headers={"X-User": "ann"})
        assert (response.status_code, response.headers["retry-after"]) == (429, "100")  # the longer of the waits


@forms
def test_no_limit_for_some(serve, client, form) -> None:
    own = RateLimit(1, 60)
    service = Service(form)
    service.add(
        "/",
        auth_policy=AuthPolicy.OPTIONAL,
        rate_limit=RateLimitTiers([RateLimitTier(own, authenticated=True)], default=None),
    )
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        assert [times(ask, OUTSIDE), times(ask, OUTSIDE, "ann")] == [9, 1]
    assert keys(own) == 1


@forms
def test_the_same_limit_is_one_count(serve, client, form) -> None:
    shared = RateLimit(2, 60)
    service = Service(form)
    tiers = RateLimitTiers(
        [RateLimitTier(shared, networks=HOME), RateLimitTier(shared, authenticated=True)], default=None
    )
    service.add("/a", rate_limit=tiers)
    service.add("/b", rate_limit=RateLimitTiers([RateLimitTier(shared, authenticated=True)], default=None))
    service.add("/c", rate_limit=shared)
    with serve(service.app, mode=form.mode, trusted_proxies=[PROXY]) as srv:
        ask = asker(client, srv.url())
        assert [ask(INSIDE, "ann", "/a"), ask(OUTSIDE, "ann", "/b"), ask(OUTSIDE, "ann", "/c")] == [200, 200, 429]


@forms
def test_the_defaults_of_the_application_and_of_a_table(serve, client, form) -> None:
    service = Service(form, rate_limit=by_caller())
    service.add("/a")
    service.add("/b")
    service.add("/public", auth_policy=AuthPolicy.PUBLIC)
    service.add("/free", rate_limit=None)
    routes = RouteTableDef(rate_limit=by_caller(user=1))
    routes.get("/table")(service.handler())
    service.app.add_routes(routes)
    with serve(service.app, mode=form.mode, trusted_proxies=[PROXY]) as srv:
        ask = asker(client, srv.url())
        assert [ask(OUTSIDE, "ann", path) for path in ("/a", "/b", "/a", "/b")] == [200, 200, 200, 429]
        assert [times(ask, OUTSIDE, "ann", path) for path in ("/public", "/free", "/table")] == [1, 9, 1]


@forms
def test_parallel_requests_do_not_slip_through(serve, form) -> None:
    service = Service(form)
    service.add("/", auth_policy=AuthPolicy.OPTIONAL, rate_limit=by_caller(home=9, user=7, others=4))
    with (
        serve(service.app, mode=form.mode, handler_threads=8, trusted_proxies=[PROXY]) as srv,
        SyncClient(config=ClientConfig(trust_env=False)) as c,
        ThreadPoolExecutor(8) as pool,
    ):
        ask = asker(c, srv.url())
        who = [(INSIDE, "ann"), (OUTSIDE, "ann"), (OUTSIDE, None)] * 20
        statuses = list(pool.map(lambda w: ask(*w), who))
    for n, expected in enumerate((9, 7, 4)):
        assert statuses[n::3].count(200) == expected


# ------------------------------------------------------------------ the answer
@forms
@pytest.mark.parametrize("async_refusal", [False, True])
def test_the_refusal_of_the_tier(serve, client, form, async_refusal) -> None:
    kinds: list[type] = []

    def refuse(request: Request, retry_after: int) -> Response:
        kinds.append(type(request))
        return Response(status=429, text="strangers")

    limit = RateLimit(1, 60, refusal=written(refuse, as_async=async_refusal))
    tiers = RateLimitTiers([RateLimitTier(RateLimit(1, 60), authenticated=True)], default=limit)
    service = Service(form)
    service.add("/", auth_policy=AuthPolicy.OPTIONAL, rate_limit=tiers)
    if async_refusal and form.mode is THREADED:
        with pytest.raises(TypeError, match="plain def refusal"), serve(service.app, mode=THREADED):
            pass
        service = Service(form, rate_limit=tiers)
        with pytest.raises(TypeError, match="plain def refusal"), serve(service.app, mode=THREADED):
            pass
        return
    with serve(service.app, mode=form.mode) as srv:
        texts = [
            [client.get(srv.url() + "/", headers=headers).text for _ in range(2)][1]
            for headers in ({}, {"X-User": "ann"})
        ]
    assert texts[0] == "strangers" != texts[1]
    assert kinds == [AsyncRequest if form.async_handler or async_refusal else SyncRequest]


@forms
@pytest.mark.parametrize("key", [RateLimitKey.PRINCIPAL, CLIENT])
def test_report_only(serve, client, form, key) -> None:
    service = Service(form)
    service.add("/", rate_limit=RateLimitTiers([RateLimitTier(None, networks=HOME)], default=RateLimit(1, 60, key=key)))
    config = ServerConfig(report_only=[SecurityPolicy.RATE_LIMIT], trusted_proxies=[PROXY])
    service.app.config = config
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        assert [ask(OUTSIDE, "ann") for _ in range(3)] + [ask(INSIDE, "ann") for _ in range(3)] == [200] * 6
    assert service.limited() == [SecurityEventOutcome.REPORTED] * 2
    assert [r.rate_limits for r in service.app.protection_report(config)] == [()]


# ------------------------------------------------------------------ kinds of routes
@forms
def test_views_files_and_websockets(serve, client, form, tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("a")

    class Awaiting(AsyncView):
        async def get(self) -> Response:
            return Response()

    class Blocking(SyncView):
        def get(self) -> Response:
            return Response()

    async def awaiting(request: AsyncRequest) -> None:
        await (await request.websocket()).send_text("hello")

    def blocking(request: SyncRequest) -> None:
        request.websocket().send_text("hello")

    service = Service(form)
    service.app.add_route("*", "/view", Awaiting if form.async_handler else Blocking, rate_limit=by_caller())
    service.app.add_static("/files", tmp_path, rate_limit=by_caller())
    service.app.websocket("/ws", rate_limit=by_caller())(awaiting if form.async_handler else blocking)
    with serve(service.app, mode=form.mode, trusted_proxies=[PROXY]) as srv:
        ask = asker(client, srv.url())
        assert ask(OUTSIDE, "ann", "/view", "DELETE") == 405  # doesn't count
        assert times(ask, OUTSIDE, "ann", "/view") == 3
        assert times(ask, OUTSIDE, "ann", "/files/a.txt") == 3
        headers = {"X-User": "ann", "X-Forwarded-For": OUTSIDE}
        for _ in range(3):
            with client.websocket(srv.url() + "/ws", headers=headers) as ws:
                assert ws.receive_text() == "hello"
        with pytest.raises(WirehawkError, match="429"):
            client.websocket(srv.url() + "/ws", headers=headers)
        eventually(lambda: srv.server.websocket_count == 0)


@forms
def test_a_refused_request_costs_no_body(serve, client, form) -> None:
    service = Service(form)
    service.add("/", "POST", body=BodyDelivery.COMPLETE, rate_limit=by_caller(user=1))
    with serve(service.app, mode=form.mode, trusted_proxies=[PROXY]) as srv:
        ask = asker(client, srv.url())
        assert ask(OUTSIDE, "ann", method="POST", content=b"x") == 200
        assert ask(OUTSIDE, "ann", method="POST", content=bytes(300_000)) == 429
    assert service.served == ["/"]


@forms
def test_middlewares_and_what_comes_while_the_server_runs(serve, client, form) -> None:
    async def awaiting(request: AsyncRequest, handler: Any) -> Any:
        return await handler(request)

    def blocking(request: SyncRequest, handler: Any) -> Any:
        return handler(request)

    service = Service(
        form, auth=False, runtime_routes=True, middlewares=[blocking if form.mode is THREADED else awaiting]
    )
    with serve(service.app, mode=form.mode, trusted_proxies=[PROXY]) as srv:
        ask = asker(client, srv.url())
        with pytest.raises(ValueError, match=r"authenticated callers: GET /login; they need"):
            service.add("/login", rate_limit=by_caller())
        service.add("/", rate_limit=RateLimitTiers([RateLimitTier(None, networks=HOME)], default=RateLimit(1, 60)))
        assert [times(ask, INSIDE), times(ask, OUTSIDE), ask(OUTSIDE, path="/login")] == [9, 1, 404]


# ------------------------------------------------------------------ cost, and the proxy nobody listed
def limits_checked(app: Application, route: Any, request: Request) -> Any:
    dispatcher = _DispatchBase(app, None)
    limits = dispatcher.limits_of(route)
    assert limits is not None
    return dispatcher.limited(request, route, limits.after)


def test_the_address_is_determined_once(monkeypatch) -> None:
    calls: list[Any] = []
    scan = _dispatch.scan_client
    monkeypatch.setattr(_dispatch, "scan_client", lambda *args: calls.append(args) or scan(*args))
    groups = [
        RateLimitTiers(
            [
                RateLimitTier(RateLimit(9, 60), networks=["10.9.0.0/16"]),
                RateLimitTier(RateLimit(9, 60), networks=[f"10.{n}.0.0/16"]),
            ],
            default=None,
        )
        for n in (7, 8)
    ]
    app = Application(config=ServerConfig(trusted_proxies=["10.0.0.1"]))
    route = app.add_route("GET", "/", lambda request: Response(), rate_limit=groups)
    request = make_mocked_sync_request("GET", "/", {"X-Forwarded-For": "10.8.0.1"}, remote="10.0.0.1", app=app)
    assert limits_checked(app, route, request) is None
    assert len(calls) == 1
    counted = [[keys(tier.limit) for tier in group.tiers] for group in groups]
    assert counted == [[0, 0], [0, 1]]


def test_no_address_for_a_login_tier(monkeypatch) -> None:
    def never(*args: Any) -> Any:
        raise AssertionError

    monkeypatch.setattr(_DispatchBase, "client", never)
    auth = AuthConfig(principal=USER, verify=lambda request: None, challenges=["Test"])
    app = Application(auth=auth)
    route = app.add_route("GET", "/", lambda request: Response(), rate_limit=by_caller_login_first())
    request = make_mocked_sync_request("GET", "/", app=app)
    request[USER] = "ann"
    assert limits_checked(app, route, request) is None


def by_caller_login_first() -> RateLimitTiers:
    return RateLimitTiers(
        [RateLimitTier(None, authenticated=True), RateLimitTier(RateLimit(1, 60), networks=HOME)], default=None
    )


@forms
def test_a_warning_if_the_proxy_is_not_listed(serve, client, form, caplog) -> None:
    def tiers(networks: list[str]) -> RateLimitTiers:
        return RateLimitTiers([RateLimitTier(None, networks=networks)], default=RateLimit(9, 60))

    service = Service(form, auth=False)
    service.add("/fits", rate_limit=tiers(["127.0.0.0/8"]))
    service.add("/other", rate_limit=tiers(HOME))
    with serve(service.app, mode=form.mode) as srv, caplog.at_level(logging.WARNING, "wirehawk.web"):
        ask = asker(client, srv.url())
        assert ask(OUTSIDE, path="/other") == 200
        assert client.get(srv.url() + "/fits").status_code == 200  # nothing was forwarded
        assert not caplog.records
        assert [ask(OUTSIDE, path="/fits") for _ in range(2)] == [200, 200]
    (record,) = caplog.records
    assert "trusted_proxies" in record.getMessage()


def test_other_limits_are_kept_as_they_were() -> None:
    app = Application()
    plain = app.add_route(
        "GET", "/a", lambda r: Response(), rate_limit=[RateLimit(1, 60), RateLimit(1, 60, key=CLIENT)]
    )
    group = RateLimitTiers([RateLimitTier(None, networks=HOME)], default=RateLimit(1, 60))
    mixed = app.add_route("GET", "/b", lambda r: Response(), rate_limit=[group, RateLimit(1, 60, key=CLIENT)])
    assert [type(plain._limits.before), type(plain._limits.after)] == [tuple, tuple]
    assert [type(mixed._limits.before), type(mixed._limits.after)] == [tuple, Tiered]


# ------------------------------------------------------------------ report and configuration
def test_the_protection_report() -> None:
    networks = NetworkList(["192.168.0.0/16"])
    group = RateLimitTiers(
        [
            RateLimitTier(None, networks=networks),
            RateLimitTier(RateLimit(5, 60), networks=["10.1.0.0/16", "10.0.0.0/16"], authenticated=True),
            RateLimitTier(RateLimit(600, 60), authenticated=True),
        ],
        default=RateLimit(60, 60),
    )
    first = RateLimit(300, 60, key=CLIENT)
    auth = AuthConfig(principal=USER, verify=lambda request: None, challenges=["Test"])
    app = Application(auth=auth, rate_limit=[group, first])
    app.add_route("GET", "/a", lambda request: Response())
    assert app.rate_limit == (group, first)
    networks.replace(["fd00::/8", "10.0.0.0/8"])
    report = app.protection_report()
    assert [r.rate_limits for r in report] == [(first, group)]
    (route,) = json.loads(report.to_json())["routes"]
    assert route["rate_limits"] == [
        {"limit": 300, "window": 60, "key": "client"},
        {
            "tiers": [
                {"networks": ["10.0.0.0/8", "fd00::/8"], "authenticated": False, "limit": None},
                {
                    "networks": ["10.0.0.0/16", "10.1.0.0/16"],
                    "authenticated": True,
                    "limit": {"limit": 5, "window": 60, "key": "principal"},
                },
                {
                    "networks": None,
                    "authenticated": True,
                    "limit": {"limit": 600, "window": 60, "key": "principal"},
                },
            ],
            "default": {"limit": 60, "window": 60, "key": "principal"},
        },
    ]
    nobody_else = RateLimitTiers([RateLimitTier(RateLimit(1, 1), authenticated=True)], default=None)
    app.add_route("GET", "/b", lambda request: Response(), rate_limit=nobody_else)
    assert json.loads(app.protection_report().to_json())["routes"][1]["rate_limits"][0]["default"] is None


def test_what_they_hold() -> None:
    limit = RateLimit(1, 60)
    tier = RateLimitTier(limit, networks=[ip_network("::ffff:10.0.0.0/104"), "fd00::/8"])
    group = RateLimitTiers([tier], limit)
    assert group.tiers == (tier,) and group.default is limit
    assert tier._networks == (ip_network("10.0.0.0/8"), ip_network("fd00::/8"))
    assert group != RateLimitTiers([tier], limit)


LIMIT, FIRST = RateLimit(1, 60), RateLimit(1, 60, key=CLIENT)
SHARED = NetworkList(HOME)


@pytest.mark.parametrize(
    ("limit", "options", "error", "text"),
    [
        (LIMIT, {}, ValueError, "fits every caller"),
        (5, {"authenticated": True}, TypeError, "must be a RateLimit or None"),
        (LIMIT, {"authenticated": 1}, TypeError, "authenticated must be a bool"),
        (LIMIT, {"networks": []}, ValueError, "must not be empty"),
        (LIMIT, {"networks": "10.0.0.0/8"}, TypeError, "collection of networks"),
        (LIMIT, {"networks": ["home"]}, ValueError, "home"),
    ],
)
def test_wrong_tiers(limit, options, error, text) -> None:
    with pytest.raises(error, match=text):
        RateLimitTier(limit, **options)


@pytest.mark.parametrize(
    ("tiers", "default", "error", "text"),
    [
        ([], LIMIT, ValueError, "without tiers"),
        (RateLimitTier(LIMIT, authenticated=True), LIMIT, TypeError, "tiers must be a collection"),
        ("tiers", LIMIT, TypeError, "tiers must be a collection"),
        ([LIMIT], LIMIT, TypeError, "expected a RateLimitTier, got RateLimit"),
        ([RateLimitTier(LIMIT, authenticated=True)], 5, TypeError, "default must be a RateLimit or None"),
        ([RateLimitTier(None, networks=HOME)], None, ValueError, "limits nobody"),
        ([RateLimitTier(LIMIT, authenticated=True)], FIRST, ValueError, "before the login"),
        ([RateLimitTier(LIMIT, networks=HOME)], FIRST, ValueError, "all have RateLimitKey.CLIENT"),
        (
            [RateLimitTier(LIMIT, networks=HOME), RateLimitTier(None, networks=HOME[::-1], authenticated=True)],
            LIMIT,
            ValueError,
            "tier 2 can never apply: tier 1",
        ),
        (
            [RateLimitTier(LIMIT, authenticated=True), RateLimitTier(None, networks=HOME, authenticated=True)],
            LIMIT,
            ValueError,
            "tier 2 can never apply: tier 1",
        ),
        (
            [
                RateLimitTier(LIMIT, networks=["10.0.0.0/8", "fd00::/8"]),
                RateLimitTier(None, networks=["fd12::/16", "10.1.0.0/16"]),
            ],
            LIMIT,
            ValueError,
            "tier 2 can never apply: tier 1",
        ),
        (
            [RateLimitTier(LIMIT, networks=SHARED), RateLimitTier(None, networks=SHARED)],
            LIMIT,
            ValueError,
            "tier 2 can never apply: tier 1",
        ),
    ],
)
def test_wrong_groups(tiers, default, error, text) -> None:
    with pytest.raises(error, match=text):
        RateLimitTiers(tiers, default)


def test_tiers_that_only_look_alike() -> None:
    """Lists that hold the same now can differ later, and a login makes a tier narrower."""
    RateLimitTiers([RateLimitTier(LIMIT, networks=SHARED), RateLimitTier(None, networks=NetworkList(HOME))], LIMIT)
    RateLimitTiers([RateLimitTier(LIMIT, networks=HOME, authenticated=True), RateLimitTier(None, networks=HOME)], LIMIT)
    RateLimitTiers(
        [RateLimitTier(LIMIT, networks=["10.1.0.0/16"]), RateLimitTier(None, networks=["10.0.0.0/8"])], LIMIT
    )


def test_a_limit_in_two_entries_would_count_twice() -> None:
    group = RateLimitTiers([RateLimitTier(LIMIT, networks=HOME), RateLimitTier(LIMIT, authenticated=True)], None)
    for value in ([group, LIMIT], [group, group], [group, RateLimitTiers([RateLimitTier(None, networks=HOME)], LIMIT)]):
        with pytest.raises(ValueError, match="twice"):
            Application(rate_limit=value)


def test_a_login_tier_needs_a_login(serve) -> None:
    def start(**options: Any) -> None:
        app = Application(rate_limit=by_caller())
        app.add_route("GET", "/x", lambda request: Response(), **options)
        with serve(app):
            pass

    with pytest.raises(ValueError, match=r"authenticated callers: GET /x; they need Application\(auth=\.\.\.\)"):
        start()
    start(auth=AuthConfig(principal=USER, verify=lambda request: None, challenges=["Test"]))
    start(auth_policy=AuthPolicy.PUBLIC)
    start(rate_limit=None)
