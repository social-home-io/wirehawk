"""``Application.protection_report()``: what protects each route, after all defaults."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from ipaddress import ip_network
from pathlib import Path
from typing import Any

import pytest
from wirehawk.client import SyncClient
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncView,
    AuthConfig,
    AuthPolicy,
    CORSConfig,
    CrossSite,
    CrossSiteConfig,
    HardenedServerConfig,
    NetworkList,
    PlainHTTP,
    ProtectionReport,
    RequestKey,
    Response,
    Route,
    RouteProtection,
    SecurityPolicy,
    ServerConfig,
    ServerLimits,
    SignatureKind,
    SignedLinks,
    SignedRequests,
    SyncRequest,
    SyncView,
    WebSocketConfig,
)

USER = RequestKey("user", str)
KEY = bytes(range(32))
LINKS = SignedLinks(KEY)
HOOK = SignedRequests(KEY, signature_header="X-S", timestamp_header=None)
CORS = CORSConfig(allowed_origins=["https://b.example", "https://a.example"])


async def ahandler(request: AsyncRequest) -> Response:
    return Response()


def shandler(request: SyncRequest) -> Response:
    return Response()


@pytest.fixture(params=[ahandler, shandler], ids=["async", "sync"])
def handler(request: pytest.FixtureRequest) -> Callable[..., Any]:
    function: Callable[..., Any] = request.param
    return function


async def verify(request: AsyncRequest) -> str | None:
    return None


async def authorize(request: AsyncRequest, user: str, permissions: frozenset[str]) -> bool:
    return False  # pragma: no cover


AUTH = AuthConfig(principal=USER, verify=verify, authorize=authorize, challenges=["Test"])


def only(app: Application, config: ServerConfig | None = None) -> RouteProtection:
    (route,) = app.protection_report(config)
    return route


def test_an_open_route(handler):
    app = Application()
    app.get("/a")(handler)
    assert only(app) == RouteProtection(
        path="/a",
        method="GET",
        file_tree=False,
        auth_policy=AuthPolicy.PUBLIC,  # nobody checks a login
        auth=None,
        permissions=(),
        networks=None,
        plain_http=PlainHTTP.ALLOW,
        signed=None,
        cross_site=CrossSite.ALLOW,
        cors=None,
        rate_limits=(),
        max_body_size=64 * 1024 * 1024,
    )


def test_the_defaults_of_the_application(handler):
    app = Application(auth=AUTH, networks=["10.0.0.0/8"], cors=CORS, cross_site=CrossSiteConfig())
    app.get("/a")(handler)
    route = only(app)
    assert route.auth_policy is AuthPolicy.REQUIRED
    assert route.networks == (ip_network("10.0.0.0/8"),)
    assert route.cors is CORS
    assert route.cross_site is CrossSite.CHECK


def test_plain_http(handler):
    changing = NetworkList(["10.0.0.0/8"])
    app = Application(plain_http=PlainHTTP.REDIRECT)
    app.get("/a")(handler)
    app.get("/b", plain_http=PlainHTTP.ALLOW)(handler)
    app.get("/c", plain_http=["::1", "192.168.0.0/16"])(handler)
    app.websocket("/d", plain_http=changing)(handler)
    changing.replace(["10.0.0.1"])
    report = {r.path: r.plain_http for r in app.protection_report()}
    assert report["/a"] is PlainHTTP.REDIRECT
    assert report["/b"] is PlainHTTP.ALLOW
    assert report["/c"] == (ip_network("192.168.0.0/16"), ip_network("::1"))
    assert report["/d"] == (ip_network("10.0.0.1"),)


def test_the_options_of_a_route_win(handler):
    app = Application(auth=AUTH, networks=["10.0.0.0/8"], cors=CORS, cross_site=CrossSiteConfig())
    cors = CORSConfig(allowed_origins=[])
    app.get(
        "/a",
        auth_policy=AuthPolicy.OPTIONAL,
        networks=["::1", "192.168.0.0/16", "127.0.0.1"],
        cors=cors,
        cross_site=CrossSite.ALLOW,
        max_body_size=10,
    )(handler)
    route = only(app)
    assert route.auth_policy is AuthPolicy.OPTIONAL
    assert route.networks == tuple(map(ip_network, ("127.0.0.1", "192.168.0.0/16", "::1")))
    assert route.cors is cors
    assert route.cross_site is CrossSite.ALLOW
    assert route.max_body_size == 10


def test_permissions_and_signatures(handler):
    app = Application(auth=AUTH)
    app.get("/a", permissions={"write", "read"})(handler)
    app.get("/b", signed=LINKS)(handler)
    app.post("/c", signed=HOOK, auth_policy=AuthPolicy.PUBLIC)(handler)
    a, b, c = app.protection_report()
    assert (a.permissions, a.signed) == (("read", "write"), None)
    assert (b.signed, b.auth_policy) == (SignatureKind.LINK, AuthPolicy.REQUIRED)
    assert (c.signed, c.auth_policy) == (SignatureKind.REQUEST, AuthPolicy.PUBLIC)


def test_a_network_list_is_given_as_it_is_now(handler):
    lan = NetworkList()
    app = Application(networks=lan)
    app.get("/a")(handler)
    assert only(app).networks == ()
    lan.replace(["10.0.0.1"])
    assert only(app).networks == (ip_network("10.0.0.1"),)


def test_the_config_of_the_server(handler):
    app = Application()
    app.post("/a")(handler)
    assert only(app, HardenedServerConfig()).max_body_size == 1024 * 1024
    assert only(app, ServerConfig(limits=ServerLimits(max_body_size=0))).max_body_size is None
    app = Application(config=HardenedServerConfig())
    app.post("/a", max_body_size=0)(handler)
    assert only(app).max_body_size is None


@pytest.mark.parametrize(
    ("config", "origins", "require"),
    [
        (ServerConfig(), None, False),
        (HardenedServerConfig(), (), False),
        (ServerConfig(websocket=WebSocketConfig(allowed_origins=["*", "same-origin"])), None, False),
        (
            ServerConfig(
                websocket=WebSocketConfig(allowed_origins=["same-origin", "https://a.example"], require_origin=True)
            ),
            ("https://a.example", "same-origin"),
            True,
        ),
    ],
)
def test_websocket_origins(config, origins, require):
    report = Application(config=config).protection_report()
    assert (report.websocket_origins, report.websocket_require_origin) == (origins, require)
    assert len(report) == 0


def test_the_order_does_not_depend_on_the_registration(handler):
    entries = [("GET", "/b/{x}"), ("POST", "/a"), ("GET", "/a"), ("GET", "/b/c"), ("*", "/")]
    reports = []
    for order in (entries, entries[::-1]):
        app = Application()
        for method, path in order:
            app.add_route(method, path, handler)
        reports.append(app.protection_report())
    assert reports[0] == reports[1]
    assert reports[0].to_json() == reports[1].to_json()
    assert [(r.path, r.method) for r in reports[0]] == [
        ("/", "*"),
        ("/a", "GET"),
        ("/a", "POST"),
        ("/b/c", "GET"),
        ("/b/{x}", "GET"),
    ]


class AView(AsyncView):
    async def get(self) -> Response:
        return Response(text="view")

    async def head(self) -> Response:
        return Response(headers={"X-By": "view"})

    async def post(self) -> Response:
        return Response(text="view")


class SView(SyncView):
    def get(self) -> Response:
        return Response(text="view")

    def head(self) -> Response:
        return Response(headers={"X-By": "view"})

    def post(self) -> Response:
        return Response(text="view")


@pytest.mark.parametrize("view", [AView, SView])
@pytest.mark.parametrize("path", ["/v", "/v/{x}"])
def test_a_view_has_an_entry_for_each_method(serve, handler, view, path):
    app = Application(auth=AUTH)
    app.add_view(path, view, auth_policy=AuthPolicy.PUBLIC)
    assert [r.method for r in app.protection_report()] == ["GET", "HEAD", "POST"]
    # A route of its own goes first, and answers HEAD as well.
    app.get(path)(handler)
    report = app.protection_report()
    assert [(r.method, r.auth_policy) for r in report] == [
        ("GET", AuthPolicy.REQUIRED),
        ("POST", AuthPolicy.PUBLIC),
    ]
    url = path.format(x=1)
    with serve(app) as srv, SyncClient(trust_env=False, base_url=srv.url()) as c:
        assert c.get(url).status_code == 401
        assert c.head(url).status_code == 401
        assert c.post(url).text == "view"


@pytest.mark.parametrize("path", ["/d/{x}", "/files"])
def test_routes_that_never_answer_are_left_out(serve, handler, tmp_path: Path, path):
    """Several routes may have the same pattern and method: the first one answers."""
    (tmp_path / "a").write_text("a")
    policies = [AuthPolicy.PUBLIC, AuthPolicy.REQUIRED]
    for order in (policies, policies[::-1]):
        app = Application(auth=AUTH)
        for policy in order:
            if path == "/files":
                app.add_static(path, tmp_path, auth_policy=policy)
            else:
                app.get(path, auth_policy=policy)(handler)
        assert only(app).auth_policy is order[0]
        with serve(app) as srv, SyncClient(trust_env=False, base_url=srv.url()) as c:
            status = c.get(path.format(x="a") if "{" in path else "/files/a").status_code
            assert status == (200 if order[0] is AuthPolicy.PUBLIC else 401)


@pytest.mark.parametrize("view", [AView, SView])
def test_a_second_view_on_the_same_pattern_never_answers(view):
    app = Application(auth=AUTH)
    app.add_view("/w/{x}", view, auth_policy=AuthPolicy.PUBLIC)
    app.add_view("/w/{x}", view)
    assert [(r.method, r.auth_policy) for r in app.protection_report()] == [
        (method, AuthPolicy.PUBLIC) for method in ("GET", "HEAD", "POST")
    ]


class OwnMatch(Route):
    def match(self, path: str) -> dict[str, str] | None:
        return {} if path.startswith("/own/") else None


def test_routes_with_a_pattern_of_their_own_are_not_left_out(serve, handler):
    """Their path is only a name: it doesn't tell what they answer."""
    app = Application(auth=AUTH)
    app.get("/a")(handler)
    app.router.add(Route("GET", "/a", handler, regex=re.compile("/b/.*")))
    app.router.add(Route("GET", "/a", handler, regex=re.compile("/c/.*"), auth_policy=AuthPolicy.PUBLIC))
    app.get("/a/{x}")(handler)
    app.router.add(OwnMatch("GET", "/a/{x}", handler, auth_policy=AuthPolicy.PUBLIC))
    assert [(r.path, r.auth_policy) for r in app.protection_report()] == [
        ("/a", AuthPolicy.REQUIRED),
        ("/a", AuthPolicy.REQUIRED),
        ("/a", AuthPolicy.PUBLIC),
        ("/a/{x}", AuthPolicy.REQUIRED),
        ("/a/{x}", AuthPolicy.PUBLIC),
    ]
    with serve(app) as srv, SyncClient(trust_env=False, base_url=srv.url()) as c:
        statuses = [c.get(path).status_code for path in ("/a", "/b/1", "/c/1", "/a/1", "/own/1")]
    assert statuses == [401, 401, 200, 401, 200]


@pytest.mark.parametrize("view", [AView, SView])
def test_a_view_keeps_the_methods_of_routes_that_only_share_its_path_string(serve, handler, view):
    """A route with its own ``regex`` or ``match`` answers other paths, so it takes nothing from the view."""
    public = [(method, AuthPolicy.PUBLIC) for method in ("GET", "HEAD", "POST")]
    own = {"regex": re.compile("/b/.*")}
    for view_options, route in (
        ({}, Route("GET", "/a", handler, regex=re.compile("/b/.*"))),
        (own, Route("GET", "/a", handler)),
    ):
        app = Application(auth=AUTH)
        app.router.add(Route("*", "/a", view, auth_policy=AuthPolicy.PUBLIC, **view_options))
        app.router.add(route)
        entries = [(r.method, r.auth_policy) for r in app.protection_report()]
        assert sorted(entries) == sorted([*public, ("GET", AuthPolicy.REQUIRED)])
        with serve(app) as srv, SyncClient(trust_env=False, base_url=srv.url()) as c:
            assert c.get("/b/1" if view_options else "/a").status_code == 200


def test_a_view_beside_a_route_with_its_own_match(handler):
    for path, methods in (("/a/{x}", ["GET", "GET", "HEAD", "POST"]), ("/a", ["GET", "POST"])):
        app = Application()
        app.add_view(path, AView)
        app.router.add(OwnMatch("GET", path, handler))  # only asked on a pattern: a static path is just compared
        assert [r.method for r in app.protection_report()] == methods


def test_a_view_on_a_file_tree_keeps_its_methods(serve, handler):
    """File trees are tried in their order, also when a later one has a route for the method."""
    app = Application(auth=AUTH)
    app.router.add(Route("*", "/f", AView, prefix=True, auth_policy=AuthPolicy.PUBLIC))
    app.router.add(Route("GET", "/f", handler, prefix=True))
    entries = [(r.method, r.auth_policy) for r in app.protection_report()]
    assert ("GET", AuthPolicy.PUBLIC) in entries
    with serve(app) as srv, SyncClient(trust_env=False, base_url=srv.url()) as c:
        assert c.get("/f/x").status_code == 200


def test_a_file_tree_answers_the_same_with_any_regex(handler):
    """A route with ``prefix`` ignores its ``regex``."""
    app = Application(auth=AUTH)
    app.router.add(Route("GET", "/f", handler, prefix=True, auth_policy=AuthPolicy.PUBLIC))
    app.router.add(Route("GET", "/f", handler, prefix=True, regex=re.compile("/x")))
    assert only(app).auth_policy is AuthPolicy.PUBLIC


def test_a_file_tree_is_told_apart_from_a_pattern(handler, tmp_path: Path):
    """The router tries them one after the other, so neither takes a method away from the other."""
    app = Application()
    app.add_static("/files", tmp_path)
    app.head("/files/{tail}")(handler)
    app.route("*", "/files/{tail}")(handler)
    report = app.protection_report()
    assert [(r.path, r.method, r.file_tree) for r in report] == [
        ("/files/{tail}", "*", False),
        ("/files/{tail}", "GET", True),
        ("/files/{tail}", "HEAD", False),
    ]
    assert [r["file_tree"] for r in json.loads(report.to_json())["routes"]] == [False, True, False]


def test_the_defaults_and_options_are_those_that_the_server_applies(serve, handler):
    """For the two that the report works out itself."""
    here, elsewhere = ["127.0.0.0/8"], ["10.0.0.0/8"]
    app = Application(networks=elsewhere, cross_site=CrossSiteConfig())
    app.post("/closed")(handler)
    app.post("/open", networks=here)(handler)
    app.post("/any-site", networks=here, cross_site=CrossSite.ALLOW)(handler)
    foreign = {"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"}
    with serve(app) as srv, SyncClient(trust_env=False, base_url=srv.url()) as c:
        for route in app.protection_report():
            assert route.networks is not None
            inside = route.networks == (ip_network("127.0.0.0/8"),)
            assert c.post(route.path).status_code == (200 if inside else 403)
            allowed = inside and route.cross_site is CrossSite.ALLOW
            assert c.post(route.path, headers=foreign).status_code == (200 if allowed else 403)


def test_trusted_origins():
    assert Application().protection_report().cross_site_trusted_origins is None
    assert Application(cross_site=CrossSiteConfig()).protection_report().cross_site_trusted_origins == ()
    origins = ["https://b.example", "https://a.example"]
    report = Application(cross_site=CrossSiteConfig(trusted_origins=origins)).protection_report()
    assert report.cross_site_trusted_origins == ("https://a.example", "https://b.example")
    assert json.loads(report.to_json())["cross_site_trusted_origins"] == sorted(origins)


def test_a_view_that_decides_itself():
    class Any_(SyncView):
        def dispatch(self) -> Response:
            return Response()

    app = Application()
    app.add_view("/v", Any_)
    assert only(app).method == "*"


def test_files_and_websockets(handler, tmp_path: Path):
    app = Application()
    app.add_static("/files", tmp_path, signed=LINKS)
    app.websocket("/ws", networks=["10.0.0.0/8"])(handler)
    report = app.protection_report()
    assert [(r.path, r.method, r.max_body_size is None) for r in report] == [
        ("/files/{tail}", "GET", False),
        ("/ws", "CONNECT", True),  # a tunnel has no end
        ("/ws", "GET", False),
    ]
    assert report.routes[0].signed is SignatureKind.LINK
    assert report.routes[1].networks == report.routes[2].networks == (ip_network("10.0.0.0/8"),)


def test_routes_that_change_at_runtime(serve, handler):
    app = Application(runtime_routes=True)
    app.get("/a")(handler)
    with serve(app):
        before = app.protection_report()
        with app.update_routes() as update:
            update.add_route("GET", "/b", handler)
        assert [r.path for r in before] == ["/a"]
        assert [r.path for r in app.protection_report()] == ["/a", "/b"]


def test_json(handler):
    app = Application(auth=AUTH, plain_http=PlainHTTP.REDIRECT)
    app.get(
        "/a",
        permissions=["read"],
        networks=["10.0.0.0/8", "::1"],
        plain_http=["10.0.0.0/8", "::1"],
        cors=CORS,
        signed=LINKS,
    )(handler)
    app.get("/ü", auth_policy=AuthPolicy.PUBLIC)(handler)
    text = app.protection_report().to_json()
    assert text.endswith("}\n")
    assert json.loads(text) == {
        "cross_site_trusted_origins": None,
        "websocket_origins": None,
        "websocket_require_origin": False,
        "routes": [
            {
                "path": "/a",
                "method": "GET",
                "file_tree": False,
                "auth_policy": "required",
                "auth": [f"{__name__}.verify"],
                "permissions": ["read"],
                "networks": ["10.0.0.0/8", "::1/128"],
                "plain_http": ["10.0.0.0/8", "::1/128"],
                "signed": "link",
                "cross_site": "allow",
                "cors": {
                    "allowed_origins": ["https://a.example", "https://b.example"],
                    "allowed_methods": None,
                    "allowed_headers": [],
                    "expose_headers": [],
                    "allow_credentials": False,
                },
                "rate_limits": [],
                "max_body_size": 67108864,
            },
            {
                "path": "/ü",
                "method": "GET",
                "file_tree": False,
                "auth_policy": "public",
                "auth": None,
                "permissions": [],
                "networks": None,
                "plain_http": "redirect",
                "signed": None,
                "cross_site": "allow",
                "cors": None,
                "rate_limits": [],
                "max_body_size": 67108864,
            },
        ],
    }


def test_json_does_not_depend_on_the_order_of_options(handler):
    texts = set()
    for flip in (1, -1):
        app = Application(auth=AUTH)
        app.get(
            "/a",
            permissions=["a", "b"][::flip],
            networks=["10.0.0.0/8", "::1"][::flip],
            cors=CORSConfig(
                allowed_origins=["https://a.example", "https://b.example"][::flip],
                allowed_methods=["GET", "PUT"][::flip],
                allowed_headers=["x-a", "x-b"][::flip],
                expose_headers=["x-c", "x-d"][::flip],
            ),
        )(handler)
        texts.add(app.protection_report().to_json())
    assert len(texts) == 1


def test_the_report_changes_nothing(handler):
    app = Application()
    app.get("/a")(handler)
    assert isinstance(app.protection_report(), ProtectionReport)
    app.get("/b")(handler)  # not frozen
    assert not app.frozen


def test_a_policy_that_is_only_reported_protects_nothing(serve, handler):
    cross_site = CrossSiteConfig(trusted_origins=["https://a.example"])
    app = Application(cross_site=cross_site, on_security_event=lambda event: None)
    app.post("/a")(handler)
    trial = ServerConfig(report_only=[SecurityPolicy.CROSS_SITE])
    report = app.protection_report(trial)
    assert report.routes[0].cross_site is CrossSite.ALLOW
    assert report.cross_site_trusted_origins is None
    assert only(app).cross_site is CrossSite.CHECK
    other = ServerConfig(allowed_hosts=["a.example"], report_only=[SecurityPolicy.ALLOWED_HOSTS])
    assert app.protection_report(other) == app.protection_report()
    foreign = {"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"}
    for report_only, status in ((trial.report_only, 200), ((), 403)):  # as the server does it
        with serve(app, report_only=report_only) as srv, SyncClient(trust_env=False) as c:
            assert c.post(srv.url() + "/a", headers=foreign).status_code == status
