"""Routes with an ``AuthConfig`` of their own, and ``RouteTableDef`` with options for all its routes."""

from __future__ import annotations

import functools
import json
from collections.abc import Callable
from dataclasses import dataclass
from ipaddress import ip_network
from pathlib import Path
from typing import Any

import pytest
from wirehawk import WirehawkError
from wirehawk.client import ClientConfig, SyncClient
from wirehawk.web import (
    ActiveRequests,
    Application,
    AsyncRequest,
    AsyncView,
    AuthConfig,
    AuthPolicy,
    BodyDelivery,
    CORSConfig,
    CredentialSource,
    CrossSite,
    CrossSiteConfig,
    ExecutionMode,
    HTTPClientError,
    HTTPSeeOther,
    LoginCredentials,
    LoginProtection,
    RateLimiter,
    Request,
    RequestKey,
    Response,
    Route,
    RouteTableDef,
    SignedLinks,
    StreamResponse,
    SyncRequest,
    SyncView,
)
from wirehawk.web.routing import RouteDef

AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
REQUIRED, OPTIONAL, PUBLIC = AuthPolicy.REQUIRED, AuthPolicy.OPTIONAL, AuthPolicy.PUBLIC
WHO: RequestKey[str] = RequestKey("who", str)
COOKIE, TOKEN = {"Cookie": "session=s"}, {"Authorization": "Bearer t"}


@dataclass(frozen=True)
class Form:
    mode: ExecutionMode
    async_auth: bool
    async_handler: bool


forms = pytest.mark.parametrize(
    "form",
    [
        pytest.param(Form(AUTO, True, True), id="auto-async-async"),
        pytest.param(Form(AUTO, True, False), id="auto-async-sync"),
        pytest.param(Form(AUTO, False, True), id="auto-sync-async"),
        pytest.param(Form(AUTO, False, False), id="auto-sync-sync"),
        pytest.param(Form(THREADED, False, False), id="threaded"),
    ],
)
ASYNC = Form(AUTO, True, True)
PLAIN = Form(THREADED, False, False)


def written(function: Callable[..., Any], *, as_async: bool) -> Any:
    if not as_async:
        return function

    @functools.wraps(function)
    async def call(*args: Any) -> Any:
        return function(*args)

    return call


def by_cookie(request: Request) -> str | None:
    return "browser" if request.cookies.get("session") == "s" else None


def by_token(request: Request) -> str | None:
    return "device" if request.headers.get("authorization") == "Bearer t" else None


def config(form: Form, verify: Callable[..., Any], challenge: str, **options: Any) -> AuthConfig[str]:
    return AuthConfig(
        principal=WHO, verify=written(verify, as_async=form.async_auth), challenges=[challenge], **options
    )


def show(form: Form) -> Any:
    return written(lambda request: Response(text=str(request.get(WHO))), as_async=form.async_handler)


def protection() -> LoginProtection:
    return LoginProtection(networks=RateLimiter(1000, 60), accounts=RateLimiter(1000, 60))


@pytest.fixture
def client():
    with SyncClient(config=ClientConfig(trust_env=False)) as c:
        yield c


def status(client: SyncClient, srv: Any, path: str, headers: dict[str, str] | None = None) -> tuple[int, str]:
    """The status, and who it is or what the 401 asks for."""
    response = client.get(srv.url() + path, headers=headers or {})
    return response.status_code, response.headers.get("www-authenticate", response.text)


# ------------------------------------------------------------------ a config per group
@forms
def test_two_kinds_of_credentials_never_mix(serve, client, form) -> None:
    app = Application(auth=config(form, by_cookie, "Cookie"))
    display = RouteTableDef(auth=config(form, by_token, "Bearer"))
    app.add_route("GET", "/page", show(form))
    display.add_route("GET", "/api/state", show(form))
    app.add_routes(display)
    with serve(app, mode=form.mode) as srv:
        assert status(client, srv, "/page", COOKIE) == (200, "browser")
        assert status(client, srv, "/api/state", TOKEN) == (200, "device")
        assert status(client, srv, "/page", TOKEN) == (401, "Cookie")
        assert status(client, srv, "/api/state", COOKIE) == (401, "Bearer")
        assert status(client, srv, "/api/state") == (401, "Bearer")


@forms
def test_a_protected_part_of_a_public_application(serve, client, form) -> None:
    app = Application()
    admin = RouteTableDef(auth=config(form, by_token, "Bearer"))
    app.add_route("GET", "/", show(form))
    admin.get("/admin/clients")(show(form))
    admin.get("/admin/login", auth_policy=PUBLIC)(show(form))
    app.add_routes(admin)
    with serve(app, mode=form.mode) as srv:
        assert status(client, srv, "/", TOKEN) == (200, "None")
        assert status(client, srv, "/admin/clients") == (401, "Bearer")
        assert status(client, srv, "/admin/clients", TOKEN) == (200, "device")
        assert status(client, srv, "/admin/login", TOKEN) == (200, "None")


def test_the_fallbacks_of_the_application_are_not_asked(serve, client) -> None:
    asked: list[str] = []

    async def query(request: AsyncRequest) -> str | None:
        asked.append(request.path)
        return "query"

    app = Application(auth=config(ASYNC, by_cookie, "Cookie", fallbacks=[CredentialSource(verify=query)]))
    app.add_route("GET", "/token", show(ASYNC), auth=config(ASYNC, by_token, "Bearer"))
    app.add_route("GET", "/any", show(ASYNC))
    with serve(app) as srv:
        assert status(client, srv, "/token") == (401, "Bearer")
        assert status(client, srv, "/any") == (200, "query")
    assert asked == ["/any"]


@forms
def test_permissions_and_optional_logins_go_by_the_own_config(serve, client, form) -> None:
    def identify(request: Request) -> LoginCredentials | None:
        return LoginCredentials(account="device") if "authorization" in request.headers else None

    def authorize(request: Request, who: str, permissions: frozenset[str]) -> bool:
        return permissions == {"read"}

    own = config(form, by_token, "Bearer", identify=identify, authorize=written(authorize, as_async=form.async_auth))
    table = RouteTableDef(auth=own)
    table.add_route("GET", "/read", show(form), permissions={"read"})
    table.add_route("GET", "/write", show(form), permissions={"write"})
    table.add_route("GET", "/maybe", show(form), auth_policy=OPTIONAL)
    app = Application(login_protection=protection())
    app.add_routes(table)
    with serve(app, mode=form.mode) as srv:
        assert status(client, srv, "/read", TOKEN) == (200, "device")
        assert status(client, srv, "/write", TOKEN)[0] == 403
        assert status(client, srv, "/maybe") == (200, "None")
        assert status(client, srv, "/maybe", TOKEN) == (200, "device")


@forms
def test_every_kind_of_route_of_a_table_is_protected(serve, client, form, tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("file")
    table = RouteTableDef(auth=config(form, by_token, "Bearer"))

    class Blocking(SyncView):
        def get(self) -> Response:
            return Response(text=self.request[WHO])

    class Awaiting(AsyncView):
        async def get(self) -> Response:
            return Response(text=self.request[WHO])

    async def awaiting(request: AsyncRequest) -> None:
        await (await request.websocket()).send_text(request[WHO])

    def blocking(request: SyncRequest) -> None:
        request.websocket().send_text(request[WHO])

    table.add_view("/view", Awaiting if form.async_handler else Blocking)
    table.view("/decorated")(Awaiting if form.async_handler else Blocking)
    table.add_static("/files", tmp_path)
    table.websocket("/ws")(awaiting if form.async_handler else blocking)
    app = Application()
    app.add_routes(table)
    with serve(app, mode=form.mode) as srv:
        for path, text in (("/view", "device"), ("/decorated", "device"), ("/files/a.txt", "file")):
            assert status(client, srv, path) == (401, "Bearer")
            assert status(client, srv, path, TOKEN) == (200, text)
        with client.websocket(srv.url() + "/ws", headers=TOKEN) as ws:
            assert ws.receive_text() == "device"
        with pytest.raises(WirehawkError, match="401"):
            client.websocket(srv.url() + "/ws")


def test_active_requests_of_each_check(serve, client) -> None:
    active = ActiveRequests()

    def tracked(key: str, verify: Callable[[Request], str | None]) -> Callable[[Request], str | None]:
        def check(request: Request) -> str | None:
            active.add(request, key)
            return verify(request)

        return check

    async def wait(request: AsyncRequest) -> None:
        async for _ in await request.websocket():
            pass

    app = Application(auth=config(ASYNC, tracked("cookie", by_cookie), "Cookie"))
    table = RouteTableDef(auth=config(ASYNC, tracked("token", by_token), "Bearer"))
    app.websocket("/page")(wait)
    table.websocket("/device")(wait)
    app.add_routes(table)
    with (
        serve(app) as srv,
        client.websocket(srv.url() + "/page", headers=COOKIE) as page,
        client.websocket(srv.url() + "/device", headers=TOKEN) as device,
    ):
        assert active.close("token") == 1
        assert device.receive(timeout=5).close_code == 1008
        assert active.count("cookie") == 1
        page.close()


# ------------------------------------------------------------------ the options of a table
def options_of(route: Route) -> dict[str, Any]:
    return {name: getattr(route, name) for name in ("auth_policy", "permissions", "networks", "body", "max_body_size")}


def test_a_route_goes_by_the_table_unless_it_says_otherwise() -> None:
    cors = CORSConfig(allowed_origins=["https://a.example"])
    table = RouteTableDef(
        auth_policy=PUBLIC,
        networks=["10.0.0.0/8"],
        cors=cors,
        cross_site=CrossSite.ALLOW,
        max_body_size=5,
        body=BodyDelivery.COMPLETE,
        write_timeout=3,
    )
    handler = show(ASYNC)
    default = table.add_route("POST", "/default", handler)
    table.post("/own", auth_policy=REQUIRED, networks=None, body=BodyDelivery.STREAM, max_body_size=None)(handler)
    networks = (ip_network("10.0.0.0/8"),)
    assert options_of(default) == {
        "auth_policy": PUBLIC,
        "permissions": frozenset(),
        "networks": networks,
        "body": BodyDelivery.COMPLETE,
        "max_body_size": 5,
    }
    assert (default.cors, default.cross_site, default.write_timeout) == (cors, CrossSite.ALLOW, 3)
    own = table.routes[1]
    assert options_of(own) == {
        "auth_policy": REQUIRED,
        "permissions": frozenset(),
        "networks": None,
        "body": BodyDelivery.STREAM,
        "max_body_size": None,
    }
    assert own.cors is cors
    assert len(table) == 2 and list(table) == table.routes


def test_what_applies_to_websockets_and_files(tmp_path: Path) -> None:
    table = RouteTableDef(
        permissions={"read"}, networks=["10.0.0.0/8"], body=BodyDelivery.COMPLETE, max_body_size=5, write_timeout=3
    )
    table.websocket("/ws", permissions={"write"})(show(ASYNC))
    files = table.add_static("/files", tmp_path, write_timeout=None)
    upgrade, connect = table.routes[:2]
    assert (upgrade.method, connect.method) == ("GET", "CONNECT")
    for route in (upgrade, connect, files):
        assert (route.body, route.max_body_size, route.write_timeout) == (BodyDelivery.STREAM, None, None)
        assert route.networks == (ip_network("10.0.0.0/8"),)
        assert route.permissions == ({"read"} if route is files else {"read", "write"})


@forms
@pytest.mark.parametrize("outer", [False, True], ids=["alone", "with-middlewares"])
def test_every_method_and_body_delivery_of_a_table(serve, client, form, outer) -> None:
    async def awaiting(request: AsyncRequest, handler: Any) -> Any:
        return await handler(request)

    def blocking(request: SyncRequest, handler: Any) -> Any:
        return handler(request)

    middlewares: list[Any] = ([blocking] if form.mode is THREADED else [awaiting]) if outer else []
    app = Application(auth=config(form, by_cookie, "Cookie"), middlewares=middlewares)
    table = RouteTableDef(auth=config(form, by_token, "Bearer"))
    table.add_route("GET", "/get", show(form))
    table.add_route("*", "/any", show(form))
    table.add_route("POST", "/body", show(form), body=BodyDelivery.COMPLETE)
    app.add_routes(table)
    with serve(app, mode=form.mode) as srv:

        def ask(method: str, path: str, headers: dict[str, str]) -> int:
            body = bytes(400_000) if method == "POST" else None  # more than is received ahead
            return client.request(method, srv.url() + path, headers=headers, content=body).status_code

        for method, path in (("GET", "/get"), ("HEAD", "/get"), ("DELETE", "/any"), ("POST", "/body")):
            assert [ask(method, path, h) for h in ({}, COOKIE, TOKEN)] == [401, 401, 200], (method, path)


def test_permissions_of_a_route_add_to_those_of_its_table(tmp_path: Path) -> None:
    handler = show(ASYNC)
    given = ["member"]
    table = RouteTableDef(permissions=given)
    given.append("changed later")
    table.post("/ban", permissions={"admin"})(handler)
    added = [
        table.add_route("GET", "/default", handler),
        table.add_route("GET", "/empty", handler, permissions=()),
        table.add_route("GET", "/twice", handler, permissions=["member", "admin"]),
        table.add_static("/files", tmp_path, permissions=["files"]),
    ]
    assert table.routes[0].permissions == {"member", "admin"}
    assert [route.permissions for route in added] == [
        {"member"},
        {"member"},
        {"member", "admin"},
        {"member", "files"},
    ]
    app = Application(auth=config(ASYNC, by_cookie, "Cookie", authorize=written(lambda *_: True, as_async=True)))
    app.add_routes(table)
    shown = {route.path: route.permissions for route in app.protection_report()}
    assert shown["/ban"] == ("admin", "member") and shown["/empty"] == ("member",)
    with pytest.raises(TypeError, match="permissions must be a collection of strings, got str"):
        table.get("/", permissions="admin")
    with pytest.raises(TypeError, match="permissions must be a collection of strings, got NoneType"):
        table.websocket("/", permissions=None)  # type: ignore[arg-type]


@forms
def test_a_route_needs_the_permissions_of_its_table_too(serve, client, form) -> None:
    def authorize(request: Request, who: str, permissions: frozenset[str]) -> bool:
        return permissions <= set(request.headers.get("x-has", "").split())

    auth = config(form, by_cookie, "Cookie", authorize=written(authorize, as_async=form.async_auth))
    app = Application(auth=auth)
    table = RouteTableDef(permissions={"member"})
    table.add_route("GET", "/ban", show(form), permissions={"admin"})
    app.add_routes(table)
    with serve(app, mode=form.mode) as srv:
        codes = [
            client.get(srv.url() + "/ban", headers=COOKIE | {"X-Has": has}).status_code
            for has in ("", "admin", "member", "member admin")
        ]
    assert codes == [403, 403, 403, 200]


def test_the_default_is_a_login() -> None:
    table = RouteTableDef(auth=config(ASYNC, by_token, "Bearer"))
    assert table.add_route("GET", "/", show(ASYNC)).auth_policy is REQUIRED
    assert RouteTableDef().add_route("GET", "/", show(ASYNC)).auth is None


def test_a_table_is_as_strict_as_its_routes(tmp_path: Path) -> None:
    handler = show(ASYNC)
    links = SignedLinks(bytes(32))
    for policy in (PUBLIC, OPTIONAL):  # () doesn't take the table's away
        with pytest.raises(ValueError, match=r"cannot have permissions.*outside the table"):
            RouteTableDef(permissions={"admin"}).get("/", auth_policy=policy, permissions=())
        with pytest.raises(ValueError, match="a RouteTableDef with permissions needs"):
            RouteTableDef(permissions={"admin"}, auth_policy=policy)
        with pytest.raises(TypeError, match="permissions must be a collection of strings, got str"):
            RouteTableDef(permissions="admin", auth_policy=policy)
    with pytest.raises(TypeError, match="auth_policy must be an AuthPolicy"):
        RouteTableDef(permissions={"admin"}, auth_policy="public")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="signed links allow GET and HEAD only"):
        RouteTableDef(signed=links).post("/")
    with pytest.raises(ValueError, match="a table with signed= cannot have WebSocket routes"):
        RouteTableDef(signed=links).websocket("/ws")
    with pytest.raises(ValueError, match="files cannot have"):
        RouteTableDef(auth_policy=OPTIONAL).add_static("/files", tmp_path)
    with pytest.raises(TypeError, match="unknown route options: name"):
        RouteTableDef(name="x")  # type: ignore[call-arg]
    with pytest.raises(TypeError, match="unknown route options: signed"):
        RouteTableDef().websocket("/ws", signed=links)  # type: ignore[call-arg]
    with pytest.raises(TypeError, match="unknown route options: body"):
        RouteTableDef().add_static("/files", tmp_path, body=BodyDelivery.STREAM)  # type: ignore[call-arg]
    for register in (
        RouteTableDef,
        functools.partial(Route, "GET", "/", handler),
        functools.partial(Application().get, "/"),
    ):
        with pytest.raises(TypeError, match="auth must be an AuthConfig, got str"):
            register(auth="x")


def test_routes_made_elsewhere_do_not_get_the_options() -> None:
    """They would be left open without a word."""
    auth, handler = config(ASYNC, by_token, "Bearer"), show(ASYNC)
    plain = RouteTableDef([RouteDef("GET", "/a", handler)])
    with pytest.raises(ValueError, match="would not get them"):
        RouteTableDef(plain, auth=auth)
    with pytest.raises(ValueError, match="would not get them"):
        RouteTableDef(auth=auth).add_routes(plain)
    joined = RouteTableDef(plain)
    joined.add_routes([*RouteTableDef([RouteDef("GET", "/b", handler, auth=auth)])])
    assert [(route.path, route.auth) for route in joined] == [("/a", None), ("/b", auth)]


def test_a_table_can_serve_several_applications(serve, client) -> None:
    table = RouteTableDef(auth=config(ASYNC, by_token, "Bearer"))
    table.add_route("GET", "/", show(ASYNC))
    for _ in range(2):
        app = Application()
        app.add_routes(table)
        with serve(app) as srv:
            assert status(client, srv, "/", TOKEN) == (200, "device")


@forms
def test_a_table_added_while_the_server_runs(serve, client, form) -> None:
    app = Application(runtime_routes=True)
    app.add_route("GET", "/", show(form))
    table = RouteTableDef(auth=config(form, by_token, "Bearer"))
    route = table.add_route("GET", "/late", show(form))
    with serve(app, mode=form.mode) as srv:
        app.add_routes(table)
        assert status(client, srv, "/late") == (401, "Bearer")
        assert status(client, srv, "/late", TOKEN) == (200, "device")
        with app.update_routes() as update:
            update.remove(route)
        assert status(client, srv, "/late", TOKEN)[0] == 404


@forms
def test_the_recipes_for_checks_that_need_the_user(serve, client, form) -> None:
    """``authorize`` sees the path, and answers with an error or a redirect of its own; a hook renews the cookie."""

    class Locked(HTTPClientError):
        status = 423

    def authorize(request: Request, user: str, permissions: frozenset[str]) -> bool:
        if "unlocked" in permissions and "x-locked" in request.headers:
            if request.headers["x-locked"] == "page":
                raise Locked(text="<h1>Locked</h1>", headers={"Content-Type": "text/html"})
            raise HTTPSeeOther("/unlock")
        return "seat" not in permissions or request.match_info["space"] == user

    def renew(request: Request, response: StreamResponse) -> None:
        if request.get(WHO) is not None and "session" not in response.cookies:
            response.set_cookie("session", "renewed")

    def own_cookie(request: Request) -> Response:
        response = Response(text="own")
        response.set_cookie("session", "own")
        return response

    run = show(form)
    app = Application(auth=config(form, by_cookie, "Cookie", authorize=written(authorize, as_async=form.async_auth)))
    app.on_response_prepare.append(renew)
    spaces = RouteTableDef(permissions={"seat", "unlocked"})
    spaces.add_route("GET", "/spaces/{space}", run)
    app.add_routes(spaces)
    app.add_route("GET", "/unlock", run)
    app.add_route("GET", "/own-cookie", written(own_cookie, as_async=form.async_handler))
    with serve(app, mode=form.mode) as srv:

        def ask(path: str, **headers: str) -> Any:
            return client.get(srv.url() + path, headers=COOKIE | headers, follow_redirects=False)

        mine = f"/spaces/{ask('/unlock').text}"
        assert (ask(mine).status_code, ask("/spaces/other").status_code) == (200, 403)
        assert ask(mine).headers["set-cookie"].startswith("session=renewed")
        assert ask("/spaces/other").headers["set-cookie"].startswith("session=renewed")  # a raised error, too
        assert "set-cookie" not in client.get(srv.url() + mine).headers  # 401
        assert ask("/own-cookie").headers["set-cookie"].startswith("session=own")
        locked = ask(mine, **{"X-Locked": "page"})
        assert (locked.status_code, locked.text) == (423, "<h1>Locked</h1>")
        assert ask("/spaces/other", **{"X-Locked": "page"}).status_code == 423
        assert locked.headers["set-cookie"].startswith("session=renewed")
        assert locked.headers["content-type"] == "text/html"
        locked = ask(mine, **{"X-Locked": "yes"})
        assert (locked.status_code, locked.headers["location"]) == (303, "/unlock")
        assert ask("/unlock", **{"X-Locked": "yes"}).status_code == 200


# ------------------------------------------------------------------ what a server refuses
def test_refused_at_the_start(serve) -> None:
    def identify(request: Request) -> LoginCredentials | None:
        return None

    def start(match: str, error: type[Exception], mode: ExecutionMode = AUTO, **options: Any) -> None:
        handler = show(Form(mode, False, False))
        app = Application(auth=options.pop("app_auth", None))
        app.add_route("GET", "/x", handler, **options)
        with pytest.raises(error, match=match), serve(app, mode=mode):
            pass

    plain, managed = Form(AUTO, False, False), {"identify": identify}
    own = config(plain, by_token, "Bearer")
    allowing = config(plain, by_cookie, "Cookie", authorize=lambda request, who, permissions: True)
    start("routes with permissions: GET /x", ValueError, auth=own, permissions={"a"}, app_auth=allowing)
    start("routes with AuthPolicy.OPTIONAL: GET /x", ValueError, auth=own, auth_policy=OPTIONAL)
    start("has identify: GET /x; they need", ValueError, auth=config(plain, by_token, "Bearer", **managed))
    start("threaded mode needs an AuthConfig.*GET /x", TypeError, THREADED, auth=config(ASYNC, by_token, "Bearer"))


def test_refused_while_the_server_runs(serve, client) -> None:
    """And nothing of the table is registered."""
    app = Application(runtime_routes=True)
    app.add_route("GET", "/", show(PLAIN))
    table = RouteTableDef(auth=config(ASYNC, by_token, "Bearer"))
    table.add_route("GET", "/late", show(PLAIN))
    with serve(app, mode=THREADED) as srv:
        with (
            pytest.raises(TypeError, match=r"threaded mode needs an AuthConfig.*GET /late"),
            app.update_routes() as update,
        ):
            update.add_route("GET", "/other", show(PLAIN))
            update.add_routes(table)
        assert [status(client, srv, path)[0] for path in ("/late", "/other", "/")] == [404, 404, 200]


# ------------------------------------------------------------------ the report
def test_the_report_names_the_check_of_each_route() -> None:
    pages, tokens = config(ASYNC, by_cookie, "Cookie"), config(ASYNC, by_token, "Bearer")

    class Check:
        async def __call__(self, request: AsyncRequest) -> str | None:
            return None

    several = config(ASYNC, by_token, "Bearer", fallbacks=[CredentialSource(verify=Check())])
    app = Application(auth=pages, cross_site=CrossSiteConfig())
    table = RouteTableDef(auth=tokens)
    handler = show(ASYNC)
    app.add_route("GET", "/page", handler)
    app.add_route("GET", "/public", handler, auth_policy=PUBLIC)
    app.add_route("GET", "/several", handler, auth=several)
    table.add_route("GET", "/api", handler)
    table.add_route("GET", "/api/public", handler, auth_policy=PUBLIC)
    app.add_routes(table)
    report = app.protection_report()
    assert {r.path: (r.auth, r.auth_policy) for r in report} == {
        "/page": (pages, REQUIRED),
        "/public": (None, PUBLIC),
        "/several": (several, REQUIRED),
        "/api": (tokens, REQUIRED),
        "/api/public": (None, PUBLIC),
    }
    names = {route["path"]: route["auth"] for route in json.loads(report.to_json())["routes"]}
    module = by_token.__module__
    assert names["/page"] == [f"{module}.by_cookie"] and names["/api"] == [f"{module}.by_token"]
    assert names["/public"] is names["/api/public"] is None
    assert names["/several"][0] == f"{module}.by_token" and names["/several"][1].endswith("<locals>.Check")
    assert report.to_json() == app.protection_report().to_json()


def test_the_report_without_auth_of_the_application() -> None:
    app = Application()
    tokens = config(ASYNC, by_token, "Bearer")
    app.add_route("GET", "/a", show(ASYNC), auth=tokens)
    app.add_route("GET", "/b", show(ASYNC))
    assert [(r.auth, r.auth_policy) for r in app.protection_report()] == [(tokens, REQUIRED), (None, PUBLIC)]
