"""``signed=links``: routes that need a valid signed link, the same in both execution modes."""

from __future__ import annotations

import asyncio
import functools
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.exceptions import WebSocketHandshakeError
from wirehawk.testing import make_mocked_sync_request
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncView,
    AuthConfig,
    AuthPolicy,
    CORSConfig,
    ExecutionMode,
    HTTPForbidden,
    Request,
    RequestKey,
    Response,
    Route,
    RouteTableDef,
    SecurityEventKind,
    SecurityEventOutcome,
    SecurityEventReason,
    SignedLinks,
    StreamResponse,
    SyncRequest,
    SyncView,
)
from wirehawk.web._dispatch import _DispatchBase

AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
#: A synthetic key, for these tests only.
KEY = bytes(range(32))
CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)
H2 = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_2)
APP = "https://app.example"
USER = RequestKey("user", str)
ANN, BOB = {"X-Test-User": "ann"}, {"X-Test-User": "bob"}


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class CountingLinks(SignedLinks):
    """Counts the checks."""

    __slots__ = ("checks",)

    def __init__(self, key: bytes, **options: Any) -> None:
        super().__init__(key, **options)
        self.checks = 0

    def check(self, request: Request) -> None:
        self.checks += 1
        super().check(request)


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def links(clock: Clock) -> CountingLinks:
    return CountingLinks(KEY, clock=clock)


@dataclass(frozen=True)
class Form:
    """How the handlers and middlewares are written, and whether there is a middleware."""

    mode: ExecutionMode
    async_handler: bool
    middleware: bool = False


FORMS = [
    pytest.param(Form(AUTO, True), id="auto-async"),
    pytest.param(Form(AUTO, False), id="auto-sync"),
    pytest.param(Form(AUTO, True, True), id="auto-async-middleware"),
    pytest.param(Form(AUTO, False, True), id="auto-sync-middleware"),
    pytest.param(Form(THREADED, False), id="threaded"),
    pytest.param(Form(THREADED, False, True), id="threaded-middleware"),
]
forms = pytest.mark.parametrize("form", FORMS)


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
    return Application(middlewares=middlewares, **options)


class Handler:
    """A handler that remembers its calls."""

    def __init__(self, form: Form) -> None:
        self.calls: list[str] = []
        self.call = as_async(self.run) if form.async_handler else self.run

    def run(self, request: Request) -> Response:
        self.calls.append(f"{request.method} {request.path}")
        return Response(text=request.get(USER) or "anonymous")


def login(calls: list[str], *, is_async: bool) -> AuthConfig[str]:
    """Knows ann, who may do everything, and bob."""

    def verify(request: Request) -> str | None:
        calls.append("verify")
        name = request.headers.get("x-test-user")
        return name if name in ("ann", "bob") else None

    def authorize(request: Request, user: str, permissions: frozenset[str]) -> bool:
        calls.append("authorize")
        return user == "ann"

    wrap = as_async if is_async else lambda function: function
    return AuthConfig(principal=USER, verify=wrap(verify), authorize=wrap(authorize), challenges=["Test"])


# ------------------------------------------------------------------ the check
@forms
@pytest.mark.parametrize("policy", [AuthPolicy.PUBLIC, AuthPolicy.REQUIRED])
@pytest.mark.parametrize("cfg", [CFG, H2], ids=["h1", "h2"])
def test_a_link_is_required(serve, form, policy, cfg, links, clock):
    app, handler = make_app(form), Handler(form)  # no AuthConfig
    app.get("/files/{name}", auth_policy=policy, signed=links)(handler.call)
    app.get("/static-path", auth_policy=policy, signed=links)(handler.call)
    with serve(app, mode=form.mode) as srv, SyncClient(config=cfg, base_url=srv.url()) as c:
        for path in ("/files/a", "/static-path"):
            link = links.sign(path + "?v=1", 60)
            for bad in (path, path + "?v=1", link[:-1], link.replace("v=1", "v=2"), link + "&x=1"):
                for method in ("GET", "HEAD"):
                    assert c.request(method, bad).status_code == 403
            assert SignedLinks(bytes(32), clock=clock).sign(path, 60) != link
            assert c.get(SignedLinks(bytes(32), clock=clock).sign(path, 60)).status_code == 403
            assert handler.calls == []
            assert c.get(link).text == "anonymous"
            head = c.head(link)
            assert (head.status_code, head.content) == (200, b"")
            assert handler.calls == [f"GET {path}", f"HEAD {path}"]
            handler.calls.clear()
            assert c.post(link).status_code == 405
        assert c.get(links.sign("/files/b", 60).replace("/files/b", "/files/a")).status_code == 403
        clock.now += 60
        assert c.get(link).status_code == 403
    assert handler.calls == []


@forms
def test_other_routes_are_not_checked(serve, form, links):
    app, handler = make_app(form), Handler(form)
    app.get("/open")(handler.call)
    app.post("/a")(handler.call)
    app.get("/a", signed=links)(handler.call)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get("/open?link_expires=1&link_signature=x").status_code == 200
        assert c.post("/a").status_code == 200
        assert links.checks == 0
        assert c.get("/a").status_code == 403
        assert links.checks == 1


@forms
def test_each_route_has_its_own_key(serve, form, links, clock):
    other = SignedLinks(bytes(32), clock=clock)
    app, handler = make_app(form), Handler(form)
    app.get("/a", signed=links)(handler.call)
    app.get("/b", signed=other)(handler.call)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get(links.sign("/a", 60)).status_code == 200
        assert c.get(other.sign("/b", 60)).status_code == 200
        assert c.get(other.sign("/a", 60)).status_code == 403
        assert c.get(links.sign("/b", 60)).status_code == 403


@forms
def test_middlewares_see_the_refusal(serve, form, links):
    seen: list[int] = []

    async def async_mw(request: AsyncRequest, handler: Any) -> Any:
        try:
            return await handler(request)
        except HTTPForbidden as exc:
            seen.append(exc.status)
            raise

    def sync_mw(request: SyncRequest, handler: Any) -> Any:
        try:
            return handler(request)
        except HTTPForbidden as exc:
            seen.append(exc.status)
            raise

    handler = Handler(form)
    app = Application(middlewares=[sync_mw if form.mode is THREADED else async_mw])
    app.get("/a", signed=links)(handler.call)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get("/a").status_code == 403
        assert c.get(links.sign("/a", 60)).status_code == 200
    assert seen == [403]


@forms
def test_preflights_need_no_link(serve, form, links):
    app = make_app(form, cors=CORSConfig(allowed_origins=[APP]))
    app.get("/a", signed=links)(Handler(form).call)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        ask = {"Origin": APP, "Access-Control-Request-Method": "GET"}
        assert c.request("OPTIONS", "/a", headers=ask).status_code == 204
        refused = c.get("/a", headers={"Origin": APP})
        assert (refused.status_code, refused.headers["access-control-allow-origin"]) == (403, APP)


@pytest.mark.parametrize("mode", ExecutionMode)
def test_a_websocket_handshake_is_refused(serve, mode, links):
    app = Application()
    app.get("/ws", signed=links)(lambda request: pytest.fail("called"))
    with (
        serve(app, mode=mode) as srv,
        SyncClient(config=CFG, base_url=srv.url()) as c,
        pytest.raises(WebSocketHandshakeError, match="403"),
        c.websocket(links.sign("/ws", 60)),
    ):
        pytest.fail("connected")


# ------------------------------------------------------------------ with a login
@forms
@pytest.mark.parametrize("async_auth", [True, False])
def test_a_link_and_a_login_are_both_required(serve, form, async_auth, links):
    if async_auth and form.mode is THREADED:
        pytest.skip("threaded mode needs plain functions")
    calls: list[str] = []
    app, handler = make_app(form, auth=login(calls, is_async=async_auth)), Handler(form)
    app.get("/public", auth_policy=AuthPolicy.PUBLIC, signed=links)(handler.call)
    app.get("/login", signed=links)(handler.call)
    app.get("/admin", permissions=["admin"], signed=links)(handler.call)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        for path in ("/public", "/login", "/admin"):
            assert c.get(path, headers=ANN).status_code == 403
        assert calls == handler.calls == []  # the link is checked first: it costs no login attempt
        assert c.get(links.sign("/public", 60), headers=ANN).text == "anonymous"
        assert calls == []
        link = links.sign("/login", 60)
        refused = c.get(link)
        assert (refused.status_code, refused.headers["www-authenticate"]) == (401, "Test")
        assert c.get(link, headers=BOB).text == "bob"
        assert calls == ["verify", "verify"]
        link = links.sign("/admin", 60)
        assert c.get(link).status_code == 401
        assert c.get(link, headers=BOB).status_code == 403
        assert handler.calls == ["GET /public", "GET /login"]
        assert c.get(link, headers=ANN).text == "ann"


# ------------------------------------------------------------------ views and files
class AsyncPage(AsyncView):
    async def get(self) -> Response:
        return Response(text="page")


class SyncPage(SyncView):
    def get(self) -> Response:
        return Response(text="page")


class AsyncForm(AsyncPage):
    async def post(self) -> Response:
        return Response(text="posted")


class SyncForm(SyncPage):
    def post(self) -> Response:
        return Response(text="posted")


class AsyncOwnDispatch(AsyncPage):
    async def dispatch(self) -> Response:
        return Response(text="own")


class SyncOwnDispatch(SyncPage):
    def dispatch(self) -> Response:
        return Response(text="own")


@forms
@pytest.mark.parametrize("auth", [True, False])
def test_views(serve, form, auth, links):
    app = make_app(form, auth=login([], is_async=False) if auth else None)
    app.add_view("/page", AsyncPage if form.async_handler else SyncPage, auth_policy=AuthPolicy.PUBLIC, signed=links)
    app.add_view(
        "/own", AsyncOwnDispatch if form.async_handler else SyncOwnDispatch, auth_policy=AuthPolicy.PUBLIC, signed=links
    )
    app.put("/page", auth_policy=AuthPolicy.PUBLIC)(Handler(form).call)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        link = links.sign("/page", 60)
        assert c.get("/page").status_code == 403
        assert c.get(link).text == "page"
        assert c.head(link).status_code == 200
        # Without a handler for the method: a 405 as everywhere, before the link is looked at.
        refused = c.post("/page")
        assert (refused.status_code, refused.headers["allow"]) == (405, "GET, PUT")
        # An own dispatch() takes any method, a link does not.
        link = links.sign("/own", 60)
        assert c.get("/own").status_code == 403
        assert c.get(link).text == "own"
        assert c.post(link).status_code == 403


@forms
def test_static_files(serve, form, links, tmp_path: Path):
    (tmp_path / "a.txt").write_text("content")
    app = make_app(form)
    app.add_static("/files", tmp_path, signed=links)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get("/files/a.txt").status_code == 403
        assert c.get("/files/missing").status_code == 403  # does not tell which files exist
        assert c.get(links.sign("/files/a.txt", 60)).text == "content"
        assert c.get(links.sign("/files/missing", 60)).status_code == 404


# ------------------------------------------------------------------ registration
def test_every_registration_takes_the_option(links):
    async def handler(request: AsyncRequest) -> Response:
        return Response()

    routes = RouteTableDef()
    routes.get("/table", signed=links)(handler)
    routes.view("/table-view", signed=links)(AsyncPage)
    app = Application()
    app.add_routes(routes)
    app.get("/get", signed=links)(handler)
    app.head("/head", signed=links)(handler)
    app.view("/view", signed=links)(SyncPage)
    app.route("get", "/route", signed=links)(handler)
    app.add_route("GET", "/add-route", handler, signed=links)
    app.add_route("GET", "/get-of-a-view", AsyncForm, signed=links)  # its POST has no route
    app.add_view("/add-view", AsyncPage, signed=links)
    app.router.add_route("HEAD", "/router", handler, signed=links)
    app.router.add_view("/router-view", SyncPage, signed=links)
    app.add_static("/static", ".", signed=links)
    app.router.add(Route("GET", "/class", handler, signed=links))
    assert len(app.router) == 13
    assert all(route.signed is links for route in app.router)
    assert app.get("/plain")(handler) is handler
    assert app.router.resolve("GET", "/plain").route.signed is None


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "QUERY"])
def test_other_methods_are_refused_at_registration(links, method):
    app = Application()
    match = f"signed.*GET and HEAD.*{method}"
    for register in (app.route, RouteTableDef().route):
        with pytest.raises(ValueError, match=match):
            register(method, "/", signed=links)
    for add in (app.add_route, app.router.add_route, Route):
        with pytest.raises(ValueError, match=match):
            add(method, "/", lambda request: Response(), signed=links)
    assert len(app.router) == 0


def test_a_route_for_every_method_is_refused(links):
    """Only a view tells which methods it has."""

    class Any_(SyncView):
        def dispatch(self) -> Response:
            return Response()

    app = Application()
    for handler in (lambda request: Response(), as_async(lambda request: Response()), Any_):
        with pytest.raises(ValueError, match=r"signed.*GET and HEAD.*every method"):
            app.add_route("*", "/", handler, signed=links)
        with pytest.raises(ValueError, match=r"signed.*GET and HEAD.*every method"):
            app.view("/", signed=links)(handler)
    for view in (AsyncForm, SyncForm):
        with pytest.raises(ValueError, match=r"signed.*GET and HEAD.*Form.*POST"):
            app.add_view("/", view, signed=links)
    routes = RouteTableDef()
    routes.view("/", signed=links)(AsyncForm)
    with pytest.raises(ValueError, match="signed"):
        app.add_routes(routes)
    assert len(app.router) == 0


@pytest.mark.parametrize("value", [True, False, KEY, SignedLinks, "links", object()])
def test_only_signed_links_are_accepted(value):
    app = Application()
    for register in (app.get, RouteTableDef().get):
        with pytest.raises(TypeError, match="signed must be a SignedLinks or SignedRequests"):
            register("/", signed=value)
    with pytest.raises(TypeError, match="signed must be a SignedLinks or SignedRequests"):
        app.add_static("/s", ".", signed=value)
    with pytest.raises(TypeError, match="signed must be a SignedLinks or SignedRequests"):
        app.add_view("/v", SyncPage, signed=value)


def test_websocket_routes_do_not_take_the_option(links):
    for register in (Application().websocket, RouteTableDef().websocket):
        with pytest.raises(TypeError, match="signed"):
            register("/ws", signed=links)


# ------------------------------------------------------------------ an async check_subject
auto_forms = pytest.mark.parametrize("form", [form for form in FORMS if form.values[0].mode is AUTO])


class Sessions:
    """Knows which sessions are valid, and what it was asked."""

    def __init__(self, *valid: str) -> None:
        self.valid = set(valid)
        self.asked: list[tuple[type[Request], str]] = []
        self.answer: Callable[[str], Any] = lambda session: session in self.valid

    async def check(self, request: AsyncRequest, session: str) -> bool:
        self.asked.append((type(request), session))
        await asyncio.sleep(0)  # it can wait
        answer: bool = self.answer(session)
        return answer


@auto_forms
@pytest.mark.parametrize("cfg", [CFG, H2], ids=["h1", "h2"])
def test_an_async_check_subject(serve, form, cfg, clock):
    sessions, events = Sessions("s1"), []
    links = SignedLinks(KEY, clock=clock, check_subject=sessions.check)
    app, handler = make_app(form, on_security_event=events.append), Handler(form)
    app.get("/a", signed=links)(handler.call)
    with serve(app, mode=form.mode) as srv, SyncClient(config=cfg, base_url=srv.url()) as c:
        link = links.sign("/a", 60, subject="s1")
        assert c.get(link).status_code == 200
        assert c.head(link).status_code == 200
        assert sessions.asked == [(AsyncRequest, "s1")] * 2
        assert handler.calls == ["GET /a", "HEAD /a"]
        assert events == []
        handler.calls.clear()
        sessions.asked.clear()

        sessions.valid.clear()  # a logout
        assert c.get(link).status_code == 403
        assert sessions.asked == [(AsyncRequest, "s1")]
        assert [(e.kind, e.outcome, e.reason) for e in events] == [
            (SecurityEventKind.SIGNED_LINK, SecurityEventOutcome.DENIED, SecurityEventReason.INVALID_LINK)
        ]
        # Not asked about a link that is wrong anyway, or has no subject.
        sessions.asked.clear()
        assert c.get("/a").status_code == 403
        assert c.get(link.replace("s1", "s2")).status_code == 403
        assert handler.calls == []
        assert c.get(links.sign("/a", 60)).status_code == 200
        clock.now += 60
        assert c.get(link).status_code == 403
        assert sessions.asked == []
        assert len(events) == 4


@auto_forms
@pytest.mark.filterwarnings("error")
def test_an_async_check_subject_that_fails_lets_nobody_in(serve, form, clock):
    def broken(session: str) -> bool:
        raise RuntimeError("the session store is broken")

    async def coroutine() -> bool:
        raise AssertionError("awaited")

    sessions = Sessions()
    links = SignedLinks(KEY, clock=clock, check_subject=sessions.check)
    app, handler = make_app(form), Handler(form)
    app.get("/a", signed=links)(handler.call)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        for answer in (broken, lambda s: None, lambda s: 1, lambda s: s, lambda s: coroutine()):
            sessions.answer = answer
            assert c.get(links.sign("/a", 60, subject="s1")).status_code == 500
    assert len(sessions.asked) == 5
    assert handler.calls == []


@auto_forms
@pytest.mark.parametrize("async_login", [True, False])
def test_an_async_check_subject_comes_before_the_login(serve, form, async_login, clock):
    sessions, calls = Sessions("s1"), []
    links = SignedLinks(KEY, clock=clock, check_subject=sessions.check)
    app, handler = make_app(form, auth=login(calls, is_async=async_login)), Handler(form)
    app.get("/a", signed=links, permissions=["read"])(handler.call)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get(links.sign("/a", 60, subject="s2"), headers=ANN).status_code == 403
        assert calls == []
        link = links.sign("/a", 60, subject="s1")
        assert c.get(link).status_code == 401
        assert c.get(link, headers=BOB).status_code == 403
        assert handler.calls == []
        assert c.get(link, headers=ANN).text == "ann"


@pytest.mark.parametrize("middleware", [False, True])
def test_an_async_check_subject_for_views_and_files(serve, middleware, clock, tmp_path: Path):
    (tmp_path / "a.txt").write_text("a file")
    sessions = Sessions("s1")
    links = SignedLinks(KEY, clock=clock, check_subject=sessions.check)
    app = make_app(Form(AUTO, True, middleware))

    class Async(AsyncView):
        async def get(self) -> Response:
            return Response(text="async")

    class Sync(SyncView):
        def get(self) -> Response:
            return Response(text="sync")

    app.add_view("/async", Async, signed=links)
    app.add_view("/sync", Sync, signed=links)
    app.add_static("/files", tmp_path, signed=links)
    with serve(app) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        for path, text in {"/async": "async", "/sync": "sync", "/files/a.txt": "a file"}.items():
            assert c.get(links.sign(path, 60, subject="s1")).text == text
            assert c.get(links.sign(path, 60, subject="s2")).status_code == 403
            sessions.asked.clear()
            assert c.post(links.sign(path, 60, subject="s2")).status_code == 405
            assert sessions.asked == []


def test_threaded_mode_needs_a_plain_check_subject(serve, clock):
    class Later:
        async def __call__(self, request: AsyncRequest, session: str) -> bool:
            raise AssertionError("asked")

    def handler(request: SyncRequest) -> Response:
        return Response()

    for check in (Sessions().check, functools.partial(Sessions().check), Later()):
        links = SignedLinks(KEY, clock=clock, check_subject=check)
        app = Application()
        app.get("/a", signed=links)(handler)
        with pytest.raises(TypeError, match=r"threaded mode.*check_subject.*GET /a"), serve(app, mode=THREADED):
            pytest.fail("started")

    app = Application(runtime_routes=True)
    app.get("/open")(handler)
    with serve(app, mode=THREADED):
        with pytest.raises(TypeError, match=r"threaded mode.*check_subject.*GET /a"):
            app.router.add_route("GET", "/a", handler, signed=links)
        assert len(app.router) == 1


def test_a_guard_that_cannot_await_lets_nobody_in(clock):
    """The server refuses such routes at the start. This is for a path that misses that."""
    links = SignedLinks(KEY, clock=clock, check_subject=Sessions("s1").check)
    app = Application()
    route = app.add_route("GET", "/a", lambda request: Response(), signed=links)
    request = make_mocked_sync_request("GET", links.sign("/a", 60, subject="s1"))
    with pytest.raises(TypeError, match="check_subject is an async def"):
        _DispatchBase(app, None).guard(request, route)
