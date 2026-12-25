"""``Application(runtime_routes=True)``: routes that change while the server runs, the same in both execution modes."""

from __future__ import annotations

import functools
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import (
    Application,
    AsyncView,
    AuthConfig,
    AuthPolicy,
    CORSConfig,
    ExecutionConfig,
    ExecutionMode,
    Request,
    RequestKey,
    Response,
    Route,
    Router,
    RouteTableDef,
    RouteUpdate,
    ServerConfig,
    SyncServer,
    SyncView,
)

AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)
SITE = "https://app.example"
USER = RequestKey("user", str)


@dataclass(frozen=True)
class Form:
    """The execution mode, and how the handlers are written."""

    mode: ExecutionMode
    async_handler: bool


FORMS = [
    pytest.param(Form(AUTO, True), id="auto-async"),
    pytest.param(Form(AUTO, False), id="auto-sync"),
    pytest.param(Form(THREADED, False), id="threaded"),
]
forms = pytest.mark.parametrize("form", FORMS)


def as_async(function: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(function)
    async def call(*args: Any) -> Any:
        return function(*args)

    return call


def handler(form: Form, run: Callable[[Request], Response]) -> Callable[..., Any]:
    return as_async(run) if form.async_handler else run


def text(value: str) -> Callable[[Request], Response]:
    return lambda request: Response(text=value)


def make_app(form: Form, **options: Any) -> Application:
    options.setdefault("runtime_routes", True)
    return Application(config=ServerConfig(execution=ExecutionConfig(mode=form.mode)), **options)


def ok(request: Request) -> Response:
    return Response(text="ok")


# ------------------------------------------------------------------ the router
def test_routes_are_fixed_by_default():
    app = Application()
    assert app.runtime_routes is False and app.router.runtime_routes is False
    first = app.add_route("GET", "/", ok)
    app.freeze()
    with pytest.raises(RuntimeError, match=r"after the server started; Application\(runtime_routes=True\)"):
        app.add_route("GET", "/late", ok)
    with pytest.raises(RuntimeError, match="runtime_routes=True"):
        app.update_routes()
    with pytest.raises(RuntimeError, match="runtime_routes=True"):
        app.get("/late")(ok)
    with pytest.raises(RuntimeError, match="runtime_routes=True"):
        app.add_static("/late", ".")
    assert list(app.router) == [first]


def test_an_update_that_was_open_at_the_start_is_refused():
    app = Application()
    update = app.update_routes()
    update.add_route("GET", "/late", ok)
    app.freeze()
    with pytest.raises(RuntimeError, match="runtime_routes=True"), update:
        pass
    assert len(app.router) == 0


@pytest.mark.parametrize("value", [1, "yes", None])
def test_runtime_routes_is_a_bool(value):
    with pytest.raises(TypeError, match="runtime_routes must be a bool"):
        Application(runtime_routes=value)
    with pytest.raises(TypeError, match="runtime_routes must be a bool"):
        Router(runtime_routes=value)


def test_updates_before_the_start_need_no_option():
    app = Application()
    old = app.add_route("GET", "/old", ok)
    with app.update_routes() as update:
        assert isinstance(update, RouteUpdate)
        update.remove(old)
        new = update.add_route("GET", "/new", ok)
    assert list(app.router) == [new]


def test_every_way_to_register_works_in_an_update(tmp_path):
    class Async(AsyncView):
        async def get(self) -> Response:  # pragma: no cover - not called
            return Response()

    class Sync(SyncView):
        def get(self) -> Response:  # pragma: no cover - not called
            return Response()

    table = RouteTableDef()
    table.post("/table")(ok)
    router = Router(runtime_routes=True)
    router.freeze()
    with router.update_routes() as update:
        a = update.add_route("GET", "/a", ok, name="a")
        view = update.add_view("/view", Async)
        update.add_view("/sync-view", Sync)
        update.add_routes(table)
        files = update.add_static("/files/", tmp_path, name="files")
        assert update.get("/deco/{id}", name="deco")(ok) is ok
        update.websocket("/ws")(ok)
        assert len(router) == 0  # nothing yet
        assert update.added[:2] == (a, view) and update.removed == ()
    assert [(r.method, r.path) for r in router] == [
        ("GET", "/a"),
        ("*", "/view"),
        ("*", "/sync-view"),
        ("POST", "/table"),
        ("GET", "/ws"),
        ("CONNECT", "/ws"),
        ("GET", "/files"),
        ("GET", "/deco/{id}"),
    ]
    assert router.named("files") is files and files.prefix
    assert router.resolve("GET", "/files/x.txt").params == {"tail": "x.txt"}
    assert router.resolve("HEAD", "/deco/7").route is router.named("deco")
    with router.update_routes() as update:
        update.remove(files)
        deco = router.named("deco")
        update.remove(deco)
        assert update.removed == (files, deco)
    assert router.resolve("GET", "/files/x.txt").route is None
    assert router.resolve("GET", "/deco/7").route is None
    for name in ("files", "deco"):
        with pytest.raises(KeyError):
            router.named(name)


def test_single_routes_are_added_to_a_started_router():
    app = Application(runtime_routes=True)
    assert app.runtime_routes is True
    app.freeze()
    route = app.add_route("GET", "/one", ok)
    app.get("/two")(ok)
    assert [r.path for r in app.router] == ["/one", "/two"]
    assert app.router.resolve("GET", "/one").route is route


def failing_updates() -> list[Any]:
    def duplicate_path(update: RouteUpdate, kept: Route) -> None:
        update.add_route("GET", "/new", ok)
        update.add_route("GET", "/kept", ok)

    def duplicate_name(update: RouteUpdate, kept: Route) -> None:
        update.add_route("GET", "/new", ok)
        update.add_route("GET", "/other", ok, name="kept")

    def duplicate_in_update(update: RouteUpdate, kept: Route) -> None:
        update.add_route("GET", "/new", ok)
        update.add_route("GET", "/new", ok)

    def unknown_route(update: RouteUpdate, kept: Route) -> None:
        update.add_route("GET", "/new", ok)
        update.remove(Route("GET", "/never", ok))

    def removed_twice(update: RouteUpdate, kept: Route) -> None:
        update.remove(kept)
        update.remove(kept)

    def equal_but_another(update: RouteUpdate, kept: Route) -> None:
        update.remove(Route("GET", "/kept", ok, "kept"))  # removal goes by the object

    def invalid_route(update: RouteUpdate, kept: Route) -> None:
        update.remove(kept)
        update.add_route("GET", "no-slash", ok)

    def raises(update: RouteUpdate, kept: Route) -> None:
        update.remove(kept)
        update.add_route("GET", "/new", ok)
        raise LookupError("discovery failed")

    def not_a_route(update: RouteUpdate, kept: Route) -> None:
        update.remove(kept)
        update.remove("kept")  # type: ignore[arg-type]

    return [
        pytest.param(duplicate_path, ValueError, "duplicate route GET /kept", id="duplicate-path"),
        pytest.param(duplicate_name, ValueError, "duplicate route name 'kept'", id="duplicate-name"),
        pytest.param(duplicate_in_update, ValueError, "duplicate route GET /new", id="duplicate-in-update"),
        pytest.param(unknown_route, ValueError, "not registered: GET /never", id="unknown-route"),
        pytest.param(removed_twice, ValueError, "removes the route already: GET /kept", id="removed-twice"),
        pytest.param(equal_but_another, ValueError, "not registered: GET /kept", id="equal-route"),
        pytest.param(invalid_route, ValueError, "must start with '/'", id="invalid-route"),
        pytest.param(raises, LookupError, "discovery failed", id="block-raises"),
        pytest.param(not_a_route, TypeError, "route must be a Route, got str", id="not-a-route"),
    ]


@pytest.mark.parametrize(("change", "error", "message"), failing_updates())
def test_a_failed_update_changes_nothing(change, error, message):
    router = Router(runtime_routes=True)
    kept = router.add_route("GET", "/kept", ok, name="kept")
    pattern = router.add_route("GET", "/items/{id}", ok)
    router.freeze()
    table = router._table
    with pytest.raises(error, match=message), router.update_routes() as update:
        change(update, kept)
    assert router._table is table
    assert list(router) == [kept, pattern] and router.named("kept") is kept
    assert router.resolve("GET", "/kept").route is kept
    assert router.resolve("GET", "/new").route is None


def test_an_update_is_used_once():
    router = Router(runtime_routes=True)
    update = router.update_routes()
    with update:
        update.add_route("GET", "/", ok)
    for call in (
        lambda: update.add_route("GET", "/x", ok),
        lambda: update.remove(next(iter(router))),
        update.__enter__,
        lambda: update.__exit__(None, None, None),
    ):
        with pytest.raises(RuntimeError, match="route update is over"):
            call()
    failed = router.update_routes()
    with pytest.raises(LookupError), failed:
        raise LookupError
    with pytest.raises(RuntimeError, match="route update is over"), failed:
        pass  # pragma: no cover
    assert len(router) == 1


def test_one_update_replaces_a_route_and_its_name():
    router = Router(runtime_routes=True)
    first = router.add_route("GET", "/api", text("1"), name="api")
    pattern = router.add_route("GET", "/api/{id}", text("1"), name="item")
    router.freeze()
    with router.update_routes() as update:
        update.remove(first)
        update.remove(pattern)
        second = update.add_route("GET", "/api", text("2"), name="api")
        moved = update.add_route("GET", "/v2/{id}", text("2"), name="item")
    assert router.named("api") is second and router.resolve("GET", "/api").route is second
    assert router.named("item") is moved and router.named("item").url_for(id="7") == "/v2/7"
    assert router.resolve("GET", "/api/7").route is None
    assert len(router) == 2


@pytest.mark.parametrize("path", ["/x", "/x/{id}"], ids=["static", "dynamic"])
def test_methods_of_a_path_follow_the_updates(path):
    router = Router(runtime_routes=True)
    url = path.replace("{id}", "1")
    get = router.add_route("GET", path, ok)
    router.freeze()
    assert router.resolve("POST", url).allowed == frozenset({"GET"})
    with router.update_routes() as update:
        post = update.add_route("POST", path, ok)
        anym = update.add_route("*", path, ok)
    assert router.resolve("POST", url).route is post
    assert router.resolve("HEAD", url).route is get  # GET for HEAD, before "*"
    match = router.resolve("PUT", url)
    assert match.route is anym and match.allowed == frozenset({"GET", "POST"})
    with router.update_routes() as update:
        update.remove(get)
    assert router.resolve("HEAD", url).route is anym
    assert router.resolve("GET", url).route is anym
    assert router.resolve("PUT", url).allowed == frozenset({"POST"})
    with router.update_routes() as update:
        update.remove(anym)
    match = router.resolve("GET", url)
    assert match.route is None and match.allowed == frozenset({"POST"})
    with router.update_routes() as update:
        update.remove(post)
    assert router.resolve("POST", url) == router.resolve("POST", "/nowhere")
    assert len(router) == 0 and not router._table.siblings and not router._table.dynamic_methods


def test_remaining_patterns_keep_their_order_and_new_ones_come_last():
    router = Router(runtime_routes=True)
    by_id = router.add_route("GET", r"/items/{id:\d+}", ok)
    by_slug = router.add_route("GET", "/items/{slug}", ok)
    static = router.add_route("GET", "/items/new", ok)
    router.freeze()
    with router.update_routes() as update:
        catch_all = update.add_route("GET", "/{tail:.*}", ok)
        update.add_route("GET", "/items/{late}", ok)
    assert router.resolve("GET", "/items/42").route is by_id
    assert router.resolve("GET", "/items/abc").route is by_slug
    assert router.resolve("GET", "/items/new").route is static
    assert router.resolve("GET", "/other").route is catch_all
    with router.update_routes() as update:
        update.remove(by_id)
    assert router.resolve("GET", "/items/42").route is by_slug
    assert [r.path for r in router][:2] == ["/items/new", "/items/{slug}"]


def test_a_table_that_a_request_took_stays_as_it_was():
    router = Router(runtime_routes=True)
    old = router.add_route("GET", "/old", ok, cors=CORSConfig(allowed_origins=[SITE]))
    router.freeze()
    taken = router._table
    with router.update_routes() as update:
        update.remove(old)
        update.add_route("GET", "/new", ok)
    assert taken.resolve("GET", "/old").route is old and taken.cors is True
    assert taken.resolve("GET", "/new").route is None and list(taken) == [old]
    assert router._table.cors is False and router.resolve("GET", "/old").route is None


def test_updates_from_many_threads_all_arrive():
    router = Router(runtime_routes=True)
    router.freeze()
    threads, per_thread = 8, 25
    barrier = threading.Barrier(threads)
    errors: list[BaseException] = []

    def work(number: int) -> None:
        try:
            barrier.wait(10)
            for i in range(per_thread):
                with router.update_routes() as update:
                    update.add_route("GET", f"/t{number}/{i}", ok, name=f"t{number}-{i}")
                    update.add_route("GET", f"/t{number}/{i}/{{id}}", ok)
        except BaseException as exc:  # pragma: no cover - reported below
            errors.append(exc)

    workers = [threading.Thread(target=work, args=(n,)) for n in range(threads)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(30)
    assert not errors
    assert len(router) == threads * per_thread * 2
    assert all(router.named(f"t{n}-{i}").path == f"/t{n}/{i}" for n in range(threads) for i in range(per_thread))


# ------------------------------------------------------------------ a running server
@forms
def test_routes_come_and_go_while_the_server_runs(serve, form):
    app = make_app(form)
    app.add_route("GET", "/", handler(form, ok))
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/late").status_code == 404
        with app.update_routes() as update:
            late = update.add_route("GET", "/late", handler(form, text("late")), name="late")
            item = update.add_route("PUT", "/items/{id}", handler(form, lambda r: Response(text=r.match_info["id"])))
        assert c.get(srv.url() + "/late").text == "late"
        assert c.put(srv.url() + "/items/7").text == "7"
        refused = c.get(srv.url() + "/items/7")
        assert (refused.status_code, refused.headers["allow"]) == (405, "PUT")
        assert app.url_for("late") == "/late"
        single = app.add_route("GET", "/single", handler(form, text("single")))  # an update of one route
        assert c.get(srv.url() + "/single").text == "single"
        with app.update_routes() as update:
            update.remove(late)
            update.remove(item)
            update.remove(single)
            update.add_route("GET", "/late", handler(form, text("again")))
        assert c.get(srv.url() + "/late").text == "again"
        assert c.put(srv.url() + "/items/7").status_code == 404
        assert c.get(srv.url() + "/single").status_code == 404
        assert c.get(srv.url() + "/").text == "ok"
        with pytest.raises(KeyError):
            app.url_for("late")


@forms
def test_a_handler_updates_the_routes_and_finishes_on_a_removed_route(serve, form):
    """From the event loop (``async def``) and from a worker thread (``def``): the request keeps its route."""
    app = make_app(form)
    routes: dict[str, Route] = {}

    def install(request: Request) -> Response:
        with app.update_routes() as update:
            routes["plugin"] = update.add_route("GET", "/plugin", handler(form, uninstall))
        return Response(text="installed")

    def uninstall(request: Request) -> Response:
        with app.update_routes() as update:
            update.remove(routes["plugin"])
        assert request.match_info.route is routes["plugin"]
        assert app.router.resolve("GET", "/plugin").route is None
        return Response(text="removed myself")

    app.add_route("POST", "/install", handler(form, install))
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert c.post(srv.url() + "/install").text == "installed"
        assert c.get(srv.url() + "/plugin").text == "removed myself"
        assert c.get(srv.url() + "/plugin").status_code == 404


@forms
def test_a_startup_hook_adds_routes(serve, form):
    app = make_app(form)

    def discover(app: Application) -> None:
        assert app.frozen
        with app.update_routes() as update:
            update.add_route("GET", "/found", handler(form, text("found")))

    app.on_startup.append(as_async(discover) if form.mode is AUTO else discover)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/found").text == "found"


@forms
def test_static_files_come_and_go(serve, form, tmp_path: Path):
    (tmp_path / "a.txt").write_text("file a")
    app = make_app(form)
    app.add_route("GET", "/", handler(form, ok))
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/local/a.txt").status_code == 404
        with app.update_routes() as update:
            files = update.add_static("/local", tmp_path)
        assert c.get(srv.url() + "/local/a.txt").text == "file a"
        assert c.request("HEAD", srv.url() + "/local/a.txt").status_code == 200
        assert c.get(srv.url() + "/local/missing.txt").status_code == 404
        with app.update_routes() as update:
            update.remove(files)
        assert c.get(srv.url() + "/local/a.txt").status_code == 404
        with pytest.raises(FileNotFoundError), app.update_routes() as update:
            update.add_route("GET", "/half", handler(form, ok))
            update.add_static("/gone", tmp_path / "missing")
        assert c.get(srv.url() + "/half").status_code == 404


def preflight(c: SyncClient, url: str, method: str) -> Any:
    return c.request("OPTIONS", url, headers={"Origin": SITE, "Access-Control-Request-Method": method})


@forms
def test_cors_follows_the_routes(serve, form):
    """No route has CORS at the start: the first one with it turns preflight answers on, the last one off."""
    app = make_app(form)
    app.add_route("GET", "/plain", handler(form, ok))
    app.add_route("OPTIONS", "/own", handler(form, text("own options")))
    cors = CORSConfig(allowed_origins=[SITE])
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert preflight(c, srv.url() + "/api", "PUT").status_code == 404
        assert preflight(c, srv.url() + "/own", "GET").text == "own options"
        with app.update_routes() as update:
            api = update.add_route("PUT", "/api", handler(form, ok), cors=cors)
        answer = preflight(c, srv.url() + "/api", "PUT")
        assert answer.status_code == 204
        assert answer.headers["access-control-allow-origin"] == SITE
        assert answer.headers["access-control-allow-methods"] == "PUT"
        assert c.put(srv.url() + "/api", headers={"Origin": SITE}).headers["access-control-allow-origin"] == SITE
        assert "access-control-allow-origin" not in c.get(srv.url() + "/plain", headers={"Origin": SITE}).headers
        assert preflight(c, srv.url() + "/own", "GET").text == "own options"
        with app.update_routes() as update:
            update.remove(api)
            update.add_route("PUT", "/api", handler(form, ok))  # the same route without CORS
        assert app.router._table.cors is False
        answer = preflight(c, srv.url() + "/api", "PUT")
        assert answer.status_code == 405 and "access-control-allow-origin" not in answer.headers
        assert "access-control-allow-origin" not in c.put(srv.url() + "/api", headers={"Origin": SITE}).headers


@forms
def test_the_application_cors_covers_added_routes(serve, form):
    app = make_app(form, cors=CORSConfig(allowed_origins=[SITE]))
    app.add_route("GET", "/", handler(form, ok))
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert preflight(c, srv.url() + "/late", "DELETE").status_code == 404
        late = app.add_route("DELETE", "/late", handler(form, ok))
        assert preflight(c, srv.url() + "/late", "DELETE").headers["access-control-allow-methods"] == "DELETE"
        with app.update_routes() as update:
            update.remove(late)
        assert preflight(c, srv.url() + "/late", "DELETE").status_code == 404


def verify(request: Request) -> str | None:
    return request.headers.get("x-user")


def authorize(request: Request, user: str, permissions: frozenset[str]) -> bool:
    return user == "admin" or not permissions


@forms
def test_added_routes_are_guarded(serve, form):
    auth = AuthConfig(
        principal=USER, verify=handler(form, verify), authorize=handler(form, authorize), challenges=["Bearer"]
    )
    app = make_app(form, auth=auth)
    app.add_route("GET", "/", handler(form, ok), auth_policy=AuthPolicy.PUBLIC)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        with app.update_routes() as update:
            update.add_route("GET", "/private", handler(form, ok))
            admin = update.add_route("GET", "/admin", handler(form, ok), permissions=["manage"])
            update.add_route("GET", "/open", handler(form, ok), auth_policy=AuthPolicy.PUBLIC)
            update.add_route("GET", "/lan", handler(form, ok), auth_policy=AuthPolicy.PUBLIC, networks=["10.0.0.0/8"])
        assert c.get(srv.url() + "/private").status_code == 401
        assert c.get(srv.url() + "/private", headers={"X-User": "ann"}).status_code == 200
        assert c.get(srv.url() + "/admin", headers={"X-User": "ann"}).status_code == 403
        assert c.get(srv.url() + "/admin", headers={"X-User": "admin"}).status_code == 200
        assert c.get(srv.url() + "/open").status_code == 200
        assert c.get(srv.url() + "/lan").status_code == 403
        with app.update_routes() as update:  # a route cannot lose its guard in place: replace it
            update.remove(admin)
            update.add_route("GET", "/admin", handler(form, ok))
        assert c.get(srv.url() + "/admin", headers={"X-User": "ann"}).status_code == 200
        assert c.get(srv.url() + "/admin").status_code == 401


@forms
def test_permissions_need_authorize_in_updates_too(serve, form):
    app = make_app(form, auth=AuthConfig(principal=USER, verify=handler(form, verify), challenges=["Bearer"]))
    app.add_route("GET", "/", handler(form, ok), auth_policy=AuthPolicy.PUBLIC)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        table = app.router._table
        with pytest.raises(ValueError, match=r"routes with permissions: GET /admin; they need"):
            with app.update_routes() as update:
                update.add_route("GET", "/fine", handler(form, ok), auth_policy=AuthPolicy.PUBLIC)
                update.add_route("GET", "/admin", handler(form, ok), permissions=["manage"])
        with pytest.raises(ValueError, match="routes with permissions: GET /admin"):
            app.add_route("GET", "/admin", handler(form, ok), permissions=["manage"])
        assert app.router._table is table
        assert c.get(srv.url() + "/fine").status_code == 404
        assert c.get(srv.url() + "/admin").status_code == 404


def test_threaded_mode_refuses_async_handlers_in_updates(serve):
    class Late(AsyncView):
        async def get(self) -> Response:  # pragma: no cover - never registered
            return Response()

    app = make_app(Form(THREADED, False))
    app.add_route("GET", "/", ok)
    with serve(app, mode=THREADED) as srv, SyncClient(config=CFG) as c:
        with pytest.raises(TypeError, match=r"threaded mode needs plain \(non-async\) handlers; async: GET /late"):
            with app.update_routes() as update:
                update.add_route("GET", "/fine", ok)
                update.add_route("GET", "/late", as_async(ok))
        with pytest.raises(TypeError, match=r"async: \* /view"):
            app.add_view("/view", Late)
        assert c.get(srv.url() + "/fine").status_code == 404
        assert len(app.router) == 1
    # Stopped: nothing checks for a mode until the next start does.
    assert app.router._check is None
    late = app.add_route("GET", "/late", as_async(ok))
    with pytest.raises(TypeError, match="async: GET /late"), serve(app, mode=THREADED):
        pass  # pragma: no cover
    assert app.router._check is None
    with app.update_routes() as update:
        update.remove(late)
    with serve(app, mode=THREADED) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/").text == "ok"


@forms
def test_a_failed_start_stops_checking_the_routes(serve, form):
    app = make_app(form)
    app.add_route("GET", "/", handler(form, ok))

    def fail(app: Application) -> None:
        raise LookupError("no database")

    app.on_startup.append(as_async(fail) if form.mode is AUTO else fail)
    with pytest.raises(LookupError), serve(app, mode=form.mode):
        pass  # pragma: no cover
    assert app.router._check is None


@forms
def test_requests_during_updates_see_whole_updates(serve, form):
    """Clients call a route that stays and a pair that is always replaced together, while updates run."""
    app = make_app(form)
    app.add_route("GET", "/stable", handler(form, ok))
    pair = [
        app.add_route("GET", "/pair/a", handler(form, text("0"))),
        app.add_route("GET", "/pair/{name}", handler(form, text("0"))),
    ]
    stop = threading.Event()
    problems: list[str] = []
    seen: set[str] = set()

    def client(base: str) -> None:
        try:
            with SyncClient(config=CFG) as c:
                while not stop.is_set():
                    stable = c.get(base + "/stable")
                    if (stable.status_code, stable.text) != (200, "ok"):
                        problems.append(f"stable: {stable.status_code}")
                    a, b = c.get(base + "/pair/a"), c.get(base + "/pair/b")
                    if a.status_code != 200 or b.status_code != 200:
                        problems.append(f"pair: {a.status_code} {b.status_code}")
                    seen.add(a.text)
        except BaseException as exc:  # pragma: no cover - reported below
            problems.append(repr(exc))

    with serve(app, mode=form.mode) as srv:
        clients = [threading.Thread(target=client, args=(srv.url(),)) for _ in range(4)]
        generation = 0
        for thread in clients:
            thread.start()
        try:
            deadline = time.monotonic() + 30
            while len(seen) < 5 and time.monotonic() < deadline:
                generation += 1
                with app.update_routes() as update:
                    for route in pair:
                        update.remove(route)
                    pair = [
                        update.add_route("GET", "/pair/a", handler(form, text(str(generation)))),
                        update.add_route("GET", "/pair/{name}", handler(form, text(str(generation)))),
                    ]
                    extra = update.add_route("GET", f"/extra/{generation}", handler(form, ok))
                with app.update_routes() as update:
                    update.remove(extra)
        finally:
            stop.set()
            for thread in clients:
                thread.join(30)
    assert not problems
    assert len(seen) >= 5  # the clients did see the handlers change
    assert len(app.router) == 3


def test_registration_during_start_is_validated(monkeypatch):
    """The last startup check and enabling the live checks must cover every registration."""
    app = Application(runtime_routes=True)
    app.add_route("GET", "/", ok)
    server = SyncServer(app)
    checked = threading.Event()
    started = threading.Event()
    finished = threading.Event()
    errors = []
    check = server._check_routes

    def check_routes(routes):
        check(routes)
        checked.set()
        assert started.wait(2)
        finished.wait(0.1)  # a serialized writer can finish only after startup releases the router

    def register():
        assert checked.wait(2)
        started.set()
        try:
            app.add_route("GET", "/admin", ok, permissions=["manage"])
        except ValueError as exc:
            errors.append(str(exc))
        finally:
            finished.set()

    monkeypatch.setattr(server, "_check_routes", check_routes)
    writer = threading.Thread(target=register)
    writer.start()
    server._claim_routes()
    try:
        writer.join(2)
        assert finished.is_set()
        assert errors and "authorize" in errors[0]
        assert app.router.resolve("GET", "/admin").route is None
    finally:
        server._release_routes()


def test_second_server_cannot_replace_runtime_checks():
    app = Application(runtime_routes=True)
    app.add_route("GET", "/", ok)
    first, second = SyncServer(app), SyncServer(app)
    first._claim_routes()
    try:
        with pytest.raises(RuntimeError, match="already"):
            second._claim_routes()
    finally:
        first._release_routes()


def test_threaded_loop_failure_releases_route_validator():
    def unavailable():
        raise RuntimeError("loop unavailable")

    app = Application(runtime_routes=True)
    app.add_route("GET", "/", ok)
    execution = ExecutionConfig(mode=THREADED, loop_factory=unavailable)
    with pytest.raises(RuntimeError, match="loop unavailable"):
        SyncServer(app, ServerConfig(execution=execution)).start()
    assert app.router._check is None
