"""The router tries only routes whose literal prefix the path has: with the same result as trying all."""

from __future__ import annotations

import itertools
import random
import re
import time

import pytest
from wirehawk.client import SyncClient
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncView,
    AuthConfig,
    AuthPolicy,
    RequestKey,
    Response,
    SyncRequest,
    SyncView,
)
from wirehawk.web.routing import _ENCODED_SLASH, Route, RouteMatch, Router, _pick


async def handler(request: AsyncRequest) -> None:
    pass


def resolve_all(router: Router, method: str, path: str) -> RouteMatch:
    """What resolve() must return: every dynamic route is tried in registration order."""
    table = router._table
    allowed: set[str] = set()
    if (methods := table.static.get(path)) is not None:
        if (route := _pick(methods, method)) is not None:
            return table._match(route, {})
        allowed.update(methods)
    for route in table.dynamic:
        params = route.match(path)
        if params is None:
            continue
        if route.method == method:
            return table._match(route, params)
        if route.method == "*" or (method == "HEAD" and route.method == "GET"):
            if route.prefix:
                return RouteMatch(route, params)
            return table._match(_pick(table.dynamic_methods[route._pattern], method) or route, params)
        allowed.add(route.method)
    return RouteMatch(None, {}, frozenset(allowed))


SEGMENTS = ("a", "b", "ab", "{x}", "a{x}", "{x}b", "{x:.*}", "{x:[^/]*}", "{x:a/b}", "{x:[ab]{1,2}}", "a{", "")


class AnyCase(Route):
    """Matches what its path doesn't tell."""

    def match(self, path: str) -> dict[str, str] | None:
        return super().match(path.lower())


def random_router(rng: random.Random) -> Router:
    router = Router()
    for _ in range(rng.randrange(1, 40)):
        parts = [rng.choice(SEGMENTS) for _ in range(rng.randrange(1, 5))]
        path = "/" + "/".join(p.replace("x", f"x{i}", 1) for i, p in enumerate(parts))
        try:
            kind = rng.random()
            if kind < 0.05:
                router.add(AnyCase("GET", path, handler))
            elif kind < 0.2:
                router.add(Route("GET", "/" + "/".join(p for p in parts if "{" not in p), handler, prefix=True))
            else:
                router.add_route(rng.choice(("GET", "POST", "HEAD", "*")), path, handler)
        except ValueError:  # the same static route twice
            pass
    return router


@pytest.mark.parametrize("seed", range(20))
def test_same_result_as_trying_all_routes(seed):
    rng = random.Random(seed)
    names = ("a", "b", "A", "ab", "aab", "", "c", "a{", f"a{_ENCODED_SLASH}b", "ü")
    matches = 0
    for _ in range(10):
        router = random_router(rng)
        for _ in range(200):
            path = "/" + "/".join(rng.choice(names) for _ in range(rng.randrange(1, 6)))
            for method in ("GET", "HEAD", "POST", "PUT", "*", "get", "BREW"):
                got, expected = router.resolve(method, path), resolve_all(router, method, path)
                assert got.route is expected.route, (method, path)
                assert (got.params, got.allowed) == (expected.params, expected.allowed), (method, path)
                matches += got.route is not None
        for path in ("", "*", "/"):
            assert router.resolve("OPTIONS", path) == resolve_all(router, "OPTIONS", path)
    assert matches > 100


def test_the_first_registered_wins_across_prefixes():
    for paths in (["/{rest:.*}", "/api/{name}"], ["/api/{name}", "/{rest:.*}"]):
        router = Router()
        for path in paths:
            router.add_route("GET", path, handler)
        route = router.resolve("GET", "/api/x").route
        assert route is not None
        assert route.path == paths[0]


def test_a_mount_answers_for_its_root_in_order():
    router = Router()
    tree = router.add(Route("GET", "/files/", handler, prefix=True))
    router.add_route("GET", "/{name}", handler)
    assert router.resolve("GET", "/files") == RouteMatch(tree, {"tail": ""})
    assert router.resolve("GET", "/files/a/b") == RouteMatch(tree, {"tail": "a/b"})


def test_routes_with_their_own_matching_are_tried_for_every_path():
    router = Router()
    guarded = router.add(AnyCase("GET", "/api/{name}", handler))
    pattern = router.add(Route("GET", "/item", handler, regex=re.compile("/item-(?P<id>[0-9]+)")))
    tree = router.add(AnyCase("GET", "/files", handler, prefix=True))
    router.add_route("GET", "/{rest:.*}", handler)
    assert router.resolve("GET", "/API/x") == RouteMatch(guarded, {"name": "x"})
    assert router.resolve("GET", "/item-7") == RouteMatch(pattern, {"id": "7"})
    assert router.resolve("GET", "/FILES/a") == RouteMatch(tree, {"tail": "a"})


def test_a_parameter_that_closes_its_own_group():
    """The pattern is then ``/api/(?P<x>[0-9]+)|(/health)``."""
    router = Router()
    route = router.add_route("GET", "/api/{x:[0-9]+)|(/health}", handler)
    assert router.resolve("GET", "/health").route is route
    assert router.resolve("GET", "/api/7").route is route


def test_a_route_added_after_a_lookup_is_found():
    router = Router()
    router.add_route("GET", "/api/{name}", handler)
    assert router.resolve("GET", "/api/x/y").route is None
    route = router.add_route("GET", "/api/{name}/y", handler)
    assert router.resolve("GET", "/api/x/y").route is route


def test_static_matches_are_ready_and_requests_add_none():
    router = Router()
    get = router.add_route("GET", "/", handler)
    anym = router.add_route("*", "/any", handler)
    table = router._table
    ready = dict(table.static_matches)
    assert ready.keys() == {("GET", "/"), ("HEAD", "/")}
    assert table.resolve("GET", "/") is table.resolve("GET", "/") is table.resolve("HEAD", "/")
    for i in range(1000):
        assert router.resolve(f"M{i}", "/any").route is anym
        assert router.resolve(f"M{i}", "/").allowed == {"GET"}
        assert router.resolve("GET", f"/{i}").route is None
        assert router.resolve("HEAD", "/").route is get
    assert table.static_matches == ready  # whatever clients ask for


@pytest.mark.parametrize("order", list(itertools.permutations(("GET", "HEAD", "*", "POST"))))
def test_static_precedence_does_not_depend_on_the_order(order):
    router = Router()
    routes = {}
    for method in order:
        assert router.resolve("GET", "/x").route is (routes.get("GET") or routes.get("*"))
        assert router.resolve("HEAD", "/x").route is (routes.get("HEAD") or routes.get("GET") or routes.get("*"))
        routes[method] = router.add_route(method, "/x", handler)
    for method in order:
        assert router.resolve(method, "/x").route is routes[method]
    put = router.resolve("PUT", "/x")
    assert put.route is routes["*"] and put.allowed == {"GET", "HEAD", "POST"}
    assert router.resolve("GET", "/x").allowed == frozenset()


def test_a_refused_duplicate_changes_no_match():
    router = Router()
    first = router.add_route("GET", "/x", handler)
    with pytest.raises(ValueError, match="duplicate route GET /x"):
        router.add_route("GET", "/x", handler)
    assert router.resolve("GET", "/x").route is router.resolve("HEAD", "/x").route is first


def test_params_of_a_result_are_the_callers_own():
    router = Router()
    router.add_route("GET", "/x", handler)
    for method in ("GET", "HEAD"):
        router.resolve(method, "/x").params["spoiled"] = "1"
        assert router.resolve(method, "/x").params == {}


def test_static_matches_follow_updates():
    router = Router(runtime_routes=True)
    get = router.add_route("GET", "/x", handler)
    router.freeze()
    before = router._table
    assert router.resolve("GET", "/x").route is router.resolve("HEAD", "/x").route is get
    with router.update_routes() as update:
        update.remove(get)
        head = update.add_route("HEAD", "/x", handler)
    assert router.resolve("HEAD", "/x").route is head
    assert router.resolve("GET", "/x").route is None and router.resolve("GET", "/x").allowed == {"HEAD"}
    with router.update_routes() as update:
        update.remove(head)
        new = update.add_route("GET", "/x", handler)
    assert router.resolve("GET", "/x").route is router.resolve("HEAD", "/x").route is new
    with router.update_routes() as update:
        update.remove(new)
    assert router.resolve("GET", "/x") == RouteMatch(None, {})
    assert before.resolve("GET", "/x").route is get  # a request that took the old table keeps to it


def test_only_routes_with_the_prefix_are_tried(monkeypatch):
    router = Router()
    for i in range(300):
        router.add_route("GET", f"/api/area{i}/{{name}}", handler)
    tried = []
    match = Route.match
    monkeypatch.setattr(Route, "match", lambda self, path: tried.append(self.path) or match(self, path))
    assert router.resolve("GET", "/api/area299/x").params == {"name": "x"}
    assert router.resolve("GET", "/api/nothing/x").route is None
    assert tried == ["/api/area299/{name}"]


@pytest.mark.parametrize("seed", range(5))
def test_same_result_after_updates_while_the_server_runs(seed):
    rng = random.Random(seed)
    router = Router(runtime_routes=True)
    router.freeze()
    matches = 0
    for _ in range(30):
        with router.update_routes() as update:
            routes = list(router)
            for route in rng.sample(routes, len(routes) // 2):
                update.remove(route)
            for _ in range(5):
                prefix = "/".join(rng.choice(("a", "b")) for _ in range(rng.randrange(1, 4)))
                update.add_route(rng.choice(("GET", "POST")), f"/{prefix}/{{name}}", handler)
        for _ in range(50):
            path = "/" + "/".join(rng.choice(("a", "b")) for _ in range(rng.randrange(1, 5)))
            got, expected = router.resolve("GET", path), resolve_all(router, "GET", path)
            assert got.route is expected.route, path
            assert (got.params, got.allowed) == (expected.params, expected.allowed), path
            matches += got.route is not None
    assert matches > 100


def test_a_path_of_slashes_is_cheap():
    router = Router()
    router.add_route("GET", "/api/{name}", handler)
    path = "/" * 200_000
    start = time.perf_counter()
    assert router.resolve("GET", path).route is None
    assert time.perf_counter() - start < 0.5  # with every prefix of it: tens of seconds


class AView(AsyncView):
    async def get(self) -> Response:
        return Response()


class SView(SyncView):
    def get(self) -> Response:
        return Response()


async def ahandler(request: AsyncRequest) -> Response:
    return Response()


def shandler(request: SyncRequest) -> Response:
    return Response()


class Tagged(Route):
    """Matches by more than its class and its path tell."""

    tag = ""

    def match(self, path: str) -> dict[str, str] | None:
        return {"tag": self.tag} if path.startswith(f"/{self.tag}/") else None


def tagged(tag: str, method: str, handler: object, path: str = "/x/{y}") -> Route:
    route = Tagged(method, path, handler)  # type: ignore[arg-type]
    route.tag = tag
    return route


@pytest.mark.parametrize("path", ["/b/1", "/c/1"])
@pytest.mark.parametrize(("view", "other"), [(AView, ahandler), (SView, shandler)])
def test_a_shared_path_string_opens_no_protected_view(serve, view, other, path):
    """Two routes with a ``regex`` of their own: "/a" is only their name."""
    app = Application(
        auth=AuthConfig(principal=RequestKey("user", str), verify=lambda request: None, challenges=["Test"])
    )
    app.router.add(Route("*", "/a", view, regex=re.compile("/b/.*")))
    app.router.add(Route("GET", "/a", other, regex=re.compile("/c/.*"), auth_policy=AuthPolicy.PUBLIC))
    with serve(app) as srv, SyncClient(trust_env=False, base_url=srv.url()) as c:
        for method in ("GET", "HEAD"):
            assert c.request(method, path).status_code == (401 if path == "/b/1" else 200)


def test_only_routes_of_one_pattern_go_before_a_view():
    router = Router()
    view = router.add(Route("*", "/a", AView, regex=re.compile("/b/(?P<x>.*)")))
    get = router.add(Route("GET", "/a", ahandler, regex=re.compile("/c/(?P<y>.*)")))
    same = router.add(Route("POST", "/a", ahandler, regex=re.compile("/b/(?P<x>.*)")))
    static = router.add(Route("PUT", "/a", ahandler))
    assert router.resolve("GET", "/b/1") == RouteMatch(view, {"x": "1"}, frozenset({"POST"}))
    assert router.resolve("HEAD", "/b/1").route is view
    assert router.resolve("POST", "/b/1") == RouteMatch(same, {"x": "1"})
    assert router.resolve("GET", "/c/1") == RouteMatch(get, {"y": "1"})
    assert router.resolve("PUT", "/a").route is static


def test_a_static_view_names_only_the_methods_of_its_path():
    router = Router()
    view = router.add(Route("*", "/a", AView))
    router.add(Route("POST", "/a", ahandler))
    router.add(Route("DELETE", "/a", ahandler, regex=re.compile("/c/.*")))
    assert router.resolve("PUT", "/a") == RouteMatch(view, {}, frozenset({"POST"}))


def test_a_route_with_its_own_match_goes_before_a_view_only_if_it_matches():
    router = Router()
    view = router.add(tagged("b", "*", AView))
    other = router.add(tagged("c", "GET", ahandler))
    post = router.add(tagged("b", "POST", ahandler))
    plain = router.add_route("GET", "/x/{y}", ahandler)
    assert router.resolve("GET", "/b/1").route is view
    assert router.resolve("POST", "/b/1") == RouteMatch(post, {"tag": "b"})
    assert router.resolve("GET", "/c/1") == RouteMatch(other, {"tag": "c"})
    assert router.resolve("GET", "/x/1") == RouteMatch(plain, {"y": "1"})
