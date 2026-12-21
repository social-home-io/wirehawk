"""Typed state keys (AppKey / RequestKey), Application state and request item access."""

from __future__ import annotations

import copy
import pickle
from types import SimpleNamespace

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import (
    AppKey,
    Application,
    AsyncRequest,
    Request,
    RequestKey,
    Response,
    SyncMiddleware,
    SyncRequest,
)
from wirehawk.web.config import ExecutionMode
from wirehawk.web.keys import AppState, RequestState

CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)


class Database:
    pass


def make_request(cls: type[Request] = AsyncRequest) -> Request:
    channel = SimpleNamespace(exchange=SimpleNamespace(target="/x", method="GET"))
    return cls(channel, Application(), None)  # type: ignore[arg-type]


# ------------------------------------------------------------------ keys
def test_keys_have_names_types_and_a_readable_repr():
    db = AppKey("db", Database)
    assert (db.name, db.type) == ("db", Database)
    assert repr(db) == "<AppKey 'db' type=Database>"
    untyped: AppKey[int] = AppKey("count")
    assert untyped.type is None and repr(untyped) == "<AppKey 'count'>"
    generic = RequestKey("ids", list[int])
    assert repr(generic) == "<RequestKey 'ids' type=list[int]>"
    # Subscripted construction (AppKey[int]("n")) works despite __slots__.
    assert AppKey[int]("n").name == "n"


def test_keys_are_hashed_and_compared_by_identity():
    a, b = AppKey("db", Database), AppKey("db", Database)
    assert a != b and a == a
    assert len({a, b}) == 2
    assert a != "db" and RequestKey("db") != a
    # Copies keep the identity (a key is a constant, not a value).
    assert copy.copy(a) is a and copy.deepcopy(a) is a


def test_keys_validate_the_name_and_are_final():
    with pytest.raises(TypeError, match="name must be a str"):
        AppKey(1)  # type: ignore[arg-type]
    with pytest.raises(TypeError):

        class Sub(AppKey):  # type: ignore[misc]
            pass

    with pytest.raises(AttributeError):
        AppKey("x").other = 1  # type: ignore[attr-defined]


def test_keys_are_not_picklable_by_value():
    # Unpickling would mint a new key that never matches the original.
    with pytest.raises(TypeError):
        pickle.dumps(AppKey("db"))


# ------------------------------------------------------------------ Application
def test_application_typed_item_access():
    db_key = AppKey("db", Database)
    db = Database()
    app = Application()
    assert isinstance(app.state, AppState) and isinstance(app.state, dict)
    app[db_key] = db
    app["legacy"] = 1  # string keys keep working
    assert app[db_key] is db and app.state[db_key] is db and app.state["legacy"] == 1
    assert db_key in app and "legacy" in app and AppKey("db", Database) not in app
    assert app.state.get(db_key) is db
    other: AppKey[int] = AppKey("other")
    assert app.state.get(other) is None and app.state.get(other, 5) == 5
    with pytest.raises(KeyError):
        app[other]
    del app[db_key]
    assert db_key not in app and app.state == {"legacy": 1}
    # app.get stays the route decorator.
    assert callable(app.get("/x"))


@pytest.mark.parametrize("method", ["get", "head", "post", "put", "patch", "delete", "options", "view", "websocket"])
def test_route_decorators_reject_a_non_str_path_eagerly(method):
    # aiohttp code reads state with app.get(KEY): that must fail loudly, not
    # return a (truthy, non-None) decorator that makes `is not None` checks pass.
    from wirehawk.web import RouteTableDef

    key = AppKey("db", Database)
    for target in (Application(), RouteTableDef()):
        with pytest.raises(TypeError, match=r"use app\.state\.get\(key\)"):
            getattr(target, method)(key)
    with pytest.raises(TypeError, match="route path must be a str"):
        Application().route("GET", b"/x")  # type: ignore[arg-type]


def test_application_state_is_assignable():
    app = Application()
    shared = {"a": 1}
    app.state = shared  # pre-existing code replacing the dict keeps working, unchanged
    assert app.state is shared and app["a"] == 1
    app["b"] = 2
    assert shared == {"a": 1, "b": 2}


# ------------------------------------------------------------------ requests
@pytest.mark.parametrize("cls", [AsyncRequest, SyncRequest])
def test_request_item_access(cls):
    user_key = RequestKey("user", str)
    request = make_request(cls)
    assert request._state is None  # nothing allocated until used
    assert user_key not in request and "user" not in request
    assert request.get(user_key) is None and request.get(user_key, "anon") == "anon"
    assert request._state is None  # reads do not allocate either
    with pytest.raises(KeyError):
        request[user_key]
    with pytest.raises(KeyError):
        del request[user_key]
    request[user_key] = "alice"
    request["plain"] = 1
    assert request[user_key] == "alice" and request["plain"] == 1
    assert user_key in request and request.get(user_key) == "alice"
    # request.state is the same storage
    assert isinstance(request.state, RequestState) and request.state[user_key] == "alice"
    assert request.state["plain"] == 1
    del request[user_key]
    assert user_key not in request and request.state == {"plain": 1}
    with pytest.raises(TypeError):
        iter(request)


def test_request_state_is_lazy_and_assignable():
    request = make_request()
    assert request._state is None
    state = request.state
    assert state == {} and request.state is state  # created once, then reused
    shared = {"x": 1}
    request.state = shared  # legacy assignment keeps working, unchanged
    assert request.state is shared and request["x"] == 1 and "x" in request


# ------------------------------------------------------------------ end to end
USER = RequestKey("user", str)
GREETING = AppKey("greeting", str)


def test_typed_keys_through_middlewares_and_handlers(serve):
    seen_after: list[object] = []

    async def auth(request, handler):
        request[USER] = "alice"
        response = await handler(request)
        seen_after.append(request.get("from_handler"))  # writes by handlers are visible here
        return response

    class Tag(SyncMiddleware):
        def __call__(self, request, handler):
            request["tag"] = "t"
            return handler(request)

    app = Application(middlewares=[auth])

    async def startup(a: Application) -> None:
        a[GREETING] = "hello"

    app.on_startup.append(startup)

    @app.get("/a")
    async def a(request: AsyncRequest) -> Response:
        return Response(text=f"{request.app[GREETING]} {request[USER]} {request.get('tag', '-')}")

    @app.get("/s")
    def s(request: SyncRequest) -> Response:  # a blocking handler sees the async middleware's items
        request["from_handler"] = "sync"
        return Response(text=f"{request.app[GREETING]} {request[USER]}")

    with serve(app) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get("/a").text == "hello alice -"
        assert c.get("/s").text == "hello alice"
    assert seen_after == [None, "sync"]

    threaded = Application(middlewares=[Tag()])
    threaded[GREETING] = "hi"

    @threaded.get("/t")
    def t(request: SyncRequest) -> Response:
        return Response(text=f"{request.app[GREETING]} {request['tag']} {USER in request}")

    with serve(threaded, mode=ExecutionMode.THREADED) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get("/t").text == "hi t False"
