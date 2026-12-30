"""Every option of a route reaches it, however it is registered: a guard must not get lost on the way."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from wirehawk.web import (
    Application,
    AsyncView,
    AuthConfig,
    AuthPolicy,
    BodyDelivery,
    CORSConfig,
    CrossSite,
    NetworkList,
    PlainHTTP,
    RateLimit,
    RequestKey,
    Response,
    Route,
    Router,
    RouteTableDef,
    SignedLinks,
    SyncRequest,
    SyncView,
)
from wirehawk.web.routing import RouteDef, RouteOptions

VALUES: dict[str, Any] = {
    "max_body_size": 7,
    "body_read_timeout": 8.0,
    "body_total_timeout": 8.5,
    "body": BodyDelivery.COMPLETE,
    "write_timeout": 9.0,
    "cors": CORSConfig(allowed_origins=["https://app.example"]),
    "permissions": frozenset({"read"}),
    "networks": NetworkList(["10.0.0.0/8"]),
    "plain_http": PlainHTTP.REDIRECT,
    "signed": SignedLinks(bytes(32)),
    "auth_policy": AuthPolicy.PUBLIC,
    "cross_site": CrossSite.ALLOW,
    "auth": AuthConfig(principal=RequestKey("user", str), verify=lambda request: None, challenges=["Test"]),
    "rate_limit": (RateLimit(5, 60),),
}


def handler(request: SyncRequest) -> Response:
    return Response()


class AView(AsyncView):
    async def get(self) -> Response:
        return Response()


class SView(SyncView):
    def get(self) -> Response:
        return Response()


def of_app(register: Callable[..., Any]) -> Callable[..., Route]:
    def add(**options: Any) -> Route:
        app = Application()
        register(app, **options)
        return next(iter(app.router))

    return add


def of_table(register: Callable[..., Any]) -> Callable[..., Route]:
    def table(app: Application, **options: Any) -> None:
        routes = RouteTableDef()
        register(routes, **options)
        app.add_routes(routes)

    return of_app(table)


def of_table_defaults(register: Callable[..., Any]) -> Callable[..., Route]:
    def table(app: Application, **options: Any) -> None:
        routes = RouteTableDef(**options)
        register(routes)
        app.add_routes(routes)

    return of_app(table)


def of_update(register: Callable[..., Any]) -> Callable[..., Route]:
    def add(**options: Any) -> Route:
        app = Application()
        with app.update_routes() as update:
            register(update, **options)
        return next(iter(app.router))

    return add


ENTRY_POINTS: dict[str, Callable[..., Route]] = {
    "app.route": of_app(lambda app, **o: app.route("GET", "/", **o)(handler)),
    "app.get": of_app(lambda app, **o: app.get("/", **o)(handler)),
    "app.head": of_app(lambda app, **o: app.head("/", **o)(handler)),
    "app.view": of_app(lambda app, **o: app.view("/", **o)(SView)),
    "app.add_route": of_app(lambda app, **o: app.add_route("GET", "/", handler, **o)),
    "app.add_view-async": of_app(lambda app, **o: app.add_view("/", AView, **o)),
    "app.add_view-sync": of_app(lambda app, **o: app.add_view("/", SView, **o)),
    "router.add_route": of_app(lambda app, **o: app.router.add_route("GET", "/", handler, **o)),
    "router.add_view": of_app(lambda app, **o: app.router.add_view("/", SView, **o)),
    "table.get": of_table(lambda table, **o: table.get("/", **o)(handler)),
    "table.view": of_table(lambda table, **o: table.view("/", **o)(SView)),
    "table.add_route": of_table(lambda table, **o: table.add_route("GET", "/", handler, **o)),
    "table.add_view": of_table(lambda table, **o: table.add_view("/", SView, **o)),
    "defaults.get": of_table_defaults(lambda table: table.get("/")(handler)),
    "defaults.add_route": of_table_defaults(lambda table: table.add_route("GET", "/", handler)),
    "defaults.add_view": of_table_defaults(lambda table: table.add_view("/", SView)),
    "update.get": of_update(lambda update, **o: update.get("/", **o)(handler)),
    "update.add_route": of_update(lambda update, **o: update.add_route("GET", "/", handler, **o)),
}


def test_the_values_cover_every_option() -> None:
    assert VALUES.keys() == RouteOptions.__annotations__.keys()
    fields = RouteDef.__dataclass_fields__.keys() - {"method", "path", "handler", "name"}
    assert fields == VALUES.keys() <= Route.__dataclass_fields__.keys()


@pytest.mark.parametrize("add", ENTRY_POINTS.values(), ids=ENTRY_POINTS)
@pytest.mark.parametrize("option", VALUES)
def test_an_option_reaches_the_route(add: Callable[..., Route], option: str) -> None:
    plain = add()
    route = add(**{option: VALUES[option]})
    assert getattr(route, option) == VALUES[option] != getattr(plain, option)
    for other in VALUES.keys() - {option}:
        assert getattr(route, other) == getattr(plain, other), other


@pytest.mark.parametrize(
    "option", ["write_timeout", "cors", "permissions", "networks", "signed", "auth_policy", "auth"]
)
def test_an_option_of_files(option: str) -> None:
    given = {option: VALUES[option]}
    for route in (Application().add_static("/f", ".", **given), RouteTableDef(**given).add_static("/f", ".")):
        assert getattr(route, option) == VALUES[option]


@pytest.mark.parametrize("option", ["permissions", "networks", "auth_policy", "auth"])
def test_an_option_of_a_websocket(option: str) -> None:
    app, table = Application(), RouteTableDef(**{option: VALUES[option]})
    app.websocket("/", **{option: VALUES[option]})(handler)
    table.websocket("/")(handler)
    for routes in (app.router, table):
        assert [getattr(route, option) for route in routes] == [VALUES[option]] * 2  # GET and CONNECT


@pytest.mark.parametrize("name", ["public", "is_async", "prefix", "regex"])
def test_what_is_no_option_is_refused(name: str) -> None:
    routes, app = RouteTableDef(), Application()
    for register in (
        lambda **o: routes.get("/", **o),
        lambda **o: app.get("/", **o),
        lambda **o: app.add_route("GET", "/", handler, **o),
        lambda **o: app.add_view("/", SView, **o),
        lambda **o: Router().add_route("GET", "/", handler, **o),
    ):
        with pytest.raises(TypeError, match=name):
            register(**{name: True})
    assert len(app.router) == 0
