"""Static typing checks for ``AuthConfig`` and the access options of routes (mypy --strict, not pytest)."""

from __future__ import annotations

from ipaddress import IPv4Network, IPv6Network
from typing import Any, assert_type

from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncView,
    AuthConfig,
    NetworkList,
    Request,
    RequestKey,
    Response,
    RouteTableDef,
    SyncRequest,
)


class User:
    name = "ann"


USER = RequestKey("user", User)


async def verify_async(request: AsyncRequest) -> User | None:
    return User() if await request.read() else None


async def authorize_async(request: AsyncRequest, user: User, permissions: frozenset[str]) -> bool:
    return user.name in permissions


def verify_sync(request: SyncRequest) -> User | None:
    return User() if request.read() else None


def authorize_sync(request: SyncRequest, user: User, permissions: frozenset[str]) -> bool:
    return user.name in permissions


def verify_any(request: Request) -> User:
    return User()


def verify_other(request: Request) -> int | None:
    return 1


async_auth = AuthConfig(principal=USER, verify=verify_async, authorize=authorize_async, challenges=["Bearer"])
sync_auth = AuthConfig(principal=USER, verify=verify_sync, authorize=authorize_sync, challenges=("Bearer",))
assert_type(async_auth, AuthConfig[User])
assert_type(sync_auth, AuthConfig[User])
AuthConfig(principal=USER, verify=verify_any, challenges=["Bearer"])
app = Application(auth=async_auth)
assert_type(app.auth, AuthConfig[Any] | None)
routes = RouteTableDef()


@app.get("/async", permissions=["read"], networks=["10.0.0.0/8", IPv4Network("192.168.0.0/16")])
async def async_handler(request: AsyncRequest) -> Response:
    assert_type(request[USER], User)
    return Response()


@routes.put("/sync", public=True, networks=("fd00::/8",))
def sync_handler(request: SyncRequest) -> Response:
    assert_type(request.get(USER), User | None)
    return Response()


@app.websocket("/ws", permissions={"read"}, networks=["::1"])
async def ws(request: AsyncRequest) -> None: ...


class AView(AsyncView):
    async def get(self) -> Response:
        return Response()


app.add_view("/a", AView, permissions=("read",), networks=None)
app.add_route("GET", "/route", sync_handler, public=True)
app.add_static("/static", ".", public=True)

lan = NetworkList(["10.0.0.0/8", IPv4Network("192.168.0.0/16")])
assert_type(lan.networks, tuple[IPv4Network | IPv6Network, ...])
lan.replace(["fd00::/8"])
lan.replace(lan.networks)
app.put("/lan", networks=lan)(sync_handler)
app.put("/lan-async", networks=lan)(async_handler)
routes.websocket("/lan-ws", networks=lan)(ws)
app.add_view("/lan-view", AView, networks=lan)
app.add_static("/lan-static", ".", networks=lan)
Application(networks=lan)
Application(networks=["10.0.0.0/8"])

AuthConfig(principal=USER, verify=verify_sync)  # type: ignore[call-arg]
AuthConfig(principal=USER, verify=verify_other, challenges=["Bearer"])  # type: ignore[arg-type]
Application(auth=verify_sync)  # type: ignore[arg-type]
app.get("/", public="yes")  # type: ignore[arg-type]
app.get("/", permissions=None)  # type: ignore[arg-type]
app.get("/", networks=[10])  # type: ignore[list-item]
Application(networks=[10])  # type: ignore[list-item]
NetworkList([10])  # type: ignore[list-item]
NetworkList(None)  # type: ignore[arg-type]
lan.networks = ()  # type: ignore[misc]
