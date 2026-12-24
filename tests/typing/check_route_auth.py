"""Static typing checks for ``AuthConfig`` and the access options of routes (mypy --strict, not pytest)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Collection, Hashable
from ipaddress import IPv4Network, IPv6Network
from typing import Any, assert_type

from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncView,
    AuthConfig,
    BanList,
    LoginCredentials,
    LoginProtection,
    NetworkList,
    RateLimiter,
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


def identify(request: Request) -> LoginCredentials | None:
    token = request.headers.get("Authorization")
    return None if token is None else LoginCredentials(account=token.partition(".")[0])


def identify_key(request: Request) -> LoginCredentials:
    return LoginCredentials()


async def identify_async(request: AsyncRequest) -> LoginCredentials | None:
    return None


def identify_name(request: Request) -> str | None:
    return None


# One plain def for both forms of verify.
protection = LoginProtection(networks=RateLimiter(20, 900), accounts=RateLimiter(5, 900), bans=BanList())
managed_async = AuthConfig(principal=USER, verify=verify_async, challenges=["Bearer"], identify=identify)
managed_sync = AuthConfig(principal=USER, verify=verify_sync, challenges=["Bearer"], identify=identify_key)
assert_type(managed_async, AuthConfig[User])
assert_type(managed_sync, AuthConfig[User])
assert_type(managed_sync.identify, Callable[[Request], LoginCredentials | None] | None)
assert_type(async_auth.identify, Callable[[Request], LoginCredentials | None] | None)
Application(auth=managed_async, login_protection=protection)
Application(auth=managed_sync, login_protection=protection)
assert_type(LoginCredentials().account, Hashable | None)
assert_type(LoginCredentials(account=("tenant", "ann")), LoginCredentials)
LoginCredentials(account="ann").account = "bob"  # type: ignore[misc]
LoginCredentials(account=["ann"])  # type: ignore[arg-type]
AuthConfig(principal=USER, verify=verify_async, challenges=["Bearer"], identify=identify_async)  # type: ignore[arg-type]
AuthConfig(principal=USER, verify=verify_sync, challenges=["Bearer"], identify=identify_name)  # type: ignore[arg-type]


def challenges(request: Request) -> list[str]:
    return [f'Bearer resource_metadata="{request.public_origin}/.well-known/oauth-protected-resource"']


def challenges_tuple(request: Request) -> tuple[str, ...]:
    return ("Bearer", "Basic")


async def challenges_async(request: AsyncRequest) -> list[str]:
    return ["Bearer"]


def challenges_sync_only(request: SyncRequest) -> list[str]:
    return ["Bearer"]


def challenges_async_only(request: AsyncRequest) -> list[str]:
    return ["Bearer"]


async def challenges_async_base(request: Request) -> tuple[str, ...]:
    return ("Bearer",)


def challenges_name(request: Request) -> str | None:
    return None


async def challenges_async_name(request: AsyncRequest) -> int:
    return 1


async def challenges_async_sync_request(request: SyncRequest) -> list[str]:
    return ["Bearer"]


# An async def next to an async def verify, a plain def in both forms.
made_async = AuthConfig(principal=USER, verify=verify_async, challenges=challenges_async)
made_plain = AuthConfig(principal=USER, verify=verify_async, challenges=challenges)
made_sync = AuthConfig(principal=USER, verify=verify_sync, challenges=challenges_tuple, identify=identify)
assert_type(made_async, AuthConfig[User])
assert_type(made_plain, AuthConfig[User])
assert_type(made_sync, AuthConfig[User])
assert_type(
    made_async.challenges,
    Collection[str]
    | Callable[[AsyncRequest], Awaitable[Collection[str]]]
    | Callable[[AsyncRequest], Collection[str]]
    | Callable[[SyncRequest], Collection[str]],
)
Application(auth=made_async)
Application(auth=made_plain, login_protection=protection)
Application(auth=made_sync, login_protection=protection)
AuthConfig(principal=USER, verify=verify_async, challenges=challenges_async_base)
AuthConfig(principal=USER, verify=verify_async, challenges=challenges_async_only)
AuthConfig(principal=USER, verify=verify_sync, challenges=challenges_sync_only)
AuthConfig(principal=USER, verify=verify_sync, challenges=challenges_name)  # type: ignore[arg-type]
AuthConfig(principal=USER, verify=verify_async, challenges=challenges_async_name)  # type: ignore[arg-type]
AuthConfig(principal=USER, verify=verify_async, challenges=challenges_async_sync_request)  # type: ignore[arg-type]
AuthConfig(principal=USER, verify=verify_sync, challenges=[1])  # type: ignore[list-item]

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
