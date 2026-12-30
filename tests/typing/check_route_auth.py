"""Static typing checks for ``AuthConfig`` and the access options of routes (mypy --strict, not pytest)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Collection, Hashable
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network
from typing import Any, assert_type

from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncView,
    AuthConfig,
    AuthPolicy,
    BanList,
    CredentialSource,
    CredentialStatus,
    Identity,
    LoginCredentials,
    LoginProtection,
    NetworkList,
    RateLimit,
    RateLimiter,
    RateLimitKey,
    RateLimitTier,
    RateLimitTiers,
    Request,
    RequestKey,
    Response,
    Route,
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


@routes.put("/sync", auth_policy=AuthPolicy.PUBLIC, networks=("fd00::/8",))
def sync_handler(request: SyncRequest) -> Response:
    assert_type(request.get(USER), User | None)
    return Response()


@app.websocket("/ws", permissions={"read"}, networks=["::1"])
async def ws(request: AsyncRequest) -> None: ...


class AView(AsyncView):
    async def get(self) -> Response:
        return Response()


app.add_view("/a", AView, permissions=("read",), networks=None)
app.add_route("GET", "/route", sync_handler, auth_policy=AuthPolicy.PUBLIC)
app.add_static("/static", ".", auth_policy=AuthPolicy.PUBLIC)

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


async def identify_name_async(request: AsyncRequest) -> str | None:
    return None


# One plain def for both forms of verify.
protection = LoginProtection(networks=RateLimiter(20, 900), accounts=RateLimiter(5, 900), bans=BanList())
managed_async = AuthConfig(principal=USER, verify=verify_async, challenges=["Bearer"], identify=identify)
managed_sync = AuthConfig(principal=USER, verify=verify_sync, challenges=["Bearer"], identify=identify_key)
assert_type(managed_async, AuthConfig[User])
assert_type(managed_sync, AuthConfig[User])
AuthConfig(principal=USER, verify=verify_async, challenges=["Bearer"], identify=identify_async)
CredentialSource(verify=verify_async, identify=identify_async)
Application(auth=managed_async, login_protection=protection)
Application(auth=managed_sync, login_protection=protection)
assert_type(LoginCredentials().account, Hashable | None)
assert_type(LoginCredentials(account=("tenant", "ann")), LoginCredentials)
LoginCredentials(account="ann").account = "bob"  # type: ignore[misc]
LoginCredentials(account=["ann"])  # type: ignore[arg-type]
AuthConfig(principal=USER, verify=verify_async, challenges=["Bearer"], identify=identify_name_async)  # type: ignore[arg-type]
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


# Other credentials: sources of the same principal, written like verify.
key_async = CredentialSource(verify=verify_async, identify=identify_key)
key_sync = CredentialSource(verify=verify_sync, identify=identify_key)
assert_type(key_async, CredentialSource[User])
either_async = AuthConfig(
    principal=USER, verify=verify_async, challenges=["Bearer"], identify=identify, fallbacks=[key_async]
)
either_sync = AuthConfig(
    principal=USER, verify=verify_sync, challenges=["Bearer"], identify=identify, fallbacks=(key_sync,)
)
assert_type(either_async, AuthConfig[User])
assert_type(either_sync, AuthConfig[User])
AuthConfig(principal=USER, verify=verify_any, challenges=["Bearer"], fallbacks=[CredentialSource(verify=verify_any)])
Application(auth=either_async, login_protection=protection)
CredentialSource(verify=verify_sync, identify=identify_name)  # type: ignore[arg-type]
CredentialSource(verify_sync)  # type: ignore[call-arg]
key_sync.verify = verify_sync  # type: ignore[misc]
AuthConfig(principal=USER, verify=verify_sync, challenges=["Bearer"], fallbacks=[verify_sync])  # type: ignore[list-item]
other_key = CredentialSource(verify=verify_other)
assert_type(other_key, CredentialSource[int])
# Another principal than the key holds.
AuthConfig(principal=USER, verify=verify_sync, challenges=["Bearer"], fallbacks=[other_key])  # type: ignore[misc]


# The token of one resource: a principal of its own kind, next to the user, with challenges made for the request.
@dataclass(frozen=True)
class CameraGuest:
    camera_id: str


VIEWER: RequestKey[User | CameraGuest] = RequestKey("viewer")


async def verify_camera_async(request: AsyncRequest) -> CameraGuest | None:
    return CameraGuest(request.match_info["id"])


def verify_camera_sync(request: SyncRequest) -> CameraGuest | None:
    return CameraGuest(request.match_info["id"])


scoped_async = AuthConfig(
    principal=VIEWER,
    verify=verify_async,
    challenges=challenges_async,
    identify=identify,
    fallbacks=[CredentialSource(verify=verify_camera_async, identify=identify_key)],
)
scoped_sync = AuthConfig(
    principal=VIEWER,
    verify=verify_sync,
    challenges=challenges_sync_only,
    identify=identify,
    fallbacks=[CredentialSource(verify=verify_camera_sync, identify=identify_key)],
)
assert_type(scoped_async, AuthConfig[User | CameraGuest])
assert_type(scoped_sync, AuthConfig[User | CameraGuest])


@app.get("/cameras/{id}/snapshot")
async def snapshot_async(request: AsyncRequest) -> Response:
    assert_type(request[VIEWER], User | CameraGuest)
    assert_type(scoped_async.identity(request), Identity[User | CameraGuest])
    return Response()


@app.get("/cameras/{id}/snapshot")
def snapshot_sync(request: SyncRequest) -> Response:
    assert_type(scoped_sync.identity(request).principal, User | CameraGuest | None)
    return Response()


# The key holds users only: a guest can't be its principal.
AuthConfig(  # type: ignore[misc]
    principal=USER,
    verify=verify_sync,
    challenges=["Bearer"],
    fallbacks=[CredentialSource(verify=verify_camera_sync)],
)


# Optional routes: the handler asks the config, in both forms.
@app.get("/camera/{id}", auth_policy=AuthPolicy.OPTIONAL)
async def camera_async(request: AsyncRequest) -> Response:
    identity = either_async.identity(request)
    assert_type(identity, Identity[User])
    assert_type(identity.status, CredentialStatus)
    assert_type(identity.principal, User | None)
    assert_type(request.get(USER), User | None)
    either_async.require(request)  # type: ignore[attr-defined]
    identity.status = CredentialStatus.ACCEPTED  # type: ignore[misc]
    return Response()


@routes.get("/camera/{id}", auth_policy=AuthPolicy.OPTIONAL, networks=lan)
def camera_sync(request: SyncRequest) -> Response:
    assert_type(either_sync.identity(request), Identity[User])
    either_sync.require(request)  # type: ignore[attr-defined]
    return Response()


app.add_route("GET", "/optional", camera_sync, auth_policy=AuthPolicy.OPTIONAL)
app.add_route("GET", "/required", camera_sync, auth_policy=AuthPolicy.REQUIRED, permissions=["read"])
app.add_view("/optional-view", AView, auth_policy=AuthPolicy.OPTIONAL)
app.websocket("/optional-ws", auth_policy=AuthPolicy.OPTIONAL)(ws)
routes.websocket("/public-ws", auth_policy=AuthPolicy.PUBLIC)(ws)
assert_type(app.router.add_route("GET", "/policy", camera_sync).auth_policy, AuthPolicy)
app.get("/", auth_policy="optional")  # type: ignore[arg-type]
app.get("/", auth_policy=True)  # type: ignore[arg-type]

AuthConfig(principal=USER, verify=verify_sync)  # type: ignore[call-arg]
AuthConfig(principal=USER, verify=verify_other, challenges=["Bearer"])  # type: ignore[arg-type]
Application(auth=verify_sync)  # type: ignore[arg-type]
app.get("/", public=True)  # type: ignore[call-arg]
app.get("/", permissions=None)  # type: ignore[arg-type]
app.get("/", networks=[10])  # type: ignore[list-item]
Application(networks=[10])  # type: ignore[list-item]
NetworkList([10])  # type: ignore[list-item]
NetworkList(None)  # type: ignore[arg-type]
lan.networks = ()  # type: ignore[misc]

# The same options in an update of the routes (Application(runtime_routes=True)), in both forms.
with app.update_routes() as update:
    assert_type(update.add_route("GET", "/later", camera_sync, auth_policy=AuthPolicy.OPTIONAL), Route)
    update.add_route("GET", "/later-async", camera_async, auth_policy=AuthPolicy.OPTIONAL)
    update.add_view("/later-view", AView, auth_policy=AuthPolicy.OPTIONAL)
    update.get("/later-get", auth_policy=AuthPolicy.OPTIONAL)(camera_async)
    update.websocket("/later-ws", auth_policy=AuthPolicy.OPTIONAL)(ws)
    update.add_routes(routes)
    update.get("/", auth_policy="optional")  # type: ignore[arg-type]
    update.add_static("/static", ".", auth_policy=AuthPolicy.PUBLIC)


# ---------------------------------------------------------------- rate limits
async def refuse_async(request: AsyncRequest, retry_after: int) -> Response:
    return Response(status=429)


def refuse_sync(request: SyncRequest, retry_after: int) -> Response:
    return Response(status=429)


def by_path(request: Request) -> str:
    return request.path


per_user = RateLimit(20, 60, refusal=refuse_async)
per_client = RateLimit(lambda: 100, 1.5, key=RateLimitKey.CLIENT, refusal=refuse_sync)
RateLimit(1, 60, key=by_path, max_keys=10)
assert_type(Application(rate_limit=per_user).rate_limit, tuple[RateLimit | RateLimitTiers, ...])
at_home = RateLimitTier(None, networks=NetworkList(["10.0.0.0/8"]))
by_caller = RateLimitTiers(
    [at_home, RateLimitTier(per_user, networks=["fd00::/8"], authenticated=True)], default=per_user
)
Application(rate_limit=by_caller).get("/tiers", rate_limit=[by_caller, per_client])
Application().websocket("/tiers-ws", rate_limit=by_caller)
Application().add_static("/tiers-files", ".", rate_limit=by_caller)
RouteTableDef(rate_limit=[by_caller])
for entry in Application().protection_report():
    assert_type(entry.rate_limits, tuple[RateLimit | RateLimitTiers, ...])
RateLimitTiers([at_home])  # type: ignore[call-arg]
RateLimitTiers([per_user], default=None)  # type: ignore[list-item]
RateLimitTier(per_user, ["10.0.0.0/8"])  # type: ignore[call-arg]
RateLimitTier(20, authenticated=True)  # type: ignore[arg-type]
Application().get("/tiers", rate_limit=at_home)  # type: ignore[arg-type]
Application().get("/limited", rate_limit=[per_user, per_client])
Application().websocket("/limited-ws", rate_limit=per_user)
Application().add_static("/limited-files", ".", rate_limit=None)
RouteTableDef(rate_limit=per_client)
RateLimit(20, 60, by_path)  # type: ignore[call-arg]
RateLimit("20", 60)  # type: ignore[arg-type]
Application().get("/limited", rate_limit=20)  # type: ignore[arg-type]


# ---------------------------------------------------------------- groups of routes
own = AuthConfig(principal=USER, verify=verify_async, challenges=["Bearer"])
table = RouteTableDef(auth=own, auth_policy=AuthPolicy.REQUIRED, networks=["10.0.0.0/8"], max_body_size=10)
assert_type(table.add_route("GET", "/group", async_handler), Route)
assert_type(table.add_static("/group-files", ".", auth=None), Route)
assert_type(table.routes, list[Route])
table.websocket("/group-ws", auth=own)
Application().add_routes(table)
Application().get("/own", auth=own)
RouteTableDef(auth="x")  # type: ignore[arg-type]
RouteTableDef(name="x")  # type: ignore[call-arg]
table.websocket("/group-ws", body=None)  # type: ignore[call-arg]
