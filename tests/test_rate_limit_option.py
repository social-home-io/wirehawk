"""``rate_limit=``: limits as an option of a route, a table and an application."""

from __future__ import annotations

import functools
import json
import threading
import time
from collections.abc import Callable, Hashable
from concurrent.futures import ThreadPoolExecutor
from contextvars import ContextVar
from dataclasses import dataclass
from enum import Enum, StrEnum
from pathlib import Path
from typing import Any

import pytest
from wirehawk import WirehawkError
from wirehawk.client import ClientConfig, SyncClient
from wirehawk.testing import make_mocked_sync_request
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncView,
    AuthConfig,
    AuthPolicy,
    BodyDelivery,
    ExecutionMode,
    HTTPClientError,
    HTTPServiceUnavailable,
    LoginCredentials,
    LoginProtection,
    RateLimit,
    RateLimiter,
    RateLimitKey,
    Request,
    RequestKey,
    Response,
    RouteTableDef,
    SecurityEvent,
    SecurityEventKind,
    SecurityEventOutcome,
    SecurityEventReason,
    SecurityPolicy,
    ServerConfig,
    ServerLimits,
    SignedLinks,
    StreamResponse,
    SyncRequest,
    SyncView,
)
from wirehawk.web.rate_limit import count
from wirehawk.web.routing import RouteDef

AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
PRINCIPAL, CLIENT = RateLimitKey.PRINCIPAL, RateLimitKey.CLIENT
USER: RequestKey[Any] = RequestKey("user")
LANGUAGE: ContextVar[str] = ContextVar("language", default="none")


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


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def timed(limit: RateLimit, clock: Clock) -> RateLimit:
    limit._limiter._clock = clock
    return limit


def everybody(request: Request) -> str:
    """One count for all requests together."""
    return "all"


def written(function: Callable[..., Any], *, as_async: bool) -> Callable[..., Any]:
    if not as_async:
        return function

    async def call(*args: Any) -> Any:
        return function(*args)

    return call


class Service:
    """An application with a login by header, and what its functions saw."""

    def __init__(self, form: Form, *, auth: bool = True, **options: Any) -> None:
        self.form = form
        self.events: list[SecurityEvent] = []
        self.verified: list[str] = []
        self.served: list[str] = []
        self.principal: Callable[[str], Any] = lambda name: name

        def identify(request: Request) -> LoginCredentials | None:
            return LoginCredentials() if "x-user" in request.headers else None

        def verify(request: Request) -> Any:
            name = request.headers["x-user"]
            self.verified.append(name)
            return None if name == "eve" else self.principal(name)

        if auth:
            options.setdefault(
                "auth",
                AuthConfig(
                    principal=USER,
                    identify=identify,
                    verify=written(verify, as_async=form.async_auth),
                    challenges=["Test"],
                ),
            )
            options["login_protection"] = LoginProtection(
                networks=RateLimiter(1000, 60), accounts=RateLimiter(1000, 60)
            )
        self.app = Application(on_security_event=self.events.append, **options)

    def handler(self) -> Any:
        def show(request: Request) -> Response:
            self.served.append(request.path)
            return Response(text=str(request.get(USER)))

        return written(show, as_async=self.form.async_handler)

    def add(self, path: str, method: str = "GET", **options: Any) -> None:
        self.app.add_route(method, path, self.handler(), **options)

    def limited(self) -> list[SecurityEventOutcome]:
        found = [e for e in self.events if e.reason is SecurityEventReason.RATE_LIMIT]
        assert all(e.kind is SecurityEventKind.THROTTLING for e in found)
        return [e.outcome for e in found]


@pytest.fixture
def client():
    with SyncClient(config=ClientConfig(trust_env=False)) as c:
        yield c


def asker(client: SyncClient, url: str) -> Callable[..., int]:
    def ask(path: str = "/", user: str | None = None, method: str = "GET", **options: Any) -> int:
        headers = {} if user is None else {"X-User": user}
        return client.request(method, url + path, headers=headers, **options).status_code

    return ask


# ------------------------------------------------------------------ keys
@forms
@pytest.mark.parametrize("outer", [False, True], ids=["alone", "with-middlewares"])
def test_each_principal_has_its_own_count(serve, client, form, outer) -> None:
    clock = Clock()

    async def awaiting(request: AsyncRequest, handler: Any) -> StreamResponse:
        return await handler(request)

    def blocking(request: SyncRequest, handler: Any) -> StreamResponse:
        return handler(request)

    middlewares = ([blocking] if form.mode is THREADED else [awaiting]) if outer else []
    service = Service(form, middlewares=middlewares)
    service.add("/", rate_limit=timed(RateLimit(2, 60), clock))
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        assert [ask(user="ann") for _ in range(3)] == [200, 200, 429]
        assert ask(user="bob") == 200
        clock.now += 12.5
        response = client.get(srv.url() + "/", headers={"X-User": "ann"})
        assert (response.status_code, response.headers["retry-after"]) == (429, "48")
        clock.now += 47.5
        assert ask(user="ann") == 200
    assert len(service.served) == 4
    assert service.limited() == [SecurityEventOutcome.DENIED] * 2


@forms
def test_who_logs_in_wrongly_does_not_count_for_a_principal(serve, client, form) -> None:
    service = Service(form)
    service.add("/", rate_limit=RateLimit(1, 60))
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        assert [ask(user="eve"), ask(), ask(user="eve")] == [401, 401, 401]
        assert [ask(user="ann"), ask(user="ann")] == [200, 429]


class Locked(HTTPClientError):
    status = 423


@forms
@pytest.mark.parametrize("async_refusal", [False, True])
@pytest.mark.parametrize("body", [BodyDelivery.STREAM, BodyDelivery.COMPLETE])
def test_what_authorize_refuses_counts_and_what_the_limit_refuses_is_not_authorized(
    serve, client, form, async_refusal, body
) -> None:
    """A locked device uses up its budget, and nobody can have ``authorize`` ask the database without end."""
    if async_refusal and form.mode is THREADED:
        pytest.skip("refused at the start")
    asked: list[str] = []

    def authorize(request: Request, user: str, permissions: frozenset[str]) -> bool:
        assert permissions == {"unlocked"} and request[USER] == user
        asked.append(user)
        if user == "locked":
            raise Locked
        return user == "ann"

    def refuse(request: Request, retry_after: int) -> Response:
        return Response(status=429)

    def verify(request: Request) -> str | None:
        return request.headers.get("x-user")

    auth = AuthConfig(
        principal=USER,
        verify=written(verify, as_async=form.async_auth),
        authorize=written(authorize, as_async=form.async_auth),
        challenges=["Test"],
    )
    service = Service(form, auth=False)
    service.app = Application(auth=auth, on_security_event=service.events.append)
    limit = RateLimit(2, 60, refusal=written(refuse, as_async=async_refusal))
    service.add("/", "POST", rate_limit=limit, permissions={"unlocked"}, body=body)
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        for user, code in (("locked", 423), ("bob", 403), ("ann", 200)):
            # The large one is still on its way when the login runs.
            codes = [ask(user=user, method="POST", content=content) for content in (b"", bytes(300_000), b"")]
            assert codes == [code, code, 429]
    assert asked == ["locked"] * 2 + ["bob"] * 2 + ["ann"] * 2
    assert service.served == ["/"] * 2
    assert [e.reason for e in service.events][-3:] == [
        SecurityEventReason.PERMITTED,
        SecurityEventReason.VERIFIED,
        SecurityEventReason.RATE_LIMIT,
    ]


@forms
def test_without_a_principal_the_client_network_counts(serve, client, form) -> None:
    limit = RateLimit(2, 60)
    service = Service(form)
    service.add("/public", auth_policy=AuthPolicy.PUBLIC, rate_limit=limit)
    service.add("/optional", auth_policy=AuthPolicy.OPTIONAL, rate_limit=limit)
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        assert [ask("/public", user="ann"), ask("/optional"), ask("/public"), ask("/optional", user="eve")] == [
            200,
            200,
            429,
            429,
        ]
        assert ask("/optional", user="ann") == 200


@forms
def test_a_client_limit_protects_the_login(serve, client, form) -> None:
    service = Service(form)
    service.add("/", rate_limit=RateLimit(2, 60, key=CLIENT))
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        assert [ask(user="eve"), ask(user="ann"), ask(user="ann"), ask(user="eve")] == [401, 200, 429, 429]
    assert service.verified == ["eve", "ann"]


@forms
def test_a_client_limit_protects_the_check_of_a_link(serve, client, form) -> None:
    links = SignedLinks(bytes(32))
    service = Service(form, auth=False)
    service.add("/before", signed=links, rate_limit=RateLimit(1, 60, key=CLIENT))
    service.add("/after", signed=links, rate_limit=RateLimit(1, 60))
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        assert [ask("/before"), ask("/before")] == [403, 429]
        assert [ask("/after"), ask("/after")] == [403, 403]
        assert [ask(links.sign("/after", expires_in=60)) for _ in range(2)] == [200, 429]


@forms
def test_one_count_for_all(serve, client, form) -> None:
    service = Service(form)
    service.add("/", rate_limit=RateLimit(2, 60, key=everybody))
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        assert [ask(user=user) for user in ("eve", "ann", "bob", "cid")] == [401, 200, 200, 429]


@forms
def test_a_key_of_ones_own(serve, client, form) -> None:
    def tenant(request: Request) -> Hashable:
        assert request[USER]  # after the login
        return request.query.get("tenant")

    service = Service(form)
    service.add("/", rate_limit=RateLimit(1, 60, key=tenant))
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        assert [ask("/?tenant=a", "ann"), ask("/?tenant=a", "bob"), ask("/?tenant=b", "bob")] == [200, 429, 200]
        assert [ask(user="ann"), ask(user="bob")] == [200, 429]  # None: the client network


class ByIdentity:
    pass


class Unhashable:
    __hash__ = None  # type: ignore[assignment]


class Role(Enum):
    ADMIN = 1


@forms
@pytest.mark.parametrize("kind", [ByIdentity, Unhashable])
def test_a_principal_that_would_never_count_twice_is_an_error(serve, client, form, kind, caplog) -> None:
    service = Service(form)
    service.principal = lambda name: kind()
    service.add("/", rate_limit=RateLimit(1, 60))
    service.add("/by-id", rate_limit=RateLimit(1, 60, key=lambda request: "id"))
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        assert [ask(user="ann"), ask("/by-id", "ann"), ask("/by-id", "ann")] == [500, 200, 429]
    assert "RateLimit(key=...)" in caplog.text


@dataclass(frozen=True)
class Seat:
    user: object


@forms
@pytest.mark.parametrize(
    "make",
    [
        lambda: (ByIdentity(), "7"),
        lambda: ("a", ("b", ByIdentity())),
        lambda: ("a", ["b"]),
        lambda: float("nan"),
        lambda: ("a", float("nan")),
    ],
    ids=["object", "nested", "unhashable", "nan", "nan-inside"],
)
def test_nor_can_a_key_hide_one_in_a_tuple(serve, client, form, make, caplog) -> None:
    service = Service(form)
    service.add("/", rate_limit=RateLimit(1, 60, key=lambda request: make()))
    with serve(service.app, mode=form.mode) as srv:
        assert asker(client, srv.url())(user="ann") == 500
    assert "RateLimit(key=...)" in caplog.text
    assert not service.served


@pytest.mark.parametrize("key", [("a", None), ("a", 7, True), (Role.ADMIN, ("b", b"c")), (Seat, Seat("ann")), 1.5])
def test_values_in_a_tuple_are_a_key(serve, client, key) -> None:
    service = Service(Form(AUTO, False, False), auth=False)
    service.add("/", rate_limit=RateLimit(1, 60, key=lambda request: key))
    with serve(service.app) as srv:
        ask = asker(client, srv.url())
        assert [ask(), ask()] == [200, 429]


def test_an_enum_member_is_a_key(serve, client) -> None:
    service = Service(Form(AUTO, False, False), auth=False)
    service.add("/", rate_limit=RateLimit(1, 60, key=lambda request: Role.ADMIN))
    with serve(service.app) as srv:
        ask = asker(client, srv.url())
        assert [ask(), ask()] == [200, 429]


def pick(function: Any, request: Request) -> Any:
    return function(request)


def test_a_key_function_that_returns_a_coroutine_is_an_error(serve, client, caplog) -> None:
    async def key(request: Request) -> str:
        return "a"

    service = Service(Form(AUTO, False, False), auth=False)
    service.add("/", rate_limit=RateLimit(1, 60, key=functools.partial(pick, key)))
    with serve(service.app) as srv:
        assert asker(client, srv.url())() == 500
    assert "coroutine" in caplog.text


def test_principals_of_different_kinds_do_not_share_a_count(serve, client) -> None:
    form = Form(AUTO, True, True)
    limit = RateLimit(1, 60)
    device = AuthConfig(principal=RequestKey[str]("device"), verify=lambda request: "7", challenges=["Test"])
    service = Service(form)
    service.add("/user", rate_limit=limit)
    service.add("/device", rate_limit=limit, auth=device)
    with serve(service.app) as srv:
        ask = asker(client, srv.url())
        assert [ask("/user", "7"), ask("/device"), ask("/user", "7"), ask("/device")] == [200, 200, 429, 429]


# ------------------------------------------------------------------ which routes
@forms
def test_the_same_object_is_one_count(serve, client, form) -> None:
    shared = RateLimit(2, 60)
    service = Service(form)
    service.add("/a", rate_limit=shared)
    service.add("/b", rate_limit=shared)
    service.add("/c", rate_limit=RateLimit(2, 60))
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        assert [ask(path, "ann") for path in ("/a", "/b", "/a", "/b", "/c")] == [200, 200, 429, 429, 200]


@forms
def test_the_defaults_of_the_application_and_of_a_table(serve, client, form) -> None:
    service = Service(form, rate_limit=RateLimit(1, 60))
    service.add("/default")
    service.add("/own", rate_limit=RateLimit(2, 60))
    service.add("/free", rate_limit=None)
    table = RouteTableDef(rate_limit=RateLimit(3, 60))
    table.add_route("GET", "/table", service.handler())
    table.add_route("GET", "/table/free", service.handler(), rate_limit=None)
    service.app.add_routes(table)
    service.app.add_routes([RouteDef("GET", "/def", service.handler(), rate_limit=None)])
    service.app.add_routes([RouteDef("GET", "/def/default", service.handler())])
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())

        def allowed(path: str) -> int:
            return [ask(path, "ann") for _ in range(5)].count(200)

        assert [allowed(p) for p in ("/default", "/own", "/free", "/table", "/table/free")] == [1, 2, 5, 3, 5]
        assert [allowed(p) for p in ("/def", "/def/default")] == [5, 0]
        assert ask("/nowhere") == 404  # no route, nothing to count for


@forms
def test_views_and_their_405(serve, client, form) -> None:
    class Blocking(SyncView):
        def get(self) -> Response:
            return Response()

    class Awaiting(AsyncView):
        async def get(self) -> Response:
            return Response()

    service = Service(form, auth=False)
    view = Awaiting if form.async_handler else Blocking
    service.app.add_view("/a", view, rate_limit=RateLimit(1, 60))
    service.app.add_view("/b", view, rate_limit=RateLimit(1, 60, key=CLIENT))
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        for path in ("/a", "/b"):
            assert [ask(path, method="PUT"), ask(path), ask(path), ask(path, method="PUT")] == [405, 200, 429, 405]


@forms
def test_files(serve, client, form, tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("file")
    service = Service(form)
    service.app.add_static("/files", tmp_path, rate_limit=RateLimit(1, 60))
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        assert [ask("/files/a.txt", "ann"), ask("/files/a.txt", "ann"), ask("/files/a.txt", "bob")] == [200, 429, 200]


@forms
def test_a_websocket_is_refused_before_the_upgrade(serve, client, form) -> None:
    async def awaiting(request: AsyncRequest) -> None:
        await (await request.websocket()).send_text("hello")

    def blocking(request: SyncRequest) -> None:
        request.websocket().send_text("hello")

    service = Service(form, auth=False)
    service.app.websocket("/ws", rate_limit=RateLimit(1, 60))(awaiting if form.async_handler else blocking)
    with serve(service.app, mode=form.mode) as srv:
        with client.websocket(srv.url() + "/ws") as ws:
            assert ws.receive_text() == "hello"
        with pytest.raises(WirehawkError, match="429"):
            client.websocket(srv.url() + "/ws")


@forms
def test_a_refused_websocket_gives_its_place_back(serve, client, form) -> None:
    """``max_websockets`` reserves the place before the rate limit is counted."""
    service = Service(form, auth=False)

    async def awaiting(request: AsyncRequest) -> None:
        await (await request.websocket()).receive()

    def blocking(request: SyncRequest) -> None:
        request.websocket().receive()

    for path, limit in (("/limited", RateLimit(1, 60)), ("/free", None)):
        service.app.websocket(path, rate_limit=limit)(awaiting if form.async_handler else blocking)
    with serve(service.app, mode=form.mode, limits=ServerLimits(max_websockets=1)) as srv:
        url = srv.url()
        client.websocket(url + "/limited").close()
        eventually(lambda: srv.server.websocket_count == 0)
        for _ in range(3):
            with pytest.raises(WirehawkError, match="429"):
                client.websocket(url + "/limited")
        eventually(lambda: srv.server._native.websockets.open == 0)
        with client.websocket(url + "/free"):
            eventually(lambda: srv.server.websocket_count == 1)  # the client has the 101 a moment before


def eventually(check: Callable[[], bool]) -> None:
    deadline = time.monotonic() + 10
    while not check():
        assert time.monotonic() < deadline
        time.sleep(0.01)


@forms
@pytest.mark.parametrize("auth", [False, True], ids=["public", "login"])
def test_a_refused_request_costs_no_body(serve, client, form, auth) -> None:
    """The answer comes while the client still has most of the body to send."""
    service = Service(form, auth=auth)
    service.add("/", "POST", body=BodyDelivery.COMPLETE, max_body_size=1 << 20, rate_limit=RateLimit(1, 60))
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        assert ask(user="ann", method="POST", content=bytes(300_000)) == 200
        go_on = threading.Event()

        def body() -> Any:
            yield bytes(100_000)
            go_on.wait(20)
            yield bytes(100_000)

        with ThreadPoolExecutor(1) as pool:
            sent = pool.submit(ask, user="ann", method="POST", content=body())
            for _ in range(200):
                if service.limited():
                    break
                threading.Event().wait(0.05)
            assert service.limited() == [SecurityEventOutcome.DENIED]
            go_on.set()
            assert sent.result(20) == 429
    assert service.served == ["/"]


# ------------------------------------------------------------------ several limits
@forms
def test_several_limits_count_together_or_not_at_all(serve, client, form) -> None:
    clock = Clock()
    each, total = timed(RateLimit(2, 10), clock), timed(RateLimit(3, 60, key=everybody), clock)
    service = Service(form)
    service.add("/", rate_limit=[total, each])
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        assert [ask(user="ann") for _ in range(4)] == [200, 200, 429, 429]
        assert ask(user="bob") == 200  # the refused ones took nothing from the total
        response = client.get(srv.url() + "/", headers={"X-User": "ann"})
        assert (response.status_code, response.headers["retry-after"]) == (429, "60")  # the longer wait of the two


@forms
@pytest.mark.parametrize("raises", ["key", "limit", "later"])
def test_a_function_that_raises_leaves_nothing_counted(serve, client, form, raises) -> None:
    def fail(*args: Any) -> Any:
        raise RuntimeError("no database")

    first, full = RateLimit(3, 60), RateLimit(1, 60, key=everybody)
    broken = RateLimit(fail, 60) if raises == "limit" else RateLimit(1, 60, key=fail)
    service = Service(form)
    service.add("/", rate_limit=[first, full, broken] if raises == "later" else [first, broken])
    service.add("/first", rate_limit=first)
    service.add("/full", rate_limit=full)
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        if raises == "later":  # asked for its wait, after the one before refused
            assert ask("/full", "ann") == 200
        assert [ask(user="ann") for _ in range(4)] == [500] * 4
        assert [ask("/first", "ann") for _ in range(4)] == [200, 200, 200, 429]


@forms
def test_the_wait_is_that_of_the_strictest(serve, client, form) -> None:
    clock = Clock()
    short, long = timed(RateLimit(1, 10), clock), timed(RateLimit(1, 60), clock)
    service = Service(form)
    service.add("/", rate_limit=(short, long))
    with serve(service.app, mode=form.mode) as srv:
        assert asker(client, srv.url())(user="ann") == 200
        assert client.get(srv.url() + "/", headers={"X-User": "ann"}).headers["retry-after"] == "60"


@forms
def test_a_client_limit_beside_one_by_principal(serve, client, form) -> None:
    service = Service(form)
    service.add("/", rate_limit=[RateLimit(1, 60), RateLimit(3, 60, key=CLIENT)])
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        assert [ask(user=user) for user in ("ann", "ann", "eve", "bob")] == [200, 429, 401, 429]
    assert service.verified == ["ann", "ann", "eve"]


# ------------------------------------------------------------------ a limit that changes
@forms
def test_a_limit_that_changes(serve, client, form) -> None:
    nodes = [1]
    service = Service(form)
    service.add("/", rate_limit=RateLimit(lambda: 4 // nodes[0], 60))
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        assert [ask(user="ann"), ask(user="ann")] == [200, 200]
        nodes[0] = 2
        assert ask(user="ann") == 429
        nodes[0] = 1
        assert [ask(user="ann") for _ in range(3)] == [200, 200, 429]
        nodes[0] = 8  # a limit of 0 is a mistake: nothing is let through
        assert ask(user="ann") == 500


@forms
def test_a_limit_function_that_returns_nothing_is_an_error(serve, client, form, caplog) -> None:
    service = Service(form)
    service.add("/", rate_limit=RateLimit(lambda: None, 60))  # type: ignore[arg-type, return-value]
    with serve(service.app, mode=form.mode) as srv:
        assert asker(client, srv.url())(user="ann") == 500
    assert "RateLimit.limit returned None" in caplog.text


# ------------------------------------------------------------------ the refusal
@forms
@pytest.mark.parametrize("auth", [False, True], ids=["public", "login"])
@pytest.mark.parametrize("key", [PRINCIPAL, CLIENT])
def test_a_plain_answer_gets_the_request_of_the_handlers_form(serve, client, form, key, auth) -> None:
    """Next to ``def`` handlers it can use what blocks, such as the body: it never runs on the event loop then."""
    seen: list[type] = []

    def refuse(request: Any, retry_after: int) -> Response:
        seen.append(type(request))
        return Response(status=429, text="" if form.async_handler else request.text())

    service = Service(form, auth=auth)
    service.add("/", "POST", rate_limit=RateLimit(1, 60, key=key, refusal=refuse))
    service.add("/complete", "POST", body=BodyDelivery.COMPLETE, rate_limit=RateLimit(1, 60, key=key, refusal=refuse))
    with serve(service.app, mode=form.mode) as srv:
        for path in ("/", "/complete"):
            assert asker(client, srv.url())(path, "ann", "POST", content=b"hello") == 200
            response = client.post(srv.url() + path, headers={"X-User": "ann"}, content=b"hello")
            assert (response.status_code, response.text) == (429, "" if form.async_handler else "hello")
    assert seen == [AsyncRequest if form.async_handler else SyncRequest] * 2


@forms
@pytest.mark.parametrize("key", [PRINCIPAL, CLIENT])
@pytest.mark.parametrize("async_refusal", [False, True])
def test_an_answer_of_ones_own(serve, client, form, key, async_refusal) -> None:
    if async_refusal and form.mode is THREADED:
        pytest.skip("refused at the start")
    clock = Clock()

    def refuse(request: Request, retry_after: int) -> Response:
        return Response(status=429, text=json.dumps({"path": request.path, "wait": retry_after}))

    service = Service(form)
    limit = timed(RateLimit(1, 30, key=key, refusal=written(refuse, as_async=async_refusal)), clock)
    service.add("/", rate_limit=limit)
    with serve(service.app, mode=form.mode) as srv:
        assert asker(client, srv.url())(user="ann") == 200
        clock.now += 9.5
        response = client.get(srv.url() + "/", headers={"X-User": "ann"})
    assert (response.status_code, response.headers["retry-after"]) == (429, "21")
    assert response.json() == {"path": "/", "wait": 21}
    assert service.served == ["/"]


@pytest.mark.parametrize("complete", [False, True], ids=["direct", "complete"])
@pytest.mark.parametrize("beside", [False, True], ids=["alone", "beside-an-async-answer"])
def test_a_plain_answer_sees_what_a_plain_login_set(serve, client, beside, complete) -> None:
    def verify(request: Request) -> str:
        LANGUAGE.set("de")
        return "ann"

    def refuse(request: SyncRequest, retry_after: int) -> Response:
        return Response(status=429, text=LANGUAGE.get())

    async def never(request: AsyncRequest, retry_after: int) -> Response:
        raise AssertionError

    limits = [RateLimit(1, 60, refusal=refuse)]
    if beside:
        limits.append(RateLimit(100, 60, key=everybody, refusal=never))
    service = Service(Form(AUTO, False, False), auth=False)
    auth = AuthConfig(principal=USER, verify=verify, challenges=["Test"])
    body = BodyDelivery.COMPLETE if complete else BodyDelivery.STREAM
    service.add("/", "POST", auth=auth, auth_policy=AuthPolicy.REQUIRED, rate_limit=limits, body=body)
    with serve(service.app) as srv:
        assert asker(client, srv.url())(method="POST", content=bytes(300_000)) == 200
        response = client.post(srv.url() + "/", content=bytes(300_000))
    assert (response.status_code, response.text) == (429, "de")


@forms
def test_a_middleware_that_calls_the_handler_twice_counts_twice(serve, client, form) -> None:
    async def again_async(request: AsyncRequest, handler: Any) -> Any:
        await handler(request)
        return await handler(request)

    def again(request: SyncRequest, handler: Any) -> Any:
        handler(request)
        return handler(request)

    service = Service(form, middlewares=[again if form.mode is THREADED else again_async])
    service.add("/", rate_limit=RateLimit(4, 60))
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        assert [ask(user="ann") for _ in range(3)] == [200, 200, 429]


@pytest.mark.parametrize("async_refusal", [False, True])
@pytest.mark.parametrize("async_handler", [False, True])
def test_without_a_login(serve, client, async_refusal, async_handler) -> None:
    """The fast path of plain handlers, and ``async def`` answers beside it."""
    service = Service(Form(AUTO, False, async_handler), auth=False)

    def refuse(request: Request, retry_after: int) -> Any:
        return HTTPServiceUnavailable(headers={"Retry-After": "5"})

    service.add("/", rate_limit=RateLimit(1, 60, refusal=written(refuse, as_async=async_refusal)))
    with serve(service.app) as srv:
        assert asker(client, srv.url())() == 200
        response = client.get(srv.url() + "/")
        assert (response.status_code, response.headers["retry-after"]) == (503, "5")


@forms
def test_a_wrong_answer_is_an_error(serve, client, form, caplog) -> None:
    async def forgotten() -> Response:
        return Response()

    service = Service(form, auth=False)
    service.add("/", rate_limit=RateLimit(1, 60, refusal=lambda request, wait: forgotten()))
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        assert [ask(), ask()] == [200, 500]
    assert "RateLimit.refusal returned coroutine" in caplog.text
    assert service.served == ["/"]


def test_an_async_refusal_in_threaded_mode(serve) -> None:
    async def refuse(request: AsyncRequest, retry_after: int) -> Response:
        return Response(status=429)

    limit = RateLimit(1, 60, refusal=refuse)
    form = Form(THREADED, False, False)
    for options, route in (({"rate_limit": limit}, {}), ({}, {"rate_limit": limit})):
        service = Service(form, auth=False, **options)
        service.add("/", **route)
        with pytest.raises(TypeError, match="plain def refusal"), serve(service.app, mode=THREADED):
            pass


# ------------------------------------------------------------------ report_only
@forms
@pytest.mark.parametrize("key", [PRINCIPAL, CLIENT])
def test_report_only(serve, client, form, key) -> None:
    service = Service(form)
    service.add("/", rate_limit=RateLimit(1, 60, key=key))
    config = ServerConfig(report_only=[SecurityPolicy.RATE_LIMIT])
    service.app.config = config
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        assert [ask(user="ann") for _ in range(3)] == [200, 200, 200]
    assert service.limited() == [SecurityEventOutcome.REPORTED] * 2
    assert [r.rate_limits for r in service.app.protection_report(config)] == [()]


def test_report_only_needs_a_limit(serve) -> None:
    def start(**options: Any) -> None:
        app = Application(
            config=ServerConfig(report_only=[SecurityPolicy.RATE_LIMIT]), on_security_event=lambda e: None, **options
        )
        app.add_route("GET", "/", lambda request: Response(), rate_limit=None)
        with serve(app):
            pass

    with pytest.raises(ValueError, match="RATE_LIMIT"):
        start()
    start(rate_limit=RateLimit(1, 60))
    start(runtime_routes=True)


# ------------------------------------------------------------------ report and configuration
def tenant(request: Request) -> str:
    return "a"


def current() -> int:
    return 5


def test_the_protection_report() -> None:
    each, client_limit = RateLimit(current, 60, key=tenant), RateLimit(3, 1.5, key=CLIENT)
    app = Application(rate_limit=RateLimit(600, 60))
    app.add_route("GET", "/a", lambda request: Response())
    app.add_route("GET", "/b", lambda request: Response(), rate_limit=[each, client_limit])
    app.add_route("GET", "/c", lambda request: Response(), rate_limit=None)
    report = app.protection_report()
    assert [r.rate_limits for r in report] == [app.rate_limit, (client_limit, each), ()]
    module = __name__
    assert [r["rate_limits"] for r in json.loads(report.to_json())["routes"]] == [
        [{"limit": 600, "window": 60, "key": "principal"}],
        [
            {"limit": 3, "window": 1.5, "key": "client"},
            {"limit": f"{module}.current", "window": 60, "key": f"{module}.tenant"},
        ],
        [],
    ]


def test_what_a_route_and_an_application_hold() -> None:
    one, two = RateLimit(1, 60), RateLimit(2, 60)
    app = Application(rate_limit=one)
    assert app.rate_limit == (one,) and Application().rate_limit == ()
    assert app.add_route("GET", "/a", lambda request: Response(), rate_limit=[one, two]).rate_limit == (one, two)
    assert app.add_route("GET", "/b", lambda request: Response(), rate_limit=None).rate_limit is None
    assert one != RateLimit(1, 60)  # each has a count of its own


async def coroutine_function(*args: Any) -> Any:
    raise AssertionError


@pytest.mark.parametrize(
    ("arguments", "options", "error"),
    [
        ((0, 60), {}, ValueError),
        ((1.5, 60), {}, TypeError),
        ((True, 60), {}, TypeError),
        ((1, 0), {}, ValueError),
        ((coroutine_function, 60), {}, TypeError),
        ((1, 60), {"key": "client"}, TypeError),
        ((1, 60), {"key": 3}, TypeError),
        ((1, 60), {"key": coroutine_function}, TypeError),
        ((1, 60), {"refusal": 429}, TypeError),
        ((1, 60), {"max_keys": 0}, ValueError),
    ],
)
def test_wrong_limits(arguments, options, error) -> None:
    with pytest.raises(error):
        RateLimit(*arguments, **options)


SAME = RateLimit(1, 60)


@pytest.mark.parametrize(
    ("value", "error"),
    [(10, TypeError), ("10/m", TypeError), ([10], TypeError), ([], ValueError), ([SAME, SAME], ValueError)],
)
def test_wrong_options(value, error) -> None:
    for make in (
        lambda: Application(rate_limit=value),
        lambda: Application().get("/", rate_limit=value),  # at the decorator, before there is a handler
        lambda: Application().add_route("GET", "/", tenant, rate_limit=value),  # type: ignore[arg-type]
        lambda: Application().websocket("/", rate_limit=value),
        lambda: RouteTableDef(rate_limit=value),
    ):
        with pytest.raises(error, match="rate_limit"):
            make()


@forms
def test_beyond_max_keys_a_count_is_forgotten(serve, client, form) -> None:
    service = Service(form)
    service.add("/", rate_limit=RateLimit(1, 60, max_keys=1))
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        assert [ask(user=user) for user in ("ann", "ann", "bob", "ann")] == [200, 429, 200, 200]


@forms
def test_parallel_requests_do_not_slip_through(serve, form) -> None:
    service = Service(form)
    service.add("/", rate_limit=[RateLimit(10, 60), RateLimit(1000, 60, key=everybody)])
    with (
        serve(service.app, mode=form.mode, handler_threads=8) as srv,
        SyncClient(config=ClientConfig(trust_env=False)) as c,
        ThreadPoolExecutor(8) as pool,
    ):
        ask = asker(c, srv.url())
        statuses = list(pool.map(lambda _: ask(user="ann"), range(60)))
    assert (statuses.count(200), statuses.count(429)) == (10, 50)


@forms
def test_routes_that_come_while_the_server_runs(serve, client, form) -> None:
    async def refuse(request: AsyncRequest, retry_after: int) -> Response:
        return Response(status=429)

    service = Service(form, runtime_routes=True, rate_limit=RateLimit(2, 60))
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        assert ask("/own", "ann") == 404
        service.add("/own", rate_limit=RateLimit(1, 60))
        service.add("/default")
        service.add("/free", rate_limit=None)
        assert [ask("/own", "ann") for _ in range(2)] == [200, 429]
        assert [ask("/default", "ann") for _ in range(3)] == [200, 200, 429]
        assert [ask("/free", "ann") for _ in range(3)] == [200, 200, 200]
        if form.mode is THREADED:
            with pytest.raises(TypeError, match="refusal"):
                service.add("/async", rate_limit=RateLimit(1, 60, refusal=refuse))


class Name(str):
    """Equal to the plain text, as a principal of an application may be."""


class Long(str):
    def __len__(self) -> int:
        return 1000


class Short(str):
    def __len__(self) -> int:
        return 3


class AnyCase(str):
    """With an idea of its own of what is equal."""

    def __eq__(self, other: object) -> bool:
        return isinstance(other, str) and self.lower() == other.lower()

    def __hash__(self) -> int:
        return hash(self.lower())


class Kind(StrEnum):
    ANN = "ann"


@forms
@pytest.mark.parametrize(
    ("principal", "kept"),
    [
        ("ann", "ann"),
        ("a" * 64, "a" * 64),
        (7, 7),
        ("a" * 65, bytes),
        (Name("ann"), "ann"),
        (b"ann", bytes),
        ("", ""),
        (Long("ann"), "ann"),
        (Short("a" * 65), bytes),
    ],
    ids=["text", "64", "number", "65", "subclass", "bytes", "empty", "wrong-short", "wrong-long"],
)
def test_what_is_kept_of_a_principal(serve, client, form, principal, kept) -> None:
    """Short names of who has logged in as they are, for speed. Of everything else that has text, a digest."""
    limit = RateLimit(1, 60)
    service = Service(form)
    service.principal = lambda name: principal
    service.add("/", rate_limit=[limit, RateLimit(1, 60, key=everybody)])
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        assert [ask(user="ann"), ask(user="ann")] == [200, 429]
    ((of, *_, key),) = limit._limiter._used_up
    assert of is USER and type(key) in (int, str, bytes)
    assert len(key) == 16 and type(key) is bytes if kept is bytes else key == kept


@forms
def test_text_of_a_key_function_is_never_kept(serve, client, form) -> None:
    limit = RateLimit(1, 60, key=lambda request: request.query["name"])
    service = Service(form)
    service.add("/", rate_limit=limit)
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        assert [ask("/?name=secret", "ann"), ask("/?name=secret", "ann")] == [200, 429]
    (key,) = limit._limiter._used_up
    assert type(key) is bytes and len(key) == 16


@forms
@pytest.mark.parametrize("length", [3, 100])
def test_equal_principals_share_a_count(serve, client, form, length) -> None:
    kinds = iter([Name, str, Name])
    service = Service(form)
    service.principal = lambda name: next(kinds)("a" * length)
    service.add("/", rate_limit=RateLimit(2, 60))
    with serve(service.app, mode=form.mode) as srv:
        ask = asker(client, srv.url())
        assert [ask(user="ann") for _ in range(3)] == [200, 200, 429]


@pytest.mark.parametrize("length", [3, 64, 65])
def test_principals_share_a_count_as_with_a_rate_limiter(length) -> None:
    """The names kept as they are change nothing in what is equal."""
    text = "a" * length
    kinds: list[Any] = [text, "b" * length, text.encode(), 1, True, ("a", text), Kind.ANN, "ann", "", "\ud800"]
    kinds += [kind(text) for kind in (Name, Long, Short, AnyCase)] + [AnyCase(text.upper())]
    auth = AuthConfig(principal=USER, verify=lambda request: None, challenges=["Test"])
    for first in kinds:
        for second in kinds:
            limit, plain = RateLimit(1, 60), RateLimiter(1, 60)
            refused = []
            for principal in (first, second):
                request = make_mocked_sync_request("GET", "/")
                request[USER] = principal
                refused.append((count((limit,), request, auth) is not None, plain.hit((USER, principal)) > 0))
            assert refused[0] == (False, False)
            assert refused[1][0] is refused[1][1], (first, second)


@forms
def test_a_long_principal_takes_its_hit_back(serve, client, form) -> None:
    """Whatever is kept of the key: a limit that refuses leaves nothing in the others."""
    clock = Clock()
    for name in ("ann", "a" * 100):
        first, second = timed(RateLimit(2, 60), clock), timed(RateLimit(1, 60, key=everybody), clock)
        service = Service(form)
        service.add("/", rate_limit=[first, second])
        service.add("/first", rate_limit=first)
        with serve(service.app, mode=form.mode) as srv:
            ask = asker(client, srv.url())
            assert [ask(user=name) for _ in range(4)] == [200, 429, 429, 429]
            assert [ask("/first", name), ask("/first", name)] == [200, 429]
