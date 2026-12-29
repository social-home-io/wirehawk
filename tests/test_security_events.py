"""``Application(on_security_event=...)``: what is reported, what is left out, and what a failing callback changes."""

from __future__ import annotations

import asyncio
import contextvars
import dataclasses
import enum
import functools
import json
import logging
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from ipaddress import ip_network
from typing import Any

import pytest
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient
from wirehawk.exceptions import TransportError, WebSocketHandshakeError
from wirehawk.web import (
    Application,
    AsyncBanMiddleware,
    AsyncRequest,
    AsyncServer,
    AsyncView,
    AuthConfig,
    AuthPolicy,
    BanList,
    CORSConfig,
    ExecutionConfig,
    ExecutionMode,
    HTTPForbidden,
    HTTPFound,
    HTTPServiceUnavailable,
    HTTPTooManyRequests,
    HTTPUnauthorized,
    ListenConfig,
    LoginProtection,
    RateLimiter,
    RefusalConfig,
    Refusals,
    Request,
    RequestKey,
    Response,
    SecurityEvent,
    SecurityEventKind,
    SecurityEventOutcome,
    SecurityEventReason,
    ServerConfig,
    ServerTimeouts,
    SyncBanMiddleware,
    SyncRequest,
    SyncServer,
    SyncView,
)
from wirehawk.web.security import SecurityEventQueue, SecurityEvents

AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
Kind, Outcome, Reason = SecurityEventKind, SecurityEventOutcome, SecurityEventReason
Short = tuple[SecurityEventKind, SecurityEventOutcome, SecurityEventReason]
CFG = ClientConfig(trust_env=False)
H2 = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_2)
LOCAL = ip_network("127.0.0.1")
USER = RequestKey("user", str)

#: (execution mode, async callables of the AuthConfig, async handlers)
FORMS = [
    pytest.param((AUTO, True, True), id="auto-async-async"),
    pytest.param((AUTO, True, False), id="auto-async-sync"),
    pytest.param((AUTO, False, True), id="auto-sync-async"),
    pytest.param((AUTO, False, False), id="auto-sync-sync"),
    pytest.param((THREADED, False, False), id="threaded"),
]
forms = pytest.mark.parametrize("form", FORMS)
both = pytest.mark.parametrize("form", [FORMS[0], FORMS[4]])


def as_async(function: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(function)
    async def call(*args: Any) -> Any:
        return function(*args)

    return call


def verify_user(request: Request) -> str | None:
    """The user is what X-User says; some names stand for other outcomes."""
    user = request.headers.get("x-user")
    match user:
        case "redirected":
            raise HTTPFound("/login")
        case "expired":
            raise HTTPUnauthorized(text="expired")
        case "outage":
            raise HTTPServiceUnavailable()
        case "bug":
            raise LookupError("directory")
        case "wrong":
            return True  # type: ignore[return-value]
    return user


def allow(request: Request, user: str, permissions: frozenset[str]) -> bool:
    if user == "authorize-bug":
        raise LookupError("directory")
    if user == "authorize-answers":
        raise HTTPFound("/upgrade")
    if user == "authorize-forbids":
        raise HTTPForbidden(text="no")
    return user in permissions


def make_app(form: Any, callback: Any, *, verify: Any = verify_user, **options: Any) -> Application:
    is_async = form[1]
    return Application(
        auth=AuthConfig(
            principal=USER,
            verify=as_async(verify) if is_async else verify,
            authorize=as_async(allow) if is_async else allow,
            challenges=["Bearer"],
        ),
        on_security_event=callback,
        **options,
    )


def add(app: Application, form: Any, method: str, path: str, run: Any = None, **options: Any) -> None:
    run = run or (lambda request: Response(text="ok"))
    app.add_route(method, path, as_async(run) if form[2] else run, **options)


def short(events: list[SecurityEvent]) -> list[Short]:
    """The decisions, which must be members: a plain string would compare equal to its member."""
    for e in events:
        assert type(e.kind) is Kind
        assert type(e.outcome) is Outcome
        assert type(e.reason) is Reason
    return [(e.kind, e.outcome, e.reason) for e in events]


VERIFIED = (Kind.AUTHENTICATION, Outcome.ALLOWED, Reason.VERIFIED)


# ------------------------------------------------------------------ the closed choices
@pytest.mark.parametrize(
    ("choices", "values"),
    [
        (
            Kind,
            [
                "authentication",
                "authorization",
                "throttling",
                "ban",
                "network",
                "signed_link",
                "cross_site",
                "signed_request",
                "decoy",
                "host",
            ],
        ),
        (Outcome, ["allowed", "denied", "error", "imposed", "reported"]),
        (
            Reason,
            [
                "account_limit",
                "anonymous",
                "banned",
                "check_failed",
                "forbidden",
                "foreign_origin",
                "from_browser",
                "invalid_link",
                "invalid_signature",
                "login_failed",
                "login_succeeded",
                "many_bans",
                "network_limit",
                "outside_networks",
                "permitted",
                "probed",
                "rate_limit",
                "refused",
                "repeated",
                "request_limit",
                "too_many_failures",
                "unauthenticated",
                "unknown_host",
                "verified",
            ],
        ),
    ],
)
def test_the_choices_are_string_enums(choices: type[enum.StrEnum], values: list[str]) -> None:
    import wirehawk.web

    assert issubclass(choices, enum.StrEnum)
    assert choices.__name__ in wirehawk.web.__all__
    assert getattr(wirehawk.web, choices.__name__) is choices
    assert [member.value for member in choices] == values
    assert [member.name for member in choices] == [value.upper() for value in values]
    for member in choices:
        assert choices(member.value) is member
        assert f"{member}" == str(member) == member.value  # as logs and metric labels show it
    with pytest.raises(ValueError, match="is not a valid"):
        choices("unknown")


def test_an_event_keeps_its_strings_as_json() -> None:
    event = SecurityEvent(
        kind=Kind.BAN,
        outcome=Outcome.IMPOSED,
        reason=Reason.TOO_MANY_FAILURES,
        method="POST",
        route="/login",
        client=LOCAL,
    )
    assert json.loads(json.dumps(dataclasses.asdict(event), default=str)) == {
        "kind": "ban",
        "outcome": "imposed",
        "reason": "too_many_failures",
        "method": "POST",
        "route": "/login",
        "client": "127.0.0.1/32",
    }
    assert (
        logging.Formatter().format(
            logging.LogRecord("audit", logging.INFO, "", 0, "%s %s %s", (event.kind, event.outcome, event.reason), None)
        )
        == "ban imposed too_many_failures"
    )


# ------------------------------------------------------------------ route guards
@forms
@pytest.mark.parametrize(
    ("user", "status", "expected"),
    [
        (None, 401, [(Kind.AUTHENTICATION, Outcome.DENIED, Reason.UNAUTHENTICATED)]),
        ("expired", 401, [(Kind.AUTHENTICATION, Outcome.DENIED, Reason.UNAUTHENTICATED)]),
        ("redirected", 302, [(Kind.AUTHENTICATION, Outcome.DENIED, Reason.REFUSED)]),
        ("outage", 503, [(Kind.AUTHENTICATION, Outcome.ERROR, Reason.CHECK_FAILED)]),
        ("bug", 500, [(Kind.AUTHENTICATION, Outcome.ERROR, Reason.CHECK_FAILED)]),
        ("wrong", 500, [(Kind.AUTHENTICATION, Outcome.ERROR, Reason.CHECK_FAILED)]),
        ("ann", 200, [VERIFIED, (Kind.AUTHORIZATION, Outcome.ALLOWED, Reason.PERMITTED)]),
        ("bob", 403, [VERIFIED, (Kind.AUTHORIZATION, Outcome.DENIED, Reason.FORBIDDEN)]),
        ("authorize-forbids", 403, [VERIFIED, (Kind.AUTHORIZATION, Outcome.DENIED, Reason.FORBIDDEN)]),
        ("authorize-answers", 302, [VERIFIED, (Kind.AUTHORIZATION, Outcome.DENIED, Reason.REFUSED)]),
        ("authorize-bug", 500, [VERIFIED, (Kind.AUTHORIZATION, Outcome.ERROR, Reason.CHECK_FAILED)]),
    ],
)
def test_guard_decisions(serve, form, user, status, expected):
    events: list[SecurityEvent] = []
    app = make_app(form, events.append)
    add(app, form, "GET", "/items/{id}", permissions=["ann"])
    with serve(app, mode=form[0]) as srv, SyncClient(config=CFG, follow_redirects=False) as c:
        r = c.get(srv.url() + "/items/1", headers={"X-User": user} if user else {})
        assert r.status_code == status
    assert short(events) == expected
    assert {(e.method, e.route, e.client) for e in events} == {("GET", "/items/{id}", LOCAL)}


@both
def test_what_is_no_decision_is_not_reported(serve, form):
    events: list[SecurityEvent] = []
    app = make_app(form, events.append, cors=CORSConfig(allowed_origins=["https://app.example"]))
    add(app, form, "GET", "/public", auth_policy=AuthPolicy.PUBLIC)
    add(app, form, "GET", "/private")
    with serve(app, mode=form[0]) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/public").status_code == 200
        assert c.get(srv.url() + "/missing").status_code == 404
        assert c.post(srv.url() + "/private").status_code == 405
        preflight = {"Origin": "https://app.example", "Access-Control-Request-Method": "GET"}
        assert c.options(srv.url() + "/private", headers=preflight).status_code == 204
        assert events == []
        # No permissions: only the authentication is decided.
        assert c.get(srv.url() + "/private", headers={"X-User": "ann"}).status_code == 200
    assert short(events) == [VERIFIED]


@both
def test_route_identifiers(serve, form, tmp_path):
    """The pattern of the route, which the application wrote, never the path."""
    events: list[SecurityEvent] = []
    app = make_app(form, events.append)

    class AView(AsyncView):
        async def get(self) -> Response:
            return Response()

    class SView(SyncView):
        def get(self) -> Response:
            return Response()

    app.add_view("/view/{id}", AView if form[2] else SView)
    app.add_static("/files", tmp_path)
    add(app, form, "PURGE", "/cache")
    app.add_route("GET", "/ws", as_async(lambda r: None) if form[2] else lambda r: None)
    with serve(app, mode=form[0]) as srv, SyncClient(config=CFG) as c:
        c.head(srv.url() + "/view/1")
        c.get(srv.url() + "/files/secret.txt")
        c.request("PURGE", srv.url() + "/cache")
        with pytest.raises(WebSocketHandshakeError), c.websocket(srv.url().replace("http", "ws") + "/ws"):
            pass
    assert [(e.method, e.route) for e in events] == [
        ("HEAD", "/view/{id}"),
        ("GET", "/files/{tail}"),
        ("PURGE", "/cache"),
        ("GET", "/ws"),
    ]


def test_a_cancelled_check_is_no_decision(serve):
    events: list[SecurityEvent] = []

    async def verify(request: AsyncRequest) -> str:
        task = asyncio.current_task()
        assert task is not None
        task.cancel()
        await asyncio.sleep(0)
        return "ann"

    app = Application(
        auth=AuthConfig(principal=USER, verify=verify, challenges=["Bearer"]), on_security_event=events.append
    )
    app.get("/")(lambda request: Response())
    with serve(app) as srv, SyncClient(config=CFG) as c, pytest.raises(TransportError):
        c.get(srv.url() + "/")
    assert events == []


# ------------------------------------------------------------------ logins, limits and bans
def make_protection(*, networks: int = 100, accounts: int = 100, strikes: int = 100) -> LoginProtection:
    return LoginProtection(
        networks=RateLimiter(networks, 60),
        accounts=RateLimiter(accounts, 60),
        bans=BanList(strikes=strikes, exempt=()),
    )


def login_app(form: Any, protection: LoginProtection, callback: Any) -> Application:
    mw = AsyncBanMiddleware if form[0] is AUTO else SyncBanMiddleware
    app = Application(middlewares=[mw(protection.bans)], on_security_event=callback)

    def decide(request: Request, body: bytes) -> Response:
        with protection.attempt(request, request.headers["x-account"]) as attempt:
            if body == b"right":
                attempt.succeeded()
            elif body == b"wrong":
                attempt.failed()
                raise HTTPUnauthorized()
        return Response(text="ok")

    async def login_async(request: AsyncRequest) -> Response:
        return decide(request, await request.read())

    def login_sync(request: SyncRequest) -> Response:
        return decide(request, request.read())

    app.post("/login")(login_async if form[2] else login_sync)
    return app


FAILED = (Kind.AUTHENTICATION, Outcome.DENIED, Reason.LOGIN_FAILED)


@forms
def test_login_decisions(serve, form):
    events: list[SecurityEvent] = []
    app = login_app(form, make_protection(networks=4, accounts=2, strikes=3), events.append)
    with serve(app, mode=form[0]) as srv, SyncClient(config=CFG) as c:

        def post(body: bytes, account: str = "ann", path: str = "/login") -> tuple[int, list[Short]]:
            events.clear()
            r = c.post(srv.url() + path, content=body, headers={"X-Account": account})
            assert all(e.client == LOCAL for e in events)
            return r.status_code, short(events)

        assert post(b"right") == (200, [(Kind.AUTHENTICATION, Outcome.ALLOWED, Reason.LOGIN_SUCCEEDED)])
        assert post(b"") == (200, [])  # ended without an outcome
        assert post(b"wrong") == (401, [FAILED])
        assert post(b"wrong") == (401, [FAILED])
        assert post(b"wrong") == (429, [(Kind.THROTTLING, Outcome.DENIED, Reason.ACCOUNT_LIMIT)])
        assert post(b"wrong", "bob") == (401, [FAILED, (Kind.BAN, Outcome.IMPOSED, Reason.TOO_MANY_FAILURES)])
        assert events[0].route == events[1].route == "/login"
        assert post(b"right") == (403, [(Kind.BAN, Outcome.DENIED, Reason.BANNED)])
        # The middleware refuses it on other routes, and where there is none.
        assert post(b"", path="/missing") == (403, [(Kind.BAN, Outcome.DENIED, Reason.BANNED)])
        assert events[0].route is None


@both
def test_network_limit_and_ban_without_the_middleware(serve, form):
    events: list[SecurityEvent] = []
    protection = make_protection(networks=1)
    app = login_app(form, protection, events.append)
    app.middlewares.clear()
    with serve(app, mode=form[0]) as srv, SyncClient(config=CFG) as c:
        for _ in range(2):
            last = c.post(srv.url() + "/login", content=b"wrong", headers={"X-Account": "ann"})
        assert last.status_code == 429
        protection.bans.ban("127.0.0.1")
        assert c.post(srv.url() + "/login", headers={"X-Account": "ann"}).status_code == 403
    assert short(events) == [
        FAILED,
        (Kind.THROTTLING, Outcome.DENIED, Reason.NETWORK_LIMIT),
        (Kind.BAN, Outcome.DENIED, Reason.BANNED),
    ]


@both
def test_protection_inside_a_verifier_reports_both_decisions(serve, form):
    events: list[SecurityEvent] = []
    protection = make_protection(accounts=1)

    def verify(request: Request) -> None:
        with protection.attempt(request, "ann") as attempt:
            attempt.failed()

    app = make_app(form, events.append, verify=verify)
    add(app, form, "GET", "/")
    with serve(app, mode=form[0]) as srv, SyncClient(config=CFG) as c:
        assert [c.get(srv.url() + "/").status_code for _ in range(2)] == [401, 429]
    assert short(events) == [
        FAILED,
        (Kind.AUTHENTICATION, Outcome.DENIED, Reason.UNAUTHENTICATED),
        (Kind.THROTTLING, Outcome.DENIED, Reason.ACCOUNT_LIMIT),
        (Kind.AUTHENTICATION, Outcome.DENIED, Reason.REFUSED),
    ]


@both
def test_the_callback_may_use_the_lists(serve, form):
    """It runs without their locks, and after the decision took effect."""
    protection = make_protection(accounts=1)
    seen: list[bool] = []

    def callback(event: SecurityEvent) -> None:
        if event.kind is Kind.THROTTLING:
            protection.bans.ban(event.client)
        if event.reason is Reason.LOGIN_FAILED:
            seen.append(protection.accounts.retry_after("ann") > 0)

    app = login_app(form, protection, callback)
    with serve(app, mode=form[0]) as srv, SyncClient(config=CFG) as c:
        got = [
            c.post(srv.url() + "/login", content=b"wrong", headers={"X-Account": "ann"}, timeout=5).status_code
            for _ in range(3)
        ]
    assert got == [401, 429, 403]
    assert seen == [True]


# ------------------------------------------------------------------ redaction
SECRETS = ("s3cret", "S3CRET")


@both
def test_events_hold_nothing_the_client_sent(serve, form, caplog):
    events: list[SecurityEvent] = []

    def callback(event: SecurityEvent) -> None:
        events.append(event)
        raise ValueError("callback failed")

    protection = make_protection(accounts=1)

    def verify(request: Request) -> str | None:
        user: str | None = request.headers.get("authorization")
        with protection.attempt(request, user) as attempt:
            try:
                raise LookupError(f"no such token: {user}")
            except LookupError:
                attempt.failed()  # the callback fails while the error with the token is being handled
        return None

    app = make_app(form, callback, verify=verify)
    add(app, form, "POST", "/join/{token}")
    app.add_view("/any/{token}", _any_method_view(form))
    with caplog.at_level(logging.DEBUG), serve(app, mode=form[0]) as srv, SyncClient(config=CFG) as c:
        headers = {"Authorization": "Bearer s3cret", "Cookie": "session=s3cret", "User-Agent": "s3cret"}
        for _ in range(2):
            r = c.post(srv.url() + "/join/s3cret?key=s3cret", content=b"s3cret", headers=headers)
        assert r.status_code == 429
        with SyncClient(config=H2) as h2:  # HTTP/1 refuses unknown methods
            assert h2.request("S3CRET", srv.url() + "/any/s3cret?s3cret", headers=headers).status_code == 429
    assert {(e.method, e.route) for e in events} == {("POST", "/join/{token}"), ("_OTHER", "/any/{token}")}
    assert {f.name for f in dataclasses.fields(SecurityEvent)} == {
        "client",
        "kind",
        "method",
        "outcome",
        "reason",
        "route",
    }
    shown = "".join(f"{event!r}{dataclasses.asdict(event)}" for event in events) + caplog.text
    assert "callback failed" in shown
    for secret in SECRETS:
        assert secret not in shown


def _any_method_view(form: Any) -> type[AsyncView] | type[SyncView]:
    class AView(AsyncView):
        async def dispatch(self) -> Response:
            return Response()

    class SView(SyncView):
        def dispatch(self) -> Response:
            return Response()

    return AView if form[2] else SView


def test_the_log_keeps_the_callbacks_own_error_chain(serve, caplog):
    def callback(event: SecurityEvent) -> None:
        try:
            raise ValueError("inner")
        except ValueError as exc:
            raise RuntimeError("outer") from exc

    def verify(request: Request) -> None:
        raise LookupError("s3cret")

    form = (AUTO, True, True)
    app = make_app(form, callback, verify=verify)
    add(app, form, "GET", "/")
    with serve(app) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/").status_code == 500
    (record,) = [r for r in caplog.records if "on_security_event" in r.getMessage()]
    text = logging.Formatter().format(record)
    assert "inner" in text and "outer" in text and "s3cret" not in text


# ------------------------------------------------------------------ the callback
def _raises(event: SecurityEvent) -> None:
    raise HTTPTooManyRequests()  # an Exception like any other here


async def _late() -> None: ...


@both
@pytest.mark.parametrize("callback", [_raises, lambda event: _late()], ids=["raises", "returns-a-coroutine"])
def test_a_failing_callback_changes_no_decision(serve, caplog, form, callback):
    app = make_app(form, callback)
    add(app, form, "GET", "/", permissions=["ann"])
    with serve(app, mode=form[0]) as srv, SyncClient(config=CFG) as c:
        got = [
            c.get(srv.url() + "/", headers={"X-User": user} if user else {}).status_code for user in ("ann", "bob", "")
        ]
    assert got == [200, 403, 401]
    errors = [r for r in caplog.records if r.name == "wirehawk.web" and "on_security_event" in r.getMessage()]
    assert len(errors) == 1, [r.getMessage() for r in errors]  # at most once a minute
    assert errors[0].exc_info


@both
def test_a_failing_callback_keeps_the_login_protection(serve, form):
    protection = make_protection(accounts=2, strikes=3)
    app = login_app(form, protection, _raises)
    with serve(app, mode=form[0]) as srv, SyncClient(config=CFG) as c:

        def post(body: bytes, account: str) -> int:
            return c.post(srv.url() + "/login", content=body, headers={"X-Account": account}).status_code

        assert [post(b"wrong", "ann") for _ in range(3)] == [401, 401, 429]
        assert [post(b"right", "bob"), post(b"wrong", "bob"), post(b"right", "bob")] == [200, 401, 403]


@pytest.mark.parametrize("body", [b"right", b"wrong"])
def test_an_outcome_is_settled_before_the_callback_can_end_the_thread(body):
    """A SystemExit is not caught, but the attempt has its outcome by then."""
    from wirehawk.testing import make_mocked_sync_request

    def callback(event: SecurityEvent) -> None:
        raise SystemExit

    protection = make_protection(accounts=1)
    app = Application(on_security_event=callback)
    request = make_mocked_sync_request("POST", "/login", app=app)
    with pytest.raises(SystemExit), protection.attempt(request, "ann") as attempt:
        if body == b"right":
            attempt.succeeded()
        else:
            attempt.failed()
    assert (protection.accounts.retry_after("ann") > 0) is (body == b"wrong")


@forms
def test_where_the_callback_runs(serve, form):
    """Where the check ran: the event loop, or the worker thread."""
    threads: list[tuple[int, int]] = []
    current: list[int] = []

    def verify(request: Request) -> str:
        current.append(threading.get_ident())
        return "ann"

    app = make_app(form, lambda event: threads.append((threading.get_ident(), current[-1])), verify=verify)
    add(app, form, "GET", "/")
    with serve(app, mode=form[0]) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/").status_code == 200
    ((callback, check),) = threads
    assert callback == check


async def _async_callback(event: SecurityEvent) -> None: ...


class _AsyncCallable:
    def __init__(self, function: Callable[[SecurityEvent], Any]) -> None:
        self.function = function

    async def __call__(self, event: SecurityEvent) -> None:
        await self.function(event)


# ------------------------------------------------------------------ async def callbacks
def _exchange(srv: Any, path: str = "/", user: str = "") -> int:
    with SyncClient(config=CFG) as c:
        return c.get(srv.url() + path, headers={"X-User": user} if user else {}).status_code


def _wait_until(condition: Callable[[], object]) -> None:
    deadline = time.monotonic() + 10
    while not condition():
        assert time.monotonic() < deadline
        time.sleep(0.005)


@forms
@pytest.mark.parametrize("wrap", [lambda f: f, _AsyncCallable, functools.partial], ids=["def", "object", "partial"])
def test_async_callback(serve, form, wrap):
    """On the loop of the lifecycle hooks, one call at a time and in order; the stop waits, then comes the cleanup."""
    seen: list[Any] = []
    hooks: list[int] = []
    running = 0

    async def callback(event: SecurityEvent) -> None:
        nonlocal running
        running += 1
        assert running == 1
        await asyncio.sleep(0.01)
        running -= 1
        seen.append(short([event])[0])
        hooks.append(threading.get_ident())

    async def lifecycle(app: Application) -> None:
        hooks.append(threading.get_ident())
        seen.append("hook")

    app = make_app(form, wrap(callback))
    app.on_startup.append(lifecycle)
    app.on_cleanup.append(lifecycle)
    add(app, form, "GET", "/", permissions=["ann"])
    with serve(app, mode=form[0]) as srv:
        assert [_exchange(srv, user=user) for user in ("ann", "bob", "")] == [200, 403, 401]
    verified = (Kind.AUTHENTICATION, Outcome.ALLOWED, Reason.VERIFIED)
    assert seen == [
        "hook",
        verified,
        (Kind.AUTHORIZATION, Outcome.ALLOWED, Reason.PERMITTED),
        verified,
        (Kind.AUTHORIZATION, Outcome.DENIED, Reason.FORBIDDEN),
        (Kind.AUTHENTICATION, Outcome.DENIED, Reason.UNAUTHENTICATED),
        "hook",
    ]
    assert len(set(hooks)) == 1


@both
def test_async_callback_holds_up_no_request(serve, form):
    go_on = threading.Event()
    seen: list[SecurityEvent] = []

    async def callback(event: SecurityEvent) -> None:
        while not go_on.is_set():
            await asyncio.sleep(0.005)
        seen.append(event)

    app = make_app(form, callback)
    add(app, form, "GET", "/")
    with serve(app, mode=form[0]) as srv:
        assert [_exchange(srv) for _ in range(3)] == [401] * 3
        assert seen == []
        go_on.set()
        _wait_until(lambda: len(seen) == 3)


@both
def test_failing_async_callback(serve, caplog, form):
    """An error or a cancelled wait loses that event only."""
    calls: list[SecurityEvent] = []

    async def callback(event: SecurityEvent) -> None:
        calls.append(event)
        if len(calls) == 1:
            raise asyncio.CancelledError
        raise LookupError("broken")

    app = make_app(form, callback)
    add(app, form, "GET", "/")
    with serve(app, mode=form[0]) as srv:
        assert [_exchange(srv) for _ in range(3)] == [401] * 3
        _wait_until(lambda: len(calls) == 3)
    errors = [r for r in caplog.records if "on_security_event" in r.getMessage()]
    assert len(errors) == 1 and "cancelled" in str(errors[0].exc_info)  # at most one a minute


@both
def test_async_callback_full_queue(serve, caplog, monkeypatch, form):
    monkeypatch.setattr("wirehawk.web.security.MAX_WAITING", 2)
    go_on = threading.Event()
    calls: list[SecurityEvent] = []

    async def callback(event: SecurityEvent) -> None:
        calls.append(event)
        while not go_on.is_set():
            await asyncio.sleep(0.005)

    app = make_app(form, callback)
    add(app, form, "GET", "/")
    with serve(app, mode=form[0]) as srv:
        assert _exchange(srv) == 401
        _wait_until(lambda: len(calls) == 1)
        assert [_exchange(srv) for _ in range(5)] == [401] * 5
        go_on.set()
    assert len(calls) == 3
    assert caplog.text.count("events wait for on_security_event") == 1


@both
def test_stop_waits_for_the_async_callback_only_so_long(serve, caplog, form):
    seen: list[str] = []

    async def callback(event: SecurityEvent) -> None:
        try:
            await asyncio.Event().wait()
        finally:
            seen.append("cancelled")

    app = make_app(form, callback)
    app.on_cleanup.append(lambda app: seen.append("cleanup"))
    add(app, form, "GET", "/")
    config = ServerConfig(
        listen=(ListenConfig(host="127.0.0.1", port=0),),
        execution=ExecutionConfig(mode=form[0]),
        timeouts=ServerTimeouts(shutdown_grace=0.3),
    )
    server = SyncServer(app, config)
    server.start()
    with SyncClient(config=CFG) as c:
        for _ in range(3):
            assert c.get(f"http://127.0.0.1:{server.addresses[0].port}/").status_code == 401
    server.stop()
    assert seen == ["cancelled", "cleanup"]
    assert "3 security event(s) lost" in caplog.text


@both
def test_async_callback_of_two_servers_and_a_restart(serve, form):
    seen: list[SecurityEvent] = []

    async def callback(event: SecurityEvent) -> None:
        await asyncio.sleep(0)
        seen.append(event)

    app = make_app(form, callback)
    add(app, form, "GET", "/")
    with serve(app, mode=form[0]) as first:
        with serve(app, mode=form[0]) as second:
            assert _exchange(first) == _exchange(second) == 401
        assert _exchange(first) == 401
    assert len(seen) == 3
    with serve(app, mode=form[0]) as srv:
        assert _exchange(srv) == 401
    assert len(seen) == 4


async def test_cancelled_stop_leaves_no_events_for_the_next_run(caplog):
    """What waits is lost with the stop: it must not reach the callback after ``on_cleanup``."""
    seen: list[str] = []

    async def callback(event: SecurityEvent) -> None:
        seen.append("call")
        try:
            await asyncio.sleep(30)
        except asyncio.CancelledError:
            seen.append("cancelled")
            raise

    refused: list[Refusals] = []
    app = Application(
        networks=["192.0.2.0/24"],
        on_security_event=callback,
        refusals=RefusalConfig(on_refusals=refused.extend, interval=3600),
    )
    app.on_cleanup.append(lambda app: seen.append("cleanup"))
    server = AsyncServer(app, ServerConfig(listen=(ListenConfig(host="127.0.0.1", port=0),)))
    async with asyncio.timeout(20):
        await server.start()
        async with AsyncClient(config=CFG) as c:
            for _ in range(3):
                assert (await c.get(f"http://127.0.0.1:{server.addresses[0].port}/")).status_code == 403
        reader, writer = await asyncio.open_connection("127.0.0.1", server.addresses[0].port)
        writer.write(b"nonsense\r\n\r\n")
        await reader.read()
        writer.close()
        while not seen:
            await asyncio.sleep(0.001)
        reports = server._reports
        assert reports is not None and reports.events is not None
        stop = asyncio.create_task(server.stop())
        while reports.events.runner.idle is None:  # the stop waits for the calls
            await asyncio.sleep(0.001)
        stop.cancel()
        with pytest.raises(asyncio.CancelledError):
            await stop
        assert seen == ["call", "cancelled", "cleanup"]
        assert "3 security event(s) lost" in caplog.text
        assert [r.count for r in refused] == [1]
        await server.start()
        await asyncio.sleep(0.05)
        await server.stop()
    assert seen == ["call", "cancelled", "cleanup", "cleanup"]


async def test_async_callback_cannot_stop_the_server():
    """The stop would wait for the call, and the call for the stop."""
    seen: list[str] = []

    async def callback(event: SecurityEvent) -> None:
        try:
            await server.stop()
        except RuntimeError as exc:
            seen.append(str(exc))

    form = (AUTO, True, True)
    app = make_app(form, callback)
    add(app, form, "GET", "/")
    server = AsyncServer(app, ServerConfig(listen=(ListenConfig(host="127.0.0.1", port=0),)))
    async with asyncio.timeout(8):
        await server.start()
        async with AsyncClient(config=CFG) as c:
            assert (await c.get(f"http://127.0.0.1:{server.addresses[0].port}/")).status_code == 401
        while not seen:
            await asyncio.sleep(0.01)
        await server.stop()
    assert len(seen) == 1 and "request_stop()" in seen[0]


def test_async_callback_sees_no_context_of_a_request(serve):
    """Its context is that of the server's start: what a request set must not show up in the events of others."""
    var: contextvars.ContextVar[str] = contextvars.ContextVar("var", default="server")
    seen: list[str] = []

    def verify(request: Request) -> None:
        var.set("request")

    async def callback(event: SecurityEvent) -> None:
        seen.append(var.get())
        var.set("callback")

    form = (AUTO, True, True)
    app = make_app(form, callback, verify=verify)
    add(app, form, "GET", "/")
    with serve(app, mode=AUTO) as srv:
        assert [_exchange(srv) for _ in range(2)] == [401, 401]
    assert seen == ["server", "server"]


async def test_async_callback_gets_every_event_of_many_threads():
    seen: list[SecurityEvent] = []

    async def callback(event: SecurityEvent) -> None:
        seen.append(event)

    queue = SecurityEventQueue(SecurityEvents(callback), asyncio.get_running_loop())
    client = ip_network("192.0.2.1")
    start = threading.Barrier(8)

    def decide(n: int) -> None:
        start.wait()
        for i in range(300):
            queue.put(
                SecurityEvent(
                    kind=Kind.NETWORK,
                    outcome=Outcome.DENIED,
                    reason=Reason.OUTSIDE_NETWORKS,
                    method=str(i),
                    route=str(n),
                    client=client,
                )
            )

    # A pool of its own: to_thread() has fewer threads on a small machine, and they wait for each other.
    with ThreadPoolExecutor(8) as pool:
        async with asyncio.timeout(30):
            loop = asyncio.get_running_loop()
            await asyncio.gather(*(loop.run_in_executor(pool, decide, n) for n in range(8)))
            await queue.stop(20, 1)
    for n in range(8):
        assert [event.method for event in seen if event.route == str(n)] == [str(i) for i in range(300)]
    with pytest.raises(RuntimeError, match="stopped"):
        queue.put(seen[0])


async def test_async_callback_of_mocked_async_requests():
    from wirehawk.testing import make_mocked_async_request

    seen: list[SecurityEvent] = []

    async def callback(event: SecurityEvent) -> None:
        seen.append(event)

    request = make_mocked_async_request("POST", "/login", app=Application(on_security_event=callback))
    with make_protection().attempt(request, "ann") as attempt:
        attempt.failed()
    await asyncio.sleep(0.01)
    assert [e.reason for e in seen] == [Reason.LOGIN_FAILED]


def test_async_callback_of_mocked_sync_requests():
    from wirehawk.testing import make_mocked_sync_request

    seen: list[SecurityEvent] = []

    async def callback(event: SecurityEvent) -> None:
        seen.append(event)

    request = make_mocked_sync_request("POST", "/login", app=Application(on_security_event=callback))
    with make_protection().attempt(request, "ann") as attempt:
        attempt.failed()
        assert [e.reason for e in seen] == [Reason.LOGIN_FAILED]


def test_the_option_is_checked():
    with pytest.raises(TypeError, match="on_security_event must be callable, got str"):
        Application(on_security_event="log")  # type: ignore[arg-type]
    assert Application().on_security_event is None
    assert Application(on_security_event=_raises).on_security_event is _raises
    assert Application(on_security_event=_async_callback).on_security_event is _async_callback
