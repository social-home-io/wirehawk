"""``Application(on_security_event=...)``: what is reported, what is left out, and what a failing callback changes."""

from __future__ import annotations

import asyncio
import dataclasses
import enum
import functools
import json
import logging
import threading
from collections.abc import Callable
from ipaddress import ip_network
from typing import Any

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.exceptions import TransportError, WebSocketHandshakeError
from wirehawk.web import (
    Application,
    AsyncBanMiddleware,
    AsyncRequest,
    AsyncView,
    AuthConfig,
    AuthPolicy,
    BanList,
    CORSConfig,
    ExecutionMode,
    HTTPForbidden,
    HTTPFound,
    HTTPServiceUnavailable,
    HTTPTooManyRequests,
    HTTPUnauthorized,
    LoginProtection,
    RateLimiter,
    Request,
    RequestKey,
    Response,
    SecurityEvent,
    SecurityEventKind,
    SecurityEventOutcome,
    SecurityEventReason,
    SyncBanMiddleware,
    SyncRequest,
    SyncView,
)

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
        (Kind, ["authentication", "authorization", "throttling", "ban", "network", "signed_link", "cross_site"]),
        (Outcome, ["allowed", "denied", "error", "imposed"]),
        (
            Reason,
            [
                "account_limit",
                "anonymous",
                "banned",
                "check_failed",
                "forbidden",
                "foreign_origin",
                "invalid_link",
                "login_failed",
                "login_succeeded",
                "many_bans",
                "network_limit",
                "outside_networks",
                "permitted",
                "refused",
                "request_limit",
                "too_many_failures",
                "unauthenticated",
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
    async def __call__(self, event: SecurityEvent) -> None: ...


@pytest.mark.parametrize("callback", [_async_callback, _AsyncCallable(), functools.partial(_async_callback)])
def test_async_callbacks_are_refused(callback):
    with pytest.raises(TypeError, match=r"on_security_event must be a plain def.*queue"):
        Application(on_security_event=callback)


def test_the_option_is_checked():
    with pytest.raises(TypeError, match="on_security_event must be callable, got str"):
        Application(on_security_event="log")  # type: ignore[arg-type]
    assert Application().on_security_event is None
    assert Application(on_security_event=_raises).on_security_event is _raises
