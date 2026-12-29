"""``AuthConfig(identify=...)``: wirehawk runs the login attempt around ``verify``, the same in both execution modes."""

from __future__ import annotations

import asyncio
import dataclasses
import functools
import threading
from collections.abc import Callable, Hashable
from dataclasses import dataclass
from ipaddress import ip_network
from typing import Any

import pytest
from wirehawk.client import AsyncClient, ClientConfig, SyncClient, SyncResponse
from wirehawk.testing import make_mocked_async_request, make_mocked_sync_request
from wirehawk.web import (
    Application,
    AsyncRequest,
    AuthConfig,
    AuthPolicy,
    BanList,
    BanScope,
    CredentialSource,
    ExecutionConfig,
    ExecutionMode,
    HTTPUnauthorized,
    LoginCredentials,
    LoginProtection,
    RateLimiter,
    Request,
    RequestKey,
    Response,
    Route,
    SecurityEvent,
    ServerConfig,
    SignedLinks,
)
from wirehawk.web.throttle import _stored

AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
CFG = ClientConfig(trust_env=False)
CHALLENGE = 'Bearer realm="test"'
LOCAL = ip_network("127.0.0.1")
USER = RequestKey("user", str)


@dataclass(frozen=True)
class Form:
    """How the handlers and the callables of the config are written."""

    mode: ExecutionMode
    async_auth: bool
    async_handler: bool


FORMS = [
    pytest.param(Form(AUTO, True, True), id="auto-async-async"),
    pytest.param(Form(AUTO, True, False), id="auto-async-sync"),
    pytest.param(Form(AUTO, False, True), id="auto-sync-async"),
    pytest.param(Form(AUTO, False, False), id="auto-sync-sync"),
    pytest.param(Form(THREADED, False, False), id="threaded"),
]
forms = pytest.mark.parametrize("form", FORMS)


def as_async(function: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(function)
    async def call(*args: Any) -> Any:
        return function(*args)

    return call


def token(request: Request) -> str | None:
    scheme, _, value = request.headers.get("authorization", "").partition(" ")
    return value if scheme == "Bearer" and value else None


def identify(request: Request) -> LoginCredentials | None:
    """``Bearer account.secret`` names an account, ``Bearer key`` none. Without a token there are no credentials."""
    value = token(request)
    if value is None:
        return None
    account, dot, _ = value.partition(".")
    return LoginCredentials(account=account) if dot else LoginCredentials()


class Verifier:
    """The user is the account if the secret is ``right``; other secrets stand for other outcomes."""

    def __init__(self) -> None:
        self.calls = 0
        self.threads: set[threading.Thread] = set()

    def __call__(self, request: Request) -> Any:
        self.calls += 1
        self.threads.add(threading.current_thread())
        value = token(request) or ""
        account, _, secret = value.rpartition(".")
        match secret:
            case "right":
                return account or "service"
            case "down":
                raise OSError("directory down")
            case "expired":
                raise HTTPUnauthorized(headers={"WWW-Authenticate": 'Bearer error="invalid_token"'})
            case "true":
                return True
            case "response":
                return Response(text="in")
            case "manual":
                with request.login_attempt(account) as attempt:
                    attempt.failed()
        return None


def allow(request: Request, user: str, permissions: frozenset[str]) -> bool:
    return user == "admin"


def protect(
    *, networks: int = 100, accounts: int = 3, strikes: int = 100, scope: BanScope | None = None
) -> LoginProtection:
    # The tests come from this machine, which a BanList leaves alone by default.
    bans = BanList(strikes=strikes, exempt=())
    return LoginProtection(
        networks=RateLimiter(networks, 60), accounts=RateLimiter(accounts, 60), bans=bans, ban_scope=scope
    )


def used(limiter: RateLimiter, key: Hashable) -> int:
    kept = _stored(key)
    hits = limiter._free.get(kept) or limiter._used_up.get(kept)
    return len(hits.times) if hits else 0


def counted(protection: LoginProtection, account: Hashable = "ada") -> tuple[int, int, int]:
    """What is held against the network, the account, and the network in strikes."""
    return (
        used(protection.networks, LOCAL),
        used(protection.accounts, account),
        used(protection.bans._strikes, LOCAL),
    )


def make_auth(
    form: Form, verify: Callable[..., Any], hook: Callable[..., Any] | None = identify, challenges: Any = (CHALLENGE,)
) -> AuthConfig[str]:
    authorize: Callable[..., Any] = allow
    if form.async_auth:
        verify, authorize = as_async(verify), as_async(authorize)
    return AuthConfig(principal=USER, verify=verify, authorize=authorize, challenges=challenges, identify=hook)


def make_app(
    form: Form,
    protection: LoginProtection | None,
    verify: Callable[..., Any],
    hook: Callable[..., Any] | None = identify,
    **options: Any,
) -> Application:
    config = ServerConfig(execution=ExecutionConfig(mode=form.mode))
    auth = make_auth(form, verify, hook, options.pop("challenges", (CHALLENGE,)))
    app = Application(config=config, auth=auth, login_protection=protection, **options)
    add(app, form, "GET", "/")
    add(app, form, "GET", "/admin", permissions=["admin"])
    return app


def show(request: Request) -> Response:
    return Response(text=request.get(USER) or "anonymous")


def add(app: Application, form: Form, method: str, path: str, run: Callable[..., Any] = show, **options: Any) -> Route:
    return app.add_route(method, path, as_async(run) if form.async_handler else run, **options)


def bearer(value: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {value}"}


def reasons(events: list[SecurityEvent]) -> list[str]:
    seen = [f"{event.kind} {event.outcome} {event.reason}" for event in events]
    events.clear()
    return seen


def assert_challenged(response: SyncResponse) -> None:
    assert response.status_code == 401
    assert response.headers.get_all("www-authenticate") == [CHALLENGE]


# ------------------------------------------------------------------ the outcomes
@forms
def test_missing_credentials_are_no_attempt(serve, form):
    events: list[SecurityEvent] = []
    protection, verify = protect(accounts=1, networks=1, strikes=1), Verifier()
    app = make_app(form, protection, verify, on_security_event=events.append)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        for headers in ({}, {"Authorization": "Basic YTpi"}, {"Authorization": "Bearer "}) * 3:
            assert_challenged(c.get(srv.url() + "/", headers=headers))
    assert verify.calls == 0
    assert counted(protection, "") == (0, 0, 0)
    assert reasons(events) == ["authentication denied unauthenticated"] * 9


@forms
@pytest.mark.parametrize("async_challenges", [False, True], ids=["def", "async-def"])
def test_challenges_made_for_the_request_follow_the_count(serve, form, async_challenges):
    if async_challenges and not form.async_auth:
        pytest.skip("an async def for challenges needs an async def verify")
    events: list[SecurityEvent] = []
    seen: list[tuple[str, tuple[int, int, int]]] = []
    open_attempts: list[bool] = []
    protection, verify = protect(), Verifier()

    def make(request: Request) -> list[str]:
        seen.append((request.path_qs, counted(protection)))
        # The attempt is closed by now: what the function waits for or raises can't touch it.
        open_attempts.append(id(request) in protection._managed)
        if "down" in request.query:
            raise OSError("metadata down")
        return [f'Bearer realm="{request.raw_path}"']

    challenges = as_async(make) if async_challenges else make
    app = make_app(form, protection, verify, challenges=challenges, on_security_event=events.append)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        # Nothing presented: no guess, and verify is not asked.
        r = c.get(srv.url() + "/")
        assert (r.status_code, r.headers.get_all("www-authenticate")) == (401, ['Bearer realm="/"'])
        assert (verify.calls, counted(protection)) == (0, (0, 0, 0))
        # Rejected: the failure is counted before the challenge is made, so one that fails can't undo it.
        r = c.get(srv.url() + "/admin", headers=bearer("ada.wrong"))
        assert (r.status_code, r.headers.get_all("www-authenticate")) == (401, ['Bearer realm="/admin"'])
        r = c.get(srv.url() + "/?down=1", headers=bearer("ada.wrong"))
        assert r.status_code == 500 and "www-authenticate" not in r.headers
        assert counted(protection) == (2, 2, 2)
        # A 401 of verify itself and a principal need none.
        r = c.get(srv.url() + "/", headers=bearer("ada.expired"))
        assert r.headers.get_all("www-authenticate") == ['Bearer error="invalid_token"']
        assert c.get(srv.url() + "/", headers=bearer("ada.right")).text == "ada"
    assert seen == [("/", (0, 0, 0)), ("/admin", (1, 1, 1)), ("/?down=1", (2, 2, 2))]
    assert open_attempts == [False] * 3
    assert reasons(events) == [
        "authentication denied unauthenticated",
        "authentication denied login_failed",
        "authentication denied unauthenticated",
        "authentication denied login_failed",
        "authentication error check_failed",
        "authentication denied unauthenticated",
        "authentication allowed login_succeeded",
        "authentication allowed verified",
    ]


@forms
def test_invalid_credentials_count_once(serve, form):
    events: list[SecurityEvent] = []
    protection, verify = protect(), Verifier()
    app = make_app(form, protection, verify, on_security_event=events.append)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert_challenged(c.get(srv.url() + "/", headers=bearer("ada.wrong")))
        assert counted(protection) == (1, 1, 1)
        assert reasons(events) == ["authentication denied login_failed", "authentication denied unauthenticated"]
        for _ in range(2):
            assert_challenged(c.get(srv.url() + "/", headers=bearer("ada.wrong")))
        assert verify.calls == 3 and counted(protection) == (3, 3, 3)
        events.clear()
        # No attempt is left: the right secret is not even looked at.
        r = c.get(srv.url() + "/", headers=bearer("ada.right"))
        assert r.status_code == 429 and 1 <= int(r.headers["retry-after"]) <= 60
        assert verify.calls == 3 and counted(protection) == (3, 3, 3)
        assert reasons(events) == ["throttling denied account_limit", "authentication denied refused"]
        # Another account in the same network has its own.
        assert c.get(srv.url() + "/", headers=bearer("bob.right")).text == "bob"


@forms
def test_a_principal_releases_the_attempt(serve, form):
    events: list[SecurityEvent] = []
    protection, verify = protect(accounts=2), Verifier()
    app = make_app(form, protection, verify, on_security_event=events.append)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert_challenged(c.get(srv.url() + "/", headers=bearer("ada.wrong")))
        events.clear()
        for _ in range(5):
            assert c.get(srv.url() + "/", headers=bearer("ada.right")).text == "ada"
        assert reasons(events) == ["authentication allowed login_succeeded", "authentication allowed verified"] * 5
    assert verify.calls == 6
    assert counted(protection) == (1, 1, 1)  # the failure before them stays


@forms
def test_credentials_without_an_account_count_for_the_network(serve, form):
    protection, verify = protect(networks=2), Verifier()
    app = make_app(form, protection, verify)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/", headers=bearer("right")).text == "service"
        for _ in range(2):
            assert_challenged(c.get(srv.url() + "/", headers=bearer("guess")))
        assert c.get(srv.url() + "/", headers=bearer("right")).status_code == 429
    assert verify.calls == 3
    assert used(protection.networks, LOCAL) == 2 and not protection.accounts._free and not protection.accounts._used_up


@forms
def test_a_permission_denial_is_no_failed_login(serve, form):
    events: list[SecurityEvent] = []
    protection, verify = protect(accounts=1, strikes=1), Verifier()
    app = make_app(form, protection, verify, on_security_event=events.append)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        for _ in range(3):
            assert c.get(srv.url() + "/admin", headers=bearer("ada.right")).status_code == 403
        assert reasons(events)[:3] == [
            "authentication allowed login_succeeded",
            "authentication allowed verified",
            "authorization denied forbidden",
        ]
        assert c.get(srv.url() + "/admin", headers=bearer("admin.right")).text == "admin"
    assert counted(protection) == (0, 0, 0)


@forms
@pytest.mark.parametrize(
    ("secret", "status", "reason"),
    [
        ("down", 500, "error check_failed"),
        ("expired", 401, "denied unauthenticated"),
        ("true", 500, "error check_failed"),
        ("response", 500, "error check_failed"),
    ],
)
def test_without_a_verdict_nothing_counts(serve, form, secret, status, reason):
    events: list[SecurityEvent] = []
    protection, verify = protect(accounts=1, strikes=1), Verifier()
    app = make_app(form, protection, verify, on_security_event=events.append)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        for _ in range(3):
            assert c.get(srv.url() + "/", headers=bearer(f"ada.{secret}")).status_code == status
        # Neither a failure nor a success: no login event, and the attempt is back.
        assert reasons(events) == [f"authentication {reason}"] * 3
        assert counted(protection) == (0, 0, 0)
        assert c.get(srv.url() + "/", headers=bearer("ada.right")).text == "ada"
    assert verify.calls == 4


@forms
@pytest.mark.parametrize("scope", [BanScope.APPLICATION, BanScope.LOGIN])
def test_a_ban_refuses_credentials_before_they_are_verified(serve, form, scope):
    events: list[SecurityEvent] = []
    protection, verify = protect(strikes=2, scope=scope), Verifier()
    app = make_app(form, protection, verify, on_security_event=events.append)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        for account in ("ada", "bob"):
            assert_challenged(c.get(srv.url() + "/", headers=bearer(f"{account}.wrong")))
        assert reasons(events)[-3:] == [
            "authentication denied login_failed",
            "ban imposed too_many_failures",
            "authentication denied unauthenticated",
        ]
        assert c.get(srv.url() + "/", headers=bearer("eve.right")).status_code == 403
        if scope is BanScope.APPLICATION:
            assert reasons(events) == ["ban denied banned"]
            assert c.get(srv.url() + "/").status_code == 403
            assert reasons(events) == ["ban denied banned"]
        else:
            assert reasons(events) == ["ban denied banned", "authentication denied refused"]
            assert_challenged(c.get(srv.url() + "/"))
            assert reasons(events) == ["authentication denied unauthenticated"]
    assert verify.calls == 2


# ------------------------------------------------------------------ the hook
@forms
@pytest.mark.parametrize("result", ["ada", True, ("ada",), as_async(identify)], ids=["str", "bool", "tuple", "coro"])
def test_what_is_no_credentials_fails_closed(serve, form, result, caplog):
    def hook(request: Request) -> Any:
        return result(request) if callable(result) else result

    events: list[SecurityEvent] = []
    protection, verify = protect(), Verifier()
    app = make_app(form, protection, verify, hook, on_security_event=events.append)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/", headers=bearer("ada.right")).status_code == 500
    assert verify.calls == 0 and counted(protection) == (0, 0, 0)
    assert reasons(events) == ["authentication error check_failed"]
    assert "AuthConfig.identify returned" in caplog.text and "LoginCredentials or None" in caplog.text


@forms
def test_a_failing_hook_is_a_500(serve, form):
    def hook(request: Request) -> LoginCredentials | None:
        raise LookupError("header")

    protection, verify = protect(), Verifier()
    app = make_app(form, protection, verify, hook)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/", headers=bearer("ada.wrong")).status_code == 500
    assert verify.calls == 0 and counted(protection) == (0, 0, 0)


@forms
def test_the_hook_runs_where_the_verifier_runs(serve, form):
    threads: set[threading.Thread] = set()

    def hook(request: Request) -> LoginCredentials | None:
        threads.add(threading.current_thread())
        return identify(request)

    verify = Verifier()
    app = make_app(form, protect(), verify, hook)
    loop: list[threading.Thread] = []
    app.on_startup.append(lambda app: loop.append(threading.current_thread()))
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/", headers=bearer("ada.right")).text == "ada"
    assert threads == verify.threads and len(threads) == 1
    assert (threads == set(loop)) is form.async_auth


@forms
def test_a_verifier_must_not_open_an_attempt_of_its_own(serve, form, caplog):
    """Both would count the same failure, and each would take one of the account's attempts."""
    protection, verify = protect(), Verifier()
    app = make_app(form, protection, verify)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/", headers=bearer("ada.manual")).status_code == 500
        assert counted(protection) == (0, 0, 0)
        assert "AuthConfig.identify" in caplog.text and "login_attempt" in caplog.text
        assert c.get(srv.url() + "/", headers=bearer("ada.right")).text == "ada"


@forms
def test_without_the_hook_nothing_is_managed(serve, form):
    """The protection of the application alone changes nothing about ``verify``: it may use it itself."""
    events: list[SecurityEvent] = []
    protection, verify = protect(accounts=1), Verifier()
    app = make_app(form, protection, verify, None, on_security_event=events.append)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        for _ in range(3):
            assert_challenged(c.get(srv.url() + "/", headers=bearer("ada.wrong")))
        assert counted(protection) == (0, 0, 0)
        assert reasons(events) == ["authentication denied unauthenticated"] * 3
        assert_challenged(c.get(srv.url() + "/", headers=bearer("ada.manual")))
        assert counted(protection) == (1, 1, 1)
        assert c.get(srv.url() + "/", headers=bearer("bob.right")).text == "bob"


@forms
def test_a_public_login_route_reports_its_own_outcome(serve, form):
    protection, verify = protect(accounts=2), Verifier()
    app = make_app(form, protection, verify)

    def login(request: Request) -> Response:
        with request.login_attempt("ada") as attempt:
            if "x-right" not in request.headers:
                attempt.failed()
                raise HTTPUnauthorized()
            attempt.succeeded()
        return Response(text="in")

    add(app, form, "POST", "/login", login, auth_policy=AuthPolicy.PUBLIC)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        # Credentials for the other routes don't matter here: nothing identifies or verifies them.
        assert c.post(srv.url() + "/login", headers=bearer("ada.wrong")).status_code == 401
        assert counted(protection) == (1, 1, 1) and verify.calls == 0
        # The form and the token share the limits of the account.
        assert_challenged(c.get(srv.url() + "/", headers=bearer("ada.wrong")))
        assert c.post(srv.url() + "/login", headers={"X-Right": "1"}).status_code == 429
        assert c.get(srv.url() + "/", headers=bearer("ada.right")).status_code == 429


# ------------------------------------------------------------------ the order
@forms
def test_networks_and_middlewares_come_first(serve, form):
    seen: list[str] = []

    def hook(request: Request) -> LoginCredentials | None:
        seen.append("identify")
        return identify(request)

    def verify(request: Request) -> str | None:
        seen.append("verify")
        return None

    def authorize(request: Request, user: str, permissions: frozenset[str]) -> bool:  # pragma: no cover
        pytest.fail("authorized")

    if form.mode is THREADED:

        def middleware(request: Any, handler: Any) -> Any:
            seen.append("middleware")
            return handler(request)
    else:

        async def middleware(request: Any, handler: Any) -> Any:  # type: ignore[misc]
            seen.append("middleware")
            return await handler(request)

    protection = protect()
    app = make_app(form, protection, verify, hook, middlewares=[middleware])
    add(app, form, "GET", "/elsewhere", networks=["203.0.113.0/24"])
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/elsewhere", headers=bearer("ada.wrong")).status_code == 403
        assert seen == [] and counted(protection) == (0, 0, 0)
        assert c.get(srv.url() + "/missing", headers=bearer("ada.wrong")).status_code == 404
        assert c.post(srv.url() + "/", headers=bearer("ada.wrong")).status_code == 405
        assert seen == ["middleware"] * 2 and counted(protection) == (0, 0, 0)
        del seen[:]
        assert_challenged(c.get(srv.url() + "/admin", headers=bearer("ada.wrong")))
        assert seen == ["middleware", "identify", "verify"]


@forms
def test_signed_route_checks_link_before_login(serve, form):
    protection, verify = protect(), Verifier()
    seen = []

    def hook(request: Request) -> LoginCredentials | None:
        seen.append(request.path)
        return identify(request)

    app = make_app(form, protection, verify, hook)
    links = SignedLinks(bytes(range(32)))
    add(app, form, "GET", "/download", signed=links)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as client:
        headers = bearer("ada.wrong")
        assert client.get(srv.url() + "/download", headers=headers).status_code == 403
        assert seen == [] and verify.calls == 0 and counted(protection) == (0, 0, 0)
        assert_challenged(client.get(srv.url() + links.sign("/download", 60), headers=headers))
    assert seen == ["/download"] and verify.calls == 1 and counted(protection) == (1, 1, 1)


@pytest.mark.parametrize("form", [FORMS[0], FORMS[4]])
async def test_parallel_valid_bearer_tokens_use_only_network_slots(serve, form):
    """The bearer example allows a burst from one account even when its password limit is five."""
    barrier = asyncio.Barrier(12)
    threads = threading.Barrier(12, timeout=15)

    def network_only(request: Request) -> LoginCredentials | None:
        return LoginCredentials() if token(request) else None

    def blocking(request: Request) -> str:
        threads.wait()
        return "ada"

    async def waiting(request: Request) -> str:
        async with asyncio.timeout(15):
            await barrier.wait()
        return "ada"

    protection = LoginProtection(
        networks=RateLimiter(100, 15 * 60), accounts=RateLimiter(5, 15 * 60), bans=BanList(strikes=300, window=3600)
    )
    auth = AuthConfig(
        principal=USER, verify=waiting if form.async_auth else blocking, challenges=[CHALLENGE], identify=network_only
    )
    app = Application(auth=auth, login_protection=protection)
    add(app, form, "GET", "/")
    with serve(app, mode=form.mode, handler_threads=16) as srv:
        async with AsyncClient(config=CFG, base_url=srv.url()) as client:
            answers = await asyncio.gather(*(client.get("/", headers=bearer("ada.right")) for _ in range(12)))
    assert all(answer.status_code == 200 for answer in answers)
    assert counted(protection) == (0, 0, 0)


@pytest.mark.parametrize("form", [FORMS[0], FORMS[2], FORMS[4]])
async def test_parallel_guesses_do_not_slip_through(serve, form):
    """The attempt is reserved before ``verify`` runs, so guesses in flight cannot exceed the limit."""
    gate, checks = threading.Event(), [0]

    def blocking(request: Request) -> str | None:
        checks[0] += 1
        gate.wait(30)
        return None

    async def waiting(request: Request) -> str | None:
        checks[0] += 1
        while not gate.is_set():
            await asyncio.sleep(0.01)
        return None

    protection = protect()
    auth = AuthConfig(
        principal=USER,
        verify=waiting if form.async_auth else blocking,
        challenges=[CHALLENGE],
        identify=identify,
    )
    app = Application(auth=auth, login_protection=protection)
    add(app, form, "GET", "/")
    with serve(app, mode=form.mode, handler_threads=16) as srv:
        async with AsyncClient(config=CFG, base_url=srv.url()) as client:
            guesses = [asyncio.create_task(client.get("/", headers=bearer("ada.wrong"))) for _ in range(10)]
            try:
                async with asyncio.timeout(20):
                    while sum(t.done() for t in guesses) < 7:  # refused while the others are being checked
                        await asyncio.sleep(0.01)
            finally:
                gate.set()
            answers = await asyncio.gather(*guesses)
    assert checks == [3]
    assert sorted(r.status_code for r in answers) == [401] * 3 + [429] * 7
    assert counted(protection) == (3, 3, 3)


# ------------------------------------------------------------------ cancellation
async def test_a_cancelled_check_gives_the_attempt_back():
    started = asyncio.Event()

    async def verify(request: Request) -> str | None:
        started.set()
        await asyncio.sleep(60)
        pytest.fail("not cancelled")

    events: list[SecurityEvent] = []
    protection = protect(accounts=1, strikes=1)
    auth = AuthConfig(principal=USER, verify=verify, challenges=[CHALLENGE], identify=identify)
    app = Application(auth=auth, login_protection=protection, on_security_event=events.append)
    for _ in range(3):
        started.clear()
        request = make_mocked_async_request("GET", "/", bearer("ada.wrong"), remote="127.0.0.1", app=app)
        check = asyncio.create_task(auth._authenticate_async(request, False))
        await started.wait()
        assert counted(protection) == (1, 1, 0)  # reserved while it is being verified
        check.cancel()
        with pytest.raises(asyncio.CancelledError):
            await check
        assert counted(protection) == (0, 0, 0)
    assert events == []
    assert not protection._managed


def test_a_blocking_check_settles_once_whatever_becomes_of_it():
    """Also when the hook for the events fails: the outcome is counted once, and the answer is the same."""

    def broken(event: SecurityEvent) -> None:
        raise RuntimeError("log full")

    protection = protect()
    auth = AuthConfig(principal=USER, verify=lambda request: None, challenges=[CHALLENGE], identify=identify)
    app = Application(auth=auth, login_protection=protection, on_security_event=broken)
    for n in range(1, 4):
        request = make_mocked_sync_request("GET", "/", bearer("ada.wrong"), remote="127.0.0.1", app=app)
        with pytest.raises(HTTPUnauthorized):
            auth._authenticate_sync(request, False)
        assert counted(protection) == (n, n, n)
        assert USER not in request
    assert not protection._managed


# ------------------------------------------------------------------ configuration
def test_credentials_are_a_frozen_value():
    assert LoginCredentials().account is None
    assert LoginCredentials(account="ada") == LoginCredentials("ada")
    assert LoginCredentials(account=("tenant", "ada")).account == ("tenant", "ada")
    with pytest.raises(dataclasses.FrozenInstanceError):
        LoginCredentials().account = "ada"  # type: ignore[misc]
    with pytest.raises(TypeError, match=r"account must be hashable.*list"):
        LoginCredentials(account=["ada"])  # type: ignore[arg-type]


def test_config_is_checked():
    base: dict[str, Any] = {"principal": USER, "verify": lambda request: None, "challenges": [CHALLENGE]}
    assert AuthConfig(**base).identify is None
    assert AuthConfig(**base, identify=identify).identify is identify
    for hook in (identify, as_async(identify)):  # next to an async def verify, both forms do
        assert AuthConfig(**base | {"verify": as_async(Verifier())}, identify=hook).identify is hook
    with pytest.raises(TypeError, match="identify must be callable, got str"):
        AuthConfig(**base, identify="header")
    with pytest.raises(TypeError, match="identify must be a plain def next to a plain def verify"):
        AuthConfig(**base, identify=as_async(identify))


@pytest.mark.parametrize("async_handler", [True, False])
def test_an_async_hook_can_read_the_body(serve, async_handler):
    """The account of a login form is in its body, which nothing can read without waiting."""
    limit, protection, verified = 3, protect(accounts=3), []

    async def identify_form(request: AsyncRequest) -> LoginCredentials | None:
        account = (await request.post()).get("account")
        return LoginCredentials(account=account) if isinstance(account, str) else None

    async def verify_form(request: AsyncRequest) -> str | None:
        form = await request.post()
        verified.append(form["account"])
        return str(form["account"]) if form["secret"] == "right" else None

    app = Application(
        auth=AuthConfig(principal=USER, verify=verify_form, challenges=[CHALLENGE], identify=identify_form),
        login_protection=protection,
    )

    def handler(request: Request) -> Response:
        return Response(text=request[USER])

    app.post("/login")(as_async(handler) if async_handler else handler)
    with serve(app) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.post("/login", data={"account": "ada", "secret": "right"}).text == "ada"
        assert counted(protection) == (0, 0, 0)
        assert c.post("/login", data={"x": "1"}).status_code == 401  # no credentials: no guess
        assert counted(protection) == (0, 0, 0)
        for _ in range(limit):
            assert c.post("/login", data={"account": "ada", "secret": "wrong"}).status_code == 401
        assert counted(protection)[1] == limit
        verified.clear()
        assert c.post("/login", data={"account": "ada", "secret": "right"}).status_code == 429
        assert verified == []
        assert c.post("/login", data={"account": "bob", "secret": "right"}).text == "bob"


def test_async_hooks_are_all_asked_before_the_attempt(serve):
    protection, order = protect(), []

    def source(name: str) -> tuple[Any, Any]:
        async def hook(request: AsyncRequest) -> LoginCredentials:
            await asyncio.sleep(0)
            order.append((f"identify {name}", counted(protection, name)))
            return LoginCredentials(account=name)

        async def verify(request: AsyncRequest) -> None:
            order.append((f"verify {name}", counted(protection, name)))

        return verify, hook

    (verify, hook), (other_verify, other_hook) = source("a"), source("b")
    plain = CredentialSource(verify=as_async(lambda request: None), identify=lambda request: None)
    app = Application(
        auth=AuthConfig(
            principal=USER,
            verify=verify,
            challenges=[CHALLENGE],
            identify=hook,
            fallbacks=[plain, CredentialSource(verify=other_verify, identify=other_hook)],
        ),
        login_protection=protection,
    )
    app.get("/")(as_async(lambda request: Response()))
    with serve(app) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get("/").status_code == 401
    assert [name for name, _ in order] == ["identify a", "identify b", "verify a", "verify b"]
    assert [count for _, count in order[:2]] == [(0, 0, 0)] * 2
    assert counted(protection, "a") == counted(protection, "b") == (1, 1, 1)


@pytest.mark.parametrize("result", ["ada", True, ("ada",)])
def test_what_an_async_hook_returns_is_checked(serve, result, caplog):
    protection, verify = protect(), Verifier()
    app = make_app(Form(AUTO, True, True), protection, verify, as_async(lambda request: result))
    with serve(app) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/", headers=bearer("ada.right")).status_code == 500
    assert verify.calls == 0 and counted(protection) == (0, 0, 0)
    assert "AuthConfig.identify returned" in caplog.text


def test_the_hook_needs_the_protection_of_the_application():
    auth = AuthConfig(principal=USER, verify=lambda request: None, challenges=[CHALLENGE], identify=identify)
    with pytest.raises(ValueError, match=r"AuthConfig\.identify needs Application\(login_protection="):
        Application(auth=auth)
    protection = protect()
    app = Application(auth=auth, login_protection=protection)
    assert app.auth is auth and app.login_protection is protection
    # Without the hook, either may be there alone.
    assert Application(auth=dataclasses.replace(auth, identify=None)).login_protection is None
    assert Application(login_protection=protection).auth is None
