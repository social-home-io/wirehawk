"""``Application(login_protection=...)``: ``request.login_attempt()``, optional bans and their scope."""

from __future__ import annotations

import asyncio
import re
import threading
from ipaddress import ip_network
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import pytest
from wirehawk.client import ClientConfig, SyncClient
from wirehawk.exceptions import TransportError
from wirehawk.testing import make_mocked_async_request, make_mocked_sync_request
from wirehawk.web import (
    AppKey,
    Application,
    AsyncBanMiddleware,
    AsyncRequest,
    AuthConfig,
    AuthPolicy,
    BanList,
    BanScope,
    ExecutionMode,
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
    SignedLinks,
    StreamResponse,
    SyncBanMiddleware,
    SyncRequest,
)
from wirehawk.web.throttle import _stored

AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
CFG = ClientConfig(trust_env=False)
IP = "203.0.113.7"
NETWORK = ip_network(IP)
USER = RequestKey("user", str)
#: (execution mode, async handlers)
forms = pytest.mark.parametrize(
    "form",
    [
        pytest.param((AUTO, True), id="auto-async"),
        pytest.param((AUTO, False), id="auto-sync"),
        pytest.param((THREADED, False), id="threaded"),
    ],
)


def protect(
    *,
    networks: int = 100,
    accounts: int = 100,
    strikes: int | None = 100,
    ban_scope: BanScope | None = None,
) -> LoginProtection:
    return LoginProtection(
        networks=RateLimiter(networks, 60),
        accounts=RateLimiter(accounts, 60),
        bans=None if strikes is None else BanList(strikes=strikes),
        ban_scope=ban_scope,
    )


def used(limiter: RateLimiter, key: object) -> int:
    kept = _stored(key)
    hits = limiter._free.get(kept) or limiter._used_up.get(kept)
    return len(hits.times) if hits else 0


def short(events: list[SecurityEvent]) -> list[tuple[str, str, str]]:
    for event in events:
        assert type(event.kind) is SecurityEventKind
        assert type(event.outcome) is SecurityEventOutcome
        assert type(event.reason) is SecurityEventReason
    return [(e.kind, e.outcome, e.reason) for e in events]


def decide(request: Request, body: bytes) -> Response:
    with request.login_attempt(request.headers.get("x-account")) as attempt:
        if body == b"right":
            attempt.succeeded()
        elif body == b"wrong":
            attempt.failed()
            raise HTTPUnauthorized()
    return Response(text="in")


def login_app(form: Any, protection: LoginProtection | None, **options: Any) -> Application:
    """``POST /login`` with the outcome in the body, and ``GET /other``."""
    app = Application(login_protection=protection, **options)

    async def login_async(request: AsyncRequest) -> Response:
        return decide(request, await request.read())

    def login_sync(request: SyncRequest) -> Response:
        return decide(request, request.read())

    async def other_async(request: AsyncRequest) -> Response:
        return Response(text="other")

    def other_sync(request: SyncRequest) -> Response:
        return Response(text="other")

    app.post("/login")(login_async if form[1] else login_sync)
    app.get("/other")(other_async if form[1] else other_sync)
    return app


def via(client: str = IP, account: str = "ada") -> dict[str, str]:
    return {"X-Forwarded-For": client, "X-Account": account}


# ---------------------------------------------------------------- configuration
def test_the_application_owns_the_protection() -> None:
    protection = protect()
    assert Application(login_protection=protection).login_protection is protection
    assert Application().login_protection is None
    with pytest.raises(TypeError, match="login_protection must be a LoginProtection"):
        Application(login_protection=protection.bans)  # type: ignore[arg-type]


def test_bans_are_optional_and_their_scope_is_typed() -> None:
    without = protect(strikes=None)
    assert without.bans is None and without.ban_scope is None
    with_bans = protect()
    with pytest.raises(AttributeError):
        with_bans.bans = BanList()  # type: ignore[misc]
    assert with_bans.ban_scope is BanScope.APPLICATION  # the safe default
    assert protect(ban_scope=BanScope.LOGIN).ban_scope is BanScope.LOGIN
    assert BanScope("login") is BanScope.LOGIN and BanScope.APPLICATION == "application"
    with pytest.raises(ValueError, match="ban_scope needs bans"):
        protect(strikes=None, ban_scope=BanScope.LOGIN)
    with pytest.raises(TypeError, match="ban_scope must be a BanScope"):
        LoginProtection(networks=RateLimiter(1, 1), accounts=RateLimiter(1, 1), bans=BanList(), ban_scope="login")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="bans must be a BanList or None"):
        LoginProtection(networks=RateLimiter(1, 1), accounts=RateLimiter(1, 1), bans=RateLimiter(1, 1))  # type: ignore[arg-type]


@pytest.mark.parametrize("make", [make_mocked_async_request, make_mocked_sync_request])
def test_login_attempt_names_what_is_missing(make: Any) -> None:
    request = make("POST", "/login", app=Application())
    with pytest.raises(RuntimeError, match=r"Application\(login_protection=LoginProtection\(\.\.\.\)\)"):
        request.login_attempt("ada")


@pytest.mark.parametrize("make", [make_mocked_async_request, make_mocked_sync_request])
def test_login_attempt_is_the_manual_attempt(make: Any) -> None:
    protection = protect(accounts=1)
    request = make("POST", "/login", remote=IP, app=Application(login_protection=protection))
    attempt = request.login_attempt("ada")
    assert used(protection.accounts, "ada") == 0  # reserved by the block, as with protection.attempt()
    with attempt:
        assert used(protection.accounts, "ada") == 1
        assert attempt.failed() is False
    with pytest.raises(HTTPTooManyRequests), request.login_attempt("ada"):
        pytest.fail("verified")
    with protection.attempt(request, "bob") as manual:  # the same counters
        manual.failed()
    assert used(protection.networks, NETWORK) == 2


# ---------------------------------------------------------------- limits without bans
@forms
def test_limits_without_bans(serve: Any, form: Any) -> None:
    events: list[SecurityEvent] = []
    protection = protect(accounts=2, strikes=None)
    app = login_app(form, protection, on_security_event=events.append)
    with serve(app, mode=form[0], trusted_proxies=["127.0.0.1"]) as srv, SyncClient(config=CFG) as c:

        def login(body: bytes) -> int:
            return c.post(srv.url() + "/login", content=body, headers=via()).status_code

        assert [login(b"right"), login(b""), login(b"wrong"), login(b"wrong"), login(b"right")] == [
            200,
            200,
            401,
            401,
            429,
        ]
        assert c.get(srv.url() + "/other", headers=via()).status_code == 200
    failed = ("authentication", "denied", "login_failed")
    assert short(events) == [
        ("authentication", "allowed", "login_succeeded"),
        failed,
        failed,
        ("throttling", "denied", "account_limit"),
    ]


# ---------------------------------------------------------------- bans and their scope
@forms
@pytest.mark.parametrize("more_middlewares", [False, True])
def test_application_scope_refuses_banned_clients_everywhere(serve: Any, form: Any, more_middlewares: bool) -> None:
    events: list[SecurityEvent] = []
    seen: list[str] = []
    protection = protect(strikes=2)
    app = login_app(form, protection, on_security_event=events.append)
    links = SignedLinks(bytes(range(32)))
    target = links.sign("/download", 60)
    app.get("/download", auth_policy=AuthPolicy.PUBLIC, signed=links)(lambda request: Response(text="ok"))
    if more_middlewares:

        async def note_async(request: AsyncRequest, handler: Any) -> StreamResponse:
            seen.append(request.path)
            return await handler(request)  # type: ignore[no-any-return]

        def note_sync(request: SyncRequest, handler: Any) -> StreamResponse:
            seen.append(request.path)
            return handler(request)  # type: ignore[no-any-return]

        app.middlewares.append(note_async if form[0] is AUTO else note_sync)
    with serve(app, mode=form[0], trusted_proxies=["127.0.0.1"]) as srv, SyncClient(config=CFG) as c:

        def call(method: str, path: str, ip: str = IP, body: bytes = b"") -> tuple[int, list[tuple[str, str, str]]]:
            events.clear()
            status = c.request(method, srv.url() + path, content=body, headers=via(ip)).status_code
            return status, short(events)

        failed = ("authentication", "denied", "login_failed")
        assert call("POST", "/login", body=b"wrong") == (401, [failed])
        assert call("GET", "/other") == (200, [])
        assert call("POST", "/login", body=b"wrong") == (401, [failed, ("ban", "imposed", "too_many_failures")])
        seen.clear()
        refused = (403, [("ban", "denied", "banned")])  # one decision, one event
        assert call("GET", "/other") == refused
        assert events[0].route == "/other" and events[0].client == NETWORK
        assert call("GET", target) == refused
        assert call("GET", "/download") == refused
        assert call("POST", "/login", body=b"right") == refused
        assert call("GET", "/missing") == refused
        assert events[0].route is None
        assert seen == []  # before every middleware
        assert call("GET", target, "203.0.113.8") == (200, [])
        # Others, and the proxy that names no client, are served.
        assert call("GET", "/other", "203.0.113.8") == (200, [])
        assert call("GET", "/missing", "203.0.113.8") == (404, [])
        protection.bans.ban("127.0.0.1")  # type: ignore[union-attr]
        assert c.get(srv.url() + "/other").status_code == 200
        protection.bans.unban(IP)  # type: ignore[union-attr]
        assert call("GET", "/other") == (200, [])


@forms
def test_login_scope_refuses_only_attempts(serve: Any, form: Any) -> None:
    events: list[SecurityEvent] = []
    protection = protect(strikes=1, ban_scope=BanScope.LOGIN)
    app = login_app(form, protection, on_security_event=events.append)
    with serve(app, mode=form[0], trusted_proxies=["127.0.0.1"]) as srv, SyncClient(config=CFG) as c:
        assert c.post(srv.url() + "/login", content=b"wrong", headers=via()).status_code == 401
        events.clear()
        assert c.get(srv.url() + "/other", headers=via()).status_code == 200
        assert c.get(srv.url() + "/missing", headers=via()).status_code == 404
        assert events == []
        assert c.post(srv.url() + "/login", content=b"right", headers=via()).status_code == 403
        assert short(events) == [("ban", "denied", "banned")]
        assert c.post(srv.url() + "/login", content=b"right", headers=via("203.0.113.8")).status_code == 200


@forms
def test_login_scope_with_an_explicit_middleware(serve: Any, form: Any) -> None:
    """The existing way stays: the application's middleware decides where the bans apply."""
    events: list[SecurityEvent] = []
    protection = protect(strikes=1, ban_scope=BanScope.LOGIN)
    assert protection.bans is not None
    mw = AsyncBanMiddleware if form[0] is AUTO else SyncBanMiddleware
    app = login_app(form, protection, on_security_event=events.append, middlewares=[mw(protection.bans)])
    with serve(app, mode=form[0], trusted_proxies=["127.0.0.1"]) as srv, SyncClient(config=CFG) as c:
        assert c.post(srv.url() + "/login", content=b"wrong", headers=via()).status_code == 401
        events.clear()
        assert c.get(srv.url() + "/other", headers=via()).status_code == 403
        assert c.post(srv.url() + "/login", content=b"right", headers=via()).status_code == 403
    assert short(events) == [("ban", "denied", "banned")] * 2


@pytest.mark.parametrize("mode", ExecutionMode)
def test_application_scope_refuses_a_second_check_of_the_same_bans(serve: Any, mode: ExecutionMode) -> None:
    protection = protect()
    assert protection.bans is not None
    mw = AsyncBanMiddleware if mode is AUTO else SyncBanMiddleware
    app = login_app((mode, mode is AUTO), protection, middlewares=[mw(protection.bans)])
    with pytest.raises(ValueError, match=r"BanScope\.LOGIN") as info, serve(app, mode=mode):
        pytest.fail("started")
    assert "checks the bans of login_protection a second time" in str(info.value)
    # Another list is another policy.
    app.middlewares[:] = [mw(BanList())]
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/other").status_code == 200


# ---------------------------------------------------------------- verifiers, cancellation, a second factor
@forms
def test_a_verifier_uses_the_application_s_protection(serve: Any, form: Any) -> None:
    """A bearer token names no account: only the network is limited, and banned."""
    events: list[SecurityEvent] = []
    protection = protect(networks=3, strikes=3)

    def check(request: Request) -> str | None:
        scheme, _, token = request.headers.get("Authorization", "").partition(" ")
        if scheme.lower() != "bearer":
            return None
        with request.login_attempt(None) as attempt:
            if token != "secret":
                attempt.failed()
                return None
            attempt.succeeded()
        return "ada"

    async def verify_async(request: AsyncRequest) -> str | None:
        return check(request)

    auth = AuthConfig(principal=USER, verify=verify_async if form[1] else check, challenges=["Bearer"])
    app = login_app(form, protection, auth=auth, on_security_event=events.append)
    with serve(app, mode=form[0], trusted_proxies=["127.0.0.1"]) as srv, SyncClient(config=CFG) as c:

        def get(token: str | None, ip: str = IP) -> int:
            headers = {"X-Forwarded-For": ip} | ({"Authorization": f"Bearer {token}"} if token else {})
            return c.get(srv.url() + "/other", headers=headers).status_code

        assert [get(None) for _ in range(5)] == [401] * 5  # no credentials: nothing to count
        assert [get("secret") for _ in range(5)] == [200] * 5
        assert [get("guess") for _ in range(2)] == [401] * 2
        assert used(protection.networks, NETWORK) == 2
        assert get("guess") == 401  # the third strike
        events.clear()
        assert get("secret") == 403
        assert short(events) == [("ban", "denied", "banned")]  # refused before the verifier, reported once
        assert get("secret", "203.0.113.8") == 200


def test_a_cancelled_check_gives_the_attempt_back(serve: Any) -> None:
    """A cancelled handler task, as at a shutdown: the check has no outcome, so nothing counts."""
    protection = protect(accounts=1, strikes=1)
    started = threading.Event()
    running: list[tuple[asyncio.AbstractEventLoop, asyncio.Task[Any]]] = []
    reserved: list[int] = []
    app = Application(login_protection=protection)

    @app.post("/login")
    async def login(request: AsyncRequest) -> Response:
        task = asyncio.current_task()
        assert task is not None
        running.append((asyncio.get_running_loop(), task))
        with request.login_attempt("ada") as attempt:
            reserved.append(used(protection.accounts, "ada"))
            started.set()
            await asyncio.sleep(60)  # the password check
            attempt.failed()
        return Response(text="in")

    with serve(app, trusted_proxies=["127.0.0.1"]) as srv, SyncClient(config=CFG) as c:

        def cancel() -> None:
            assert started.wait(10)
            loop, task = running[0]
            loop.call_soon_threadsafe(task.cancel)

        canceller = threading.Thread(target=cancel)
        canceller.start()
        with pytest.raises(TransportError):
            c.post(srv.url() + "/login", headers=via())
        canceller.join()
        assert reserved == [1]
        assert used(protection.accounts, "ada") == used(protection.networks, NETWORK) == 0
        assert protection.bans is not None and not protection.bans.active()


@forms
def test_a_second_factor_has_its_own_stricter_accounts(serve: Any, form: Any) -> None:
    """A second ``LoginProtection`` under an ``AppKey``: the networks and bans are those of the password."""
    protection = protect(networks=10, accounts=5, strikes=4)
    mfa_key: AppKey[LoginProtection] = AppKey("mfa")
    app = login_app(form, protection)
    app[mfa_key] = LoginProtection(
        networks=protection.networks, accounts=RateLimiter(2, 60), bans=protection.bans, ban_scope=BanScope.LOGIN
    )

    def check_code(request: Request, code: bytes) -> Response:
        with request.app[mfa_key].attempt(request, request.headers["x-account"]) as attempt:
            if code != b"123456":
                attempt.failed()
                raise HTTPUnauthorized()
            attempt.succeeded()
        return Response(text="in")

    async def code_async(request: AsyncRequest) -> Response:
        return check_code(request, await request.read())

    def code_sync(request: SyncRequest) -> Response:
        return check_code(request, request.read())

    app.post("/login/code")(code_async if form[1] else code_sync)
    with serve(app, mode=form[0], trusted_proxies=["127.0.0.1"]) as srv, SyncClient(config=CFG) as c:

        def post(path: str, body: bytes, ip: str = IP) -> int:
            return c.post(srv.url() + path, content=body, headers=via(ip)).status_code

        assert post("/login", b"right") == 200
        assert [post("/login/code", b"000000") for _ in range(3)] == [401, 401, 429]  # 2, not 5
        assert post("/login/code", b"123456", "203.0.113.8") == 429  # from anywhere
        assert post("/login", b"right") == 200  # the password has its own count for the account
        assert used(protection.accounts, "ada") == 0
        assert used(protection.networks, NETWORK) == 2  # shared
        assert [post("/login", b"wrong") for _ in range(2)] == [401, 401]  # strikes 3 and 4, shared too
        assert post("/login/code", b"123456") == 403
        assert c.get(srv.url() + "/other", headers=via()).status_code == 403


# ---------------------------------------------------------------- the documented examples
DOCS = Path(__file__).resolve().parent.parent / "docs" / "protection.md"


def documented(heading: str, is_async: bool, **yours: Any) -> dict[str, Any]:
    """The example below ``heading`` in one form, with the functions the application has to bring."""
    if not DOCS.exists():
        pytest.skip("needs the docs directory of the repository")
    section = DOCS.read_text().split(f"\n{heading}\n", 1)[1].split("\n### ", 1)[0].split("\n## ", 1)[0]
    sources = [s for s in re.findall(r"^```python\n(.*?)^```", section, re.M | re.S) if "def " in s]
    assert len(sources) == 2, heading
    namespace: dict[str, Any] = {}
    for name, function in yours.items():

        async def call(*args: Any, function: Any = function) -> Any:
            return function(*args)

        namespace[name] = call if is_async else function
    exec(compile(sources[0 if is_async else 1], str(DOCS), "exec", dont_inherit=True), namespace)
    return namespace


@pytest.mark.parametrize("is_async", [True, False])
def test_the_documented_form_login(serve: Any, is_async: bool) -> None:
    ns = documented("## Protecting a login", is_async, check_password=lambda user, password: password == "right")
    app: Application = ns["app"]
    protection = app.login_protection
    assert protection is not None and protection.ban_scope is BanScope.APPLICATION
    with serve(app, trusted_proxies=["127.0.0.1"]) as srv, SyncClient(config=CFG) as c:

        def login(user: str, password: str) -> int:
            body = urlencode({"user": user, "password": password})
            headers = {"Content-Type": "application/x-www-form-urlencoded", "X-Forwarded-For": IP}
            return c.post(srv.url() + "/login", content=body.encode(), headers=headers).status_code

        assert login("Ada", "right") == 200
        assert [login("Ada", "wrong") for _ in range(5)] == [401] * 5
        assert login("ADA", "right") == 429  # one spelling per account
        assert login("bob", "right") == 200
        assert used(protection.networks, NETWORK) == 5


@pytest.mark.parametrize("is_async", [True, False])
def test_the_documented_verifier(serve: Any, is_async: bool) -> None:
    ns = documented("### In a verifier", is_async, find_user={"t-ada": "ada"}.get)
    app: Application = ns["app"]
    app.get("/")(lambda request: Response(text=request[ns["USER"]]))
    protection = app.login_protection
    assert protection is not None and protection.bans is not None
    with serve(app, trusted_proxies=["127.0.0.1"]) as srv, SyncClient(config=CFG) as c:

        def get(token: str | None) -> int:
            headers = {"X-Forwarded-For": IP} | ({"Authorization": f"Bearer {token}"} if token else {})
            return c.get(srv.url() + "/", headers=headers).status_code

        assert (get(None), get("t-ada"), get("guess")) == (401, 200, 401)
        assert used(protection.networks, NETWORK) == used(protection.bans._strikes, NETWORK) == 1
        protection.bans.ban(IP)
        assert get("t-ada") == 403


@pytest.mark.parametrize("is_async", [True, False])
def test_the_documented_second_factor(serve: Any, is_async: bool) -> None:
    ns = documented(
        "### A second factor",
        is_async,
        pending_login=lambda request: "ada",
        check_code=lambda user, code: code == "123456",
    )
    app: Application = ns["app"]
    passwords, codes = app.login_protection, app[ns["CODES"]]
    assert passwords is not None and passwords.bans is not None
    assert codes.networks is passwords.networks and codes.bans is passwords.bans
    assert codes.accounts is not passwords.accounts and codes.accounts.limit < passwords.accounts.limit
    with serve(app, trusted_proxies=["127.0.0.1"]) as srv, SyncClient(config=CFG) as c:

        def code(value: str, ip: str = IP) -> int:
            headers = {"Content-Type": "application/x-www-form-urlencoded", "X-Forwarded-For": ip}
            return c.post(srv.url() + "/login/code", content=f"code={value}".encode(), headers=headers).status_code

        assert code("123456") == 200
        assert [code("000000") for _ in range(4)] == [401, 401, 401, 429]
        assert code("123456", "203.0.113.8") == 429
        assert used(passwords.accounts, "ada") == 0
        assert used(passwords.bans._strikes, NETWORK) == 3
        passwords.bans.ban("203.0.113.8")
        assert code("123456", "203.0.113.8") == 403
