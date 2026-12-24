"""Optional authentication (``AuthPolicy.OPTIONAL``) and alternative credentials (``AuthConfig(fallbacks=...)``)."""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import functools
import hmac
import threading
from collections.abc import Callable, Hashable
from dataclasses import dataclass
from ipaddress import ip_network
from typing import Any

import pytest
from wirehawk.client import ClientConfig, SyncClient, SyncResponse
from wirehawk.testing import make_mocked_async_request, make_mocked_sync_request
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncView,
    AuthConfig,
    AuthPolicy,
    BanList,
    CredentialSource,
    CredentialStatus,
    ExecutionConfig,
    ExecutionMode,
    HTTPBadRequest,
    HTTPForbidden,
    HTTPUnauthorized,
    Identity,
    LoginCredentials,
    LoginProtection,
    RateLimiter,
    Request,
    RequestKey,
    Response,
    Route,
    RouteTableDef,
    SecurityEvent,
    SecurityEventReason,
    ServerConfig,
    SignedLinks,
    SyncRequest,
    SyncView,
)

AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
CFG = ClientConfig(trust_env=False)
CHALLENGE = 'Bearer realm="test"'
LOCAL = ip_network("127.0.0.1")
USER = RequestKey("user", str)
OPTIONAL = AuthPolicy.OPTIONAL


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


def outcome(secret: str, who: str) -> Any:
    match secret:
        case "right":
            return who
        case "down":
            raise OSError("directory down")
        case "expired":
            raise HTTPUnauthorized(headers={"WWW-Authenticate": 'Bearer error="invalid_token"'})
        case "true":
            return True
    return None


class Source:
    """Credentials as ``account.secret`` in one place of the request; ``.secret`` alone names no account."""

    def __init__(self, read: Callable[[Request], str | None], prefix: str = "") -> None:
        self.read = read
        self.prefix = prefix
        self.calls = 0

    def identify(self, request: Request) -> LoginCredentials | None:
        value = self.read(request)
        if not value:
            return None
        account = value.rpartition(".")[0]
        return LoginCredentials(account=account) if account else LoginCredentials()

    def verify(self, request: Request) -> Any:
        self.calls += 1
        account, _, secret = (self.read(request) or "").rpartition(".")
        return outcome(secret, self.prefix + (account or "service"))


def header(request: Request) -> str | None:
    scheme, _, value = request.headers.get("authorization", "").partition(" ")
    return value if scheme == "Bearer" and value else None


def query(request: Request) -> str | None:
    return request.query.get("key")


@dataclass
class Setup:
    app: Application
    auth: AuthConfig[str]
    protection: LoginProtection
    bearer: Source
    key: Source
    events: list[SecurityEvent]


def protect(*, networks: int = 100, accounts: int = 3, strikes: int = 100) -> LoginProtection:
    # The tests come from this machine, which a BanList leaves alone by default.
    return LoginProtection(
        networks=RateLimiter(networks, 60),
        accounts=RateLimiter(accounts, 60),
        bans=BanList(strikes=strikes, exempt=()),
    )


def make(
    form: Form,
    *,
    fallback: bool = True,
    managed: bool = True,
    protection: LoginProtection | None = None,
    challenges: Any = (CHALLENGE,),
    runtime_routes: bool = False,
) -> Setup:
    """An application that takes a bearer token and, with ``fallback``, a ``key`` in the query after it."""
    bearer, key = Source(header), Source(query, "key:")
    wrap = as_async if form.async_auth else lambda function: function
    fallbacks = [CredentialSource(verify=wrap(key.verify), identify=key.identify if managed else None)]
    auth: AuthConfig[str] = AuthConfig(
        principal=USER,
        verify=wrap(bearer.verify),
        authorize=wrap(lambda request, user, permissions: user == "admin"),
        challenges=challenges,
        identify=bearer.identify if managed else None,
        fallbacks=fallbacks if fallback else (),
    )
    events: list[SecurityEvent] = []
    protection = protection or protect()
    app = Application(
        config=ServerConfig(execution=ExecutionConfig(mode=form.mode)),
        auth=auth,
        login_protection=protection,
        on_security_event=events.append,
        runtime_routes=runtime_routes,
    )
    setup = Setup(app, auth, protection, bearer, key, events)

    def show(request: Request) -> Response:
        return Response(text=request[USER])

    def camera(request: Request) -> Response:
        """Serves whoever is logged in, or has the token of the camera. Otherwise asks for a login."""
        identity = auth.identity(request)
        assert identity.principal == request.get(USER)
        token = request.query.get("token", "")
        if identity.principal is None and not hmac.compare_digest(token, "camera-token"):
            # An answer of its own: the guard is over, and the handler says how to log in here.
            raise HTTPUnauthorized(headers={"WWW-Authenticate": CHALLENGE})
        return Response(text=f"{identity.status} {identity.principal}")

    add(app, form, "GET", "/", show)
    add(app, form, "GET", "/admin", show, permissions=["admin"])
    if managed:  # a server refuses the route otherwise
        add(app, form, "GET", "/camera", camera, auth_policy=OPTIONAL)
    add(app, form, "GET", "/open", lambda request: Response(text=str(request.get(USER))), public=True)
    return setup


def add(app: Application, form: Form, method: str, path: str, run: Callable[..., Any], **options: Any) -> Route:
    return app.add_route(method, path, as_async(run) if form.async_handler else run, **options)


def bearer(value: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {value}"}


def used(limiter: RateLimiter, key: Hashable) -> int:
    hits = limiter._free.get(key) or limiter._used_up.get(key)
    return len(hits.times) if hits else 0


def counted(protection: LoginProtection, account: Hashable = "ada") -> tuple[int, int, int]:
    """What is held against the network, the account, and the network in strikes."""
    assert protection.bans is not None
    return (
        used(protection.networks, LOCAL),
        used(protection.accounts, account),
        used(protection.bans._strikes, LOCAL),
    )


def reasons(events: list[SecurityEvent]) -> list[str]:
    seen = [f"{event.kind} {event.outcome} {event.reason}" for event in events]
    events.clear()
    return seen


def assert_challenged(response: SyncResponse) -> None:
    assert response.status_code == 401
    assert response.headers.get_all("www-authenticate") == [CHALLENGE]


FAILED = "authentication denied login_failed"
SUCCEEDED = "authentication allowed login_succeeded"
VERIFIED = "authentication allowed verified"
ANONYMOUS = "authentication allowed anonymous"
UNAUTHENTICATED = "authentication denied unauthenticated"


# ------------------------------------------------------------------ optional routes
@forms
def test_an_optional_route_tells_absent_rejected_and_accepted_apart(serve, form):
    s = make(form, fallback=False)
    with serve(s.app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        url = srv.url() + "/camera?token=camera-token"
        assert c.get(url).text == "absent None"
        assert s.bearer.calls == 0 and counted(s.protection) == (0, 0, 0)
        assert reasons(s.events) == [ANONYMOUS]

        # A wrong credential is a guess, also where the handler goes on without it.
        assert c.get(url, headers=bearer("ada.wrong")).text == "rejected None"
        assert counted(s.protection) == (1, 1, 1)
        assert reasons(s.events) == [FAILED, ANONYMOUS]

        assert c.get(url, headers=bearer("ada.right")).text == "accepted ada"
        assert counted(s.protection) == (1, 1, 1)
        assert reasons(s.events) == [SUCCEEDED, VERIFIED]
    assert s.bearer.calls == 2


@forms
def test_the_handler_of_an_optional_route_can_refuse_with_an_error_of_its_own(serve, form):
    s = make(form, fallback=False)
    with serve(s.app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        url = srv.url() + "/camera"
        assert_challenged(c.get(url))
        assert reasons(s.events) == [ANONYMOUS]  # the decision of the guard: the 401 is the handler's
        assert_challenged(c.get(url + "?token=guess", headers=bearer("ada.wrong")))
        assert reasons(s.events) == [FAILED, ANONYMOUS]
        assert counted(s.protection) == (1, 1, 1)  # once: the answer of the handler counts nothing
        assert c.get(url, headers=bearer("ada.right")).text == "accepted ada"
        assert reasons(s.events) == [SUCCEEDED, VERIFIED]


@forms
def test_required_and_public_routes_stay_as_they_are(serve, form):
    s = make(form)
    with serve(s.app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert_challenged(c.get(srv.url() + "/"))
        assert_challenged(c.get(srv.url() + "/", headers=bearer("ada.wrong")))
        assert c.get(srv.url() + "/", headers=bearer("ada.right")).text == "ada"
        assert c.get(srv.url() + "/admin", headers=bearer("ada.right")).status_code == 403
        assert c.get(srv.url() + "/admin", headers=bearer("admin.right")).text == "admin"
        reasons(s.events)
        calls = s.bearer.calls
        assert c.get(srv.url() + "/open", headers=bearer("ada.right")).text == "None"
        assert s.bearer.calls == calls and reasons(s.events) == []


@forms
@pytest.mark.parametrize(
    ("secret", "status", "reason"),
    [("down", 500, "error check_failed"), ("expired", 401, UNAUTHENTICATED[15:]), ("true", 500, "error check_failed")],
)
def test_an_optional_route_fails_closed_without_a_verdict(serve, form, secret, status, reason):
    s = make(form, fallback=False)
    with serve(s.app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        url = srv.url() + "/camera?token=camera-token"
        assert c.get(url, headers=bearer(f"ada.{secret}")).status_code == status
    assert reasons(s.events) == [f"authentication {reason}"]
    assert counted(s.protection) == (0, 0, 0)


@forms
def test_limits_and_bans_refuse_credentials_on_an_optional_route(serve, form):
    s = make(form, fallback=False, protection=protect(accounts=1, strikes=2))
    with serve(s.app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        url = srv.url() + "/camera?token=camera-token"
        assert c.get(url, headers=bearer("ada.wrong")).text == "rejected None"
        limited = c.get(url, headers=bearer("ada.right"))
        assert limited.status_code == 429 and int(limited.headers["retry-after"]) > 0
        assert c.get(url).text == "absent None"  # nothing to verify, so nothing to limit
        assert c.get(url, headers=bearer("bob.wrong")).text == "rejected None"  # the strike that bans
        assert c.get(url).status_code == 403
    assert s.bearer.calls == 2


@forms
def test_a_signed_link_stays_mandatory_on_an_optional_route(serve, form):
    s = make(form)
    links = SignedLinks(bytes(range(32)))
    add(
        s.app,
        form,
        "GET",
        "/clip",
        lambda r: Response(text=s.auth.identity(r).status),
        auth_policy=OPTIONAL,
        signed=links,
    )
    with serve(s.app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/clip", headers=bearer("ada.right")).status_code == 403
        assert c.get(srv.url() + "/clip?key=ada.right").status_code == 403
        assert s.bearer.calls == s.key.calls == 0
        assert c.get(srv.url() + links.sign("/clip", 60)).text == "absent"
        assert c.get(srv.url() + links.sign("/clip", 60), headers=bearer("ada.right")).text == "accepted"


@pytest.mark.parametrize("form", [FORMS[0], FORMS[4]])
def test_views_and_route_tables_take_the_policy(serve, form):
    s = make(form)
    auth = s.auth

    class AsyncCamera(AsyncView):
        async def get(self) -> Response:
            return Response(text=auth.identity(self.request).status)

    class SyncCamera(SyncView):
        def get(self) -> Response:
            return Response(text=auth.identity(self.request).status)

    routes = RouteTableDef()

    def table(request: Request) -> Response:
        return Response(text=auth.identity(request).status)

    routes.get("/table", auth_policy=OPTIONAL)(as_async(table) if form.async_handler else table)
    s.app.add_routes(routes)
    s.app.add_view("/view", AsyncCamera if form.async_handler else SyncCamera, auth_policy=OPTIONAL)
    with serve(s.app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        for path in ("/table", "/view"):
            assert c.get(srv.url() + path).text == "absent"
            assert c.get(srv.url() + path, headers=bearer("ada.wrong")).text == "rejected"
            assert c.get(srv.url() + path + "?key=ada.right").text == "accepted"


def test_identity_is_a_typed_frozen_value():
    s = make(FORMS[4].values[0])
    request = make_mocked_sync_request("GET", "/camera", app=s.app)
    with pytest.raises(LookupError, match="not verified: its route is public, or the guard has not run yet"):
        s.auth.identity(request)
    assert not hasattr(s.auth, "require")  # nothing blocking could await a function for the challenges

    s.auth._check_sync(request, frozenset(), True)
    absent = s.auth.identity(request)
    assert absent == Identity(CredentialStatus.ABSENT) and absent.principal is None
    assert type(absent.status) is CredentialStatus and absent.status is CredentialStatus.ABSENT
    assert s.auth.identity(request) is absent  # nothing is made per call
    with pytest.raises(dataclasses.FrozenInstanceError):
        absent.principal = "ada"  # type: ignore[misc]

    request = make_mocked_sync_request("GET", "/", bearer("ada.right"), app=s.app)
    s.auth._check_sync(request, frozenset())  # a required route has an identity as well
    assert s.auth.identity(request) == Identity(CredentialStatus.ACCEPTED, "ada")
    assert request[USER] == "ada"
    assert [status.value for status in CredentialStatus] == ["absent", "rejected", "accepted"]
    assert [policy.value for policy in AuthPolicy] == ["required", "optional", "public"]


def test_the_policy_of_a_route_is_checked():
    def handler(request: SyncRequest) -> Response:
        return Response()

    assert Route("GET", "/", handler).auth_policy is AuthPolicy.REQUIRED
    assert Route("GET", "/", handler, public=True).auth_policy is AuthPolicy.PUBLIC
    assert Route("GET", "/", handler, auth_policy=AuthPolicy.PUBLIC).public is True
    assert Route("GET", "/", handler, auth_policy=AuthPolicy.PUBLIC, public=True).public is True
    optional = Route("GET", "/", handler, auth_policy=OPTIONAL)
    assert optional.auth_policy is OPTIONAL and optional.public is False
    assert Route("GET", "/", handler, auth_policy=AuthPolicy.REQUIRED, permissions=["a"]).permissions == {"a"}

    app = Application()
    for register in (app.get, app.websocket, RouteTableDef().post, RouteTableDef().websocket):
        with pytest.raises(TypeError, match=r"auth_policy must be an AuthPolicy \(.*\) or None, got str"):
            register("/", auth_policy="optional")
        with pytest.raises(ValueError, match=r"public=True contradicts auth_policy=AuthPolicy\.OPTIONAL"):
            register("/", auth_policy=OPTIONAL, public=True)
        with pytest.raises(ValueError, match=r"public=True contradicts auth_policy=AuthPolicy\.REQUIRED"):
            register("/", auth_policy=AuthPolicy.REQUIRED, public=True)
        with pytest.raises(ValueError, match=r"AuthPolicy\.OPTIONAL cannot have permissions.*AuthConfig\.identity"):
            register("/", auth_policy=OPTIONAL, permissions=["read"])
        with pytest.raises(ValueError, match="a public route cannot have permissions"):
            register("/", auth_policy=AuthPolicy.PUBLIC, permissions=["read"])
    assert len(app.router) == 0

    app.websocket("/ws", auth_policy=OPTIONAL)(handler)
    assert [route.auth_policy for route in app.router] == [OPTIONAL, OPTIONAL]  # the GET and the CONNECT
    with pytest.raises(TypeError, match="unexpected keyword argument 'auth_policy'"):
        app.add_static("/static", ".", auth_policy=OPTIONAL)  # type: ignore[call-arg]


@pytest.mark.parametrize("mode", [AUTO, THREADED])
@pytest.mark.parametrize("auth", ["none", "unmanaged"])
def test_an_optional_route_needs_a_config_that_knows_absent_from_rejected(mode, auth):
    config = AuthConfig(principal=USER, verify=lambda request: None, challenges=[CHALLENGE])
    app = Application(auth=None if auth == "none" else config)
    app.add_route("GET", "/camera/{id}", lambda request: Response(), auth_policy=OPTIONAL)
    app.add_route("GET", "/open", lambda request: Response(), public=True)
    server = app.make_async_server() if mode is AUTO else app.make_sync_server()
    with pytest.raises(ValueError, match=r"AuthPolicy\.OPTIONAL: GET /camera/\{id\}; they need .*identify="):
        server._claim_routes()
    assert app.router._check is None  # refused: this server checks no updates


# ------------------------------------------------------------------ alternative credentials
@forms
def test_the_first_source_that_accepts_is_the_principal(serve, form):
    s = make(form)
    with serve(s.app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/?key=bob.right", headers=bearer("ada.right")).text == "ada"
        assert (s.bearer.calls, s.key.calls) == (1, 0)  # the later source is not asked
        assert reasons(s.events) == [SUCCEEDED, VERIFIED]
        assert counted(s.protection) == counted(s.protection, "bob") == (0, 0, 0)


@forms
def test_a_fallback_succeeds_where_the_first_source_is_absent_or_rejects(serve, form):
    s = make(form)
    with serve(s.app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/?key=bob.right").text == "key:bob"
        assert (s.bearer.calls, s.key.calls) == (0, 1)  # no bearer token: its verify is not asked
        assert reasons(s.events) == [SUCCEEDED, VERIFIED]

        assert c.get(srv.url() + "/?key=bob.right", headers=bearer("ada.wrong")).text == "key:bob"
        assert (s.bearer.calls, s.key.calls) == (1, 2)
        # One outcome for the request: it logged in, and nothing is held against anybody.
        assert reasons(s.events) == [SUCCEEDED, VERIFIED]
        assert counted(s.protection) == counted(s.protection, "bob") == (0, 0, 0)

        assert c.get(srv.url() + "/camera?key=bob.right").text == "accepted key:bob"
        assert c.get(srv.url() + "/admin?key=bob.right").status_code == 403
        assert c.get(srv.url() + "/admin?key=admin.right").status_code == 403  # "key:admin" is not "admin"


@forms
def test_without_credentials_no_source_is_asked(serve, form):
    s = make(form)
    with serve(s.app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        for _ in range(3):
            assert_challenged(c.get(srv.url() + "/", headers={"Authorization": "Basic YTpi"}))
        assert c.get(srv.url() + "/camera?token=camera-token").text == "absent None"
    assert (s.bearer.calls, s.key.calls) == (0, 0)
    assert counted(s.protection) == (0, 0, 0)
    assert reasons(s.events) == [UNAUTHENTICATED] * 3 + [ANONYMOUS]


@forms
def test_all_sources_rejecting_is_one_failed_login(serve, form):
    s = make(form, protection=protect(accounts=2))
    with serve(s.app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert_challenged(c.get(srv.url() + "/?key=bob.wrong", headers=bearer("ada.wrong")))
        assert (s.bearer.calls, s.key.calls) == (1, 1)
        # Once for the network, and once for each account that a wrong credential named.
        assert counted(s.protection, "ada") == counted(s.protection, "bob") == (1, 1, 1)
        assert reasons(s.events) == [FAILED, UNAUTHENTICATED]

        assert_challenged(c.get(srv.url() + "/?key=ada.wrong", headers=bearer("ada.wrong")))
        assert counted(s.protection, "ada") == (2, 2, 2)  # one account in two places counts once

        # A bearer token for another account does not get around the limit of the one that is used up.
        limited = c.get(srv.url() + "/?key=ada.right", headers=bearer("eve.wrong"))
        assert limited.status_code == 429
        assert counted(s.protection, "eve") == (2, 0, 2)
        assert (s.bearer.calls, s.key.calls) == (2, 2)
        assert c.get(srv.url() + "/camera?token=camera-token&key=.wrong").text == "rejected None"
        assert counted(s.protection, "ada") == (3, 2, 3)


@forms
@pytest.mark.parametrize(
    ("secret", "status", "reason"),
    [("down", 500, "error check_failed"), ("expired", 401, UNAUTHENTICATED[15:]), ("true", 500, "error check_failed")],
)
def test_a_source_without_a_verdict_ends_the_decision_uncounted(serve, form, secret, status, reason, caplog):
    s = make(form)
    with serve(s.app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        # The first source: the fallback is not asked, although it would accept.
        assert c.get(srv.url() + "/?key=bob.right", headers=bearer(f"ada.{secret}")).status_code == status
        assert (s.bearer.calls, s.key.calls) == (1, 0)
        # The fallback, after the first source rejected: its rejection is not counted either.
        assert c.get(srv.url() + f"/?key=bob.{secret}", headers=bearer("ada.wrong")).status_code == status
        assert (s.bearer.calls, s.key.calls) == (2, 1)
    assert reasons(s.events) == [f"authentication {reason}"] * 2
    assert counted(s.protection) == counted(s.protection, "bob") == (0, 0, 0)
    assert not s.protection._managed
    # What the client sent is in no log.
    for sent in ("ada", "bob", secret):
        assert sent not in caplog.text.replace("directory down", "")


@forms
def test_sources_without_identify_are_asked_in_order(serve, form):
    s = make(form, managed=False)
    with serve(s.app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert_challenged(c.get(srv.url() + "/"))
        assert (s.bearer.calls, s.key.calls) == (1, 1)
        assert c.get(srv.url() + "/?key=bob.right", headers=bearer("ada.right")).text == "ada"
        assert (s.bearer.calls, s.key.calls) == (2, 1)
        assert c.get(srv.url() + "/?key=bob.right", headers=bearer("ada.wrong")).text == "key:bob"
        assert_challenged(c.get(srv.url() + "/?key=bob.wrong", headers=bearer("ada.wrong")))
        assert c.get(srv.url() + "/?key=bob.down", headers=bearer("ada.wrong")).status_code == 500
    assert reasons(s.events) == [
        UNAUTHENTICATED,
        VERIFIED,
        VERIFIED,
        UNAUTHENTICATED,
        "authentication error check_failed",
    ]
    assert counted(s.protection) == counted(s.protection, "bob") == (0, 0, 0)  # nothing is managed


@forms
def test_a_mandatory_signed_link_is_no_alternative(serve, form):
    """``signed=links`` on a route is needed besides the login, whatever the sources accept."""
    s = make(form)
    links = SignedLinks(bytes(range(32)))
    add(s.app, form, "GET", "/report", lambda request: Response(text=request[USER]), signed=links)
    with serve(s.app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/report?key=bob.right", headers=bearer("ada.right")).status_code == 403
        assert (s.bearer.calls, s.key.calls) == (0, 0)
        assert_challenged(c.get(srv.url() + links.sign("/report", 60)))
        assert_challenged(c.get(srv.url() + links.sign("/report?key=bob.wrong", 60)))
        assert c.get(srv.url() + links.sign("/report?key=bob.right", 60)).text == "key:bob"
        assert c.get(srv.url() + links.sign("/report", 60), headers=bearer("ada.right")).text == "ada"


@forms
def test_a_signed_request_of_an_issuer_the_application_looks_up(serve, form):
    """The documented example: a bearer token, or a GET or HEAD that one of the application's issuers signed."""
    keys = {"tv": bytes(range(32)), "old": bytes(range(1, 33))}
    revoked = {"old"}
    looked_up: list[str] = []

    def identify_link(request: Request) -> LoginCredentials | None:
        return LoginCredentials() if "link_signature" in request.query else None

    def verify_link(request: Request) -> str | None:
        issuer = request.query.get("issuer", "")
        looked_up.append(issuer)
        key = None if issuer in revoked else keys.get(issuer)
        if key is None or not SignedLinks(key).is_valid(request):
            return None
        return f"device:{issuer}"

    bearer_source = Source(header)
    wrap = as_async if form.async_auth else lambda function: function
    auth: AuthConfig[str] = AuthConfig(
        principal=USER,
        verify=wrap(bearer_source.verify),
        challenges=[CHALLENGE],
        identify=bearer_source.identify,
        fallbacks=[CredentialSource(verify=wrap(verify_link), identify=identify_link)],
    )
    protection = protect()
    config = ServerConfig(execution=ExecutionConfig(mode=form.mode))
    app = Application(config=config, auth=auth, login_protection=protection)
    for method in ("GET", "POST"):
        add(app, form, method, "/media/{name}", lambda request: Response(text=request[USER]))

    def link(issuer: str, path: str = "/media/a.mp4", expires_in: float = 60) -> str:
        return SignedLinks(keys[issuer]).sign(f"{path}?issuer={issuer}", expires_in)

    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + link("tv")).text == "device:tv"
        head = c.head(srv.url() + link("tv"))
        assert head.status_code == 200 and head.headers["content-length"] == "9"
        assert c.get(srv.url() + link("tv"), headers=bearer("ada.wrong")).text == "device:tv"
        assert c.get(srv.url() + link("tv"), headers=bearer("ada.right")).text == "ada"  # the bearer token first
        assert counted(protection) == (0, 0, 0)

        refused = [
            c.post(srv.url() + link("tv")),  # signed requests only read
            c.get(srv.url() + link("tv", "/media/b.mp4").replace("b.mp4", "a.mp4")),  # signed for another path
            c.get(srv.url() + link("old")),  # revoked
            c.get(srv.url() + link("tv").replace("issuer=tv", "issuer=nobody")),
            c.get(srv.url() + link("tv") + "0"),  # not the signature
        ]
        for response in refused:
            assert_challenged(response)
        assert counted(protection) == (5, 0, 5)  # each a failed login of the network
    assert looked_up == ["tv", "tv", "tv", "tv", "tv", "old", "nobody", "tv"]


# ------------------------------------------------------------------ the token of one resource
@dataclass(frozen=True)
class User:
    name: str


@dataclass(frozen=True)
class CameraGuest:
    """Whoever holds the token of one camera: no user, and nobody anywhere else."""

    camera_id: str


VIEWER: RequestKey[User | CameraGuest] = RequestKey("viewer")
CAMERA_TOKENS = {"1": "token-of-1", "2": "token-of-2"}


@dataclass
class Cameras:
    app: Application
    protection: LoginProtection
    events: list[SecurityEvent]
    asked: list[str]  # the sources whose verify ran, in order
    made: list[tuple[str, tuple[int, int, int], bool]]  # the challenges made: path, counted, attempt open


def make_cameras(form: Form, *, challenges: str = "fixed", runtime_routes: bool = False) -> Cameras:
    """The example of the documentation: a bearer token for users, and the token of a camera for its snapshot."""
    events: list[SecurityEvent] = []
    asked: list[str] = []
    made: list[tuple[str, tuple[int, int, int], bool]] = []
    protection = protect()
    bearer_source = Source(header)

    def verify(request: Request) -> User | None:
        asked.append("bearer")
        name = bearer_source.verify(request)
        return None if name is None else User(name)

    def camera_token(request: Request) -> str | None:
        """The token, on the one route it is for. Anywhere else the request presents none."""
        route = request.match_info.route
        if route is None or route.name != "snapshot":
            return None
        return request.query.get("token")

    def identify_camera(request: Request) -> LoginCredentials | None:
        return None if camera_token(request) is None else LoginCredentials()

    def verify_camera(request: Request) -> CameraGuest | None:
        asked.append("camera")
        token, camera_id = camera_token(request), request.match_info["id"]
        if token == "refuse":
            raise HTTPBadRequest(text="one credential, please")
        expected = CAMERA_TOKENS.get(camera_id)
        if token is None or expected is None or not hmac.compare_digest(token, expected):
            return None
        return CameraGuest(camera_id)

    def authorize(request: Request, viewer: User | CameraGuest, permissions: frozenset[str]) -> bool:
        return isinstance(viewer, User) and viewer.name == "admin"

    def make_challenges(request: Request) -> list[str]:
        made.append((request.path, counted(protection), id(request) in protection._managed))
        if "down" in request.query:
            raise OSError("metadata down")
        if "gone" in request.query:
            raise HTTPForbidden(text="no login here")
        return [f'Bearer realm="{request.path}"']

    wrap = as_async if form.async_auth else lambda function: function
    auth: AuthConfig[User | CameraGuest] = AuthConfig(
        principal=VIEWER,
        verify=wrap(verify),
        authorize=wrap(authorize),
        challenges={"fixed": [CHALLENGE], "def": make_challenges, "async-def": as_async(make_challenges)}[challenges],
        identify=bearer_source.identify,
        fallbacks=[CredentialSource(verify=wrap(verify_camera), identify=identify_camera)],
    )
    app = Application(
        config=ServerConfig(execution=ExecutionConfig(mode=form.mode)),
        auth=auth,
        login_protection=protection,
        on_security_event=events.append,
        runtime_routes=runtime_routes,
    )

    def snapshot(request: Request) -> Response:
        viewer = request[VIEWER]
        if isinstance(viewer, CameraGuest) and viewer.camera_id != request.match_info["id"]:
            raise HTTPForbidden()  # never reached: verify_camera made the guest for this camera
        return Response(text=repr(viewer))

    def who(request: Request) -> Response:
        return Response(text=repr(request[VIEWER]))

    def look(request: Request) -> Response:
        return Response(text=f"{auth.identity(request).status} {request.get(VIEWER)!r}")

    add(app, form, "GET", "/cameras/{id}/snapshot", snapshot, name="snapshot")
    add(app, form, "GET", "/cameras/{id}/settings", who)
    add(app, form, "GET", "/me", who)
    add(app, form, "GET", "/admin", who, permissions=["admin"])
    add(app, form, "GET", "/cameras/{id}", look, auth_policy=OPTIONAL)
    add(app, form, "GET", "/open", lambda request: Response(text=repr(request.get(VIEWER))), public=True)
    return Cameras(app, protection, events, asked, made)


@forms
def test_a_valid_camera_token_is_no_strike_behind_a_rejected_login(serve, form):
    """A browser that still sends an old bearer token opens the snapshot with the token of the camera."""
    s = make_cameras(form)
    with serve(s.app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        url = srv.url() + "/cameras/1/snapshot"
        assert c.get(url + "?token=token-of-1").text == "CameraGuest(camera_id='1')"
        assert s.asked == ["camera"]  # no bearer token: its verify is not asked
        assert reasons(s.events) == [SUCCEEDED, VERIFIED]

        # The rejected login is decided together with the token, before anything is reported.
        response = c.get(url + "?token=token-of-1", headers=bearer("ada.wrong"))
        assert response.text == "CameraGuest(camera_id='1')"
        assert s.asked[1:] == ["bearer", "camera"]
        assert reasons(s.events) == [SUCCEEDED, VERIFIED]
        assert counted(s.protection) == (0, 0, 0)

        # The login comes first where both are right: the user, not the guest.
        assert c.get(url + "?token=token-of-1", headers=bearer("ada.right")).text == "User(name='ada')"
        assert s.asked[3:] == ["bearer"]
        assert counted(s.protection) == (0, 0, 0)
    assert not s.protection._managed


@forms
def test_a_wrong_camera_token_is_one_failed_login(serve, form):
    s = make_cameras(form)
    with serve(s.app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        url = srv.url() + "/cameras/1/snapshot"
        assert_challenged(c.get(url + "?token=guess"))
        assert counted(s.protection) == (1, 0, 1)
        assert_challenged(c.get(url + "?token=guess", headers=bearer("ada.wrong")))  # two wrong ones: one guess
        assert counted(s.protection) == (2, 1, 2)
        assert_challenged(c.get(url + "?token=token-of-2"))  # of another camera
        assert_challenged(c.get(srv.url() + "/cameras/9/snapshot?token=token-of-1"))  # no such camera
        assert counted(s.protection) == (4, 1, 4)
        assert reasons(s.events) == [FAILED, UNAUTHENTICATED] * 4
        assert_challenged(c.get(url))  # no token and no login: no guess
        assert counted(s.protection) == (4, 1, 4)


@forms
def test_a_camera_token_opens_no_other_route(serve, form):
    s = make_cameras(form)
    with serve(s.app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        token = "?token=token-of-1"
        for path in ("/me", "/cameras/1/settings", "/admin", "/cameras/2/settings"):
            assert_challenged(c.get(srv.url() + path + token))
        # Not presented there, so not verified and not counted: the request has no credentials.
        assert s.asked == [] and counted(s.protection) == (0, 0, 0)
        assert reasons(s.events) == [UNAUTHENTICATED] * 4

        # A wrong login next to it is the one guess of the request, and the token doesn't make up for it.
        assert_challenged(c.get(srv.url() + "/me" + token, headers=bearer("ada.wrong")))
        assert s.asked == ["bearer"] and counted(s.protection) == (1, 1, 1)
        assert reasons(s.events) == [FAILED, UNAUTHENTICATED]

        # An optional route sees nobody, and a public one verifies nothing.
        assert c.get(srv.url() + "/cameras/1" + token).text == "absent None"
        assert c.get(srv.url() + "/cameras/1" + token, headers=bearer("ada.wrong")).text == "rejected None"
        assert c.get(srv.url() + "/open" + token).text == "None"
        assert "camera" not in s.asked

        # The guest of camera 1 is nobody for camera 2, and a guest has no permissions.
        assert_challenged(c.get(srv.url() + "/cameras/2/snapshot" + token))
        assert c.get(srv.url() + "/admin", headers=bearer("ada.right")).status_code == 403
        assert c.get(srv.url() + "/admin", headers=bearer("admin.right")).text == "User(name='admin')"


def test_a_guest_is_refused_by_authorize_wherever_it_came_from():
    """The second lock: if a guest reached a route with permissions, ``authorize`` would not know it."""
    s = make_cameras(FORMS[4].values[0])
    auth = s.app.auth
    assert auth is not None
    request = make_mocked_sync_request("GET", "/admin", remote="127.0.0.1", app=s.app)
    request[VIEWER] = CameraGuest("1")
    assert auth.authorize is not None
    assert auth.authorize(request, request[VIEWER], frozenset({"admin"})) is False


@forms
def test_an_error_of_the_camera_source_is_the_answer_and_counts_nothing(serve, form):
    s = make_cameras(form)
    with serve(s.app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        url = srv.url() + "/cameras/1/snapshot?token=refuse"
        response = c.get(url, headers=bearer("ada.wrong"))
        assert (response.status_code, response.text) == (400, "one credential, please")
        assert "www-authenticate" not in response.headers
        assert s.asked == ["bearer", "camera"]
        # Neither a failure nor a success, also after the login before it was rejected.
        assert counted(s.protection) == (0, 0, 0)
        assert reasons(s.events) == ["authentication denied refused"]
        # The login decides before the source is asked.
        assert c.get(url, headers=bearer("ada.right")).text == "User(name='ada')"
    assert not s.protection._managed


# ------------------------------------------------------------------ challenges made for the request
CHALLENGE_FORMS = [
    pytest.param(form, kind, id=f"{form.id}-{kind}")
    for form in FORMS
    for kind in ("def", "async-def")
    if kind == "def" or form.values[0].async_auth  # an async def for challenges needs an async def verify
]


@pytest.mark.parametrize(("form", "kind"), [(param.values[0].values[0], param.values[1]) for param in CHALLENGE_FORMS])
def test_challenges_are_made_once_after_all_sources_decided(serve, form, kind):
    s = make_cameras(form, challenges=kind)
    with serve(s.app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        url = srv.url() + "/cameras/1/snapshot"
        # A source accepted: no 401, so nothing is made.
        assert c.get(url + "?token=token-of-1", headers=bearer("ada.wrong")).text == "CameraGuest(camera_id='1')"
        assert s.made == []

        # No credentials: made, and nothing is counted.
        response = c.get(url)
        assert (response.status_code, response.headers.get_all("www-authenticate")) == (
            401,
            ['Bearer realm="/cameras/1/snapshot"'],
        )
        # Both sources rejected: made once, after the one failure is counted and the attempt closed.
        response = c.get(url + "?token=guess", headers=bearer("ada.wrong"))
        assert (response.status_code, response.headers.get_all("www-authenticate")) == (
            401,
            ['Bearer realm="/cameras/1/snapshot"'],
        )
        # The token is presented on its route only: here the request has no credentials.
        response = c.get(srv.url() + "/me?token=token-of-1")
        assert response.headers.get_all("www-authenticate") == ['Bearer realm="/me"']
        assert s.made == [
            ("/cameras/1/snapshot", (0, 0, 0), False),
            ("/cameras/1/snapshot", (1, 1, 1), False),
            ("/me", (1, 1, 1), False),
        ]
        assert reasons(s.events) == [SUCCEEDED, VERIFIED, UNAUTHENTICATED, FAILED, UNAUTHENTICATED, UNAUTHENTICATED]

        # An optional route answers no 401 of the guard: absent and rejected reach the handler.
        assert c.get(srv.url() + "/cameras/1").text == "absent None"
        assert c.get(srv.url() + "/cameras/1", headers=bearer("ada.wrong")).text == "rejected None"
        assert c.get(srv.url() + "/cameras/1", headers=bearer("ada.right")).text == "accepted User(name='ada')"
        assert len(s.made) == 3
        assert reasons(s.events) == [ANONYMOUS, FAILED, ANONYMOUS, SUCCEEDED, VERIFIED]
        # An error of a source is its own answer.
        assert c.get(url + "?token=refuse").status_code == 400
        assert len(s.made) == 3


@pytest.mark.parametrize(("form", "kind"), [(param.values[0].values[0], param.values[1]) for param in CHALLENGE_FORMS])
def test_challenges_that_fail_keep_the_count_of_the_sources(serve, form, kind):
    s = make_cameras(form, challenges=kind)
    with serve(s.app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        url = srv.url() + "/cameras/1/snapshot?token=guess"
        response = c.get(url + "&down=1", headers=bearer("ada.wrong"))
        assert response.status_code == 500 and "www-authenticate" not in response.headers
        assert reasons(s.events) == [FAILED, "authentication error check_failed"]
        # An HTTP error of the function is the answer as it is.
        response = c.get(url + "&gone=1")
        assert (response.status_code, response.text) == (403, "no login here")
        assert reasons(s.events) == [FAILED, "authentication denied refused"]
        assert counted(s.protection) == (2, 1, 2)  # the guesses stay counted
        # Without credentials the same answers, and nothing counted.
        assert c.get(srv.url() + "/me?gone=1").status_code == 403
        assert c.get(srv.url() + "/me?down=1").status_code == 500
        assert counted(s.protection) == (2, 1, 2)
        # Where a source accepts, the function is not asked and can't fail the request.
        response = c.get(srv.url() + "/cameras/1/snapshot?token=token-of-1&down=1", headers=bearer("ada.wrong"))
        assert response.text == "CameraGuest(camera_id='1')"
    assert [open_attempt for _, _, open_attempt in s.made] == [False] * 4
    assert not s.protection._managed


async def test_cancelling_the_challenges_keeps_the_failure_of_all_sources():
    """The attempt is settled before the challenges are made: a cancellation there gives nothing back."""
    started = asyncio.Event()
    bearer_source, key = Source(header), Source(query)
    events: list[SecurityEvent] = []
    protection = protect()

    async def challenges(request: AsyncRequest) -> list[str]:
        assert id(request) not in protection._managed
        started.set()
        await asyncio.sleep(60)
        pytest.fail("not cancelled")

    auth: AuthConfig[str] = AuthConfig(
        principal=USER,
        verify=as_async(bearer_source.verify),
        challenges=challenges,
        identify=bearer_source.identify,
        fallbacks=[CredentialSource(verify=as_async(key.verify), identify=key.identify)],
    )
    app = Application(auth=auth, login_protection=protection, on_security_event=events.append)
    request = make_mocked_async_request("GET", "/?key=bob.wrong", bearer("ada.wrong"), remote="127.0.0.1", app=app)
    check = asyncio.create_task(auth._check_async(request, frozenset()))
    await started.wait()
    assert counted(protection, "ada") == counted(protection, "bob") == (1, 1, 1)
    check.cancel()
    with pytest.raises(asyncio.CancelledError):
        await check
    assert counted(protection, "ada") == counted(protection, "bob") == (1, 1, 1)
    assert (bearer_source.calls, key.calls) == (1, 1)
    assert reasons(events) == [FAILED]  # the login failed, and no answer was decided
    assert USER not in request and not protection._managed

    # Optional: nothing is made, so there is nothing to wait for or to cancel.
    request = make_mocked_async_request("GET", "/?key=bob.wrong", bearer("ada.wrong"), remote="127.0.0.1", app=app)
    started.clear()
    await auth._check_async(request, frozenset(), True)
    assert not started.is_set()
    assert auth.identity(request).status is CredentialStatus.REJECTED
    assert reasons(events) == [FAILED, ANONYMOUS]


def test_an_async_challenge_function_needs_async_sources_and_no_blocking_helper():
    async def challenges(request: AsyncRequest) -> list[str]:
        return [CHALLENGE]

    def verify(request: SyncRequest) -> str | None:
        return None

    with pytest.raises(TypeError, match="challenges must be a plain def next to a plain def verify"):
        AuthConfig(principal=USER, verify=verify, challenges=challenges, fallbacks=[CredentialSource(verify=verify)])
    auth: AuthConfig[str] = AuthConfig(
        principal=USER,
        verify=as_async(verify),
        challenges=challenges,
        fallbacks=[CredentialSource(verify=as_async(verify))],
    )
    assert auth.challenges is challenges
    # No method of the config answers a 401 from a handler: it could not await this function.
    assert not hasattr(auth, "require")


# ------------------------------------------------------------------ cancellation and concurrency
async def test_a_cancelled_fallback_gives_the_attempt_back():
    started = asyncio.Event()

    async def first(request: AsyncRequest) -> str | None:
        return None

    async def second(request: AsyncRequest) -> str | None:
        started.set()
        await asyncio.sleep(60)
        pytest.fail("not cancelled")

    bearer_source, key = Source(header), Source(query)
    events: list[SecurityEvent] = []
    protection = protect(accounts=1, strikes=1)
    auth: AuthConfig[str] = AuthConfig(
        principal=USER,
        verify=first,
        challenges=[CHALLENGE],
        identify=bearer_source.identify,
        fallbacks=[CredentialSource(verify=second, identify=key.identify)],
    )
    app = Application(auth=auth, login_protection=protection, on_security_event=events.append)
    for optional in (False, True, False):
        started.clear()
        request = make_mocked_async_request("GET", "/?key=bob.x", bearer("ada.wrong"), remote="127.0.0.1", app=app)
        check = asyncio.create_task(auth._check_async(request, frozenset(), optional))
        await started.wait()
        # Reserved for both accounts while the request is being verified.
        assert counted(protection, "ada") == counted(protection, "bob") == (1, 1, 0)
        check.cancel()
        with pytest.raises(asyncio.CancelledError):
            await check
        assert counted(protection, "ada") == counted(protection, "bob") == (0, 0, 0)
        assert USER not in request
        with pytest.raises(LookupError):
            auth.identity(request)
    assert events == []
    assert not protection._managed


def test_an_interrupted_blocking_fallback_gives_the_attempt_back():
    """A plain def cannot be cancelled, but what is no ``Exception`` may end it: the server stopping, for one."""

    class Stop(BaseException):
        pass

    def second(request: SyncRequest) -> str | None:
        assert counted(protection, "ada") == counted(protection, "bob") == (1, 1, 0)
        raise Stop

    bearer_source, key = Source(header), Source(query)
    events: list[SecurityEvent] = []
    protection = protect(accounts=1, strikes=1)
    auth: AuthConfig[str] = AuthConfig(
        principal=USER,
        verify=lambda request: None,
        challenges=[CHALLENGE],
        identify=bearer_source.identify,
        fallbacks=[CredentialSource(verify=second, identify=key.identify)],
    )
    app = Application(auth=auth, login_protection=protection, on_security_event=events.append)
    for optional in (False, True, False):
        request = make_mocked_sync_request("GET", "/?key=bob.x", bearer("ada.wrong"), remote="127.0.0.1", app=app)
        with pytest.raises(Stop):
            auth._check_sync(request, frozenset(), optional)
        assert counted(protection, "ada") == counted(protection, "bob") == (0, 0, 0)
        assert USER not in request
    assert events == []
    assert not protection._managed


@pytest.mark.parametrize("form", [FORMS[0], FORMS[4]])
def test_parallel_requests_get_one_outcome_each(serve, form):
    """Twelve clients at once, half of them with a wrong bearer token and a right key: nobody is counted twice."""
    s = make(form, protection=protect(networks=100, accounts=100))
    barrier = threading.Barrier(12)
    answers: list[tuple[int, str]] = []

    def call(n: int, url: str) -> None:
        with SyncClient(config=CFG) as c:
            barrier.wait(10)
            key = "bob.right" if n % 2 else "bob.wrong"
            response = c.get(f"{url}/?key={key}", headers=bearer("ada.wrong"))
            answers.append((response.status_code, response.text if response.status_code == 200 else ""))

    with serve(s.app, mode=form.mode, handler_threads=12) as srv:
        threads = [threading.Thread(target=call, args=(n, srv.url())) for n in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
    assert sorted(answers) == [(200, "key:bob")] * 6 + [(401, "")] * 6
    assert counted(s.protection, "ada") == counted(s.protection, "bob") == (6, 6, 6)
    assert sorted(reasons(s.events)) == sorted([FAILED, UNAUTHENTICATED] * 6 + [SUCCEEDED, VERIFIED] * 6)
    assert not s.protection._managed


# ------------------------------------------------------------------ what events hold
def test_events_name_no_source_account_or_principal():
    s = make(FORMS[4].values[0])
    for target, headers, optional in (
        ("/camera?key=bob.right", bearer("ada.wrong"), True),
        ("/camera?key=bob.wrong", bearer("ada.wrong"), True),
        ("/camera", {}, True),
        ("/?key=bob.wrong", bearer("ada.wrong"), False),
    ):
        request = make_mocked_sync_request("GET", target, headers, remote="127.0.0.1", app=s.app)
        with contextlib.suppress(HTTPUnauthorized):
            s.auth._check_sync(request, frozenset(), optional)
    assert len(s.events) == 7
    assert {field.name for field in dataclasses.fields(SecurityEvent)} == {
        "kind",
        "outcome",
        "reason",
        "method",
        "route",
        "client",
    }
    for event in s.events:
        assert type(event.reason) is SecurityEventReason
        for sent in ("ada", "bob", "key", "camera", "wrong", "right"):
            assert sent not in repr(event)


# ------------------------------------------------------------------ configuration
def test_fallbacks_are_checked():
    def verify(request: SyncRequest) -> str | None:
        return None

    def identify(request: Request) -> LoginCredentials | None:
        return None

    base: dict[str, Any] = {"principal": USER, "verify": verify, "challenges": [CHALLENGE]}
    assert AuthConfig(**base).fallbacks == ()
    source = CredentialSource(verify=verify)
    assert AuthConfig(**base, fallbacks=[source]).fallbacks == (source,)
    managed = CredentialSource(verify=verify, identify=identify)
    assert AuthConfig(**base, identify=identify, fallbacks=(managed,)).fallbacks == (managed,)
    with pytest.raises(dataclasses.FrozenInstanceError):
        source.verify = verify  # type: ignore[misc]

    with pytest.raises(TypeError, match="fallbacks must be a collection of CredentialSource, got CredentialSource"):
        AuthConfig(**base, fallbacks=source)
    with pytest.raises(TypeError, match="fallbacks: expected a CredentialSource, got function"):
        AuthConfig(**base, fallbacks=[verify])
    with pytest.raises(TypeError, match="must all be async def or all plain def"):
        AuthConfig(**base, fallbacks=[CredentialSource(verify=as_async(verify))])
    with pytest.raises(TypeError, match="must all be async def or all plain def"):
        AuthConfig(**base | {"verify": as_async(verify)}, fallbacks=[source])
    for config, fallback in ((base, managed), (base | {"identify": identify}, source)):
        with pytest.raises(ValueError, match="identify must be set for the config and all its fallbacks, or for none"):
            AuthConfig(**config, fallbacks=[fallback])

    with pytest.raises(TypeError, match=r"CredentialSource\.verify must be callable, got str"):
        CredentialSource(verify="token")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"CredentialSource\.identify must be callable, got str"):
        CredentialSource(verify=verify, identify="token")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"CredentialSource\.identify must be a plain def"):
        CredentialSource(verify=verify, identify=as_async(identify))

    # The fallbacks need the protection of the application like the config itself.
    with pytest.raises(ValueError, match=r"AuthConfig\.identify needs Application\(login_protection="):
        Application(auth=AuthConfig(**base, identify=identify, fallbacks=[managed]))


@pytest.mark.parametrize("result", ["ada", True, ("ada",)], ids=["str", "bool", "tuple"])
def test_a_fallback_that_presents_no_credentials_fails_closed(result):
    bearer_source, key = Source(header), Source(query)
    protection = protect()
    auth: AuthConfig[str] = AuthConfig(
        principal=USER,
        verify=bearer_source.verify,
        challenges=[CHALLENGE],
        identify=bearer_source.identify,
        fallbacks=[CredentialSource(verify=key.verify, identify=lambda request: result)],  # type: ignore[arg-type, return-value]
    )
    app = Application(auth=auth, login_protection=protection)
    request = make_mocked_sync_request("GET", "/", bearer("ada.right"), remote="127.0.0.1", app=app)
    with pytest.raises(TypeError, match=r"AuthConfig\.identify returned .*, expected LoginCredentials or None"):
        auth._check_sync(request, frozenset(), True)
    assert (bearer_source.calls, key.calls) == (0, 0) and counted(protection) == (0, 0, 0)
    assert USER not in request


def test_a_handler_may_count_a_resource_token_itself():
    """After the guard, the attempt of the request is over: the handler can open one for what it checks."""
    s = make(FORMS[4].values[0])
    request = make_mocked_sync_request("GET", "/camera?token=guess", remote="127.0.0.1", app=s.app)
    s.auth._check_sync(request, frozenset(), True)
    for _ in range(2):
        with request.login_attempt(None) as attempt, pytest.raises(HTTPUnauthorized):
            attempt.failed()
            raise HTTPUnauthorized(headers={"WWW-Authenticate": CHALLENGE})
    assert counted(s.protection) == (2, 0, 2)


# ------------------------------------------------------------------ routes that change while the server runs
@forms
@pytest.mark.parametrize("auth", ["none", "unmanaged"])
def test_an_optional_route_needs_identify_in_updates_too(serve, form, auth):
    """The check of a server start refuses the update as a whole, and the routes stay as they were."""
    if auth == "none":
        app = Application(config=ServerConfig(execution=ExecutionConfig(mode=form.mode)), runtime_routes=True)
    else:
        app = make(form, managed=False, runtime_routes=True).app
    add(app, form, "GET", "/first", lambda request: Response(text="first"), public=True)

    def look(request: Request) -> Response:
        return Response(text="reached")

    table_def = RouteTableDef()
    table_def.get("/camera/{id}", auth_policy=OPTIONAL)(as_async(look) if form.async_handler else look)
    refused = r"AuthPolicy\.OPTIONAL: GET /camera/\{id\}; they need .*identify="
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        table = app.router._table
        before = list(app.router)
        with pytest.raises(ValueError, match=refused):
            with app.update_routes() as update:
                add(update, form, "GET", "/fine", look, public=True)  # refused with the rest
                update.remove(before[-1])
                add(update, form, "GET", "/camera/{id}", look, auth_policy=OPTIONAL)
        with pytest.raises(ValueError, match=refused):
            with app.update_routes() as update:
                update.add_routes(table_def)
        with pytest.raises(ValueError, match=refused):
            with app.update_routes() as update:
                update.get("/camera/{id}", auth_policy=OPTIONAL)(as_async(look) if form.async_handler else look)
        with pytest.raises(ValueError, match=refused):
            add(app, form, "GET", "/camera/{id}", look, auth_policy=OPTIONAL)
        assert app.router._table is table and list(app.router) == before
        assert c.get(srv.url() + "/first").text == "first"
        for path in ("/fine", "/camera/1"):
            assert c.get(srv.url() + path).status_code == 404
        # The server still takes updates it can serve.
        with app.update_routes() as update:
            add(update, form, "GET", "/fine", look, public=True)
        assert c.get(srv.url() + "/fine").text == "reached"


@pytest.mark.parametrize(("form", "kind"), [(param.values[0].values[0], param.values[1]) for param in CHALLENGE_FORMS])
def test_routes_added_and_replaced_in_an_update_are_guarded_like_those_of_the_start(serve, form, kind, tmp_path):
    """Optional routes, the fallback of the camera and the challenges made for a request, on routes of an update."""
    s = make_cameras(form, challenges=kind, runtime_routes=True)
    auth = s.app.auth
    assert auth is not None
    (tmp_path / "frame.txt").write_text("frame")

    def look(request: Request) -> Response:
        return Response(text=f"{auth.identity(request).status} {request.get(VIEWER)!r}")

    def strict(request: Request) -> Response:
        return Response(text=f"strict {request[VIEWER]!r}")

    class AsyncLook(AsyncView):
        async def get(self) -> Response:
            return look(self.request)

    class SyncLook(SyncView):
        def get(self) -> Response:
            return look(self.request)

    table_def = RouteTableDef()
    table_def.get("/table/{id}", auth_policy=OPTIONAL)(as_async(look) if form.async_handler else look)
    token = "?token=token-of-1"
    with serve(s.app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        url = srv.url()
        with pytest.raises(TypeError, match="unexpected keyword argument 'auth_policy'"):
            with s.app.update_routes() as update:
                update.add_static("/frames", tmp_path, auth_policy=OPTIONAL)  # type: ignore[call-arg]
        assert c.get(url + "/frames/frame.txt").status_code == 404

        # Newly added: every way of registering takes the policy.
        with s.app.update_routes() as update:
            add(update, form, "GET", "/live/{id}", look, auth_policy=OPTIONAL)
            update.get("/deco/{id}", auth_policy=OPTIONAL)(as_async(look) if form.async_handler else look)
            update.add_view("/view/{id}", AsyncLook if form.async_handler else SyncLook, auth_policy=OPTIONAL)
            update.add_routes(table_def)
            update.add_static("/frames", tmp_path)
            add(update, form, "GET", "/late", strict)
        assert [route.auth_policy for route in update.added] == [OPTIONAL] * 4 + [AuthPolicy.REQUIRED] * 2
        for number, path in enumerate(("/live/1", "/deco/1", "/view/1", "/table/1")):
            assert c.get(url + path).text == "absent None"
            assert c.get(url + path + token).text == "absent None"  # the token is for the snapshot only
            # An account of its own: three failures would lock one.
            assert c.get(url + path, headers=bearer(f"guest{number}.wrong")).text == "rejected None"
            assert c.get(url + path, headers=bearer("ada.right")).text == "accepted User(name='ada')"
            assert reasons(s.events) == [ANONYMOUS, ANONYMOUS, FAILED, ANONYMOUS, SUCCEEDED, VERIFIED]
        assert s.made == [] and "camera" not in s.asked  # an optional route sends no 401 of the guard
        assert counted(s.protection, "guest0") == (4, 1, 4)  # each rejected login is one failure, also here

        # Static files and a required route of the update ask for a login, with challenges made for the request.
        for path in ("/frames/frame.txt", "/late"):
            response = c.get(url + path + token)
            assert (response.status_code, response.headers.get_all("www-authenticate")) == (
                401,
                [f'Bearer realm="{path}"'],
            )
        assert c.get(url + "/frames/frame.txt", headers=bearer("ada.right")).text == "frame"
        assert c.get(url + "/late", headers=bearer("ada.right")).text == "strict User(name='ada')"
        assert [path for path, _, _ in s.made] == ["/frames/frame.txt", "/late"]
        s.made.clear()
        s.asked.clear()
        s.events.clear()

        # Replaced: the snapshot becomes optional, and the token of the camera is still its fallback.
        old = s.app.router.named("snapshot")
        with s.app.update_routes() as update:
            update.remove(old)
            optional = add(update, form, "GET", "/cameras/{id}/snapshot", look, name="snapshot", auth_policy=OPTIONAL)
        snapshot = url + "/cameras/1/snapshot"
        assert c.get(snapshot).text == "absent None"
        assert c.get(snapshot + token).text == "accepted CameraGuest(camera_id='1')"
        assert c.get(snapshot + token, headers=bearer("ada.wrong")).text == "accepted CameraGuest(camera_id='1')"
        assert c.get(snapshot + "?token=guess", headers=bearer("ada.wrong")).text == "rejected None"
        assert s.asked == ["camera", "bearer", "camera", "bearer", "camera"]
        assert reasons(s.events) == [ANONYMOUS, SUCCEEDED, VERIFIED, SUCCEEDED, VERIFIED, FAILED, ANONYMOUS]
        assert s.made == []
        failures = counted(s.protection)

        # Replaced again: required as at the start, with the fallback and one challenge for a request.
        with s.app.update_routes() as update:
            update.remove(optional)
            add(update, form, "GET", "/cameras/{id}/snapshot", strict, name="snapshot")
        assert c.get(snapshot + token, headers=bearer("ada.wrong")).text == "strict CameraGuest(camera_id='1')"
        assert s.made == []
        response = c.get(snapshot + "?token=token-of-2", headers=bearer("ada.wrong"))
        assert (response.status_code, response.headers.get_all("www-authenticate")) == (
            401,
            ['Bearer realm="/cameras/1/snapshot"'],
        )
        after = tuple(count + 1 for count in failures)
        assert s.made == [("/cameras/1/snapshot", after, False)]  # made once, after the one failure is counted
        assert counted(s.protection) == after
        # The routes of the start are as they were.
        assert c.get(url + "/cameras/1", headers=bearer("bob.wrong")).text == "rejected None"
        assert c.get(url + "/cameras/1/settings" + token).status_code == 401
    assert not s.protection._managed


@forms
def test_retry_after_covers_all_exhausted_accounts(serve, form):
    now = 0.0
    accounts = RateLimiter(1, 60, clock=lambda: now)
    accounts.hit("ada")
    now = 20.0
    accounts.hit("bob")
    s = make(form, protection=LoginProtection(networks=RateLimiter(10, 60), accounts=accounts))
    with serve(s.app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        for first, second in (("ada", "bob"), ("bob", "ada")):
            response = c.get(srv.url() + f"/?key={second}.wrong", headers=bearer(f"{first}.wrong"))
            assert response.status_code == 429
            assert response.headers["retry-after"] == "60"
    assert (s.bearer.calls, s.key.calls) == (0, 0)
