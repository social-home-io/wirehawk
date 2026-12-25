"""``AuthConfig``: route authentication and permissions, the same in both execution modes."""

from __future__ import annotations

import functools
import threading
from collections.abc import Callable, Collection, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest
import wirehawk
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient, SyncResponse
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncServer,
    AsyncView,
    AuthConfig,
    AuthPolicy,
    CORSConfig,
    ExecutionConfig,
    ExecutionMode,
    HTTPForbidden,
    HTTPUnauthorized,
    Request,
    RequestKey,
    Response,
    Route,
    RouteTableDef,
    SecurityEvent,
    ServerConfig,
    StreamResponse,
    SyncRequest,
    SyncServer,
    SyncView,
)

AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)
H2 = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_2)
CHALLENGE = 'Bearer realm="test"'
APP = "https://app.example"


@dataclass(frozen=True)
class User:
    name: str
    permissions: frozenset[str] = frozenset()


USER = RequestKey("user", User)
#: Test identities, by the value of the X-Test-User field.
USERS = {"ann": User("ann", frozenset({"read", "write"})), "bob": User("bob")}
ANN, BOB = {"X-Test-User": "ann"}, {"X-Test-User": "bob"}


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


def verify_user(request: Request) -> User | None:
    return USERS.get(request.headers.get("x-test-user", ""))


def allow(request: Request, user: User, permissions: frozenset[str]) -> bool:
    return permissions <= user.permissions


def make_auth(
    form: Form,
    verify: Callable[..., Any] = verify_user,
    authorize: Callable[..., Any] | None = allow,
    challenges: Any = (CHALLENGE,),
) -> AuthConfig[User]:
    if form.async_auth:
        verify, authorize = as_async(verify), authorize and as_async(authorize)
    return AuthConfig(principal=USER, verify=verify, authorize=authorize, challenges=challenges)


def make_app(form: Form, auth: AuthConfig[Any] | None = None, **options: Any) -> Application:
    config = ServerConfig(execution=ExecutionConfig(mode=form.mode))
    return Application(config=config, auth=auth or make_auth(form), **options)


def show(request: Request) -> Response:
    user = request.get(USER)
    return Response(text=user.name if user else "anonymous")


def add(app: Application, form: Form, method: str, path: str, run: Callable[..., Any] = show, **options: Any) -> Route:
    return app.add_route(method, path, as_async(run) if form.async_handler else run, **options)


def assert_challenged(response: SyncResponse) -> None:
    assert response.status_code == 401
    assert response.headers.get_all("www-authenticate") == [CHALLENGE]


# ------------------------------------------------------------------ the guard
@forms
def test_routes_are_protected_unless_public(serve, form):
    app = make_app(form)
    add(app, form, "GET", "/private")
    add(app, form, "GET", "/items/{id}")
    add(app, form, "GET", "/public", auth_policy=AuthPolicy.PUBLIC)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        for path in ("/private", "/items/1"):
            assert_challenged(c.get(srv.url() + path))
            assert_challenged(c.get(srv.url() + path, headers={"X-Test-User": "eve"}))
            assert_challenged(c.request("HEAD", srv.url() + path))
            r = c.get(srv.url() + path, headers=BOB)
            assert (r.status_code, r.text) == (200, "bob")
        # Not verified there, whatever the request carries.
        r = c.get(srv.url() + "/public", headers=ANN)
        assert (r.status_code, r.text) == (200, "anonymous")


@forms
def test_permissions(serve, form):
    asked: list[frozenset[str]] = []

    def authorize(request: Request, user: User, permissions: frozenset[str]) -> bool:
        assert request.match_info.route is not None
        asked.append(permissions)
        return permissions <= user.permissions

    app = make_app(form, make_auth(form, authorize=authorize))
    add(app, form, "GET", "/")
    add(app, form, "POST", "/", permissions=["read", "write"])
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert_challenged(c.post(srv.url() + "/"))
        assert c.get(srv.url() + "/", headers=BOB).status_code == 200
        assert asked == []  # only for a principal, and a route with permissions
        denied = c.post(srv.url() + "/", headers=BOB)
        assert denied.status_code == 403 and "www-authenticate" not in denied.headers
        assert c.post(srv.url() + "/", headers=ANN).text == "ann"
        assert asked == [frozenset({"read", "write"})] * 2


@forms
def test_404_and_405_come_first(serve, form):
    calls: list[str] = []

    def verify(request: Request) -> User | None:
        calls.append(request.path)
        return None

    class AView(AsyncView):
        async def get(self) -> Response:
            return Response()

    class SView(SyncView):
        def get(self) -> Response:
            return Response()

    app = make_app(form, make_auth(form, verify))
    add(app, form, "GET", "/a")
    view = AView if form.async_handler else SView
    app.add_view("/view", view)
    add(app, form, "PUT", "/view")
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/missing").status_code == 404
        r = c.post(srv.url() + "/a")
        assert (r.status_code, r.headers["allow"]) == (405, "GET")
        r = c.post(srv.url() + "/view")
        assert (r.status_code, r.headers["allow"]) == (405, "GET, PUT")
        assert calls == []
        assert_challenged(c.get(srv.url() + "/view"))
        assert_challenged(c.request("HEAD", srv.url() + "/view"))
        assert_challenged(c.put(srv.url() + "/view"))
        assert calls == ["/view"] * 3


@forms
def test_view_with_its_own_dispatch_is_guarded_for_every_method(serve, form):
    class AView(AsyncView):
        async def dispatch(self) -> Response:
            return Response(text="secret")

    class SView(SyncView):
        def dispatch(self) -> Response:
            return Response(text="secret")

    app = make_app(form)
    app.add_view("/", AView if form.async_handler else SView)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert_challenged(c.request("DELETE", srv.url() + "/"))
        assert c.request("DELETE", srv.url() + "/", headers=BOB).text == "secret"


@forms
def test_the_resolved_route_decides_not_the_path(serve, form):
    app = make_app(form)
    add(app, form, "GET", "/files/public", auth_policy=AuthPolicy.PUBLIC)
    add(app, form, "GET", "/files/{name}")
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/files/public").status_code == 200
        assert c.get(srv.url() + "/files/%70ublic").status_code == 200  # the same path
        assert_challenged(c.get(srv.url() + "/files/public%2F"))
        assert_challenged(c.get(srv.url() + "/files/Public"))


@forms
def test_static_files(serve, form, tmp_path: Path):
    (tmp_path / "a.txt").write_text("content")
    app = make_app(form)
    app.add_static("/private", tmp_path)
    app.add_static("/admin", tmp_path, permissions=["write"])
    app.add_static("/public", tmp_path, auth_policy=AuthPolicy.PUBLIC)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert_challenged(c.get(srv.url() + "/private/a.txt"))
        assert_challenged(c.get(srv.url() + "/private/missing"))  # does not tell which files exist
        assert c.get(srv.url() + "/private/a.txt", headers=BOB).text == "content"
        assert c.get(srv.url() + "/private/missing", headers=BOB).status_code == 404
        assert c.get(srv.url() + "/admin/a.txt", headers=BOB).status_code == 403
        assert c.get(srv.url() + "/admin/a.txt", headers=ANN).text == "content"
        assert c.get(srv.url() + "/public/a.txt").text == "content"
        assert c.post(srv.url() + "/private/a.txt").status_code == 405


@forms
def test_preflight_needs_no_credentials(serve, form):
    app = make_app(form, cors=CORSConfig(allowed_origins=[APP], allowed_headers=["X-Test-User"]))
    add(app, form, "PUT", "/", permissions=["write"])
    add(app, form, "OPTIONS", "/")
    fields = {"Origin": APP, "Access-Control-Request-Method": "PUT", "Access-Control-Request-Headers": "x-test-user"}
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert c.request("OPTIONS", srv.url() + "/", headers=fields).status_code == 204
        assert_challenged(c.request("OPTIONS", srv.url() + "/"))  # no preflight: a request like any other
        for headers, status in ((None, 401), (BOB, 403), (ANN, 200)):
            r = c.put(srv.url() + "/", headers={"Origin": APP, **(headers or {})})
            assert r.status_code == status
            assert r.headers["access-control-allow-origin"] == APP  # scripts can read the status


@forms
@pytest.mark.parametrize("cfg", [CFG, H2], ids=["h1", "h2"])
def test_websocket_handshakes(serve, form, cfg):
    async def async_ws(request: AsyncRequest) -> None:
        ws = await request.websocket()
        await ws.send_text(request[USER].name if USER in request else "anonymous")

    def sync_ws(request: SyncRequest) -> None:
        ws = request.websocket()
        ws.send_text(request[USER].name if USER in request else "anonymous")

    app = make_app(form)
    handler: Any = async_ws if form.async_handler else sync_ws
    app.websocket("/ws", permissions=["read"])(handler)
    app.websocket("/open", auth_policy=AuthPolicy.PUBLIC)(handler)
    with serve(app, mode=form.mode) as srv, SyncClient(config=cfg) as c:
        url = srv.url().replace("http", "ws", 1)
        for headers in ({}, BOB):
            with pytest.raises(wirehawk.WirehawkError):
                c.websocket(url + "/ws", headers=headers)
        with c.websocket(url + "/ws", headers=ANN) as ws:
            assert ws.receive_text() == "ann"
        with c.websocket(url + "/open") as ws:
            assert ws.receive_text() == "anonymous"


# ------------------------------------------------------------------ what the callables may do
@forms
def test_the_callables_answer_themselves(serve, form):
    def verify(request: Request) -> User | None:
        if "x-expired" in request.headers:
            raise HTTPUnauthorized(headers={"WWW-Authenticate": 'Bearer error="invalid_token"'})
        return verify_user(request)

    def authorize(request: Request, user: User, permissions: frozenset[str]) -> bool:
        raise HTTPForbidden(text="ask the owner")

    app = make_app(form, make_auth(form, verify, authorize))
    add(app, form, "GET", "/", permissions=["read"])
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        r = c.get(srv.url() + "/", headers={"X-Expired": "1"})
        assert (r.status_code, r.headers["www-authenticate"]) == (401, 'Bearer error="invalid_token"')
        r = c.get(srv.url() + "/", headers=ANN)
        assert (r.status_code, r.text) == (403, "ask the owner")


async def _coroutine() -> User:  # pragma: no cover - never awaited
    return USERS["ann"]


WELL_KNOWN = "/.well-known/oauth-protected-resource"
#: What a path may hold as it is, and ``%``: what the client encoded stays encoded.
PATH_SAFE = "/%:@!$&'()*+,;="


def sent_path(request: Request) -> str:
    """As in docs/authentication.md: the path as it was sent, safe inside a URL and a quoted header value."""
    return quote(request.public_url.path, safe=PATH_SAFE)


def metadata_challenge(request: Request) -> list[str]:
    """RFC 9728: where the client finds the metadata of the resource it asked for."""
    metadata = request.public_origin + WELL_KNOWN + sent_path(request)
    return [f'Bearer resource_metadata="{metadata}"', "Basic"]


#: How the function for ``challenges`` is written. An ``async def`` needs an ``async def`` verify.
challenge_forms = pytest.mark.parametrize("async_challenges", [False, True], ids=["def", "async-def"])


def as_challenges(form: Form, async_challenges: bool, function: Callable[..., Any]) -> Callable[..., Any]:
    if not async_challenges:
        return function
    if not form.async_auth:
        pytest.skip("an async def for challenges needs an async def verify")
    return as_async(function)


@forms
@challenge_forms
def test_challenges_are_made_for_the_request(serve, form, async_challenges):
    calls: list[tuple[str, bool]] = []
    main = threading.main_thread()

    def verify(request: Request) -> User | None:
        if "x-expired" in request.headers:
            raise HTTPUnauthorized(headers={"WWW-Authenticate": 'Bearer error="invalid_token"'})
        return verify_user(request)

    def challenges(request: Request) -> list[str]:
        calls.append((request.raw_path, threading.current_thread() is main))
        return metadata_challenge(request)

    app = make_app(form, make_auth(form, verify, challenges=as_challenges(form, async_challenges, challenges)))
    add(app, form, "GET", "/files/{name}")
    add(app, form, "GET", "/admin", permissions=["admin"])
    add(app, form, "GET", "/health", auth_policy=AuthPolicy.PUBLIC)
    well_known = APP + WELL_KNOWN
    with serve(app, mode=form.mode, public_origin=APP) as srv, SyncClient(config=CFG) as c:
        # The origin is the configured one, whatever Host says, and the path can't end the quoted string.
        for headers in ({}, {"X-Test-User": "eve"}, {"Host": "evil.example"}):
            r = c.get(srv.url() + '/files/a%20"b%22%5C%0D%0A%C3%A9', headers=headers)
            assert r.status_code == 401
            assert r.headers.get_all("www-authenticate") == [
                f'Bearer resource_metadata="{well_known}/files/a%20%22b%22%5C%0D%0A%C3%A9"',
                "Basic",
            ]
        made = c.get(srv.url() + "/admin").headers.get_all("www-authenticate")
        assert made == [f'Bearer resource_metadata="{well_known}/admin"', "Basic"]
        assert len(calls) == 4
        # It runs where verify runs, and for no other answer.
        assert {on_main for _, on_main in calls} == {False}
        assert c.get(srv.url() + "/files/x", headers=ANN).text == "ann"
        assert c.get(srv.url() + "/admin", headers=ANN).status_code == 403
        assert c.get(srv.url() + "/health").text == "anonymous"
        assert c.get(srv.url() + "/missing").status_code == 404
        r = c.get(srv.url() + "/files/x", headers={"X-Expired": "1"})
        assert r.headers.get_all("www-authenticate") == ['Bearer error="invalid_token"']
    assert len(calls) == 4


@forms
@pytest.mark.parametrize(
    ("sent", "named"),
    [
        ("/files/a%2Fb", "/files/a%2Fb"),  # one segment stays one segment
        ("/files/a%2fb%2F", "/files/a%2fb%2F"),
        ("/files/a%252Fb", "/files/a%252Fb"),
        ("/files/a%20b;v=1,2:x@y", "/files/a%20b;v=1,2:x@y"),
        ('/files/"%22%5C', "/files/%22%22%5C"),
        ("/files/<a>{b}|^`", "/files/%3Ca%3E%7Bb%7D%7C%5E%60"),
        ("/files/%C3%A9%zz", "/files/%C3%A9%zz"),
    ],
    ids=["encoded-slash", "slash-case", "encoded-percent", "sub-delims", "quotes", "unsafe", "as-sent"],
)
def test_the_challenge_names_the_path_as_it_was_sent(serve, form, sent, named):
    """The example of the docs: the metadata is found under the path that was asked for, and names it."""
    app = make_app(form, make_auth(form, challenges=metadata_challenge))
    add(app, form, "GET", "/files/{name}")

    def resource_metadata(request: Request) -> Response:
        return Response(text=request.public_origin + sent_path(request).removeprefix(WELL_KNOWN))

    add(app, form, "GET", WELL_KNOWN + "/{resource:.+}", resource_metadata, auth_policy=AuthPolicy.PUBLIC)
    with serve(app, mode=form.mode, public_origin=APP) as srv, SyncClient(config=CFG) as c:
        r = c.get(srv.url() + sent)
        assert r.status_code == 401
        bearer = r.headers.get_all("www-authenticate")[0]
        assert bearer == f'Bearer resource_metadata="{APP}{WELL_KNOWN}{named}"'
        value = bearer.removeprefix('Bearer resource_metadata="').removesuffix('"')
        assert '"' not in value and "\\" not in value and value.isascii()
        assert c.get(srv.url() + value.removeprefix(APP)).text == APP + named


class Changing(Collection[str]):
    """Values that are others each time they are read."""

    def __init__(self) -> None:
        self.reads = 0

    def __iter__(self) -> Iterator[str]:
        self.reads += 1
        return iter(["Bearer"] if self.reads == 1 else ["Bearer\r\nX-Injected: 1"])

    def __len__(self) -> int:
        return 1

    def __contains__(self, value: object) -> bool:  # pragma: no cover - not asked
        return True


@forms
@challenge_forms
def test_what_was_checked_is_what_is_sent(serve, form, async_challenges):
    made: list[Changing] = []

    def challenges(request: Request) -> Changing:
        made.append(Changing())
        return made[-1]

    app = make_app(form, make_auth(form, challenges=as_challenges(form, async_challenges, challenges)))
    add(app, form, "GET", "/")
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        for _ in range(2):
            r = c.get(srv.url() + "/")
            assert (r.status_code, r.headers.get_all("www-authenticate")) == (401, ["Bearer"])
            assert "x-injected" not in r.headers
    assert [values.reads for values in made] == [1, 1]


@forms
@challenge_forms
@pytest.mark.parametrize(
    "result",
    [None, [], "Bearer", [b"Bearer"], ["Bearer\r\nX: y"], ['realm="x"'], ["Bearer é"], iter(["Bearer"]), _coroutine],
    ids=["none", "empty", "str", "bytes", "crlf", "no-scheme", "non-ascii", "iterator", "coro"],
)
def test_what_is_no_challenge_fails_closed(serve, form, async_challenges, result, caplog):
    events: list[SecurityEvent] = []

    def challenges(request: Request) -> Any:
        return result() if callable(result) else result

    auth = make_auth(form, challenges=as_challenges(form, async_challenges, challenges))
    app = make_app(form, auth, on_security_event=events.append)
    add(app, form, "GET", "/")
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        r = c.get(srv.url() + "/")
        assert r.status_code == 500 and "www-authenticate" not in r.headers
        assert c.get(srv.url() + "/", headers=ANN).text == "ann"
    assert "AuthConfig.challenges" in caplog.text
    # What it made may come from the request: the log says which value is wrong, not what it holds.
    for value in ("X: y", "realm=", "Bearer é", "Bearer \\xe9"):
        assert value not in caplog.text
    assert [f"{event.kind} {event.outcome} {event.reason}" for event in events] == [
        "authentication error check_failed",
        "authentication allowed verified",
    ]


@forms
@challenge_forms
def test_a_challenge_function_answers_itself(serve, form, async_challenges):
    events: list[SecurityEvent] = []

    def challenges(request: Request) -> list[str]:
        match request.query.get("as"):
            case "401":
                raise HTTPUnauthorized(headers={"WWW-Authenticate": 'Bearer error="invalid_request"'})
            case "403":
                raise HTTPForbidden(text="not from here")
        raise RuntimeError("metadata down")

    auth = make_auth(form, challenges=as_challenges(form, async_challenges, challenges))
    app = make_app(form, auth, on_security_event=events.append)
    add(app, form, "GET", "/")
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        r = c.get(srv.url() + "/?as=401")
        assert (r.status_code, r.headers.get_all("www-authenticate")) == (401, ['Bearer error="invalid_request"'])
        r = c.get(srv.url() + "/?as=403")
        assert (r.status_code, r.text) == (403, "not from here")
        r = c.get(srv.url() + "/")
        assert r.status_code == 500 and "metadata" not in r.text and "www-authenticate" not in r.headers
        assert c.get(srv.url() + "/", headers=ANN).text == "ann"
    assert [f"{event.kind} {event.outcome} {event.reason}" for event in events] == [
        "authentication denied unauthenticated",
        "authentication denied refused",
        "authentication error check_failed",
        "authentication allowed verified",
    ]


@forms
@pytest.mark.parametrize(
    "result", [True, False, _coroutine, HTTPUnauthorized, Response], ids=["true", "false", "coro", "exc", "response"]
)
def test_what_is_no_principal_fails_closed(serve, form, result, caplog):
    calls: list[int] = []
    app = make_app(form, make_auth(form, lambda request: result() if callable(result) else result))
    add(app, form, "GET", "/", lambda request: calls.append(1))
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/").status_code == 500
    assert calls == []
    assert "AuthConfig.verify" in caplog.text


@forms
@pytest.mark.parametrize("result", [None, 1, "yes", _coroutine], ids=["none", "int", "str", "coro"])
def test_only_a_bool_authorizes(serve, form, result, caplog):
    calls: list[int] = []
    auth = make_auth(form, authorize=lambda *args: result() if callable(result) else result)
    app = make_app(form, auth)
    add(app, form, "GET", "/", lambda request: calls.append(1), permissions=["read"])
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/", headers=ANN).status_code == 500
    assert calls == []
    assert "AuthConfig.authorize" in caplog.text


@forms
def test_a_failing_verifier_is_a_500(serve, form):
    def verify(request: Request) -> User | None:
        raise RuntimeError("database down")

    app = make_app(form, make_auth(form, verify))
    add(app, form, "GET", "/")
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        r = c.get(srv.url() + "/", headers=ANN)
        assert r.status_code == 500 and "database" not in r.text


@forms
def test_the_body_a_verifier_read_is_kept_for_the_handler(serve, form):
    """A signature over the body."""
    if form.async_auth:

        async def verify_async(request: AsyncRequest) -> User | None:
            return USERS["ann"] if (await request.read()).startswith(b"signed") else None

        auth = AuthConfig(principal=USER, verify=verify_async, challenges=[CHALLENGE])
    else:

        def verify(request: SyncRequest) -> User | None:
            return USERS["ann"] if request.read().startswith(b"signed") else None

        auth = AuthConfig(principal=USER, verify=verify, challenges=[CHALLENGE])

    async def async_echo(request: AsyncRequest) -> Response:
        return Response(body=await request.read())

    def sync_echo(request: SyncRequest) -> Response:
        return Response(body=request.read())

    app = make_app(form, auth)
    app.add_route("POST", "/", async_echo if form.async_handler else sync_echo)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        for body in (b"signed", b"signed" + b"x" * 300_000):
            assert c.post(srv.url() + "/", content=body).content == body
        assert_challenged(c.post(srv.url() + "/", content=b"forged"))


@forms
def test_plain_callables_run_off_the_event_loop(serve, form):
    threads: list[int] = []

    def verify(request: Request) -> User | None:
        threads.append(threading.get_ident())
        return USERS["ann"]

    async def loop_thread(app: Application) -> None:
        threads.append(threading.get_ident())

    app = make_app(form, make_auth(form, verify))
    app.on_startup.append(loop_thread)
    add(app, form, "GET", "/")
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/").status_code == 200
    assert (threads[0] == threads[1]) is form.async_auth


# ------------------------------------------------------------------ middlewares
@forms
def test_middlewares_wrap_the_guard(serve, form):
    seen: list[str] = []

    def before(request: Request) -> None:
        assert USER not in request
        request["session"] = "s1"

    def after(request: Request) -> None:
        seen.append(request[USER].name)

    async def async_mw(request: AsyncRequest, handler: Any) -> StreamResponse:
        before(request)
        try:
            response: StreamResponse = await handler(request)
        except HTTPUnauthorized as exc:
            return Response(status=exc.status, text="own page", headers=exc.headers)
        after(request)
        return response

    def sync_mw(request: SyncRequest, handler: Any) -> StreamResponse:
        before(request)
        try:
            response: StreamResponse = handler(request)
        except HTTPUnauthorized as exc:
            return Response(status=exc.status, text="own page", headers=exc.headers)
        after(request)
        return response

    def verify(request: Request) -> User | None:
        assert request["session"] == "s1"
        return verify_user(request)

    app = make_app(form, make_auth(form, verify), middlewares=[sync_mw if form.mode is THREADED else async_mw])
    add(app, form, "GET", "/")
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        r = c.get(srv.url() + "/")
        assert_challenged(r)
        assert r.text == "own page"
        assert c.get(srv.url() + "/", headers=ANN).text == "ann"
    assert seen == ["ann"]


# ------------------------------------------------------------------ registration and validation
def test_every_registration_takes_the_options():
    async def handler(request: AsyncRequest) -> Response:
        return Response()

    class V(AsyncView):
        async def get(self) -> Response:
            return Response()

    routes = RouteTableDef()
    routes.get("/table", permissions=["a", "a"])(handler)
    routes.post("/table", auth_policy=AuthPolicy.PUBLIC)(handler)
    routes.websocket("/table-ws", permissions=["w"])(handler)
    app = Application()
    app.add_routes(routes)
    app.put("/app", permissions={"b"})(handler)
    app.add_route("GET", "/route", handler, permissions=("c",))
    app.add_view("/view", V, auth_policy=AuthPolicy.PUBLIC)
    app.router.add_route("GET", "/router", handler, auth_policy=AuthPolicy.PUBLIC)
    app.router.add_view("/router-view", V, permissions=["d"])
    app.add_static("/static", ".", permissions=["e"])
    app.get("/plain")(handler)
    got = {(r.method, r.path): (r.public, r.permissions) for r in app.router}
    assert got == {
        ("GET", "/table"): (False, frozenset("a")),
        ("POST", "/table"): (True, frozenset()),
        ("GET", "/table-ws"): (False, frozenset("w")),
        ("CONNECT", "/table-ws"): (False, frozenset("w")),
        ("PUT", "/app"): (False, frozenset("b")),
        ("GET", "/route"): (False, frozenset("c")),
        ("*", "/view"): (True, frozenset()),
        ("GET", "/router"): (True, frozenset()),
        ("*", "/router-view"): (False, frozenset("d")),
        ("GET", "/static"): (False, frozenset("e")),
        ("GET", "/plain"): (False, frozenset()),
    }


@pytest.mark.parametrize(
    ("options", "error"),
    [
        ({"permissions": "admin"}, TypeError),
        ({"permissions": None}, TypeError),
        ({"permissions": [1]}, TypeError),
        ({"permissions": [""]}, ValueError),
        ({"auth_policy": "public"}, TypeError),
        ({"auth_policy": None}, TypeError),
        ({"auth_policy": AuthPolicy.PUBLIC, "permissions": ["a"]}, ValueError),
    ],
)
def test_bad_route_options_fail_at_registration(options, error):
    app = Application()
    for register in (app.get, app.websocket, RouteTableDef().get, RouteTableDef().websocket):
        with pytest.raises(error, match=r"auth_policy|permissions"):
            register("/", **options)
    with pytest.raises(error, match=r"auth_policy|permissions"):
        app.add_static("/s", ".", **options)
    with pytest.raises(error, match=r"auth_policy|permissions"):
        Route("GET", "/", show, **options)


def test_config_is_checked():
    base: dict[str, Any] = {"principal": USER, "verify": verify_user, "challenges": [CHALLENGE, "Basic"]}
    config = AuthConfig(**base)
    assert config.challenges == (CHALLENGE, "Basic") and config.authorize is None
    for field, value, error in (
        ("principal", "user", TypeError),
        ("verify", None, TypeError),
        ("authorize", "allow", TypeError),
        ("authorize", as_async(allow), TypeError),  # verify is a plain def
        ("challenges", CHALLENGE, TypeError),
        ("challenges", [1], TypeError),
        ("challenges", [], ValueError),
        ("challenges", [""], ValueError),
        ("challenges", ["Bearer\r\nX: y"], ValueError),
        ("challenges", ['realm="x"'], ValueError),
        ("challenges", ["Bearer é"], ValueError),
        ("challenges", None, TypeError),
        # An async def is awaited next to an async def verify only: a plain def has nowhere to wait.
        ("challenges", as_async(metadata_challenge), TypeError),
        ("challenges", functools.partial(as_async(metadata_challenge)), TypeError),
    ):
        with pytest.raises(error, match=field):
            AuthConfig(**base | {field: value})
    with pytest.raises(TypeError, match="async def verify"):
        AuthConfig(**base | {"challenges": as_async(metadata_challenge)})
    # A plain def serves both forms, an async def the async one.
    for verify, challenges in (
        (verify_user, metadata_challenge),
        (as_async(verify_user), metadata_challenge),
        (as_async(verify_user), as_async(metadata_challenge)),
        (as_async(verify_user), functools.partial(as_async(metadata_challenge))),
    ):
        made = AuthConfig(principal=USER, verify=verify, challenges=challenges)
        assert made.challenges is challenges
    assert Application().auth is None
    assert Application(auth=config).auth is config
    with pytest.raises(TypeError, match="AuthConfig"):
        Application(auth=verify_user)  # type: ignore[arg-type]


async def refused(app: Application, error: type[Exception], match: str) -> None:
    app.on_startup.append(lambda app: pytest.fail("started"))
    with pytest.raises(error, match=match):
        await AsyncServer(app).start()
    with pytest.raises(error, match=match):
        SyncServer(app).start()


async def test_permissions_nobody_checks_refuse_to_start():
    app = Application()
    app.get("/admin", permissions=["admin"])(show)
    await refused(app, ValueError, r"GET /admin.*Application\(auth=")
    app = Application(auth=AuthConfig(principal=USER, verify=verify_user, challenges=[CHALLENGE]))
    app.get("/admin", permissions=["admin"])(show)
    await refused(app, ValueError, "GET /admin.*authorize")


async def test_threaded_mode_refuses_async_callables():
    app = make_app(Form(THREADED, True, False))
    app.get("/")(show)
    await refused(app, TypeError, "threaded mode.*AuthConfig")


def test_a_plain_handler_gets_the_body_an_async_middleware_read(serve):
    async def signed(request: AsyncRequest, handler: Any) -> StreamResponse:
        await request.read()
        response: StreamResponse = await handler(request)
        return response

    app = Application(middlewares=[signed])
    app.post("/")(lambda request: Response(body=request.read()))
    with serve(app) as srv, SyncClient(config=CFG) as c:
        assert c.post(srv.url() + "/", content=b"body").content == b"body"
