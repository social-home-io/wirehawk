"""``Application(guarded_middlewares=...)``: middlewares between the guard and the handler."""

from __future__ import annotations

import contextvars
import functools
import inspect
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from wirehawk import WirehawkError
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import (
    Application,
    AsyncBanMiddleware,
    AsyncMiddleware,
    AsyncRequest,
    AsyncView,
    AuthConfig,
    AuthPolicy,
    BanList,
    BodyDelivery,
    ExecutionMode,
    HTTPForbidden,
    HTTPTooManyRequests,
    LoginCredentials,
    LoginProtection,
    RateLimiter,
    Request,
    RequestKey,
    Response,
    SecurityEvent,
    SecurityEventKind,
    SecurityEventReason,
    SignedLinks,
    StreamResponse,
    SyncBanMiddleware,
    SyncMiddleware,
    SyncRequest,
    SyncView,
    current_request,
)

AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
USER: RequestKey[str] = RequestKey("user", str)
LOGGED_IN: contextvars.ContextVar[str] = contextvars.ContextVar("logged_in", default="nobody")
ANN, BOB = {"X-User": "ann"}, {"X-User": "bob"}


@dataclass(frozen=True)
class Form:
    """How the callables of the config and the handlers are written. The middlewares follow the mode."""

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


def written(function: Callable[..., Any], *, as_async: bool) -> Callable[..., Any]:
    if not as_async:
        return function

    @functools.wraps(function)
    async def call(*args: Any) -> Any:
        return function(*args)

    return call


def wrap(
    form: Form,
    before: Callable[[Request], None] = lambda request: None,
    after: Callable[[Request, StreamResponse], None] = lambda request, response: None,
) -> Any:
    """A middleware in the form that the mode needs."""

    async def awaiting(request: AsyncRequest, handler: Any) -> StreamResponse:
        before(request)
        response: StreamResponse = await handler(request)
        after(request, response)
        return response

    def blocking(request: SyncRequest, handler: Any) -> StreamResponse:
        before(request)
        response: StreamResponse = handler(request)
        after(request, response)
        return response

    return blocking if form.mode is THREADED else awaiting


def make_auth(form: Form) -> AuthConfig[str]:
    def identify(request: Request) -> LoginCredentials | None:
        return LoginCredentials(account=None) if "x-user" in request.headers else None

    def verify(request: Request) -> str | None:
        name = request.headers["x-user"]
        LOGGED_IN.set(name)
        return name if name in ("ann", "bob") else None

    def authorize(request: Request, user: str, permissions: frozenset[str]) -> bool:
        return user == "ann"

    return AuthConfig(
        principal=USER,
        identify=identify,
        verify=written(verify, as_async=form.async_auth),
        authorize=written(authorize, as_async=form.async_auth),
        challenges=["Test"],
    )


def make_app(form: Form, *guarded: Any, **options: Any) -> Application:
    return Application(
        auth=make_auth(form),
        login_protection=LoginProtection(networks=RateLimiter(1000, 60), accounts=RateLimiter(1000, 60)),
        guarded_middlewares=guarded,
        **options,
    )


def add(app: Application, form: Form, method: str, path: str, run: Any = None, **options: Any) -> None:
    def show(request: Request) -> Response:
        return Response(text=f"{request.get(USER)} {LOGGED_IN.get()}")

    app.add_route(method, path, written(run or show, as_async=form.async_handler), **options)


@pytest.fixture
def client():
    with SyncClient(config=ClientConfig(trust_env=False)) as c:
        yield c


# ------------------------------------------------------------------ when they run
@forms
def test_they_run_around_the_handler_after_the_guard(serve, client, form) -> None:
    seen: list[str] = []

    def note(name: str) -> Any:
        return wrap(
            form,
            lambda request: seen.append(f"{name} {request.get(USER)}"),
            lambda request, response: seen.append(f"/{name} {request.get(USER)} {response.status}"),
        )

    app = make_app(form, note("first"), note("second"), middlewares=[note("outer")])
    add(app, form, "GET", "/")
    with serve(app, mode=form.mode) as srv:
        assert client.get(srv.url() + "/", headers=ANN).text == "ann ann"
    assert seen == ["outer None", "first ann", "second ann", "/second ann 200", "/first ann 200", "/outer ann 200"]


@forms
@pytest.mark.parametrize("outer", [False, True], ids=["alone", "with-middlewares"])
def test_only_requests_that_the_guard_lets_pass(serve, client, form, outer) -> None:
    seen: list[str] = []
    middlewares = [wrap(form)] if outer else []
    app = make_app(form, wrap(form, lambda request: seen.append(request.path)), middlewares=middlewares)

    class Blocking(SyncView):
        def get(self) -> Response:
            return Response()

    class Awaiting(AsyncView):
        async def get(self) -> Response:
            return Response()

    view = Awaiting if form.async_handler else Blocking
    add(app, form, "GET", "/private")
    add(app, form, "GET", "/writers", permissions={"write"})
    add(app, form, "GET", "/public", auth_policy=AuthPolicy.PUBLIC)
    add(app, form, "GET", "/optional", auth_policy=AuthPolicy.OPTIONAL)
    app.add_view("/view", view)
    app.add_view("/public-view", view, auth_policy=AuthPolicy.PUBLIC)

    def ask(path: str, method: str = "GET", user: str | None = None) -> tuple[int, bool]:
        """The status, and whether the middleware ran."""
        seen.clear()
        headers = {} if user is None else {"X-User": user}
        return client.request(method, srv.url() + path, headers=headers).status_code, bool(seen)

    with serve(app, mode=form.mode) as srv:
        assert ask("/private") == ask("/private", user="eve") == (401, False)
        assert ask("/private", user="bob") == (200, True)
        assert ask("/writers", user="bob") == (403, False)
        assert ask("/writers", user="ann") == (200, True)
        assert ask("/public") == ask("/public", user="eve") == (200, True)
        assert ask("/optional") == ask("/optional", user="eve") == (200, True)
        assert ask("/nowhere", user="ann") == (404, False)
        assert ask("/private", "PUT", user="ann") == (405, False)
        assert ask("/view", "PUT", user="ann") == ask("/public-view", "PUT") == (405, False)
        assert ask("/view", user="ann") == ask("/public-view") == (200, True)


@forms
def test_an_error_of_theirs_is_no_failed_authentication(serve, client, form) -> None:
    events: list[SecurityEvent] = []

    def refuse(request: Request) -> None:
        raise HTTPTooManyRequests(headers={"Retry-After": "7"})

    app = make_app(form, wrap(form, refuse), on_security_event=events.append)
    add(app, form, "GET", "/")
    with serve(app, mode=form.mode) as srv:
        response = client.get(srv.url() + "/", headers=ANN)
    assert (response.status_code, response.headers["retry-after"]) == (429, "7")
    assert "www-authenticate" not in response.headers
    assert [e.reason for e in events if e.kind is SecurityEventKind.AUTHENTICATION] == [
        SecurityEventReason.LOGIN_SUCCEEDED,
        SecurityEventReason.VERIFIED,
    ]
    assert len(events) == 2


@forms
def test_they_can_answer_and_change_the_response(serve, client, form) -> None:
    def renew(request: Request, response: StreamResponse) -> None:
        response.set_cookie("session", str(request.get(USER)))

    async def lock_async(request: AsyncRequest, handler: Any) -> StreamResponse:
        return Response(text="locked", status=423) if request.path == "/locked" else await handler(request)

    def lock(request: SyncRequest, handler: Any) -> StreamResponse:
        return Response(text="locked", status=423) if request.path == "/locked" else handler(request)

    called: list[str] = []

    def handler(request: Request) -> Response:
        called.append(request.path)
        return Response()

    app = make_app(form, wrap(form, after=renew), lock if form.mode is THREADED else lock_async)
    add(app, form, "GET", "/locked", handler)
    add(app, form, "GET", "/open", handler)
    with serve(app, mode=form.mode) as srv:
        for path, status in (("/locked", 423), ("/open", 200)):
            response = client.get(srv.url() + path, headers=ANN)
            assert response.status_code == status and response.headers["set-cookie"].startswith("session=ann")
    assert called == ["/open"]


# ------------------------------------------------------------------ what a route can also ask for
@forms
def test_a_websocket_can_be_refused_before_the_upgrade(serve, client, form) -> None:
    def only_ann(request: Request) -> None:
        if request.get(USER) != "ann":
            raise HTTPForbidden()

    app = make_app(form, wrap(form, only_ann))

    async def awaiting(request: AsyncRequest) -> None:
        await (await request.websocket()).send_text(request[USER])

    def blocking(request: SyncRequest) -> None:
        request.websocket().send_text(request[USER])

    app.add_route("GET", "/ws", awaiting if form.async_handler else blocking)
    with serve(app, mode=form.mode) as srv:
        with client.websocket(srv.url() + "/ws", headers=ANN) as ws:
            assert ws.receive_text() == "ann"
        with pytest.raises(WirehawkError, match="403"):
            client.websocket(srv.url() + "/ws", headers=BOB)


@forms
@pytest.mark.parametrize("version", [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2])
def test_the_whole_body_is_there(serve, form, version) -> None:
    seen: list[bool] = []
    app = make_app(form, wrap(form, lambda request: seen.append(request._channel.exchange.body_complete)))
    add(app, form, "POST", "/", body=BodyDelivery.COMPLETE, max_body_size=1 << 20)
    config = ClientConfig(trust_env=False, http_version=version)
    with serve(app, mode=form.mode) as srv, SyncClient(config=config) as c:
        assert c.post(srv.url() + "/", content=bytes(300_000), headers=ANN).text == "ann ann"
        assert c.post(srv.url() + "/", content=bytes(2 << 20), headers=ANN).status_code == 413
        assert c.post(srv.url() + "/", content=b"x").status_code == 401
    assert seen == [True]


@forms
def test_a_signed_link_is_checked_first(serve, client, form) -> None:
    seen: list[str] = []
    links = SignedLinks(bytes(32))
    app = make_app(form, wrap(form, lambda request: seen.append(request.path)))
    add(app, form, "GET", "/file", signed=links, auth_policy=AuthPolicy.PUBLIC)
    with serve(app, mode=form.mode) as srv:
        assert client.get(srv.url() + "/file").status_code == 403
        assert seen == []
        assert client.get(srv.url() + links.sign("/file", expires_in=60)).status_code == 200
    assert seen == ["/file"]


@forms
def test_static_files(serve, client, form, tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("file")
    app = make_app(form, wrap(form, after=lambda request, response: response.headers.update({"X-For": request[USER]})))
    app.add_static("/files", tmp_path)
    with serve(app, mode=form.mode) as srv:
        assert client.get(srv.url() + "/files/a.txt").status_code == 401
        response = client.get(srv.url() + "/files/a.txt", headers=ANN)
        assert (response.text, response.headers["x-for"]) == ("file", "ann")


# ------------------------------------------------------------------ context
@forms
def test_context_variables_and_the_current_request(serve, client, form) -> None:
    """What the login set reaches the middlewares and the handler, and what they set reaches the handler."""
    mine: contextvars.ContextVar[str] = contextvars.ContextVar("mine", default="unset")
    seen: list[str] = []

    def before(request: Request) -> None:
        seen.append(f"{LOGGED_IN.get()} {current_request() is request}")
        mine.set("set")

    def show(request: Request) -> Response:
        return Response(text=f"{LOGGED_IN.get()} {mine.get()} {current_request().path}")

    app = make_app(form, wrap(form, before), request_context=True)
    add(app, form, "GET", "/", show)
    with serve(app, mode=form.mode) as srv:
        assert client.get(srv.url() + "/", headers=ANN).text == "ann set /"
        assert client.get(srv.url() + "/", headers=BOB).text == "bob set /"
    assert seen == ["ann True", "bob True"]


# ------------------------------------------------------------------ at the start
def test_they_need_auth(serve) -> None:
    app = Application(guarded_middlewares=[wrap(Form(AUTO, True, True))])
    with pytest.raises(ValueError, match=r"guarded_middlewares=\.\.\.\) needs auth=AuthConfig"), serve(app):
        pass


def test_the_other_form_is_refused(serve) -> None:
    class Awaiting(AsyncMiddleware):
        async def __call__(self, request: AsyncRequest, handler: Any) -> StreamResponse:
            return await handler(request)

    class Blocking(SyncMiddleware):
        def __call__(self, request: SyncRequest, handler: Any) -> StreamResponse:
            return handler(request)

    for mode, wrong, match in ((AUTO, Blocking(), "async mode needs"), (THREADED, Awaiting(), "threaded mode needs")):
        app = make_app(Form(mode, False, False), wrong)
        with pytest.raises(TypeError, match=match), serve(app, mode=mode):
            pass


@pytest.mark.parametrize("mode", [AUTO, THREADED])
def test_a_second_check_of_the_same_bans_is_refused(serve, mode) -> None:
    bans = BanList(strikes=3)
    app = Application(
        auth=make_auth(Form(mode, False, False)),
        login_protection=LoginProtection(networks=RateLimiter(9, 9), accounts=RateLimiter(9, 9), bans=bans),
        guarded_middlewares=[AsyncBanMiddleware(bans) if mode is AUTO else SyncBanMiddleware(bans)],
    )
    with pytest.raises(ValueError, match="a second time"), serve(app, mode=mode):
        pass


def test_the_list_can_be_changed_until_the_start(serve, client) -> None:
    form = Form(AUTO, True, True)
    app = make_app(form)
    assert app.guarded_middlewares == []
    app.guarded_middlewares.append(wrap(form, after=lambda request, response: response.headers.update({"X-Ran": "1"})))
    add(app, form, "GET", "/")
    with serve(app) as srv:
        assert client.get(srv.url() + "/", headers=ANN).headers["x-ran"] == "1"
    assert inspect.signature(Application).parameters["guarded_middlewares"].default == ()
