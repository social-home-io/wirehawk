"""A ``def`` handler in the default mode gets the request that the checks before it used.

There is no second, asynchronous one unless something needs it. What the server refuses, and what it
tells about that, must not depend on which form the checks got.
"""

from __future__ import annotations

import logging
import re
import socket
import threading
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import (
    AccessLogConfig,
    Application,
    AsyncMiddleware,
    AsyncRequest,
    AuthConfig,
    BanList,
    BanScope,
    BodyDelivery,
    ClientDisconnect,
    CORSConfig,
    CrossSiteConfig,
    ExecutionMode,
    LoginProtection,
    PlainHTTP,
    RateLimit,
    RateLimiter,
    RefusalConfig,
    Request,
    RequestKey,
    Response,
    SecurityPolicy,
    ServerLimits,
    SignedLinks,
    SyncRequest,
    SyncView,
    _dispatch,
    current_request,
)

AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
LINKS = SignedLinks(bytes(range(32)))
USER = RequestKey("user", str)
CORS = CORSConfig(allowed_origins=["https://good.example"], allowed_headers=["x-a"])


class PassAsync(AsyncMiddleware):
    async def __call__(self, request, handler):
        return await handler(request)


def banned() -> LoginProtection:
    bans = BanList(exempt=[])
    bans.ban("127.0.0.1")
    return protection(bans)


def protection(bans: BanList) -> LoginProtection:
    return LoginProtection(
        networks=RateLimiter(9, 60), accounts=RateLimiter(9, 60), bans=bans, ban_scope=BanScope.APPLICATION
    )


@dataclass
class Case:
    """A request, what it meets, and the statuses of the answers to it when it is sent ``len(statuses)`` times."""

    statuses: list[int]
    request: str = "GET /x HTTP/1.1\r\n"
    app: dict[str, Any] = field(default_factory=dict)
    config: dict[str, Any] = field(default_factory=dict)
    route: dict[str, Any] = field(default_factory=dict)
    websocket: bool = False
    decoy: bool = False


PREFLIGHT = (
    "OPTIONS /x HTTP/1.1\r\nOrigin: https://{}\r\nAccess-Control-Request-Method: GET\r\n"
    "Access-Control-Request-Headers: x-a\r\n"
)
UPGRADE = (
    "GET /x HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
)
FOREIGN = "GET /x HTTP/1.1\r\nOrigin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\n".replace("GET", "POST")
LAN = ["10.0.0.0/8"]

CASES: dict[str, Case] = {
    "served": Case([200]),
    "query": Case([200], "GET /x?a=%C3%A9&b=2 HTTP/1.1\r\n"),
    "strict_forwarded": Case(
        [400],
        "GET /x HTTP/1.1\r\nX-Forwarded-For: 1.2.3.4\r\n",
        config={"strict_forwarded": True},
    ),
    "strict_paths": Case([404], "GET //x HTTP/1.1\r\n", config={"strict_paths": True}),
    "preflight": Case([204], PREFLIGHT.format("good.example"), app={"cors": CORS}),
    "preflight of the route": Case([204], PREFLIGHT.format("good.example"), route={"cors": CORS}),
    "preflight refused": Case([403], PREFLIGHT.format("evil.example"), app={"cors": CORS}),
    "ban": Case([403], app={"login_protection": banned}),
    "networks": Case([403], app={"networks": LAN}),
    "networks of the route": Case([403], route={"networks": LAN}),
    "https": Case([403], "POST /x HTTP/1.1\r\n", app={"plain_http": PlainHTTP.REDIRECT}),
    "redirect": Case([307], app={"plain_http": PlainHTTP.REDIRECT}, config={"public_origin": "https://good.example"}),
    "cross-site": Case([403], FOREIGN, app={"cross_site": CrossSiteConfig()}),
    "cross-site, reported": Case(
        [200],
        FOREIGN,
        app={"cross_site": CrossSiteConfig()},
        config={"report_only": [SecurityPolicy.CROSS_SITE]},
    ),
    "max_websockets": Case([101, 503], UPGRADE, config={"limits": ServerLimits(max_websockets=1)}, websocket=True),
    "decoy": Case([404, 403], "GET /.env HTTP/1.1\r\n", app={"login_protection": None}, decoy=True),
    "no route": Case([404], "GET /y HTTP/1.1\r\n"),
    "no method": Case([405], "DELETE /x HTTP/1.1\r\n"),
    "no route, body too large": Case(
        [413], "POST /y HTTP/1.1\r\nContent-Length: 9\r\n", config={"limits": ServerLimits(max_body_size=5)}
    ),
    "body too large": Case([413], "POST /x HTTP/1.1\r\nContent-Length: 9\r\n", route={"max_body_size": 5}),
    "rate limit": Case([200, 429], route={"rate_limit": RateLimit}),
    "rate limit of the application": Case([200, 429], app={"rate_limit": RateLimit}),
    "signed link": Case([403], route={"signed": LINKS}),
}


class Hook:
    """An ``on_response_prepare`` hook that changes nothing."""

    async def __call__(self, request: Request, response: Any) -> None:
        pass


KINDS = ["async", "def", "middleware", "hook", "threaded"]


def made(options: dict[str, Any]) -> dict[str, Any]:
    """What counts is made for each application."""
    out = dict(options)
    if out.get("login_protection") is banned:
        out["login_protection"] = banned()
    if out.get("rate_limit") is RateLimit:
        out["rate_limit"] = RateLimit(1, 600)
    return out


def ask(s: socket.socket, request: str) -> bytes:
    body = "x" * 9 if "Content-Length: 9" in request else ""
    s.sendall(f"{request}Host: good.example\r\n\r\n{body}".encode("latin-1"))
    out = b""
    while b"\r\n\r\n" not in out:
        chunk = s.recv(65536)
        assert chunk, out
        out += chunk
    head, _, body = out.partition(b"\r\n\r\n")
    length = re.search(rb"(?i)content-length: (\d+)", head)
    while length is not None and len(body) < int(length[1]):
        chunk = s.recv(65536)
        assert chunk, out
        body += chunk
    return re.sub(rb"(?im)^(date|sec-websocket-accept): .*\r\n", b"", head + b"\r\n") + body


def told(serve: Any, case: Case, kind: str) -> dict[str, Any]:
    """The answers to ``case``, and what the server told about it."""
    mode = THREADED if kind == "threaded" else AUTO
    events: list[Any] = []
    refusals: list[Any] = []
    lines: list[str] = []
    calls: list[str] = []
    bans = BanList(strikes=1, exempt=[])
    options = made(case.app)
    if case.decoy:
        options["login_protection"] = protection(bans)

    def line(request: Request, response: Any, duration: float) -> str:
        status = None if response is None else response.status
        lines.append(f"{request.method} {request.path_qs} {status} {request.match_info.route is not None}")
        return lines[-1]

    app = Application(
        on_security_event=events.append,
        refusals=RefusalConfig(on_refusals=refusals.extend, interval=3600),
        middlewares=[PassAsync()] if kind == "middleware" else [],
        **options,
    )
    if case.decoy:
        app.add_decoys(["/.env"], bans=bans)
    if kind == "hook":
        app.on_response_prepare.append(Hook())
    route = {**made(case.route), "name": "x"}

    def handler(request: SyncRequest) -> Response | None:
        assert type(request) is SyncRequest
        calls.append(request.path)
        if case.websocket:
            for _ in request.websocket():
                pass
            return None
        request.read()
        return Response(text=f"{request.path} {request.query} {request.match_info.route.name}")

    async def handler_async(request: AsyncRequest) -> Response | None:
        assert type(request) is AsyncRequest
        calls.append(request.path)
        if case.websocket:
            async for _ in await request.websocket():
                pass
            return None
        await request.read()
        return Response(text=f"{request.path} {request.query} {request.match_info.route.name}")

    for method in ("GET",) if case.websocket or "signed" in route else ("GET", "POST"):
        route["name"] = method.lower()
        app.add_route(method, "/x", handler_async if kind == "async" else handler, **route)
    answers, sockets = [], []
    log = AccessLogConfig(enabled=True, formatter=line)
    with serve(app, mode=mode, access_log=log, **case.config) as srv:
        for _ in case.statuses:
            s = socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=8)
            sockets.append(s)
            answers.append(ask(s, case.request))
        for s in sockets:
            s.close()
    return {
        "statuses": [int(a.split(b" ", 2)[1]) for a in answers],
        "answers": answers,
        "events": sorted((str(e.kind), str(e.outcome), str(e.reason), e.method, str(e.route)) for e in events),
        "refusals": sorted((str(r.reason), str(r.client), r.count) for r in refusals),
        "lines": sorted(lines),
        "calls": calls,
    }


@pytest.mark.parametrize("kind", KINDS[1:])
@pytest.mark.parametrize("name", CASES)
def test_the_checks_are_the_same_for_each_form(serve, caplog, name: str, kind: str) -> None:
    caplog.set_level(logging.INFO, logger=AccessLogConfig().logger)
    case = CASES[name]
    expected = told(serve, case, "async")
    assert expected["statuses"] == case.statuses
    assert len(expected["lines"]) == len(case.statuses)
    if "too large" not in name:  # the handler finds that out when it reads the body
        assert len(expected["calls"]) == sum(s in (101, 200) for s in case.statuses)
    assert told(serve, case, kind) == expected


def test_a_client_with_too_many_requests(serve) -> None:
    """The place of a request is given back once it is over, whoever held it."""
    entered, go = threading.Semaphore(0), threading.Event()
    app = Application()

    @app.get("/")
    def slow(request: SyncRequest) -> Response:
        entered.release()
        assert go.wait(8)
        return Response()

    with serve(app, limits=ServerLimits(max_requests_per_client=2)) as srv:
        sockets = [socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=8) for _ in range(3)]
        for s in sockets[:2]:
            s.sendall(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
            assert entered.acquire(timeout=8)
        assert ask(sockets[2], "GET / HTTP/1.1\r\n").startswith(b"HTTP/1.1 429")
        go.set()
        for s in sockets[:2]:
            assert s.recv(65536).startswith(b"HTTP/1.1 200")
        for _ in range(5):  # as often as one likes, one after the other
            assert ask(sockets[2], "GET / HTTP/1.1\r\n").startswith(b"HTTP/1.1 200")
        for s in sockets:
            s.close()


# ---------------------------------------------------------------- which requests need the async form
class Made:
    """Counts the requests that the dispatcher makes."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.forms: list[str] = []
        self.last: Any = None

        class CountedAsync(AsyncRequest):
            __slots__ = ()

            def __init__(this, *args: Any) -> None:
                super().__init__(*args)
                self.forms.append("async")
                self.last = this

        class CountedSync(SyncRequest):
            __slots__ = ()

            def __init__(this, *args: Any) -> None:
                super().__init__(*args)
                self.forms.append("sync")
                self.last = this

        monkeypatch.setattr(_dispatch, "AsyncRequest", CountedAsync)
        monkeypatch.setattr(_dispatch, "SyncRequest", CountedSync)


def hello(request: SyncRequest) -> Response:
    return Response(text=f"{request.path} {len(request.read())}")


async def hello_async(request: AsyncRequest) -> Response:
    return Response(text=f"{request.path} {len(await request.read())}")


class Hello(SyncView):
    def post(self) -> Response:
        return hello(self.request)


async def refuse_async(request: Request, wait: float) -> Response:
    return Response(status=429)


def verify(request: Request) -> str:
    return "ann"


AUTH = AuthConfig(principal=USER, verify=verify, challenges=["Test"])


@pytest.mark.parametrize(
    ("forms", "handler", "app", "route"),
    [
        pytest.param(["sync"], hello, {}, {}, id="plain"),
        pytest.param(["sync"], Hello, {}, {}, id="view"),
        pytest.param(["sync"], hello, {"request_context": True}, {}, id="request_context"),
        pytest.param(["sync"], hello, {"networks": ["127.0.0.0/8"]}, {}, id="networks"),
        pytest.param(["sync"], hello, {}, {"rate_limit": RateLimit(9, 60)}, id="rate limit"),
        pytest.param(["async"], hello_async, {}, {}, id="async def"),
        pytest.param(["async", "sync"], hello, {"middlewares": [PassAsync()]}, {}, id="middleware"),
        pytest.param(["async", "sync"], hello, {"hook": True}, {}, id="hook"),
        pytest.param(["async", "sync"], hello, {"auth": AUTH}, {}, id="login"),
        pytest.param(
            ["async", "sync"], hello, {}, {"rate_limit": RateLimit(9, 60, refusal=refuse_async)}, id="awaited refusal"
        ),
        pytest.param(["async", "sync"], hello, {}, {"body": BodyDelivery.COMPLETE}, id="body to come"),
    ],
)
def test_the_async_form_is_made_where_it_is_needed(serve, monkeypatch, forms, handler, app, route) -> None:
    made = Made(monkeypatch)
    options = dict(app)
    hook = options.pop("hook", False)
    application = Application(**options)
    if hook:
        application.on_response_prepare.append(Hook())
    if handler is Hello:
        application.add_view("/h", handler, **route)
    else:
        application.add_route("POST", "/h", handler, **route)
    with serve(application) as srv, socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), 8) as s:
        s.sendall(b"POST /h HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 300000\r\n\r\n")
        wait_for(lambda: made.forms)  # the head was dispatched: now the body
        s.sendall(b"abc" * 100_000)
        answer = b""
        while chunk := s.recv(65536):
            answer += chunk
    assert answer.startswith(b"HTTP/1.1 200")
    assert answer.endswith(b"/h 300000")
    assert made.forms == forms


def test_a_complete_body_needs_no_async_form(serve, monkeypatch) -> None:
    made = Made(monkeypatch)
    app = Application()
    app.add_route("POST", "/h", hello, body=BodyDelivery.COMPLETE)
    with serve(app) as srv, SyncClient(ClientConfig(trust_env=False)) as client:
        assert client.post(srv.url() + "/h", content=b"").text == "/h 0"
    assert made.forms == ["sync"]


def test_a_route_changed_at_runtime(serve, monkeypatch) -> None:
    made = Made(monkeypatch)
    app = Application(runtime_routes=True)
    first = app.add_route("GET", "/h", hello)
    with serve(app) as srv, SyncClient(ClientConfig(trust_env=False)) as client:
        assert client.get(srv.url() + "/h").text == "/h 0"
        with app.update_routes() as update:
            update.remove(first)
            update.add_route("GET", "/h", hello_async)
        assert client.get(srv.url() + "/h").text == "/h 0"
    assert made.forms == ["sync", "async"]


# ---------------------------------------------------------------- what the handler sees and causes
TARGETS = [
    ("/a/b", "b"),
    ("/a/b?", "b"),
    ("/a/b?x=1&y=%2F", "b"),
    ("/a/b?x=1?y=2", "b"),
    ("/a/b?x=/../%zz", "b"),
    ("/a/b%20c", "b c"),
    ("/a/b%2Fc", "b/c"),
    ("/a/b%2fc%20d?x=%C3%A9", "b/c d"),
    ("/a/b%252Fc", "b%2Fc"),
    ("/a/b%2", "b%2"),
    ("/a/%C3%A9", "é"),
    ("/%61/b", "b"),
]


@pytest.mark.parametrize("kind", ["async", "def", "middleware", "threaded"])
def test_every_kind_of_target(serve, kind) -> None:
    """The dispatcher splits a plain target itself: that must be what the request makes of any."""
    app = Application(middlewares=[PassAsync()] if kind == "middleware" else [])
    seen: list[Any] = []

    def look(request: Request) -> Response:
        seen.append((request.raw_path, request.query_string, request.path, request.path_qs, request.match_info["name"]))
        return Response()

    async def look_async(request: AsyncRequest) -> Response:
        return look(request)

    app.add_route("GET", "/a/{name}", look_async if kind == "async" else look)
    with serve(app, mode=THREADED if kind == "threaded" else AUTO) as srv:
        with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), 8) as s:
            for target, _ in TARGETS:
                assert ask(s, f"GET {target} HTTP/1.1\r\n").startswith(b"HTTP/1.1 200"), target
    expected = []
    for target, name in TARGETS:
        raw_path, _, query = target.partition("?")
        expected.append((raw_path, query, unquote(raw_path), target, name))
    assert seen == expected


@pytest.mark.parametrize("version", [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2, HTTPVersion.HTTP_3])
def test_every_http_version(serve, pki, caplog, version) -> None:
    h3 = version is HTTPVersion.HTTP_3
    app = Application(request_context=True)

    @app.get("/a/{name}")
    def show(request: SyncRequest) -> Response:
        assert current_request() is request
        return Response(text=f"{request.path} {request.raw_path} {request.match_info['name']} {request.query}")

    @app.get("/fail")
    def fail(request: SyncRequest) -> Response:
        raise RuntimeError("on purpose")

    config = ClientConfig(trust_env=False, http_version=version, tls=pki.client_tls(), http3=h3)
    log = AccessLogConfig(enabled=True)
    with (
        caplog.at_level(logging.INFO),
        serve(app, tls=pki.server_tls(), http3=h3, access_log=log) as srv,
        SyncClient(config) as client,
    ):
        answer = client.get(srv.url() + "/a/x%2Fy%20z?q=%C3%A9")
        assert answer.text == "/a/x/y z /a/x%2Fy%20z x/y z {'q': 'é'}"
        assert client.get(srv.url() + "/fail").status_code == 500
    access = [r.getMessage() for r in caplog.records if r.name == log.logger]
    assert len([a for a in access if " 200 " in a]) == 1
    assert len([a for a in access if " 500 " in a]) == 1
    assert [r.exc_info[1].args for r in caplog.records if r.exc_info] == [("on purpose",)]


def test_a_client_that_left_before_a_thread_was_free(serve, caplog, monkeypatch) -> None:
    made = Made(monkeypatch)
    caplog.set_level(logging.INFO, logger=AccessLogConfig().logger)
    entered, go, calls = threading.Event(), threading.Event(), []
    app = Application()

    @app.get("/{name}")
    def handler(request: SyncRequest) -> Response:
        calls.append(request.match_info["name"])
        entered.set()
        assert go.wait(8)
        return Response()

    lines: list[str] = []
    gone = threading.Event()

    def line(request: Request, response: Any, duration: float) -> str:
        lines.append(f"{request.path} {None if response is None else response.status}")
        if request.path == "/late":
            gone.set()
        return lines[-1]

    log = AccessLogConfig(enabled=True, formatter=line)
    with serve(app, handler_threads=1, client_disconnect=ClientDisconnect.CANCEL, access_log=log) as srv:
        address = ("127.0.0.1", srv.server.addresses[0].port)
        with socket.create_connection(address, 8) as first:
            first.sendall(b"GET /first HTTP/1.1\r\nHost: a\r\n\r\n")
            assert entered.wait(8)
            with socket.create_connection(address, 8) as late:
                late.sendall(b"GET /late HTTP/1.1\r\nHost: a\r\n\r\n")
                wait_for(lambda: srv.server.status().handler_threads.queued == 1)
            wait_for(lambda: made.last.disconnected)
            go.set()
            assert first.recv(65536).startswith(b"HTTP/1.1 200")
            assert gone.wait(8)
    assert calls == ["first"]
    assert sorted(lines) == ["/first 200", "/late None"]


def wait_for(check: Any) -> None:
    for _ in range(800):
        if check():
            return
        threading.Event().wait(0.01)
    raise AssertionError("timed out")
