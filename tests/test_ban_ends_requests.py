"""``BanList(end_requests=True)``: a ban ends what its client has running."""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from collections.abc import Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any

import pytest
from test_proxy_response import FORMS
from wirehawk import WirehawkError
from wirehawk.client import SyncClient
from wirehawk.testing import make_mocked_sync_request
from wirehawk.web import (
    Application,
    AsyncBanMiddleware,
    AsyncRequest,
    AuthConfig,
    BanList,
    BanScope,
    ExecutionMode,
    HardenedServerConfig,
    LoginCredentials,
    LoginProtection,
    RateLimiter,
    RequestKey,
    Response,
    ServerConfig,
    SyncBanMiddleware,
    SyncRequest,
    WiderBan,
)
from wirehawk.websocket import WSMsgType

HOLD = 5.0
A, B = "203.0.113.7", "203.0.113.8"
CONFIG = ServerConfig(trusted_proxies=["127.0.0.1"])  # the tests name their client in X-Forwarded-For


class Probe:
    def __init__(self) -> None:
        self.entered = threading.Semaphore(0)
        self.left: list[str] = []


@pytest.fixture
def probe() -> Probe:
    return Probe()


@pytest.fixture(params=FORMS)
def form(request: pytest.FixtureRequest) -> str:
    return str(request.param)


@pytest.fixture
def pool() -> Iterator[ThreadPoolExecutor]:
    with ThreadPoolExecutor(8) as pool:
        yield pool


def mode_of(form: str) -> ExecutionMode:
    return ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO


def make_app(probe: Probe, form: str, bans: BanList, scope: str = "middleware") -> Application:
    options: dict[str, Any] = {}
    if scope == "middleware":
        options["middlewares"] = [(SyncBanMiddleware if form == "threaded" else AsyncBanMiddleware)(bans)]
    else:
        options["login_protection"] = LoginProtection(
            networks=RateLimiter(100, 60), accounts=RateLimiter(100, 60), bans=bans, ban_scope=BanScope(scope)
        )
    app = Application(config=CONFIG, **options)
    if form == "async":

        @app.get("/poll")
        async def poll(request: AsyncRequest) -> Response:
            assert not request.disconnected
            probe.entered.release()
            deadline = time.monotonic() + HOLD
            while not request.disconnected and time.monotonic() < deadline:
                await asyncio.sleep(0.01)
            probe.left.append(str(request.client_ip))
            return Response()

        @app.websocket("/ws")
        async def ws(request: AsyncRequest) -> None:
            ws = await request.websocket()
            await ws.send_text("hi")
            await ws.receive()

        @app.post("/fail")
        async def fail(request: AsyncRequest) -> Response:
            keep = request if request.query.get("keep") else None
            return Response(text=str(bans.strike(request.client_network, keep=keep)))

    else:

        @app.get("/poll")
        def poll_sync(request: SyncRequest) -> Response:
            assert not request.disconnected
            probe.entered.release()
            deadline = time.monotonic() + HOLD
            while not request.disconnected and time.monotonic() < deadline:
                time.sleep(0.01)
            probe.left.append(str(request.client_ip))
            return Response()

        @app.websocket("/ws")
        def ws_sync(request: SyncRequest) -> None:
            ws = request.websocket()
            ws.send_text("hi")
            ws.receive()

        @app.post("/fail")
        def fail_sync(request: SyncRequest) -> Response:
            keep = request if request.query.get("keep") else None
            return Response(text=str(bans.strike(request.client_network, keep=keep)))

    return app


def by(client: str) -> dict[str, str]:
    return {"X-Forwarded-For": client}


def poll(pool: ThreadPoolExecutor, c: SyncClient, probe: Probe, client: str | None) -> Future[int | None]:
    """A request that runs until it is ended: its status, or None if it got no answer."""

    def fetch() -> int | None:
        try:
            return c.get("/poll", headers=by(client) if client else None).status_code
        except WirehawkError:
            return None

    future = pool.submit(fetch)
    assert probe.entered.acquire(timeout=5)
    return future


def forgotten(bans: BanList) -> bool:
    assert bans._running is not None
    deadline = time.monotonic() + 3
    while bans._running._requests and time.monotonic() < deadline:
        time.sleep(0.01)
    return not bans._running._requests


@pytest.mark.parametrize("scope", ["middleware", "application"])
def test_a_ban_ends_what_its_client_has_running(serve, probe, form, pool, scope):
    bans = BanList(end_requests=True)
    with (
        serve(make_app(probe, form, bans, scope), mode=mode_of(form), handler_threads=8) as srv,
        SyncClient(base_url=srv.url()) as c,
        c.websocket("/ws", headers=by(A)) as ws,
        c.websocket("/ws", headers=by(B)) as other_ws,
    ):
        assert ws.receive_text() == other_ws.receive_text() == "hi"
        mine, other = poll(pool, c, probe, A), poll(pool, c, probe, B)
        bans.ban(A)
        assert mine.result(3) is None
        closed = ws.receive()
        assert (closed.type, closed.close_code) == (WSMsgType.CLOSE, 1008)
        assert c.get("/poll", headers=by(A)).status_code == 403
        assert not other.done()
        with pytest.raises(TimeoutError):
            other_ws.receive(timeout=0.05)
        deadline = time.monotonic() + 3  # the handler notices later than the client
        while not probe.left and time.monotonic() < deadline:
            time.sleep(0.01)
        assert probe.left == [A]
        bans.ban("203.0.113.0/24")
        assert other.result(3) is None
        assert other_ws.receive().close_code == 1008
        assert forgotten(bans)
    assert probe.left == [A, B]


def test_the_strike_that_bans(serve, probe, form, pool):
    """Its own request gets an answer if it is kept. The client's others end."""
    for keep in ("1", ""):
        bans = BanList(strikes=2, end_requests=True)
        with (
            serve(make_app(probe, form, bans), mode=mode_of(form), handler_threads=8) as srv,
            SyncClient(base_url=srv.url()) as c,
        ):
            running = poll(pool, c, probe, A)
            assert c.post(f"/fail?keep={keep}", headers=by(A)).text == "False"
            assert not running.done()
            if keep:
                assert c.post("/fail?keep=1", headers=by(A)).text == "True"
            else:
                with pytest.raises(WirehawkError):
                    c.post("/fail", headers=by(A))
            assert running.result(3) is None
            assert forgotten(bans)


def test_off_by_default(serve, probe, pool):
    bans = BanList()
    assert not bans.end_requests
    with serve(make_app(probe, "async", bans)) as srv, SyncClient(base_url=srv.url()) as c:
        running = poll(pool, c, probe, A)
        bans.ban(A)
        time.sleep(0.2)
        assert not running.done()
        assert c.post("/fail", headers=by(A)).status_code == 403


def test_a_login_that_fails_too_often_gets_its_answer(serve, probe, pool):
    """Login protection keeps the request that it answers."""
    user = RequestKey("user", str)
    bans = BanList(strikes=1, end_requests=True)

    async def verify(request: AsyncRequest) -> str | None:
        return request.headers.get("x-user")

    app = Application(
        config=CONFIG,
        auth=AuthConfig(principal=user, verify=verify, challenges=["Basic"], identify=lambda r: LoginCredentials()),
        login_protection=LoginProtection(networks=RateLimiter(100, 60), accounts=RateLimiter(100, 60), bans=bans),
    )

    @app.get("/poll")
    async def handler(request: AsyncRequest) -> Response:
        assert not request.disconnected
        probe.entered.release()
        while not request.disconnected:
            await asyncio.sleep(0.01)
        return Response()

    with serve(app) as srv, SyncClient(base_url=srv.url(), headers={"x-user": "ann"}) as c, SyncClient() as guess:
        running = poll(pool, c, probe, A)
        assert guess.get(srv.url() + "/poll", headers=by(A)).status_code == 401
        assert running.result(3) is None
        assert guess.get(srv.url() + "/poll", headers=by(A)).status_code == 403


def test_a_proxy_and_exempt_clients_stay(serve, probe, pool):
    """A request that names no client is the proxy's, which stands for everybody."""
    bans = BanList(end_requests=True, exempt=[B])
    with serve(make_app(probe, "async", bans)) as srv, SyncClient(base_url=srv.url()) as c:
        proxy, exempt = poll(pool, c, probe, None), poll(pool, c, probe, B)
        bans.ban("0.0.0.0/0")
        bans.ban("::/0")
        time.sleep(0.2)
        assert not proxy.done()
        assert not exempt.done()
        assert c.post("/fail", headers=by(B)).status_code == 200


@pytest.mark.parametrize(
    ("client", "banned", "ends"),
    [
        ("2001:db8::1", "2001:db8::/64", True),
        ("2001:db8::1", "2001:db8:0:1::/64", False),
        ("2001:db8::1", "2001:db8::1", True),
        ("2001:db8::1", "::/0", True),
        ("2001:db8::1", "0.0.0.0/0", False),
        ("::ffff:203.0.113.7", "203.0.113.0/24", True),
        ("203.0.113.7", "203.0.113.7", True),
        ("203.0.113.7", "203.0.113.6", False),
        ("0.0.0.5", "::5", False),
        ("fe80::1%eth0", "fe80::1", True),
        ("::", "::", True),  # what every client of a Unix domain socket has
    ],
)
def test_which_clients_are_in_the_network(client, banned, ends):
    bans = BanList(end_requests=True)
    request = make_mocked_sync_request("GET", "/", remote=client)
    SyncBanMiddleware(bans)(request, lambda r: Response())
    bans.ban(banned)
    assert request.disconnected is ends


def test_a_wider_ban_ends_the_requests_in_all_of_it():
    bans = BanList(strikes=1, end_requests=True, widen=[WiderBan(version=4, prefix=24, bans=2)])
    requests = [make_mocked_sync_request("GET", "/", remote=f"203.0.113.{n}") for n in range(1, 5)]
    away = make_mocked_sync_request("GET", "/", remote="203.0.114.1")
    for request in (*requests, away):
        SyncBanMiddleware(bans)(request, lambda r: Response())
    bans.strike("203.0.113.1")
    assert [r.disconnected for r in requests] == [True, False, False, False]
    bans.strike("203.0.113.2", keep=requests[1])
    assert [r.disconnected for r in requests] == [True, False, True, True]
    assert not away.disconnected


def test_a_ban_just_after_the_check_finds_the_request(monkeypatch):
    """A request is noted before the bans are looked at: there is no moment in which a ban misses it."""
    bans = BanList(end_requests=True)
    request = make_mocked_sync_request("GET", "/", remote=A)
    note = BanList._note

    def ban_first(self: BanList, noted: Any) -> None:
        note(self, noted)
        self.ban(A)

    monkeypatch.setattr(BanList, "_note", ban_first)
    with pytest.raises(Exception, match="Forbidden"):
        SyncBanMiddleware(bans)(request, lambda r: Response())
    assert request.disconnected


def test_the_change_is_told_all_the_same(monkeypatch, caplog):
    caplog.set_level(logging.ERROR)
    told: list[bool] = []
    bans = BanList(end_requests=True, on_change=lambda: told.append(True))
    request = make_mocked_sync_request("GET", "/", remote=A)
    SyncBanMiddleware(bans)(request, lambda r: Response())

    def no_memory(self: Any) -> None:
        raise MemoryError

    monkeypatch.setattr(type(request._channel.exchange), "end", no_memory)
    with pytest.raises(MemoryError):
        bans.ban(A)
    assert told == [True]
    assert bans.is_banned(A)


def test_a_websocket_that_fails_a_login_is_kept(serve):
    """Its handler answers the client that got banned, and then closes it: the ban doesn't."""
    bans = BanList(strikes=1, end_requests=True)
    protection = LoginProtection(networks=RateLimiter(100, 60), accounts=RateLimiter(100, 60), bans=bans)
    app = Application(config=CONFIG, login_protection=protection)

    @app.websocket("/ws")
    async def ws(request: AsyncRequest) -> None:
        ws = await request.websocket()
        if await ws.receive_text() == "wrong":
            with request.login_attempt("ann") as attempt:
                await ws.send_text(f"banned: {attempt.failed()}")
        await ws.receive()

    with (
        serve(app) as srv,
        SyncClient(base_url=srv.url(), headers=by(A)) as c,
        c.websocket("/ws") as guess,
        c.websocket("/ws") as other,
    ):
        guess.send_text("wrong")
        assert guess.receive_text() == "banned: True"
        assert other.receive().close_code == 1008
        with pytest.raises(TimeoutError):
            guess.receive(timeout=0.2)


def test_bans_of_logins_only_end_nothing(serve, probe, pool):
    """Without a middleware, the list isn't asked about other requests, and so doesn't know them."""
    bans = BanList(end_requests=True)
    with serve(make_app(probe, "async", bans, "login")) as srv, SyncClient(base_url=srv.url()) as c:
        running = poll(pool, c, probe, A)
        bans.ban(A)
        time.sleep(0.2)
        assert not running.done()


def test_the_hook_may_ban_too():
    """``on_change`` is called without a lock, after the requests ended."""
    ended: list[bool] = []

    def hook() -> None:
        ended.append(first.disconnected)
        if not bans.is_banned(B):
            bans.ban(B)

    bans = BanList(end_requests=True, on_change=hook)
    first, second = (make_mocked_sync_request("GET", "/", remote=client) for client in (A, B))
    for request in (first, second):
        SyncBanMiddleware(bans)(request, lambda r: Response())
    bans.ban(A)
    assert ended == [True, True]
    assert second.disconnected


@pytest.mark.parametrize("end_requests", [False, True])
def test_keep_is_a_request(end_requests):
    """Checked before anything is counted or banned, and also while the option is off."""
    bans = BanList(strikes=1, end_requests=end_requests)
    for wrong in (A, True, object()):
        with pytest.raises(TypeError, match="keep must be a Request or None"):
            bans.strike(A, keep=wrong)  # type: ignore[arg-type]
        with pytest.raises(TypeError, match="keep must be a Request or None"):
            bans.ban(A, keep=wrong)  # type: ignore[arg-type]
    assert not bans.active()
    request = make_mocked_sync_request("GET", "/", remote=A)
    assert bans.strike(A, keep=request)
    assert not request.disconnected


def test_the_option_is_checked():
    with pytest.raises(TypeError, match="end_requests must be a bool"):
        BanList(end_requests=1)  # type: ignore[arg-type]
    assert BanList(end_requests=True).end_requests
    # The profile brings no bans, so there is nothing that it could turn on.
    assert HardenedServerConfig()
