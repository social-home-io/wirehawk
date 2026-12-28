"""``ServerLimits.max_requests_per_client``: how many requests of one client may run at a time."""

from __future__ import annotations

import asyncio
import socket
import tempfile
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.exceptions import WebSocketHandshakeError, WirehawkError
from wirehawk.testing import make_mocked_sync_request
from wirehawk.web import (
    Application,
    AsyncRequest,
    BanList,
    BodyDelivery,
    ClientDisconnect,
    CORSConfig,
    ExecutionMode,
    HardenedServerConfig,
    LoginProtection,
    RateLimiter,
    Response,
    SecurityEvent,
    SecurityEventKind,
    SecurityEventOutcome,
    SecurityEventReason,
    ServerConfig,
    ServerLimits,
    SyncRequest,
    UnixListenConfig,
)
from wirehawk.web._dispatch import _abort

AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
FORMS = ["async", "sync", "behind", "threaded"]
ANN, BOB = "198.51.100.7", "198.51.100.8"


class Gate:
    """Handlers that run until the test lets them go."""

    def __init__(self) -> None:
        self.entered = threading.Semaphore(0)
        self.open = threading.Event()

    def wait(self) -> None:
        self.entered.release()
        assert self.open.wait(20)

    def running(self, count: int) -> None:
        for _ in range(count):
            assert self.entered.acquire(timeout=20)


async def passing(request: AsyncRequest, handler: Any) -> Any:
    return await handler(request)


def make_app(form: str, gate: Gate, limit: int = 2, **limits: Any) -> Application:
    """``form``: an async handler, a def one, a def one behind an async middleware, or threaded mode."""
    config = ServerConfig(
        limits=ServerLimits(max_requests_per_client=limit, **limits), trusted_proxies=["127.0.0.1", "::/128"]
    )
    app = Application(config=config, middlewares=[passing] if form == "behind" else [])

    async def slow_async(request: AsyncRequest) -> Response:
        await asyncio.get_running_loop().run_in_executor(None, gate.wait)
        return Response(text="slow")

    def slow(request: SyncRequest) -> Response:
        gate.wait()
        return Response(text="slow")

    async def fast_async(request: AsyncRequest) -> Response:
        return Response(text="fast")

    def fast(request: SyncRequest) -> Response:
        return Response(text="fast")

    def fail(request: SyncRequest) -> Response:
        raise RuntimeError("a bug")

    async def fail_async(request: AsyncRequest) -> Response:
        raise RuntimeError("a bug")

    is_async = form == "async"
    app.get("/slow")(slow_async if is_async else slow)
    app.get("/fast")(fast_async if is_async else fast)
    app.get("/fail")(fail_async if is_async else fail)

    if is_async:

        @app.post("/body", body=BodyDelivery.COMPLETE)
        async def body_async(request: AsyncRequest) -> Response:
            return Response(body=await request.read())
    else:

        @app.post("/body", body=BodyDelivery.COMPLETE)
        def body(request: SyncRequest) -> Response:
            return Response(body=request.read())

    return app


def mode_of(form: str) -> ExecutionMode:
    return THREADED if form == "threaded" else AUTO


def counts(srv: Any) -> dict[bytes, int]:
    return srv.server._dispatcher.running.counts  # type: ignore[no-any-return]


def all_done(srv: Any) -> bool:
    """Whether every place is free again: a thread may still be on its way out after its response."""
    deadline = time.monotonic() + 10
    while counts(srv) and time.monotonic() < deadline:
        time.sleep(0.005)
    return not counts(srv)


def by(address: str) -> dict[str, str]:
    return {"X-Forwarded-For": address}


@contextmanager
def busy(client: SyncClient, url: str, gate: Gate, addresses: list[str]) -> Iterator[None]:
    """One slow request of each of ``addresses`` runs."""
    with ThreadPoolExecutor(len(addresses)) as pool:
        try:
            running = [pool.submit(client.get, url + "/slow", headers=by(address)) for address in addresses]
            gate.running(len(addresses))
            yield
        finally:
            gate.open.set()
        assert [r.result().status_code for r in running] == [200] * len(addresses)


@pytest.fixture
def gate() -> Gate:
    return Gate()


@pytest.fixture
def client() -> Iterator[SyncClient]:
    with SyncClient(trust_env=False) as c:
        yield c


@pytest.mark.parametrize("form", FORMS)
def test_one_client_gets_no_more_than_its_share(serve, client, gate, form) -> None:
    with serve(make_app(form, gate), mode=mode_of(form), handler_threads=8) as srv:
        with busy(client, srv.url(), gate, [ANN, ANN]):
            r = client.get(srv.url() + "/fast", headers=by(ANN))
            assert (r.status_code, r.headers["retry-after"]) == (429, "1")
            assert client.get(srv.url() + "/none", headers=by(ANN)).status_code == 429
            assert client.get(srv.url() + "/fast", headers=by(BOB)).text == "fast"
        assert all_done(srv)
        assert client.get(srv.url() + "/fast", headers=by(ANN)).text == "fast"


@pytest.mark.parametrize("version", [HTTPVersion.HTTP_2, HTTPVersion.HTTP_3])
@pytest.mark.parametrize("form", ["async", "sync", "threaded"])
def test_the_streams_of_one_connection_count_alone(serve, pki, gate, form, version) -> None:
    h3 = version is HTTPVersion.HTTP_3
    config = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=h3, http_version=version)
    app = make_app(form, gate)
    app.config = ServerConfig(limits=app.config.limits)  # the client itself, no proxy
    with (
        serve(app, tls=pki.server_tls(), http3=h3, mode=mode_of(form), handler_threads=8) as srv,
        SyncClient(config=config) as c,
    ):
        url = srv.url(host="localhost")
        assert c.get(url + "/fast").status_code == 200  # one connection for all below
        with busy(c, url, gate, [ANN, ANN]):
            assert c.get(url + "/fast").status_code == 429
        assert all_done(srv)
        assert c.get(url + "/fast").status_code == 200


@pytest.mark.parametrize("form", FORMS)
def test_every_end_of_a_request_frees_its_place(serve, client, gate, form) -> None:
    with serve(make_app(form, gate, limit=1), mode=mode_of(form)) as srv:
        for path, status in [("/fast", 200), ("/fail", 500), ("/none", 404), ("/slow", 200)]:
            gate.open.set()
            assert client.get(srv.url() + path, headers=by(ANN)).status_code == status
            assert all_done(srv)
        assert client.post(srv.url() + "/fast", headers=by(ANN)).status_code == 405
        assert all_done(srv)
        assert client.post(srv.url() + "/body", content=iter([b"ab", b"c"]), headers=by(ANN)).text == "abc"
        assert all_done(srv)


@pytest.mark.parametrize("form", FORMS)
def test_a_client_that_leaves_keeps_its_place_until_the_handler_ends(serve, client, gate, form) -> None:
    """Otherwise it could start any number of handlers by leaving at once."""
    with serve(make_app(form, gate, limit=1), mode=mode_of(form), handler_threads=4) as srv:
        port = srv.server.addresses[0].port
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(f"GET /slow HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: {ANN}\r\n\r\n".encode())
            gate.running(1)
        assert client.get(srv.url() + "/fast", headers=by(ANN)).status_code == 429
        gate.open.set()
        assert all_done(srv)


@pytest.mark.parametrize("form", FORMS)
def test_an_upload_that_never_completes_frees_its_place(serve, client, gate, form) -> None:
    with serve(make_app(form, gate, limit=1), mode=mode_of(form)) as srv:
        port = srv.server.addresses[0].port
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            head = f"POST /body HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: {ANN}\r\nContent-Length: 1000000\r\n\r\n"
            s.sendall(head.encode() + b"x")
            deadline = time.monotonic() + 10
            while not counts(srv) and time.monotonic() < deadline:
                time.sleep(0.005)
            assert client.get(srv.url() + "/fast", headers=by(ANN)).status_code == 429
        assert all_done(srv)


@pytest.mark.parametrize("form", ["async", "sync", "threaded"])
def test_a_websocket_counts_while_it_is_open(serve, client, gate, form) -> None:
    app = make_app(form, gate, limit=1)
    if form == "async":

        @app.websocket("/ws")
        async def ws_async(request: AsyncRequest) -> None:
            ws = await request.websocket()
            async for message in ws:
                await ws.send_text(message.data)
    else:

        @app.websocket("/ws")
        def ws_sync(request: SyncRequest) -> None:
            ws = request.websocket()
            for message in ws:
                ws.send_text(message.data)

    with serve(app, mode=mode_of(form), handler_threads=4) as srv:
        with client.websocket(srv.url() + "/ws", headers=by(ANN)) as ws:
            ws.send_text("a")
            assert ws.receive().data == "a"
            assert client.get(srv.url() + "/fast", headers=by(ANN)).status_code == 429
            with (
                pytest.raises(WebSocketHandshakeError, match="429"),
                client.websocket(srv.url() + "/ws", headers=by(ANN)),
            ):
                pass
        assert all_done(srv)
        assert client.get(srv.url() + "/fast", headers=by(ANN)).status_code == 200


def test_an_ipv6_client_is_its_network(serve, client, gate) -> None:
    app = make_app("sync", gate, client_ipv6_prefix=61)
    with (
        serve(app, handler_threads=8) as srv,
        busy(client, srv.url(), gate, ["2001:db8:0:8::1", "2001:db8:0:f::2"]),
    ):
        for address, status in [("2001:db8:0:a::3", 429), ("2001:db8:0:10::1", 200), ("2001:db8::1", 200)]:
            assert client.get(srv.url() + "/fast", headers=by(address)).status_code == status
        assert all(len(key) == 16 for key in counts(srv))


def test_an_ipv4_mapped_address_is_the_ipv4_client(serve, client, gate) -> None:
    with (
        serve(make_app("sync", gate), handler_threads=8) as srv,
        busy(client, srv.url(), gate, [ANN, f"::ffff:{ANN}"]),
    ):
        assert client.get(srv.url() + "/fast", headers=by(ANN)).status_code == 429


@pytest.mark.parametrize("form", ["async", "threaded"])
def test_exempt_clients_and_the_proxy_itself_have_no_limit(serve, client, gate, form) -> None:
    app = make_app(form, gate, limit=1, exempt_clients=["198.51.100.0/29"])
    with serve(app, mode=mode_of(form), handler_threads=8) as srv:
        with busy(client, srv.url(), gate, [ANN] * 2 + [BOB] + ["127.0.0.1"] * 2):
            assert client.get(srv.url() + "/fast", headers=by(ANN)).status_code == 200
            assert client.get(srv.url() + "/fast", headers=by(BOB)).status_code == 429
            assert client.get(srv.url() + "/fast").status_code == 200  # a health check of the proxy
        assert all_done(srv)


@pytest.mark.parametrize("form", ["async", "threaded"])
def test_the_clients_of_a_unix_socket(serve, gate, form) -> None:
    """They share one address, so they have no limit, but those that a proxy names there have."""
    app = make_app(form, gate, limit=1)
    app.config = ServerConfig(limits=app.config.limits)
    with (
        tempfile.TemporaryDirectory(prefix="wh-") as directory,
        serve(app, mode=mode_of(form), handler_threads=8) as srv,
    ):
        path = Path(directory) / "s"
        srv.server.start_unix_listener(UnixListenConfig(path=path))
        with SyncClient(trust_env=False, unix_path=path) as c, busy(c, "http://x", gate, [ANN, ANN]):
            assert c.get("http://x/fast").status_code == 200

    gate = Gate()
    app = make_app(form, gate, limit=1)
    with (
        tempfile.TemporaryDirectory(prefix="wh-") as directory,
        serve(app, mode=mode_of(form), handler_threads=8) as srv,
    ):
        path = Path(directory) / "s"
        srv.server.start_unix_listener(UnixListenConfig(path=path))
        with SyncClient(trust_env=False, unix_path=path) as c, busy(c, "http://x", gate, [ANN]):
            assert c.get("http://x/fast", headers=by(ANN)).status_code == 429
            assert c.get("http://x/fast", headers=by(BOB)).status_code == 200
            assert c.get("http://x/fast").status_code == 200


@pytest.mark.parametrize("form", FORMS)
def test_a_refusal_is_a_security_event_and_a_response_like_others(serve, client, gate, form) -> None:
    events: list[SecurityEvent] = []
    seen: list[str] = []
    made = make_app(form, gate, limit=1)

    async def note(request: AsyncRequest, handler: Any) -> Any:
        seen.append(request.path)
        return await handler(request)

    app = Application(
        config=made.config,
        middlewares=[note] if form == "behind" else [],
        on_security_event=events.append,
        cors=CORSConfig(allowed_origins=["https://app.example"]),
    )
    app.router = made.router
    with serve(app, mode=mode_of(form), handler_threads=4) as srv:
        with busy(client, srv.url(), gate, [ANN]):
            headers = {**by(ANN), "Origin": "https://app.example"}
            r = client.get(srv.url() + "/fast", headers=headers)
            assert (r.status_code, r.headers["access-control-allow-origin"]) == (429, "https://app.example")
            # The browser asks before the request: an answer costs next to nothing.
            preflight = {**headers, "Access-Control-Request-Method": "GET"}
            assert client.request("OPTIONS", srv.url() + "/fast", headers=preflight).status_code == 204
        assert all_done(srv)
    (event,) = events
    assert event.kind is SecurityEventKind.THROTTLING and event.outcome is SecurityEventOutcome.DENIED
    assert event.reason is SecurityEventReason.REQUEST_LIMIT
    assert (event.route, str(event.client)) == ("/fast", f"{ANN}/32")
    assert "/fast" not in seen


@pytest.mark.parametrize("form", ["async", "threaded"])
def test_those_without_a_limit_take_no_place_of_their_neighbours(serve, client, gate, form) -> None:
    app = make_app(form, gate, limit=1, exempt_clients=["2001:db8::5"])
    with serve(app, mode=mode_of(form), handler_threads=8) as srv:
        with busy(client, srv.url(), gate, ["2001:db8::5"] * 2):
            assert client.get(srv.url() + "/fast", headers=by("2001:db8::6")).status_code == 200
        assert all_done(srv)


@pytest.mark.parametrize("form", ["async", "threaded"])
def test_a_unix_socket_takes_no_place_of_the_ipv6_loopback(serve, client, gate, form) -> None:
    """Its clients have the address ``::``, in the network of ``::1``."""
    app = make_app(form, gate, limit=1)
    app.config = ServerConfig(limits=app.config.limits, trusted_proxies=["127.0.0.1"])
    with (
        tempfile.TemporaryDirectory(prefix="wh-") as directory,
        serve(app, mode=mode_of(form), handler_threads=8) as srv,
    ):
        path = Path(directory) / "s"
        srv.server.start_unix_listener(UnixListenConfig(path=path))
        with SyncClient(trust_env=False, unix_path=path) as c, busy(c, "http://x", gate, [ANN]):
            assert client.get(srv.url() + "/fast", headers=by("::1")).status_code == 200


@pytest.mark.parametrize("form", FORMS)
def test_a_ban_is_checked_first(serve, client, gate, form) -> None:
    made = make_app(form, gate, limit=1)
    protection = LoginProtection(networks=RateLimiter(100, 60), accounts=RateLimiter(100, 60), bans=BanList())
    app = Application(config=made.config, middlewares=made.middlewares, login_protection=protection)
    app.router = made.router
    with (
        serve(app, mode=mode_of(form), handler_threads=4) as srv,
        busy(client, srv.url(), gate, [ANN]),
    ):
        assert client.get(srv.url() + "/fast", headers=by(ANN)).status_code == 429
        protection.bans.ban(ANN)
        assert client.get(srv.url() + "/fast", headers=by(ANN)).status_code == 403


@pytest.mark.parametrize("form", FORMS)
def test_a_failing_hook_frees_the_place(serve, client, gate, form) -> None:
    app = make_app(form, gate, limit=1)

    def hook(request: Any, response: Any) -> None:
        raise RuntimeError("a bug")

    app.on_response_prepare.append(hook)
    with serve(app, mode=mode_of(form)) as srv:
        for path in ("/fast", "/fail", "/none"):
            with pytest.raises(WirehawkError):
                client.get(srv.url() + path, headers=by(ANN))
            assert all_done(srv)


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")
def test_an_exchange_dropped_without_an_answer_frees_the_place(serve, gate, form) -> None:
    """``SystemExit`` and the like end in ``_abort()``, not in the access log."""
    app = make_app(form, gate, limit=1)
    with serve(app, mode=mode_of(form)) as srv:
        d = srv.server._dispatcher
        for _ in range(2):
            request = make_mocked_sync_request("GET", "/fast", remote=ANN, app=app)
            assert d.running.enter(request)
            assert not d.running.enter(make_mocked_sync_request("GET", "/fast", remote=ANN, app=app))
            _abort(request)
            _abort(request)  # once is enough, and twice does no harm
            assert not counts(srv)


def test_a_cancelled_handler_frees_its_place(serve, client) -> None:
    app = Application(
        config=ServerConfig(limits=ServerLimits(max_requests_per_client=1), client_disconnect=ClientDisconnect.CANCEL)
    )
    entered = threading.Event()

    @app.get("/")
    async def forever(request: AsyncRequest) -> Response:
        entered.set()
        await asyncio.sleep(3600)
        return Response()

    with serve(app) as srv:
        with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5) as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            assert entered.wait(10)
            assert client.get(srv.url()).status_code == 429
        assert all_done(srv)


@pytest.mark.parametrize("mode", [AUTO, THREADED])
@pytest.mark.parametrize("config", [ServerConfig(), HardenedServerConfig()])
def test_it_is_off_by_default(serve, client, config, mode) -> None:
    app = Application(config=config)
    app.get("/")(lambda request: Response(text="ok"))
    assert config.limits.max_requests_per_client == 0
    with serve(app, mode=mode) as srv:
        assert srv.server._dispatcher.running is None
        assert client.get(srv.url()).status_code == 200


def test_many_at_once_never_exceed_the_limit(serve, client) -> None:
    lock, now, most = threading.Lock(), 0, 0

    def handler(request: SyncRequest) -> Response:
        nonlocal now, most
        with lock:
            now += 1
            most = max(most, now)
        time.sleep(0.001)
        with lock:
            now -= 1
        return Response(text="ok")

    for mode in (AUTO, THREADED):
        app = Application(config=ServerConfig(limits=ServerLimits(max_requests_per_client=3)))
        app.get("/")(handler)
        with serve(app, mode=mode, handler_threads=16) as srv, ThreadPoolExecutor(16) as pool:
            got = [r.status_code for r in pool.map(client.get, [srv.url()] * 600)]
            assert set(got) == {200, 429}
            assert all_done(srv)
    assert most <= 3


def test_a_negative_limit_is_refused() -> None:
    with pytest.raises(ValueError, match="max_requests_per_client must be >= 0"):
        ServerLimits(max_requests_per_client=-1)
