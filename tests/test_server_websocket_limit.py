"""``ServerLimits.max_websockets`` and ``Server.websocket_count``: how many WebSockets a server has open."""

from __future__ import annotations

import asyncio
import contextlib
import socket
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from wirehawk import WebSocketConfig, _core
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient
from wirehawk.exceptions import WebSocketHandshakeError, WirehawkError
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncServer,
    AuthConfig,
    CORSConfig,
    ExecutionMode,
    HardenedServerConfig,
    HTTPForbidden,
    ListenConfig,
    ProxyResponse,
    RefusalConfig,
    RefusalReason,
    Refusals,
    Request,
    RequestKey,
    Response,
    SecurityHeadersConfig,
    ServerConfig,
    ServerLimits,
    StreamResponse,
    SyncRequest,
    SyncServer,
)

AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
FORMS = ["async", "sync", "behind", "threaded"]
NEVER = 3600.0
PRINCIPAL: RequestKey[str] = RequestKey("principal", str)
UPGRADE = (
    b"%s /%s HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
    b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
)


def mode_of(form: str) -> ExecutionMode:
    return THREADED if form == "threaded" else AUTO


def eventually(check: Callable[[], bool]) -> None:
    end = time.monotonic() + 10
    while not check():
        assert time.monotonic() < end, "timed out"
        time.sleep(0.005)


def opened(srv: Any, count: int) -> None:
    """The client may have the 101 a moment before the server counts the session."""
    eventually(lambda: places(srv) == (count, count))


def places(srv: Any) -> tuple[int, int]:
    """Taken places (with handshakes), open WebSockets."""
    return srv.server._native.websockets.open, srv.server.websocket_count


async def passing(request: AsyncRequest, handler: Any) -> Any:
    return await handler(request)


class Handlers:
    """What ran, and a gate that handlers of ``/slow`` wait at before they accept."""

    def __init__(self) -> None:
        self.ran: Counter[str] = Counter()
        self.entered = threading.Semaphore(0)
        self.gate = threading.Event()

    def wait(self) -> None:
        self.entered.release()
        assert self.gate.wait(20)


def make_app(form: str, seen: Handlers, limit: int = 1, **options: Any) -> Application:
    config = ServerConfig(limits=ServerLimits(max_websockets=limit), websocket=WebSocketConfig(close_timeout=1))
    app = Application(config=config, middlewares=[passing] if form == "behind" else [], **options)

    async def echo_async(request: AsyncRequest) -> None:
        seen.ran["ws"] += 1
        async for message in await request.websocket():
            assert request._websocket is not None
            await request._websocket.send_text(message.data)

    def echo(request: SyncRequest) -> None:
        seen.ran["ws"] += 1
        ws = request.websocket()
        for message in ws:
            ws.send_text(message.data)

    async def slow_async(request: AsyncRequest) -> None:
        await asyncio.get_running_loop().run_in_executor(None, seen.wait)
        async for _ in await request.websocket():
            pass

    def slow(request: SyncRequest) -> None:
        seen.wait()
        for _ in request.websocket():
            pass

    async def page_async(request: AsyncRequest) -> Response:
        seen.ran["page"] += 1
        return Response(text="page")

    def page(request: SyncRequest) -> Response:
        seen.ran["page"] += 1
        return Response(text="page")

    async def denied_async(request: AsyncRequest) -> None:
        raise HTTPForbidden()

    def denied(request: SyncRequest) -> None:
        raise HTTPForbidden()

    async def bug_async(request: AsyncRequest) -> None:
        raise RuntimeError("a bug")

    def bug(request: SyncRequest) -> None:
        raise RuntimeError("a bug")

    async def origin_async(request: AsyncRequest) -> None:
        await request.websocket(config=WebSocketConfig(allowed_origins={"https://a.example"}, require_origin=True))

    def origin(request: SyncRequest) -> None:
        request.websocket(config=WebSocketConfig(allowed_origins={"https://a.example"}, require_origin=True))

    async def header_async(request: AsyncRequest) -> None:
        await request.websocket(headers={"X-Bad": "a\r\nb"})

    def header(request: SyncRequest) -> None:
        request.websocket(headers={"X-Bad": "a\r\nb"})

    async def dropped_async(request: AsyncRequest) -> Response:
        request.abort()
        return Response()

    def dropped(request: SyncRequest) -> Response:
        request.abort()
        return Response()

    is_async = form == "async"
    app.websocket("/ws")(echo_async if is_async else echo)
    app.websocket("/slow")(slow_async if is_async else slow)
    app.get("/page")(page_async if is_async else page)
    app.websocket("/denied")(denied_async if is_async else denied)
    app.websocket("/bug")(bug_async if is_async else bug)
    app.websocket("/origin")(origin_async if is_async else origin)
    app.websocket("/header")(header_async if is_async else header)
    app.websocket("/dropped")(dropped_async if is_async else dropped)
    return app


@pytest.fixture
def seen() -> Iterator[Handlers]:
    handlers = Handlers()
    yield handlers
    handlers.gate.set()


@pytest.fixture
def client() -> Iterator[SyncClient]:
    with SyncClient(config=ClientConfig(trust_env=False)) as c:
        yield c


def refused(client: SyncClient, url: str, status: int = 503, **kw: Any) -> WebSocketHandshakeError:
    with pytest.raises(WebSocketHandshakeError) as info:
        client.websocket(url, **kw)
    assert info.value.status_code == status
    return info.value


# ---------------------------------------------------------------- the limit
@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("version", ["1.1", "2", "3"])
def test_the_limit_over_every_version(serve, pki, seen, form, version) -> None:
    """Also for the streams of one connection, on which ordinary requests go on."""
    http_version = {"1.1": HTTPVersion.HTTP_1_1, "2": HTTPVersion.HTTP_2, "3": HTTPVersion.HTTP_3}[version]
    config = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=version == "3", http_version=http_version)
    options: dict[str, Any] = {"tls": pki.server_tls(), "http3": version == "3", "handler_threads": 8}
    with serve(make_app(form, seen, limit=2), mode=mode_of(form), **options) as srv, SyncClient(config=config) as c:
        url = srv.url(host="localhost")
        first, second = c.websocket(url + "/ws"), c.websocket(url + "/ws")
        for ws in (first, second):
            ws.send_text("a")
            assert ws.receive().data == "a"
        opened(srv, 2)
        error = refused(c, url + "/ws")
        assert error.headers["retry-after"] == "1"
        assert seen.ran["ws"] == 2  # no handler for the third
        assert c.get(url + "/page").status_code == 200
        first.close()
        eventually(lambda: places(srv) == (1, 1))
        with c.websocket(url + "/ws") as third:
            third.send_text("b")
            assert third.receive().data == "b"
            refused(c, url + "/ws")
        second.close()
        eventually(lambda: places(srv) == (0, 0))


def test_one_limit_for_all_versions(serve, pki, seen) -> None:
    tls = pki.client_tls()
    h1, h2, h3 = (
        ClientConfig(trust_env=False, tls=tls, http3=v is HTTPVersion.HTTP_3, http_version=v)
        for v in (HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2, HTTPVersion.HTTP_3)
    )
    with (
        serve(make_app("async", seen, limit=2), tls=pki.server_tls(), http3=True, io_threads=2) as srv,
        SyncClient(config=h1) as a,
        SyncClient(config=h2) as b,
        SyncClient(config=h3) as c,
    ):
        url = srv.url(host="localhost") + "/ws"
        with a.websocket(url), b.websocket(url):
            refused(c, url)
        eventually(lambda: places(srv) == (0, 0))
        with c.websocket(url):
            opened(srv, 1)


@pytest.mark.parametrize("form", FORMS)
def test_without_a_limit_they_are_counted(serve, client, seen, form) -> None:
    with serve(make_app(form, seen, limit=0), mode=mode_of(form), handler_threads=8) as srv:
        assert srv.server._dispatcher.websockets is None and not srv.server._dispatcher.bars
        sockets = [client.websocket(srv.url() + "/ws") for _ in range(4)]
        opened(srv, 4)
        for ws in sockets:
            ws.close()
        eventually(lambda: places(srv) == (0, 0))
    assert srv.server.websocket_count == 0


# ---------------------------------------------------------------- the handshake
@pytest.mark.parametrize("form", FORMS)
def test_a_handshake_has_its_place_before_the_handler_accepts(serve, client, seen, form) -> None:
    with (
        serve(make_app(form, seen), mode=mode_of(form), handler_threads=8) as srv,
        ThreadPoolExecutor(1) as pool,
    ):
        waiting = pool.submit(client.websocket, srv.url() + "/slow")
        assert seen.entered.acquire(timeout=20)
        assert places(srv) == (1, 0)
        refused(client, srv.url() + "/ws")
        assert not seen.ran["ws"]
        seen.gate.set()
        with waiting.result(20):
            opened(srv, 1)
        eventually(lambda: places(srv) == (0, 0))


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("version", [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2])
def test_a_handshake_that_fails_gives_its_place_back(serve, seen, form, version) -> None:
    config = ClientConfig(trust_env=False, http_version=version)
    with serve(make_app(form, seen), mode=mode_of(form), handler_threads=4) as srv, SyncClient(config=config) as c:
        for path, status in (("/denied", 403), ("/bug", 500), ("/origin", 403), ("/missing", 404)):
            refused(c, srv.url() + path, status)
            assert places(srv) == (0, 0), path  # before the answer is there
        for path in ("/header", "/dropped"):
            with pytest.raises(WirehawkError):
                c.websocket(srv.url() + path)
            eventually(lambda: places(srv) == (0, 0))
        c.websocket(srv.url() + "/ws").close()


def exchange(srv: Any, data: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=10) as s:
        s.sendall(data)
        return s.recv(65536)


@pytest.mark.parametrize("form", FORMS)
def test_only_handshakes_need_a_place(serve, client, seen, form) -> None:
    with serve(make_app(form, seen), mode=mode_of(form), handler_threads=4) as srv:
        # A page that ignores the upgrade gives the place back.
        assert exchange(srv, UPGRADE % (b"GET", b"page")).startswith(b"HTTP/1.1 200 ")
        assert places(srv) == (0, 0)
        with client.websocket(srv.url() + "/ws"):
            assert client.get(srv.url() + "/page").status_code == 200
            assert client.get(srv.url() + "/ws").status_code == 400
            assert exchange(srv, UPGRADE % (b"POST", b"page")).startswith(b"HTTP/1.1 405 ")
            other = (UPGRADE % (b"GET", b"page")).replace(b"websocket", b"other")
            assert exchange(srv, other).startswith(b"HTTP/1.1 200 ")
            # It could be a middleware's or the handler's to accept: whether the path has one is not looked at.
            assert exchange(srv, UPGRADE % (b"GET", b"page")).startswith(b"HTTP/1.1 503 ")
            assert exchange(srv, UPGRADE % (b"GET", b"missing")).startswith(b"HTTP/1.1 503 ")


@pytest.mark.parametrize("mode", [AUTO, THREADED])
def test_a_long_response_to_a_handshake_holds_no_place(serve, client, seen, mode) -> None:
    app = make_app("sync", seen)

    def chunks() -> Iterator[bytes]:
        yield b"a"
        seen.wait()

    @app.get("/stream")
    def stream(request: SyncRequest) -> StreamResponse:
        return StreamResponse(content=chunks())

    with (
        serve(app, mode=mode, handler_threads=4) as srv,
        socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=10) as s,
    ):
        s.sendall(UPGRADE % (b"GET", b"stream"))
        assert s.recv(100).startswith(b"HTTP/1.1 200 ") and seen.entered.acquire(timeout=20)
        assert places(srv) == (0, 0)
        client.websocket(srv.url() + "/ws").close()
        seen.gate.set()


@pytest.mark.parametrize("form", FORMS)
def test_a_client_that_leaves_during_the_handshake(serve, client, seen, form) -> None:
    """Its handler goes on, and so does its place, until the handler is done."""
    with serve(make_app(form, seen), mode=mode_of(form), handler_threads=4) as srv:
        with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=10) as s:
            s.sendall(UPGRADE % (b"GET", b"slow"))
            assert seen.entered.acquire(timeout=20)
        assert places(srv) == (1, 0)
        seen.gate.set()
        eventually(lambda: places(srv) == (0, 0))
        client.websocket(srv.url() + "/ws").close()


def test_a_cancelled_handler_gives_its_place_back(serve, client) -> None:
    app = Application(config=ServerConfig(limits=ServerLimits(max_websockets=1)))
    tasks: list[asyncio.Task[Any]] = []

    @app.websocket("/ws")
    async def ws(request: AsyncRequest) -> None:
        task = asyncio.current_task()
        assert task is not None
        tasks.append(task)
        if request.query.get("at") == "accept":
            asyncio.get_running_loop().call_soon(task.cancel)
            await request.websocket()
        elif request.query.get("at") == "before":
            task.cancel()
            await asyncio.sleep(0)
        await (await request.websocket()).receive()

    with serve(app) as srv:
        for at in ("before", "accept"):
            for _ in range(20):
                with contextlib.suppress(WirehawkError):
                    client.websocket(srv.url() + f"/ws?at={at}").close()
                eventually(lambda: places(srv) == (0, 0))
        with client.websocket(srv.url() + "/ws"):
            opened(srv, 1)
            tasks[-1].get_loop().call_soon_threadsafe(tasks[-1].cancel)
            eventually(lambda: places(srv) == (0, 0))


# ---------------------------------------------------------------- the end of a session
@pytest.mark.parametrize("form", ["async", "sync", "threaded"])
def test_a_place_is_free_while_the_handler_goes_on(serve, client, seen, form) -> None:
    app = make_app(form, seen)

    async def after_async(request: AsyncRequest) -> None:
        ws = await request.websocket()
        await ws.close()
        await asyncio.get_running_loop().run_in_executor(None, seen.wait)

    def after(request: SyncRequest) -> None:
        request.websocket().close()
        seen.wait()

    app.websocket("/after")(after_async if form == "async" else after)
    with serve(app, mode=mode_of(form), handler_threads=4) as srv:
        with client.websocket(srv.url() + "/after") as ws:
            ws.receive()
        assert seen.entered.acquire(timeout=20)
        eventually(lambda: places(srv) == (0, 0))
        client.websocket(srv.url() + "/ws").close()
        seen.gate.set()


@pytest.mark.parametrize("form", ["async", "threaded"])
@pytest.mark.parametrize("version", [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2])
def test_a_lost_connection_frees_the_place(serve, seen, form, version) -> None:
    config = ClientConfig(trust_env=False, http_version=version)
    with serve(make_app(form, seen), mode=mode_of(form), handler_threads=4) as srv:
        for _ in range(3):
            with SyncClient(config=config) as c:
                ws = c.websocket(srv.url() + "/ws")
                opened(srv, 1)
                ws.abort()
            eventually(lambda: places(srv) == (0, 0))


@pytest.mark.parametrize("form", ["async", "sync", "threaded"])
def test_an_aborted_session_and_one_kept_by_the_application(serve, client, seen, form) -> None:
    app, kept = make_app(form, seen), []

    async def aborted_async(request: AsyncRequest) -> None:
        kept.append(await request.websocket())
        kept[-1].abort()

    def aborted(request: SyncRequest) -> None:
        kept.append(request.websocket())
        kept[-1].abort()

    app.websocket("/aborted")(aborted_async if form == "async" else aborted)
    with serve(app, mode=mode_of(form), handler_threads=4) as srv:
        for _ in range(3):
            client.websocket(srv.url() + "/aborted").abort()
            eventually(lambda: places(srv) == (0, 0))
        eventually(lambda: len(kept) == 3)  # the session can end before the handler has its WebSocket


def test_many_at_once_never_exceed_the_limit(serve, seen) -> None:
    limit, clients = 5, 40
    start = threading.Barrier(clients)
    config = ClientConfig(trust_env=False)
    with (
        serve(make_app("async", seen, limit=limit), io_threads=4) as srv,
        SyncClient(config=config) as c,
        ThreadPoolExecutor(clients) as pool,
    ):

        def connect(_: int) -> Any:
            start.wait(20)
            try:
                return c.websocket(srv.url() + "/ws")
            except WebSocketHandshakeError as exc:
                assert exc.status_code == 503
                return None

        for _ in range(5):
            sockets = [ws for ws in pool.map(connect, range(clients)) if ws is not None]
            assert len(sockets) == limit
            opened(srv, limit)
            for ws in sockets:
                ws.close()
            eventually(lambda: places(srv) == (0, 0))
    assert seen.ran["ws"] == 5 * limit


# ---------------------------------------------------------------- the server
async def test_a_restarted_server_counts_anew() -> None:
    app = Application(config=ServerConfig(limits=ServerLimits(max_websockets=1)))

    @app.websocket("/ws")
    async def ws(request: AsyncRequest) -> None:
        await (await request.websocket()).receive()

    server = AsyncServer(app, ServerConfig(listen=(ListenConfig(host="127.0.0.1", port=0),), limits=app.config.limits))
    assert server.websocket_count == 0
    async with AsyncClient(config=ClientConfig(trust_env=False)) as c:
        for _ in range(2):
            await server.start()
            url = f"http://127.0.0.1:{server.addresses[0].port}/ws"
            session = await c.websocket(url)
            eventually(lambda: server.websocket_count == 1)
            with pytest.raises(WebSocketHandshakeError, match="503"):
                await c.websocket(url)
            await server.stop()
            assert server.websocket_count == 0
            session.abort()


def test_two_servers_of_one_application(serve, client, seen) -> None:
    app = make_app("sync", seen)
    with (
        serve(app) as one,
        serve(app, mode=THREADED) as two,
        client.websocket(one.url() + "/ws"),
        client.websocket(two.url() + "/ws"),
    ):
        opened(one, 1)
        opened(two, 1)
        refused(client, one.url() + "/ws")


def test_the_count_of_both_servers_when_stopped() -> None:
    assert AsyncServer(Application()).websocket_count == SyncServer(Application()).websocket_count == 0


# ---------------------------------------------------------------- with other checks
@pytest.mark.parametrize("form", FORMS)
def test_a_refusal_is_reported_and_a_response_like_others(serve, client, seen, form) -> None:
    calls: list[Refusals] = []
    app = make_app(
        form,
        seen,
        refusals=RefusalConfig(on_refusals=calls.extend, interval=NEVER),
        cors=CORSConfig(allowed_origins=["https://app.example"]),
    )
    hooked: list[int] = []

    def hook(request: Request, response: StreamResponse) -> None:
        hooked.append(response.status)

    app.on_response_prepare.append(hook)
    options = {"handler_threads": 4, "security_headers": SecurityHeadersConfig()}
    with serve(app, mode=mode_of(form), **options) as srv:
        with client.websocket(srv.url() + "/ws"):
            for _ in range(2):
                error = refused(client, srv.url() + "/ws", headers={"Origin": "https://app.example"})
            assert error.headers["x-content-type-options"] == "nosniff"
            assert error.headers["access-control-allow-origin"] == "https://app.example"
        assert hooked == [503, 503]
        eventually(lambda: places(srv) == (0, 0))
    assert [(r.reason, str(r.client), r.count) for r in calls] == [(RefusalReason.WEBSOCKETS, "127.0.0.1/32", 2)]


@pytest.mark.parametrize("form", FORMS)
def test_before_the_login(serve, client, seen, form) -> None:
    logins: list[str] = []

    async def verify_async(request: AsyncRequest) -> str:
        logins.append(request.path)
        return "ann"

    def verify(request: SyncRequest) -> str:
        logins.append(request.path)
        return "ann"

    app = make_app(
        form,
        seen,
        auth=AuthConfig(
            verify=verify if form == "threaded" else verify_async, principal=PRINCIPAL, challenges=["Bearer"]
        ),
    )
    with (
        serve(app, mode=mode_of(form), handler_threads=4) as srv,
        client.websocket(srv.url() + "/ws"),
    ):
        refused(client, srv.url() + "/ws")
        assert logins == ["/ws"]


@pytest.mark.parametrize("form", FORMS)
def test_the_limit_of_the_client_comes_first(serve, client, seen, form) -> None:
    app = make_app(form, seen)
    limits = ServerLimits(max_websockets=1, max_requests_per_client=1)
    options = {"handler_threads": 4, "limits": limits, "trusted_proxies": ["127.0.0.1"]}
    ann, bob = ({"X-Forwarded-For": ip} for ip in ("198.51.100.7", "198.51.100.8"))
    with serve(app, mode=mode_of(form), **options) as srv:
        with client.websocket(srv.url() + "/ws", headers=ann):
            refused(client, srv.url() + "/ws", 429, headers=ann)
            refused(client, srv.url() + "/ws", 503, headers=bob)
            # The refused one is not running: its place among the client's requests is free again.
            assert client.get(srv.url() + "/page", headers=bob).status_code == 200
        eventually(lambda: places(srv) == (0, 0) and not srv.server._dispatcher.running.counts)


@pytest.mark.parametrize("form", ["async", "sync"])
def test_a_proxied_websocket_counts_once(serve, client, seen, form) -> None:
    upstream = make_app("async", seen, limit=0)
    app = Application(config=ServerConfig(limits=ServerLimits(max_websockets=1)))
    with serve(upstream) as up, SyncClient(config=ClientConfig(trust_env=False)) as sync_client:

        def answer(request: SyncRequest) -> ProxyResponse:
            return ProxyResponse(sync_client, up.url())

        async def answer_async(request: AsyncRequest) -> ProxyResponse:
            return ProxyResponse(sync_client, up.url())

        app.get("/{tail:.*}")(answer_async if form == "async" else answer)
        with serve(app, mode=AUTO if form == "async" else THREADED, handler_threads=4) as srv:
            refused(client, srv.url() + "/denied", 403)
            assert places(srv) == (0, 0)
            with client.websocket(srv.url() + "/ws") as ws:
                ws.send_text("a")
                assert ws.receive().data == "a"
                opened(srv, 1)
                opened(up, 1)
                refused(client, srv.url() + "/ws")
                assert up.server.websocket_count == 1 and seen.ran["ws"] == 1  # the upstream heard nothing of it
            eventually(lambda: places(srv) == (0, 0) and places(up) == (0, 0))


def test_a_handshake_made_up_by_a_middleware_needs_a_place_too(serve, client, seen) -> None:
    """The dispatcher saw no handshake, so accepting it takes the place, or fails."""
    app = make_app("async", seen)

    async def middleware(request: AsyncRequest, handler: Any) -> Any:
        if request.path == "/ws":
            request.headers["Upgrade"] = "websocket"
        return await handler(request)

    app.middlewares.append(middleware)
    odd = (UPGRADE % (b"GET", b"ws")).replace(b"Upgrade: websocket", b"Upgrade: other")
    with serve(app) as srv:
        with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=10) as s:
            s.sendall(odd)
            assert s.recv(4096).startswith(b"HTTP/1.1 101 ")
            opened(srv, 1)
            assert not exchange(srv, odd).startswith(b"HTTP/1.1 101 ")
            opened(srv, 1)
        eventually(lambda: places(srv) == (0, 0))


# ---------------------------------------------------------------- configuration
def test_config() -> None:
    assert ServerLimits().max_websockets == HardenedServerConfig().limits.max_websockets == 0
    assert ServerLimits(max_websockets=3).to_native().max_websockets == 3
    # Over HTTP/2 and HTTP/3 one connection carries several.
    assert ServerLimits(max_connections=10, max_websockets=100).max_websockets == 100
    with pytest.raises(ValueError, match="max_websockets must be >= 0"):
        ServerLimits(max_websockets=-1)
    for bad in (True, 1.5, "5", None):
        with pytest.raises(TypeError, match="max_websockets must be an int"):
            ServerLimits(max_websockets=bad)  # type: ignore[arg-type]


def test_native_limit_has_no_sessions_of_its_own() -> None:
    limit = _core.WebSocketLimit(2)
    assert limit.open == limit.sessions == 0
