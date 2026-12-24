"""Static typing checks for the server and testing pairs (mypy --strict, not pytest).

Each pair has an ``Async`` and a ``Sync`` form with the same method names (awaited
in the one, blocking in the other) and a common base with the plain name, used in
annotations that accept either form.
"""

from __future__ import annotations

from collections.abc import Mapping
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from typing import Any, assert_type

from wirehawk.client import AsyncClient, Client, SyncClient, Timeout
from wirehawk.http import URL, SetCookie
from wirehawk.testing import (
    AsyncTestClient,
    AsyncTestServer,
    SyncTestClient,
    SyncTestServer,
    TestClient,
    TestServer,
    WirehawkAsyncServerFactory,
    WirehawkSyncServerFactory,
)
from wirehawk.web import (
    Application,
    AsyncBanMiddleware,
    AsyncBanPersistence,
    AsyncBanStore,
    AsyncBodyPartReader,
    AsyncBodyReader,
    AsyncMiddleware,
    AsyncMultipartReader,
    AsyncRequest,
    AsyncServer,
    AsyncView,
    AsyncWebSocket,
    BanList,
    BanMiddleware,
    BanPersistence,
    BanStore,
    BodyPartReader,
    BodyReader,
    BoundAddress,
    ExecutionMode,
    Middleware,
    MultipartReader,
    ProxyResponse,
    RateLimiter,
    Request,
    Response,
    Server,
    StreamResponse,
    SyncBanMiddleware,
    SyncBanPersistence,
    SyncBanStore,
    SyncBodyPartReader,
    SyncBodyReader,
    SyncMiddleware,
    SyncMultipartReader,
    SyncRequest,
    SyncServer,
    SyncView,
    SyncWebSocket,
    View,
    WebSocket,
    WebSocketConfig,
)
from wirehawk.web.middleware import AsyncHandler, SyncHandler

app = Application()


# ---------------------------------------------------------------- bases in annotations
def describe(request: Request) -> str:
    """Accepts either request form: only the form-neutral parts."""
    request.abort  # noqa: B018
    assert_type(request.client_ip, IPv4Address | IPv6Address)
    assert_type(request.client_network, IPv4Network | IPv6Network)
    return f"{request.method} {request.path} {request.content_length} {request.body_exists}"


def body_state(reader: BodyReader) -> bool:
    return reader.body_exists and not reader.at_eof()


def part_name(part: BodyPartReader) -> str | None:
    return part.filename or part.name


def parts_done(reader: MultipartReader) -> bool:
    return reader.at_eof()


def ws_state(ws: WebSocket) -> tuple[bool, int | None]:
    return ws.closed, ws.close_code


def url_of(server: Server) -> list[BoundAddress]:
    assert_type(server.running, bool)
    server.request_stop()
    return server.addresses


def cookies_set(resp: StreamResponse) -> Mapping[str, SetCookie]:
    assert_type(resp.cookies, Mapping[str, SetCookie])
    return resp.cookies


def test_url(server: TestServer, client: TestClient) -> str:
    assert_type(client.server, TestServer)
    assert_type(client.app, Application)
    return server.url("/") + client.url("/")


def proxied(client: Client, sync_client: SyncClient, async_client: AsyncClient) -> StreamResponse:
    """One class for both forms: it takes either client."""
    ProxyResponse(sync_client, "http://up", path="/a", set_headers={"X-User": "1"}, remove_headers=("Cookie",))
    ProxyResponse(async_client, URL.parse("http://up"), set_headers=[("X-User", "1")], timeout=Timeout(read=None))
    ProxyResponse(client, "http://up", timeout=None, websocket=WebSocketConfig(max_message_size=0))
    ProxyResponse("http://up", client)  # type: ignore[arg-type]
    return ProxyResponse(client, "http://up", timeout=5)


@app.route("*", "/async-proxy")
async def async_proxy(request: AsyncRequest) -> ProxyResponse:
    return ProxyResponse(AsyncClient.default(), "http://up")


@app.route("*", "/sync-proxy")
def sync_proxy(request: SyncRequest) -> ProxyResponse:
    return ProxyResponse(SyncClient.default(), "http://up")


def view_class(view: type[View]) -> frozenset[str]:
    return view.allowed_methods


def is_middleware(obj: object) -> bool:
    return isinstance(obj, Middleware)


def throttled(request: Request, limiter: RateLimiter, bans: BanList, mw: BanMiddleware) -> None:
    """The same calls in both forms: nothing here is awaited."""
    assert_type(limiter.hit(request.client_network), float)
    assert_type(limiter.retry_after(("login", "ada")), float)
    assert_type(limiter.hit("ada", limit=3) + limiter.retry_after("ada", 3), float)
    assert_type(RateLimiter(1, 1, when_full="refuse"), RateLimiter)
    assert_type(bans.strike(request.client_network), bool)
    bans.ban("198.51.100.0/24", 60)
    bans.ban(request.client_ip)
    assert_type(bans.active(), dict[IPv4Network | IPv6Network, float])
    assert_type(mw.bans, BanList)


Application(middlewares=[AsyncBanMiddleware(BanList()), SyncBanMiddleware(BanList())])


class ABans(AsyncBanStore):
    async def load(self) -> list[tuple[IPv4Network, float]]:
        return []

    async def save(self, network: IPv4Network | IPv6Network, expires_at: float) -> None: ...

    async def delete(self, network: IPv4Network | IPv6Network) -> None: ...


class SBans(SyncBanStore):
    def load(self) -> list[tuple[str, float]]:  # the networks may be strings
        return []

    def save(self, network: IPv4Network | IPv6Network, expires_at: float) -> None: ...

    def delete(self, network: IPv4Network | IPv6Network) -> None: ...


def unsaved_bans(persistence: BanPersistence) -> int:
    assert_type(persistence.bans, BanList)
    return persistence.unsaved


async def async_persistence(store: AsyncBanStore) -> None:
    persistence = AsyncBanPersistence(BanList(), store)
    assert_type(await persistence.start(), None)
    assert_type(await persistence.stop(timeout=1), None)
    unsaved_bans(persistence)
    AsyncBanPersistence(BanList(), SBans())  # type: ignore[arg-type]


def sync_persistence(store: SyncBanStore) -> None:
    persistence = SyncBanPersistence(BanList(), store)
    assert_type(persistence.start(), None)
    assert_type(persistence.stop(timeout=1), None)
    unsaved_bans(persistence)
    SyncBanPersistence(BanList(), ABans())  # type: ignore[arg-type]


ban_stores: list[BanStore] = [ABans(), SBans()]


def base_has_no_form_methods(request: Request, reader: BodyReader, server: Server, ws: WebSocket) -> None:
    request.read()  # type: ignore[attr-defined]
    reader.read()  # type: ignore[attr-defined]
    server.start()  # type: ignore[attr-defined]
    ws.receive()  # type: ignore[attr-defined]


# ---------------------------------------------------------------- requests and bodies
async def async_request(request: AsyncRequest) -> Response:
    describe(request)
    assert_type(await request.read(), bytes)
    assert_type(request.content, AsyncBodyReader)
    body_state(request.content)
    assert_type(await request.content.read(4), bytes)
    reader = await request.multipart()
    assert_type(reader, AsyncMultipartReader)
    parts_done(reader)
    part = await reader.next()
    if part is not None:
        assert_type(part, AsyncBodyPartReader)
        part_name(part)
        assert_type(await part.read(), bytes)
    async for p in reader:
        assert_type(p, AsyncBodyPartReader)
    ws = await request.websocket()
    assert_type(ws, AsyncWebSocket)
    ws_state(ws)
    return Response()


def sync_request(request: SyncRequest) -> Response:
    describe(request)
    assert_type(request.read(), bytes)
    assert_type(request.content, SyncBodyReader)
    body_state(request.content)
    assert_type(request.content.read(4), bytes)
    reader = request.multipart()
    assert_type(reader, SyncMultipartReader)
    parts_done(reader)
    part = reader.next()
    if part is not None:
        assert_type(part, SyncBodyPartReader)
        part_name(part)
        assert_type(part.read(), bytes)
    for p in reader:
        assert_type(p, SyncBodyPartReader)
    ws = request.websocket()
    assert_type(ws, SyncWebSocket)
    ws_state(ws)
    return Response()


# ---------------------------------------------------------------- views and middlewares
class AView(AsyncView):
    async def get(self) -> Response:
        assert_type(self.request, AsyncRequest)
        return Response()


class SView(SyncView):
    def get(self) -> Response:
        assert_type(self.request, SyncRequest)
        return Response()


app.add_view("/a", AView)
app.add_view("/s", SView)
view_class(AView)
view_class(SView)


class AMw(AsyncMiddleware):
    async def __call__(self, request: AsyncRequest, handler: AsyncHandler) -> StreamResponse:
        return await handler(request)


class SMw(SyncMiddleware):
    def __call__(self, request: SyncRequest, handler: SyncHandler) -> StreamResponse:
        return handler(request)


middlewares: list[Middleware] = [AMw(), SMw()]


# ---------------------------------------------------------------- servers
async def async_server() -> None:
    server = AsyncServer(app)
    url_of(server)
    assert_type(await server.start(), None)
    assert_type(await server.stop(), None)
    assert_type(await server.reload_tls(), None)
    assert_type(await server.serve_forever(), None)
    assert_type(await server.run(), None)
    server.start()  # type: ignore[unused-coroutine]
    assert_type(app.make_async_server(), AsyncServer)


def sync_server() -> None:
    server = SyncServer(app)
    url_of(server)
    assert_type(server.start(), None)
    assert_type(server.stop(), None)
    assert_type(server.reload_tls(), None)
    assert_type(server.serve_forever(), None)
    assert_type(server.run(), None)
    assert_type(app.make_sync_server(), SyncServer)
    app.run()


# ---------------------------------------------------------------- testing helpers
async def async_testing(wirehawk_async_server: WirehawkAsyncServerFactory) -> None:
    server = await wirehawk_async_server(app, mode=ExecutionMode.THREADED)
    assert_type(server, AsyncTestServer)
    assert_type(server.server, AsyncServer | None)
    async with AsyncTestServer(app) as s, AsyncTestClient(s) as client:
        assert_type(s, AsyncTestServer)
        assert_type(client, AsyncTestClient)
        assert_type(client.server, AsyncTestServer)
        test_url(s, client)
    await server.start()
    await server.close()


def sync_testing(wirehawk_sync_server: WirehawkSyncServerFactory) -> None:
    server = wirehawk_sync_server(app, mode=ExecutionMode.AUTO)
    assert_type(server, SyncTestServer)
    assert_type(server.server, SyncServer | None)
    with SyncTestServer(app) as s, SyncTestClient(s) as client:
        assert_type(s, SyncTestServer)
        assert_type(client, SyncTestClient)
        assert_type(client.server, SyncTestServer)
        test_url(s, client)
    server.start()
    server.close()


def wrong_forms(wirehawk_sync_server: WirehawkSyncServerFactory, other: Any) -> None:
    wirehawk_sync_server(app, nonsense=True)  # type: ignore[call-arg]
    SyncTestClient(AsyncTestServer(app))  # type: ignore[arg-type]
