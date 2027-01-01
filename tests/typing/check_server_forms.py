"""Static typing checks for the server and testing pairs (mypy --strict, not pytest).

Each pair has an ``Async`` and a ``Sync`` form with the same method names (awaited
in the one, blocking in the other) and a common base with the plain name, used in
annotations that accept either form.
"""

from __future__ import annotations

import socket
from asyncio import AbstractEventLoop, Protocol, get_running_loop
from collections.abc import Callable, Mapping
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from pathlib import Path
from threading import Event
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
from wirehawk.tls import TLSConfig
from wirehawk.web import (
    AdoptedListenConfig,
    AdoptedStream,
    Application,
    AsyncAdoptedStream,
    AsyncBanMiddleware,
    AsyncBodyPartReader,
    AsyncBodyReader,
    AsyncMiddleware,
    AsyncMultipartReader,
    AsyncRequest,
    AsyncServer,
    AsyncStreamResponse,
    AsyncView,
    AsyncWebSocket,
    BanList,
    BanMiddleware,
    BanScope,
    BodyPartReader,
    BodyReader,
    BoundAddress,
    ExecutionMode,
    Listener,
    ListenerKind,
    LoginAttempt,
    LoginProtection,
    Middleware,
    MultipartReader,
    ProxyCredentials,
    ProxyResponse,
    RateLimiter,
    Request,
    Response,
    Server,
    StreamResponse,
    SyncAdoptedStream,
    SyncBanMiddleware,
    SyncBodyPartReader,
    SyncBodyReader,
    SyncMiddleware,
    SyncMultipartReader,
    SyncRequest,
    SyncServer,
    SyncStreamResponse,
    SyncView,
    SyncWebSocket,
    UnixListenConfig,
    View,
    WebSocket,
    WebSocketConfig,
    WhenFull,
    WiderBan,
)
from wirehawk.web.middleware import AsyncHandler, SyncHandler

app = Application()


# ---------------------------------------------------------------- bases in annotations
def describe(request: Request) -> str:
    """Accepts either request form: only the form-neutral parts."""
    request.abort  # noqa: B018
    assert_type(request.client_ip, IPv4Address | IPv6Address)
    assert_type(request.client_network, IPv4Network | IPv6Network)
    assert_type(request.listener, Listener)
    assert_type(request.listener.kind, ListenerKind)
    assert_type(request.listener.path, str | None)
    assert_type(request.listener.name, str | None)
    assert_type(request.disconnected, bool)  # both forms: it never blocks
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
    assert_type(server.unix_listeners, tuple[Listener, ...])
    assert_type(server.adopted_listeners, tuple[Listener, ...])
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
    credentials = ProxyCredentials(authorization=True, request_cookies={"a"}, response_cookies=["a"])
    ProxyResponse(async_client, "http://up", credentials=credentials)
    ProxyResponse(sync_client, "http://up", credentials={"a"})  # type: ignore[arg-type]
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


async def async_changed() -> None: ...


def throttled(
    request: Request, limiter: RateLimiter, bans: BanList, mw: BanMiddleware, loop: AbstractEventLoop
) -> None:
    """The same calls in both forms: nothing here is awaited."""
    assert_type(limiter.hit(request.client_network), float)
    assert_type(limiter.retry_after(("login", "ada")), float)
    assert_type(limiter.hit("ada", limit=3) + limiter.retry_after("ada", 3), float)
    assert_type(RateLimiter(1, 1, when_full=WhenFull.REFUSE), RateLimiter)
    assert_type(bans.strike(request.client_network), bool)
    assert_type(bans.strike(request.client_network, keep=request), bool)
    bans.ban(request.client_network, 60, keep=request)
    assert_type(BanList(end_requests=True).end_requests, bool)
    bans.ban("10.0.0.1", 60, request)  # type: ignore[call-arg]
    bans.ban("198.51.100.0/24", 60)
    bans.ban(request.client_ip)
    assert_type(bans.active(), dict[IPv4Network | IPv6Network, float])
    bans.on_change = Event().set
    bans.on_change = lambda: loop.call_soon_threadsafe(print)  # the result is ignored
    bans.on_change = async_changed
    bans.on_change = None
    assert_type(BanList(on_change=lambda: None).on_change, Callable[[], object] | None)
    assert_type(BanList(widen=[WiderBan(version=6, prefix=56, bans=8)]).widen, tuple[WiderBan, ...])
    BanList(widen=True)
    assert_type(mw.bans, BanList)


def protected(networks: RateLimiter, accounts: RateLimiter, bans: BanList) -> LoginProtection:
    LoginProtection(networks, accounts, bans)  # type: ignore[call-arg]
    return LoginProtection(networks=networks, accounts=accounts, bans=bans)


async def async_login(request: AsyncRequest, protection: LoginProtection) -> None:
    with protection.attempt(request, "ada") as attempt:
        assert_type(attempt, LoginAttempt)
        assert_type(attempt.failed(), bool)


def sync_login(request: SyncRequest, protection: LoginProtection) -> None:
    with protection.attempt(request, None) as attempt:
        assert_type(attempt, LoginAttempt)
        attempt.succeeded()


def application_login(networks: RateLimiter, accounts: RateLimiter, bans: BanList) -> Application:
    limits_only = LoginProtection(networks=networks, accounts=accounts)
    assert_type(limits_only.bans, BanList | None)
    assert_type(limits_only.ban_scope, BanScope | None)
    LoginProtection(networks=networks, accounts=accounts, bans=bans, ban_scope="login")  # type: ignore[arg-type]
    protection = LoginProtection(networks=networks, accounts=accounts, bans=bans, ban_scope=BanScope.LOGIN)
    Application(login_protection=bans)  # type: ignore[arg-type]
    app = Application(login_protection=protection)
    assert_type(app.login_protection, LoginProtection | None)
    return app


async def async_application_login(request: AsyncRequest) -> None:
    with request.login_attempt("ada") as attempt:
        assert_type(attempt, LoginAttempt)
        assert_type(attempt.failed(), bool)
    await request.login_attempt("ada")  # type: ignore[misc]


def sync_application_login(request: SyncRequest, either: Request) -> None:
    with request.login_attempt(None) as attempt:
        assert_type(attempt, LoginAttempt)
        attempt.succeeded()
    assert_type(either.login_attempt(("tenant", "ada")), LoginAttempt)
    request.login_attempt()  # type: ignore[call-arg]


Application(middlewares=[AsyncBanMiddleware(BanList()), SyncBanMiddleware(BanList())])


def base_has_no_form_methods(request: Request, reader: BodyReader, server: Server, ws: WebSocket) -> None:
    request.read()  # type: ignore[attr-defined]
    reader.read()  # type: ignore[attr-defined]
    server.start()  # type: ignore[attr-defined]
    ws.receive()  # type: ignore[attr-defined]


# ---------------------------------------------------------------- requests and bodies
async def async_request(request: AsyncRequest) -> Response:
    await request.respond(Response(text="sent"))
    await request.respond(AsyncStreamResponse(content=[b"x"]))
    request.respond("text")  # type: ignore[arg-type, unused-coroutine]
    assert_type(await request.wait_disconnected(), bool)
    assert_type(await request.wait_disconnected(timeout=1), bool)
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
    await request.websocket(headers=[("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")])
    ws = await request.websocket()
    assert_type(ws, AsyncWebSocket)
    ws_state(ws)
    return Response()


def sync_request(request: SyncRequest) -> Response:
    request.respond(Response(text="sent"))
    request.respond(SyncStreamResponse(content=[b"x"]))
    request.respond("text")  # type: ignore[arg-type]
    assert_type(request.wait_disconnected(), bool)
    assert_type(request.wait_disconnected(timeout=1), bool)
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
    request.websocket(headers=[("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")])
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
    listener = await server.start_unix_listener(UnixListenConfig(path="/run/app.sock", mode=0o660, group="www"))
    assert_type(listener, Listener)
    assert_type(await server.stop_unix_listener(listener, grace=1.5), None)
    server.stop_unix_listener(listener)  # type: ignore[unused-coroutine]
    await server.start_unix_listener("/run/app.sock")  # type: ignore[arg-type]
    cloud = await server.start_adopted_listener(AdoptedListenConfig(name="cloud", tls=TLSConfig(cert_file="c.pem")))
    assert_type(cloud, Listener)
    assert_type(cloud.connector_host(), object)  # the same in both forms: it neither blocks nor waits
    cloud.connector_host("snitun")  # type: ignore[call-arg]
    ours, theirs = socket.socketpair()
    assert_type(await server.adopt_connection(cloud, theirs, remote_address="203.0.113.7"), None)
    await server.adopt_connection(cloud, theirs, remote_address=IPv4Address("203.0.113.7"))
    await server.adopt_connection(cloud, theirs, remote_address=IPv6Address("2001:db8::7"))
    server.adopt_connection(cloud, theirs, remote_address="203.0.113.7")  # type: ignore[unused-coroutine]
    await server.adopt_connection(cloud, theirs)  # type: ignore[call-arg]
    await server.adopt_connection(cloud, theirs, "203.0.113.7")  # type: ignore[call-arg]
    await server.adopt_connection(cloud, theirs.fileno(), remote_address="203.0.113.7")  # type: ignore[arg-type]
    await server.adopt_connection(cloud, theirs, remote_address=b"203.0.113.7")  # type: ignore[arg-type]
    stream = await server.adopt_stream(cloud, remote_address="203.0.113.7")
    assert_type(stream, AsyncAdoptedStream)
    assert_type(await server.adopt_stream(cloud, remote_address=IPv6Address("2001:db8::7")), AsyncAdoptedStream)
    await server.adopt_stream(cloud)  # type: ignore[call-arg]
    await server.adopt_stream(cloud, "203.0.113.7")  # type: ignore[call-arg]
    await server.adopt_stream("cloud", remote_address="203.0.113.7")  # type: ignore[arg-type]
    # An asyncio.Protocol like any other: the event loop connects it to a transport.
    protocol: Protocol = stream
    transport, connected = await get_running_loop().create_connection(lambda: stream, sock=ours)
    assert_type(connected, AsyncAdoptedStream)
    stream.connection_made(transport)
    assert_type(stream.data_received(b"GET / HTTP/1.1\r\n\r\n"), None)
    assert_type(stream.eof_received(), bool)
    assert_type(stream.connection_lost(None), None)
    stream.read()  # type: ignore[attr-defined]
    stream.write(b"")  # type: ignore[attr-defined]
    either: AdoptedStream = stream
    assert_type(either.listener, Listener)
    assert_type(either.remote_address, str)
    assert_type(either.closed, bool)
    either.closed = True  # type: ignore[misc]
    del protocol
    assert_type(await server.stop_adopted_listener(cloud, grace=1.5), None)
    server.stop_adopted_listener(cloud)  # type: ignore[unused-coroutine]
    await server.start_adopted_listener("cloud")  # type: ignore[arg-type]
    AdoptedListenConfig("cloud")  # type: ignore[call-arg]
    del ours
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
    listener = server.start_unix_listener(UnixListenConfig(path=Path("/run/app.sock"), group=33))
    assert_type(listener, Listener)
    assert_type(server.stop_unix_listener(listener, grace=1.5), None)
    server.stop_unix_listener("/run/app.sock")  # type: ignore[arg-type]
    cloud = server.start_adopted_listener(AdoptedListenConfig(name="cloud"))
    assert_type(cloud, Listener)
    assert_type(cloud.connector_host(), object)
    ours, theirs = socket.socketpair()
    assert_type(server.adopt_connection(cloud, theirs, remote_address="203.0.113.7"), None)
    server.adopt_connection(cloud, theirs, remote_address=IPv6Address("2001:db8::7"))
    server.adopt_connection(cloud, theirs)  # type: ignore[call-arg]
    server.adopt_connection(cloud, theirs, "203.0.113.7")  # type: ignore[call-arg]
    server.adopt_connection(cloud, theirs.fileno(), remote_address="203.0.113.7")  # type: ignore[arg-type]
    stream = server.adopt_stream(cloud, remote_address="203.0.113.7")
    assert_type(stream, SyncAdoptedStream)
    assert_type(server.adopt_stream(cloud, remote_address=IPv4Address("203.0.113.7")), SyncAdoptedStream)
    server.adopt_stream(cloud)  # type: ignore[call-arg]
    server.adopt_stream(cloud, "203.0.113.7")  # type: ignore[call-arg]
    with stream as entered:
        assert_type(entered, SyncAdoptedStream)
        assert_type(stream.write(b"GET / HTTP/1.1\r\n\r\n"), None)
        stream.write(bytearray(b"x"))
        stream.write(memoryview(b"x"))
        stream.write("x")  # type: ignore[arg-type]
        assert_type(stream.write_eof(), None)
        assert_type(stream.read(), bytes)
        stream.read(4096)  # type: ignore[call-arg]
        assert_type(stream.close(), None)
    stream.data_received(b"")  # type: ignore[attr-defined]
    sync_protocol: Protocol = stream  # type: ignore[assignment]
    either: AdoptedStream = stream
    assert_type(either.listener, Listener)
    assert_type(either.closed, bool)
    del sync_protocol
    assert_type(server.stop_adopted_listener(cloud, grace=1.5), None)
    server.stop_adopted_listener("cloud")  # type: ignore[arg-type]
    server.start_adopted_listener(UnixListenConfig(path="/run/app.sock"))  # type: ignore[arg-type]
    del ours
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
