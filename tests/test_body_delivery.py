"""``body=BodyDelivery.COMPLETE``: the handler starts once the whole body is there, and no thread waits for it."""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import logging
import socket
import threading
import time
from typing import Any

import pytest
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import (
    Application,
    AsyncMiddleware,
    AsyncRequest,
    AsyncView,
    AuthConfig,
    BodyDelivery,
    ClientDisconnect,
    ExecutionMode,
    ProxyResponse,
    Request,
    RequestKey,
    Response,
    ServerLimits,
    ServerTimeouts,
    SyncMiddleware,
    SyncRequest,
    SyncView,
    current_request,
)

COMPLETE = BodyDelivery.COMPLETE
FORMS = pytest.mark.parametrize(
    ("sync", "mode"),
    [(False, ExecutionMode.AUTO), (True, ExecutionMode.AUTO), (True, ExecutionMode.THREADED)],
    ids=["async", "sync", "threaded"],
)
SYNC = pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED], ids=["sync", "threaded"])
VERSIONS = pytest.mark.parametrize(
    "version", [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2, HTTPVersion.HTTP_3], ids=["h1", "h2", "h3"]
)
MIDDLEWARE = pytest.mark.parametrize("middleware", [False, True], ids=["direct", "middleware"])
LOGIN = pytest.mark.parametrize("login", [False, True], ids=["public", "login"])
USER = RequestKey("user", str)
user_var: contextvars.ContextVar[str] = contextvars.ContextVar("user_var", default="")


def setup(version: HTTPVersion, pki: Any) -> tuple[dict[str, Any], ClientConfig]:
    h3 = version is HTTPVersion.HTTP_3
    client = ClientConfig(trust_env=False, http_version=version, tls=pki.client_tls(), http3=h3)
    return ({"tls": pki.server_tls(), "http3": True} if h3 else {}), client


class PassAsync(AsyncMiddleware):
    async def __call__(self, request, handler):
        return await handler(request)


class PassSync(SyncMiddleware):
    def __call__(self, request, handler):
        return handler(request)


def verify(request: Request) -> str | None:
    user_var.set("ann")
    return "ann" if request.headers.get("authorization") == "good" else None


def make_app(
    sync: bool, mode: ExecutionMode, *, middleware: bool = False, login: bool = False, **options: Any
) -> tuple[Application, list[float]]:
    """The application, and when its /upload handler started."""
    mw: Any = PassSync() if mode is ExecutionMode.THREADED else PassAsync()
    auth = AuthConfig(principal=USER, verify=verify, challenges=["Test"])
    app = Application(middlewares=[mw] if middleware else [], auth=auth if login else None)
    started: list[float] = []

    if sync:

        @app.post("/upload", body=COMPLETE, **options)
        def upload(request: SyncRequest) -> Response:
            started.append(time.monotonic())
            match request.query.get("how"):
                case "content":
                    body = b"".join(request.content.iter_chunked(1000))
                case "chunks":
                    body = b"".join(request.iter_chunks())
                case _:
                    body = request.read()
            return Response(text=f"{len(body)} {sum(body) % 997} {user_var.get()}")

    else:

        @app.post("/upload", body=COMPLETE, **options)
        async def upload_async(request: AsyncRequest) -> Response:
            started.append(time.monotonic())
            match request.query.get("how"):
                case "content":
                    body = b"".join([c async for c in request.content.iter_chunked(1000)])
                case "chunks":
                    body = b"".join([c async for c in request.iter_chunks()])
                case _:
                    body = await request.read()
            return Response(text=f"{len(body)} {sum(body) % 997} {user_var.get()}")

    return app, started


def connect(srv: Any) -> socket.socket:
    a = srv.server.addresses[0]
    return socket.create_connection((a.host, a.port), timeout=8)


def rest(s: socket.socket) -> bytes:
    out = b""
    with contextlib.suppress(ConnectionError):
        while chunk := s.recv(65536):
            out += chunk
    return out


# ------------------------------------------------------------------ the body is there


@FORMS
@VERSIONS
@MIDDLEWARE
@LOGIN
async def test_the_handler_starts_with_the_whole_body(serve, pki, version, sync, mode, middleware, login) -> None:
    """Larger than every window and buffer, and read in each way."""
    app, started = make_app(sync, mode, middleware=middleware, login=login)
    server, client = setup(version, pki)
    data = bytes(range(256)) * 512  # 128 KiB
    sent: list[float] = []

    async def body() -> Any:
        for i in range(24):
            if i == 23:
                await asyncio.sleep(0.2)
                sent.append(time.monotonic())
            yield data

    with serve(app, mode=mode, **server) as srv:
        async with AsyncClient(config=client, base_url=srv.url(host="localhost") if server else srv.url()) as c:
            for how in ("read", "content", "chunks"):
                r = await c.post(f"/upload?how={how}", content=body(), headers={"authorization": "good"}, timeout=20)
                assert r.status_code == 200
                size, checksum, *user = r.text.split(" ")
                assert (int(size), int(checksum)) == (24 * len(data), sum(data) * 24 % 997)
                if login and sync:
                    assert user == ["ann"]  # what the login set in its context
    assert len(started) == 3
    assert all(s <= h for s, h in zip(sent, started, strict=True))


@FORMS
@VERSIONS
async def test_small_and_empty_bodies(serve, pki, version, sync, mode) -> None:
    app, _ = make_app(sync, mode)
    server, client = setup(version, pki)

    async def empty() -> Any:
        return
        yield b""

    with serve(app, mode=mode, **server) as srv:
        async with AsyncClient(config=client, base_url=srv.url(host="localhost") if server else srv.url()) as c:
            for body, size in ((b"abc", 3), (b"", 0), (empty(), 0)):
                assert (await c.post("/upload", content=body)).text.startswith(f"{size} ")


@SYNC
def test_no_thread_waits(serve, mode) -> None:
    """One worker thread, three slow uploads: other ``def`` routes answer meanwhile, and the uploads complete."""
    app, started = make_app(True, mode, login=True)

    @app.get("/other")
    def other(request: SyncRequest) -> Response:
        return Response(text="other")

    limits = ServerLimits(inline_body_limit=0)
    with serve(app, mode=mode, handler_threads=1, limits=limits) as srv, contextlib.ExitStack() as stack:
        slow = [stack.enter_context(connect(srv)) for _ in range(3)]
        for s in slow:
            s.sendall(
                b"POST /upload HTTP/1.1\r\nHost: x\r\nAuthorization: good\r\nConnection: close\r\n"
                b"Content-Length: 10\r\n\r\nabcde"
            )
        time.sleep(0.2)
        with connect(srv) as s:
            s.sendall(b"GET /other HTTP/1.1\r\nHost: x\r\nAuthorization: good\r\nConnection: close\r\n\r\n")
            assert rest(s).endswith(b"other")
        assert started == []
        for s in slow:
            s.sendall(b"fghij")
            assert b"\r\n\r\n10 " in rest(s)
    assert len(started) == 3


# ------------------------------------------------------------------ before the body


@FORMS
@MIDDLEWARE
def test_the_login_comes_before_the_body(serve, sync, mode, middleware) -> None:
    """No byte of a stranger's body is taken: the 401 comes without a 100, and the 100 only after the login."""
    app, started = make_app(sync, mode, middleware=middleware, login=True)
    head = "POST /upload HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 1000000\r\n{}\r\n"
    with serve(app, mode=mode) as srv:
        with connect(srv) as s:
            s.sendall(head.format("").encode())
            assert s.recv(65536).startswith(b"HTTP/1.1 401 ")
        assert started == []
        with connect(srv) as s:
            s.sendall(head.format("Authorization: good\r\nConnection: close\r\n").encode())
            assert s.recv(65536) == b"HTTP/1.1 100 Continue\r\n\r\n"
            assert started == []
            s.sendall(b"x" * 1_000_000)
            assert b"\r\n\r\n1000000 " in rest(s)


# ------------------------------------------------------------------ the body does not come


@FORMS
@VERSIONS
@MIDDLEWARE
async def test_too_large(serve, pki, caplog, version, sync, mode, middleware) -> None:
    app, started = make_app(sync, mode, middleware=middleware, max_body_size=300_000)
    server, client = setup(version, pki)

    async def body() -> Any:
        for _ in range(5):
            yield b"x" * 100_000

    with caplog.at_level(logging.WARNING), serve(app, mode=mode, **server) as srv:
        async with AsyncClient(config=client, base_url=srv.url(host="localhost") if server else srv.url()) as c:
            assert (await c.post("/upload", content=body())).status_code == 413
            assert (await c.post("/upload", content=b"x" * 500_000)).status_code == 413
            assert (await c.post("/upload", content=b"x" * 300_000)).status_code == 200
    assert len(started) == 1
    assert not caplog.records


@FORMS
@MIDDLEWARE
@pytest.mark.parametrize(
    "timeouts", [ServerTimeouts(body_read=0.3), ServerTimeouts(body_total=0.5)], ids=["stall", "total"]
)
def test_too_slow(serve, caplog, sync, mode, middleware, timeouts) -> None:
    app, started = make_app(sync, mode, middleware=middleware)
    with caplog.at_level(logging.WARNING), serve(app, mode=mode, timeouts=timeouts) as srv, connect(srv) as s:
        s.sendall(b"POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 1000000\r\n\r\nabc")
        assert rest(s).startswith(b"HTTP/1.1 408 ")
    assert started == []
    assert not caplog.records


@FORMS
@MIDDLEWARE
def test_the_client_leaves(serve, caplog, sync, mode, middleware) -> None:
    """The handler never runs, and nothing is logged: anyone can do that."""
    app, started = make_app(sync, mode, middleware=middleware)
    with caplog.at_level(logging.WARNING), serve(app, mode=mode) as srv:
        for _ in range(3):
            with connect(srv) as s:
                s.sendall(b"POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 1000000\r\n\r\nabc")
                time.sleep(0.05)
        time.sleep(0.2)
        with connect(srv) as s:
            s.sendall(b"POST /upload HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 3\r\n\r\nabc")
            assert b"\r\n\r\n3 " in rest(s)
    assert len(started) == 1
    assert not caplog.records


@FORMS
def test_the_server_stops(serve, caplog, sync, mode) -> None:
    app, started = make_app(sync, mode)
    timeouts = ServerTimeouts(shutdown_grace=0.2)
    with caplog.at_level(logging.WARNING), serve(app, mode=mode, timeouts=timeouts) as srv:
        s = connect(srv)
        s.sendall(b"POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 1000000\r\n\r\nabc")
        time.sleep(0.1)
        start = time.monotonic()
    assert time.monotonic() - start < 5
    s.close()
    assert started == []
    assert not [r for r in caplog.records if r.exc_info]


# ------------------------------------------------------------------ together with other features


async def test_a_middleware_that_reads_the_body(serve) -> None:
    class Reads(AsyncMiddleware):
        async def __call__(self, request, handler):
            match request.query["read"]:
                case "all":
                    await request.read()
                case "some":
                    assert await request.content.readexactly(3) == b"xxx"
                case "cancelled":
                    with contextlib.suppress(TimeoutError):
                        async with asyncio.timeout(0.05):
                            await request.read()
            return await handler(request)

    app = Application(middlewares=[Reads()])

    @app.post("/", body=COMPLETE)
    async def handler(request: AsyncRequest) -> Response:
        return Response(text=str(len(await request.read())))

    async def body() -> Any:
        for _ in range(5):
            yield b"x" * 100_000
            await asyncio.sleep(0.05)

    with serve(app) as srv:
        async with AsyncClient(base_url=srv.url()) as c:
            for read, size in (("none", 500_000), ("all", 500_000), ("some", 499_997), ("cancelled", 500_000)):
                assert (await c.post(f"/?read={read}", content=body(), timeout=10)).text == str(size), read


@SYNC
@VERSIONS
async def test_a_websocket_on_a_view_does_not_wait_for_an_end(serve, pki, version, mode) -> None:
    app = Application()

    @app.view("/", body=COMPLETE)
    class Both(SyncView):
        def get(self) -> Any:
            ws = self.request.websocket()
            ws.send_text("hello")

        def post(self) -> Response:
            return Response(text=str(len(self.request.read())))

    server, client = setup(version, pki)
    with serve(app, mode=mode, **server) as srv:
        url = srv.url(host="localhost") if server else srv.url()
        async with AsyncClient(config=client) as c:
            async with await c.websocket(url + "/") as ws:
                assert (await asyncio.wait_for(ws.receive(), 5)).data == "hello"
            assert (await c.post(url + "/", content=b"x" * 400_000)).text == "400000"


@FORMS
@pytest.mark.parametrize("touch", ["nothing", "some", "all"])
async def test_a_proxy_response_passes_the_body_on(serve, sync, mode, touch) -> None:
    """The collected body still belongs to the connection, unless a login read a part of it before."""
    upstream = Application()

    @upstream.post("/")
    async def size(request: AsyncRequest) -> Response:
        return Response(text=str(len(await request.read())))

    def reads(request: SyncRequest) -> str:
        if touch == "some":
            request.content.readexactly(3)
        elif touch == "all":
            request.read()
        return "ann"

    app = Application(auth=AuthConfig(principal=USER, verify=reads, challenges=["Test"]))
    with serve(upstream) as up, SyncClient(trust_env=False) as blocking:
        async with AsyncClient(trust_env=False) as client:
            if sync:

                @app.post("/", body=COMPLETE)
                def forward(request: SyncRequest) -> ProxyResponse:
                    return ProxyResponse(blocking, up.url())

            else:

                @app.post("/", body=COMPLETE)
                async def forward_async(request: AsyncRequest) -> ProxyResponse:
                    return ProxyResponse(client, up.url())

            async def body() -> Any:
                for _ in range(4):
                    yield b"x" * 100_000

            with serve(app, mode=mode) as srv:
                for content in (b"x" * 400_000, body()):
                    r = await client.post(srv.url(), content=content)
                    if touch == "some":  # never a part as the whole
                        assert r.status_code == 500
                    else:
                        assert (r.status_code, r.text) == (200, "400000")


@pytest.mark.parametrize("then", ["read", "content", "chunks", "handler", "late"])
async def test_a_middleware_goes_on_after_a_cancelled_wait(serve, then) -> None:
    """The wait goes on without its caller: the next read, or the handler, takes up the whole body."""

    class Impatient(AsyncMiddleware):
        async def __call__(self, request, handler):
            assert not request.content.at_eof()
            with contextlib.suppress(TimeoutError):
                async with asyncio.timeout(0.05):
                    return await handler(request)
            match then:
                case "content":
                    size = len(await request.content.readexactly(500_000))
                case "chunks":
                    size = sum([len(c) async for c in request.iter_chunks()])
                case "handler":
                    return await handler(request)
                case "late":  # the body is complete by now
                    await asyncio.sleep(0.5)
                    size = len(await request.read())
                case _:
                    with contextlib.suppress(TimeoutError):  # cancelled once more
                        async with asyncio.timeout(0.05):
                            await request.read()
                    size = len(await request.read())
            if then in ("content", "chunks"):
                assert await request.content.read() == b""
            return Response(text=str(size))

    app = Application(middlewares=[Impatient()])

    @app.post("/", body=COMPLETE)
    async def handler(request: AsyncRequest) -> Response:
        return Response(text=str(len(await request.read())))

    async def body() -> Any:
        for _ in range(5):
            yield b"x" * 100_000
            await asyncio.sleep(0.05)

    with serve(app) as srv:
        async with AsyncClient(base_url=srv.url()) as c:
            r = await c.post("/", content=body(), timeout=10)
            assert (r.status_code, r.text) == (200, "500000")


async def test_two_reads_after_a_cancelled_wait(serve) -> None:
    """No chunk reaches both: the second finds the end."""

    class Twice(AsyncMiddleware):
        async def __call__(self, request, handler):
            with contextlib.suppress(TimeoutError):
                async with asyncio.timeout(0.05):
                    return await handler(request)
            channel = request._channel
            first, second = await asyncio.gather(channel.read(), channel.read())
            return Response(text=f"{len(first)} {len(second)}")

    app = Application(middlewares=[Twice()])
    app.post("/", body=COMPLETE)(handler)

    async def body() -> Any:
        for _ in range(3):
            yield b"x" * 100_000
            await asyncio.sleep(0.05)

    with serve(app) as srv:
        async with AsyncClient(base_url=srv.url()) as c:
            assert (await c.post("/", content=body(), timeout=10)).text == "300000 0"


@SYNC
@MIDDLEWARE
async def test_a_login_that_reads_a_part(serve, mode, middleware) -> None:
    """The handler reads on where the login stopped, as without ``body=``."""

    def reads(request: SyncRequest) -> str:
        assert request.content.readexactly(3) == b"abc"
        return "ann"

    mw: Any = PassSync() if mode is ExecutionMode.THREADED else PassAsync()
    app = Application(
        middlewares=[mw] if middleware else [], auth=AuthConfig(principal=USER, verify=reads, challenges=["Test"])
    )

    @app.post("/", body=COMPLETE)
    def handler(request: SyncRequest) -> Response:
        body = request.content.read()
        return Response(text=f"{len(body)} {body[:2].decode()}")

    async def body() -> Any:
        yield b"abcde"
        for _ in range(4):
            await asyncio.sleep(0.02)
            yield b"x" * 100_000

    with serve(app, mode=mode) as srv:
        async with AsyncClient(base_url=srv.url()) as c:
            assert (await c.post("/", content=body())).text == "400002 de"
            assert (await c.post("/", content=b"abcde" + b"x" * 400_000)).text == "400002 de"


@pytest.mark.parametrize("middleware", [False, True], ids=["direct", "middleware"])
def test_a_client_that_leaves_cancels_the_wait(serve, caplog, middleware) -> None:
    """``ClientDisconnect.CANCEL``; and a timeout of the server's is still a 408, not a cancellation."""
    app, started = make_app(False, ExecutionMode.AUTO, middleware=middleware)
    timeouts = ServerTimeouts(body_read=0.3)
    with (
        caplog.at_level(logging.WARNING),
        serve(app, client_disconnect=ClientDisconnect.CANCEL, timeouts=timeouts) as srv,
    ):
        head = b"POST /upload HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: "
        with connect(srv) as s:
            s.sendall(head + b"1000000\r\n\r\nabc")
            time.sleep(0.05)
        with connect(srv) as s:
            s.sendall(head + b"1000000\r\n\r\nabc")
            assert rest(s).startswith(b"HTTP/1.1 408 ")
        assert started == []
        with connect(srv) as s:
            s.sendall(head + b"300000\r\n\r\n" + b"x" * 300_000)
            assert b"\r\n\r\n300000 " in rest(s)
    assert not caplog.records


@SYNC
def test_the_current_request_ends_with_the_request(serve, mode) -> None:
    """Also for code that a login started, in a copy of its context."""
    contexts: list[contextvars.Context] = []
    seen: list[bool] = []

    def keeps(request: SyncRequest) -> str:
        contexts.append(contextvars.copy_context())
        return "ann"

    app = Application(auth=AuthConfig(principal=USER, verify=keeps, challenges=["Test"]), request_context=True)

    @app.post("/", body=COMPLETE)
    def handler(request: SyncRequest) -> Response:
        contexts.append(contextvars.copy_context())
        seen.append(current_request() is request)
        return Response(text=str(len(request.read())))

    with serve(app, mode=mode) as srv, connect(srv) as s:
        s.sendall(b"POST / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 300000\r\n\r\n" + b"x" * 300_000)
        assert rest(s).endswith(b"300000")
        time.sleep(0.1)
        assert seen == [True]
        assert len(contexts) == 2
        for ctx in contexts:
            with pytest.raises(RuntimeError, match="no current request"):
                ctx.run(current_request)


@FORMS
@MIDDLEWARE
@LOGIN
def test_a_view_refuses_a_method_before_the_body(serve, sync, mode, middleware, login) -> None:
    mw: Any = PassSync() if mode is ExecutionMode.THREADED else PassAsync()
    auth = AuthConfig(principal=USER, verify=verify, challenges=["Test"])
    app = Application(middlewares=[mw] if middleware else [], auth=auth if login else None)

    if sync:

        @app.view("/", body=COMPLETE)
        class Post(SyncView):
            def post(self) -> Response:
                return Response()

    else:

        @app.view("/", body=COMPLETE)
        class PostAsync(AsyncView):
            async def post(self) -> Response:
                return Response()

    with serve(app, mode=mode) as srv, connect(srv) as s:
        s.sendall(b"PUT / HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 1000000\r\n\r\n")
        assert s.recv(65536).startswith(b"HTTP/1.1 405 ")


@SYNC
def test_a_route_that_changes_during_the_wait(serve, mode) -> None:
    """The request keeps the route it was admitted with."""
    app = Application(runtime_routes=True)

    @app.post("/upload", body=COMPLETE)
    def old(request: SyncRequest) -> Response:
        return Response(text=f"old {len(request.read())}")

    def new(request: SyncRequest) -> Response:
        return Response(text=f"new {len(request.read())}")

    route = app.router._table.resolve("POST", "/upload").route
    assert route is not None
    request = b"POST /upload HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 300000\r\n\r\n"
    with serve(app, mode=mode) as srv:
        with connect(srv) as s:
            s.sendall(request)
            time.sleep(0.1)
            with app.update_routes() as update:
                update.remove(route)
                update.add_route("POST", "/upload", new, body=COMPLETE)
            s.sendall(b"x" * 300_000)
            assert rest(s).endswith(b"old 300000")
        with connect(srv) as s:
            s.sendall(request + b"x" * 300_000)
            assert rest(s).endswith(b"new 300000")


# ------------------------------------------------------------------ setup


def handler(request: SyncRequest) -> Response:
    return Response()


def test_checks() -> None:
    app = Application()
    for register in (
        lambda **o: app.post("/", **o)(handler),
        lambda **o: app.add_route("POST", "/", handler, **o),
    ):
        with pytest.raises(TypeError, match="body must be a BodyDelivery"):
            register(body="complete")
        with pytest.raises(ValueError, match="max_body_size above 0"):
            register(body=COMPLETE, max_body_size=0)
    with pytest.raises(ValueError, match="CONNECT"):
        app.add_route("connect", "/", handler, body=COMPLETE)
    assert len(app.router) == 0


@SYNC
def test_a_server_without_a_limit_needs_one_on_the_route(serve, mode) -> None:
    unlimited = ServerLimits(max_body_size=0)
    app = Application()
    app.post("/files", body=COMPLETE)(handler)
    with (
        pytest.raises(ValueError, match="POST /files; they keep"),
        serve(app, mode=mode, limits=unlimited),
    ):
        pass
    app = Application()
    app.post("/files", body=COMPLETE, max_body_size=10)(handler)
    with serve(app, mode=mode, limits=unlimited):
        pass


def test_many_uploads_at_once(serve) -> None:
    """Threaded mode: the threads that go on with the requests are the server's few."""
    app, started = make_app(True, ExecutionMode.THREADED)
    answers: list[bytes] = []

    def upload(srv: Any) -> None:
        with connect(srv) as s:
            s.sendall(b"POST /upload HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 600000\r\n\r\n")
            for _ in range(6):
                s.sendall(b"x" * 100_000)
                time.sleep(0.01)
            answers.append(rest(s))

    with serve(app, mode=ExecutionMode.THREADED, handler_threads=2) as srv:
        threads = [threading.Thread(target=upload, args=(srv,)) for _ in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    assert len(started) == 20 and all(b"\r\n\r\n600000 " in a for a in answers)
