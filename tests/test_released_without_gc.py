"""A failed operation leaves nothing behind for the garbage collector.

An error refers to the frames it passed. If one of them still refers to the
error (or to the future that holds it), the request, the caller's variables and
the native objects stay until the garbage collector runs. An HTTP/3 server
gives a stream back to its client only when the exchange is released.
"""

from __future__ import annotations

import asyncio
import contextlib
import gc
import logging
import socket
import threading
import time
import weakref
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from dataclasses import replace
from typing import Any, cast

import pytest
from wirehawk import URL, ConnectionClosedError, ProtocolError, WirehawkError
from wirehawk._files import AsyncFileReader, _Queue
from wirehawk._runtime.bridge import LoopBridge
from wirehawk.client import (
    AsyncClient,
    ClientConfig,
    HTTPVersion,
    Limits,
    NativeResolver,
    RetryConfig,
    SyncClient,
    Timeout,
    _dns,
    async_client,
    sync_client,
)
from wirehawk.client._upload import UploadBody
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncStreamResponse,
    ExecutionMode,
    FileResponse,
    HTTP3Config,
    ProxyResponse,
    Response,
    StreamResponse,
    SyncRequest,
    SyncStreamResponse,
)
from wirehawk.web._channel import AsyncChannel
from wirehawk.web.response import _ExecutorFile
from wirehawk.websocket import AsyncWebSocket


class Local:
    """What a handler or caller has in a local variable."""


@pytest.fixture
def no_gc(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    # pytest keeps the log records, and they their errors.
    monkeypatch.setattr(logging.getLogger("wirehawk.web"), "disabled", True)
    gc.collect()
    gc.disable()
    try:
        yield
    finally:
        gc.enable()
        gc.collect()


def released(refs: list[weakref.ref[Any]]) -> bool:
    until = time.monotonic() + 5
    while any(ref() is not None for ref in refs) and time.monotonic() < until:
        time.sleep(0.01)  # other threads may still hold them for a moment
    return bool(refs) and all(ref() is None for ref in refs)


class Handlers:
    """Handlers that go on until their client has left; ``gone()`` waits until their local variables are released."""

    def __init__(self) -> None:
        self.refs: list[weakref.ref[Local]] = []
        self.started = threading.Event()

    def local(self) -> Local:
        local = Local()
        self.refs.append(weakref.ref(local))
        self.started.set()
        return local

    def gone(self) -> bool:
        return released(self.refs)

    def app(self) -> Application:
        app = Application()

        async def write_async(request: AsyncRequest) -> AsyncStreamResponse:
            local = self.local()  # noqa: F841
            resp = AsyncStreamResponse()
            await resp.prepare(request)
            while True:
                await resp.write(b"event")
                await asyncio.sleep(0.01)

        def write_sync(request: SyncRequest) -> SyncStreamResponse:
            local = self.local()  # noqa: F841
            resp = SyncStreamResponse()
            resp.prepare(request)
            while True:
                resp.write(b"event")
                time.sleep(0.01)

        async def read_async(request: AsyncRequest) -> Response:
            local = self.local()  # noqa: F841
            return Response(body=await request.read())

        def read_sync(request: SyncRequest) -> Response:
            local = self.local()  # noqa: F841
            return Response(body=request.read())

        async def send_async(request: AsyncRequest) -> Any:
            local = self.local()  # noqa: F841
            ws = await request.websocket()
            while True:
                await ws.send_text("event")
                await asyncio.sleep(0.01)

        def send_sync(request: SyncRequest) -> Any:
            local = self.local()  # noqa: F841
            ws = request.websocket()
            while True:
                ws.send_text("event")
                time.sleep(0.01)

        for name, handler in list(locals().items()):
            kind, _, form = name.partition("_")
            if form in ("async", "sync"):
                app.router.add_route("POST" if kind == "read" else "GET", f"/{kind}/{form}", handler)
        return app


FORMS = pytest.mark.parametrize("form", ["async", "sync"])
VERSIONS = pytest.mark.parametrize("version", [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2, HTTPVersion.HTTP_3])


@contextmanager
def running(serve, pki, version, handlers, **server):
    app = handlers.app()
    app.config = replace(app.config, http3=HTTP3Config(max_streams_bidi=2))
    h3 = version is HTTPVersion.HTTP_3
    cfg = ClientConfig(
        trust_env=False,
        tls=pki.client_tls(),
        http3=h3,
        http_version=version,
        limits=Limits(max_connections_per_host=1, pool_shards=1),
        timeout=Timeout(10, pool=5),
    )
    with serve(app, tls=pki.server_tls(), http3=h3, **server) as srv:
        yield srv.url(host="localhost"), cfg


@VERSIONS
@FORMS
def test_a_handler_whose_write_fails_is_released(serve, pki, no_gc, version, form):
    handlers = Handlers()
    with running(serve, pki, version, handlers) as (url, cfg), SyncClient(config=cfg) as c:
        with c.stream("GET", f"{url}/write/{form}") as r:
            next(r.iter_bytes())
        assert handlers.gone()


@FORMS
def test_a_handler_whose_read_fails_is_released(serve, no_gc, form):
    handlers = Handlers()
    with serve(handlers.app()) as srv, socket.create_connection(("127.0.0.1", URL.parse(srv.url()).port)) as s:
        s.sendall(f"POST /read/{form} HTTP/1.1\r\nHost: x\r\nContent-Length: 1000000\r\n\r\nabc".encode())
        assert handlers.started.wait(5)
        s.close()
        assert handlers.gone()


@FORMS
def test_a_websocket_handler_whose_send_fails_is_released(serve, no_gc, form):
    handlers = Handlers()
    with serve(handlers.app()) as srv, SyncClient(config=ClientConfig(trust_env=False)) as c:
        ws = c.websocket(srv.url().replace("http", "ws") + f"/send/{form}")
        assert ws.receive_text() == "event"
        ws.abort()
        assert handlers.gone()


@FORMS
def test_http3_streams_that_are_given_up_come_back_at_once(serve, pki, no_gc, form):
    """More of them than the connection takes, next to one that stays open."""
    handlers = Handlers()
    with running(serve, pki, HTTPVersion.HTTP_3, handlers) as (url, cfg), SyncClient(config=cfg) as c:
        with c.stream("GET", f"{url}/write/{form}") as kept:
            next(kept.iter_bytes())
            for _ in range(5):
                with c.stream("GET", f"{url}/write/{form}") as r:
                    next(r.iter_bytes())


def failing_responses(refused_port: int, tmp_path: Any, clients: list[Any]) -> Handlers:
    """Handlers whose response fails in another thread or task: a missing file, an upstream that is down."""
    handlers = Handlers()

    def app() -> Application:
        app = Application()

        def respond(request: Any) -> StreamResponse:
            local = handlers.local()
            request["local"] = local
            if "missing" in request.path:
                return FileResponse(tmp_path / "missing")
            return ProxyResponse(clients["blocking" in request.path], f"http://127.0.0.1:{refused_port}")

        async def respond_async(request: AsyncRequest) -> StreamResponse:
            return respond(request)

        def respond_sync(request: SyncRequest) -> StreamResponse:
            return respond(request)

        app.router.add_route("GET", "/sync/{path:.*}", respond_sync)
        app.router.add_route("GET", "/{path:.*}", respond_async)

        async def start(app: Application) -> None:
            cfg = ClientConfig(trust_env=False)
            clients.extend((AsyncClient(config=cfg), SyncClient(config=cfg)))

        async def close(app: Application) -> None:
            await clients[0].close()
            clients[1].close()

        app.on_startup.append(start)
        app.on_cleanup.append(close)
        return app

    handlers.app = app  # type: ignore[method-assign]
    return handlers


@pytest.mark.parametrize("path", ["missing", "async-client", "blocking-client", "sync/missing", "sync/blocking-client"])
def test_a_response_that_fails_releases_its_request(serve, pki, refused_port, tmp_path, no_gc, path):
    """More of them than the HTTP/3 connection has streams."""
    handlers = failing_responses(refused_port, tmp_path, [])
    status = 404 if "missing" in path else 502
    with (
        running(serve, pki, HTTPVersion.HTTP_3, handlers) as (url, cfg),
        SyncClient(config=cfg) as c,
    ):
        assert [c.get(f"{url}/{path}").status_code for _ in range(5)] == [status] * 5
        assert handlers.gone()


@pytest.mark.parametrize("path", ["async-client", "blocking-client", "sync/blocking-client"])
def test_a_proxied_websocket_that_fails_releases_its_request(serve, refused_port, tmp_path, no_gc, path):
    handlers = failing_responses(refused_port, tmp_path, [])
    with serve(handlers.app()) as srv, SyncClient(config=ClientConfig(trust_env=False)) as c:
        with pytest.raises(WirehawkError):
            c.websocket(f"{srv.url()}/{path}".replace("http", "ws", 1))
        assert handlers.gone()


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_an_async_hook_that_fails_releases_the_request_of_a_sync_handler(serve, pki, no_gc, mode):
    """More of them than the HTTP/3 connection has streams."""
    handlers, app = Handlers(), Application()

    def handler(request: SyncRequest) -> Response:
        request["local"] = handlers.local()
        return Response()

    async def hook(request: Any, response: Any) -> None:
        raise ValueError("a bug in the hook")

    app.router.add_route("GET", "/", handler)
    app.on_response_prepare.append(hook)
    handlers.app = lambda: app  # type: ignore[method-assign]
    with running(serve, pki, HTTPVersion.HTTP_3, handlers, mode=mode) as (url, cfg), SyncClient(config=cfg) as c:
        for _ in range(5):
            with pytest.raises(ProtocolError):  # nothing is sent after a hook that failed
                c.get(url)
        assert handlers.gone()


async def test_a_file_that_cannot_be_read_leaves_no_error(no_gc):
    class Broken:
        def read(self, size: int) -> bytes:
            raise ConnectionClosedError("the network file system is gone")

    file: Any = Broken()
    readable, writable = socket.socketpair()
    writable.send(b"x")
    loop = asyncio.get_running_loop()
    assert await drop_async(lambda: AsyncFileReader(file).read(10))
    assert await drop_async(lambda: _ExecutorFile(loop, file).read(10))

    class Ring:
        """Tells of the failure once the event loop looks."""

        fd = readable.fileno()
        fronts = iter([-1, 0])

        def front(self) -> int:
            return next(self.fronts)

        def finish(self) -> bytes:
            raise ConnectionClosedError("the network file system is gone")

    assert await drop_async(lambda: _Queue(cast(Any, Ring())).completion(0))
    readable.close()
    writable.close()


def drop_sync(call: Callable[[], Any]) -> bool:
    """Whether a caller's local variables are released once it dealt with the error of ``call``."""
    refs: list[weakref.ref[Local]] = []

    def caller() -> None:
        local = Local()
        refs.append(weakref.ref(local))
        call()

    try:
        caller()
    except WirehawkError:
        pass
    else:
        pytest.fail("no error")
    return released(refs)


async def drop_async(call: Callable[[], Awaitable[Any]]) -> bool:
    refs: list[weakref.ref[Local]] = []

    async def caller() -> None:
        local = Local()
        refs.append(weakref.ref(local))
        await call()

    try:
        await caller()
    except WirehawkError:
        pass
    else:
        pytest.fail("no error")
    await asyncio.sleep(0)  # the loop still runs the callback of the operation's future
    return released(refs)


RETRIES = pytest.mark.parametrize("retries", [0, 2])


def refused(port: int, retries: int) -> tuple[str, ClientConfig]:
    cfg = ClientConfig(trust_env=False, retries=RetryConfig(connect_retries=retries, backoff_factor=0.001))
    return f"http://127.0.0.1:{port}/", cfg


@RETRIES
def test_a_refused_connection_leaves_no_error_sync(refused_port, no_gc, retries):
    url, cfg = refused(refused_port, retries)
    with SyncClient(config=cfg) as c:
        assert drop_sync(lambda: c.get(url))
        assert drop_sync(lambda: c.post(url, content=iter([b"x"])))
        assert drop_sync(lambda: c.websocket(url))


@RETRIES
async def test_a_refused_connection_leaves_no_error_async(refused_port, no_gc, retries):
    url, cfg = refused(refused_port, retries)
    async with AsyncClient(config=cfg) as c:
        assert await drop_async(lambda: c.get(url))
        assert await drop_async(lambda: c.post(url, content=iter([b"x"])))
        assert await drop_async(lambda: c.websocket(url))


RESOLVERS = pytest.mark.parametrize("own", [False, True], ids=["system", "own"])


#: With a total timeout, that one ends the retries.
LOOKUPS = pytest.mark.parametrize(("retries", "total"), [(0, None), (2, None), (1000, 0.2)])


def unresolved(monkeypatch: pytest.MonkeyPatch, own: bool, retries: int, total: float | None) -> ClientConfig:
    def fail(host: str, port: int = 0) -> Any:
        raise OSError("no such host")

    for module in (sync_client, async_client):
        monkeypatch.setattr(module, "system_resolver", _dns.SystemResolver(fail))
    return ClientConfig(
        trust_env=False,
        resolver=fail if own else None,
        address_filter=lambda host, address, port: True,
        retries=RetryConfig(connect_retries=retries, backoff_factor=0.001),
        timeout=Timeout(5, total=total),
    )


@LOOKUPS
@RESOLVERS
def test_a_failed_lookup_leaves_no_error_sync(monkeypatch, no_gc, own, retries, total):
    with SyncClient(config=unresolved(monkeypatch, own, retries, total)) as c:
        assert drop_sync(lambda: c.get("http://nowhere.test/"))


@LOOKUPS
@RESOLVERS
async def test_a_failed_lookup_leaves_no_error_async(monkeypatch, no_gc, own, retries, total):
    async with AsyncClient(config=unresolved(monkeypatch, own, retries, total)) as c:
        assert await drop_async(lambda: c.get("http://nowhere.test/"))


@pytest.fixture
def silent_nameserver() -> Iterator[ClientConfig]:
    """The configuration of a client that asks it."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        yield ClientConfig(
            trust_env=False,
            resolver=NativeResolver(nameservers=[f"127.0.0.1:{s.getsockname()[1]}"], timeout=0.05, tries=1),
            address_filter=lambda host, address, port: True,
        )


def test_a_failed_native_lookup_leaves_no_error_sync(silent_nameserver, no_gc):
    with SyncClient(config=silent_nameserver) as c:
        assert drop_sync(lambda: c.get("http://nowhere.test/"))


async def test_a_failed_native_lookup_leaves_no_error_async(silent_nameserver, no_gc):
    async with AsyncClient(config=silent_nameserver) as c:
        assert await drop_async(lambda: c.get("http://nowhere.test/"))


class Body:
    """A request body. The client's frames hold it, also where the caller's are not reachable from them."""

    def __iter__(self) -> Iterator[bytes]:
        yield b"x"


def flaky(fails: int) -> ClientConfig:
    """The host is found only after so many lookups."""
    left = fails

    def resolve(host: str, port: int = 0) -> list[str]:
        nonlocal left
        left -= 1
        if left >= 0:
            raise OSError("no such host")
        return ["127.0.0.1"]

    return ClientConfig(trust_env=False, resolver=resolve, retries=RetryConfig(connect_retries=2, backoff_factor=0.001))


#: Lookups that fail: a retry succeeds, or none does.
FAILS = pytest.mark.parametrize("fails", [1, 3])


def answering() -> Application:
    app = Application()

    @app.post("/")
    def answer(request: SyncRequest) -> Response:
        return Response(body=request.read())

    return app


@FAILS
def test_retries_let_go_of_the_request_sync(serve, no_gc, fails):
    refs: list[weakref.ref[Any]] = []

    def call(c: SyncClient, url: str) -> None:
        body = Body()
        refs.append(weakref.ref(body))
        assert c.post(url, content=body).content == b"x"

    with serve(answering()) as srv, SyncClient(config=flaky(fails)) as c:
        with pytest.raises(WirehawkError) if fails == 3 else contextlib.nullcontext():
            call(c, srv.url(host="name.test"))
        assert released(refs)


@FAILS
async def test_retries_let_go_of_the_request_async(serve, no_gc, fails):
    refs: list[weakref.ref[Any]] = []

    async def call(c: AsyncClient, url: str) -> None:
        body = Body()
        refs.append(weakref.ref(body))
        assert (await c.post(url, content=body)).content == b"x"

    with serve(answering()) as srv:
        async with AsyncClient(config=flaky(fails)) as c:
            with pytest.raises(WirehawkError) if fails == 3 else contextlib.nullcontext():
                await call(c, srv.url(host="name.test"))
            await asyncio.sleep(0)
            assert released(refs)


@contextmanager
def breaking() -> Iterator[int]:
    """A server that ends every connection in the middle of a response body."""
    stopping = threading.Event()
    with socket.create_server(("127.0.0.1", 0)) as listener:

        def run() -> None:
            while True:
                s, _ = listener.accept()
                with s:
                    if stopping.is_set():
                        return
                    s.recv(65536)
                    s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc")

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        try:
            yield listener.getsockname()[1]
        finally:
            stopping.set()
            socket.create_connection(listener.getsockname()).close()  # macOS can't shut a listener down
            thread.join(5)


def test_a_body_that_breaks_off_leaves_no_error_sync(no_gc):
    with breaking() as port, SyncClient(config=ClientConfig(trust_env=False)) as c:

        def read() -> None:
            with c.stream("GET", f"http://127.0.0.1:{port}/") as r:
                for _ in r.iter_bytes():
                    pass

        assert drop_sync(read)


async def test_a_body_that_breaks_off_leaves_no_error_async(no_gc):
    with breaking() as port:
        async with AsyncClient(config=ClientConfig(trust_env=False)) as c:

            async def read() -> None:
                async with c.stream("GET", f"http://127.0.0.1:{port}/") as r:
                    async for _ in r.iter_bytes():
                        pass

            assert await drop_async(read)


class FailingNative:
    """An exchange or WebSocket whose operations all fail."""

    closed = False
    version = "2"

    def take(self) -> None:
        """No message waits already."""

    def try_send(self, *args: Any) -> bool:
        return False

    def __getattr__(self, name: str) -> Callable[..., bool]:
        def operation(*args: Any, **kwargs: Any) -> bool:
            for arg in args:
                if isinstance(arg, asyncio.Future):
                    arg.get_loop().call_soon(arg.set_exception, ConnectionClosedError("connection closed"))
            return True

        return operation


OPERATIONS: dict[str, Callable[[AsyncChannel, AsyncWebSocket], Awaitable[Any]]] = {
    "read": lambda channel, ws: channel.read(),
    "start": lambda channel, ws: channel.start(200, []),
    "write": lambda channel, ws: channel.write(b"x"),
    "finish": lambda channel, ws: channel.finish(),
    "respond_file": lambda channel, ws: channel.respond_file(200, [], cast(Any, None)),
    "relay": lambda channel, ws: channel.relay(200, [], cast(Any, None)),
    "accept_websocket": lambda channel, ws: channel.accept_websocket([], cast(Any, None)),
    "ws_receive": lambda channel, ws: ws.receive(),
    "ws_receive_timeout": lambda channel, ws: ws.receive(timeout=5),
    "ws_send": lambda channel, ws: ws.send_text("x"),
    "ws_close": lambda channel, ws: ws.close(),
}


async def test_a_concurrent_read_leaves_no_error(no_gc):
    bridge = LoopBridge.current()
    native: Any = FailingNative()
    channel, ws = AsyncChannel(native, bridge), AsyncWebSocket(native, bridge)
    channel._reading = ws._waiting = True  # another task waits already
    assert await drop_async(channel.read)
    assert await drop_async(ws.receive)


@pytest.mark.parametrize("operation", OPERATIONS.values(), ids=OPERATIONS)
async def test_every_awaited_operation_lets_go_of_its_error(no_gc, operation):
    """The blocking classes wait in native code: no future holds their errors."""
    bridge = LoopBridge.current()
    native: Any = FailingNative()
    channel, ws = AsyncChannel(native, bridge), AsyncWebSocket(native, bridge)
    assert await drop_async(lambda: operation(channel, ws))


async def test_an_upload_cancelled_again_while_its_source_ends_lets_go_of_its_error(no_gc):
    ending, end = asyncio.Event(), asyncio.Event()

    class Body(UploadBody):
        async def produce(self, *args: Any) -> None:
            try:
                await asyncio.sleep(10)
            except asyncio.CancelledError:
                ending.set()
                await end.wait()  # a clean-up that takes its time

    refs: list[weakref.ref[Any]] = []

    async def caller(response: asyncio.Future[Any]) -> None:
        body = Body(iter([b"x"]))
        refs.append(weakref.ref(body))
        try:
            await body.exchange(cast(Any, None), LoopBridge.current(), response, None)
        finally:
            del response  # as the client does

    response = asyncio.get_running_loop().create_future()
    task = asyncio.create_task(caller(response))
    response.set_exception(ConnectionClosedError("connection closed"))
    del response
    async with asyncio.timeout(5):
        await ending.wait()
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task
    del task
    end.set()
    await asyncio.sleep(0.05)
    assert released(refs)


async def test_a_close_without_a_loop_still_ends_the_websocket(serve):
    app = Application()

    @app.websocket("/")
    async def ws(request: AsyncRequest) -> None:
        async for _ in await request.websocket():
            pass

    class Gone:
        native = None

        @property
        def loop(self) -> Any:
            raise RuntimeError("the bridge's event loop was garbage-collected")

    with serve(app) as srv:
        async with AsyncClient(config=ClientConfig(trust_env=False)) as c:
            session = await c.websocket(srv.url().replace("http", "ws") + "/")
            session._bridge = cast(Any, Gone())
            with pytest.raises(RuntimeError, match="garbage-collected"):
                await session.close()
            assert not c._sockets
