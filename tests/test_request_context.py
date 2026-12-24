"""``current_request()``: the request of the running code, in both execution modes."""

from __future__ import annotations

import asyncio
import contextvars
import logging
import threading
import weakref
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

import pytest
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient
from wirehawk.exceptions import WirehawkError
from wirehawk.web import (
    AccessLogConfig,
    Application,
    AsyncRequest,
    AsyncServer,
    AsyncStreamResponse,
    AsyncWebSocket,
    AuthConfig,
    ExecutionMode,
    HTTPForbidden,
    ListenConfig,
    Request,
    RequestKey,
    Response,
    ServerConfig,
    ServerTimeouts,
    StreamResponse,
    SyncRequest,
    SyncStreamResponse,
    SyncWebSocket,
    current_request,
)

AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)
H2 = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_2)
WAIT = 10


@dataclass(frozen=True)
class Form:
    mode: ExecutionMode
    is_async: bool
    middleware: bool


FORMS = [
    pytest.param(Form(AUTO, True, False), id="auto-async"),
    pytest.param(Form(AUTO, True, True), id="auto-async-middleware"),
    pytest.param(Form(AUTO, False, False), id="auto-sync"),
    pytest.param(Form(AUTO, False, True), id="auto-sync-middleware"),
    pytest.param(Form(THREADED, False, False), id="threaded"),
    pytest.param(Form(THREADED, False, True), id="threaded-middleware"),
]
forms = pytest.mark.parametrize("form", FORMS)


async def pass_async(request: AsyncRequest, handler: Callable[..., Any]) -> StreamResponse:
    assert current_request() is request
    try:
        return await handler(request)
    finally:
        assert current_request() is request  # not the view of a plain handler


def pass_sync(request: SyncRequest, handler: Callable[..., Any]) -> StreamResponse:
    assert current_request() is request
    try:
        return handler(request)
    finally:
        assert current_request() is request


def make_app(form: Form, run: Callable[[Request], Any], **options: Any) -> Application:
    middlewares = [pass_sync if form.mode is THREADED else pass_async] if form.middleware else []
    app = Application(middlewares=middlewares, **{"request_context": True, **options})

    async def handle_async(request: AsyncRequest) -> Any:
        return run(request)

    def handle_sync(request: SyncRequest) -> Any:
        return run(request)

    app.get("/{name}")(handle_async if form.is_async else handle_sync)
    return app


def no_request() -> bool:
    try:
        current_request()
    except RuntimeError:
        return True
    return False


# ------------------------------------------------------------------ inside a request
@forms
def test_the_handler_finds_its_own_request(serve, form):
    def run(request: Request) -> Response:
        assert current_request() is request
        assert isinstance(request, AsyncRequest if form.is_async else SyncRequest)
        return Response(text=current_request().match_info["name"])

    with serve(make_app(form, run), mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert [c.get(f"{srv.url()}/{name}").text for name in ("a", "b")] == ["a", "b"]


@pytest.mark.parametrize("mode", [AUTO, THREADED])
@pytest.mark.parametrize("async_auth", [True, False])
@pytest.mark.parametrize("async_handler", [True, False])
def test_the_guard_finds_the_request(serve, mode, async_auth, async_handler):
    if mode is THREADED and (async_auth or async_handler):
        pytest.skip("threaded mode takes plain functions only")

    def name(request: Request) -> str:
        assert current_request() is request
        return request.match_info["name"]

    async def verify(request: AsyncRequest) -> str:
        return name(request)

    async def authorize(request: AsyncRequest, user: str, permissions: frozenset[str]) -> bool:
        return name(request) == "ann"

    async def show(request: AsyncRequest) -> Response:
        return Response(text=name(request))

    auth: AuthConfig[str] = AuthConfig(
        principal=RequestKey("user", str),
        verify=verify if async_auth else name,
        authorize=authorize if async_auth else lambda request, user, permissions: name(request) == "ann",
        challenges=["Bearer"],
    )
    app = Application(auth=auth, request_context=True)
    app.get("/{name}", permissions=["read"])(show if async_handler else lambda request: Response(text=name(request)))
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/ann").text == "ann"
        assert c.get(srv.url() + "/bob").status_code == 403


@pytest.mark.parametrize("async_hook", [True, False])
@forms
def test_response_hooks_find_the_request(serve, form, async_hook):
    def mark(request: Request, response: StreamResponse) -> None:
        assert current_request() is request
        response.headers["X-Path"] = current_request().path

    async def mark_async(request: Request, response: StreamResponse) -> None:
        mark(request, response)

    app = make_app(form, lambda request: Response(text="ok"))
    app.on_response_prepare.append(mark_async if async_hook else mark)
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/a").headers["x-path"] == "/a"
        missing = c.get(srv.url() + "/no/route")  # answered by the server itself
        assert (missing.status_code, missing.headers["x-path"]) == (404, "/no/route")


@forms
def test_streamed_content_finds_the_request(serve, form):
    def produce():
        yield current_request().match_info["name"].encode()

    app = make_app(form, lambda request: StreamResponse(content=produce()))
    with serve(app, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/a").text == "a"


@pytest.mark.parametrize("form", ["async", "sync", "threaded"])
def test_websocket_handlers_find_the_handshake(serve, form):
    app = Application(request_context=True)

    async def echo_async(request: AsyncRequest) -> AsyncWebSocket:
        ws = await request.websocket()
        async for _ in ws:
            await ws.send_text(current_request().match_info["name"])
        return ws

    def echo_sync(request: SyncRequest) -> SyncWebSocket:
        ws = request.websocket()
        for _ in ws:
            ws.send_text(current_request().match_info["name"])
        return ws

    app.websocket("/{name}")(echo_async if form == "async" else echo_sync)
    with (
        serve(app, mode=THREADED if form == "threaded" else AUTO) as srv,
        SyncClient(config=CFG) as c,
        c.websocket(srv.url().replace("http", "ws") + "/a") as ws,
    ):
        for _ in range(2):
            ws.send_text("?")
            assert ws.receive().data == "a"


# ------------------------------------------------------------------ isolation
@forms
def test_concurrent_requests_are_isolated(serve, form):
    names = [str(i) for i in range(4)]
    threads = threading.Barrier(len(names))
    tasks = asyncio.Barrier(len(names))

    def seen(request: Request) -> Response:
        assert current_request() is request
        return Response(text=current_request().match_info["name"])

    app = make_app(form, seen)

    async def meet_async(request: AsyncRequest) -> Response:
        seen(request)
        async with asyncio.timeout(WAIT):
            await tasks.wait()  # all of them are inside a handler now
        return seen(request)

    def meet_sync(request: SyncRequest) -> Response:
        seen(request)
        threads.wait(WAIT)
        return seen(request)

    app.get("/meet/{name}")(meet_async if form.is_async else meet_sync)
    with (
        serve(app, mode=form.mode, handler_threads=len(names)) as srv,
        SyncClient(config=CFG) as c,
        ThreadPoolExecutor(len(names)) as pool,
    ):
        for _ in range(3):  # on the same threads again
            assert list(pool.map(lambda name: c.get(f"{srv.url()}/meet/{name}").text, names)) == names


@forms
def test_nothing_is_left_after_an_exception(serve, form):
    contexts: list[contextvars.Context] = []

    def run(request: Request) -> Response:
        contexts.append(contextvars.copy_context())
        assert current_request() is request
        name = request.match_info["name"]
        if name == "error":
            raise ValueError("no")
        if name == "http":
            raise HTTPForbidden()
        return Response(text=name)

    # One thread: every request meets what the one before it left behind.
    with serve(make_app(form, run), mode=form.mode, handler_threads=1) as srv, SyncClient(config=CFG) as c:
        got = [c.get(f"{srv.url()}/{name}").status_code for name in ("error", "http", "ok", "error", "ok")]
    assert got == [500, 403, 200, 500, 200]
    assert all(ctx.run(no_request) for ctx in contexts)


@forms
def test_error_records_belong_to_the_request(serve, form):
    paths: list[str] = []

    class Handler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            if record.levelno == logging.ERROR:
                paths.append(current_request().path)

    def run(request: Request) -> Response:
        raise ValueError("no")

    logger, handler = logging.getLogger("wirehawk.web"), Handler()
    logger.addHandler(handler)
    try:
        with serve(make_app(form, run), mode=form.mode) as srv, SyncClient(config=CFG) as c:
            assert c.get(srv.url() + "/a").status_code == 500
    finally:
        logger.removeHandler(handler)
    assert paths == ["/a"]


# ------------------------------------------------------------------ the end of a request
@pytest.mark.parametrize("version", [CFG, H2], ids=["h1", "h2"])
@forms
def test_the_request_is_over_for_the_access_log(serve, form, version, caplog):
    caplog.set_level(logging.INFO, AccessLogConfig().logger)
    seen: list[bool] = []

    def line(request: Request, response: StreamResponse | None, duration: float) -> str:
        seen.append(no_request())
        return "line"

    app = make_app(form, lambda request: Response(text="ok"))
    log = AccessLogConfig(enabled=True, formatter=line)
    with serve(app, mode=form.mode, access_log=log) as srv, SyncClient(config=version) as c:
        assert c.get(srv.url() + "/a").http_version == ("HTTP/2" if version is H2 else "HTTP/1.1")
    assert seen == [True]


@forms
def test_a_context_that_outlives_the_request_does_not_keep_it(serve, form):
    contexts: list[contextvars.Context] = []
    refs: list[weakref.ref[Any]] = []

    class Marker:
        pass

    def run(request: Request) -> Response:
        request["marker"] = marker = Marker()
        refs.append(weakref.ref(marker))
        contexts.append(contextvars.copy_context())
        return Response(text="ok")

    with serve(make_app(form, run), mode=form.mode) as srv, SyncClient(config=CFG) as c:
        c.get(srv.url() + "/a")
    assert contexts[0].run(no_request)
    assert refs[0]() is None


async def test_background_tasks_lose_the_request_when_it_ends():
    go = asyncio.Event()
    tasks: list[asyncio.Task[tuple[str, bool]]] = []
    app = Application(request_context=True)

    async def background(started: asyncio.Event) -> tuple[str, bool]:
        path = current_request().path  # still running
        started.set()
        await go.wait()
        return path, no_request()

    @app.get("/{name}")
    async def handle(request: AsyncRequest) -> Response:
        started = asyncio.Event()
        tasks.append(asyncio.create_task(background(started)))
        await started.wait()
        assert (await asyncio.to_thread(current_request)) is request
        return Response(text="ok")

    async with running(app) as url, AsyncClient(config=CFG) as c:
        await c.get(url + "/a")
        await c.get(url + "/b")
        go.set()
        async with asyncio.timeout(WAIT):
            assert await asyncio.gather(*tasks) == [("/a", True), ("/b", True)]


class running:
    """An AsyncServer on the test's loop."""

    def __init__(self, app: Application, *, shutdown_grace: float = 10) -> None:
        config = ServerConfig(
            listen=(ListenConfig(host="127.0.0.1", port=0),), timeouts=ServerTimeouts(shutdown_grace=shutdown_grace)
        )
        self.server = AsyncServer(app, config)

    async def __aenter__(self) -> str:
        await self.server.start()
        return f"http://127.0.0.1:{self.server.addresses[0].port}"

    async def __aexit__(self, *exc: object) -> None:
        await self.server.stop()


async def test_a_cancelled_async_handler_keeps_its_request_until_the_end():
    entered, cleaned = asyncio.Event(), []
    contexts: list[contextvars.Context] = []
    app = Application(request_context=True)

    @app.get("/{name}")
    async def handle(request: AsyncRequest) -> Response:
        contexts.append(contextvars.copy_context())
        task = asyncio.current_task()
        assert task is not None
        entered.set()
        try:
            asyncio.get_running_loop().call_soon(task.cancel)
            await asyncio.Event().wait()
        finally:
            cleaned.append(current_request() is request)
        raise AssertionError("not reached")

    async with running(app) as url, AsyncClient(config=CFG) as c:
        with pytest.raises(WirehawkError):
            await c.get(url + "/a")
    assert entered.is_set()
    assert cleaned == [True]
    assert contexts[0].run(no_request)


async def test_a_plain_handler_outlives_its_cancelled_request():
    """A thread cannot be cancelled: its code keeps the request it was called with."""
    entered, go, done = threading.Event(), threading.Event(), threading.Event()
    seen: list[bool] = []
    contexts: list[contextvars.Context] = []
    ended = asyncio.Event()

    async def cancel(request: AsyncRequest, handler: Callable[..., Any]) -> StreamResponse:
        contexts.append(contextvars.copy_context())
        task = asyncio.current_task()
        assert task is not None
        task.add_done_callback(lambda _: ended.set())
        call = asyncio.ensure_future(handler(request))
        await asyncio.to_thread(entered.wait, WAIT)
        call.cancel()
        return await call

    app = Application(middlewares=[cancel], request_context=True)

    @app.get("/{name}")
    def handle(request: SyncRequest) -> Response:
        contexts.append(contextvars.copy_context())
        entered.set()
        go.wait(WAIT)
        seen.append(current_request() is request)
        done.set()
        return Response(text="ok")

    async with running(app) as url, AsyncClient(config=CFG) as c:
        try:
            with pytest.raises(WirehawkError):
                await c.get(url + "/a")
            async with asyncio.timeout(WAIT):
                await ended.wait()
            assert contexts[0].run(no_request)
        finally:
            go.set()
        assert await asyncio.to_thread(done.wait, WAIT)
    assert seen == [True]
    assert all(ctx.run(no_request) for ctx in contexts)


async def test_shutdown_ends_the_context():
    entered = asyncio.Event()
    contexts: list[contextvars.Context] = []
    seen: list[bool] = []
    app = Application(request_context=True)

    @app.get("/{name}")
    async def handle(request: AsyncRequest) -> StreamResponse:
        contexts.append(contextvars.copy_context())
        response = AsyncStreamResponse()
        await response.prepare(request)
        entered.set()
        try:
            await asyncio.Event().wait()
        finally:
            seen.append(current_request() is request)
        return response

    server = running(app, shutdown_grace=0.05)
    url = await server.__aenter__()
    async with AsyncClient(config=CFG) as c:
        call = asyncio.ensure_future(c.get(url + "/a"))
        await entered.wait()
        await server.__aexit__()
        await asyncio.gather(call, return_exceptions=True)
    assert seen == [True]
    assert contexts[0].run(no_request)


# ------------------------------------------------------------------ outside a request
def test_outside_a_request():
    with pytest.raises(RuntimeError, match=r"no current request.*request_context=True"):
        current_request()


@pytest.mark.parametrize("mode", [AUTO, THREADED])
def test_lifecycle_hooks_have_no_request(serve, mode):
    seen: list[bool] = []
    app = make_app(Form(mode, False, False), lambda request: Response(text="ok"))
    for hooks in (app.on_startup, app.on_shutdown, app.on_cleanup):
        hooks.append(lambda app: seen.append(no_request()))
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        c.get(srv.url() + "/a")
    assert seen == [True] * 3


@forms
def test_off_by_default(serve, form):
    app = make_app(Form(form.mode, form.is_async, False), lambda request: Response(text=str(no_request())))
    off = Application()
    assert (app.request_context, off.request_context) == (True, False)
    for route in app.router:
        off.add_route(route.method, route.path, route.handler)
    with serve(off, mode=form.mode) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/a").text == "True"


def test_the_option_is_checked():
    with pytest.raises(TypeError, match="request_context must be a bool, got str"):
        Application(request_context="yes")  # type: ignore[arg-type]


def test_a_blocking_stream_finds_the_request(serve):
    app = Application(request_context=True)

    @app.get("/{name}")
    def handle(request: SyncRequest) -> StreamResponse:
        response = SyncStreamResponse()
        response.prepare(request)
        response.write(current_request().path.encode())
        response.write_eof()
        return response

    with serve(app) as srv, SyncClient(config=CFG) as c:
        assert c.get(srv.url() + "/a").text == "/a"
