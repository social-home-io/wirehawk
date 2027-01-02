"""``request.respond(response)``: the client gets its response while the handler goes on.

In both forms, in both execution modes and for every kind of response.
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
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.exceptions import (
    ConnectionClosedError,
    InvalidRequestError,
    WebSocketHandshakeError,
    WirehawkError,
)
from wirehawk.testing import make_mocked_async_request, make_mocked_sync_request
from wirehawk.web import (
    AccessLogConfig,
    Application,
    AsyncRequest,
    AsyncStreamResponse,
    ClientDisconnect,
    ExecutionMode,
    FileResponse,
    ProxyResponse,
    Request,
    Response,
    ServerLimits,
    ServerTimeouts,
    StreamResponse,
    SyncRequest,
    SyncStreamResponse,
)
from wirehawk.web._channel import AsyncChannel

#: ``async def``, ``def``, ``def`` behind an async middleware, threaded mode.
FORMS = ["async", "def", "behind", "threaded"]
VERSIONS = ["h1", "h2", "h3"]
HOLD = 5.0  # longer than any test waits for a response


@pytest.fixture(params=FORMS)
def form(request: pytest.FixtureRequest) -> str:
    return str(request.param)


class Steps:
    """Lets the test and the rest of a handler wait for each other."""

    def __init__(self) -> None:
        self.go_on = threading.Event()
        self.over = threading.Event()
        self.errors: list[BaseException] = []


async def passing(request: AsyncRequest, handler: Any) -> StreamResponse:
    result: StreamResponse = await handler(request)
    return result


def add(
    app: Application,
    form: str,
    path: str,
    make: Callable[[Request], StreamResponse],
    steps: Steps,
    *,
    after: Callable[[Request, StreamResponse], StreamResponse] = lambda _request, response: response,
) -> None:
    """A handler that responds with ``make(request)``, waits for ``steps.go_on`` and returns ``after(...)``."""
    if form == "async":

        async def handler(request: AsyncRequest) -> StreamResponse:
            response = make(request)
            try:
                await request.respond(response)
            except Exception as exc:
                steps.errors.append(exc)
                raise
            try:
                await asyncio.to_thread(steps.go_on.wait, HOLD)
                return after(request, response)
            finally:
                steps.over.set()

        app.get(path)(handler)
        return

    def sync_handler(request: SyncRequest) -> StreamResponse:
        response = make(request)
        try:
            request.respond(response)
        except Exception as exc:
            steps.errors.append(exc)
            raise
        try:
            steps.go_on.wait(HOLD)
            return after(request, response)
        finally:
            steps.over.set()

    app.get(path)(sync_handler)


def application(form: str) -> Application:
    return Application(middlewares=[passing] if form == "behind" else [])


def start(serve: Any, pki: Any, app: Application, form: str, version: str = "h1", **config: Any) -> Any:
    h3 = version == "h3"
    config.setdefault("access_log", AccessLogConfig(enabled=True))
    mode = ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO
    return serve(app, tls=pki.server_tls() if h3 else None, http3=h3, mode=mode, **config)


def client(pki: Any, version: str = "h1") -> SyncClient:
    versions = {"h1": HTTPVersion.HTTP_1_1, "h2": HTTPVersion.HTTP_2, "h3": HTTPVersion.HTTP_3}
    return SyncClient(
        config=ClientConfig(
            trust_env=False, tls=pki.client_tls(), http3=version == "h3", http_version=versions[version]
        )
    )


def access_lines(caplog: pytest.LogCaptureFixture, count: int = 1) -> list[str]:
    deadline = time.monotonic() + HOLD
    while True:
        lines = [r.getMessage() for r in caplog.records if r.name == "wirehawk.access"]
        if len(lines) >= count or time.monotonic() > deadline:
            return lines
        time.sleep(0.01)


def errors_logged(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("kind", ["response", "stream", "file"])
def test_the_client_has_the_response_while_the_handler_goes_on(
    serve: Any, pki: Any, form: str, version: str, kind: str, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="wirehawk.access")
    (tmp_path / "file").write_bytes(b"the body")
    make: dict[str, Callable[[Request], StreamResponse]] = {
        "response": lambda _: Response(body=b"the body", status=201),
        "stream": lambda _: StreamResponse(content=iter([b"the ", b"body"]), status=201),
        "file": lambda _: FileResponse(tmp_path / "file", status=201),
    }
    steps, app = Steps(), application(form)
    add(app, form, "/", make[kind], steps)
    with start(serve, pki, app, form, version) as srv, client(pki, version) as c:
        answer = c.get(srv.url())
        assert not steps.over.is_set()
        assert (answer.status_code, answer.content) == (201, b"the body")
        assert access_lines(caplog, 0) == []  # the exchange is not over yet
        steps.go_on.set()
        assert steps.over.wait(HOLD)
    (line,) = access_lines(caplog)
    assert " 201 " in line
    assert errors_logged(caplog) == []


def test_the_connection_serves_the_next_request_meanwhile(serve: Any, pki: Any, form: str) -> None:
    steps, app = Steps(), application(form)
    add(app, form, "/", lambda _: Response(text="first"), steps)
    app.get("/next")(lambda request: Response(text="next"))
    with (
        start(serve, pki, app, form) as srv,
        socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=HOLD / 2) as sock,
    ):
        sock.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        assert sock.recv(4096).endswith(b"first")
        sock.sendall(b"GET /next HTTP/1.1\r\nHost: x\r\n\r\n")
        assert sock.recv(4096).endswith(b"next")
        assert not steps.over.is_set()
        steps.go_on.set()
        assert steps.over.wait(HOLD)


def test_an_error_afterwards_is_logged_and_changes_nothing_for_the_client(
    serve: Any, pki: Any, form: str, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="wirehawk.access")

    def fail(_request: Request, _response: StreamResponse) -> StreamResponse:
        raise RuntimeError("the task after the response")

    steps, app = Steps(), application(form)
    steps.go_on.set()
    add(app, form, "/", lambda _: Response(text="fine"), steps, after=fail)
    with start(serve, pki, app, form) as srv, client(pki) as c:
        for _ in range(2):  # the connection stays as well
            assert c.get(srv.url()).text == "fine"
    lines = access_lines(caplog, 2)
    assert [" 200 " in line for line in lines] == [True, True]
    assert len(errors_logged(caplog)) == 2


def test_another_response_afterwards_is_dropped(
    serve: Any, pki: Any, form: str, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="wirehawk.access")
    steps, app = Steps(), application(form)
    steps.go_on.set()
    add(app, form, "/", lambda _: Response(text="fine"), steps, after=lambda *_: Response(status=404))
    with start(serve, pki, app, form) as srv, client(pki) as c:
        assert c.get(srv.url()).text == "fine"
        assert c.get(srv.url()).text == "fine"
    assert [" 200 " in line for line in access_lines(caplog, 2)] == [True, True]


def test_the_hooks_run_once(serve: Any, pki: Any, form: str) -> None:
    calls: list[int] = []
    steps, app = Steps(), application(form)
    steps.go_on.set()

    def hook(_request: Request, response: StreamResponse) -> None:
        calls.append(response.status)
        response.headers["X-Hook"] = "ran"

    app.on_response_prepare.append(hook)
    add(app, form, "/", lambda _: Response(text="fine"), steps)
    with start(serve, pki, app, form) as srv, client(pki) as c:
        assert c.get(srv.url()).headers["x-hook"] == "ran"
        assert steps.over.wait(HOLD)
        c.get(srv.url())
    assert calls == [200, 200]


def test_a_second_response_is_refused(serve: Any, pki: Any, form: str) -> None:
    seen: list[BaseException] = []
    app = application(form)
    if form == "async":

        async def handler(request: AsyncRequest) -> StreamResponse:
            response = Response(text="first")
            await request.respond(response)
            for again in (response, Response(text="second")):
                with pytest.raises(InvalidRequestError, match="response already started") as info:
                    await request.respond(again)
                seen.append(info.value)
            return response

        app.get("/")(handler)
    else:

        def sync_handler(request: SyncRequest) -> StreamResponse:
            response = Response(text="first")
            request.respond(response)
            for again in (response, Response(text="second")):
                with pytest.raises(InvalidRequestError, match="response already started") as info:
                    request.respond(again)
                seen.append(info.value)
            return response

        app.get("/")(sync_handler)
    with start(serve, pki, app, form) as srv, client(pki) as c:
        assert c.get(srv.url()).text == "first"
        assert c.get(srv.url()).text == "first"
    assert len(seen) == 4


@pytest.mark.parametrize("kind", ["complete", "content"])
def test_two_responses_at_the_same_time(
    serve: Any, pki: Any, form: str, kind: str, caplog: pytest.LogCaptureFixture
) -> None:
    """The second call fails while the first still runs its hooks, and leaves that one alone."""
    caplog.set_level(logging.INFO, logger="wirehawk.access")
    errors: list[BaseException] = []
    app = application(form)

    def first() -> StreamResponse:
        if kind == "complete":
            return Response(text="first", status=201)
        return StreamResponse(content=iter([b"fi", b"rst"]), status=201)

    if form == "async":
        in_hook, refused = asyncio.Event(), asyncio.Event()

        async def hook(_request: Request, _response: StreamResponse) -> None:
            in_hook.set()
            await asyncio.wait_for(refused.wait(), HOLD)

        async def handler(request: AsyncRequest) -> StreamResponse:
            response = first()
            sending = asyncio.create_task(request.respond(response))
            await in_hook.wait()
            try:
                await asyncio.wait_for(request.respond(Response(status=202)), HOLD)
            except Exception as exc:
                errors.append(exc)
            refused.set()
            await sending
            return response

        app.on_response_prepare.append(hook)
        app.get("/")(handler)
    else:
        sync_in_hook, sync_refused = threading.Event(), threading.Event()

        def sync_hook(_request: Request, response: StreamResponse) -> None:
            sync_in_hook.set()
            assert response.status == 201, "the second response came as far as the hooks"
            assert sync_refused.wait(HOLD)

        def sync_handler(request: SyncRequest) -> StreamResponse:
            response = first()
            sending = threading.Thread(target=request.respond, args=(response,))
            sending.start()
            assert sync_in_hook.wait(HOLD)
            try:
                request.respond(Response(status=202))
            except Exception as exc:
                errors.append(exc)
            sync_refused.set()
            sending.join()
            return response

        app.on_response_prepare.append(sync_hook)
        app.get("/")(sync_handler)

    with start(serve, pki, app, form) as srv, client(pki) as c:
        r = c.get(srv.url())
        assert (r.status_code, r.text) == (201, "first")
    assert [type(e) for e in errors] == [InvalidRequestError]
    (line,) = access_lines(caplog)
    assert " 201 " in line and "aborted" not in line


@pytest.mark.parametrize("hook_fails", [False, True])
@pytest.mark.parametrize("kind", ["complete", "shared", "content", "file", "proxied"])
def test_a_stream_that_started_meanwhile_is_left_alone(
    serve: Any, pki: Any, form: str, kind: str, hook_fails: bool, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """``prepare()`` in another task, while ``respond()`` runs its hooks: the head that is sent first wins."""
    caplog.set_level(logging.INFO, logger="wirehawk.access")
    (tmp_path / "file").write_bytes(b"x" * 100)
    errors: list[BaseException] = []
    app = application(form)
    shared = Response(text="late", status=202)  # one object for several requests
    upstream = Application()
    upstream.get("/")(lambda _request: Response(text="late", status=202))

    def late() -> StreamResponse:
        if kind == "complete":
            return Response(text="late", status=202)
        if kind == "shared":
            return shared
        if kind == "proxied":
            return ProxyResponse(proxy, origin.url())
        if kind == "content":
            return StreamResponse(content=iter([b"late"]), status=202)
        return FileResponse(tmp_path / "file", headers={"X-Late": "1"})

    def is_late(response: StreamResponse) -> bool:
        return response.status == 202 or "X-Late" in response.headers

    if form == "async":
        in_hook, streaming = asyncio.Event(), asyncio.Event()

        async def hook(_request: Request, response: StreamResponse) -> None:
            if is_late(response):
                in_hook.set()
                await asyncio.wait_for(streaming.wait(), HOLD)
                if hook_fails:
                    raise LookupError("a hook failed")

        async def handler(request: AsyncRequest) -> StreamResponse:
            responding = asyncio.create_task(request.respond(late()))
            await in_hook.wait()
            stream = AsyncStreamResponse(status=201)
            await stream.prepare(request)
            await stream.write(b"str")
            streaming.set()
            try:
                await responding
            except Exception as exc:
                errors.append(exc)
            await stream.write(b"eam")
            await stream.write_eof()
            return stream

        async def first(request: AsyncRequest) -> StreamResponse:
            return shared

        app.get("/first")(first)
        app.get("/")(handler)
        hooks: Any = hook
    else:
        sync_in_hook, sync_streaming = threading.Event(), threading.Event()

        def sync_hook(_request: Request, response: StreamResponse) -> None:
            if is_late(response):
                sync_in_hook.set()
                assert sync_streaming.wait(HOLD)
                if hook_fails:
                    raise LookupError("a hook failed")

        def sync_handler(request: SyncRequest) -> StreamResponse:
            def respond() -> None:
                try:
                    request.respond(late())
                except Exception as exc:
                    errors.append(exc)

            responding = threading.Thread(target=respond)
            responding.start()
            assert sync_in_hook.wait(HOLD)
            stream = SyncStreamResponse(status=201)
            stream.prepare(request)
            stream.write(b"str")
            sync_streaming.set()
            responding.join()
            stream.write(b"eam")
            stream.write_eof()
            return stream

        def sync_first(request: SyncRequest) -> StreamResponse:
            return shared

        app.get("/first")(sync_first)
        app.get("/")(sync_handler)
        hooks = sync_hook

    # Not for the first request: the shared response is sent once before.
    def only_later(request: Any, response: Any) -> Any:
        return hooks(request, response) if request.path == "/" else None

    async def async_only_later(request: Any, response: Any) -> None:
        if request.path == "/":
            await hooks(request, response)

    app.on_response_prepare.append(async_only_later if form == "async" else only_later)
    with serve(upstream) as origin, client(pki) as proxy, start(serve, pki, app, form) as srv, client(pki) as c:
        if kind == "shared":
            assert c.get(srv.url() + "/first").text == "late"
            assert len(access_lines(caplog)) == 1  # it comes after the response
            caplog.clear()
        r = c.get(srv.url())
        assert (r.status_code, r.content) == (201, b"stream")
    assert [type(e) for e in errors] == [LookupError if hook_fails else InvalidRequestError]
    (line,) = access_lines(caplog)
    assert " 201 " in line and "aborted" not in line


@pytest.mark.parametrize("shared", [False, True])
async def test_a_cancelled_respond_leaves_the_stream_alone(serve: Any, pki: Any, shared: bool) -> None:
    app = Application()
    response = Response(text="late", status=202)
    in_hook = asyncio.Event()

    async def hook(request: Request, sent: StreamResponse) -> None:
        if request.path == "/" and sent is response:
            in_hook.set()
            await asyncio.sleep(HOLD)

    app.on_response_prepare.append(hook)

    @app.get("/first")
    async def first(_request: AsyncRequest) -> StreamResponse:
        return response

    @app.get("/")
    async def handler(request: AsyncRequest) -> StreamResponse:
        responding = asyncio.create_task(request.respond(response))
        await in_hook.wait()
        stream = AsyncStreamResponse(status=201)
        await stream.prepare(request)
        responding.cancel()
        with pytest.raises(asyncio.CancelledError):
            await responding
        await stream.write(b"stream")
        await stream.write_eof()
        return stream

    def fetch() -> tuple[int, bytes]:
        with client(pki) as c:
            if shared:
                assert c.get(srv.url() + "/first").status_code == 202
            r = c.get(srv.url())
            return r.status_code, r.content

    with start(serve, pki, app, "async") as srv:
        assert await asyncio.to_thread(fetch) == (201, b"stream")


@pytest.mark.parametrize("form", ["async", "threaded"])
def test_a_websocket_that_was_accepted_meanwhile_is_left_alone(serve: Any, pki: Any, form: str) -> None:
    errors: list[BaseException] = []
    app = application(form)
    if form == "async":
        in_hook, accepted = asyncio.Event(), asyncio.Event()

        async def hook(_request: Request, _response: StreamResponse) -> None:
            in_hook.set()
            await asyncio.wait_for(accepted.wait(), HOLD)

        async def handler(request: AsyncRequest) -> None:
            responding = asyncio.create_task(request.respond(Response(status=202)))
            await in_hook.wait()
            ws = await request.websocket()
            accepted.set()
            errors.extend(x for x in await asyncio.gather(responding, return_exceptions=True) if x)
            await ws.send_text("hello")

        app.on_response_prepare.append(hook)
        app.get("/")(handler)
    else:
        sync_in_hook, sync_accepted = threading.Event(), threading.Event()

        def sync_hook(_request: Request, _response: StreamResponse) -> None:
            sync_in_hook.set()
            assert sync_accepted.wait(HOLD)

        def sync_handler(request: SyncRequest) -> None:
            def respond() -> None:
                try:
                    request.respond(Response(status=202))
                except Exception as exc:
                    errors.append(exc)

            responding = threading.Thread(target=respond)
            responding.start()
            assert sync_in_hook.wait(HOLD)
            ws = request.websocket()
            sync_accepted.set()
            responding.join()
            ws.send_text("hello")

        app.on_response_prepare.append(sync_hook)
        app.get("/")(sync_handler)
    with start(serve, pki, app, form) as srv, client(pki) as c:
        with c.websocket(srv.url().replace("http", "ws", 1)) as ws:
            assert ws.receive_text() == "hello"
    assert [type(e) for e in errors] == [InvalidRequestError]


@pytest.mark.parametrize("form", ["async", "threaded"])
def test_a_proxied_websocket_is_slower_by_a_moment(
    serve: Any, pki: Any, form: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Another response starts after the last look: the engine refuses the WebSocket, and that one stays."""
    errors: list[BaseException] = []
    upstream, app = Application(), application(form)

    @upstream.websocket("/")
    async def talk(request: AsyncRequest) -> None:
        await request.websocket()

    accept = ProxyResponse._accept

    def answer_first(self: ProxyResponse, request: Request, ws: Any) -> Any:
        assert request._channel.respond(418, [("Content-Length", "0")], b"")
        return accept(self, request, ws)

    monkeypatch.setattr(ProxyResponse, "_accept", answer_first)
    with serve(upstream) as origin, client(pki) as proxy:
        if form == "async":

            async def handler(request: AsyncRequest) -> StreamResponse:
                try:
                    await request.respond(ProxyResponse(proxy, origin.url()))
                except Exception as exc:
                    errors.append(exc)
                return Response()

            app.get("/")(handler)
        else:

            def sync_handler(request: SyncRequest) -> StreamResponse:
                try:
                    request.respond(ProxyResponse(proxy, origin.url()))
                except Exception as exc:
                    errors.append(exc)
                return Response()

            app.get("/")(sync_handler)
        with start(serve, pki, app, form) as srv, client(pki) as c:
            with pytest.raises(WebSocketHandshakeError) as info, c.websocket(srv.url().replace("http", "ws", 1)):
                pass
    assert info.value.status_code == 418
    assert [type(e) for e in errors] == [InvalidRequestError]


@pytest.mark.parametrize("form", ["async", "threaded"])
def test_a_proxied_websocket_that_fails_while_it_is_accepted(
    serve: Any, pki: Any, form: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Nothing else can answer then: the client is told at once, not when the handler ends."""
    upstream, app, done = Application(), application(form), threading.Event()

    @upstream.websocket("/upstream/")
    async def talk(request: AsyncRequest) -> None:
        await request.websocket()

    def broken(channel: Any) -> None:
        channel.respond(200, [("Content-Length", "1")], b"")  # has the exchange, and is no complete response
        channel.finished = False
        raise LookupError("failed after the claim")

    accept = AsyncChannel.accept_websocket

    async def async_broken(self: Any, headers: Any, options: Any) -> Any:
        if self.exchange.target == "/upstream/":  # the other server, in the same process
            return await accept(self, headers, options)
        broken(self)

    aborted: list[bool] = []
    with serve(upstream) as origin, client(pki) as proxy:
        if form == "async":
            monkeypatch.setattr(AsyncChannel, "accept_websocket", async_broken)

            async def handler(request: AsyncRequest) -> StreamResponse:
                with pytest.raises(LookupError):
                    await request.respond(ProxyResponse(proxy, origin.url() + "/upstream"))
                aborted.append(request.aborted)
                done.set()
                return Response()

            app.get("/")(handler)
        else:
            monkeypatch.setattr("wirehawk.web._channel.SyncChannel.accept_websocket", lambda self, *_: broken(self))

            def sync_handler(request: SyncRequest) -> StreamResponse:
                with pytest.raises(LookupError):
                    request.respond(ProxyResponse(proxy, origin.url() + "/upstream"))
                aborted.append(request.aborted)
                done.set()
                return Response()

            app.get("/")(sync_handler)
        with start(serve, pki, app, form) as srv, client(pki) as c:
            with pytest.raises(WirehawkError), c.websocket(srv.url().replace("http", "ws", 1)):
                pass
            assert done.wait(HOLD)
    assert aborted == [True]


@pytest.mark.parametrize("fails", [False, True])
def test_the_response_goes_with_its_request(serve: Any, pki: Any, form: str, fails: bool) -> None:
    """No reference cycle: nothing waits for the garbage collector, also if the response broke off."""
    refs: list[weakref.ref[Any]] = []
    app = application(form)

    class Content:
        """Dies with the response, which has no weak references."""

        def __iter__(self) -> Any:
            yield b"part"
            if fails:
                raise LookupError("the content failed")

    def make() -> StreamResponse:
        content = Content()
        refs.append(weakref.ref(content))
        return StreamResponse(content=content)

    if form == "async":

        async def handler(request: AsyncRequest) -> StreamResponse:
            response = make()
            with contextlib.suppress(LookupError):
                await request.respond(response)
            return response

        app.get("/")(handler)
    else:

        def sync_handler(request: SyncRequest) -> StreamResponse:
            response = make()
            with contextlib.suppress(LookupError):
                request.respond(response)
            return response

        app.get("/")(sync_handler)
    with start(serve, pki, app, form) as srv, client(pki) as c:
        gc.collect()
        gc.disable()
        try:
            with contextlib.suppress(WirehawkError):
                assert c.get(srv.url()).content == b"part"
            deadline = time.monotonic() + HOLD
            while refs[0]() is not None and time.monotonic() < deadline:
                time.sleep(0.01)
            assert refs[0]() is None
        finally:
            gc.enable()


@pytest.mark.parametrize("kind", ["complete", "content"])
def test_another_thread_is_faster_by_a_moment(serve: Any, pki: Any, monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    """The stream starts after the last look of ``respond()``: the engine refuses the second head."""
    errors: list[BaseException] = []
    app = Application()

    @app.get("/")
    def handler(request: SyncRequest) -> StreamResponse:
        stream = SyncStreamResponse(status=201)
        late = Response(status=202) if kind == "complete" else StreamResponse(content=iter([b"late"]), status=202)
        head = late._head

        def prepare_first(req: Request, *coding: Any) -> Any:
            stream.prepare(request)
            stream.write(b"str")
            return head(req, *coding)

        def replaced(self: Any, req: Request, *coding: Any) -> Any:
            return (prepare_first if self is late else head)(req, *coding)

        monkeypatch.setattr(type(late), "_head", replaced)
        monkeypatch.setattr(SyncStreamResponse, "_head", lambda self, req: [("Content-Length", "6")])
        try:
            request.respond(late)
        except Exception as exc:
            errors.append(exc)
        stream.write(b"eam")
        stream.write_eof()
        return stream

    with start(serve, pki, app, "threaded") as srv, client(pki) as c:
        r = c.get(srv.url())
        assert (r.status_code, r.content) == (201, b"stream")
    assert [type(e) for e in errors] == [InvalidRequestError]


def test_another_response_after_one_that_was_not_sent(serve: Any, pki: Any, form: str) -> None:
    """A hook failed before anything was sent: that call is over, and another can answer."""
    app = application(form)

    def check(response: StreamResponse) -> None:
        if response.status == 201:
            raise LookupError("a hook failed")

    if form == "async":

        async def hook(_request: Request, response: StreamResponse) -> None:
            check(response)

        async def handler(request: AsyncRequest) -> StreamResponse:
            with pytest.raises(LookupError):
                await request.respond(Response(status=201))
            response = Response(status=202)
            await request.respond(response)
            return response

        app.on_response_prepare.append(hook)
        app.get("/")(handler)
    else:

        def sync_hook(_request: Request, response: StreamResponse) -> None:
            check(response)

        def sync_handler(request: SyncRequest) -> StreamResponse:
            with pytest.raises(LookupError):
                request.respond(Response(status=201))
            response = Response(status=202)
            request.respond(response)
            return response

        app.on_response_prepare.append(sync_hook)
        app.get("/")(sync_handler)
    with start(serve, pki, app, form) as srv, client(pki) as c:
        assert c.get(srv.url()).status_code == 202


@pytest.mark.parametrize("version", VERSIONS)
def test_a_stream_that_fails_is_never_completed(
    serve: Any, pki: Any, form: str, version: str, caplog: pytest.LogCaptureFixture
) -> None:
    """Also if the handler catches the error and returns the response."""
    caplog.set_level(logging.INFO, logger="wirehawk.access")

    def broken() -> Any:
        yield b"part"
        raise RuntimeError("the content failed")

    app = application(form)
    if form == "async":

        async def handler(request: AsyncRequest) -> StreamResponse:
            response = StreamResponse(content=broken())
            with pytest.raises(RuntimeError, match="the content failed"):
                await request.respond(response)
            return response

        app.get("/")(handler)
    else:

        def sync_handler(request: SyncRequest) -> StreamResponse:
            response = StreamResponse(content=broken())
            with pytest.raises(RuntimeError, match="the content failed"):
                request.respond(response)
            return response

        app.get("/")(sync_handler)
    with start(serve, pki, app, form, version) as srv, client(pki, version) as c, pytest.raises(WirehawkError):
        c.get(srv.url())
    (line,) = access_lines(caplog)
    assert " aborted " in line


def test_it_keeps_its_place_among_the_requests_of_a_client(serve: Any, pki: Any, form: str) -> None:
    steps, app = Steps(), application(form)
    add(app, form, "/", lambda _: Response(text="fine"), steps)
    app.get("/next")(lambda request: Response(text="next"))
    with start(serve, pki, app, form, limits=ServerLimits(max_requests_per_client=1)) as srv, client(pki) as c:
        assert c.get(srv.url()).text == "fine"
        assert c.get(srv.url() + "/next").status_code == 429
        steps.go_on.set()
        assert steps.over.wait(HOLD)
        deadline = time.monotonic() + HOLD
        while (status := c.get(srv.url() + "/next").status_code) == 429 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert status == 200


@pytest.mark.parametrize("version", VERSIONS)
def test_a_head_request(serve: Any, pki: Any, form: str, version: str) -> None:
    steps, app = Steps(), application(form)
    steps.go_on.set()
    add(app, form, "/", lambda _: Response(text="fine"), steps)
    with start(serve, pki, app, form, version) as srv, client(pki, version) as c:
        for _ in range(2):
            answer = c.head(srv.url())
            assert (answer.status_code, answer.headers["content-length"], answer.content) == (200, "4", b"")


def test_a_response_that_cannot_be_sent_leaves_room_for_another(serve: Any, pki: Any, form: str) -> None:
    steps, app = Steps(), application(form)
    add(app, form, "/", lambda _: Response(headers={"X-Bad": "a\r\nb"}), steps)
    with start(serve, pki, app, form) as srv, client(pki) as c:
        assert c.get(srv.url()).status_code == 500
    assert [type(e) for e in steps.errors] == [ValueError]


def test_after_an_abort_it_raises(serve: Any, pki: Any, form: str) -> None:
    def aborted(request: Request) -> StreamResponse:
        request.abort()
        return Response(text="never sent")

    steps, app = Steps(), application(form)
    add(app, form, "/", aborted, steps)
    with start(serve, pki, app, form) as srv, client(pki) as c, pytest.raises(WirehawkError):
        c.get(srv.url())
    assert [type(e) for e in steps.errors] == [ConnectionClosedError]


def test_the_handler_is_not_cancelled_for_a_client_that_leaves_afterwards(serve: Any, pki: Any) -> None:
    steps, app = Steps(), Application()
    finished = threading.Event()

    def after(_request: Request, response: StreamResponse) -> StreamResponse:
        finished.set()
        return response

    add(app, "async", "/", lambda _: Response(text="fine"), steps, after=after)
    with start(serve, pki, app, "async", client_disconnect=ClientDisconnect.CANCEL) as srv, client(pki) as c:
        assert c.get(srv.url()).text == "fine"
    time.sleep(0.1)
    steps.go_on.set()
    assert finished.wait(HOLD)


async def test_a_stop_waits_for_the_handler() -> None:
    from wirehawk.testing import AsyncTestClient, AsyncTestServer
    from wirehawk.web import ServerConfig

    done: list[str] = []
    app = Application(config=ServerConfig(timeouts=ServerTimeouts(shutdown_grace=HOLD)))

    @app.get("/")
    async def handler(request: AsyncRequest) -> Response:
        response = Response(text="fine")
        await request.respond(response)
        await asyncio.sleep(0.2)
        done.append("background")
        return response

    async with AsyncTestClient(AsyncTestServer(app)) as c:
        assert (await c.get("/")).text == "fine"
        assert done == []
    assert done == ["background"]


async def test_only_a_response_is_taken() -> None:
    request = make_mocked_async_request("GET", "/")
    with pytest.raises(TypeError, match="expected a Response"):
        await request.respond("text")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="expected a Response"):
        make_mocked_sync_request("GET", "/").respond("text")  # type: ignore[arg-type]


async def test_a_prepared_stream_is_refused() -> None:
    request = make_mocked_async_request("GET", "/")
    stream = AsyncStreamResponse()
    await stream.prepare(request)
    with pytest.raises(InvalidRequestError, match="response already started"):
        await request.respond(stream)


async def test_mocked_requests() -> None:
    request = make_mocked_async_request("GET", "/")
    await request.respond(Response(text="fine"))
    with pytest.raises(InvalidRequestError):
        await request.respond(Response(text="again"))
    blocking = make_mocked_sync_request("GET", "/")
    blocking.respond(Response(text="fine"))
    with pytest.raises(InvalidRequestError):
        blocking.respond(Response(text="again"))
