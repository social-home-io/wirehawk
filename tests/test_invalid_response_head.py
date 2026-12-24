"""A response whose head can't be sent is an error of the handler: the client gets a 500, not an empty reply."""

from __future__ import annotations

import contextlib
import gc
import logging
import os
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
from wirehawk import InvalidRequestError, WebSocketHandshakeError, WirehawkError, _core
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.testing import make_mocked_async_request, make_mocked_sync_request
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncStreamResponse,
    ExecutionMode,
    FileResponse,
    HTTPForbidden,
    Response,
    ServerTimeouts,
    StreamResponse,
    SyncRequest,
    SyncStreamResponse,
)

FORMS = ["async", "sync", "behind", "threaded"]
BAD = {"X-Bad": "a\x00b"}


@pytest.fixture(params=FORMS)
def form(request: pytest.FixtureRequest) -> str:
    return str(request.param)


async def passing(request: AsyncRequest, handler: Any) -> Any:
    return await handler(request)


@contextmanager
def answering(serve: Any, form: str, make: Callable[[], StreamResponse], **options: Any) -> Iterator[Any]:
    app = Application()
    if form == "behind":
        app.middlewares.append(passing)

    async def async_handler(request: AsyncRequest) -> StreamResponse:
        return make()

    def sync_handler(request: SyncRequest) -> StreamResponse:
        return make()

    app.get("/")(async_handler if form == "async" else sync_handler)  # type: ignore[type-var]

    if form == "async":

        @app.get("/prepare")
        async def prepare(request: AsyncRequest) -> AsyncStreamResponse:
            resp = AsyncStreamResponse(headers=BAD)
            await resp.prepare(request)
            return resp

        @app.get("/instead")
        async def instead(request: AsyncRequest) -> AsyncStreamResponse:
            with pytest.raises(ValueError):
                await AsyncStreamResponse(headers=BAD).prepare(request)
            resp = AsyncStreamResponse()
            await resp.prepare(request)
            await resp.write(b"good")
            return resp

        @app.get("/caught")
        async def caught(request: AsyncRequest) -> AsyncStreamResponse:
            resp = AsyncStreamResponse(headers=BAD)
            with contextlib.suppress(ValueError):
                await resp.prepare(request)
            return resp

        @app.get("/corrected")
        async def corrected(request: AsyncRequest) -> AsyncStreamResponse:
            resp = AsyncStreamResponse(headers=BAD)
            with pytest.raises(ValueError):
                await resp.prepare(request)
            assert not resp.prepared
            del resp.headers["X-Bad"]
            await resp.prepare(request)
            await resp.write(b"corrected")
            return resp

    else:

        @app.get("/prepare")
        def prepare_sync(request: SyncRequest) -> SyncStreamResponse:
            resp = SyncStreamResponse(headers=BAD)
            resp.prepare(request)
            return resp

        @app.get("/instead")
        def instead_sync(request: SyncRequest) -> SyncStreamResponse:
            with pytest.raises(ValueError):
                SyncStreamResponse(headers=BAD).prepare(request)
            resp = SyncStreamResponse()
            resp.prepare(request)
            resp.write(b"good")
            return resp

        @app.get("/caught")
        def caught_sync(request: SyncRequest) -> SyncStreamResponse:
            resp = SyncStreamResponse(headers=BAD)
            with contextlib.suppress(ValueError):
                resp.prepare(request)
            return resp

        @app.get("/corrected")
        def corrected_sync(request: SyncRequest) -> SyncStreamResponse:
            resp = SyncStreamResponse(headers=BAD)
            with pytest.raises(ValueError):
                resp.prepare(request)
            assert not resp.prepared
            del resp.headers["X-Bad"]
            resp.prepare(request)
            resp.write(b"corrected")
            return resp

    mode = ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO
    with serve(app, mode=mode, **options) as srv:
        yield srv


@pytest.fixture
def browser() -> Iterator[SyncClient]:
    with SyncClient(trust_env=False) as c:
        yield c


def chunks() -> Iterator[bytes]:
    yield b"x"


FILE = Path(__file__)
LARGE = Path(_core.__file__)  # beyond FileResponse.INLINE_LIMIT
RESPONSES: dict[str, Callable[[], StreamResponse]] = {
    "complete": lambda: Response(text="x", headers=BAD),
    "name": lambda: Response(text="x", headers={"X Bad": "x"}),
    "status": lambda: Response(text="x", status=1000),
    "stream": lambda: StreamResponse(content=chunks(), headers=BAD),
    "file": lambda: FileResponse(FILE, headers=BAD),
    "large file": lambda: FileResponse(LARGE, headers=BAD),
    "returned error": lambda: HTTPForbidden(headers=BAD),  # type: ignore[dict-item,return-value]
}


@pytest.mark.parametrize("kind", RESPONSES)
def test_the_client_gets_a_500(serve, form, browser, caplog, kind):
    with answering(serve, form, RESPONSES[kind]) as srv:
        for _ in range(2):  # the connection stays usable
            r = browser.get(srv.url() + "/")
            assert r.status_code == 500
            assert "x-bad" not in r.headers
    assert any(r.levelno >= logging.ERROR for r in caplog.records)


def test_a_raised_error(serve, form, browser):
    def make() -> StreamResponse:
        raise HTTPForbidden(headers=BAD)

    with answering(serve, form, make) as srv:
        assert browser.get(srv.url() + "/").status_code == 500


def test_prepare(serve, form, browser):
    with answering(serve, form, Response) as srv:
        assert browser.get(srv.url() + "/prepare").status_code == 500


def test_the_handler_may_send_another_one(serve, form, browser):
    with answering(serve, form, Response) as srv:
        r = browser.get(srv.url() + "/instead")
        assert (r.status_code, r.text) == (200, "good")


def test_the_handler_returns_the_refused_response(serve, form, browser):
    with answering(serve, form, Response) as srv:
        assert browser.get(srv.url() + "/caught").status_code == 500


def test_the_handler_corrects_the_response(serve, form, browser):
    with answering(serve, form, Response) as srv:
        r = browser.get(srv.url() + "/corrected")
        assert (r.status_code, r.text) == (200, "corrected")


@pytest.mark.skipif(sys.platform != "linux", reason="counts the descriptors in /proc")
def test_a_large_file_is_closed(serve, form, browser, caplog):
    """Also while a log record keeps the error, with its traceback."""
    with answering(serve, form, RESPONSES["large file"]) as srv:

        def descriptors() -> int:
            assert browser.get(srv.url() + "/").status_code == 500
            time.sleep(0.05)  # closed in the executor
            return len(os.listdir("/proc/self/fd"))

        gc.collect()  # else garbage of earlier tests, closed meanwhile, hides a leak
        before = descriptors()
        for _ in range(8):
            after = descriptors()
        assert after < before + 5


@pytest.mark.parametrize("kind", ["complete", "stream", "large file"])
@pytest.mark.parametrize("version", ["h2", "h3"])
def test_over_http2_and_http3(serve, form, pki, version, kind):
    config = ClientConfig(
        trust_env=False,
        tls=pki.client_tls(),
        http3=version == "h3",
        http_version=HTTPVersion.HTTP_3 if version == "h3" else HTTPVersion.HTTP_2,
    )
    with (
        answering(serve, form, RESPONSES[kind], tls=pki.server_tls(), http3=True) as srv,
        SyncClient(config=config) as c,
    ):
        assert c.get(srv.url() + "/").status_code == 500


def test_a_websocket_handshake(serve, form):
    app = Application()

    @app.get("/async")
    async def async_ws(request: AsyncRequest) -> None:
        await request.websocket(headers=BAD)

    @app.get("/sync")
    def sync_ws(request: SyncRequest) -> None:
        request.websocket(headers=BAD)

    if form == "behind":
        app.middlewares.append(passing)
    mode = ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO
    if form == "threaded":
        app = Application()
        app.get("/sync")(sync_ws)
    with serve(app, mode=mode) as srv, SyncClient(trust_env=False) as c:
        with pytest.raises(WebSocketHandshakeError) as info:
            c.websocket(srv.url() + ("/async" if form == "async" else "/sync")).close()
    assert info.value.status_code == 500


def test_a_generator_body_is_closed(serve, form, browser):
    closed = []

    def body() -> Iterator[bytes]:
        try:
            yield b"x"
        finally:
            closed.append(True)

    def make() -> StreamResponse:
        content = body()
        next(content)
        return StreamResponse(content=content, headers=BAD)

    with answering(serve, form, make) as srv:
        assert browser.get(srv.url() + "/").status_code == 500
    assert closed == [True]


# ---------------------------------------------------------------- mocked requests
HEADS = pytest.mark.parametrize(
    "head", [{"headers": BAD}, {"headers": {"bad name": "x"}}, {"status": 99}], ids=["value", "name", "status"]
)


@HEADS
async def test_a_mocked_async_request_refuses_it(head):
    request = make_mocked_async_request("GET", "/")
    resp = AsyncStreamResponse(**head)
    with pytest.raises(ValueError):
        await resp.prepare(request)
    assert not resp.prepared
    good = AsyncStreamResponse()
    await good.prepare(request)
    await good.write(b"good")
    with pytest.raises(ValueError):
        await good.write_eof(trailers=BAD)
    assert not request._channel.finished
    await good.write_eof(trailers={"X-Sum": "1"})
    assert request._channel.finished
    with pytest.raises(ValueError):
        await Response(body=b"x", **head)._send_async(make_mocked_async_request("GET", "/"))


@HEADS
def test_a_mocked_sync_request_refuses_it(head):
    request = make_mocked_sync_request("GET", "/")
    resp = SyncStreamResponse(**head)
    with pytest.raises(ValueError):
        resp.prepare(request)
    assert not resp.prepared
    good = SyncStreamResponse()
    good.prepare(request)
    good.write(b"good")
    with pytest.raises(ValueError):
        good.write_eof(trailers=BAD)
    assert not request._channel.finished
    good.write_eof(trailers={"X-Sum": "1"})
    assert request._channel.finished
    with pytest.raises(ValueError):
        Response(body=b"x", **head)._send_sync(make_mocked_sync_request("GET", "/"))


@pytest.mark.parametrize("form", ["async", "sync"])
def test_after_invalid_trailers(serve, form):
    """Nothing was sent: the handler can still end the response."""
    app = Application()

    @app.get("/async")
    async def ahandler(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        await resp.write(b"x")
        with contextlib.suppress(ValueError):
            await resp.write_eof(trailers=BAD)
        return resp

    @app.get("/sync")
    def handler(request: SyncRequest) -> StreamResponse:
        resp = SyncStreamResponse()
        resp.prepare(request)
        resp.write(b"x")
        with contextlib.suppress(ValueError):
            resp.write_eof(trailers=BAD)
        return resp

    timeouts = ServerTimeouts(shutdown_grace=0.2)
    with serve(app, timeouts=timeouts) as srv, SyncClient(trust_env=False, timeout=2) as c:
        assert c.get(f"{srv.url()}/{form}").content == b"x"


@pytest.mark.parametrize("form", ["async", "sync"])
def test_a_short_body_ends_the_response(serve, form):
    """That is a ValueError as well, but the response is over: the client did not leave."""
    app = Application()
    seen: list[Any] = []
    done = threading.Event()
    length = {"Content-Length": "10"}

    @app.get("/async")
    async def ahandler(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse(headers=length)
        await resp.prepare(request)
        await resp.write(b"short")
        for step in (resp.write_eof(), resp.write(b"more")):
            try:
                await step
            except Exception as exc:
                seen.append(type(exc))
        seen.append(request.aborted)
        done.set()
        return resp

    @app.get("/sync")
    def handler(request: SyncRequest) -> StreamResponse:
        resp = SyncStreamResponse(headers=length)
        resp.prepare(request)
        resp.write(b"short")
        for step in (resp.write_eof, lambda: resp.write(b"more")):
            try:
                step()
            except Exception as exc:
                seen.append(type(exc))
        seen.append(request.aborted)
        done.set()
        return resp

    with serve(app) as srv, SyncClient(trust_env=False, timeout=2) as c:
        with pytest.raises(WirehawkError):
            c.get(f"{srv.url()}/{form}")
        assert done.wait(5)
    assert seen == [InvalidRequestError, RuntimeError, False]


async def test_the_exchange_refuses_after_the_claim(monkeypatch):
    """The core's own refusal comes once the response is claimed: the response stays prepared."""

    async def refuse(self, *args):
        raise InvalidRequestError("late")

    def refuse_sync(self, *args):
        raise InvalidRequestError("late")

    request, sync_request = make_mocked_async_request("GET", "/"), make_mocked_sync_request("GET", "/")
    monkeypatch.setattr(type(request._channel), "start", refuse)
    monkeypatch.setattr(type(sync_request._channel), "start", refuse_sync)
    resp, sync_resp = AsyncStreamResponse(), SyncStreamResponse()
    with pytest.raises(InvalidRequestError):
        await resp.prepare(request)
    with pytest.raises(InvalidRequestError):
        sync_resp.prepare(sync_request)
    assert resp.prepared and sync_resp.prepared
