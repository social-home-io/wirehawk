"""Clients against real local servers: response models, streaming, redirects, retries, websockets, module API."""

from __future__ import annotations

import asyncio
import gc
import inspect
import time
from dataclasses import replace
from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import pytest
import wirehawk
from wirehawk import ConnectError, ReadTimeout, WebSocketHandshakeError
from wirehawk.client import (
    AsyncClient,
    AsyncResponse,
    Auth,
    Client,
    ClientConfig,
    DigestAuth,
    HTTPStatusError,
    HTTPVersion,
    Limits,
    RedirectConfig,
    Request,
    Response,
    ResponseNotRead,
    RetryConfig,
    StreamClosed,
    StreamConsumed,
    SyncClient,
    SyncResponse,
    Timeout,
    TooManyRedirects,
)
from wirehawk.client._pool import PoolGroup
from wirehawk.client.api import DefaultClient
from wirehawk.client.async_api import DefaultAsyncClient
from wirehawk.client.auth import AuthFlow
from wirehawk.client.interceptor import install_interceptor
from wirehawk.exceptions import InvalidRequestError
from wirehawk.http import URL, Address
from wirehawk.web import Application, AsyncStreamResponse, StreamResponse, json_response
from wirehawk.web import AsyncRequest as ServerRequest
from wirehawk.web import Response as ServerResponse

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD")
STREAM_CHUNKS = [b"alpha\nbe", b"ta\r\n\xc3", b"\xa9t\xc3\xa9\n", b"tail"]  # 'é' split across chunks


def make_app() -> Application:
    app = Application()

    async def echo(request: ServerRequest) -> ServerResponse:
        body = await request.read()
        return json_response(
            {
                "method": request.method,
                "path": request.path,
                "query": request.query_string,
                "body": body.decode(),
                "headers": {k.lower(): v for k, v in request.headers.items()},
            },
            headers={"X-Method": request.method},
        )

    for m in METHODS:
        if m != "HEAD":
            app.route(m, "/echo")(echo)

    @app.get("/text/{charset}")
    async def text(request: ServerRequest) -> ServerResponse:
        cs = request.match_info["charset"]
        return ServerResponse(body="caf\u00e9".encode("latin-1"), headers={"Content-Type": f"text/plain; charset={cs}"})

    @app.get("/status/{code}")
    async def status(request: ServerRequest) -> ServerResponse:
        return ServerResponse(status=int(request.match_info["code"]))

    @app.route("GET", "/redirect/{code}")
    @app.route("POST", "/redirect/{code}")
    async def redirect(request: ServerRequest) -> ServerResponse:
        to = request.query.get("to", "/echo")
        return ServerResponse(status=int(request.match_info["code"]), headers={"Location": to})

    @app.get("/noloc")
    async def noloc(request: ServerRequest) -> ServerResponse:
        return ServerResponse(status=302)

    @app.get("/stream")
    async def stream(request: ServerRequest) -> StreamResponse:
        resp = AsyncStreamResponse(content_type="text/plain; charset=utf-8")
        await resp.prepare(request)
        for chunk in STREAM_CHUNKS:
            await resp.write(chunk)
        await resp.write_eof()
        return resp

    @app.get("/drip")
    async def drip(request: ServerRequest) -> StreamResponse:
        # A body that outlives any test: only the client giving up ends it.
        resp = AsyncStreamResponse(content_type="text/plain")
        await resp.prepare(request)
        for _ in range(600):
            await resp.write(b"x" * 64)
            await asyncio.sleep(0.05)
        return resp

    @app.get("/stall")
    async def stall(request: ServerRequest) -> StreamResponse:
        # One chunk, then 1 s gaps (longer than the test's read timeout); the
        # write after the client gave up ends the handler.
        resp = AsyncStreamResponse(content_type="text/plain")
        await resp.prepare(request)
        await resp.write(b"first")
        for _ in range(30):
            await asyncio.sleep(1)
            await resp.write(b"x")
        return resp

    @app.get("/set")
    async def set_cookie(request: ServerRequest) -> ServerResponse:
        r = ServerResponse(text="set")
        r.set_cookie("jar", "1")
        return r

    @app.websocket("/ws")
    async def ws(request: ServerRequest) -> None:
        sock = await request.websocket(subprotocols=["chat"])
        async for msg in sock:
            await sock.send_text(msg.data)

    @app.websocket("/rogue-ws")
    async def rogue_ws(request: ServerRequest) -> None:
        # Misbehaving server: picks a subprotocol the client never offered.
        sock = await request.websocket(headers={"Sec-WebSocket-Protocol": "rogue"})
        async for _ in sock:
            pass

    return app


@pytest.fixture
def cfg() -> ClientConfig:
    return ClientConfig(trust_env=False)


@pytest.fixture
def srv(serve):
    with serve(make_app()) as s:
        yield s


# ======================================================= Response (offline)


class FakeStream:
    """Stands in for the native body stream: hands out fixed chunks then b""."""

    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = list(chunks)
        self.cancelled = False

    def read_sync(self) -> bytes:
        return self.chunks.pop(0) if self.chunks else b""

    def read(self, _native: object, fut: asyncio.Future) -> None:
        fut.set_result(self.read_sync())

    def cancel(self) -> None:
        self.cancelled = True


class FakeNative:
    def __init__(
        self, status: int = 200, headers: list[tuple[str, str]] | None = None, body: bytes = b"", stream=None
    ) -> None:
        self.status = status
        self.version = "1.1"
        self.headers = headers or []
        self.stream = stream
        self.tls = None
        self.remote = ("127.0.0.1", 1)
        self._body = body

    def take_body(self) -> bytes:
        return self._body

    def has_header(self, name: str) -> bool:
        return any(n.lower() == name for n, _ in self.headers)


def fake_response(status=200, headers=None, body=b"", stream=None, bridge=None) -> Response:
    """A :class:`SyncResponse`, or an :class:`AsyncResponse` when ``bridge`` is given."""
    req = Request("get", URL.parse("http://h/p"))
    native = FakeNative(status, headers, body, stream)
    if bridge is None:
        return SyncResponse(native, req, elapsed=0.25)
    return AsyncResponse(native, req, elapsed=0.25, bridge=bridge)


@pytest.mark.parametrize("bridge", [None, object()])
def test_response_elapsed(bridge):
    response = fake_response(bridge=bridge)
    assert response.elapsed == timedelta(seconds=0.25)
    response.elapsed = timedelta(milliseconds=1234)
    assert response.elapsed == timedelta(milliseconds=1234)


@pytest.mark.parametrize(
    ("status", "location", "flags"),
    [
        (101, False, {"is_informational", "ok"}),
        (200, False, {"is_success", "ok"}),
        (302, True, {"is_redirect", "ok"}),
        (304, True, {"ok"}),  # not a redirect code
        (307, False, {"ok"}),  # redirect code without Location
        (404, False, {"is_client_error", "is_error"}),
        (503, False, {"is_server_error", "is_error"}),
    ],
)
def test_status_classification(status, location, flags):
    r = fake_response(status, [("Location", "/x")] if location else [])
    all_flags = {"is_informational", "is_success", "is_redirect", "is_client_error", "is_server_error", "is_error"}
    assert {f for f in all_flags | {"ok"} if getattr(r, f)} == flags


@pytest.mark.parametrize(
    ("status", "kind"), [(400, "Client error"), (418, "Client error"), (500, "Server error"), (599, "Server error")]
)
def test_raise_for_status_message(status, kind):
    r = fake_response(status)
    with pytest.raises(HTTPStatusError) as info:
        r.raise_for_status()
    assert str(info.value).startswith(f"{kind} '{status} ")
    assert str(info.value).endswith("for url 'http://h/p'")
    assert info.value.response is r and info.value.request is r.request


@pytest.mark.parametrize("status", [101, 200, 302, 399])
def test_raise_for_status_passes_below_400(status):
    r = fake_response(status)
    assert r.raise_for_status() is r


@pytest.mark.parametrize(
    ("ctype", "encoding"),
    [
        ("", "utf-8"),
        ("text/plain", "utf-8"),
        ("text/plain; charset=ISO-8859-1", "iso8859-1"),
        ('text/html; Charset="latin1"', "iso8859-1"),
        ("text/plain; charset=no-such-codec", "utf-8"),
        ("text/plain; charset=base64", "utf-8"),  # bytes-to-bytes codec refused
        ("text/plain; charset=zlib", "utf-8"),
        ("text/plain; charset=undefined", "utf-8"),  # a codec that raises on every input
        ("text/plain; charset=unicode_escape", "utf-8"),
        ("text/plain; charset=idna", "utf-8"),
        ("text/plain; charset=" + "x" * 100, "utf-8"),
    ],
)
def test_encoding_selection(ctype, encoding):
    r = fake_response(headers=[("Content-Type", ctype)] if ctype else [])
    assert r.encoding == encoding


def test_text_with_unusable_charset_falls_back_to_utf8():
    r = fake_response(headers=[("Content-Type", "text/plain; charset=undefined")])
    r._content = "caf\u00e9 \\x41".encode() + b"\xff"
    assert r.text == "caf\u00e9 \\x41\ufffd"
    assert "".join(r.iter_text()) == r.text


def test_metadata_and_repr():
    r = fake_response(404, [("X-A", "1")])
    assert r.headers is r.headers  # cached
    assert r.headers["x-a"] == "1"
    assert r.url == URL.parse("http://h/p") and r.request.method == "GET"
    assert r.reason_phrase == "Not Found"
    assert r.tls is None and r.tls is None
    assert r.remote_address == Address("127.0.0.1", 1)
    assert r.elapsed.total_seconds() == 0.25
    assert repr(r) == "<SyncResponse [404 Not Found] HTTP/1.1>"


def test_buffered_body_iteration():
    r = fake_response(body=b"one\ntwo\r\nthree")
    assert r.is_stream_consumed
    assert list(r.iter_bytes()) == [b"one\ntwo\r\nthree"]
    assert list(r.iter_lines()) == ["one", "two", "three"]
    assert r.read() == b"one\ntwo\r\nthree"
    empty = fake_response(body=b"")
    assert list(empty.iter_bytes()) == [] and list(empty.iter_text()) == []
    assert fake_response(body=b"[1]").json() == [1]


def test_streamed_body_sync_iteration():
    r = fake_response(stream=FakeStream(STREAM_CHUNKS))
    assert not r.is_stream_consumed
    with pytest.raises(ResponseNotRead, match="call read"):
        _ = r.content
    assert list(r.iter_lines()) == ["alpha", "beta", "\u00e9t\u00e9", "tail"]
    assert r.is_stream_consumed
    # the stream is exhausted (not buffered): iterating or reading again is an error
    with pytest.raises(StreamConsumed):
        list(r.iter_bytes())
    with pytest.raises(StreamConsumed, match="already streamed"):
        r.read()
    with pytest.raises(StreamConsumed):
        _ = r.content


def test_read_after_partial_iteration_raises():
    r = fake_response(stream=FakeStream(STREAM_CHUNKS))
    assert next(r.iter_bytes()) == STREAM_CHUNKS[0]
    with pytest.raises(StreamConsumed):
        r.read()
    r.close()


def test_read_after_close_raises_stream_closed():
    stream = FakeStream(STREAM_CHUNKS)
    r = fake_response(stream=stream)
    r.close()
    assert stream.cancelled
    with pytest.raises(StreamClosed, match="closed before its body was read"):
        r.read()
    with pytest.raises(StreamClosed):
        list(r.iter_bytes())
    with pytest.raises(StreamClosed):
        _ = r.text


def test_streamed_text_flushes_incomplete_tail():
    r = fake_response(stream=FakeStream([b"ok\xc3"]))
    assert list(r.iter_text()) == ["ok", "\ufffd"]


def test_streamed_read_then_text():
    r = fake_response(headers=[("Content-Type", "text/plain; charset=latin-1")], stream=FakeStream([b"caf", b"\xe9"]))
    assert r.read() == b"caf\xe9"
    assert r.text == "caf\u00e9"
    assert r.read() == b"caf\xe9"


def test_close_cancels_unfinished_stream():
    stream = FakeStream(STREAM_CHUNKS)
    with fake_response(stream=stream) as r:
        assert next(r.iter_bytes()) == STREAM_CHUNKS[0]
    assert stream.cancelled
    with pytest.raises(StreamConsumed):
        list(r.iter_bytes())
    r.close()  # idempotent


async def test_streamed_body_async_iteration():
    bridge = SimpleNamespace(loop=asyncio.get_running_loop(), native=None)
    r = fake_response(stream=FakeStream(STREAM_CHUNKS), bridge=bridge)
    assert [line async for line in r.iter_lines()] == ["alpha", "beta", "\u00e9t\u00e9", "tail"]
    with pytest.raises(StreamConsumed):
        [c async for c in r.iter_bytes()]
    with pytest.raises(StreamConsumed):
        await r.read()

    r = fake_response(stream=FakeStream([b"x\xc3"]), bridge=bridge)
    assert [t async for t in r.iter_text()] == ["x", "\ufffd"]

    r = fake_response(stream=FakeStream([b"a", b"b"]), bridge=bridge)
    assert await r.read() == b"ab" and await r.read() == b"ab"
    assert [c async for c in r.iter_bytes()] == [b"ab"]

    stream = FakeStream([b"a"])
    async with fake_response(stream=stream, bridge=bridge) as r:
        pass
    assert stream.cancelled
    stream = FakeStream([b"a"])
    await fake_response(stream=stream, bridge=bridge).close()
    assert stream.cancelled


async def test_async_response_buffered_body():
    bridge = SimpleNamespace(loop=asyncio.get_running_loop(), native=None)
    r = fake_response(body=b"one\ntwo", bridge=bridge)
    assert repr(r) == "<AsyncResponse [200 OK] HTTP/1.1>"
    assert await r.read() == b"one\ntwo"
    assert [line async for line in r.iter_lines()] == ["one", "two"]
    assert [c async for c in fake_response(body=b"", bridge=bridge).iter_bytes()] == []


async def test_async_response_methods_are_awaitable():
    """Same method names as SyncResponse; read()/close() are coroutines, iter_*() async iterators."""
    bridge = SimpleNamespace(loop=asyncio.get_running_loop(), native=None)
    r = fake_response(stream=FakeStream([b"a"]), bridge=bridge)
    for name in ("read", "close"):
        assert inspect.iscoroutinefunction(getattr(AsyncResponse, name))
        assert not inspect.iscoroutinefunction(getattr(SyncResponse, name))
    for name in ("iter_bytes", "iter_text", "iter_lines"):
        assert inspect.isasyncgenfunction(getattr(AsyncResponse, name))
        assert inspect.isgeneratorfunction(getattr(SyncResponse, name))
    public = {n for n in dir(SyncResponse) if not n.startswith("_")}
    assert public == {n for n in dir(AsyncResponse) if not n.startswith("_")}
    assert not issubclass(AsyncResponse, SyncResponse) and not issubclass(SyncResponse, AsyncResponse)
    assert issubclass(AsyncResponse, Response) and issubclass(SyncResponse, Response)
    for name in ("read", "close", "iter_bytes", "iter_text", "iter_lines", "__enter__", "__aenter__"):
        assert not hasattr(Response, name)  # the base has no blocking or awaitable methods
    await r.close()


async def test_async_response_misuse_fails_clearly():
    """Using an AsyncResponse like a SyncResponse raises Python's usual TypeError, not a hang."""
    bridge = SimpleNamespace(loop=asyncio.get_running_loop(), native=None)
    stream = FakeStream([b"a"])
    r = fake_response(stream=stream, bridge=bridge)
    for name in ("iter_bytes", "iter_text", "iter_lines"):
        with pytest.raises(TypeError, match="'async_generator' object is not iterable"):
            for _ in getattr(r, name)():
                pass
    with pytest.raises(TypeError, match="context manager"):
        with r:  # type: ignore[attr-defined]
            pass
    assert not stream.cancelled and not r.is_stream_consumed  # nothing was read
    assert await r.read() == b"a"


async def test_sync_response_misuse_fails_clearly():
    r = fake_response(stream=FakeStream([b"a"]))
    with pytest.raises(TypeError, match="async for"):
        async for _ in r.iter_bytes():  # type: ignore[attr-defined]
            pass
    with pytest.raises(TypeError, match="asynchronous context manager"):
        async with r:  # type: ignore[attr-defined]
            pass
    with pytest.raises(TypeError, match="await"):
        await r.read()  # type: ignore[misc]
    r.close()


# ======================================================= sync client (live)


@pytest.mark.parametrize("method", METHODS)
def test_sync_verb_helpers(srv, cfg, method):
    with SyncClient(cfg, base_url=srv.url()) as c:
        r = getattr(c, method.lower())("/echo", params={"q": "1"})
        assert r.status_code == 200 and r.headers["x-method"] == method
        if method == "HEAD":
            assert r.content == b""
        else:
            assert r.json()["method"] == method and r.json()["query"] == "q=1"


def test_sync_response_against_server(srv, cfg):
    with SyncClient(cfg, base_url=srv.url()) as c:
        r = c.get("/text/latin-1")
        assert r.text == "caf\u00e9" and r.encoding == "iso8859-1"
        assert r.http_version.startswith("HTTP/") and r.tls is None
        assert r.remote_address.host == "127.0.0.1"
        assert c.get("/text/utf-8").text == "caf\ufffd"


def test_sync_stream_iter_lines(srv, cfg):
    with SyncClient(cfg, base_url=srv.url()) as c:
        with c.stream("GET", "/stream") as r:
            assert r.status_code == 200 and not r.is_stream_consumed
            assert list(r.iter_lines()) == ["alpha", "beta", "\u00e9t\u00e9", "tail"]
        with c.stream("GET", "/stream") as r:
            assert r.read() == b"".join(STREAM_CHUNKS)


def test_sync_stream_closed_early(srv, cfg):
    with SyncClient(cfg, base_url=srv.url()) as c:
        with c.stream("GET", "/stream") as r:
            assert next(r.iter_bytes())
        with pytest.raises(StreamConsumed):
            r.read()
        assert c.get("/status/204").status_code == 204  # connection state is fine afterwards


@pytest.mark.parametrize(
    ("code", "method", "final_method", "body_kept"),
    [
        (301, "POST", "GET", False),
        (302, "POST", "GET", False),
        (303, "POST", "GET", False),
        (307, "POST", "POST", True),
        (308, "POST", "POST", True),
        (302, "GET", "GET", True),  # method unchanged: body and headers kept
    ],
)
def test_redirect_method_rewriting(srv, cfg, code, method, final_method, body_kept):
    with SyncClient(cfg, base_url=srv.url()) as c:
        r = c.request(method, f"/redirect/{code}", content=b"payload", headers={"Content-Type": "text/x"})
        seen = r.json()
        assert [h.status_code for h in r.history] == [code]
        assert seen["method"] == final_method
        assert (seen["body"] == "payload") is body_kept
        assert ("content-type" in seen["headers"]) is body_kept


def test_redirect_chain_streamed_and_unfollowed(srv, cfg):
    with SyncClient(cfg, base_url=srv.url()) as c:
        with c.stream("GET", "/redirect/302?to=/redirect/307") as r:
            assert [h.status_code for h in r.history] == [302, 307]
            assert b'"method":"GET"' in r.read()
        r = c.get("/redirect/302", follow_redirects=False)
        assert (r.status_code, r.headers["location"], r.history) == (302, "/echo", [])
        r = c.get("/noloc")
        assert r.status_code == 302 and not r.is_redirect and r.history == []


def test_redirect_same_origin_recomputes_cookies(srv, cfg):
    with SyncClient(cfg, base_url=srv.url()) as c:
        c.get("/set")
        seen = c.get("/redirect/302").json()
        assert seen["headers"]["cookie"] == "jar=1"


def test_redirect_to_non_http_scheme_refused(srv, cfg):
    with SyncClient(cfg, base_url=srv.url()) as c, pytest.raises(InvalidRequestError, match="refusing redirect"):
        c.get("/redirect/302?to=ftp://h/x")


def test_auth_flow_with_redirect(srv, cfg):
    # Auth generator path (not the NoAuth fast path): 302 -> /echo, auth only for the same origin.
    with SyncClient(cfg, base_url=srv.url(), auth=("u", "p")) as c:
        r = c.get("/redirect/302")
        assert r.json()["headers"]["authorization"] == "Basic dTpw"
        assert len(r.history) == 1
        r = c.get("/redirect/302", follow_redirects=False, auth=DigestAuth("u", "p"))
        assert r.status_code == 302 and "authorization" not in r.request.headers


def test_connect_retries_then_fails(cfg: ClientConfig, refused_port: int) -> None:
    with SyncClient(cfg, retries=RetryConfig(connect_retries=2, backoff_factor=0.0)) as c:
        with pytest.raises(ConnectError):
            c.get(f"http://127.0.0.1:{refused_port}/")


def test_closed_client_refuses_requests(srv, cfg):
    c = SyncClient(cfg, base_url=srv.url())
    assert c.get("/status/200").status_code == 200
    c.close()
    assert c.is_closed
    with pytest.raises(RuntimeError, match="client is closed"):
        c.get("/status/200")
    with pytest.raises(RuntimeError, match="client is closed"):
        c.websocket(srv.url() + "/ws")


def test_failed_construction_and_gc_are_silent(srv, cfg):
    # __del__ must swallow errors on half-initialised clients (pytest turns unraisables into errors).
    with pytest.raises(TypeError):
        SyncClient(cfg, nonsense=True)
    with pytest.raises(TypeError):
        AsyncClient(cfg, nonsense=True)
    c = SyncClient(cfg, base_url=srv.url())
    assert c.get("/status/200").status_code == 200
    a = AsyncClient(cfg)
    with pytest.warns(ResourceWarning, match="unclosed (Async|Sync)Client") as record:
        del c, a
        gc.collect()
    assert {str(w.message).split()[1] for w in record} >= {"SyncClient", "AsyncClient"}


async def test_unclosed_async_client_finalizer_does_not_block_the_loop(srv, cfg, monkeypatch):
    closed_nowait: list[PoolGroup] = []

    def blocking_close(self: PoolGroup) -> None:
        raise AssertionError("the finalizer must not block on close_sync()")

    monkeypatch.setattr(PoolGroup, "close_sync", blocking_close)

    def close_nowait(self: PoolGroup) -> None:
        closed_nowait.append(self)

    monkeypatch.setattr(PoolGroup, "close_nowait", close_nowait)
    a = AsyncClient(cfg, base_url=srv.url())
    assert (await a.get("/status/200")).status_code == 200
    assert a._pool._groups  # a live pool with a kept-alive connection
    with pytest.warns(ResourceWarning, match="unclosed AsyncClient"):
        del a
        gc.collect()  # runs on the loop thread: must not wait for the pool to close
    assert len(closed_nowait) == 1
    monkeypatch.undo()
    for group in closed_nowait:
        group.close_sync()


def _one_connection(cfg: ClientConfig) -> ClientConfig:
    return replace(cfg, limits=Limits(max_connections=1), timeout=Timeout(connect=5, read=5, write=5, pool=5))


def test_dropped_streamed_response_frees_its_connection(srv, cfg):
    with SyncClient(_one_connection(cfg), base_url=srv.url()) as c:
        r = c.send(c.build_request("GET", "/drip"), stream=True)
        assert r.status_code == 200
        with pytest.warns(ResourceWarning, match="unclosed streamed response"):
            del r
            gc.collect()
        # The only connection was released: no PoolTimeout.
        assert c.get("/status/200").status_code == 200


async def test_dropped_async_streamed_response_frees_its_connection(srv, cfg):
    async with AsyncClient(_one_connection(cfg), base_url=srv.url()) as c:
        r = await c.send(c.build_request("GET", "/drip"), stream=True)
        assert r.status_code == 200
        with pytest.warns(ResourceWarning, match="unclosed streamed response"):
            del r
            gc.collect()
        assert (await c.get("/status/200")).status_code == 200


def _no_resource_warnings(recwarn: pytest.WarningsRecorder) -> None:
    gc.collect()
    assert not [str(w.message) for w in recwarn if issubclass(w.category, ResourceWarning)]


@pytest.mark.parametrize(
    ("path", "max_redirects", "error"),
    [("/redirect/302", 0, TooManyRedirects), ("/redirect/302?to=ftp://elsewhere/", 5, InvalidRequestError)],
)
def test_streamed_redirect_failure_closes_the_last_response(srv, cfg, recwarn, path, max_redirects, error):
    with SyncClient(_one_connection(cfg), base_url=srv.url(), max_redirects=max_redirects) as c:
        with pytest.raises(error):
            c.send(c.build_request("GET", path), stream=True, follow_redirects=True)
        _no_resource_warnings(recwarn)
        assert c.get("/status/200").status_code == 200  # the slot was released


async def test_async_streamed_redirect_failure_closes_the_last_response(srv, cfg, recwarn):
    async with AsyncClient(_one_connection(cfg), base_url=srv.url(), max_redirects=0) as c:
        with pytest.raises(TooManyRedirects):
            await c.send(c.build_request("GET", "/redirect/302"), stream=True, follow_redirects=True)
        _no_resource_warnings(recwarn)
        assert (await c.get("/status/200")).status_code == 200


def test_iter_bytes_read_failure_closes_the_stream(srv, cfg, recwarn):
    with SyncClient(_one_connection(cfg), base_url=srv.url()) as c:
        r = c.send(c.build_request("GET", "/stall", timeout=Timeout(5, read=0.3)), stream=True)
        chunks: list[bytes] = []
        with pytest.raises(ReadTimeout):
            for chunk in r.iter_bytes():
                chunks.append(chunk)
        assert b"".join(chunks) == b"first"
        assert r._stream is None
        del r
        _no_resource_warnings(recwarn)
        assert c.get("/status/200").status_code == 200


def test_finalized_responses_without_stream_are_silent(srv, cfg, recwarn):
    with SyncClient(cfg, base_url=srv.url()) as c:
        r = c.get("/stream")  # fully read
        with c.stream("GET", "/drip") as streamed:
            assert streamed.status_code == 200  # closed by the context manager
        del r, streamed
        gc.collect()
    assert not [w for w in recwarn if issubclass(w.category, ResourceWarning)]
    half = Response.__new__(Response)  # half-constructed: no attributes yet
    half.__del__()


@pytest.mark.parametrize(
    ("index", "value", "error"),
    [
        (1, "a b", "invalid host"),
        (1, "", "invalid host"),
        (3, "/x y", "invalid request target"),
        (3, "/x\r\nX-Evil: 1", "invalid request target"),
        (3, "no-slash", "invalid request target"),
        (0, "ftp", "unsupported URL scheme"),
    ],
)
def test_native_websocket_validates_like_request(cfg, index, value, error):
    """Pool.websocket checks scheme, host and target before connecting, as Pool.request does."""
    from wirehawk.client import USE_CLIENT_DEFAULT

    with SyncClient(cfg) as c:
        handshake = c._websocket_open("ws://127.0.0.1:9/", None, (), None, USE_CLIENT_DEFAULT)
        args = list(handshake.native_args)
        args[index] = value
        with pytest.raises(InvalidRequestError, match=error):
            handshake.pool.websocket_sync(*args)


def test_sync_websocket_headers_and_subprotocols(srv, cfg):
    with SyncClient(cfg) as c:
        with c.websocket(srv.url() + "/ws", headers={"X-T": "1"}, subprotocols=["chat"], timeout=5) as ws:
            assert ws.subprotocol == "chat"
            ws.send_text("hi")
            assert ws.receive_text() == "hi"


def test_sync_websocket_rejects_unexpected_subprotocol(srv, cfg, monkeypatch):
    monkeypatch.setattr("wirehawk.web.websocket._NEGOTIATED", frozenset())  # so that this server can break the rule
    with SyncClient(cfg) as c, pytest.raises(WebSocketHandshakeError, match="unexpected subprotocol 'rogue'"):
        c.websocket(srv.url() + "/rogue-ws", subprotocols=["chat"])


# ====================================================== async client (live)


@pytest.mark.parametrize("method", METHODS)
async def test_async_verb_helpers(srv, cfg, method):
    async with AsyncClient(cfg, base_url=srv.url()) as c:
        r = await getattr(c, method.lower())("/echo")
        assert r.status_code == 200 and r.headers["x-method"] == method


async def test_async_stream_and_redirect_chain(srv, cfg):
    async with AsyncClient(cfg, base_url=srv.url()) as c:
        async with c.stream("GET", "/stream") as r:
            assert [line async for line in r.iter_lines()] == ["alpha", "beta", "\u00e9t\u00e9", "tail"]
        async with c.stream("GET", "/redirect/302?to=/redirect/308") as r:
            assert [h.status_code for h in r.history] == [302, 308]
            assert (await r.read()).startswith(b"{")
        r = await c.get("/redirect/301", follow_redirects=False)
        assert r.status_code == 301 and r.history == []
        r = await c.get("/noloc")
        assert r.status_code == 302 and r.history == []
        r = await c.get("/redirect/302", auth=("u", "p"))
        assert r.json()["headers"]["authorization"] == "Basic dTpw"


async def test_async_connect_retries_and_closed(cfg: ClientConfig, refused_port: int) -> None:
    c = AsyncClient(cfg, retries=RetryConfig(connect_retries=1, backoff_factor=0.0))
    with pytest.raises(ConnectError):
        await c.get(f"http://127.0.0.1:{refused_port}/")
    await c.close()
    with pytest.raises(RuntimeError, match="client is closed"):
        await c.get(f"http://127.0.0.1:{refused_port}/")


async def test_async_websocket_headers_and_rogue_subprotocol(srv, cfg, monkeypatch):
    monkeypatch.setattr("wirehawk.web.websocket._NEGOTIATED", frozenset())  # so that this server can break the rule
    async with AsyncClient(cfg) as c:
        ws = await c.websocket(srv.url() + "/ws", headers={"X-T": "1"}, subprotocols=["chat"], timeout=5)
        async with ws:
            assert ws.subprotocol == "chat"
            await ws.send_text("hi")
            assert await ws.receive_text() == "hi"
        with pytest.raises(WebSocketHandshakeError, match="unexpected subprotocol 'rogue'"):
            await c.websocket(srv.url() + "/rogue-ws", subprotocols=["chat"])


# ================================================== response class per form


class RecordingAuth(Auth):
    """Records the class of every response the auth flow receives (and answers one 401 retry)."""

    def __init__(self) -> None:
        self.seen: list[type] = []

    def auth_flow(self, request: Request) -> AuthFlow:
        response = yield request
        self.seen.append(type(response))
        if response.status_code == 401:
            yield request


def test_sync_client_returns_sync_responses_everywhere(srv, cfg):
    auth = RecordingAuth()
    with SyncClient(cfg, base_url=srv.url(), auth=auth) as c:
        r = c.get("/redirect/302?to=/redirect/308")
        assert type(r) is SyncResponse and r.status_code == 200
        assert [type(h) for h in r.history] == [SyncResponse, SyncResponse]
        assert set(auth.seen) == {SyncResponse}  # one per hop
        with c.stream("GET", "/redirect/302?to=/stream") as streamed:
            assert type(streamed) is SyncResponse and type(streamed.history[0]) is SyncResponse
            assert b"".join(streamed.iter_bytes()) == b"".join(STREAM_CHUNKS)
        with pytest.raises(HTTPStatusError) as info:
            c.get("/status/404").raise_for_status()
        assert type(info.value.response) is SyncResponse
        assert isinstance(info.value.response, Response)


async def test_async_client_returns_async_responses_everywhere(srv, cfg):
    auth = RecordingAuth()
    async with AsyncClient(cfg, base_url=srv.url(), auth=auth) as c:
        r = await c.get("/redirect/302?to=/redirect/308")
        assert type(r) is AsyncResponse and r.status_code == 200
        assert [type(h) for h in r.history] == [AsyncResponse, AsyncResponse]
        assert set(auth.seen) == {AsyncResponse}
        async with c.stream("GET", "/redirect/302?to=/stream") as streamed:
            assert type(streamed) is AsyncResponse and type(streamed.history[0]) is AsyncResponse
            assert b"".join([chunk async for chunk in streamed.iter_bytes()]) == b"".join(STREAM_CHUNKS)
        with pytest.raises(HTTPStatusError) as info:
            (await c.get("/status/503")).raise_for_status()
        assert type(info.value.response) is AsyncResponse
        assert isinstance(info.value.response, Response)


def test_client_base_is_not_instantiable():
    with pytest.raises(TypeError, match=r"use SyncClient \(blocking\) or AsyncClient \(asyncio\)"):
        Client()
    assert issubclass(SyncClient, Client) and issubclass(AsyncClient, Client)
    assert not issubclass(AsyncClient, SyncClient) and not issubclass(SyncClient, AsyncClient)
    for name in ("get", "send", "stream", "websocket", "close", "__enter__", "__aenter__"):
        assert not hasattr(Client, name)  # the base has no blocking or awaitable methods
    public = {n for n in dir(SyncClient) if not n.startswith("_")}
    assert public == {n for n in dir(AsyncClient) if not n.startswith("_")}
    assert inspect.iscoroutinefunction(AsyncClient.close) and not inspect.iscoroutinefunction(SyncClient.close)


# ================================================================ module API


@pytest.fixture
def default_client(monkeypatch, _reset_defaults):
    for name in ("http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.upper(), raising=False)
    return DefaultClient


@pytest.mark.parametrize("method", METHODS)
def test_module_level_verbs(srv, default_client, method):
    fn = getattr(wirehawk.client, method.lower())
    r = fn(srv.url() + "/echo")
    assert r.status_code == 200 and r.headers["x-method"] == method


def test_module_level_request_stream_and_websocket(srv, default_client):
    assert wirehawk.client.request("PUT", srv.url() + "/echo", content=b"x").json()["body"] == "x"
    with wirehawk.client.stream("GET", srv.url() + "/stream") as r:
        assert r.read() == b"".join(STREAM_CHUNKS)
    with wirehawk.client.websocket_connect(srv.url() + "/ws", subprotocols=["chat"], timeout=5.0) as ws:
        ws.send_text("m")
        assert ws.receive_text() == "m"


@pytest.mark.parametrize("owner", [DefaultClient, DefaultAsyncClient])
def test_default_client_registers_atexit_once(default_client, owner, monkeypatch):
    registered: list[object] = []
    monkeypatch.setattr("wirehawk.client.api.atexit.register", registered.append)
    for _ in range(3):
        owner.get()
    assert registered == [owner._close_at_exit]


def test_async_client_reused_across_event_loops(srv, cfg):
    """The client's cached LoopBridge must not keep a finished loop alive or break on the next one."""
    c = AsyncClient(cfg, base_url=srv.url())

    async def one() -> int:
        return (await c.get("/echo")).status_code

    assert asyncio.run(one()) == 200
    gc.collect()  # the first loop is gone; the client still holds its (closed) bridge
    assert c._bridge is not None and c._bridge.closed

    async def last() -> int:
        try:
            return await one()
        finally:
            await c.close()

    assert asyncio.run(last()) == 200


class _Declining:
    """An installed interceptor that lets every request through to the network."""

    def __init__(self) -> None:
        self.seen: list[str] = []

    def _intercepts(self, client: object, request: Request) -> bool:
        self.seen.append(str(request.url))
        return False

    def _send_sync(self, client: object, request: Request, stream: bool) -> object:
        raise AssertionError("not intercepted")

    async def _send_async(self, client: object, request: Request, stream: bool) -> object:
        raise AssertionError("not intercepted")


async def test_declining_interceptor_passes_requests_to_the_network(srv, cfg):
    interceptor = _Declining()
    with install_interceptor(interceptor):
        async with AsyncClient(cfg, base_url=srv.url()) as ac:
            assert (await ac.get("/status/204")).status_code == 204
        with SyncClient(cfg, base_url=srv.url()) as c:
            assert c.get("/status/204").status_code == 204
    assert len(interceptor.seen) == 2


async def test_async_module_helpers(srv, default_client):
    for method in METHODS:
        r = await getattr(wirehawk, "a" + method.lower())(srv.url() + "/echo")
        assert r.status_code == 200 and r.headers["x-method"] == method
    async with wirehawk.astream("GET", srv.url() + "/stream") as r:
        assert await r.read() == b"".join(STREAM_CHUNKS)
    async with await wirehawk.awebsocket_connect(srv.url() + "/ws", subprotocols=["chat"], timeout=5.0) as ws:
        await ws.send_text("m")
        assert await ws.receive_text() == "m"


def test_async_default_across_loops(srv, default_client):
    url = srv.url() + "/echo"
    assert asyncio.run(wirehawk.aget(url)).status_code == 200
    first = DefaultAsyncClient.get()
    gc.collect()
    assert asyncio.run(wirehawk.aget(url)).status_code == 200
    assert DefaultAsyncClient.get() is first


async def test_async_default_shutdown_and_concurrent_requests(srv, default_client):
    url = srv.url() + "/echo"
    responses = await asyncio.gather(*(wirehawk.aget(url) for _ in range(4)))
    assert all(r.status_code == 200 for r in responses)
    client = DefaultAsyncClient.get()
    DefaultAsyncClient._close_at_exit()
    assert not client.is_closed
    assert not client._pool._groups
    assert (await client.get(url)).status_code == 200


async def test_helper_pool_owned_until_last_close(default_client):
    sync, asynchronous = await asyncio.gather(
        asyncio.to_thread(default_client.get), asyncio.to_thread(DefaultAsyncClient.get)
    )
    pool = sync._pool
    assert asynchronous._pool is pool
    DefaultAsyncClient._close_at_exit()
    assert not pool.is_closed
    DefaultClient._close_at_exit()
    assert not pool.is_closed
    assert not sync.is_closed and not asynchronous.is_closed


def test_default_client_accessors(default_client):
    # Both lookups work without a running event loop.
    sync = wirehawk.SyncClient.default()
    asynchronous = wirehawk.AsyncClient.default()
    assert sync is SyncClient.default() is default_client.get()
    assert asynchronous is AsyncClient.default() is DefaultAsyncClient.get()
    assert sync._pool is asynchronous._pool


async def test_library_client_fallback(srv, default_client):
    url = srv.url() + "/echo"

    def fetch(client=None):
        if client is None:
            client = SyncClient.default()
        return client.get(url).json()["headers"].get("x-library")

    async def fetch_async(client=None):
        if client is None:
            client = AsyncClient.default()
        return (await client.get(url)).json()["headers"].get("x-library")

    with SyncClient(headers={"X-Library": "sync"}) as sync:
        assert await asyncio.to_thread(fetch, sync) == "sync"
    async with AsyncClient(headers={"X-Library": "async"}) as asynchronous:
        assert await fetch_async(asynchronous) == "async"
    assert await asyncio.to_thread(fetch) is None
    assert await fetch_async() is None


_SHARED_ERROR = (
    "shared default client is owned by wirehawk.*releases its connections at interpreter exit.*create your own client"
)


def test_shared_sync_lifetime(srv, default_client):
    client = SyncClient.default()
    with pytest.raises(RuntimeError, match=_SHARED_ERROR):
        client.close()
    entered = False
    with pytest.raises(RuntimeError, match=_SHARED_ERROR):
        with client:
            entered = True
    assert not entered
    assert client is SyncClient.default()
    assert client.get(srv.url() + "/echo").status_code == 200
    assert wirehawk.get(srv.url() + "/echo").status_code == 200


async def test_shared_async_lifetime(srv, default_client):
    client = AsyncClient.default()
    with pytest.raises(RuntimeError, match=_SHARED_ERROR):
        await client.close()
    entered = False
    with pytest.raises(RuntimeError, match=_SHARED_ERROR):
        async with client:
            entered = True
    assert not entered
    assert client is AsyncClient.default()
    assert (await client.get(srv.url() + "/echo")).status_code == 200
    assert (await wirehawk.aget(srv.url() + "/echo")).status_code == 200


@pytest.mark.parametrize("cls", [SyncClient, AsyncClient])
async def test_shared_identity_across_threads(cls, default_client):
    clients = await asyncio.wait_for(asyncio.gather(*(asyncio.to_thread(cls.default) for _ in range(8))), 10)
    assert all(client is cls.default() for client in clients)


async def test_owned_client_lifetime():
    class CustomSync(SyncClient):
        pass

    class CustomAsync(AsyncClient):
        pass

    for sync, asynchronous in ((SyncClient, AsyncClient), (CustomSync, CustomAsync)):
        with sync() as client:
            assert not client.is_closed
        async with asynchronous() as other:
            assert not other.is_closed
        assert client.is_closed and other.is_closed


def test_shared_shutdown_at_exit(srv):
    import subprocess
    import sys

    code = """
import asyncio
import atexit
import sys
import wirehawk

url = sys.argv[1]

@atexit.register
def report():
    assert not sync._pool._groups
    assert sync is wirehawk.SyncClient.default()
    assert asynchronous is wirehawk.AsyncClient.default()
    assert sync.get(url, timeout=3).status_code == 200
    assert wirehawk.get(url, timeout=3).status_code == 200
    assert asyncio.run(asynchronous.get(url, timeout=3)).status_code == 200
    assert asyncio.run(wirehawk.aget(url, timeout=3)).status_code == 200
    print("done")

sync = wirehawk.SyncClient.default()
asynchronous = wirehawk.AsyncClient.default()
assert sync.get(url, timeout=3).status_code == 200
assert asyncio.run(asynchronous.get(url, timeout=3)).status_code == 200
assert sync._pool._groups
"""
    result = subprocess.run(
        [sys.executable, "-Walways::ResourceWarning", "-c", code, srv.url() + "/echo"],
        capture_output=True,
        text=True,
        timeout=25,
        check=True,
    )
    assert not result.stderr
    assert result.stdout.strip() == "done"


@pytest.mark.parametrize("client", [SyncClient, AsyncClient])
def test_the_config_is_not_copied_for_the_same_redirect_setting(client):
    config = ClientConfig(trust_env=False, redirects=RedirectConfig(max_redirects=3))
    c = client(config)
    assert c._resolve_redirects(True) is config.redirects
    assert c._resolve_redirects(False) == RedirectConfig(follow=False, max_redirects=3)
    c._close_pools()


def no_flow(*args: Any) -> Any:
    raise AssertionError("a request without auth and redirects needs no generator")


def test_an_ordinary_request_needs_no_flow_sync(srv, cfg, monkeypatch):
    monkeypatch.setattr(SyncClient, "_flow", no_flow)
    with SyncClient(cfg, base_url=srv.url()) as c:
        r = c.get("/status/204")
        assert (r.status_code, r.history) == (204, [])
        assert timedelta(0) < r.elapsed < timedelta(seconds=30)
        with pytest.raises(AssertionError, match="no generator"):
            c.get("/status/204", auth=("u", "p"))
        with pytest.raises(AssertionError, match="no generator"):
            c.get("/redirect/302")


async def test_an_ordinary_request_needs_no_flow_async(srv, cfg, monkeypatch):
    monkeypatch.setattr(AsyncClient, "_flow", no_flow)
    async with AsyncClient(cfg, base_url=srv.url()) as c:
        r = await c.get("/status/204")
        assert (r.status_code, r.history) == (204, [])
        assert timedelta(0) < r.elapsed < timedelta(seconds=30)
        with pytest.raises(AssertionError, match="no generator"):
            await c.get("/status/204", auth=("u", "p"))
        with pytest.raises(AssertionError, match="no generator"):
            await c.get("/redirect/302")


async def test_request_fields_and_header_encodings(srv, cfg):
    url = srv.url() + "/echo#fragment"
    headers = {"X-ASCII": "text", "X-Latin": "café", "X-Wide": "€"}
    with SyncClient(cfg) as sync:
        first = sync.put(
            url, headers=headers, content=b"abc", timeout=3, http_version=HTTPVersion.HTTP_1_1, fresh_connection=True
        )
    async with AsyncClient(cfg) as asynchronous:
        second = await asynchronous.put(
            url, headers=headers, content=b"abc", timeout=3, http_version=HTTPVersion.HTTP_1_1, fresh_connection=True
        )
    for response in (first, second):
        request = response.request
        assert request.method == "PUT" and request.url.fragment == ""
        assert request.timeout == Timeout.of(3)
        assert request.http_version is HTTPVersion.HTTP_1_1
        assert request.fresh_connection is True
        assert response.json()["body"] == "abc"
        seen = response.json()["headers"]
        assert seen["x-ascii"] == "text"
        assert seen["x-latin"] == "café"
        assert seen["x-wide"] == "€".encode().decode("latin-1")


def test_iter_lines_in_small_pieces_sync():
    chunks = [bytes([b]) for b in "one\r\n\n\r\r\né\u20ac\r\ntail\r".encode()]
    assert list(fake_response(stream=FakeStream(chunks)).iter_lines()) == ["one", "", "", "é\u20ac", "tail\r"]


async def test_iter_lines_in_small_pieces_async():
    chunks = [bytes([b]) for b in "one\r\n\n\r\r\né\u20ac\r\ntail\r".encode()]
    bridge = SimpleNamespace(loop=asyncio.get_running_loop(), native=None)
    r = fake_response(stream=FakeStream(chunks), bridge=bridge)
    assert [line async for line in r.iter_lines()] == ["one", "", "", "é\u20ac", "tail\r"]


#: One line of 8 MiB. Reading it again with each chunk takes many seconds, and once some milliseconds.
LONG_LINE = [b"x" * 1024] * 8192


def test_a_long_line_is_read_once_sync():
    r = fake_response(stream=FakeStream([*LONG_LINE, b"\nend"]))
    start = time.thread_time()
    assert [len(line) for line in r.iter_lines()] == [8 << 20, 3]
    assert time.thread_time() - start < 1


async def test_a_long_line_is_read_once_async():
    bridge = SimpleNamespace(loop=asyncio.get_running_loop(), native=None)
    r = fake_response(stream=FakeStream([*LONG_LINE, b"\nend"]), bridge=bridge)
    start = time.thread_time()
    assert [len(line) async for line in r.iter_lines()] == [8 << 20, 3]
    assert time.thread_time() - start < 1
