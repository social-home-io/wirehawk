"""make_mocked_request / make_mocked_sync_request: real requests without a server."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable, Iterator

import pytest
from wirehawk.exceptions import ConnectionClosedError
from wirehawk.http import Address
from wirehawk.json import JSONCodec
from wirehawk.testing import WirehawkClientFactory, make_mocked_request, make_mocked_sync_request
from wirehawk.web import (
    Application,
    BaseRequest,
    HTTPBadRequest,
    HTTPNotFound,
    Request,
    Response,
    ServerConfig,
    ServerLimits,
    StreamResponse,
    SyncRequest,
)
from wirehawk.web.exceptions import HTTPRequestEntityTooLarge


# ------------------------------------------------------------------ metadata (both kinds)
@pytest.mark.parametrize("make", [make_mocked_request, make_mocked_sync_request])
def test_request_line_headers_and_query(make) -> None:
    req = make(
        "POST",
        "/api/x%20y?a=1&b=2&a=3&empty=",
        [("X-Multi", "one"), ("x-multi", "two"), ("Host", "example.test:8080"), ("Cookie", "s=abc")],
    )
    assert isinstance(req, Request if make is make_mocked_request else SyncRequest)
    assert req.method == "POST"
    assert req.path == "/api/x y" and req.raw_path == "/api/x%20y"
    assert req.query_string == "a=1&b=2&a=3&empty="
    assert req.query == {"a": "1", "b": "2", "empty": ""}
    assert req.query_all("a") == ["1", "3"]
    assert req.headers.get_all("X-MULTI") == ["one", "two"]
    assert req.cookies == {"s": "abc"}
    assert req.host == "example.test:8080"
    assert str(req.url) == "http://example.test:8080/api/x%20y?a=1&b=2&a=3&empty="
    assert req.http_version == "HTTP/1.1" and req.scheme == "http" and not req.secure
    assert req.remote_address == Address("127.0.0.1", 0)
    assert req.tls is None and not req.is_websocket and req.keep_alive
    assert req.content_length is None
    assert req.match_info == {} and req.match_info.route is None
    assert isinstance(req.app, Application) and req.state == {}
    assert repr(req).endswith(" POST /api/x%20y?a=1&b=2&a=3&empty=>")


@pytest.mark.parametrize("make", [make_mocked_request, make_mocked_sync_request])
def test_options(make) -> None:
    app = Application()
    app["db"] = "the-db"
    req = make(
        "GET",
        "/users/42",
        {"X-Forwarded-For": "203.0.113.7, 10.0.0.1", "Content-Length": "12"},
        match_info={"id": "42"},
        app=app,
        remote=("10.0.0.1", 4444),
        http_version="HTTP/2",
        scheme="https",
    )
    assert req.match_info["id"] == "42"
    assert req.app is app and req.app["db"] == "the-db"
    assert req.remote_address == Address("10.0.0.1", 4444)
    assert req.headers["x-forwarded-for"] == "203.0.113.7, 10.0.0.1"  # as sent: peer-IP logic sees both
    assert req.content_length == 12
    assert req.http_version == "HTTP/2" and req.secure and req.url.scheme == "https"
    assert req.host == "localhost"  # no Host header: the default authority
    assert req.keep_alive
    assert not make("GET", "/", {"Connection": "close"}).keep_alive
    assert make("GET", "/", remote="::1").remote_address == Address("::1", 0)
    assert make("GET", "/", remote=Address("192.0.2.1", 1)).remote_address == Address("192.0.2.1", 1)
    assert make("GET", "/", http_version="HTTP/1.0").keep_alive is False
    assert make("GET", "/", {"Connection": "keep-alive"}, http_version="HTTP/1.0").keep_alive


@pytest.mark.parametrize("make", [make_mocked_request, make_mocked_sync_request])
def test_invalid_content_length_header_is_kept_for_the_code_under_test(make) -> None:
    # A real server rejects it before any handler runs; a mocked request
    # lets a middleware's own parsing be tested.
    req = make("POST", "/", {"Content-Length": "abc"})
    assert req.headers["content-length"] == "abc" and req.content_length is None
    assert make("POST", "/", {"Content-Length": " 12\t"}).content_length == 12
    assert make("POST", "/", {"Content-Length": "9" * 5000}).content_length is None  # no int() blow-up
    assert make("POST", "/", {"Content-Length": "-1"}).content_length is None


@pytest.mark.parametrize("make", [make_mocked_request, make_mocked_sync_request])
def test_method_and_header_values_are_kept_as_given(make) -> None:
    assert make("get", "/").method == "get"  # methods are case-sensitive (RFC 9110 9.1)
    assert make("GET", "/", {"X": "a\tb \u00e9"}).headers["x"] == "a\tb \u00e9"


@pytest.mark.parametrize("make", [make_mocked_request, make_mocked_sync_request])
def test_non_ascii_path(make) -> None:
    req = make("GET", "/caf\u00e9?q=\u00fc")
    assert req.path == "/caf\u00e9"
    assert req.query == {"q": "\u00fc"}


@pytest.mark.parametrize("make", [make_mocked_request, make_mocked_sync_request])
@pytest.mark.parametrize(
    ("args", "kwargs"),
    [
        (("GET", "/a b"), {}),
        (("GET", "/a\r\nX: y"), {}),
        (("GET", "relative"), {}),
        (("G T", "/"), {}),
        (("GET", "/", {"X": "a\x01b"}), {}),
        (("GET", "/", {"X": "a\x7fb"}), {}),
        (("GET", "/", {"X": "\u20ac"}), {}),
        (("GET", "/"), {"remote": "example.test"}),
        (("GET", "/"), {"remote": ("1.2.3.4", True)}),
        (("GET", "/"), {"remote": ("::1", 1, 0, 0)}),
        (("GET", "/", {"X": "a\r\nb"}), {}),
        (("GET", "/", {"Bad Name": "v"}), {}),
        (("GET", "/"), {"http_version": "HTTP/9"}),
        (("GET", "/"), {"scheme": "ftp"}),
        (("GET", "/"), {"remote": ("1.2.3.4", 70000)}),
    ],
)
def test_rejects_what_no_server_would_deliver(make, args, kwargs) -> None:
    with pytest.raises(ValueError):
        make(*args, **kwargs)


# ------------------------------------------------------------------ body
async def test_async_body() -> None:
    body = b'{"a": [1, 2]}'
    assert await make_mocked_request("POST", "/", body=body).read() == body
    assert await make_mocked_request("POST", "/", body=body).json() == {"a": [1, 2]}
    assert await make_mocked_request("POST", "/", body="h\u00e9".encode()).text() == "h\u00e9"
    req = make_mocked_request("POST", "/", body=body)
    assert [c async for c in req.iter_chunks()] == [body]
    assert await req.read() == b""  # streamed: consumed, like a served request
    form = await make_mocked_request(
        "POST", "/", {"Content-Type": "application/x-www-form-urlencoded"}, body=b"a=1&b=x+y"
    ).post()
    assert form["a"] == "1" and form["b"] == "x y"
    assert await make_mocked_request("GET", "/").read() == b""
    assert [c async for c in make_mocked_request("GET", "/").iter_chunks()] == []
    with pytest.raises(HTTPBadRequest):
        await make_mocked_request("POST", "/", body=b"{").json()


def test_sync_body() -> None:
    body = b'{"a": [1, 2]}'
    assert make_mocked_sync_request("POST", "/", body=body).read() == body
    assert make_mocked_sync_request("POST", "/", body=body).json() == {"a": [1, 2]}
    assert make_mocked_sync_request("POST", "/", body="h\u00e9".encode()).text() == "h\u00e9"
    req = make_mocked_sync_request("POST", "/", body=body)
    assert list(req.iter_chunks()) == [body]
    form = make_mocked_sync_request(
        "POST", "/", {"Content-Type": "application/x-www-form-urlencoded"}, body=b"a=1&b=x+y"
    ).post()
    assert form["a"] == "1" and form["b"] == "x y"
    assert make_mocked_sync_request("GET", "/").read() == b""


def test_json_codec_comes_from_the_app() -> None:
    calls: list[bytes] = []

    class Codec(JSONCodec):
        def loads(self, data: bytes | str) -> object:
            calls.append(bytes(data) if isinstance(data, bytes) else data.encode())
            return "decoded"

    app = Application(config=ServerConfig(json=Codec()))
    assert make_mocked_sync_request("POST", "/", body=b"[]", app=app).json() == "decoded"
    assert calls == [b"[]"]


# ------------------------------------------------------------------ middlewares and handlers
async def test_async_middleware_unit_test() -> None:
    async def peer_mw(request: Request, handler: Callable[[Request], Awaitable[StreamResponse]]) -> StreamResponse:
        if request.remote_address.host == "10.0.0.66":
            return Response(status=429)
        request.state["peer"] = request.remote_address.host
        return await handler(request)

    async def handler(request: Request) -> Response:
        return Response(text=request.state["peer"])

    resp = await peer_mw(make_mocked_request("GET", "/", remote="10.0.0.1"), handler)
    assert isinstance(resp, Response) and resp.text == "10.0.0.1"
    assert (await peer_mw(make_mocked_request("GET", "/", remote="10.0.0.66"), handler)).status == 429


def test_sync_middleware_unit_test() -> None:
    def peer_mw(request: SyncRequest, handler: Callable[[SyncRequest], StreamResponse]) -> StreamResponse:
        if request.remote_address.host == "10.0.0.66":
            return Response(status=429)
        request.state["peer"] = request.remote_address.host
        return handler(request)

    def handler(request: SyncRequest) -> Response:
        return Response(text=request.state["peer"])

    resp = peer_mw(make_mocked_sync_request("GET", "/", remote="10.0.0.1"), handler)
    assert isinstance(resp, Response) and resp.text == "10.0.0.1"
    assert peer_mw(make_mocked_sync_request("GET", "/", remote="10.0.0.66"), handler).status == 429


@pytest.mark.parametrize("make", [make_mocked_request, make_mocked_sync_request])
@pytest.mark.parametrize(("body", "headers"), [(b"abc", {}), (b"", {"Content-Length": "3"})])
async def test_mocked_body_cap(make, body, headers) -> None:
    app = Application(config=ServerConfig(limits=ServerLimits(max_body_size=4)))
    req = make("POST", "/", headers, app=app, body=body)
    assert req.body_exists is bool(body)
    assert req.can_read_body is bool(body)
    assert req.max_body_size == 4
    req.set_max_body_size(2)
    for reader in (req.content, req):
        with pytest.raises(HTTPRequestEntityTooLarge):
            if isinstance(req, Request):
                await reader.read()
            else:
                reader.read()
        assert req._body_rejected
        assert req.content.at_eof()
    with pytest.raises(RuntimeError):
        req.set_max_body_size(0)


@pytest.mark.parametrize("make", [make_mocked_request, make_mocked_sync_request])
async def test_mocked_content(make) -> None:
    req = make("POST", "/", body=b"abc")
    assert req.body_exists and req.can_read_body
    req.set_max_body_size(3)
    if isinstance(req, Request):
        assert await req.content.readexactly(1) == b"a"
        assert await req.read() == b"bc"
    else:
        assert req.content.readexactly(1) == b"a"
        assert req.read() == b"bc"
    assert req.body_exists and not req.can_read_body
    with pytest.raises(RuntimeError):
        req.set_max_body_size(0)


@pytest.mark.parametrize("make", [make_mocked_request, make_mocked_sync_request])
async def test_mocked_multipart(make) -> None:
    body = b'--test\r\nContent-Disposition: form-data; name="field"\r\n\r\nvalue\r\n--test--\r\n'
    req = make("POST", "/", {"Content-Type": "multipart/form-data; boundary=test"}, body=body)
    assert req.can_read_body
    if isinstance(req, Request):
        parts = [(part.name, await part.text()) async for part in await req.multipart()]
    else:
        parts = [(part.name, part.text()) for part in req.multipart()]
    assert parts == [("field", "value")]
    # The multipart reader leaves the epilogue in the shared content stream.
    remaining = await req.content.read() if isinstance(req, Request) else req.content.read()
    assert remaining == b"\r\n"
    assert req.content.at_eof()


async def test_mocked_requests_use_active_app_prepare_hooks(wirehawk_client: WirehawkClientFactory) -> None:
    app = Application()
    prepared: list[str] = []

    def hook(request: BaseRequest, response: StreamResponse) -> None:
        prepared.append(request.path)

    app.on_response_prepare.append(hook)
    await wirehawk_client(app)
    await Response().send_async(make_mocked_request("GET", "/async", app=app))
    req = make_mocked_sync_request("GET", "/sync", app=app)
    StreamResponse(content=[b"data"]).send_sync(req)
    req.abort()
    assert not req.aborted
    assert prepared == ["/async", "/sync"]


async def test_async_streaming_response_and_abort() -> None:
    req = make_mocked_request("GET", "/")
    resp = StreamResponse()
    await resp.prepare(req)  # accepted and discarded: no connection
    await resp.write(b"data")
    await resp.write_eof()
    assert resp.prepared
    assert not req.aborted
    req.abort()  # the response is complete: nothing left to drop
    assert not req.aborted
    req = make_mocked_request("GET", "/")
    req.abort()
    assert req.aborted


def test_sync_abort() -> None:
    req = make_mocked_sync_request("GET", "/")
    assert not req.aborted
    req.abort(connection=True)
    assert req.aborted
    req = make_mocked_sync_request("GET", "/")
    Response(text="x").send_sync(req)
    req.abort()
    assert not req.aborted


async def test_websocket_upgrade_is_refused() -> None:
    headers = {
        "Upgrade": "websocket",
        "Connection": "Upgrade",
        "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
        "Sec-WebSocket-Version": "13",
    }
    req = make_mocked_request("GET", "/ws", headers)
    assert req.is_websocket
    with pytest.raises(RuntimeError, match="mocked request"):
        await req.websocket()
    sreq = make_mocked_sync_request("GET", "/ws", headers)
    assert sreq.is_websocket
    with pytest.raises(RuntimeError, match="mocked request"):
        sreq.websocket()


def test_unmatched_match_info_raises_like_the_router() -> None:
    req = make_mocked_sync_request("GET", "/")
    with pytest.raises(HTTPNotFound):
        req.match_info.raise_unmatched(req.method)


async def test_async_writes_after_abort_fail_as_closed() -> None:
    req = make_mocked_request("GET", "/")
    resp = StreamResponse()
    await resp.prepare(req)
    req.abort()
    with pytest.raises(ConnectionClosedError):
        await resp.write(b"more")
    with pytest.raises(ConnectionClosedError):
        await resp.write_eof()
    assert req.aborted and not req._channel.finished
    with pytest.raises(ConnectionClosedError):
        await StreamResponse().prepare(req)


def test_sync_writes_after_abort_fail_as_closed() -> None:
    req = make_mocked_sync_request("GET", "/")

    def body() -> Iterator[bytes]:
        yield b"part"
        req.abort()
        yield b"more"

    with pytest.raises(ConnectionClosedError):
        StreamResponse(content=body()).send_sync(req)
    assert req.aborted and not req._channel.finished


def test_sync_streaming_response_and_abort() -> None:
    req = make_mocked_sync_request("GET", "/")
    resp = StreamResponse()
    resp.prepare_sync(req)  # accepted and discarded: no connection
    resp.write_sync(b"data")
    resp.write_eof_sync(trailers={"X-Checksum": "abc"})
    assert resp.prepared
    assert not req.aborted
    req.abort()  # the response is complete: nothing left to drop
    assert not req.aborted


def test_sync_manual_writes_after_abort_fail_as_closed() -> None:
    req = make_mocked_sync_request("GET", "/")
    resp = StreamResponse()
    resp.prepare_sync(req)
    req.abort()
    with pytest.raises(ConnectionClosedError):
        resp.write_sync(b"more")
    with pytest.raises(ConnectionClosedError):
        resp.write_eof_sync()
    assert req.aborted and not req._channel.finished
    with pytest.raises(ConnectionClosedError):
        StreamResponse().prepare_sync(req)


async def test_mocked_streams_run_the_prepare_hooks_once(wirehawk_client: WirehawkClientFactory) -> None:
    app = Application()
    prepared: list[str] = []

    def hook(request: BaseRequest, response: StreamResponse) -> None:
        prepared.append(request.path)

    app.on_response_prepare.append(hook)
    await wirehawk_client(app)
    resp = StreamResponse()
    req = make_mocked_request("GET", "/async", app=app)
    await resp.prepare(req)
    await resp.prepare(req)
    await resp.send_async(req)  # the dispatcher's finish: no second hook run
    sresp = StreamResponse()
    sreq = make_mocked_sync_request("GET", "/sync", app=app)
    sresp.prepare_sync(sreq)
    sresp.prepare_sync(sreq)
    sresp.send_sync(sreq)
    assert prepared == ["/async", "/sync"]
    assert req._channel.finished and sreq._channel.finished


async def test_stream_methods_refuse_the_other_form() -> None:
    req = make_mocked_request("GET", "/")
    sreq = make_mocked_sync_request("GET", "/")
    with pytest.raises(TypeError, match=r"needs a SyncRequest; use await prepare\(\)"):
        StreamResponse().prepare_sync(req)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"needs an async Request; use prepare_sync\(\)"):
        await StreamResponse().prepare(sreq)  # type: ignore[arg-type]
    resp = StreamResponse()
    await resp.prepare(req)
    with pytest.raises(TypeError, match=r"prepared with prepare\(\); use await write\(\)"):
        resp.write_sync(b"x")
    with pytest.raises(TypeError, match=r"prepared with prepare\(\); use await write_eof\(\)"):
        resp.write_eof_sync()
    with pytest.raises(TypeError, match=r"needs a SyncRequest"):
        resp.prepare_sync(req)  # type: ignore[arg-type]  # checked before "already prepared"
    sresp = StreamResponse()
    sresp.prepare_sync(sreq)
    with pytest.raises(TypeError, match=r"prepared with prepare_sync\(\); use write_sync\(\)"):
        await sresp.write(b"x")
    with pytest.raises(TypeError, match=r"prepared with prepare_sync\(\); use write_eof_sync\(\)"):
        await sresp.write_eof()
    assert not sreq._channel.finished
    sresp.write_eof_sync()
    assert sreq._channel.finished


async def test_a_started_generator_body_is_closed_when_prepare_fails() -> None:
    closed: list[str] = []

    def body(kind: str) -> Iterator[bytes]:
        try:
            yield b"first"
            yield b"second"
        finally:
            closed.append(kind)

    async def abody() -> AsyncIterator[bytes]:
        try:
            yield b"first"
            yield b"second"
        finally:
            closed.append("async-gen")

    req = make_mocked_request("GET", "/")
    req.abort()
    gen = body("async")
    next(gen)  # started by the application: its cleanup is pending
    with pytest.raises(ConnectionClosedError):
        await StreamResponse(content=gen).send_async(req)
    agen = abody()
    await anext(agen)
    with pytest.raises(ConnectionClosedError):
        await StreamResponse(content=agen).send_async(req)
    sreq = make_mocked_sync_request("GET", "/")
    sreq.abort()
    sgen = body("sync")
    next(sgen)
    with pytest.raises(ConnectionClosedError):
        StreamResponse(content=sgen).send_sync(sreq)
    assert closed == ["async", "async-gen", "sync"]
