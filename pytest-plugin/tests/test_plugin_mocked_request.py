"""make_mocked_async_request / make_mocked_sync_request: real requests without a server."""

from __future__ import annotations

import inspect
from collections.abc import AsyncIterator, Awaitable, Callable, Generator, Iterator
from pathlib import Path

import pytest
from wirehawk.exceptions import ConnectionClosedError
from wirehawk.http import Address
from wirehawk.json import JSONCodec
from wirehawk.testing import WirehawkAsyncClientFactory, make_mocked_async_request, make_mocked_sync_request
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncStreamResponse,
    EventSourceResponse,
    FileResponse,
    HTTPBadRequest,
    HTTPNotFound,
    Listener,
    ListenerKind,
    Request,
    Response,
    ServerConfig,
    ServerLimits,
    StreamResponse,
    SyncRequest,
    SyncStreamResponse,
    json_response,
)
from wirehawk.web.exceptions import HTTPRequestEntityTooLarge


# ------------------------------------------------------------------ metadata (both kinds)
@pytest.mark.parametrize("make", [make_mocked_async_request, make_mocked_sync_request])
def test_repr_is_printable_and_has_no_query(make) -> None:
    name = "AsyncRequest" if make is make_mocked_async_request else "SyncRequest"
    req = make("GET", "/caf\xe9/\x9b/a%0Ab?token=hush")
    assert repr(req) == f"<{name} GET /caf%C3%A9/%C2%9B/a%0Ab>"
    assert req.path_qs == "/caf%C3%A9/%C2%9B/a%0Ab?token=hush" and "token=hush" in str(req.url)
    assert repr(make("OPTIONS", "*")) == f"<{name} OPTIONS *>"


@pytest.mark.parametrize("make", [make_mocked_async_request, make_mocked_sync_request])
def test_request_line_headers_and_query(make) -> None:
    req = make(
        "POST",
        "/api/x%20y?a=1&b=2&a=3&empty=",
        [("X-Multi", "one"), ("x-multi", "two"), ("Host", "example.test:8080"), ("Cookie", "s=abc")],
    )
    assert isinstance(req, AsyncRequest if make is make_mocked_async_request else SyncRequest)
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
    assert repr(req) == f"<{type(req).__name__} POST /api/x%20y>"  # no query: it may hold secrets


@pytest.mark.parametrize("make", [make_mocked_async_request, make_mocked_sync_request])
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


@pytest.mark.parametrize("make", [make_mocked_async_request, make_mocked_sync_request])
def test_disconnected(make) -> None:
    request = make("GET", "/")
    assert request.disconnected is False
    gone = make("GET", "/", disconnected=True)
    assert gone.disconnected is True
    gone.abort()  # nothing changes it: no connection is behind it
    assert gone.disconnected is True and request.disconnected is False
    assert isinstance(Request.disconnected, property)
    with pytest.raises(TypeError, match="disconnected must be a bool, not str"):
        make("GET", "/", disconnected="yes")


@pytest.mark.parametrize("make", [make_mocked_async_request, make_mocked_sync_request])
def test_listener(make) -> None:
    plain = make("GET", "/")
    assert plain.listener == Listener(kind=ListenerKind.IP)
    assert type(plain.listener.kind) is ListenerKind
    assert plain.remote_address == Address("127.0.0.1", 0)
    assert make("GET", "/", listener=Listener(kind=ListenerKind.IP)).listener is plain.listener

    app = Application()
    local = Listener(kind=ListenerKind.UNIX, path="/run/app/control.sock")
    other = Listener(kind=ListenerKind.UNIX, path="/run/app/control.sock")  # equal, but another listener
    request = make("GET", "/", app=app, listener=local)
    assert request.listener is local
    assert request.listener is not other
    assert request.remote_address == Address("::", 0)
    assert str(request.client_ip) == "::"
    assert make("GET", "/", app=app, listener=other).listener is other
    assert make("GET", "/", app=app, listener=local).listener is local
    # The request has its listener itself: the application keeps none, and another application changes nothing.
    assert not hasattr(app, "_listeners")
    assert make("GET", "/", listener=local).listener is local
    assert request.listener is local
    assert make("GET", "/", app=app).listener.kind is ListenerKind.IP
    # A header says nothing about the listener, and an explicit peer address is kept.
    spoofed = make("GET", "/", {"X-Forwarded-For": "::", "Forwarded": "for=unix"}, app=app, remote="10.0.0.1")
    assert spoofed.listener.kind is ListenerKind.IP
    assert make("GET", "/", listener=local, remote="10.0.0.1").remote_address == Address("10.0.0.1", 0)
    with pytest.raises(TypeError, match="listener must be a Listener, not str"):
        make("GET", "/", listener="unix")

    # An adopted listener's peer has the address that adopt_connection() was told: `remote`, as for TCP.
    cloud = Listener(kind=ListenerKind.ADOPTED, name="cloud")
    adopted = make("GET", "/", listener=cloud, remote="203.0.113.7")
    assert adopted.listener is cloud
    assert type(adopted.listener.kind) is ListenerKind and adopted.listener.kind is ListenerKind.ADOPTED
    assert (adopted.listener.name, str(adopted.listener)) == ("cloud", "adopted:cloud")
    assert adopted.remote_address == Address("203.0.113.7", 0)
    assert str(adopted.client_ip) == "203.0.113.7"
    assert make("GET", "/", listener=cloud).remote_address == Address("127.0.0.1", 0)  # not "::": that is a Unix peer
    assert make("GET", "/", listener=Listener(kind=ListenerKind.ADOPTED, name="cloud")).listener is not cloud


@pytest.mark.parametrize("make", [make_mocked_async_request, make_mocked_sync_request])
def test_invalid_content_length_header_is_kept_for_the_code_under_test(make) -> None:
    # A real server rejects it before any handler runs; a mocked request
    # lets a middleware's own parsing be tested.
    req = make("POST", "/", {"Content-Length": "abc"})
    assert req.headers["content-length"] == "abc" and req.content_length is None
    assert make("POST", "/", {"Content-Length": " 12\t"}).content_length == 12
    assert make("POST", "/", {"Content-Length": "9" * 5000}).content_length is None  # no int() blow-up
    assert make("POST", "/", {"Content-Length": "-1"}).content_length is None


@pytest.mark.parametrize("make", [make_mocked_async_request, make_mocked_sync_request])
def test_method_and_header_values_are_kept_as_given(make) -> None:
    assert make("get", "/").method == "get"  # methods are case-sensitive (RFC 9110 9.1)
    assert make("GET", "/", {"X": "a\tb \u00e9"}).headers["x"] == "a\tb \u00e9"


@pytest.mark.parametrize("make", [make_mocked_async_request, make_mocked_sync_request])
def test_non_ascii_path(make) -> None:
    req = make("GET", "/caf\u00e9?q=\u00fc")
    assert req.path == "/caf\u00e9"
    assert req.query == {"q": "\u00fc"}


@pytest.mark.parametrize("make", [make_mocked_async_request, make_mocked_sync_request])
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
    assert await make_mocked_async_request("POST", "/", body=body).read() == body
    assert await make_mocked_async_request("POST", "/", body=body).json() == {"a": [1, 2]}
    assert await make_mocked_async_request("POST", "/", body="h\u00e9".encode()).text() == "h\u00e9"
    req = make_mocked_async_request("POST", "/", body=body)
    assert [c async for c in req.iter_chunks()] == [body]
    assert await req.read() == b""  # streamed: consumed, like a served request
    form = await make_mocked_async_request(
        "POST", "/", {"Content-Type": "application/x-www-form-urlencoded"}, body=b"a=1&b=x+y"
    ).post()
    assert form["a"] == "1" and form["b"] == "x y"
    assert await make_mocked_async_request("GET", "/").read() == b""
    assert [c async for c in make_mocked_async_request("GET", "/").iter_chunks()] == []
    with pytest.raises(HTTPBadRequest):
        await make_mocked_async_request("POST", "/", body=b"{").json()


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
    async def peer_mw(
        request: AsyncRequest, handler: Callable[[AsyncRequest], Awaitable[StreamResponse]]
    ) -> StreamResponse:
        if request.remote_address.host == "10.0.0.66":
            return Response(status=429)
        request.state["peer"] = request.remote_address.host
        return await handler(request)

    async def handler(request: AsyncRequest) -> Response:
        return Response(text=request.state["peer"])

    resp = await peer_mw(make_mocked_async_request("GET", "/", remote="10.0.0.1"), handler)
    assert isinstance(resp, Response) and resp.text == "10.0.0.1"
    assert (await peer_mw(make_mocked_async_request("GET", "/", remote="10.0.0.66"), handler)).status == 429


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


@pytest.mark.parametrize("make", [make_mocked_async_request, make_mocked_sync_request])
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
            if isinstance(req, AsyncRequest):
                await reader.read()
            else:
                reader.read()
        assert req.content.at_eof()
    with pytest.raises(RuntimeError):
        req.set_max_body_size(0)


@pytest.mark.parametrize("make", [make_mocked_async_request, make_mocked_sync_request])
async def test_mocked_content(make) -> None:
    req = make("POST", "/", body=b"abc")
    assert req.body_exists and req.can_read_body
    req.set_max_body_size(3)
    if isinstance(req, AsyncRequest):
        assert await req.content.readexactly(1) == b"a"
        assert await req.read() == b"bc"
    else:
        assert req.content.readexactly(1) == b"a"
        assert req.read() == b"bc"
    assert req.body_exists and not req.can_read_body
    with pytest.raises(RuntimeError):
        req.set_max_body_size(0)


@pytest.mark.parametrize("make", [make_mocked_async_request, make_mocked_sync_request])
async def test_mocked_multipart(make) -> None:
    body = b'--test\r\nContent-Disposition: form-data; name="field"\r\n\r\nvalue\r\n--test--\r\n'
    req = make("POST", "/", {"Content-Type": "multipart/form-data; boundary=test"}, body=body)
    assert req.can_read_body
    if isinstance(req, AsyncRequest):
        parts = [(part.name, await part.text()) async for part in await req.multipart()]
    else:
        parts = [(part.name, part.text()) for part in req.multipart()]
    assert parts == [("field", "value")]
    # The multipart reader leaves the epilogue in the shared content stream.
    remaining = await req.content.read() if isinstance(req, AsyncRequest) else req.content.read()
    assert remaining == b"\r\n"
    assert req.content.at_eof()


async def test_mocked_requests_use_active_app_prepare_hooks(wirehawk_async_client: WirehawkAsyncClientFactory) -> None:
    app = Application()
    prepared: list[str] = []

    def hook(request: Request, response: StreamResponse) -> None:
        prepared.append(request.path)

    app.on_response_prepare.append(hook)
    await wirehawk_async_client(app)
    await AsyncStreamResponse().prepare(make_mocked_async_request("GET", "/async", app=app))
    req = make_mocked_sync_request("GET", "/sync", app=app)
    resp = SyncStreamResponse()
    resp.prepare(req)
    resp.write_eof()
    req.abort()
    assert not req.aborted
    assert prepared == ["/async", "/sync"]


async def test_async_streaming_response_and_abort() -> None:
    req = make_mocked_async_request("GET", "/")
    resp = AsyncStreamResponse()
    await resp.prepare(req)  # accepted and discarded: no connection
    await resp.write(b"data")
    await resp.write_eof()
    assert resp.prepared
    assert not req.aborted
    req.abort()  # the response is complete: nothing left to drop
    assert not req.aborted
    req = make_mocked_async_request("GET", "/")
    req.abort()
    assert req.aborted


def test_sync_abort() -> None:
    req = make_mocked_sync_request("GET", "/")
    assert not req.aborted
    req.abort(connection=True)
    assert req.aborted
    req = make_mocked_sync_request("GET", "/")
    resp = SyncStreamResponse()
    resp.prepare(req)
    resp.write_eof()
    req.abort()
    assert not req.aborted


async def test_websocket_upgrade_is_refused() -> None:
    headers = {
        "Upgrade": "websocket",
        "Connection": "Upgrade",
        "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
        "Sec-WebSocket-Version": "13",
    }
    req = make_mocked_async_request("GET", "/ws", headers)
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
        req.match_info._raise_unmatched(req.method)


async def test_async_writes_after_abort_fail_as_closed() -> None:
    req = make_mocked_async_request("GET", "/")
    resp = AsyncStreamResponse()
    await resp.prepare(req)
    req.abort()
    with pytest.raises(ConnectionClosedError):
        await resp.write(b"more")
    with pytest.raises(ConnectionClosedError):
        await resp.write_eof()
    assert req.aborted and not req._channel.finished
    with pytest.raises(ConnectionClosedError):
        await AsyncStreamResponse().prepare(req)


def test_sync_writes_after_abort_fail_as_closed() -> None:
    req = make_mocked_sync_request("GET", "/")

    def body() -> Iterator[bytes]:
        yield b"part"
        req.abort()
        yield b"more"

    with pytest.raises(ConnectionClosedError):
        StreamResponse(content=body())._send_sync(req)  # the server's send path for a returned response
    assert req.aborted and not req._channel.finished


def test_sync_streaming_response_and_abort() -> None:
    req = make_mocked_sync_request("GET", "/")
    resp = SyncStreamResponse()
    resp.prepare(req)  # accepted and discarded: no connection
    resp.write(b"data")
    resp.write_eof(trailers={"X-Checksum": "abc"})
    assert resp.prepared
    assert not req.aborted
    req.abort()  # the response is complete: nothing left to drop
    assert not req.aborted


def test_sync_manual_writes_after_abort_fail_as_closed() -> None:
    req = make_mocked_sync_request("GET", "/")
    resp = SyncStreamResponse()
    resp.prepare(req)
    req.abort()
    with pytest.raises(ConnectionClosedError):
        resp.write(b"more")
    with pytest.raises(ConnectionClosedError):
        resp.write_eof()
    assert req.aborted and not req._channel.finished
    with pytest.raises(ConnectionClosedError):
        SyncStreamResponse().prepare(req)


async def test_mocked_streams_run_the_prepare_hooks_once(wirehawk_async_client: WirehawkAsyncClientFactory) -> None:
    app = Application()
    prepared: list[str] = []

    def hook(request: Request, response: StreamResponse) -> None:
        prepared.append(request.path)

    app.on_response_prepare.append(hook)
    await wirehawk_async_client(app)
    resp = AsyncStreamResponse()
    req = make_mocked_async_request("GET", "/async", app=app)
    await resp.prepare(req)
    await resp.prepare(req)
    await resp._send_async(req)  # the server's finish: no second hook run
    sresp = SyncStreamResponse()
    sreq = make_mocked_sync_request("GET", "/sync", app=app)
    sresp.prepare(sreq)
    sresp.prepare(sreq)
    sresp._send_sync(sreq)
    assert prepared == ["/async", "/sync"]
    assert req._channel.finished and sreq._channel.finished


async def test_stream_classes_refuse_the_other_form() -> None:
    req = make_mocked_async_request("GET", "/")
    sreq = make_mocked_sync_request("GET", "/")
    with pytest.raises(
        TypeError, match=r"^SyncStreamResponse.prepare\(\) needs a SyncRequest; use AsyncStreamResponse in async"
    ):
        SyncStreamResponse().prepare(req)  # type: ignore[arg-type]
    with pytest.raises(
        TypeError, match=r"^AsyncStreamResponse.prepare\(\) needs an AsyncRequest; use SyncStreamResponse in sync"
    ):
        await AsyncStreamResponse().prepare(sreq)  # type: ignore[arg-type]
    # Complete responses are not streamed by hand in either form (the server sends them).
    for complete in (Response(), json_response({})):
        assert not hasattr(complete, "prepare") and not hasattr(complete, "write")
    # Checked before "already prepared".
    resp = AsyncStreamResponse()
    await resp.prepare(req)
    with pytest.raises(TypeError, match=r"needs an AsyncRequest"):
        await resp.prepare(sreq)  # type: ignore[arg-type]
    sresp = SyncStreamResponse()
    sresp.prepare(sreq)
    with pytest.raises(TypeError, match=r"needs a SyncRequest"):
        sresp.prepare(req)  # type: ignore[arg-type]
    # The misuse errors are the same in both classes.
    with pytest.raises(RuntimeError, match=r"^call prepare\(\) before write\(\)$"):
        await AsyncStreamResponse().write(b"x")
    with pytest.raises(RuntimeError, match=r"^call prepare\(\) before write\(\)$"):
        SyncStreamResponse().write(b"x")
    with pytest.raises(RuntimeError, match=r"^call prepare\(\) before write_eof\(\)$"):
        await AsyncStreamResponse().write_eof()
    with pytest.raises(RuntimeError, match=r"^call prepare\(\) before write_eof\(\)$"):
        SyncStreamResponse().write_eof()


async def test_unprepared_responses_of_either_class_are_sent_by_both_paths() -> None:
    for cls in (StreamResponse, SyncStreamResponse):
        req = make_mocked_async_request("GET", "/")
        await cls(content=[b"x"])._send_async(req)
        assert req._channel.finished
        sreq = make_mocked_sync_request("GET", "/")
        cls(content=[b"x"])._send_sync(sreq)
        assert sreq._channel.finished
    # A sync stream can be finished on the loop only through the async request it belongs to.
    sresp = SyncStreamResponse()
    sresp.prepare(make_mocked_sync_request("GET", "/"))
    with pytest.raises(TypeError, match="prepared with a SyncRequest cannot be sent asynchronously"):
        await sresp._send_async(make_mocked_async_request("GET", "/"))
    # The reverse: an async stream cannot be sent through the blocking path.
    aresp = AsyncStreamResponse()
    await aresp.prepare(make_mocked_async_request("GET", "/"))
    with pytest.raises(TypeError, match="prepared with an AsyncRequest cannot be sent synchronously"):
        aresp._send_sync(make_mocked_sync_request("GET", "/"))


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

    req = make_mocked_async_request("GET", "/")
    req.abort()
    gen = body("async")
    next(gen)  # started by the application: its cleanup is pending
    with pytest.raises(ConnectionClosedError):
        await StreamResponse(content=gen)._send_async(req)
    agen = abody()
    await anext(agen)
    with pytest.raises(ConnectionClosedError):
        await StreamResponse(content=agen)._send_async(req)
    sreq = make_mocked_sync_request("GET", "/")
    sreq.abort()
    sgen = body("sync")
    next(sgen)
    with pytest.raises(ConnectionClosedError):
        SyncStreamResponse(content=sgen)._send_sync(sreq)
    assert closed == ["async", "async-gen", "sync"]


async def test_blocking_prepare_on_the_loop_thread_refuses_async_hooks(
    wirehawk_async_client: WirehawkAsyncClientFactory,
) -> None:
    # The hook would be scheduled on the loop this thread is blocking: refuse instead of hanging.
    app = Application()
    ran: list[str] = []

    async def hook(request: Request, response: StreamResponse) -> None:
        ran.append(request.path)

    app.on_response_prepare.append(hook)
    await wirehawk_async_client(app)
    with pytest.raises(RuntimeError, match=r"event loop thread.*use AsyncStreamResponse"):
        SyncStreamResponse().prepare(make_mocked_sync_request("GET", "/", app=app))
    await AsyncStreamResponse().prepare(make_mocked_async_request("GET", "/async", app=app))
    assert ran == ["/async"]


async def test_event_source_closes_a_started_source_when_the_start_fails() -> None:
    closed: list[str] = []

    def events(kind: str) -> Iterator[str]:
        try:
            yield "first"
            yield "second"
        finally:
            closed.append(kind)

    async def aevents() -> AsyncIterator[str]:
        try:
            yield "first"
            yield "second"
        finally:
            closed.append("async-gen")

    req = make_mocked_async_request("GET", "/")
    req.abort()
    gen = events("async")
    next(gen)  # started by the application: its cleanup is pending
    with pytest.raises(ConnectionClosedError):
        await EventSourceResponse(gen)._send_async(req)
    agen = aevents()
    await anext(agen)
    with pytest.raises(ConnectionClosedError):
        await EventSourceResponse(agen)._send_async(req)
    sreq = make_mocked_sync_request("GET", "/")
    sreq.abort()
    sgen = events("sync")
    next(sgen)
    with pytest.raises(ConnectionClosedError):
        EventSourceResponse(sgen)._send_sync(sreq)
    assert closed == ["async", "async-gen", "sync"]


async def test_a_response_sent_again_on_the_same_request_runs_the_hooks_once(
    wirehawk_async_client: WirehawkAsyncClientFactory,
) -> None:
    app = Application()
    prepared: list[str] = []

    def hook(request: Request, response: StreamResponse) -> None:
        prepared.append(request.path)

    app.on_response_prepare.append(hook)
    await wirehawk_async_client(app)
    resp = Response(text="x")
    req = make_mocked_async_request("GET", "/async", app=app)
    await resp._send_async(req)
    await resp._send_async(req)
    sreq = make_mocked_sync_request("GET", "/sync", app=app)
    resp._send_sync(sreq)
    resp._send_sync(sreq)
    assert prepared == ["/async", "/sync"]


def _replacements(path: Path, bodies: list[Generator[bytes]]) -> list[StreamResponse]:
    def body() -> Generator[bytes]:
        yield b"late"

    (path / "f.txt").write_bytes(b"file")
    bodies.append(body())
    return [
        Response(status=504),
        FileResponse(path / "f.txt"),
        FileResponse(path / "missing.txt"),  # not even planned: no 404 either
        EventSourceResponse(["late"]),
        StreamResponse(content=bodies[0]),
    ]


async def test_response_sent_after_another_started_aborts_the_exchange(tmp_path: Path) -> None:
    bodies: list[Generator[bytes]] = []
    for replacement in _replacements(tmp_path, bodies):
        req = make_mocked_async_request("GET", "/")
        stream = AsyncStreamResponse()
        await stream.prepare(req)
        await stream.write(b"partial")
        await replacement._send_async(req)  # the server's send path for a returned response
        assert req.aborted, replacement
    # The replacement's body is closed, never sent.
    assert inspect.getgeneratorstate(bodies[0]) == inspect.GEN_CLOSED


def test_response_sent_after_another_started_aborts_the_exchange_sync(tmp_path: Path) -> None:
    bodies: list[Generator[bytes]] = []
    for replacement in _replacements(tmp_path, bodies):
        req = make_mocked_sync_request("GET", "/")
        stream = SyncStreamResponse()
        stream.prepare(req)
        stream.write(b"partial")
        replacement._send_sync(req)
        assert req.aborted, replacement
    assert inspect.getgeneratorstate(bodies[0]) == inspect.GEN_CLOSED


async def test_finishing_the_started_stream_itself_is_not_an_abort() -> None:
    req = make_mocked_async_request("GET", "/")
    stream = AsyncStreamResponse(content=[b"rest"])
    await stream.prepare(req)
    await stream._send_async(req)
    assert not req.aborted and req._channel.finished
    sreq = make_mocked_sync_request("GET", "/")
    sstream = SyncStreamResponse(content=[b"rest"])
    sstream.prepare(sreq)
    sstream._send_sync(sreq)
    assert not sreq.aborted and sreq._channel.finished
