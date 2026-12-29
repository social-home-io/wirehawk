"""Static typing checks for handlers and middlewares (mypy, not pytest).

CI's lint job runs mypy over this file. The ``type: ignore[...]`` lines are
expected errors: with ``warn_unused_ignores`` (strict), mypy fails if one of
them stops being an error.
"""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path
from typing import ClassVar, assert_type

from wirehawk.web import (
    AccessLogConfig,
    AccessLogFormatter,
    Application,
    AsyncBodyPartReader,
    AsyncBodyReader,
    AsyncMultipartReader,
    AsyncRequest,
    AsyncStreamResponse,
    AsyncView,
    BodyDelivery,
    HTTPBadGateway,
    HTTPBadRequest,
    HTTPClientError,
    HTTPGatewayTimeout,
    HTTPRequestEntityTooLarge,
    HTTPServerError,
    Response,
    ResponsePrepareHook,
    Route,
    RouteTableDef,
    StreamResponse,
    SyncBodyPartReader,
    SyncBodyReader,
    SyncMultipartReader,
    SyncRequest,
    SyncStreamResponse,
    SyncView,
    format_access_log,
    log_safe,
)
from wirehawk.web.middleware import AsyncHandler, AsyncMiddleware, SyncHandler, SyncMiddleware
from wirehawk.web.request import Request

app = Application()
routes = RouteTableDef()


# ------------------------------------------------------------------ handlers
@app.get("/a")
async def async_handler(request: AsyncRequest) -> Response:
    return Response(text="a")


@app.post("/s")
def sync_handler(request: SyncRequest) -> Response:
    return Response(text="s")


@routes.websocket("/ws")
async def websocket_handler(request: AsyncRequest) -> None:
    await request.websocket()


@routes.websocket("/echo")
async def ws(request: AsyncRequest) -> None:  # the guide's echo example
    sock = await request.websocket(subprotocols=["chat"])
    async for msg in sock:
        if isinstance(msg.data, str):  # TEXT; BINARY messages carry bytes
            await sock.send_text(msg.data)


@app.view("/any")
async def base_request_handler(request: Request) -> StreamResponse:
    return Response()


class CallableView:
    async def __call__(self, request: AsyncRequest) -> Response:
        return Response()


app.add_route("GET", "/view", CallableView())


# ------------------------------------------------------------- class-based views
class ItemView(AsyncView):
    extra_methods: ClassVar[set[str]] = {"X-CUSTOM"}

    async def x_custom(self) -> Response:
        return Response()

    async def get(self) -> Response:
        assert_type(self.request, AsyncRequest)
        return Response()


class MappingView(AsyncView):
    async def dispatch(self) -> StreamResponse | None:
        try:
            return await super().dispatch()
        except LookupError:
            return Response(status=404)


@app.view("/items")
class DecoratedView(MappingView):
    async def post(self) -> Response:
        return Response()


assert_type(app.add_view("/item", ItemView, name="item"), Route)
assert_type(app.router.add_view("/item2", ItemView), Route)
assert_type(DecoratedView, type[DecoratedView])  # decorators return the class unchanged
assert_type(ItemView.allowed_methods, frozenset[str])
routes.view("/r")(ItemView)
app.add_route("*", "/raw", ItemView)
app.add_view("/fn", async_handler)  # type: ignore[arg-type]  # add_view takes an AsyncView class


async def awaiting_a_view(request: AsyncRequest) -> None:
    assert_type(await ItemView(request), StreamResponse | None)
    assert_type(await ItemView(request).dispatch(), StreamResponse | None)


class SyncItemView(SyncView):
    extra_methods: ClassVar[set[str]] = {"X-CUSTOM"}

    def x_custom(self) -> Response:
        return Response()

    def get(self) -> Response:
        assert_type(self.request, SyncRequest)
        return Response()


class SyncMappingView(SyncView):
    def dispatch(self) -> StreamResponse | None:
        try:
            return super().dispatch()
        except LookupError:
            return Response(status=404)


@app.view("/sync-items")
class SyncDecoratedView(SyncMappingView):
    def post(self) -> Response:
        return Response()


assert_type(app.add_view("/sync-item", SyncItemView, name="sync-item"), Route)
assert_type(app.router.add_view("/sync-item2", SyncItemView), Route)
assert_type(SyncDecoratedView, type[SyncDecoratedView])
assert_type(SyncItemView.allowed_methods, frozenset[str])
routes.view("/sync-r")(SyncItemView)
app.add_route("*", "/sync-raw", SyncItemView)
app.add_view("/sync-fn", sync_handler)  # type: ignore[arg-type]  # add_view takes a view class


def calling_a_sync_view(request: SyncRequest) -> None:
    assert_type(SyncItemView(request).dispatch(), StreamResponse | None)
    ItemView(request)  # type: ignore[arg-type]  # an async view gets an AsyncRequest


async def decorated_handlers_keep_their_signatures(request: AsyncRequest, sync_request: SyncRequest) -> None:
    assert_type(await async_handler(request), Response)
    assert_type(sync_handler(sync_request), Response)
    sync_handler(request)  # type: ignore[arg-type]


# ------------------------------------------------------------------ errors
@app.get("/errors")
async def raises_errors(request: AsyncRequest) -> Response:
    too_large = HTTPRequestEntityTooLarge(1024, 4096, headers={"X-A": "1"})
    assert_type(too_large.max_size, float | None)
    HTTPRequestEntityTooLarge(1024.0, 2048.5)
    assert isinstance(HTTPBadRequest(), HTTPClientError)
    assert isinstance(HTTPBadGateway(), HTTPServerError)
    HTTPRequestEntityTooLarge(text="too big")
    HTTPRequestEntityTooLarge("1", 2)  # type: ignore[arg-type]
    if request.query.get("slow"):
        raise HTTPGatewayTimeout(text="upstream timed out")
    raise HTTPBadGateway(reason="Upstream Failed")


@app.get("/wrong-request")  # type: ignore[type-var]  # async handlers get an AsyncRequest
async def wrong_request(request: SyncRequest) -> Response:
    return Response()


@app.get("/wrong-result")  # type: ignore[type-var]  # a handler returns a response
async def wrong_result(request: AsyncRequest) -> str:
    return ""


@app.get("/no-request")  # type: ignore[type-var]
def no_request() -> Response:
    return Response()


# ------------------------------------------------------------- body caps
@app.post("/upload", max_body_size=512 * 1024 * 1024)
async def upload(request: AsyncRequest) -> Response:
    assert_type(request.max_body_size, int)
    request.set_max_body_size(1024)
    return Response()


@routes.put("/tiny", max_body_size=0)
def tiny(request: SyncRequest) -> Response:
    assert_type(request.max_body_size, int)
    request.set_max_body_size(1024)
    request.set_max_body_size(None)  # type: ignore[arg-type]
    assert_type(request.body_total_timeout, float | None)
    request.set_body_total_timeout(None)
    return Response()


app.add_route("POST", "/raw", CallableView(), max_body_size=10)
app.post("/slow", body_total_timeout=3600)
app.post("/whole", body=BodyDelivery.COMPLETE)
app.post("/bad-body", body="complete")  # type: ignore[arg-type]
app.post("/bad-total", body_total_timeout="1h")  # type: ignore[arg-type]
app.post("/bad-cap", max_body_size="1k")  # type: ignore[arg-type]


# --------------------------------------------------------------- middlewares
async def middleware(request: AsyncRequest, handler: AsyncHandler) -> StreamResponse:
    response = await handler(request)
    response.headers["X-Mw"] = "1"
    return response


def sync_middleware(request: SyncRequest, handler: SyncHandler) -> StreamResponse:
    return handler(request)


class ClassMiddleware(AsyncMiddleware):
    async def __call__(self, request: AsyncRequest, handler: AsyncHandler) -> StreamResponse:
        return await handler(request)


class ClassSyncMiddleware(SyncMiddleware):
    def __call__(self, request: SyncRequest, handler: SyncHandler) -> StreamResponse:
        return handler(request)


async def not_a_middleware(request: AsyncRequest) -> Response:
    return Response()


Application(middlewares=[middleware, ClassMiddleware()])
Application(middlewares=[sync_middleware, ClassSyncMiddleware()])
Application(middlewares=[not_a_middleware])  # type: ignore[list-item]


# ---------------------------------------------------------------- access log
def access_line(request: Request, response: StreamResponse | None, duration: float) -> str | None:
    assert_type(request.aborted, bool)
    return f"{log_safe(request.raw_path)} {format_access_log(request, response, duration)}"


def access_line_str(request: Request, response: StreamResponse | None, duration: float) -> str:
    return format_access_log(request, response, duration)


def access_line_bytes(request: Request, response: StreamResponse | None, duration: float) -> bytes:
    return b""


formatter: AccessLogFormatter = access_line
AccessLogConfig(enabled=True, formatter=access_line)
AccessLogConfig(enabled=True, formatter=access_line_str)
AccessLogConfig(enabled=True, formatter=format_access_log)
AccessLogConfig(enabled=True, formatter=access_line_bytes)  # type: ignore[arg-type]


# ------------------------------------------------------------------ on_response_prepare hooks
async def async_prepare_hook(request: Request, response: StreamResponse) -> None:
    response.headers.setdefault("X-Frame-Options", "DENY")


def sync_prepare_hook(request: Request, response: StreamResponse) -> None:
    response.headers["X-Content-Type-Options"] = "nosniff"


def wrong_prepare_hook(request: Request) -> None: ...


app.on_response_prepare.append(async_prepare_hook)
app.on_response_prepare.append(sync_prepare_hook)
app.on_response_prepare.append(lambda request, response: None)
app.on_response_prepare += [async_prepare_hook, sync_prepare_hook]  # the README example
app.on_response_prepare.append(wrong_prepare_hook)  # type: ignore[arg-type]
assert_type(app.on_response_prepare, list[ResponsePrepareHook])


# ------------------------------------------------------------------ body streams and multipart
class ChainingDigest:
    """As that of blake3, whose ``update()`` returns the object."""

    def update(self, data: bytes, /) -> ChainingDigest:
        return self


class AsyncDigest:
    async def update(self, data: bytes, /) -> None: ...


async def body_streams(request: AsyncRequest) -> None:
    assert_type(request.content, AsyncBodyReader)
    assert_type(await request.content.readexactly(4), bytes)
    assert_type(await request.content.readany(), bytes)
    assert_type(await request.content.read(10), bytes)
    async for chunk in request.content.iter_chunked(64 * 1024):
        assert_type(chunk, bytes)
    assert_type(request.can_read_body, bool)
    assert_type(request.body_exists, bool)
    reader = await request.multipart(max_parts=10)
    assert_type(reader, AsyncMultipartReader)
    part = await reader.next()
    if part is not None:
        assert_type(part, AsyncBodyPartReader)
        assert_type(part.name, str | None)
        assert_type(part.filename, str | None)
        assert_type(part.headers.get("Content-Type"), str | None)
        assert_type(await part.read_chunk(1024), bytes)
        assert_type(await part.text(), str)
        assert_type(await part.save("photo", max_size=1024), int)
        await part.save("photo", digest=hashlib.blake2b())
        part.save("photo")  # type: ignore[unused-coroutine]
    async for p in reader:
        assert_type(p, AsyncBodyPartReader)
    reader.next()  # type: ignore[unused-coroutine]
    assert_type(await request.save_body(Path("backup"), max_size=None, replace=True), int)
    await request.save_body(b"backup")  # type: ignore[arg-type]
    await request.save_body("backup", digest=hashlib.sha256())
    await request.save_body("backup", digest=ChainingDigest())
    await request.save_body("backup", digest="sha256")  # type: ignore[arg-type]
    await request.save_body("backup", digest=AsyncDigest())  # type: ignore[arg-type]


def sync_body_streams(request: SyncRequest) -> None:
    assert_type(request.content, SyncBodyReader)
    assert_type(request.content.readexactly(4), bytes)
    for chunk in request.content.iter_chunked(1024):
        assert_type(chunk, bytes)
    reader = request.multipart()
    assert_type(reader, SyncMultipartReader)
    for part in reader:
        assert_type(part, SyncBodyPartReader)
        assert_type(part.read_chunk(), bytes)
        assert_type(part.save("photo", max_size=1024), int)
        part.save("photo", digest=hashlib.sha256())
    assert_type(request.save_body(Path("backup"), max_size=None, replace=True), int)
    request.save_body("backup", digest=hmac.new(b"key", digestmod="sha256"))
    request.save_body("backup", digest=ChainingDigest())
    request.save_body("backup", digest=AsyncDigest())  # type: ignore[arg-type]
    request.save_body("backup", digest=hashlib.sha256)  # type: ignore[arg-type]


# ------------------------------------------------------------------ manual streaming, one class per form
async def async_stream(request: AsyncRequest) -> StreamResponse:
    resp = AsyncStreamResponse(content_type="text/plain")
    assert_type(await resp.prepare(request), None)
    assert_type(await resp.write(b"bytes"), None)
    assert_type(await resp.write("text"), None)
    assert_type(await resp.write_eof(trailers={"X-Checksum": "abc"}), None)
    SyncStreamResponse().prepare(request)  # type: ignore[arg-type]
    return resp


def sync_stream(request: SyncRequest) -> SyncStreamResponse:
    resp = SyncStreamResponse(content_type="text/plain")
    assert_type(resp.prepare(request), None)
    assert_type(resp.write(b"bytes"), None)
    assert_type(resp.write("text"), None)
    assert_type(resp.write_eof(trailers=[("X-Checksum", "abc")]), None)
    resp.write_eof()
    resp.write(1)  # type: ignore[arg-type]
    AsyncStreamResponse().prepare(request)  # type: ignore[arg-type, unused-coroutine]
    return resp


# Both classes are responses: handlers, middlewares, hooks and the access log take StreamResponse.
app.get("/stream")(async_stream)
app.get("/sync-stream")(sync_stream)


def sync_middleware_any(request: SyncRequest, handler: SyncHandler) -> StreamResponse:
    response = handler(request)
    assert_type(response, StreamResponse)
    return response


def stream_hook(request: Request, response: StreamResponse) -> None:
    response.headers["X-Hook"] = "1"


app.on_response_prepare.append(stream_hook)
# Both forms (and the complete responses) are StreamResponse; neither form is the other, and
# complete responses are not streamed by hand.
any_response: StreamResponse = SyncStreamResponse()
any_response = AsyncStreamResponse()
any_response = Response()
not_async: AsyncStreamResponse = SyncStreamResponse()  # type: ignore[assignment]
not_sync: SyncStreamResponse = AsyncStreamResponse()  # type: ignore[assignment]
not_streamed: AsyncStreamResponse = Response()  # type: ignore[assignment]
Response().prepare(request=None)  # type: ignore[attr-defined]
StreamResponse().write(b"x")  # type: ignore[attr-defined]


@app.get("/async-error")
async def async_error(request: AsyncRequest) -> HTTPBadRequest:
    return HTTPBadRequest()


@app.get("/sync-error")
def sync_error(request: SyncRequest) -> HTTPBadRequest:
    return HTTPBadRequest()
