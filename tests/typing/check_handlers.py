"""Static typing checks for handlers and middlewares (mypy, not pytest).

CI's lint job runs mypy over this file. The ``type: ignore[...]`` lines are
expected errors: with ``warn_unused_ignores`` (strict), mypy fails if one of
them stops being an error.
"""

from __future__ import annotations

from typing import assert_type

from wirehawk.web import Application, Request, Response, RouteTableDef, StreamResponse, SyncRequest
from wirehawk.web.middleware import AsyncHandler, Middleware, SyncHandler, SyncMiddleware
from wirehawk.web.request import BaseRequest

app = Application()
routes = RouteTableDef()


# ------------------------------------------------------------------ handlers
@app.get("/a")
async def async_handler(request: Request) -> Response:
    return Response(text="a")


@app.post("/s")
def sync_handler(request: SyncRequest) -> Response:
    return Response(text="s")


@routes.websocket("/ws")
async def websocket_handler(request: Request) -> None:
    await request.websocket()


@routes.websocket("/echo")
async def ws(request: Request) -> None:  # the README's echo example
    sock = await request.websocket(subprotocols=["chat"])
    async for msg in sock:
        if isinstance(msg.data, str):  # TEXT; BINARY messages carry bytes
            await sock.send_text(msg.data)


@app.view("/any")
async def base_request_handler(request: BaseRequest) -> StreamResponse:
    return Response()


class CallableView:
    async def __call__(self, request: Request) -> Response:
        return Response()


app.add_route("GET", "/view", CallableView())


async def decorated_handlers_keep_their_signatures(request: Request, sync_request: SyncRequest) -> None:
    assert_type(await async_handler(request), Response)
    assert_type(sync_handler(sync_request), Response)
    sync_handler(request)  # type: ignore[arg-type]


@app.get("/wrong-request")  # type: ignore[type-var]  # async handlers get a Request
async def wrong_request(request: SyncRequest) -> Response:
    return Response()


@app.get("/wrong-result")  # type: ignore[type-var]  # a handler returns a response
async def wrong_result(request: Request) -> str:
    return ""


@app.get("/no-request")  # type: ignore[type-var]
def no_request() -> Response:
    return Response()


# --------------------------------------------------------------- middlewares
async def middleware(request: Request, handler: AsyncHandler) -> StreamResponse:
    response = await handler(request)
    response.headers["X-Mw"] = "1"
    return response


def sync_middleware(request: SyncRequest, handler: SyncHandler) -> StreamResponse:
    return handler(request)


class ClassMiddleware(Middleware):
    async def __call__(self, request: Request, handler: AsyncHandler) -> StreamResponse:
        return await handler(request)


class ClassSyncMiddleware(SyncMiddleware):
    def __call__(self, request: SyncRequest, handler: SyncHandler) -> StreamResponse:
        return handler(request)


async def not_a_middleware(request: Request) -> Response:
    return Response()


Application(middlewares=[middleware, ClassMiddleware()])
Application(middlewares=[sync_middleware, ClassSyncMiddleware()])
Application(middlewares=[not_a_middleware])  # type: ignore[list-item]
