"""A request body read partly in ``async def`` and partly in ``def`` code: each reads on where the other stopped."""

from __future__ import annotations

import asyncio
import contextlib
from typing import Any

import pytest
from wirehawk.client import AsyncClient
from wirehawk.web import (
    Application,
    AsyncMiddleware,
    AsyncRequest,
    AuthConfig,
    BodyDelivery,
    HTTPBadRequest,
    RequestKey,
    Response,
    SyncRequest,
)

USER = RequestKey("user", str)
REST = 400_000

DELIVERY = pytest.mark.parametrize("delivery", list(BodyDelivery), ids=[d.value for d in BodyDelivery])


async def chunks() -> Any:
    yield b"abcde"
    for _ in range(4):
        await asyncio.sleep(0.01)
        yield b"x" * (REST // 4)


BODIES = pytest.mark.parametrize("small", [False, True], ids=["streamed", "inline"])


async def send(srv: Any, small: bool) -> str:
    async with AsyncClient(base_url=srv.url()) as c:
        r = await c.post("/", content=b"abcde" + b"x" * 100 if small else chunks(), timeout=10)
        assert r.status_code == 200, r.text
        return r.text


def expected(first: bytes, small: bool) -> str:
    return f"{len(first) + (100 if small else REST)} {first.decode()}"


def add_handler(app: Application, sync: bool, delivery: BodyDelivery, how: str = "read") -> None:
    if sync:

        @app.post("/", body=delivery)
        def handler(request: SyncRequest) -> Response:
            body = request.read() if how == "read" else b"".join(request.iter_chunks())
            return Response(text=f"{len(body)} {body.rstrip(b'x').decode()}")

    else:

        @app.post("/", body=delivery)
        async def handler_async(request: AsyncRequest) -> Response:
            body = await request.read() if how == "read" else b"".join([c async for c in request.iter_chunks()])
            return Response(text=f"{len(body)} {body.rstrip(b'x').decode()}")


@DELIVERY
@BODIES
@pytest.mark.parametrize("how", ["read", "chunks"])
@pytest.mark.parametrize("sync_login", [False, True], ids=["async-login", "def-login"])
@pytest.mark.parametrize("sync", [False, True], ids=["async", "def"])
async def test_a_login_that_reads_a_part(serve, delivery, small, how, sync_login, sync) -> None:
    def verify(request: SyncRequest) -> str:
        assert request.content.readexactly(3) == b"abc"
        return "ann"

    async def verify_async(request: AsyncRequest) -> str:
        assert await request.content.readexactly(3) == b"abc"
        return "ann"

    login: Any = verify if sync_login else verify_async
    app = Application(auth=AuthConfig(principal=USER, verify=login, challenges=["Test"]))
    add_handler(app, sync, delivery, how)
    with serve(app) as srv:
        assert await send(srv, small) == expected(b"de", small)


@DELIVERY
@BODIES
async def test_a_middleware_before_and_after_a_def_handler(serve, delivery, small) -> None:
    """Also when the handler raises. The reader that the middleware holds goes on as well."""

    class Reads(AsyncMiddleware):
        async def __call__(self, request, handler):
            content = request.content
            assert await content.readexactly(1) == b"a"
            with contextlib.suppress(HTTPBadRequest):
                await handler(request)
            assert request.content is content
            assert await content.readexactly(1) == b"d"
            rest = await request.read()
            assert content.at_eof()
            return Response(text=f"{len(rest)} {rest.rstrip(b'x').decode()}")

    app = Application(middlewares=[Reads()])

    @app.post("/", body=delivery)
    def handler(request: SyncRequest) -> Response:
        assert request.content.readexactly(2) == b"bc"
        raise HTTPBadRequest()

    with serve(app) as srv:
        assert await send(srv, small) == expected(b"e", small)


@BODIES
async def test_the_end_is_known_on_both_sides(serve, small) -> None:
    class Reads(AsyncMiddleware):
        async def __call__(self, request, handler):
            async for _ in request.content.iter_any():
                pass
            return await handler(request)

    app = Application(middlewares=[Reads()])

    @app.post("/")
    def handler(request: SyncRequest) -> Response:
        assert request.content.at_eof()
        return Response(text=str(len(request.read())))

    with serve(app) as srv:
        assert await send(srv, small) == "0"


async def test_a_body_over_the_cap_stays_refused(serve) -> None:
    class Reads(AsyncMiddleware):
        async def __call__(self, request, handler):
            with pytest.raises(Exception, match="413"):
                await request.read()
            return await handler(request)

    app = Application(middlewares=[Reads()])

    @app.post("/", max_body_size=1000)
    def handler(request: SyncRequest) -> Response:
        request.read()
        raise AssertionError

    with serve(app) as srv:
        async with AsyncClient(base_url=srv.url()) as c:
            assert (await c.post("/", content=chunks())).status_code == 413
