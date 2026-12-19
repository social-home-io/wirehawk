"""Each client deadline raises its own exception type (from native sub-codes)."""

from __future__ import annotations

import asyncio

import pytest
from wirehawk.client import AsyncClient, ClientConfig, Limits, Timeout
from wirehawk.exceptions import PoolTimeout, ReadTimeout
from wirehawk.web import Application, Request, Response


def slow_app() -> Application:
    app = Application()

    @app.get("/slow")
    async def slow(request: Request) -> Response:
        await asyncio.sleep(1.0)
        return Response(text="late")

    return app


async def test_read_timeout(serve):
    cfg = ClientConfig(trust_env=False, timeout=Timeout(connect=5, read=0.2, write=5, pool=5))
    with serve(slow_app()) as srv:
        async with AsyncClient(config=cfg) as c:
            with pytest.raises(ReadTimeout):
                await c.get(srv.url() + "/slow")


async def test_pool_timeout(serve):
    cfg = ClientConfig(
        trust_env=False,
        # The wait for a connection is bounded by pool + connect.
        timeout=Timeout(connect=0.2, read=5, write=5, pool=0.2),
        limits=Limits(max_connections=1, max_connections_per_host=1),
    )
    with serve(slow_app()) as srv:
        async with AsyncClient(config=cfg) as c:
            first = asyncio.ensure_future(c.get(srv.url() + "/slow"))
            await asyncio.sleep(0.1)  # let the first request take the only connection
            with pytest.raises(PoolTimeout):
                await c.get(srv.url() + "/slow")
            assert (await first).text == "late"
