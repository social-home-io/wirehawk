"""A streamed response that the application keeps after its client, whose I/O threads nobody else uses, is gone.

The native side is in ``core/tests/native/test_stream_after_client.cpp``, which AddressSanitizer checks.
"""

from __future__ import annotations

import asyncio
import gc
import threading
import time

import pytest
from wirehawk import WirehawkError
from wirehawk.client import AsyncClient, ClientConfig, SyncClient
from wirehawk.web import Application, AsyncStreamResponse, Response

ROUNDS = 20  # the memory of the threads is used again soon
CONFIG = ClientConfig(trust_env=False, io_threads=1)


@pytest.fixture
def url(serve):
    app = Application()
    over = threading.Event()

    @app.get("/whole")
    async def whole(request):
        return Response(text="abc")

    @app.get("/part")
    async def part(request):
        r = AsyncStreamResponse()
        await r.prepare(request)
        await r.write(b"abc")
        while not over.is_set():
            await asyncio.sleep(0.02)
        return r

    with serve(app) as srv:
        yield srv.url()
        over.set()


# What the application does with the kept response: nothing, it closes it, or it reads it.
USES = pytest.mark.parametrize("use", ["drop", "close", "read"])


@USES
@pytest.mark.filterwarnings("ignore:unclosed streamed response:ResourceWarning")
def test_a_kept_response_sync(url, use):
    kept = []
    for i in range(ROUNDS):
        client = SyncClient(config=CONFIG)
        request = client.build_request("GET", url + ("/part" if i % 2 else "/whole"))
        response = client.send(request, stream=True)
        time.sleep(0.02)  # the body arrives
        client.close()
        kept.append(response)
        del client
    gc.collect()
    for i, response in enumerate(kept):
        if use == "close":
            response.close()
        elif use == "read" and i % 2:
            with pytest.raises(WirehawkError):
                response.read()
        elif use == "read":
            assert response.read() == b"abc"
    kept.clear()
    del response
    gc.collect()


@USES
@pytest.mark.filterwarnings("ignore:unclosed streamed response:ResourceWarning")
async def test_a_kept_response_async(url, use):
    kept = []
    for i in range(ROUNDS):
        client = AsyncClient(config=CONFIG)
        request = client.build_request("GET", url + ("/part" if i % 2 else "/whole"))
        response = await client.send(request, stream=True)
        await asyncio.sleep(0.02)  # the body arrives
        await client.close()
        kept.append(response)
        del client
    gc.collect()
    for i, response in enumerate(kept):
        if use == "close":
            await response.close()
        elif use == "read" and i % 2:
            with pytest.raises(WirehawkError):
                await response.read()
        elif use == "read":
            assert await response.read() == b"abc"
    kept.clear()
    del response
    gc.collect()
