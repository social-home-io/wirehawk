"""A client that leaves while the server collects a small HTTP/1 request body.

No handler runs yet, so there is no answer to wait for: the connection closes at
once, and neither the body timeout nor a shutdown waits for it.
"""

from __future__ import annotations

import socket
import struct
import time

import pytest
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncServer,
    ExecutionMode,
    ListenConfig,
    Response,
    ServerConfig,
    ServerTimeouts,
    SyncRequest,
)

HALF = b"POST /{} HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n" + b"x" * 100
GRACE = 5.0


def make_app(seen: list[str], *, threaded: bool = False) -> Application:
    app = Application()

    @app.get("/slow")
    def slow(request: SyncRequest) -> Response:
        time.sleep(0.3)
        return Response(text="slow")

    @app.post("/def")
    def sync_handler(request: SyncRequest) -> Response:
        seen.append("def")
        return Response(body=request.read())

    if not threaded:

        @app.post("/async")
        async def async_handler(request: AsyncRequest) -> Response:
            seen.append("async")
            return Response(body=await request.read())

    return app


FORMS = [("async", ExecutionMode.AUTO), ("def", ExecutionMode.AUTO), ("def", ExecutionMode.THREADED)]
IDS = ["async", "def", "threaded"]


@pytest.mark.parametrize(("route", "mode"), FORMS, ids=IDS)
def test_the_connection_closes_at_once(serve, route, mode):
    seen: list[str] = []
    with (
        serve(make_app(seen, threaded=mode is ExecutionMode.THREADED), mode=mode) as srv,
        socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=3) as s,
    ):
        s.sendall(HALF.replace(b"{}", route.encode()))
        s.shutdown(socket.SHUT_WR)
        assert s.recv(65536) == b""
    assert seen == []


@pytest.mark.parametrize("reset", [False, True], ids=["fin", "rst"])
@pytest.mark.parametrize(("route", "mode"), FORMS, ids=IDS)
def test_shutdown_does_not_wait_for_it(serve, route, mode, reset):
    app = make_app([], threaded=mode is ExecutionMode.THREADED)
    with serve(app, mode=mode, timeouts=ServerTimeouts(shutdown_grace=GRACE)) as srv:
        s = socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=3)
        s.sendall(HALF.replace(b"{}", route.encode()))
        time.sleep(0.2)
        if reset:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.close()
        time.sleep(0.2)
        start = time.monotonic()
        srv.server.stop()
        assert time.monotonic() - start < GRACE / 2


async def test_shutdown_of_an_async_server_does_not_wait_for_it():
    config = ServerConfig(
        listen=(ListenConfig(host="127.0.0.1", port=0),), timeouts=ServerTimeouts(shutdown_grace=GRACE)
    )
    server = AsyncServer(make_app([]), config)
    await server.start()
    with socket.create_connection(("127.0.0.1", server.addresses[0].port), timeout=3) as s:
        s.sendall(HALF.replace(b"{}", b"async"))
        time.sleep(0.2)
    time.sleep(0.2)
    start = time.monotonic()
    await server.stop()
    assert time.monotonic() - start < GRACE / 2


def test_an_earlier_answer_is_still_sent(serve):
    seen: list[str] = []
    with (
        serve(make_app(seen)) as srv,
        socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=3) as s,
    ):
        s.sendall(b"GET /slow HTTP/1.1\r\nHost: x\r\n\r\n" + HALF.replace(b"{}", b"def"))
        s.shutdown(socket.SHUT_WR)
        got = b""
        while chunk := s.recv(65536):
            got += chunk
    assert got.startswith(b"HTTP/1.1 200") and got.endswith(b"slow")
    assert seen == []
