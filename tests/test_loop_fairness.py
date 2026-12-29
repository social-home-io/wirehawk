"""A steady flow of requests leaves the event loop time for its timers and tasks."""

from __future__ import annotations

import asyncio
import socket
import threading
import time

import pytest
from wirehawk.testing import AsyncTestServer
from wirehawk.web import Application, AsyncRequest, Response

CONNECTIONS = 4
REQUESTS = 60  # of each connection
GET = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"


def flood(port: int, enough: threading.Event) -> None:
    with socket.create_connection(("127.0.0.1", port), timeout=30) as s:
        for _ in range(REQUESTS):
            if enough.is_set():
                return
            s.sendall(GET)
            head = b""
            while b"\r\n\r\nok" not in head:
                data = s.recv(4096)
                assert data
                head += data


@pytest.mark.parametrize("wake", ["descriptor", "signal"])
@pytest.mark.parametrize("waiter", ["timer", "task"])
async def test_requests_do_not_starve_the_loop(waiter: str, wake: str, monkeypatch: pytest.MonkeyPatch) -> None:
    if wake == "signal":  # a loop without add_reader()

        def unsupported(*args: object) -> None:
            raise NotImplementedError

        monkeypatch.setattr(asyncio.get_running_loop(), "add_reader", unsupported)
    served = 0
    ran_at: list[int] = []
    enough = threading.Event()

    def ran() -> None:
        ran_at.append(served)
        enough.set()

    async def resumed() -> None:
        for _ in range(3):
            await asyncio.sleep(0)
        ran()

    tasks: list[asyncio.Task[None]] = []

    async def handler(request: AsyncRequest) -> Response:
        nonlocal served
        served += 1
        if served == CONNECTIONS:
            if waiter == "timer":
                asyncio.get_running_loop().call_later(0.005, ran)
            else:
                tasks.append(asyncio.create_task(resumed()))
        # Holds the loop, not the GIL: the next requests of the other connections are queued meanwhile.
        time.sleep(0.002)
        return Response(text="ok")

    app = Application()
    app.add_route("GET", "/", handler)
    async with AsyncTestServer(app) as server:
        port = server.port
        assert port is not None
        await asyncio.gather(*(asyncio.to_thread(flood, port, enough) for _ in range(CONNECTIONS)))
    # Without a limit it ran only once the clients had stopped, after all 240.
    assert ran_at and ran_at[0] < CONNECTIONS * REQUESTS / 2
