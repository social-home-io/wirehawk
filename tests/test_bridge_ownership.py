"""Native operations share one reference to the bridge of their loop.

Every native call that completes on the event loop gets the loop's bridge and
keeps it until its completion handler is destroyed, on an I/O thread. If each
call owned a reference to the Python object, each handler would have to take
the GIL to give it back: once per request, write or WebSocket message. So the
``LoopBridge`` owns the one native reference that all of them share, and the
native bridge is still released when the loop and the last operation are gone,
whichever thread that happens on.
"""

from __future__ import annotations

import asyncio
import gc
import os
import socket
import subprocess
import sys
import textwrap
import time
import weakref

import pytest
from wirehawk._runtime.bridge import LoopBridge
from wirehawk.client import AsyncClient, ClientConfig
from wirehawk.web import Application, AsyncRequest, AsyncServer, ListenConfig, Response, ServerConfig
from wirehawk.web._channel import AsyncChannel
from wirehawk.websocket import AsyncWebSocket, WebSocketConfig

CFG = ClientConfig(trust_env=False)
WS = WebSocketConfig(ping_interval=None, compression=False, close_timeout=2)


def count(obj: object) -> int:
    return sys.getrefcount(obj)


def count_of_one_variable() -> int:
    probe = object()
    return count(probe)


#: What count() reports for an object that only its caller's variable holds. Measured, because
#: Python 3.14 passes a local variable to a call without taking a reference for each argument.
ONE_VARIABLE = count_of_one_variable()


def refs(native: object) -> int:
    """References to the native bridge besides the caller's variable."""
    return sys.getrefcount(native) - ONE_VARIABLE


async def settles(native: object, expected: int) -> bool:
    """The last native holder lets go on an I/O thread: wait for it."""
    deadline = time.monotonic() + 5
    while refs(native) - 1 != expected:  # less this function's own variable
        if time.monotonic() > deadline:
            return False
        await asyncio.sleep(0.005)
    return True


class Stalled:
    """A plain asyncio server that reads requests and answers when told to."""

    def __init__(self) -> None:
        self.seen = 0
        self.go = asyncio.Event()
        self.server: asyncio.Server | None = None

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.readuntil(b"\r\n\r\n")
            self.seen += 1
            await self.go.wait()
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            await writer.drain()
        finally:
            writer.close()

    async def __aenter__(self) -> str:
        self.server = await asyncio.start_server(self._serve, "127.0.0.1", 0)
        return f"http://127.0.0.1:{self.server.sockets[0].getsockname()[1]}/"

    async def __aexit__(self, *exc: object) -> None:
        assert self.server is not None
        self.go.set()
        self.server.close()
        await self.server.wait_closed()


async def test_client_requests_in_flight_share_one_reference() -> None:
    native = LoopBridge.current().native
    stalled = Stalled()
    async with stalled as url, AsyncClient(config=CFG) as client:
        base = refs(native)
        tasks = [asyncio.create_task(client.get(url)) for _ in range(12)]
        while stalled.seen < 12:
            await asyncio.sleep(0.005)
        assert refs(native) == base  # none of their own
        stalled.go.set()
        assert [r.text for r in await asyncio.gather(*tasks)] == ["ok"] * 12
        del tasks
        for _ in range(3):  # one at a time: nothing overlaps
            assert (await client.get(url)).text == "ok"
            assert refs(native) == base
    gc.collect()
    assert await settles(native, base)


def ws_app(waiting: list[AsyncWebSocket]) -> Application:
    app = Application()

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        return Response(text="ok")

    @app.websocket("/ws")
    async def ws(request: AsyncRequest) -> None:
        async with await request.websocket() as sock:
            waiting.append(sock)
            async for message in sock:
                await sock.send_text(message.data)

    return app


async def test_a_server_holds_the_reference_its_operations_share() -> None:
    native = LoopBridge.current().native
    before = refs(native)
    waiting: list[AsyncWebSocket] = []
    server = AsyncServer(ws_app(waiting), ServerConfig(listen=[ListenConfig(host="127.0.0.1", port=0)]))
    await server.start()
    try:
        assert refs(native) == before  # the server shares it, too
        address = server.addresses[0]
        async with AsyncClient(config=CFG) as client:
            socks = [await client.websocket(f"ws://127.0.0.1:{address.port}/ws", config=WS) for _ in range(8)]
            while len(waiting) < 8:
                await asyncio.sleep(0.005)
            # Python refers to the bridge once per open exchange (its channel). Natively, sixteen
            # receives wait, eight on each side, and none of them owns a reference of its own.
            channels = [x for x in gc.get_referrers(native) if isinstance(x, AsyncChannel)]
            assert len(channels) == 8
            del channels
            held = before + 8
            pending = [asyncio.create_task(sock.receive_text()) for sock in socks]
            await asyncio.sleep(0.05)
            assert refs(native) == held
            for round_ in range(50):
                for sock in socks:
                    await sock.send_text(f"m{round_}")
                assert await asyncio.gather(*pending) == [f"m{round_}"] * 8
                pending = [asyncio.create_task(sock.receive_text()) for sock in socks]
                assert refs(native) == held
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            for sock in socks:
                await sock.close()
            assert (await client.get(f"http://127.0.0.1:{address.port}/")).text == "ok"
            waiting.clear()
            assert await settles(native, before)  # the handlers ended
    finally:
        await server.stop()
    del server, waiting, socks, pending
    gc.collect()
    assert await settles(native, before)


def test_the_bridge_goes_with_its_loop() -> None:
    stalled_at: list[str] = []

    async def use() -> object:
        stalled = Stalled()
        async with stalled as url, AsyncClient(config=CFG) as client:
            stalled.go.set()
            assert (await client.get(url)).text == "ok"
            stalled_at.append(url)
        return LoopBridge.current().native

    loop = asyncio.new_event_loop()
    try:
        native = loop.run_until_complete(use())
        assert refs(native) > 0  # its LoopBridge, the reader, the shared native reference
    finally:
        loop.close()
    del loop
    deadline = time.monotonic() + 5
    while refs(native) and time.monotonic() < deadline:
        gc.collect()
        time.sleep(0.01)
    assert refs(native) == 0  # nothing keeps it: neither Python nor a native reference
    assert native.fd == -1


def run_script(body: str) -> subprocess.CompletedProcess[str]:
    prelude = textwrap.dedent(
        """
        import asyncio, socket, sys, threading
        from wirehawk._runtime.bridge import LoopBridge
        from wirehawk.client import AsyncClient, ClientConfig

        def stalled_server():
            listener = socket.create_server(("127.0.0.1", 0))
            held = []
            def accept():
                while True:
                    held.append(listener.accept()[0])
            threading.Thread(target=accept, daemon=True).start()
            return f"http://127.0.0.1:{listener.getsockname()[1]}/"

        URL = stalled_server()
        CFG = ClientConfig(trust_env=False)
        """
    )
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    return subprocess.run(
        [sys.executable, "-X", "dev", "-c", prelude + textwrap.dedent(body)],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
        check=False,
    )


def test_exit_with_requests_in_flight() -> None:
    """The I/O threads hold the last reference to the bridge when the interpreter exits."""
    result = run_script(
        """
        async def main():
            client = AsyncClient(config=CFG)
            tasks = [asyncio.create_task(client.get(URL)) for _ in range(8)]
            await asyncio.sleep(0.3)
            print("refs", sys.getrefcount(LoopBridge.current().native))

        asyncio.run(main())
        print("done", flush=True)
        """
    )
    assert result.returncode == 0, result.stderr
    assert "done" in result.stdout
    assert "Error" not in result.stderr and "Fatal" not in result.stderr, result.stderr


def test_loop_collected_while_an_io_thread_holds_the_bridge() -> None:
    """A loop is closed and collected with requests in flight; the process then uses another loop."""
    result = run_script(
        """
        import gc

        client = None

        async def first():
            global client
            client = AsyncClient(config=CFG)
            tasks = [asyncio.create_task(client.get(URL)) for _ in range(8)]
            await asyncio.sleep(0.3)
            return LoopBridge.current().native

        async def second():
            async with AsyncClient(config=CFG) as c:
                try:
                    await c.get(URL, timeout=0.3)
                except Exception as exc:
                    return type(exc).__name__

        native = asyncio.run(first())
        gc.collect()
        native.drain()  # nobody else does any more
        print(asyncio.run(second()))
        del native, client
        gc.collect()
        print("done", flush=True)
        """
    )
    assert result.returncode == 0, result.stderr
    assert "done" in result.stdout, result.stdout + result.stderr
    assert "Fatal" not in result.stderr, result.stderr


@pytest.mark.parametrize("form", ["async def", "def"])
def test_requests_of_a_closed_loop_are_not_served_by_the_next(form: str) -> None:
    """A server whose loop is closed without ``stop()``: its handlers don't run on whichever thread makes the next.

    In a process of its own, which ends the server.
    """
    result = run_script(
        """
        import os, select
        from wirehawk.web import Application, AsyncServer, ListenConfig, Response, ServerConfig

        app = Application()

        @app.get("/{path}")
        HANDLER handle(request):
            print("served", request.path)
            return Response(text="ok")

        async def uses_a_bridge():
            LoopBridge.current()

        loop = asyncio.new_event_loop()
        server = AsyncServer(app, ServerConfig(listen=[ListenConfig(host="127.0.0.1", port=0)]))
        loop.run_until_complete(server.start())
        address = ("127.0.0.1", server.addresses[0].port)
        wakeup = os.dup(LoopBridge.for_loop(loop).native.fd)  # this one stays open
        with socket.create_connection(address, 5) as before, socket.create_connection(address, 5) as after:
            before.sendall(b"GET /before HTTP/1.1\\r\\nHost: a\\r\\n\\r\\n")
            print("queued", len(select.select([wakeup], [], [], 5)[0]))
            loop.close()
            asyncio.run(uses_a_bridge())
            print("before", before.recv(100))  # nobody will answer
            after.sendall(b"GET /after HTTP/1.1\\r\\nHost: a\\r\\n\\r\\n")
            print("after", after.recv(100), flush=True)
        """.replace("HANDLER", form)
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == ["queued 1", "before b''", "after b''"], result.stderr


def test_a_result_for_a_closed_loop_does_not_keep_it() -> None:
    """The operation ends after the next loop let go of what the closed one had not taken."""
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(5)
        url = f"http://127.0.0.1:{listener.getsockname()[1]}/"
        loop = asyncio.new_event_loop()
        loop.set_exception_handler(lambda *_: None)  # a task that was left alone
        client = AsyncClient(config=CFG)

        async def begins(client: AsyncClient) -> socket.socket:
            asyncio.ensure_future(client.get(url))  # noqa: RUF006
            return (await asyncio.to_thread(listener.accept))[0]

        with loop.run_until_complete(begins(client)) as peer:
            peer.settimeout(5)
            assert peer.recv(4096)
            loop.close()
            asyncio.run(uses_a_bridge())
            gone = weakref.ref(loop)
            del loop, client  # (they hold each other, and the client the bridge)
            peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            deadline = time.monotonic() + 5
            while gone() is not None and time.monotonic() < deadline:
                gc.collect()
                time.sleep(0.01)
            assert gone() is None


async def uses_a_bridge() -> None:
    LoopBridge.current()
