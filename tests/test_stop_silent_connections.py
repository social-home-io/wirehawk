"""``stop()`` closes the TCP connections that have no request yet, instead of leaving them to their timeouts."""

from __future__ import annotations

import asyncio
import contextlib
import socket
import threading
import time
from collections.abc import Iterator
from typing import Any

import pytest
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncServer,
    HTTP2Config,
    ListenConfig,
    Response,
    ServerConfig,
    ServerTimeouts,
    SyncRequest,
    SyncServer,
)

LONG = 30.0  # the timeouts that would end these connections otherwise, and the grace
PREFACE = b"PRI * HTTP/2.0\r\n"  # not all of it
HELLO = b"\x16\x03\x01\x02\x00\x01\x00"  # the first bytes of a TLS ClientHello


def config(pki: Any, secure: bool, grace: float = LONG, **more: Any) -> ServerConfig:
    return ServerConfig(
        listen=[ListenConfig(host="127.0.0.1", port=0, tls=pki.server_tls() if secure else None)],
        timeouts=ServerTimeouts(shutdown_grace=grace, tls_handshake=LONG, request_header=LONG),
        **more,
    )


def closed(peer: socket.socket) -> bool:
    """Whether the server ended this connection. Not a wait for it: ``stop()`` has returned."""
    peer.settimeout(2)
    try:
        return peer.recv(1) == b""
    except TimeoutError:
        return False
    except ConnectionError:
        return True


@contextlib.contextmanager
def peers(server: AsyncServer | SyncServer, *sent: bytes) -> Iterator[list[socket.socket]]:
    """One connection for each of ``sent``, which the server has accepted."""
    with contextlib.ExitStack() as stack:
        made = []
        for data in sent:
            s = stack.enter_context(socket.create_connection(("127.0.0.1", server.addresses[0].port), 5))
            s.sendall(data)
            made.append(s)
        time.sleep(0.2)  # nothing tells when they wait in the handshake or the sniff
        yield made


async def stops_async(app: Application, cfg: ServerConfig, *sent: bytes) -> tuple[float, list[bool]]:
    server = AsyncServer(app, cfg)
    await server.start()
    try:
        with peers(server, *sent) as made:
            started = time.monotonic()
            await server.stop()
            took = time.monotonic() - started
            return took, [closed(s) for s in made]
    finally:
        await server.stop()


def stops_sync(app: Application, cfg: ServerConfig, *sent: bytes) -> tuple[float, list[bool]]:
    server = SyncServer(app, cfg)
    server.start()
    try:
        with peers(server, *sent) as made:
            started = time.monotonic()
            server.stop()
            took = time.monotonic() - started
            return took, [closed(s) for s in made]
    finally:
        server.stop()


def stops(form: str, app: Application, cfg: ServerConfig, *sent: bytes) -> tuple[float, list[bool]]:
    if form == "sync":
        return stops_sync(app, cfg, *sent)
    return asyncio.run(stops_async(app, cfg, *sent))


@pytest.mark.parametrize("form", ["async", "sync"])
@pytest.mark.parametrize("grace", [0.0, LONG])
@pytest.mark.parametrize("secure", [False, True])
def test_stop_closes_connections_without_a_request(form: str, grace: float, secure: bool, pki: Any) -> None:
    """In the TLS handshake or before the first bytes tell HTTP/2 from HTTP/1.1, silent or not."""
    took, ended = stops(form, Application(), config(pki, secure, grace), b"", HELLO if secure else PREFACE)
    assert ended == [True, True]
    assert took < 5


@pytest.mark.parametrize("form", ["async", "sync"])
def test_without_cleartext_http2(form: str, pki: Any) -> None:
    """No first bytes to wait for: these are registered at once, and end as they always did."""
    cfg = config(pki, False, http2=HTTP2Config(cleartext=False))
    took, ended = stops(form, Application(), cfg, b"")
    assert ended == [True]
    assert took < 5


def test_many_of_them(pki: Any) -> None:
    took, ended = stops("sync", Application(), config(pki, False), *[b""] * 200)
    assert all(ended)
    assert took < 5


def ask(server: AsyncServer | SyncServer) -> socket.socket:
    s = socket.create_connection(("127.0.0.1", server.addresses[0].port), LONG)
    s.sendall(b"GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
    return s


def test_a_running_request_keeps_its_grace_async(pki: Any) -> None:
    """The silent connection goes at once, the request on another one is answered."""

    async def main() -> None:
        app = Application()
        entered, release = asyncio.Event(), asyncio.Event()

        @app.get("/slow")
        async def slow(request: AsyncRequest) -> Response:
            entered.set()
            await release.wait()
            return Response(text="done")

        server = AsyncServer(app, config(pki, False))
        await server.start()
        with peers(server, b"") as (silent,), ask(server) as busy:
            await asyncio.wait_for(entered.wait(), LONG)
            stopping = asyncio.create_task(server.stop())
            try:
                assert await asyncio.to_thread(closed, silent)
                assert not stopping.done()
            finally:
                release.set()
                await stopping
            assert b"done" in await asyncio.to_thread(busy.recv, 4096)

    asyncio.run(main())


def test_a_running_request_keeps_its_grace_sync(pki: Any) -> None:
    app = Application()
    entered, release = threading.Event(), threading.Event()

    @app.get("/slow")
    def slow(request: SyncRequest) -> Response:
        entered.set()
        release.wait(LONG)
        return Response(text="done")

    server = SyncServer(app, config(pki, False))
    server.start()
    with peers(server, b"") as (silent,), ask(server) as busy:
        assert entered.wait(LONG)
        stopping = threading.Thread(target=server.stop)
        stopping.start()
        try:
            assert closed(silent)
            assert stopping.is_alive()
        finally:
            release.set()
            stopping.join(LONG)
        assert b"done" in busy.recv(4096)
