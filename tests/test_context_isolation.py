"""Context variables that the code of a request sets end with it: the next one on the same thread doesn't see them."""

from __future__ import annotations

import asyncio
import socket
import threading
import time
from contextvars import ContextVar
from typing import Any

import pytest
from wirehawk.web import (
    Application,
    AsyncRequest,
    AuthConfig,
    BodyDelivery,
    ExecutionMode,
    HTTPConflict,
    Request,
    RequestKey,
    Response,
    StreamResponse,
    SyncRequest,
)

AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
USER: RequestKey[str] = RequestKey("user", str)
TENANT: ContextVar[str] = ContextVar("tenant", default="none")
modes = pytest.mark.parametrize("mode", [AUTO, THREADED])


def seen_then_set(request: Request) -> str:
    """What this request finds, and then leaves behind."""
    found = TENANT.get()
    if "x-tenant" in request.headers:
        TENANT.set(request.headers["x-tenant"])
    return found


def answers(srv: Any, held: Held, method: str = "GET", body: bytes = b"") -> list[str]:
    """Of a request that sets the variable, and of two that don't and wait for its thread meanwhile.

    A thread that runs out of work starts the next request with a new context anyway.
    """
    port = srv.server.addresses[0].port
    sockets = []
    try:
        for tenant in ("X-Tenant: a\r\n", "", ""):
            head = f"{method} / HTTP/1.1\r\nHost: a\r\n{tenant}Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
            sockets.append(sock := socket.create_connection(("127.0.0.1", port), timeout=20))
            sock.sendall(head.encode() + body)
            if tenant:
                assert held.entered.wait(20)
        time.sleep(0.2)  # until the others are in the queue
        held.go_on.set()
        return [
            b"".join(iter(lambda s=sock: s.recv(65536), b"")).rpartition(b"\r\n\r\n")[2].decode() for sock in sockets
        ]
    finally:
        held.go_on.set()
        for sock in sockets:
            sock.close()


class Held:
    """Keeps the first request in its thread."""

    def __init__(self) -> None:
        self.entered, self.go_on = threading.Event(), threading.Event()

    def wait(self) -> None:
        self.entered.set()
        assert self.go_on.wait(20)


@modes
def test_what_a_handler_sets(serve, mode) -> None:
    held = Held()

    def show(request: SyncRequest) -> Response:
        found = seen_then_set(request)
        held.wait()
        return Response(text=found)

    app = Application()
    app.add_route("GET", "/", show)
    with serve(app, mode=mode, handler_threads=1) as srv:
        assert answers(srv, held) == ["none"] * 3


def test_what_an_async_handler_sets(serve) -> None:
    held = Held()

    async def show(request: AsyncRequest) -> Response:
        found = seen_then_set(request)
        held.entered.set()
        while not held.go_on.is_set():
            await asyncio.sleep(0.01)
        return Response(text=found)

    app = Application()
    app.add_route("GET", "/", show)
    with serve(app) as srv:
        assert answers(srv, held) == ["none"] * 3


@modes
def test_what_a_failing_handler_sets(serve, mode) -> None:
    held = Held()

    def fail(request: SyncRequest) -> Response:
        found = seen_then_set(request)
        held.wait()
        raise HTTPConflict(text=found)

    app = Application()
    app.add_route("GET", "/", fail)
    with serve(app, mode=mode, handler_threads=1) as srv:
        assert answers(srv, held) == ["none"] * 3


def test_what_a_middleware_sets_in_threaded_mode(serve) -> None:
    held = Held()

    def outer(request: SyncRequest, handler: Any) -> StreamResponse:
        seen_then_set(request)
        return handler(request)

    def show(request: SyncRequest) -> Response:
        held.wait()
        return Response(text=TENANT.get())

    app = Application(middlewares=[outer])
    app.add_route("GET", "/", show)
    with serve(app, mode=THREADED, handler_threads=1) as srv:
        assert answers(srv, held) == ["a", "none", "none"]  # the handler sees what its middleware set


@modes
@pytest.mark.parametrize("size", [10, 300_000])
@pytest.mark.parametrize("body", [BodyDelivery.STREAM, BodyDelivery.COMPLETE])
def test_what_a_login_sets_reaches_only_its_own_handler(serve, mode, body, size) -> None:
    """The tenant of one user must not be that of the next one."""
    held = Held()

    def verify(request: SyncRequest) -> str | None:
        if "x-tenant" in request.headers:
            TENANT.set(request.headers["x-tenant"])
        return "ann"

    def show(request: SyncRequest) -> Response:
        held.wait()
        return Response(text=TENANT.get())

    app = Application(auth=AuthConfig(principal=USER, verify=verify, challenges=["Test"]))
    app.add_route("POST", "/", show, body=body)
    with serve(app, mode=mode, handler_threads=1) as srv:
        assert answers(srv, held, "POST", bytes(size)) == ["a", "none", "none"]
