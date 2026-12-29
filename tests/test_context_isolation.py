"""Context variables that the code of a request sets end with it: the next one on the same thread doesn't see them."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import socket
import threading
import time
from collections.abc import Iterator
from contextvars import ContextVar
from typing import Any

import pytest
from wirehawk.client import ClientConfig, SyncClient
from wirehawk.web import (
    Application,
    AsyncRequest,
    AuthConfig,
    BodyDelivery,
    ClientDisconnect,
    ExecutionMode,
    HTTPConflict,
    HTTPException,
    RateLimit,
    Request,
    RequestKey,
    Response,
    SignedRequests,
    StreamResponse,
    SyncRequest,
    current_request,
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


# ---------------------------------------------------------------- one request, in several threads
TRAIL: ContextVar[tuple[str, ...]] = ContextVar("trail", default=())
KEY = b"0123456789abcdef0123456789abcdef"


@pytest.fixture
def client() -> Iterator[SyncClient]:
    with SyncClient(config=ClientConfig(trust_env=False)) as c:
        yield c


CALLBACKS = ["def", "async def"]


def left(step: str) -> None:
    TRAIL.set((*TRAIL.get(), step))


def written(function: Any, form: str) -> Any:
    """``function`` as a plain one, or as a coroutine function."""
    if form == "def":
        return function

    async def call(*args: Any) -> Any:
        return function(*args)

    return call


def post(client: Any, srv: Any, body: bytes = b"hook") -> Any:
    signature = hmac.new(KEY, b"1000." + body, hashlib.sha256).hexdigest()
    return client.post(srv.url() + "/", content=body, headers={"X-Signature": signature, "X-Timestamp": "1000"})


def verify(request: Request) -> str:
    left("verify")
    return "ann"


def authorize(request: Request, user: Any, permissions: frozenset[str]) -> bool:
    left("authorize")
    return True


def show(request: Request) -> Response:
    return Response(text=" ".join(TRAIL.get()))


FORMS = [
    (mode, login, claim, handler)
    for mode in (AUTO, THREADED)
    for login in CALLBACKS
    for claim in CALLBACKS
    for handler in CALLBACKS
    if mode is AUTO or {login, claim, handler} == {"def"}
]


@pytest.mark.parametrize("body", [BodyDelivery.STREAM, BodyDelivery.COMPLETE])
@pytest.mark.parametrize(("mode", "login", "claim", "handler"), FORMS)
def test_every_step_sees_what_the_ones_before_it_set(serve, client, mode, login, claim, handler, body) -> None:
    """In whatever form they are written: in the default mode, plain ones run in a thread, the others in the loop."""

    def claims(delivery: str) -> bool:
        left("claim")
        return TRAIL.get() == ("verify", "authorize", "claim")

    signed = SignedRequests(
        KEY,
        signature_header="X-Signature",
        timestamp_header="X-Timestamp",
        claim=written(claims, claim),
        clock=lambda: 1000,
    )
    auth = AuthConfig(
        principal=USER, verify=written(verify, login), authorize=written(authorize, login), challenges=["Test"]
    )
    app = Application(auth=auth)
    app.add_route("POST", "/", written(show, handler), signed=signed, permissions=["hooks"], body=body)
    with serve(app, mode=mode) as srv:
        response = post(client, srv)
    assert (response.status_code, response.text) == (200, "verify authorize claim")


@pytest.mark.parametrize("handler", CALLBACKS)
@pytest.mark.parametrize("login", CALLBACKS)
@pytest.mark.parametrize("refused", [False, True])
@pytest.mark.parametrize("limited", [False, True])
def test_a_middleware_sees_what_a_login_set(serve, client, login, handler, refused, limited) -> None:
    """Also what one has set that then refuses the request."""

    def check(request: Request) -> str | None:
        left("verify")
        return None if refused else "ann"

    async def outer(request: AsyncRequest, handler: Any) -> StreamResponse:
        left("middleware")
        try:
            response = await handler(request)
        except HTTPException as exc:
            response = Response(status=exc.status)
        response.headers["X-Trail"] = " ".join(TRAIL.get())
        return response

    app = Application(
        middlewares=[outer], auth=AuthConfig(principal=USER, verify=written(check, login), challenges=["Test"])
    )
    # With a limit that awaits, a plain login and a plain handler are two calls as well.
    limit = RateLimit(9, 60, refusal=written(lambda request, wait: Response(status=429), "async def"))
    app.add_route("GET", "/", written(show, handler), rate_limit=limit if limited else None)
    with serve(app) as srv:
        response = client.get(srv.url() + "/")
    assert response.status_code == (401 if refused else 200)
    assert response.headers["X-Trail"] == "middleware verify"


@modes
@pytest.mark.parametrize("handler", CALLBACKS)
@pytest.mark.parametrize("login", ["none", *CALLBACKS])
@pytest.mark.parametrize("body", [BodyDelivery.STREAM, BodyDelivery.COMPLETE])
def test_a_middleware_sees_what_a_handler_set(serve, client, mode, login, handler, body) -> None:
    """Also what one has set that then fails, and whether its body came with the head or later."""
    if mode is THREADED and "async def" in (login, handler):
        pytest.skip("plain functions only")

    def hello(request: Request) -> Response:
        left("handler")
        if request.query.get("fail"):
            raise HTTPConflict
        return Response(text="ok")

    async def outer(request: AsyncRequest, handler: Any) -> StreamResponse:
        try:
            response = await handler(request)
        except HTTPConflict as exc:
            response = Response(status=exc.status)
        response.headers["X-Trail"] = " ".join(TRAIL.get())
        return response

    def plain_outer(request: SyncRequest, handler: Any) -> StreamResponse:
        try:
            response = handler(request)
        except HTTPConflict as exc:
            response = Response(status=exc.status)
        response.headers["X-Trail"] = " ".join(TRAIL.get())
        return response

    auth = None if login == "none" else AuthConfig(principal=USER, verify=written(verify, login), challenges=["Test"])
    app = Application(middlewares=[outer if mode is AUTO else plain_outer], auth=auth)
    app.add_route("POST", "/", written(hello, handler), body=body)
    expected = "handler" if login == "none" else "verify handler"
    with serve(app, mode=mode) as srv:
        for query, status in (("", 200), ("?fail=1", 409)):
            for size in (10, 300_000):
                response = client.post(srv.url() + "/" + query, content=bytes(size))
                assert (response.status_code, response.headers["X-Trail"]) == (status, expected)


def test_a_cancelled_request_takes_nothing_over(serve) -> None:
    """Its login goes on in its thread, and may be setting variables at that moment."""
    entered, go_on, over = threading.Event(), threading.Event(), threading.Event()
    seen: list[str] = []

    def slow(request: SyncRequest) -> str:
        TENANT.set("ann's")
        entered.set()
        assert go_on.wait(20)
        return "ann"

    async def outer(request: AsyncRequest, handler: Any) -> StreamResponse:
        try:
            return await handler(request)
        except asyncio.CancelledError:
            seen.append(TENANT.get())
            over.set()
            raise

    async def hello(request: AsyncRequest) -> Response:
        return Response(text="ok")

    app = Application(middlewares=[outer], auth=AuthConfig(principal=USER, verify=slow, challenges=["Test"]))
    app.add_route("GET", "/", hello)
    with serve(app, client_disconnect=ClientDisconnect.CANCEL) as srv:
        try:
            with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=20) as sock:
                sock.sendall(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
                assert entered.wait(20)
            assert over.wait(20)
        finally:
            go_on.set()
    assert seen == ["none"]


def test_the_current_request_stays_that_of_each_step(serve, client) -> None:
    kinds: list[str] = []

    def note() -> None:
        kinds.append(type(current_request()).__name__)

    def check(request: Request) -> str:
        note()
        return "ann"

    async def outer(request: AsyncRequest, handler: Any) -> StreamResponse:
        try:
            return await handler(request)
        finally:
            note()

    async def hello(request: AsyncRequest) -> Response:
        note()
        return Response(text="ok")

    app = Application(
        middlewares=[outer],
        auth=AuthConfig(principal=USER, verify=check, challenges=["Test"]),
        request_context=True,
    )
    app.add_route("GET", "/", hello)
    with serve(app) as srv:
        assert client.get(srv.url() + "/").text == "ok"
    assert kinds == ["SyncRequest", "AsyncRequest", "AsyncRequest"]
