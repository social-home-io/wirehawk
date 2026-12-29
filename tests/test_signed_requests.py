"""``signed=SignedRequests(...)``: routes that check the signature of what a webhook sends."""

from __future__ import annotations

import base64
import functools
import hashlib
import hmac
import logging
import socket
import threading
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from test_signed_routes import ANN, APP, CFG, FORMS, H2, KEY, THREADED, Clock, Form, Handler, as_async, login, make_app
from wirehawk.client import SyncClient
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncView,
    AuthPolicy,
    BodyDelivery,
    CORSConfig,
    ExecutionMode,
    HTTPException,
    HTTPForbidden,
    ProxyResponse,
    Request,
    Response,
    Route,
    RouteTableDef,
    SecurityEventKind,
    SecurityEventOutcome,
    SecurityEventReason,
    ServerLimits,
    SignatureEncoding,
    SignedLinks,
    SignedRequests,
    SyncRequest,
    SyncView,
)

forms = pytest.mark.parametrize("form", FORMS)
SIG, TIME = "X-Signature", "X-Timestamp"
NOW = 1000
OLD_KEY = b"the key before this one"


def signature(body: bytes, timestamp: int | str = NOW, key: bytes = KEY) -> str:
    return hmac.new(key, f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()


def headers(body: bytes, timestamp: int | str = NOW, key: bytes = KEY) -> dict[str, str]:
    return {SIG: signature(body, timestamp, key), TIME: str(timestamp)}


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def signed(clock: Clock) -> SignedRequests:
    return SignedRequests(KEY, signature_header=SIG, timestamp_header=TIME, clock=clock)


class Handled(HTTPException):
    status = 204


class Hook(Handler):
    """Remembers the bodies it was called with."""

    def __init__(self, form: Form) -> None:
        super().__init__(form)
        self.bodies: list[bytes] = []
        if form.async_handler:

            async def call(request: AsyncRequest) -> Response:
                self.bodies.append(await request.read())
                return self.run(request)
        else:

            def call(request: SyncRequest) -> Response:  # type: ignore[misc]
                self.bodies.append(request.read())
                return self.run(request)

        self.call = call


@pytest.fixture
def client() -> Iterator[Callable[..., SyncClient]]:
    clients: list[SyncClient] = []

    def make(srv: Any, config: Any = CFG) -> SyncClient:
        clients.append(SyncClient(config=config, base_url=srv.url()))
        return clients[-1]

    yield make
    for c in clients:
        c.close()


BIG = bytes(range(256)) * 4096  # 1 MiB: it arrives in pieces


# ------------------------------------------------------------------ the check
@forms
@pytest.mark.parametrize("body", [b"", b"{}", BIG], ids=["empty", "small", "big"])
@pytest.mark.parametrize("cfg", [CFG, H2], ids=["h1", "h2"])
def test_a_signature_is_required(serve, form, cfg, body, signed, client):
    hook = Hook(form)
    app = make_app(form)
    app.post("/hook", signed=signed)(hook.call)
    with serve(app, mode=form.mode) as srv:
        c = client(srv, cfg)
        good = headers(body)
        for sent in (
            {},
            {SIG: good[SIG]},
            {TIME: good[TIME]},
            good | {SIG: "0" * 64},
            good | {TIME: str(NOW + 1)},
            headers(body, key=bytes(32)),
            headers(body + b"x"),
        ):
            r = c.post("/hook", content=body, headers=sent)
            assert (r.status_code, r.text) == (403, "403: Forbidden")
        assert hook.bodies == []
        r = c.post("/hook", content=body, headers=good)
        assert (r.status_code, hook.bodies) == (200, [body])


@forms
def test_the_body_can_be_read_in_every_way(serve, form, signed, client):
    seen: list[Any] = []
    app = make_app(form)
    if form.async_handler:

        @app.post("/json", signed=signed)
        async def ajson(request: AsyncRequest) -> Response:
            seen.append(await request.json())
            seen.append(b"".join([chunk async for chunk in request.iter_chunks()]))
            return Response()
    else:

        @app.post("/json", signed=signed)
        def sjson(request: SyncRequest) -> Response:
            seen.append(request.json())
            seen.append(b"".join(request.iter_chunks()))
            return Response()

    with serve(app, mode=form.mode) as srv:
        assert client(srv).post("/json", content=b"[1]", headers=headers(b"[1]")).status_code == 200
    assert seen == [[1], b"[1]"]


@forms
def test_the_age(serve, form, signed, clock, client):
    hook = Hook(form)
    app = make_app(form)
    app.post("/hook", signed=signed)(hook.call)
    with serve(app, mode=form.mode) as srv:
        c = client(srv)
        for now, status in ((NOW + 300, 200), (NOW + 300.5, 403), (NOW - 300, 200), (NOW - 301, 403)):
            clock.now = now
            assert c.post("/hook", content=b"a", headers=headers(b"a")).status_code == status


@pytest.mark.parametrize("form", [pytest.param(p.values[0], id=p.id) for p in FORMS if not p.values[0].middleware])
def test_what_is_refused_early_costs_no_body(serve, form, signed, clock):
    """Neither is a body received for it, nor a login attempted."""
    calls: list[str] = []
    app = make_app(form, auth=login(calls, is_async=form.async_handler))
    app.post("/hook", signed=signed)(Hook(form).call)
    head = f"POST /hook HTTP/1.1\r\nHost: x\r\nContent-Length: 500000\r\n{SIG}: {'0' * 64}\r\n{TIME}: 1\r\n\r\n"
    with serve(app, mode=form.mode) as srv:
        address = srv.server.addresses[0]
        with socket.create_connection((address.host, address.port), timeout=5) as s:
            s.sendall(head.encode())  # and nothing of the body
            assert s.recv(4096).startswith(b"HTTP/1.1 403 ")
    assert calls == []


@forms
def test_a_body_that_takes_until_the_signature_is_too_old(serve, form, signed, clock):
    """Otherwise a recorded request could be held back until the store of repeats has forgotten it."""
    hook = Hook(form)
    app = make_app(form)
    app.post("/hook", signed=signed)(hook.call)
    first = threading.Event()
    check = signed._check_head
    body = b"x" * 600_000  # more than is received before the handler starts

    class Watched(SignedRequests):
        def _check_head(self, request: Request) -> None:
            check(request)
            first.set()

    watched = Watched(KEY, signature_header=SIG, timestamp_header=TIME, clock=clock)
    app = make_app(form)
    app.post("/hook", signed=watched)(hook.call)
    sent = "".join(f"{k}: {v}\r\n" for k, v in headers(body).items())
    with serve(app, mode=form.mode) as srv:
        address = srv.server.addresses[0]
        with socket.create_connection((address.host, address.port), timeout=5) as s:
            s.sendall(f"POST /hook HTTP/1.1\r\nHost: x\r\nContent-Length: {len(body)}\r\n{sent}\r\n".encode())
            s.sendall(body[:1000])
            assert first.wait(5)
            clock.now += 301
            s.sendall(body[1000:])
            assert s.recv(4096).startswith(b"HTTP/1.1 403 ")
    assert hook.bodies == []


@forms
def test_the_body_cap_comes_first(serve, form, signed, client):
    app = make_app(form)
    app.post("/hook", signed=signed, max_body_size=10)(Hook(form).call)
    with serve(app, mode=form.mode) as srv:
        c = client(srv)
        body = b"x" * 11
        assert c.post("/hook", content=body, headers=headers(body)).status_code == 413
        chunked = c.post("/hook", content=iter([body]), headers=headers(body))
        assert chunked.status_code == 413
        assert c.post("/hook", content=b"x" * 10, headers=headers(b"x" * 10)).status_code == 200


@forms
@pytest.mark.parametrize("async_auth", [True, False])
def test_a_login_as_well(serve, form, async_auth, signed, client):
    if form.mode is THREADED and async_auth:
        pytest.skip("threaded mode takes plain functions only")
    calls: list[str] = []
    hook = Hook(form)
    app = make_app(form, auth=login(calls, is_async=async_auth))
    app.post("/both", signed=signed)(hook.call)
    app.post("/public", signed=signed, auth_policy=AuthPolicy.PUBLIC)(hook.call)
    with serve(app, mode=form.mode) as srv:
        c = client(srv)
        assert c.post("/both", content=BIG, headers=headers(BIG)).status_code == 401
        r = c.post("/both", content=BIG, headers=headers(BIG) | ANN)
        assert (r.status_code, r.text) == (200, "ann")
        assert c.post("/both", content=BIG, headers=headers(BIG, key=bytes(32)) | ANN).status_code == 403
        del calls[:]
        assert c.post("/public", content=b"", headers=headers(b"")).text == "anonymous"
        assert calls == []


@forms
def test_views(serve, form, signed, client):
    class AView(AsyncView):
        async def post(self) -> Response:
            return Response(body=await self.request.read())

        async def get(self) -> Response:
            return Response(text="got")

    class SView(SyncView):
        def post(self) -> Response:
            return Response(body=self.request.read())

        def get(self) -> Response:
            return Response(text="got")

    app = make_app(form)
    app.add_view("/hook", AView if form.async_handler else SView, signed=signed)
    with serve(app, mode=form.mode) as srv:
        c = client(srv)
        assert c.post("/hook", content=b"a", headers=headers(b"a")).content == b"a"
        assert c.post("/hook", content=b"a").status_code == 403
        assert c.get("/hook", headers=headers(b"")).text == "got"
        assert c.get("/hook").status_code == 403
        assert c.put("/hook", content=b"a").status_code == 405


@forms
def test_other_routes_are_not_checked(serve, form, signed, client):
    app = make_app(form)
    app.post("/hook", signed=signed)(Hook(form).call)
    app.post("/plain")(Hook(form).call)
    with serve(app, mode=form.mode) as srv:
        assert client(srv).post("/plain", content=b"a").status_code == 200


@forms
def test_a_middleware_that_reads_the_body(serve, form, signed, client):
    async def aread(request: AsyncRequest, handler: Any) -> Any:
        await request.read()
        return await handler(request)

    def sread(request: SyncRequest, handler: Any) -> Any:
        request.read()
        return handler(request)

    hook = Hook(form)
    app = Application(middlewares=[sread if form.mode is THREADED else aread])
    app.post("/hook", signed=signed)(hook.call)
    with serve(app, mode=form.mode) as srv:
        c = client(srv)
        assert c.post("/hook", content=BIG, headers=headers(BIG)).status_code == 200
        assert c.post("/hook", content=BIG, headers=headers(b"")).status_code == 403
    assert hook.bodies == [BIG]


@forms
@pytest.mark.parametrize("then_all", [True, False])
def test_a_middleware_that_reads_part_of_the_body(serve, form, then_all, signed, client, caplog):
    """The signature could only be compared with the rest, which is not what the sender signed."""

    async def aread(request: AsyncRequest, handler: Any) -> Any:
        await request.content.read(4)
        if then_all:
            await request.read()
        return await handler(request)

    def sread(request: SyncRequest, handler: Any) -> Any:
        request.content.read(4)
        if then_all:
            request.read()
        return handler(request)

    hook = Hook(form)
    app = Application(middlewares=[sread if form.mode is THREADED else aread])
    app.post("/hook", signed=signed)(hook.call)
    with serve(app, mode=form.mode) as srv:
        for part in (b"EVILpayload", b"payload"):
            assert client(srv).post("/hook", content=b"EVILpayload", headers=headers(part)).status_code == 500
    assert hook.bodies == []
    assert "another way than with request.read()" in caplog.text


@forms
def test_passed_on_to_another_server(serve, form, signed, client):
    async def echo(request: AsyncRequest) -> Response:
        return Response(body=await request.read())

    up = Application()
    up.post("/hook")(echo)
    with serve(up) as upstream, SyncClient(config=CFG) as out:

        def pass_on(request: Request) -> ProxyResponse:
            return ProxyResponse(out, upstream.url())

        app = make_app(form)
        app.post("/hook", signed=signed)(as_async(pass_on) if form.async_handler else pass_on)
        with serve(app, mode=form.mode) as srv:
            c = client(srv)
            assert c.post("/hook", content=BIG, headers=headers(BIG)).content == BIG
            assert c.post("/hook", content=BIG).status_code == 403


@forms
def test_websockets_are_refused(serve, form, signed):
    app = make_app(form)
    app.get("/hook", signed=signed)(Hook(form).call)
    sent = "".join(f"{k}: {v}\r\n" for k, v in headers(b"").items())
    upgrade = (
        "GET /hook HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{sent}\r\n"
    )
    with serve(app, mode=form.mode) as srv:
        address = srv.server.addresses[0]
        with socket.create_connection((address.host, address.port), timeout=5) as s:
            s.sendall(upgrade.encode())
            assert s.recv(4096).startswith(b"HTTP/1.1 403 ")


@forms
def test_preflights_need_no_signature(serve, form, signed, client):
    app = make_app(form)
    app.post("/hook", signed=signed, cors=CORSConfig(allowed_origins=[APP]))(Hook(form).call)
    with serve(app, mode=form.mode) as srv:
        r = client(srv).options("/hook", headers={"Origin": APP, "Access-Control-Request-Method": "POST"})
        assert r.status_code == 204


# ------------------------------------------------------------------ what other services send
def accepted(signed: SignedRequests, make: Any, body: bytes, sent: Any) -> bool:
    return signed.is_valid(make(sent), body)


@pytest.fixture
def make() -> Callable[..., Request]:
    from wirehawk.testing import make_mocked_sync_request

    return lambda sent, method="POST", path="/hook": make_mocked_sync_request(method, path, headers=sent)


def test_a_known_signature(make, signed):
    """Computed with: printf '1000.{"a":1}' | openssl dgst -sha256 -mac HMAC -macopt hexkey:000102...1f"""
    known = "fda2fc6793e5f9ae6d69c448ce2487fd370a5baf3b5c28ca8407d63566d6db24"
    assert signature(b'{"a":1}') == known
    assert accepted(signed, make, b'{"a":1}', {SIG: known, TIME: "1000"})


def test_without_a_timestamp_and_with_a_prefix(make):
    """As GitHub signs."""
    signed = SignedRequests(KEY, signature_header="X-Hub-Signature-256", timestamp_header=None, prefix="sha256=")
    digest = hmac.new(KEY, b"body", hashlib.sha256).hexdigest()
    for value, want in ((f"sha256={digest}", True), (digest, False), (f"SHA256={digest}", False), ("sha256=", False)):
        assert accepted(signed, make, b"body", {"X-Hub-Signature-256": value}) is want


def test_base64(make):
    signed = SignedRequests(KEY, signature_header=SIG, timestamp_header=None, encoding=SignatureEncoding.BASE64)
    good = base64.b64encode(hmac.new(KEY, b"body", hashlib.sha256).digest()).decode()
    assert accepted(signed, make, b"body", {SIG: good})
    for bad in (good[:-1], good + "=", " ".join(good), good[:-2] + "!=", "", "ä" * 44):
        assert not accepted(signed, make, b"body", {SIG: bad})


def test_a_format_of_its_own(make, clock):
    """As Slack signs."""

    def message(request: Request, timestamp: str, body: bytes) -> bytes:
        return f"v0:{timestamp}:".encode() + body

    signed = SignedRequests(
        KEY, signature_header=SIG, timestamp_header=TIME, prefix="v0=", message=message, tolerance=60, clock=clock
    )
    digest = hmac.new(KEY, b"v0:1000:body", hashlib.sha256).hexdigest()
    assert accepted(signed, make, b"body", {SIG: f"v0={digest}", TIME: "1000"})
    assert not accepted(signed, make, b"body", {SIG: f"v0={signature(b'body')}", TIME: "1000"})
    clock.now = 1061
    assert not accepted(signed, make, b"body", {SIG: f"v0={digest}", TIME: "1000"})


def test_a_format_sees_the_request_and_no_timestamp(make):
    seen: list[Any] = []

    def message(request: Request, timestamp: str, body: bytes) -> bytes:
        seen.append((request.path, timestamp))
        return b"m"

    signed = SignedRequests(KEY, signature_header=SIG, timestamp_header=None, message=message)
    assert accepted(signed, make, b"", {SIG: hmac.new(KEY, b"m", hashlib.sha256).hexdigest()})
    assert seen == [("/hook", "")]


@pytest.mark.parametrize("result", ["text", None, bytearray(b"m")])
def test_a_format_must_return_bytes(make, result):
    signed = SignedRequests(KEY, signature_header=SIG, timestamp_header=None, message=lambda *a: result)
    with pytest.raises(TypeError, match=r"message returned .*, expected bytes"):
        accepted(signed, make, b"", {SIG: "0" * 64})


@forms
@pytest.mark.parametrize(
    ("sent", "status"), [({"X-Id": "7"}, 200), ({}, 403), ({"X-Id": "x"}, 403), ({"X-Id": "0"}, 500)]
)
def test_a_format_that_trips_over_what_a_stranger_sent(serve, form, sent, status, client):
    def message(request: Request, timestamp: str, body: bytes) -> bytes:
        return b"%d." % (7 // int(request.headers["X-Id"])) + body

    events: list[Any] = []
    hook = Hook(form)
    app = make_app(form, on_security_event=events.append)
    signed = SignedRequests(KEY, signature_header=SIG, timestamp_header=None, message=message)
    app.post("/hook", signed=signed)(hook.call)
    good = hmac.new(KEY, b"1.a", hashlib.sha256).hexdigest()
    with serve(app, mode=form.mode) as srv:
        assert client(srv).post("/hook", content=b"a", headers={SIG: good} | sent).status_code == status
    assert [(e.outcome, e.reason) for e in events] == {
        200: [],
        403: [(SecurityEventOutcome.DENIED, SecurityEventReason.INVALID_SIGNATURE)],
        500: [(SecurityEventOutcome.ERROR, SecurityEventReason.CHECK_FAILED)],
    }[status]
    assert len(hook.bodies) == (status == 200)


def test_is_valid_reports_no_event(make, signed):
    from wirehawk.testing import make_mocked_sync_request

    events: list[Any] = []
    request = make_mocked_sync_request("POST", "/", app=Application(on_security_event=events.append))
    assert not signed.is_valid(request, b"")
    assert events == []


def test_a_tunnel_is_refused(make, signed):
    """What it carries is not signed. No route reaches this: another check has to fail first."""
    good = headers(b"")
    signed._check_head(make(good))
    with pytest.raises(HTTPForbidden):
        signed._check_head(make(good, method="CONNECT"))


def test_several_keys(make, clock):
    signed = SignedRequests([KEY, OLD_KEY], signature_header=SIG, timestamp_header=TIME, clock=clock)
    assert accepted(signed, make, b"a", headers(b"a"))
    assert accepted(signed, make, b"a", headers(b"a", key=OLD_KEY))
    assert not accepted(signed, make, b"a", headers(b"a", key=bytes(32)))


@pytest.mark.parametrize(
    "timestamp",
    ["", "1000.0", "+1000", "-1000", " 1000 x", "1_000", "0x3e8", "1e3", "\xb2000", "nan", "9" * 5000, "1000,1000"],
)
def test_other_timestamps(make, signed, timestamp):
    assert not accepted(signed, make, b"a", {SIG: signature(b"a", timestamp), TIME: timestamp})


def test_each_header_only_once(make, signed):
    good = headers(b"a")
    assert accepted(signed, make, b"a", list(good.items()))
    assert accepted(signed, make, b"a", {SIG.lower(): good[SIG].upper(), TIME.lower(): good[TIME]})
    assert not accepted(signed, make, b"a", [*good.items(), (SIG, good[SIG])])
    assert not accepted(signed, make, b"a", [*good.items(), (TIME, good[TIME])])
    for bad in (good[SIG][:-1], good[SIG] + "0", good[SIG][:-1] + "g", " ".join(good[SIG]), "ä" * 64):
        assert not accepted(signed, make, b"a", good | {SIG: bad})


# ------------------------------------------------------------------ repeats
class Store:
    """What an application would keep in its database."""

    def __init__(self) -> None:
        self.seen: list[str] = []
        self.threads: list[threading.Thread] = []

    def claim(self, delivery: str) -> bool:
        self.threads.append(threading.current_thread())
        new = delivery not in self.seen
        self.seen.append(delivery)
        return new


@forms
@pytest.mark.parametrize("async_claim", [True, False])
def test_repeats_are_refused(serve, form, async_claim, clock, client):
    if form.mode is THREADED and async_claim:
        pytest.skip("threaded mode takes plain functions only")
    store, hook, events = Store(), Hook(form), []
    claim: Any = as_async(store.claim) if async_claim else store.claim
    signed = SignedRequests(KEY, signature_header=SIG, timestamp_header=TIME, claim=claim, clock=clock)
    app = make_app(form, on_security_event=events.append)
    app.post("/hook", signed=signed)(hook.call)
    with serve(app, mode=form.mode) as srv:
        c = client(srv)
        for body in (b"a", BIG):
            assert c.post("/hook", content=body, headers=headers(body)).status_code == 200
            r = c.post("/hook", content=body, headers=headers(body))
            assert (r.status_code, r.text) == (409, "409: Conflict")
        assert c.post("/hook", content=b"a", headers=headers(b"a", NOW + 1)).status_code == 200  # signed again
        claimed = len(store.seen)
        assert c.post("/hook", content=b"a", headers=headers(b"a", key=bytes(32))).status_code == 403
        assert len(store.seen) == claimed == 5  # nobody without the key fills the store
    assert hook.bodies == [b"a", BIG, b"a"]
    assert store.seen[0] == hashlib.sha256(b"1000.a").hexdigest()
    assert [(e.kind, e.outcome, e.reason) for e in events] == [
        (SecurityEventKind.SIGNED_REQUEST, SecurityEventOutcome.DENIED, SecurityEventReason.REPEATED),
        (SecurityEventKind.SIGNED_REQUEST, SecurityEventOutcome.DENIED, SecurityEventReason.REPEATED),
        (SecurityEventKind.SIGNED_REQUEST, SecurityEventOutcome.DENIED, SecurityEventReason.INVALID_SIGNATURE),
    ]


def test_a_blocking_store_does_not_block_the_event_loop(serve, clock, client):
    store = Store()
    signed = SignedRequests(KEY, signature_header=SIG, timestamp_header=TIME, claim=store.claim, clock=clock)
    loop_threads: list[threading.Thread] = []

    async def hook(request: AsyncRequest) -> Response:
        loop_threads.append(threading.current_thread())
        return Response()

    app = Application()
    app.post("/hook", signed=signed)(hook)
    with serve(app) as srv:
        assert client(srv).post("/hook", content=b"a", headers=headers(b"a")).status_code == 200
    assert store.threads != loop_threads


@forms
@pytest.mark.parametrize("async_claim", [True, False])
@pytest.mark.parametrize(
    ("answer", "status", "outcome", "reason"),
    [
        (Handled(), 204, SecurityEventOutcome.DENIED, SecurityEventReason.REFUSED),
        (OSError("store"), 500, SecurityEventOutcome.ERROR, SecurityEventReason.CHECK_FAILED),
        (None, 500, SecurityEventOutcome.ERROR, SecurityEventReason.CHECK_FAILED),
        (1, 500, SecurityEventOutcome.ERROR, SecurityEventReason.CHECK_FAILED),
    ],
)
def test_a_store_that_does_not_say_true(
    serve, form, async_claim, answer, status, outcome, reason, clock, client, caplog
):
    if form.mode is THREADED and async_claim:
        pytest.skip("threaded mode takes plain functions only")

    def claim(delivery: str) -> Any:
        if isinstance(answer, Exception):
            raise answer
        return answer

    hook, events = Hook(form), []
    signed = SignedRequests(
        KEY,
        signature_header=SIG,
        timestamp_header=TIME,
        claim=as_async(claim) if async_claim else claim,
        clock=clock,
    )
    app = make_app(form, on_security_event=events.append)
    app.post("/hook", signed=signed)(hook.call)
    with serve(app, mode=form.mode) as srv:
        assert client(srv).post("/hook", content=b"a", headers=headers(b"a")).status_code == status
    assert hook.bodies == []
    assert [(e.kind, e.outcome, e.reason) for e in events] == [(SecurityEventKind.SIGNED_REQUEST, outcome, reason)]


def test_a_plain_function_that_returns_a_coroutine(serve, clock, client, caplog):
    """Its truth would let every repeat pass."""

    async def ask() -> bool:
        return False  # pragma: no cover

    signed = SignedRequests(KEY, signature_header=SIG, timestamp_header=TIME, claim=lambda delivery: ask(), clock=clock)
    app = Application()
    app.post("/hook", signed=signed)(Hook(FORMS[0].values[0]).call)  # type: ignore[arg-type]
    with serve(app) as srv:
        assert client(srv).post("/hook", content=b"a", headers=headers(b"a")).status_code == 500
    assert "claim returned coroutine, expected a bool" in caplog.text


# ------------------------------------------------------------------ logs and events
def test_refusals_are_logged_without_what_was_sent(serve, signed, clock, client, caplog):
    caplog.set_level(logging.DEBUG, "wirehawk.web")
    app = Application()
    app.post("/hook/{secret}", signed=signed)(Hook(FORMS[0].values[0]).call)  # type: ignore[arg-type]
    good = headers(b"a")
    with serve(app) as srv:
        c = client(srv)
        for sent in ({}, good | {SIG: "x"}, good | {TIME: "x"}, headers(b"a", 1), headers(b"b")):
            c.post("/hook/s3cret", content=b"a", headers=sent)
    lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith("Refused signed")]
    assert lines == [
        f"Refused signed request for POST /hook/{{secret}}: {reason}"
        for reason in (
            "no signature or more than one",
            "malformed signature",
            "malformed timestamp",
            "too old or from the future",
            "wrong signature",
        )
    ]


def test_the_key_is_not_shown(signed):
    assert KEY.hex() not in repr(signed)
    assert repr(KEY) not in repr(signed)


# ------------------------------------------------------------------ the configuration
def test_the_default_clock(make):
    import time

    signed = SignedRequests(KEY, signature_header=SIG, timestamp_header=TIME)
    assert accepted(signed, make, b"a", headers(b"a", int(time.time())))
    assert not accepted(signed, make, b"a", headers(b"a", int(time.time()) - 302))


OPTIONS: dict[str, Any] = {"signature_header": SIG, "timestamp_header": TIME}


@pytest.mark.parametrize(
    ("keys", "options", "error", "match"),
    [
        ("0" * 32, {}, TypeError, "keys"),
        (None, {}, TypeError, "keys"),
        (["0" * 32], {}, TypeError, "keys"),
        ([], {}, ValueError, "at least one key"),
        (b"", {}, ValueError, "at least 16 bytes, got 0"),
        ([KEY, b"short"], {}, ValueError, "at least 16 bytes, got 5"),
        (KEY, {"signature_header": "a b"}, ValueError, "signature_header"),
        (KEY, {"signature_header": None}, ValueError, "signature_header"),
        (KEY, {"timestamp_header": ""}, ValueError, "timestamp_header"),
        (KEY, {"timestamp_header": SIG.lower()}, ValueError, "different headers"),
        (KEY, {"tolerance": 0}, ValueError, "tolerance"),
        (KEY, {"tolerance": float("inf")}, ValueError, "tolerance"),
        (KEY, {"tolerance": float("nan")}, ValueError, "tolerance"),
        (KEY, {"prefix": b"v0="}, TypeError, "prefix"),
        (KEY, {"encoding": "hex"}, TypeError, "encoding must be a SignatureEncoding"),
        (KEY, {"message": b"x"}, TypeError, "message"),
        (KEY, {"message": as_async(lambda *a: b"")}, TypeError, "message must be a plain def"),
        (KEY, {"claim": {}}, TypeError, "claim"),
    ],
)
def test_invalid_options(keys, options, error, match):
    with pytest.raises(error, match=match) as raised:
        SignedRequests(keys, **(OPTIONS | options))
    assert "short" not in str(raised.value)


def test_every_registration_takes_the_option(signed):
    def handler(request: SyncRequest) -> Response:
        return Response()

    class Page(SyncView):
        def post(self) -> Response:
            return Response()

    routes = RouteTableDef()
    routes.post("/table", signed=signed)(handler)
    app = Application()
    app.add_routes(routes)
    app.post("/post", signed=signed)(handler)
    app.route("*", "/any", signed=signed)(handler)
    app.view("/view", signed=signed)(Page)
    app.add_view("/add-view", Page, signed=signed)
    app.add_route("PUT", "/put", handler, signed=signed)
    app.router.add(Route("POST", "/class", handler, signed=signed))
    assert len(app.router) == 7
    for route in app.router:
        assert route.signed is signed
        assert route.body is BodyDelivery.COMPLETE  # there is nothing to check before


def test_registrations_that_cannot_work(signed):
    def handler(request: SyncRequest) -> Response:
        return Response()

    app = Application()
    for register in (app.route, RouteTableDef().route, lambda *a, **o: app.add_route(*a, handler, **o)):
        with pytest.raises(ValueError, match="CONNECT"):
            register("CONNECT", "/", signed=signed)
        with pytest.raises(ValueError, match=r"signed requests.*max_body_size above 0"):
            register("POST", "/", signed=signed, max_body_size=0)
    with pytest.raises(TypeError, match="signed must be a SignedLinks or SignedRequests"):
        app.post("/", signed=KEY)
    with pytest.raises(ValueError, match="GET and HEAD only"):
        app.post("/", signed=SignedLinks(KEY))
    with pytest.raises(TypeError, match="signed"):
        app.websocket("/ws", signed=signed)
    assert len(app.router) == 0


def test_a_server_without_a_body_limit(serve, signed):
    app = Application()
    app.post("/hook", signed=signed)(as_async(lambda request: Response()))
    with pytest.raises(ValueError, match="POST /hook"), serve(app, limits=ServerLimits(max_body_size=0)):
        pass  # pragma: no cover


def test_threaded_mode_needs_a_plain_claim(serve, clock):
    store = Store()

    class Callable_:
        async def __call__(self, delivery: str) -> bool:
            return True  # pragma: no cover

    for claim in (as_async(store.claim), functools.partial(as_async(store.claim)), Callable_()):
        app = Application()
        app.post("/hook", signed=SignedRequests(KEY, **OPTIONS, claim=claim))(lambda request: Response())
        with (
            pytest.raises(TypeError, match=r"threaded mode.*claim.*POST /hook"),
            serve(app, mode=ExecutionMode.THREADED),
        ):
            pass  # pragma: no cover
