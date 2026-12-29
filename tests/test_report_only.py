"""``ServerConfig.report_only``: policies that serve what they would refuse and report it, in both execution modes."""

from __future__ import annotations

import asyncio
import os
import socket
import threading
import time
from collections.abc import Collection
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from typing import Any

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import (
    Application,
    AsyncRequest,
    AuthConfig,
    BodyDelivery,
    CORSConfig,
    CrossSite,
    CrossSiteConfig,
    ExecutionConfig,
    ExecutionMode,
    HardenedServerConfig,
    ListenConfig,
    RateLimit,
    Request,
    RequestKey,
    Response,
    SecurityEvent,
    SecurityEventKind,
    SecurityEventOutcome,
    SecurityEventReason,
    SecurityPolicy,
    ServerConfig,
    ServerLimits,
    SyncRequest,
    SyncServer,
    WebSocketConfig,
    WorkersConfig,
)
from wirehawk.web.server import WorkerSupervisor

AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
HOSTS, CROSS_SITE = SecurityPolicy.ALLOWED_HOSTS, SecurityPolicy.CROSS_SITE
RUNNING = SecurityPolicy.MAX_REQUESTS_PER_CLIENT
OWN = "https://app.example"
FOREIGN = "Origin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\n"

forms = pytest.mark.parametrize(
    ("mode", "is_async"),
    [
        pytest.param(AUTO, True, id="auto-async"),
        pytest.param(AUTO, False, id="auto-sync"),
        pytest.param(THREADED, False, id="threaded"),
    ],
)


def make_app(
    is_async: bool, events: list[SecurityEvent], report_only: Collection[SecurityPolicy], **options: Any
) -> Application:
    """All policies are set, with a rate limit that nothing here reaches; those not in ``report_only`` are enforced."""
    config = ServerConfig(
        allowed_hosts=["app.example"],
        public_origin=OWN,
        limits=ServerLimits(max_requests_per_client=2),
        report_only=report_only,
    )
    options.setdefault("rate_limit", RateLimit(1000, 60))
    app = Application(config=config, cross_site=CrossSiteConfig(), on_security_event=events.append, **options)

    def run(request: Request) -> Response:
        return Response(text=request.match_info["name"])

    async def async_handler(request: AsyncRequest) -> Response:
        return run(request)

    def sync_handler(request: SyncRequest) -> Response:
        return run(request)

    app.add_route("*", "/hello/{name}", async_handler if is_async else sync_handler)
    app.add_route("*", "/open/{name}", async_handler if is_async else sync_handler, cross_site=CrossSite.ALLOW)
    return app


def ask(port: int, method: str = "GET", path: str = "/hello/ada", host: str = "app.example", more: str = "") -> int:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(f"{method} {path} HTTP/1.1\r\nHost: {host}\r\n{more}Connection: close\r\n\r\n".encode())
        out = b""
        while chunk := s.recv(65536):
            out += chunk
    status = int(out.split(b" ", 2)[1])
    assert status != 200 or out.endswith(path.rpartition("/")[2].encode())  # the handler has the path's parameters
    return status


def told(events: list[SecurityEvent]) -> list[tuple[Any, ...]]:
    out = [(e.kind, e.outcome, e.reason, e.method, e.route) for e in events]
    events.clear()
    return out


HOST_REPORT = (SecurityEventKind.HOST, SecurityEventOutcome.REPORTED, SecurityEventReason.UNKNOWN_HOST)
SITE_REPORT = (SecurityEventKind.CROSS_SITE, SecurityEventOutcome.REPORTED, SecurityEventReason.FOREIGN_ORIGIN)
LIMIT_REPORT = (SecurityEventKind.THROTTLING, SecurityEventOutcome.REPORTED, SecurityEventReason.REQUEST_LIMIT)


@forms
def test_an_unknown_host_is_served_and_reported(serve, mode, is_async) -> None:
    events: list[SecurityEvent] = []
    with serve(make_app(is_async, events, {HOSTS}), mode=mode) as srv:
        port = srv.server.addresses[0].port
        assert ask(port) == 200
        assert ask(port, host="APP.example.:8080") == 200
        assert not events  # nothing would have been refused
        assert ask(port, host="evil.example") == 200
        assert told(events) == [(*HOST_REPORT, "GET", "/hello/{name}")]
        assert ask(port, path="/none", host="evil.example") == 404
        assert told(events) == [(*HOST_REPORT, "GET", None)]
        # The other two stay enforced, and what they refuse was not served: no report.
        assert ask(port, "POST", host="evil.example", more=FOREIGN) == 403
        assert [(e.kind, e.outcome) for e in events] == [(SecurityEventKind.CROSS_SITE, SecurityEventOutcome.DENIED)]


@forms
def test_a_cross_site_request_is_served_and_reported(serve, mode, is_async, caplog) -> None:
    events: list[SecurityEvent] = []
    with caplog.at_level("DEBUG", "wirehawk.web"), serve(make_app(is_async, events, [CROSS_SITE]), mode=mode) as srv:
        port = srv.server.addresses[0].port
        assert ask(port, "POST", more=f"Origin: {OWN}\r\n") == 200
        assert ask(port, more=FOREIGN) == 200
        assert ask(port, "POST", "/open/ada", more=FOREIGN) == 200  # this route would accept it
        assert not events
        assert ask(port, "POST", more=FOREIGN) == 200
        assert told(events) == [(*SITE_REPORT, "POST", "/hello/{name}")]
        assert ask(port, "POST", "/none", more=FOREIGN) == 404
        assert told(events) == [(*SITE_REPORT, "POST", None)]
        assert ask(port, host="evil.example") == 421  # still enforced
        assert not events
    message = "Served cross-site 'POST' (report_only): Sec-Fetch-Site ['cross-site'], Origin ['https://evil.example']"
    assert [r.getMessage() for r in caplog.records].count(message) == 2
    assert "Refused cross-site" not in caplog.text


@forms
def test_a_request_too_many_is_served_and_reported(serve, mode, is_async) -> None:
    events: list[SecurityEvent] = []
    entered, gate = threading.Semaphore(0), threading.Event()
    config = ServerConfig(limits=ServerLimits(max_requests_per_client=2), report_only=[RUNNING])
    app = Application(config=config, on_security_event=events.append)

    def wait() -> None:
        entered.release()
        assert gate.wait(20)

    async def async_slow(request: AsyncRequest) -> Response:
        await asyncio.get_running_loop().run_in_executor(None, wait)
        return Response(text="slow")

    def slow(request: SyncRequest) -> Response:
        wait()
        return Response(text="slow")

    app.get("/slow")(async_slow if is_async else slow)
    with serve(app, mode=mode) as srv, ThreadPoolExecutor(4) as pool:
        port = srv.server.addresses[0].port
        running = [pool.submit(ask, port, path="/slow") for _ in range(4)]
        try:
            for _ in range(4):  # with the limit, only two would get here
                assert entered.acquire(timeout=20)
            assert told(events) == [(*LIMIT_REPORT, "GET", "/slow")] * 2
        finally:
            gate.set()
        assert [r.result() for r in running] == [200] * 4
        assert ask(port, path="/slow") == 200  # their places are free again
        assert not events


@forms
def test_each_policy_reports_for_itself(serve, mode, is_async) -> None:
    """What one of them would refuse is no reason to leave out the others: each is decided on its own."""
    events: list[SecurityEvent] = []
    with serve(make_app(is_async, events, list(SecurityPolicy)), mode=mode) as srv:
        assert ask(srv.server.addresses[0].port, "POST", host="evil.example", more=FOREIGN) == 200
        route = ("POST", "/hello/{name}")
        assert told(events) == [(*HOST_REPORT, *route), (*SITE_REPORT, *route)]


@pytest.mark.parametrize("mode", [AUTO, THREADED])
def test_what_another_check_answers_is_not_reported(serve, mode) -> None:
    events: list[SecurityEvent] = []
    app = make_app(False, events, {HOSTS}, networks=["192.0.2.0/24"], cors=CORSConfig(allowed_origins=[OWN]))
    with serve(app, mode=mode) as srv:
        port = srv.server.addresses[0].port
        assert ask(port, host="evil.example") == 403
        assert [e.reason for e in events] == [SecurityEventReason.OUTSIDE_NETWORKS]
        events.clear()
        preflight = f"Origin: {OWN}\r\nAccess-Control-Request-Method: GET\r\n"
        assert ask(port, "OPTIONS", host="evil.example", more=preflight) == 204
        assert not events


@pytest.mark.parametrize("mode", [AUTO, THREADED])
def test_a_failing_callback_refuses_nothing(serve, mode, caplog) -> None:
    def fail(event: SecurityEvent) -> None:
        raise RuntimeError("a bug")

    app = Application(config=ServerConfig(allowed_hosts=["app.example"], report_only={HOSTS}), on_security_event=fail)
    app.get("/ada")(lambda request: Response(text="ada"))
    with serve(app, mode=mode) as srv:
        assert ask(srv.server.addresses[0].port, path="/ada", host="evil.example") == 200
    assert "event dropped" in caplog.text


@pytest.mark.parametrize("version", [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2, HTTPVersion.HTTP_3])
def test_every_http_version_reports_the_host(serve, pki, version, caplog) -> None:
    events: list[SecurityEvent] = []
    config = ServerConfig(allowed_hosts=["localhost"], report_only=[HOSTS])
    app = Application(config=config, on_security_event=events.append)
    app.get("/")(lambda request: Response(text="ok"))
    h3 = version is HTTPVersion.HTTP_3
    client = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=h3, http_version=version)
    with (
        caplog.at_level("DEBUG", "wirehawk.web"),
        serve(app, tls=pki.server_tls(), http3=h3) as srv,
        SyncClient(config=client) as c,
    ):
        assert c.get(srv.url(host="localhost")).status_code == 200
        assert not events
        assert c.get(srv.url(host="127.0.0.1")).status_code == 200
        assert told(events) == [(*HOST_REPORT, "GET", "/")]
        assert f"Served unknown host '127.0.0.1:{srv.server.addresses[0].port}' (report_only)" in caplog.text


def test_the_start_says_what_is_not_enforced(serve, caplog) -> None:
    with serve(make_app(True, [], {CROSS_SITE, HOSTS})):
        pass
    [message] = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    assert message == "not enforced, only reported (ServerConfig.report_only): allowed_hosts, cross_site"


def test_a_policy_that_is_not_set_is_refused(serve) -> None:
    with pytest.raises(ValueError, match="report_only lists ALLOWED_HOSTS, but allowed_hosts is not set"):
        ServerConfig(report_only=[HOSTS])
    with pytest.raises(ValueError, match="report_only lists MAX_REQUESTS_PER_CLIENT, but limits"):
        ServerConfig(report_only=[RUNNING])
    app = Application(config=ServerConfig(report_only=[CROSS_SITE]), on_security_event=print)
    with (
        pytest.raises(ValueError, match=r"lists CROSS_SITE.* Application\(cross_site=\.\.\.\)"),
        serve(app),
    ):
        pass


@pytest.mark.parametrize("mode", [AUTO, THREADED])
def test_reports_need_somebody_to_hear_them(serve, mode) -> None:
    app = Application(config=ServerConfig(allowed_hosts=["app.example"], report_only=[HOSTS]))
    with (
        pytest.raises(ValueError, match=r"report_only needs Application\(on_security_event=\.\.\.\)"),
        serve(app, mode=mode),
    ):
        pass


def test_the_option_is_checked() -> None:
    hosts = ["app.example"]
    for wrong in (HOSTS, "allowed_hosts", None, 1):
        with pytest.raises(TypeError, match="report_only must be a collection of SecurityPolicy"):
            ServerConfig(allowed_hosts=hosts, report_only=wrong)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="report_only: expected a SecurityPolicy, got 'allowed_hosts'"):
        ServerConfig(allowed_hosts=hosts, report_only=["allowed_hosts"])  # type: ignore[list-item]
    policies = [HOSTS, HOSTS]
    config = ServerConfig(allowed_hosts=hosts, report_only=policies)
    policies.clear()
    assert config.report_only == {HOSTS}


@pytest.mark.parametrize("config", [ServerConfig(), HardenedServerConfig()])
def test_everything_is_enforced_by_default(config) -> None:
    assert config.report_only == frozenset()


def test_the_members_are_the_names_of_the_options() -> None:
    assert [str(p) for p in SecurityPolicy] == ["allowed_hosts", "cross_site", "max_requests_per_client", "rate_limit"]


@pytest.mark.parametrize("mode", [AUTO, THREADED])
@pytest.mark.parametrize("reporting_first", [True, False])
def test_each_server_of_an_application_has_its_own_list(serve, mode, reporting_first) -> None:
    events: list[SecurityEvent] = []
    entered, gate = threading.Semaphore(0), threading.Event()
    app = make_app(False, events, list(SecurityPolicy))

    @app.get("/slow")
    def slow(request: SyncRequest) -> Response:
        entered.release()
        assert gate.wait(20)
        return Response(text="slow")

    config = replace(app.config, listen=(ListenConfig(port=0),), execution=ExecutionConfig(mode=mode))
    enforcing = replace(config, report_only=(), strict_forwarded=True)
    # Both before one of them starts: the application has the config of the last.
    first, second = [
        SyncServer(app, config if reporting else enforcing) for reporting in (reporting_first, not reporting_first)
    ]
    reporting, other = (first, second) if reporting_first else (second, first)
    first.start()
    second.start()
    try:
        assert ask(reporting.addresses[0].port, "POST", host="evil.example", more=FOREIGN) == 200
        assert [e.outcome for e in events] == [SecurityEventOutcome.REPORTED] * 2
        events.clear()
        forwarded = "X-Forwarded-For: 203.0.113.7\r\n"
        assert ask(reporting.addresses[0].port, more=forwarded) == 200
        assert ask(other.addresses[0].port, more=forwarded) == 400  # the same goes for the other options
        assert ask(other.addresses[0].port, host="evil.example") == 421
        assert ask(other.addresses[0].port, "POST", more=FOREIGN) == 403
        assert [e.outcome for e in events] == [SecurityEventOutcome.DENIED]
        events.clear()
        with ThreadPoolExecutor(5) as pool:
            try:
                running = [
                    pool.submit(ask, server.addresses[0].port, path="/slow") for server in [reporting, other] * 2
                ]
                assert all(entered.acquire(timeout=20) for _ in running)
                assert ask(other.addresses[0].port, path="/slow") == 429
                assert told(events) == [(LIMIT_REPORT[0], SecurityEventOutcome.DENIED, LIMIT_REPORT[2], "GET", "/slow")]
                running.append(pool.submit(ask, reporting.addresses[0].port, path="/slow"))
                assert entered.acquire(timeout=20)
                assert told(events) == [(*LIMIT_REPORT, "GET", "/slow")]
            finally:
                gate.set()
            assert [r.result() for r in running] == [200] * 5
    finally:
        first.stop()
        second.stop()


@pytest.mark.parametrize("report_only", [(), (HOSTS, CROSS_SITE)])
def test_a_websocket_handshake(serve, report_only) -> None:
    events: list[SecurityEvent] = []
    # The client below never answers the server's close: don't wait for it as long as its reads do.
    websocket = WebSocketConfig(close_timeout=0.1)
    config = ServerConfig(allowed_hosts=["app.example"], websocket=websocket, report_only=report_only)
    app = Application(config=config, cross_site=CrossSiteConfig(), on_security_event=events.append)

    @app.websocket("/ws")
    async def ws(request: AsyncRequest) -> None:
        await request.websocket()

    upgrade = (
        "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
    )
    with serve(app) as srv, socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5) as s:
        s.sendall(f"GET /ws HTTP/1.1\r\nHost: evil.example\r\n{upgrade}\r\n".encode())
        assert int(s.recv(65536).split(b" ", 2)[1]) == (101 if report_only else 421)
    assert told(events) == ([(*HOST_REPORT, "GET", "/ws")] if report_only else [])


@pytest.mark.parametrize(
    ("head", "is_known"),
    [
        ("GET / HTTP/1.0\r\n", False),  # names no host
        ("GET http://evil.example/ HTTP/1.1\r\nHost: app.example\r\n", False),  # the target counts
        ("GET http://app.example/ HTTP/1.1\r\nHost: evil.example\r\n", True),
    ],
)
def test_the_host_is_the_one_that_would_be_checked(serve, head, is_known) -> None:
    for report_only in ((), (HOSTS,)):
        events: list[SecurityEvent] = []
        app = make_app(True, events, report_only)
        app.get("/")(lambda request: Response(text="ok"))
        with serve(app) as srv:
            with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5) as s:
                s.sendall(f"{head}Connection: close\r\n\r\n".encode())
                status = int(s.recv(65536).split(b" ", 2)[1])
        assert status == (200 if is_known or report_only else 421)
        assert told(events) == ([(*HOST_REPORT, "GET", "/")] if report_only and not is_known else [])


def test_an_async_callback_hears_the_reports(serve) -> None:
    events: list[SecurityEvent] = []

    async def hear(event: SecurityEvent) -> None:
        events.append(event)

    config = ServerConfig(allowed_hosts=["app.example"], report_only=[HOSTS])
    app = Application(config=config, on_security_event=hear)
    with serve(app) as srv:
        assert ask(srv.server.addresses[0].port, host="evil.example") == 404
    assert told(events) == [(*HOST_REPORT, "GET", None)]


@pytest.mark.parametrize("mode", [AUTO, THREADED])
def test_a_login_can_still_refuse_a_reported_request(serve, mode) -> None:
    events: list[SecurityEvent] = []
    app = make_app(
        False,
        events,
        {HOSTS},
        auth=AuthConfig(principal=RequestKey("user", str), verify=lambda request: None, challenges=["Bearer"]),
    )
    with serve(app, mode=mode) as srv:
        assert ask(srv.server.addresses[0].port, host="evil.example") == 401
    assert [e.reason for e in events] == [SecurityEventReason.UNKNOWN_HOST, SecurityEventReason.UNAUTHENTICATED]


@pytest.mark.parametrize("mode", [AUTO, THREADED])
def test_a_request_that_waits_for_its_body_is_reported_once(serve, mode) -> None:
    events: list[SecurityEvent] = []
    app = Application(
        config=ServerConfig(allowed_hosts=["app.example"], report_only=[HOSTS]), on_security_event=events.append
    )

    @app.post("/body", body=BodyDelivery.COMPLETE)
    def body(request: SyncRequest) -> Response:
        return Response(body=request.read())

    with serve(app, mode=mode) as srv:
        with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5) as s:
            head = "POST /body HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\nContent-Length: 4\r\n\r\n"
            s.sendall(head.encode())
            time.sleep(0.1)
            s.sendall(b"body")
            out = b""
            while chunk := s.recv(65536):
                out += chunk
    assert out.startswith(b"HTTP/1.1 200") and out.endswith(b"body")
    assert told(events) == [(*HOST_REPORT, "POST", "/body")]


@pytest.mark.parametrize("version", [HTTPVersion.HTTP_2, HTTPVersion.HTTP_3])
def test_a_cross_site_request_over_the_other_versions(serve, pki, version) -> None:
    events: list[SecurityEvent] = []
    config = ServerConfig(public_origin=OWN, report_only=[CROSS_SITE])
    app = Application(config=config, cross_site=CrossSiteConfig(), on_security_event=events.append)
    app.post("/")(lambda request: Response(text="ok"))
    h3 = version is HTTPVersion.HTTP_3
    client = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=h3, http_version=version)
    with serve(app, tls=pki.server_tls(), http3=h3) as srv, SyncClient(config=client) as c:
        assert c.post(srv.url(host="localhost"), headers={"Origin": "https://evil.example"}).status_code == 200
    assert told(events) == [(*SITE_REPORT, "POST", "/")]


def test_the_policy_has_to_stay_set() -> None:
    config = ServerConfig(allowed_hosts=["app.example"], report_only=[HOSTS])
    with pytest.raises(ValueError, match="report_only lists ALLOWED_HOSTS"):
        replace(config, allowed_hosts=None)


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs fork")
def test_with_workers_the_supervisor_checks_the_list(monkeypatch) -> None:
    """Otherwise each worker would fail, and be started again and again."""
    config = ServerConfig(
        listen=(ListenConfig(port=8123),),
        workers=WorkersConfig(processes=2),
        allowed_hosts=["app.example"],
        report_only=[HOSTS],
    )
    supervisor = WorkerSupervisor(SyncServer(Application(config=config)))
    monkeypatch.setattr(os, "fork", lambda: pytest.fail("started a worker"))
    with pytest.raises(ValueError, match="report_only needs"):
        supervisor.run()
