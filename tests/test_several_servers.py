"""Several servers of one application: each request goes by the config of the server it came in on."""

from __future__ import annotations

import json
import socket
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from wirehawk.client import AsyncClient, SyncClient
from wirehawk.json import JSONCodec
from wirehawk.web import (
    AccessLogConfig,
    Application,
    AsyncRequest,
    AsyncServer,
    BanList,
    BanScope,
    CompressionConfig,
    ExecutionConfig,
    ExecutionMode,
    ListenConfig,
    LoginProtection,
    ProxyResponse,
    RateLimiter,
    Request,
    Response,
    SecurityHeadersConfig,
    ServerConfig,
    ServerLimits,
    StreamResponse,
    SyncRequest,
    SyncServer,
    WebSocketConfig,
)

AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
forms = pytest.mark.parametrize(
    ("mode", "is_async"),
    [
        pytest.param(AUTO, True, id="auto-async"),
        pytest.param(AUTO, False, id="auto-sync"),
        pytest.param(THREADED, False, id="threaded"),
    ],
)
CLIENT = "X-Forwarded-For: 203.0.113.7\r\n"


def config(mode: ExecutionMode, **options: Any) -> ServerConfig:
    return ServerConfig(listen=(ListenConfig(port=0),), execution=ExecutionConfig(mode=mode), **options)


def add(app: Application, path: str, run: Any, is_async: bool) -> None:
    async def async_handler(request: AsyncRequest) -> Response:
        await request.read()
        return run(request, request._body)

    def sync_handler(request: SyncRequest) -> Response:
        return run(request, request.read())

    app.add_route("*", path, async_handler if is_async else sync_handler)


@contextmanager
def started(app: Application, *configs: ServerConfig) -> Iterator[list[int]]:
    """The ports of a server for each config, all made before the first one starts."""
    servers = [SyncServer(app, c) for c in configs]
    running: list[SyncServer] = []
    try:
        for server in servers:
            server.start()
            running.append(server)
        yield [server.addresses[0].port for server in servers]
    finally:
        for server in reversed(running):
            server.stop()


def ask(port: int, path: str = "/", more: str = "", body: str = "") -> tuple[int, str, str]:
    """Status, head and body."""
    head = f"POST {path} HTTP/1.1\r\nHost: app.example\r\nContent-Length: {len(body)}\r\n{more}"
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(f"{head}Connection: close\r\n\r\n{body}".encode())
        out = b""
        while chunk := s.recv(65536):
            out += chunk
    answer, _, content = out.partition(b"\r\n\r\n")
    return int(answer.split(b" ", 2)[1]), answer.decode().lower(), content.decode("latin-1")


@forms
def test_who_the_client_is(mode, is_async) -> None:
    app = Application()

    def who(request: Request, body: bytes) -> Response:
        return Response(text=f"{request.client_ip} {request.client_network} {request.public_origin}")

    add(app, "/", who, is_async)
    proxied = config(
        mode,
        trusted_proxies=["127.0.0.1"],
        public_origin="https://app.example",
        limits=ServerLimits(client_ipv6_prefix=48),
    )
    with started(app, proxied, config(mode)) as (behind_proxy, direct):
        six = "X-Forwarded-For: 2001:db8:1:2::3\r\n"
        assert ask(behind_proxy, more=CLIENT)[2] == "203.0.113.7 203.0.113.7/32 https://app.example"
        assert ask(behind_proxy, more=six)[2] == "2001:db8:1:2::3 2001:db8:1::/48 https://app.example"
        assert ask(direct, more=CLIENT)[2] == "127.0.0.1 127.0.0.1/32 http://app.example"
    with started(app, config(mode), proxied) as (direct, behind_proxy):  # nobody's headers are believed there
        assert ask(direct, more=CLIENT)[2] == "127.0.0.1 127.0.0.1/32 http://app.example"
        assert ask(behind_proxy, more=CLIENT)[2] == "203.0.113.7 203.0.113.7/32 https://app.example"


@forms
def test_bans_are_for_the_client_and_not_for_the_proxy(mode, is_async) -> None:
    bans = BanList(strikes=1)
    protection = LoginProtection(
        networks=RateLimiter(100, 900), accounts=RateLimiter(100, 900), bans=bans, ban_scope=BanScope.APPLICATION
    )
    app = Application(login_protection=protection)

    def login(request: Request, body: bytes) -> Response:
        with request.login_attempt("ada") as attempt:
            attempt.failed()
        return Response(text="wrong")

    add(app, "/", login, is_async)
    with started(app, config(mode, trusted_proxies=["127.0.0.1"]), config(mode)) as (behind_proxy, _):
        assert ask(behind_proxy, more=CLIENT)[0] == 200
        assert ask(behind_proxy, more=CLIENT)[0] == 403
        assert ask(behind_proxy, more="X-Forwarded-For: 203.0.113.8\r\n")[0] == 200


@forms
def test_bans_of_direct_clients(mode, is_async) -> None:
    """The other server's proxy is a client like any other here, although that server was made last."""
    bans = BanList(strikes=1, exempt=())
    protection = LoginProtection(
        networks=RateLimiter(100, 900), accounts=RateLimiter(100, 900), bans=bans, ban_scope=BanScope.APPLICATION
    )
    app = Application(login_protection=protection)

    def login(request: Request, body: bytes) -> Response:
        with request.login_attempt("ada") as attempt:
            attempt.failed()
        return Response(text="wrong")

    add(app, "/", login, is_async)
    with started(app, config(mode), config(mode, trusted_proxies=["127.0.0.1"])) as (direct, _):
        assert ask(direct)[0] == 200
        assert ask(direct)[0] == 403


@forms
def test_what_a_proxy_response_believes(mode, is_async) -> None:
    """Forwarding headers go on to the upstream only from the proxy of the server the request came in on."""
    upstream, app = Application(), Application()
    add(upstream, "/", lambda request, body: Response(text=request.headers["x-forwarded-for"]), False)
    with started(upstream, config(AUTO)) as (port,):
        url = f"http://127.0.0.1:{port}/"
        client = AsyncClient(trust_env=False) if is_async else SyncClient(trust_env=False)

        async def aforward(request: AsyncRequest) -> StreamResponse:
            return ProxyResponse(client, url)

        def forward(request: SyncRequest) -> StreamResponse:
            return ProxyResponse(client, url)

        app.add_route("*", "/", aforward if is_async else forward)
        proxied = config(mode, trusted_proxies=["127.0.0.1"])
        for configs in ((proxied, config(mode)), (config(mode), proxied)):
            with started(app, *configs) as ports:
                for c, own in zip(configs, ports, strict=True):
                    expected = "203.0.113.7, 127.0.0.1" if c is proxied else "127.0.0.1"
                    assert ask(own, more=CLIENT)[2] == expected


@forms
def test_the_running_requests_of_a_client_behind_the_proxy_are_limited(mode, is_async) -> None:
    app = Application()
    ports: list[int] = []

    def inner(request: Request, body: bytes) -> Response:
        return Response(text="inner")

    def outer(request: Request, body: bytes) -> Response:
        return Response(text=str(ask(ports[0], "/inner", CLIENT)[0]))

    add(app, "/inner", inner, is_async)
    add(app, "/outer", outer, False)
    limits = ServerLimits(max_requests_per_client=1)
    with started(app, config(mode, trusted_proxies=["127.0.0.1"], limits=limits), config(mode)) as found:
        ports += found
        assert ask(ports[0], "/outer", CLIENT)[2] == "429"  # while the outer one runs
        assert ask(ports[0], "/inner", CLIENT)[0] == 200


@forms
def test_the_options_for_bodies_and_answers(mode, is_async) -> None:
    app = Application()

    class Loud(JSONCodec):
        def loads(self, data: Any) -> Any:
            return json.loads(data).upper()

        def dumps(self, obj: Any) -> bytes:
            return json.dumps(obj).encode()

    def parse(request: Request, body: bytes) -> Response:
        return Response(text=request._json(body) * 1000)

    add(app, "/", parse, is_async)
    special = config(
        mode, json=Loud(), security_headers=SecurityHeadersConfig(), compression=CompressionConfig(enabled=False)
    )
    plain = config(mode, compression=CompressionConfig(enabled=True))
    accept = "Accept-Encoding: gzip\r\n"
    with started(app, special, plain) as (first, _):
        status, head, content = ask(first, more=accept, body='"hey"')
        assert (status, content[:6]) == (200, "HEYHEY")
        assert "nosniff" in head


@pytest.mark.parametrize("mode", [AUTO, THREADED])
def test_hooks_and_compression_outlive_the_stop_of_another_server(mode) -> None:
    app = Application()
    add(app, "/", lambda request, body: Response(text="hey" * 1000), False)

    async def hook(request: Request, response: StreamResponse) -> None:  # on the event loop of this server
        response.headers["X-Hook"] = "ran"

    app.on_response_prepare.append(hook)
    on, off = (config(mode, compression=CompressionConfig(enabled=enabled)) for enabled in (True, False))
    first, second = SyncServer(app, on), SyncServer(app, off)
    accept = "Accept-Encoding: gzip\r\n"
    first.start()
    try:
        second.start()
        try:
            compressed, plain = (ask(s.addresses[0].port, more=accept)[1] for s in (first, second))
            assert "content-encoding: gzip" in compressed and "content-encoding" not in plain
            assert "x-hook: ran" in compressed and "x-hook: ran" in plain
        finally:
            second.stop()
        assert ask(first.addresses[0].port, more=accept)[1].count("x-hook: ran\r\n") == 1
        assert "content-encoding: gzip" in ask(first.addresses[0].port, more=accept)[1]
    finally:
        first.stop()


@forms
def test_the_origins_of_websockets(mode, is_async) -> None:
    app = Application()

    @app.websocket("/ws")
    def ws(request: SyncRequest) -> None:
        request.websocket()

    if is_async:
        app = Application()

        @app.websocket("/ws")
        async def aws(request: AsyncRequest) -> None:
            await request.websocket()

    upgrade = (
        "GET /ws HTTP/1.1\r\nHost: app.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: https://evil.example\r\n\r\n"
    )
    strict = config(mode, websocket=WebSocketConfig(allowed_origins=["https://app.example"], close_timeout=0.1))
    loose = config(mode, websocket=WebSocketConfig(close_timeout=0.1))
    with started(app, strict, loose) as ports:
        for port, status in zip(ports, (403, 101), strict=True):
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                s.sendall(upgrade.encode())
                assert int(s.recv(65536).split(b" ", 2)[1]) == status


@pytest.mark.parametrize("mode", [AUTO, THREADED])
def test_the_access_log_names_the_client(mode, caplog) -> None:
    app = Application()
    add(app, "/", lambda request, body: Response(text="ok"), False)
    log = AccessLogConfig(enabled=True)
    with (
        caplog.at_level("INFO", "wirehawk.access"),
        started(
            app, config(mode, trusted_proxies=["127.0.0.1"], access_log=log), config(mode, access_log=log)
        ) as ports,
    ):
        for port in ports:
            ask(port, more=CLIENT)
    lines = [r.getMessage() for r in caplog.records if r.name == "wirehawk.access"]
    assert [line.split()[0] for line in lines] == ["203.0.113.7", "127.0.0.1"]


async def test_async_servers() -> None:
    import asyncio

    app = Application()
    add(app, "/", lambda request, body: Response(text=str(request.client_ip)), True)
    first = AsyncServer(app, config(AUTO, trusted_proxies=["127.0.0.1"]))
    second = AsyncServer(app, config(AUTO))
    await first.start()
    await second.start()
    try:
        answers = [
            (await asyncio.to_thread(ask, server.addresses[0].port, "/", CLIENT))[2] for server in (first, second)
        ]
    finally:
        await second.stop()
        await first.stop()
    assert answers == ["203.0.113.7", "127.0.0.1"]
