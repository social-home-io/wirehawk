"""``ServerConfig.trusted_proxies``: ``request.client_ip`` and ``request.client_network`` from ``X-Forwarded-For``."""

from __future__ import annotations

import logging
import socket
import struct
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network

import pytest
from wirehawk.client import AsyncClient, ClientConfig, SyncClient
from wirehawk.testing import make_mocked_async_request, make_mocked_sync_request
from wirehawk.web import (
    AccessLogConfig,
    Application,
    AsyncRequest,
    ExecutionMode,
    Request,
    Response,
    ServerConfig,
    ServerLimits,
    SyncRequest,
    format_access_log,
)

PROXY = "10.0.0.1"
FORMS = pytest.mark.parametrize("make", [make_mocked_async_request, make_mocked_sync_request], ids=["async", "sync"])


def mocked(
    make, forwarded: list[str] | None = None, remote: str = PROXY, trusted=("10.0.0.0/8",), hops=None, **limits
) -> Request:
    app = Application(config=ServerConfig(trusted_proxies=trusted, proxy_hops=hops, limits=ServerLimits(**limits)))
    return make("GET", "/", [("X-Forwarded-For", v) for v in forwarded or []], app=app, remote=remote)


@FORMS
def test_no_header_is_believed_by_default(make) -> None:
    request = make("GET", "/", {"X-Forwarded-For": "203.0.113.7"}, remote="127.0.0.1")
    assert request.client_ip == ip_address("127.0.0.1")
    assert request.client_network == IPv4Network("127.0.0.1/32")


@FORMS
@pytest.mark.parametrize(
    ("forwarded", "client"),
    [
        ([], PROXY),
        (["203.0.113.7"], "203.0.113.7"),
        (["1.1.1.1, 203.0.113.7"], "203.0.113.7"),  # the left part is what the client claimed
        (["1.1.1.1", "203.0.113.7"], "203.0.113.7"),  # several header lines are one list
        (["203.0.113.7", "10.0.0.2"], "203.0.113.7"),
        (["1.1.1.1, 203.0.113.7,10.0.0.3 ,\t10.0.0.2"], "203.0.113.7"),  # through three proxies
        (["10.0.0.9, 10.0.0.2"], "10.0.0.9"),  # an internal client: the leftmost
        (["2001:db8::1"], "2001:db8::1"),
        (["::ffff:203.0.113.7"], "203.0.113.7"),
        (["203.0.113.7, ::ffff:10.0.0.2"], "203.0.113.7"),
        (["fe80::1%eth0"], "fe80::1"),
        (["203.0.113.7:4711"], "203.0.113.7"),  # some proxies add the port
        (["[2001:db8::1]:4711"], "2001:db8::1"),
        (["[2001:db8::1]"], "2001:db8::1"),
    ],
)
def test_client_behind_a_trusted_proxy(make, forwarded: list[str], client: str) -> None:
    request = mocked(make, forwarded)
    assert request.client_ip == ip_address(client)
    assert request.remote_address.host == PROXY  # still the peer


@FORMS
@pytest.mark.parametrize(
    "junk",
    [
        "",
        " ",
        "unknown",
        "_hidden",
        "203.0.113.7.",
        "203.0.113.7%eth0",  # only IPv6 has zones
        "[203.0.113.7%a:b]:1",
        "203.0.113.7:123456",
        "203.0.113.07",
        "0x7f.1",
        "3405803783",
        "203.0.113.0/24",
        "203.0.113.7:",
        "203.0.113.7:x",
        "203.0.113.7:٣",
        "[2001:db8::1",
        "[2001:db8::1]x",
        "[203.0.113.7]",
        "[]",
        '"203.0.113.7"',
        "2001:db8::1]",
        "203.0.113.7 1.1.1.1",
    ],
)
def test_an_entry_that_is_no_address_never_becomes_the_client(make, junk: str) -> None:
    if not junk.isascii():
        junk = junk.encode().decode("latin-1")  # as the engine passes the bytes on
    assert mocked(make, [f"1.1.1.1, {junk}"]).client_ip == ip_address(PROXY)
    # The last hop that can be named; nothing left of the junk counts.
    assert mocked(make, [f"1.1.1.1, {junk}, 10.0.0.2"]).client_ip == ip_address("10.0.0.2")


@FORMS
def test_the_header_of_anyone_else_is_ignored(make) -> None:
    assert mocked(make, ["203.0.113.7"], remote="192.0.2.1").client_ip == ip_address("192.0.2.1")
    assert mocked(make, ["203.0.113.7"], remote="2001:db8::9").client_ip == ip_address("2001:db8::9")


@FORMS
@pytest.mark.parametrize(
    ("remote", "trusted"),
    [
        ("::ffff:10.0.0.1", ["10.0.0.0/8"]),  # an IPv4 proxy on a "::" listener
        ("10.0.0.1", ["::ffff:10.0.0.0/104"]),
        ("::1", ["127.0.0.0/8", "::1"]),
        ("fe80::1%2", ["fe80::/10"]),
        ("10.0.0.1", [IPv4Network("10.0.0.1/32")]),
    ],
)
def test_spellings_of_a_trusted_proxy(make, remote: str, trusted) -> None:
    assert mocked(make, ["203.0.113.7"], remote, trusted).client_ip == ip_address("203.0.113.7")


@FORMS
def test_client_network(make) -> None:
    assert mocked(make, ["203.0.113.7"]).client_network == IPv4Network("203.0.113.7/32")
    assert mocked(make, ["2001:db8:1:2:3::4"]).client_network == IPv6Network("2001:db8:1:2::/64")
    assert mocked(make, ["2001:db8:1:2:3::4"], client_ipv6_prefix=48).client_network == IPv6Network("2001:db8:1::/48")
    assert mocked(make, ["2001:db8::4"], client_ipv6_prefix=128).client_network == IPv6Network("2001:db8::4/128")


def test_config() -> None:
    config = ServerConfig(trusted_proxies=["10.0.0.0/8", "::1", "::ffff:192.0.2.0/120"])
    assert config.trusted_proxies == tuple(map(ip_network, ("10.0.0.0/8", "::1/128", "192.0.2.0/24")))
    assert ServerConfig().trusted_proxies == ()
    for bad in ("proxy.example", "10.0.0.1/8", "fe80::1%eth0"):
        with pytest.raises(ValueError, match="trusted_proxies: "):
            ServerConfig(trusted_proxies=[bad])
    with pytest.raises(TypeError, match="trusted_proxies must be a sequence"):
        ServerConfig(trusted_proxies="10.0.0.0/8")
    with pytest.raises(TypeError, match="trusted_proxies: "):
        ServerConfig(trusted_proxies=[10])  # type: ignore[list-item]


def test_trusted_proxies_have_no_connection_limit() -> None:
    config = ServerConfig(trusted_proxies=["10.0.0.0/8"], limits=ServerLimits(exempt_clients=["192.0.2.1"]))
    assert config.to_native().limits.exempt_clients == ["192.0.2.1/32", "10.0.0.0/8"]
    assert config.limits.exempt_clients == (ip_network("192.0.2.1"),)


def test_access_log_names_the_client() -> None:
    def line(config: ServerConfig) -> str:
        request = make_mocked_sync_request(
            "GET", "/x", {"X-Forwarded-For": "203.0.113.7"}, app=Application(config=config), remote="::ffff:10.0.0.1"
        )
        return format_access_log(request, Response(), 0.001).split()[0]

    assert line(ServerConfig(trusted_proxies=["10.0.0.0/8"])) == "203.0.113.7"
    assert line(ServerConfig()) == "::ffff:10.0.0.1"  # as before: the peer, as the socket names it


def make_app(mode: ExecutionMode) -> Application:
    app = Application()
    if mode is ExecutionMode.AUTO:

        @app.get("/")
        async def index(request: AsyncRequest) -> Response:
            return Response(text=f"{request.client_ip} {request.client_network} {request.remote_address.host}")
    else:

        @app.get("/")
        def sync_index(request: SyncRequest) -> Response:
            return Response(text=f"{request.client_ip} {request.client_network} {request.remote_address.host}")

    return app


@FORMS
@pytest.mark.parametrize(
    ("hops", "forwarded", "client"),
    [
        (None, ["1.2.3.4, 10.0.0.9"], "1.2.3.4"),  # the client at 10.0.0.9 wrote 1.2.3.4
        (1, ["1.2.3.4, 10.0.0.9"], "10.0.0.9"),
        (1, ["1.2.3.4", "10.0.0.9"], "10.0.0.9"),
        (1, ["203.0.113.7"], "203.0.113.7"),
        (1, [], PROXY),
        (1, ["1.2.3.4, unknown"], PROXY),
        (1, ["1.2.3.4,"], PROXY),
        (2, ["1.2.3.4, 10.0.0.9, 10.0.0.2"], "10.0.0.9"),
        (2, ["1.2.3.4, 203.0.113.7"], "203.0.113.7"),  # fewer proxies than that: still no further
        (2, ["1.2.3.4, unknown, 10.0.0.2"], "10.0.0.2"),
        (3, ["10.0.0.9, 10.0.0.2"], "10.0.0.9"),
    ],
)
def test_proxy_hops(make, hops: int | None, forwarded: list[str], client: str) -> None:
    assert mocked(make, forwarded, hops=hops).client_ip == ip_address(client)


@FORMS
def test_proxy_hops_need_a_trusted_peer(make) -> None:
    assert mocked(make, ["1.2.3.4"], remote="203.0.113.7", hops=1).client_ip == ip_address("203.0.113.7")
    assert mocked(make, ["1.2.3.4"], trusted=(), hops=1).client_ip == ip_address(PROXY)


def test_proxy_hops_config() -> None:
    assert ServerConfig().proxy_hops is None
    for bad in (0, -1):
        with pytest.raises(ValueError, match="proxy_hops must be > 0"):
            ServerConfig(proxy_hops=bad)
    for wrong in (True, 1.0, "1"):
        with pytest.raises(TypeError, match="proxy_hops must be an int or None"):
            ServerConfig(proxy_hops=wrong)  # type: ignore[arg-type]


@pytest.mark.parametrize("mode", ExecutionMode)
async def test_served_in_every_mode(serve, caplog: pytest.LogCaptureFixture, mode: ExecutionMode) -> None:
    headers = {"X-Forwarded-For": "1.1.1.1, 2001:db8::7"}
    want = "2001:db8::7 2001:db8::/64 127.0.0.1"
    options = {"trusted_proxies": ["127.0.0.0/8"], "access_log": AccessLogConfig(enabled=True)}
    with caplog.at_level(logging.INFO, "wirehawk.access"), serve(make_app(mode), mode=mode, **options) as srv:
        with SyncClient(config=ClientConfig(trust_env=False)) as client:
            assert client.get(srv.url(), headers=headers).text == want
        async with AsyncClient(config=ClientConfig(trust_env=False)) as aclient:
            assert (await aclient.get(srv.url(), headers=headers)).text == want
    lines = [r.getMessage() for r in caplog.records if r.name == "wirehawk.access"]
    assert len(lines) == 2 and all(line.startswith('2001:db8::7 "GET / ') for line in lines)


def test_connections_of_a_trusted_proxy_are_not_limited(serve) -> None:
    def accepted(srv, count: int = 3) -> int:
        """How many of ``count`` connections open at the same time get an answer."""
        host, port = "127.0.0.1", srv.server.addresses[0].port
        answered = 0
        conns = [socket.create_connection((host, port), timeout=5) for _ in range(count)]
        try:
            for conn in conns:
                try:
                    conn.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
                    answered += conn.recv(12) == b"HTTP/1.1 200"
                except OSError:
                    pass
        finally:
            for conn in conns:
                conn.close()
        return answered

    limits = ServerLimits(max_connections_per_client=1)
    with serve(make_app(ExecutionMode.AUTO), limits=limits, trusted_proxies=["127.0.0.1"]) as srv:
        assert accepted(srv) == 3
    with serve(make_app(ExecutionMode.AUTO), limits=limits) as srv:
        assert accepted(srv) == 1


def test_two_header_lines_on_the_wire(serve) -> None:
    with (
        serve(make_app(ExecutionMode.AUTO), trusted_proxies=["127.0.0.1"]) as srv,
        socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5) as conn,
    ):
        conn.sendall(
            b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n"
            b"X-Forwarded-For: 1.1.1.1\r\nX-Forwarded-For: 203.0.113.7\r\n\r\n"
        )
        with conn.makefile("rb") as response:
            assert response.read().endswith(b"203.0.113.7 203.0.113.7/32 127.0.0.1")


@pytest.mark.parametrize("proxied", [True, False])
@pytest.mark.parametrize("mode", ExecutionMode)
def test_a_client_that_resets_the_connection_keeps_its_address(
    serve, caplog: pytest.LogCaptureFixture, mode: ExecutionMode, proxied: bool
) -> None:
    """The socket has no peer address after an RST: requests sent before it ran without an access log line."""
    app = Application()
    seen: list[tuple[str, str]] = []
    begun: list[int] = []  # client_ip may raise
    if mode is ExecutionMode.AUTO:

        @app.get("/")
        async def index(request: AsyncRequest) -> Response:
            begun.append(1)
            seen.append((request.remote_address.host, str(request.client_ip)))
            return Response()
    else:

        @app.get("/")
        def sync_index(request: SyncRequest) -> Response:
            begun.append(1)
            seen.append((request.remote_address.host, str(request.client_ip)))
            return Response()

    options = {
        "trusted_proxies": ["127.0.0.1"] if proxied else (),
        "access_log": AccessLogConfig(enabled=True),
        "limits": ServerLimits(max_connections_per_client=1000),
    }
    with caplog.at_level(logging.INFO, "wirehawk.access"), serve(app, mode=mode, **options) as srv:
        for _ in range(100):
            with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5) as conn:
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))  # close() sends an RST
                conn.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 203.0.113.7\r\n\r\n")
        with SyncClient(config=ClientConfig(trust_env=False)) as client:  # at least one that surely arrives
            client.get(srv.url(), headers={"X-Forwarded-For": "203.0.113.7"})
    client_ip = "203.0.113.7" if proxied else "127.0.0.1"
    assert set(seen) == {("127.0.0.1", client_ip)}
    lines = [r.getMessage() for r in caplog.records if r.name == "wirehawk.access"]
    assert [line.split()[0] for line in lines] == [client_ip] * len(begun)
