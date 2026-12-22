"""ServerLimits.max_connections_per_client, and the port that Alt-Svc advertises."""

from __future__ import annotations

import socket
import sys
import time
from collections.abc import Callable
from dataclasses import replace
from ipaddress import IPv4Network, IPv6Network, ip_network

import pytest
from aioquic.buffer import Buffer
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.packet import QuicPacketType, pull_quic_header
from wirehawk import TransportError
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import (
    Application,
    AsyncRequest,
    ExecutionConfig,
    ExecutionMode,
    HTTP3Config,
    ListenConfig,
    Response,
    ServerConfig,
    ServerLimits,
    SyncRequest,
    SyncServer,
)

GET = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"


def make_app(mode: ExecutionMode = ExecutionMode.AUTO) -> Application:
    app = Application()
    if mode is ExecutionMode.THREADED:

        @app.get("/")
        def index(request: SyncRequest) -> Response:
            return Response(text="ok")

    else:

        @app.get("/")
        async def index_async(request: AsyncRequest) -> Response:
            return Response(text="ok")

        @app.websocket("/ws")
        async def ws(request: AsyncRequest) -> None:
            async for _ in await request.websocket():
                pass

    return app


def dial(srv, source: str = "127.0.0.1") -> socket.socket:
    a = srv.server.addresses[0]
    return socket.create_connection(("127.0.0.1", a.port), timeout=5, source_address=(source, 0))


def answers(s: socket.socket, data: bytes = GET) -> bool:
    """Whether the server serves the connection (it closes one it refuses)."""
    try:
        s.sendall(data)
        return s.recv(65536) != b""
    except ConnectionError:
        return False


def wait_until(check: Callable[[], bool]) -> None:
    end = time.monotonic() + 8
    while not check():
        assert time.monotonic() < end, "timed out"
        time.sleep(0.02)


def try_once(srv) -> bool:
    with dial(srv) as s:
        return answers(s)


@pytest.mark.parametrize("mode", ExecutionMode)
def test_limit_per_address(serve, mode):
    limits = ServerLimits(max_connections_per_client=3)
    # One I/O thread takes the connections in the order they were opened.
    with serve(make_app(mode), mode=mode, limits=limits, io_threads=1) as srv:
        # One has made a request, the others are idle and have not sent anything.
        held = [dial(srv) for _ in range(3)]
        try:
            assert answers(held[0])
            for _ in range(3):
                assert not try_once(srv)
            assert answers(held[1]) and answers(held[2])  # those it has are not affected
            if sys.platform == "linux":  # all of 127.0.0.0/8 is local there
                with dial(srv, "127.0.0.2") as other:
                    assert answers(other)
            held.pop().close()
            wait_until(lambda: try_once(srv))
        finally:
            for s in held:
                s.close()


def test_every_way_to_end_a_connection_gives_the_slot_back(serve, pki):
    limits = ServerLimits(max_connections_per_client=2)
    tls = pki.client_tls()
    with serve(make_app(), tls=pki.server_tls(), http3=True, limits=limits) as srv:
        url = srv.url(host="localhost") + "/"
        for _ in range(4):
            for version in (HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2, HTTPVersion.HTTP_3):
                cfg = ClientConfig(trust_env=False, tls=tls, http_version=version, http3=version is HTTPVersion.HTTP_3)

                def get(cfg: ClientConfig = cfg) -> bool:
                    try:
                        with SyncClient(config=cfg) as c:
                            return c.get(url).status_code == 200
                    except TransportError:
                        return False

                wait_until(get)
            with dial(srv) as s:  # fails its TLS handshake
                answers(s, b"no TLS\r\n\r\n")
        wait_until(lambda: srv.server.connection_count == 0)


def test_websocket_keeps_its_slot(serve):
    limits = ServerLimits(max_connections_per_client=1)
    cfg = ClientConfig(trust_env=False)
    with serve(make_app(), limits=limits) as srv, SyncClient(config=cfg) as c:
        with c.websocket(srv.url() + "/ws"):
            assert not try_once(srv)
        wait_until(lambda: try_once(srv))


def test_refused_before_the_tls_handshake(serve, pki):
    limits = ServerLimits(max_connections_per_client=1)
    with serve(make_app(), tls=pki.server_tls(), limits=limits, io_threads=1) as srv, dial(srv) as held:
        # The first is still in its handshake, and counts.
        with dial(srv) as s:
            assert not answers(s, b"\x16\x03\x01")  # closed, not waiting for the rest of a ClientHello
        held.close()
        cfg = ClientConfig(trust_env=False, tls=pki.client_tls())

        def get() -> bool:
            try:
                with SyncClient(config=cfg) as c:
                    return c.get(srv.url(host="localhost") + "/").status_code == 200
            except TransportError:
                return False

        wait_until(get)


@pytest.mark.parametrize("network", ["127.0.0.1", "127.0.0.0/8", IPv4Network("127.0.0.0/8"), "::ffff:127.0.0.0/104"])
@pytest.mark.parametrize("host", ["127.0.0.1", "::"])
def test_exempt_clients(network, host):
    if host == "::" and not socket.has_ipv6:
        pytest.skip("needs IPv6")
    for exempt in ((), ("10.0.0.0/8", network)):
        limits = ServerLimits(max_connections_per_client=1, exempt_clients=exempt)
        server = SyncServer(make_app(), ServerConfig(listen=(ListenConfig(host=host, port=0),), limits=limits))
        try:
            server.start()
        except OSError:
            pytest.skip("needs IPv6")
        try:
            port = server.addresses[0].port
            with socket.create_connection(("127.0.0.1", port), timeout=5) as first:
                assert answers(first)
                with socket.create_connection(("127.0.0.1", port), timeout=5) as second:
                    assert answers(second) is bool(exempt)
        finally:
            server.stop()


def initial(server_port: int) -> bytes:
    """The first datagram of a new QUIC client."""
    quic = QuicConnection(
        configuration=QuicConfiguration(is_client=True, alpn_protocols=["h3"], server_name="localhost")
    )
    quic.connect(("127.0.0.1", server_port), now=time.time())
    return quic.datagrams_to_send(now=time.time())[0][0]


def test_forged_quic_addresses_take_at_most_half_of_the_slots(serve, pki):
    """An Initial may carry the address of somebody else: from half of the limit on, the server asks for proof."""
    limits = ServerLimits(max_connections_per_client=4)
    with (
        serve(make_app(), tls=pki.server_tls(), http3=True, limits=limits) as srv,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp,
    ):
        port = srv.server.addresses[0].port
        udp.settimeout(5)
        udp.connect(("127.0.0.1", port))
        kinds = []
        for _ in range(6):
            udp.send(initial(port))
            kinds.append(pull_quic_header(Buffer(data=udp.recv(65536)), host_cid_length=8).packet_type)
        wait_until(lambda: srv.server.connection_count == 2)
        assert kinds.count(QuicPacketType.RETRY) >= 1 and set(kinds) <= {QuicPacketType.INITIAL, QuicPacketType.RETRY}
        # The client itself still gets in, over HTTP/3 (after a Retry) and TCP.
        for version in (HTTPVersion.HTTP_3, HTTPVersion.HTTP_2):
            cfg = ClientConfig(
                trust_env=False, tls=pki.client_tls(), http_version=version, http3=version is HTTPVersion.HTTP_3
            )
            with SyncClient(config=cfg) as c:
                assert c.get(srv.url(host="localhost") + "/").status_code == 200


def test_forged_quic_addresses_on_two_listeners(pki):
    """Each listener has its own I/O thread: together they still accept only half of the slots."""
    listener = ListenConfig(port=0, tls=pki.server_tls(), http3=True)
    config = ServerConfig(
        listen=(listener, listener),
        limits=ServerLimits(max_connections_per_client=2),
        execution=ExecutionConfig(io_threads=2),
    )
    for _ in range(10):
        server = SyncServer(make_app(), config)
        server.start()
        try:
            ports = [a.port for a in server.addresses]
            packets = [(initial(port), port) for port in ports]
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.settimeout(5)
                for data, port in packets:
                    udp.sendto(data, ("127.0.0.1", port))
                answered = set()
                while len(answered) < 2:
                    answered.add(udp.recvfrom(65536)[1][1])
            assert server.connection_count == 1
        finally:
            server.stop()


def test_http3_is_refused_at_the_limit(serve, pki):
    limits = ServerLimits(max_connections_per_client=1)
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=True, http_version=HTTPVersion.HTTP_3)
    with serve(make_app(), tls=pki.server_tls(), http3=True, limits=limits) as srv:
        url = srv.url(host="localhost") + "/"
        with SyncClient(config=cfg) as first, SyncClient(config=cfg) as second:
            assert first.get(url).status_code == 200
            with pytest.raises(TransportError):
                second.get(url)
            assert first.get(url).status_code == 200


def test_config():
    limits = ServerLimits(exempt_clients=["10.0.0.0/8", "::1", IPv6Network("2001:db8::/32"), "::ffff:192.0.2.0/120"])
    assert limits.exempt_clients == tuple(map(ip_network, ("10.0.0.0/8", "::1/128", "2001:db8::/32", "192.0.2.0/24")))
    assert replace(limits, max_connections=5).exempt_clients == limits.exempt_clients
    assert limits.to_native().exempt_clients == ["10.0.0.0/8", "::1/128", "2001:db8::/32", "192.0.2.0/24"]
    for bad in ("10.0.0.1/8", "proxy.example", "fe80::%eth0/64"):
        with pytest.raises(ValueError, match="exempt_clients: "):
            ServerLimits(exempt_clients=[bad])
    with pytest.raises(TypeError, match="not a string"):
        ServerLimits(exempt_clients="10.0.0.0/8")
    for wrong in (5, b"\x0a\x00\x00\x00", ("10.0.0.0", 8)):
        with pytest.raises(TypeError, match="expected a network"):
            ServerLimits(exempt_clients=[wrong])


# ---------------------------------------------------------------- Alt-Svc
@pytest.mark.parametrize("public", [None, 443])
def test_alt_svc_port(pki, public):
    config = ServerConfig(
        listen=(ListenConfig(port=0, tls=pki.server_tls(), http3=True),),
        http3=HTTP3Config(alt_svc_port=public, alt_svc_max_age=60),
    )
    server = SyncServer(make_app(), config)
    server.start()
    try:
        port = server.addresses[0].port
        with SyncClient(config=ClientConfig(trust_env=False, tls=pki.client_tls())) as c:
            r = c.get(f"https://localhost:{port}/")
        assert r.headers["alt-svc"] == f'h3=":{public or port}"; ma=60'
    finally:
        server.stop()
