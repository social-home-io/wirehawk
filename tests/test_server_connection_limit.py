"""``ServerLimits.max_connections`` is one limit for TCP and QUIC, including handshakes in progress."""

from __future__ import annotations

import socket
import time
from collections.abc import Callable

import pytest
from aioquic.buffer import Buffer
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import ConnectionTerminated
from aioquic.quic.packet import QuicPacketType, pull_quic_header
from wirehawk import TransportError
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient, SyncWebSocket
from wirehawk.web import (
    Application,
    AsyncRequest,
    ExecutionMode,
    HTTP2Config,
    Response,
    ServerLimits,
    ServerTimeouts,
    SyncRequest,
)

CONNECTION_REFUSED = 0x02  # RFC 9000 20.1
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


def dial(srv) -> socket.socket:
    return socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5)


def refused(srv) -> bool:
    """Whether the server closes a new TCP connection that sends nothing."""
    with dial(srv) as s:
        s.settimeout(0.5)
        try:
            return s.recv(1) == b""
        except TimeoutError:
            return False
        except ConnectionError:
            return True


def wait_until(check: Callable[[], bool], explain: Callable[[], str] | None = None) -> None:
    end = time.monotonic() + 8
    while not check():
        assert time.monotonic() < end, "timed out" + (f": {explain()}" if explain else "")
        time.sleep(0.02)


def config(pki, version: HTTPVersion) -> ClientConfig:
    return ClientConfig(
        trust_env=False, tls=pki.client_tls(), http_version=version, http3=version is HTTPVersion.HTTP_3
    )


def served(srv, cfg: ClientConfig, failures: list[str] | None = None) -> bool:
    """Whether a new client gets its request through. ``failures`` takes why not, and after how long."""
    start = time.monotonic()
    try:
        with SyncClient(config=cfg) as c:
            return c.get(srv.url(host="localhost") + "/").status_code == 200
    except TransportError as exc:
        if failures is not None:
            failures.append(f"{type(exc).__name__}: {exc} (after {time.monotonic() - start:.3f} s)")
        return False


def told(srv, failures: list[str]) -> str:
    """What a wait for ``served()`` that timed out has to say: who had the slot, and how each attempt ended.

    ``connection_count`` 1: a connection that is registered has it (a QUIC connection, also in its
    handshake); 0: a TLS handshake that is pending, or nobody.
    """
    shown = failures if len(failures) <= 8 else [*failures[:4], f"... {len(failures) - 8} more ...", *failures[-4:]]
    return f"connection_count={srv.server.connection_count}; {len(failures)} attempts failed: " + "; ".join(shown)


class QuicPeer:
    """A raw QUIC client that sends its first flight and then only looks at the answer."""

    def __init__(self, srv) -> None:
        self.address = ("127.0.0.1", srv.server.addresses[0].port)
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.settimeout(5)
        self.udp.connect(self.address)
        self.quic = QuicConnection(
            configuration=QuicConfiguration(is_client=True, alpn_protocols=["h3"], server_name="localhost")
        )

    def __enter__(self) -> QuicPeer:
        return self

    def __exit__(self, *exc: object) -> None:
        self.udp.close()

    def first_answer(self) -> bytes:
        self.quic.connect(self.address, now=time.time())
        self.udp.send(self.quic.datagrams_to_send(now=time.time())[0][0])
        return self.udp.recv(65536)

    def close_code(self) -> int | None:
        """The error code the server closes the connection with at once; ``None``: it goes on with the handshake."""
        self.quic.receive_datagram(self.first_answer(), self.address, now=time.time())
        self.quic.handle_timer(now=time.time() + 60)  # reports the close
        while (event := self.quic.next_event()) is not None:
            if isinstance(event, ConnectionTerminated) and event.error_code == CONNECTION_REFUSED:
                return event.error_code
        return None


@pytest.mark.parametrize("mode", ExecutionMode)
def test_pending_tls_handshake_counts_for_http3(serve, pki, mode):
    limits = ServerLimits(max_connections=1)
    # One I/O thread takes the TCP connections in the order they were opened.
    with serve(make_app(mode), mode=mode, tls=pki.server_tls(), http3=True, limits=limits, io_threads=1) as srv:
        with dial(srv):  # never sends a ClientHello
            assert refused(srv)  # so the first one has the slot by now
            assert srv.server.connection_count == 0  # open connections only
            with QuicPeer(srv) as peer:
                assert peer.close_code() == CONNECTION_REFUSED
            assert srv.server.connection_count == 0
        failures: list[str] = []
        wait_until(lambda: served(srv, config(pki, HTTPVersion.HTTP_3), failures), lambda: told(srv, failures))


def test_quic_handshake_counts_for_tcp(serve, pki):
    limits = ServerLimits(max_connections=2)
    with serve(make_app(), tls=pki.server_tls(), http3=True, limits=limits, io_threads=1) as srv:
        with QuicPeer(srv) as peer:
            peer.first_answer()  # the server waits for the rest of the handshake
            wait_until(lambda: srv.server.connection_count == 1)
            with dial(srv) as pending:  # one QUIC and one TLS handshake: full
                assert refused(srv)
                with QuicPeer(srv) as second:
                    assert second.close_code() == CONNECTION_REFUSED
                pending.close()
                wait_until(lambda: served(srv, config(pki, HTTPVersion.HTTP_2)))


def test_every_way_to_end_a_connection_gives_the_slot_back(serve, pki):
    """More rounds than slots, so a leaked slot shuts everybody out."""
    limits = ServerLimits(max_connections=2)
    timeouts = ServerTimeouts(tls_handshake=0.3, shutdown_grace=1)
    with serve(make_app(), tls=pki.server_tls(), http3=True, limits=limits, timeouts=timeouts) as srv:
        for _ in range(3):
            for version in (HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2, HTTPVersion.HTTP_3):
                wait_until(lambda v=version: served(srv, config(pki, v)))
            with dial(srv) as s:  # a failed TLS handshake
                s.sendall(b"no TLS\r\n\r\n")
                wait_until(lambda: srv.server.connection_count == 0)
            with dial(srv) as s:  # one that times out
                s.settimeout(5)
                assert s.recv(1) == b""
            with dial(srv):  # one that the client gives up
                pass
        # And none was given back twice. Open connections, which no handshake timeout ends.
        with SyncClient(config=config(pki, HTTPVersion.HTTP_1_1)) as c:
            held: list[SyncWebSocket] = []

            def hold() -> bool:
                try:
                    held.append(c.websocket(srv.url(host="localhost") + "/ws"))
                except TransportError:  # the last handshake may still have its slot
                    return False
                return True

            wait_until(hold)
            wait_until(hold)
            assert srv.server.connection_count == 2
            assert not served(srv, config(pki, HTTPVersion.HTTP_2))
            with QuicPeer(srv) as peer:
                assert peer.close_code() == CONNECTION_REFUSED
            assert srv.server.connection_count == 2
            held.pop().close()
            wait_until(lambda: served(srv, config(pki, HTTPVersion.HTTP_2)))
            assert not held[0].closed


@pytest.mark.parametrize("http2", [HTTP2Config(cleartext=False), HTTP2Config(enabled=False)])
def test_a_silent_plaintext_connection_counts_without_h2c(serve, http2):
    """Nothing to tell apart: it is an HTTP/1.1 connection from its accept on."""
    with serve(make_app(), http2=http2) as srv, dial(srv):
        wait_until(lambda: srv.server.connection_count == 1)


def test_a_silent_plaintext_connection_does_not_count_with_h2c(serve):
    with serve(make_app(), limits=ServerLimits(max_connections=1), io_threads=1) as srv, dial(srv) as silent:
        assert refused(srv)  # so the first one has the slot by now
        assert srv.server.connection_count == 0
        silent.sendall(b"PRI")  # still either version
        assert refused(srv)
        assert srv.server.connection_count == 0
        silent.sendall(b"X")
        wait_until(lambda: srv.server.connection_count == 1)


def test_plaintext_sniff_and_websocket_hold_one_slot(serve):
    with serve(make_app(), limits=ServerLimits(max_connections=2), io_threads=1) as srv:
        with dial(srv) as sniffed, SyncClient(config=ClientConfig(trust_env=False)) as c:
            with c.websocket(srv.url() + "/ws"):  # an upgraded connection keeps its slot, and only that one
                assert refused(srv)
                sniffed.sendall(GET)
                assert sniffed.recv(65536).startswith(b"HTTP/1.1 200")
                assert srv.server.connection_count == 2
                assert refused(srv)
            sniffed.close()
        wait_until(lambda: srv.server.connection_count == 0)
        with dial(srv) as first, dial(srv) as second:
            for s in (first, second):
                s.sendall(GET)
                assert s.recv(65536).startswith(b"HTTP/1.1 200")


def test_a_connection_refused_per_client_takes_no_slot(serve, pki):
    limits = ServerLimits(max_connections=2, max_connections_per_client=1)
    with serve(make_app(), tls=pki.server_tls(), http3=True, limits=limits, io_threads=1) as srv:
        with dial(srv):
            for _ in range(4):
                assert refused(srv)
                with QuicPeer(srv) as peer:  # half of 1 is none: a Retry first, and that takes no slot either
                    header = pull_quic_header(Buffer(data=peer.first_answer()), host_cid_length=8)
                    assert header.packet_type is QuicPacketType.RETRY
        wait_until(lambda: served(srv, config(pki, HTTPVersion.HTTP_3)))


async def test_no_limit(serve, pki):
    with serve(make_app(), tls=pki.server_tls(), http3=True, limits=ServerLimits(max_connections=0)) as srv:
        held = [dial(srv) for _ in range(5)]
        try:
            for version in (HTTPVersion.HTTP_2, HTTPVersion.HTTP_3):
                async with AsyncClient(config=config(pki, version)) as c:
                    assert (await c.get(srv.url(host="localhost") + "/")).status_code == 200
        finally:
            for s in held:
                s.close()
