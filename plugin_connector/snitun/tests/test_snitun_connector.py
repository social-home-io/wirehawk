"""The SniTun connector against the reference SniTun server, in both forms and both execution modes.

A caller's TLS connection enters the reference server's SNI port, travels
through the tunnel to the connector, and is served by a wirehawk server: the
server ends the TLS and answers the HTTP request or the WebSocket. Every byte of
it crosses the tunnel, on protocol versions 0, 1 and 2.

``test_snitun_api.py`` has what needs no SniTun server.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import socket
import ssl
import struct
import threading
from collections.abc import Callable
from ipaddress import ip_network
from typing import Any

import pytest
from snitun_testing import BIG, CALLER_V4, CALLER_V6, DEADLINE, Reference, Rig, caller, wait_until
from wirehawk.plugins.snitun import (
    AccessList,
    AccessListAction,
    SniTunConnectError,
    SniTunConnectFailure,
    SniTunConnector,
    SniTunDisconnectReason,
)
from wirehawk.web import ServerLimits

VERSIONS = [0, 1, 2]
MIB = 1024 * 1024


class Caller(http.client.HTTPConnection):
    """HTTP/1.1 on a connection that is there already."""

    def __init__(self, sock: socket.socket) -> None:
        super().__init__("tunnel.test")
        self.sock = sock

    def connect(self) -> None:
        raise AssertionError("the connection is gone, and this one cannot be made again")


def get(conn: http.client.HTTPConnection, target: str = "/who") -> Any:
    conn.request("GET", target)
    response = conn.getresponse()
    body = response.read()
    assert response.status == 200, (response.status, body[:200])
    return json.loads(body) if target == "/who" else body


def tunnel(rig: Rig, reference: Reference, version: int, **config: Any) -> tuple[SniTunConnector, str]:
    """A connector of ``rig`` with its tunnel up; the tunnel's name."""
    hostname = reference.hostname()
    connector = rig.connector(reference, **config)
    rig.call(connector, "connect", reference.credentials(hostname, version))
    assert connector.connected
    return connector, hostname


def test_a_tunnel_that_is_up(rig: Callable[..., Rig], shared_reference: Reference) -> None:
    server = rig()
    connector, hostname = tunnel(server, shared_reference, 1)
    with pytest.raises(RuntimeError, match="connected already: disconnect"):
        server.call(connector, "connect", shared_reference.credentials(hostname, 1))
    for timeout in (0, 0.05):
        with pytest.raises(TimeoutError):
            server.call(connector, "wait_disconnected", timeout)
    assert connector.connected
    get(Caller(caller(server.pki, shared_reference, hostname)))  # and it still carries callers
    server.call(connector, "disconnect")
    assert server.call(connector, "wait_disconnected", 0) is SniTunDisconnectReason.STOPPED


def refused(pki: Any, reference: Reference, hostname: str, **kwargs: Any) -> bool:
    """The tunnel does not take this caller: the connection ends before TLS is through."""
    try:
        caller(pki, reference, hostname, **kwargs).close()
    except (ssl.SSLError, OSError):
        return True
    return False


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost"])
@pytest.mark.parametrize("version", VERSIONS)
def test_requests_through_the_tunnel(
    rig: Callable[..., Rig], shared_reference: Reference, version: int, host: str
) -> None:
    """The handshake of every version, to an IPv4 address and to a name that has to be resolved."""
    server = rig()
    connector, hostname = tunnel(server, shared_reference, version, host=host)
    conn = Caller(caller(server.pki, shared_reference, hostname))
    seen = get(conn)
    # The server ends TLS itself and sees the address the tunnel declares. The tunnel tells no port.
    assert (seen["listener"], seen["secure"], seen["sni"], seen["alpn"]) == (
        "adopted:tunnel",
        True,
        hostname,
        "http/1.1",
    )
    assert (seen["remote"], seen["client_ip"]) == ([CALLER_V4, 0], CALLER_V4)
    # The connection stays open for the next request, and large bodies cross whole in both directions.
    assert get(conn, "/big") == BIG
    conn.request("POST", "/echo", body=BIG[:MIB])
    response = conn.getresponse()
    assert (response.status, response.read()) == (200, BIG[:MIB])
    conn.close()
    stats = connector.stats
    assert (stats.channels_opened, stats.refused_access, stats.refused_limit, stats.refused_address) == (1, 0, 0, 0)
    assert stats.bytes_sent > len(BIG) + MIB and stats.bytes_received > MIB
    assert wait_until(lambda: connector.stats.channels_open == 0)

    server.call(connector, "disconnect")
    assert not connector.connected and not connector.closed
    assert server.call(connector, "wait_disconnected") is SniTunDisconnectReason.STOPPED


def test_ipv6_callers(rig: Callable[..., Rig], shared_reference: Reference) -> None:
    """Version 2 carries an IPv6 address; before it the tunnel has none to declare, and the caller is refused."""
    if shared_reference.sni_port_v6 is None:
        pytest.skip("this machine has no IPv6 address besides loopback")
    server = rig()
    connector, hostname = tunnel(server, shared_reference, 2)
    conn = Caller(caller(server.pki, shared_reference, hostname, v6=True))
    seen = get(conn)
    assert (seen["remote"], seen["client_ip"]) == ([CALLER_V6, 0], CALLER_V6)
    conn.close()
    server.call(connector, "disconnect")

    older, hostname = tunnel(server, shared_reference, 1)
    assert refused(server.pki, shared_reference, hostname, v6=True)
    assert wait_until(lambda: older.stats.refused_access == 1)
    # The tunnel is not harmed: the next caller, with an address, is served.
    assert get(Caller(caller(server.pki, shared_reference, hostname)))["client_ip"] == CALLER_V4
    assert older.stats.channels_opened == 1


# ---- WebSocket


def ws_frame(opcode: int, payload: bytes) -> bytes:
    mask = os.urandom(4)
    size = len(payload)
    head = bytes([0x80 | opcode])
    if size < 126:
        head += bytes([0x80 | size])
    elif size < 65536:
        head += bytes([0x80 | 126]) + struct.pack("!H", size)
    else:
        head += bytes([0x80 | 127]) + struct.pack("!Q", size)
    return head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))


def read_exactly(sock: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        assert chunk, f"the connection ended after {len(data)} of {size} bytes"
        data += chunk
    return bytes(data)


def ws_read(sock: socket.socket) -> tuple[int, bytes]:
    first, second = read_exactly(sock, 2)
    size = second & 0x7F
    if size == 126:
        (size,) = struct.unpack("!H", read_exactly(sock, 2))
    elif size == 127:
        (size,) = struct.unpack("!Q", read_exactly(sock, 8))
    return first & 0x0F, read_exactly(sock, size)


@pytest.mark.parametrize("version", VERSIONS)
def test_websocket(rig: Callable[..., Rig], shared_reference: Reference, version: int) -> None:
    server = rig()
    _connector, hostname = tunnel(server, shared_reference, version)
    sock = caller(server.pki, shared_reference, hostname)
    key = base64.b64encode(os.urandom(16)).decode()
    sock.sendall(
        f"GET /ws HTTP/1.1\r\nHost: {hostname}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
    )
    head = b""
    while not head.endswith(b"\r\n\r\n"):
        head += read_exactly(sock, 1)
    accept = base64.b64encode(hashlib.sha1(key.encode() + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
    assert head.startswith(b"HTTP/1.1 101") and accept in head
    for n in range(20):
        sock.sendall(ws_frame(1, f"message {n}".encode()))
        assert ws_read(sock) == (1, f"message {n}".encode())
    blob = BIG[: 300 * 1024]
    sock.sendall(ws_frame(2, blob))
    assert ws_read(sock) == (2, blob)
    sock.sendall(ws_frame(8, struct.pack("!H", 1000)))
    assert ws_read(sock)[0] == 8
    sock.close()


# ---- load


@pytest.mark.timeout(90)
@pytest.mark.parametrize("version", VERSIONS)
def test_large_bodies_both_ways(rig: Callable[..., Rig], shared_reference: Reference, version: int) -> None:
    """24 MiB up and back in one request: several times what the tunnel and the server buffer."""
    server = rig(limits=ServerLimits(max_body_size=64 * MIB))
    connector, hostname = tunnel(server, shared_reference, version)
    body = BIG * 6
    conn = Caller(caller(server.pki, shared_reference, hostname, timeout=60))
    conn.request("POST", "/echo", body=body)
    response = conn.getresponse()
    received = response.read()
    assert response.status == 200 and len(received) == len(body)
    assert hashlib.sha256(received).digest() == hashlib.sha256(body).digest()
    conn.close()
    stats = connector.stats
    assert stats.bytes_received > len(body) and stats.bytes_sent > len(body)
    assert connector.connected


@pytest.mark.timeout(60)
@pytest.mark.parametrize("version", VERSIONS)
def test_100_callers_at_once(rig: Callable[..., Rig], shared_reference: Reference, version: int) -> None:
    server = rig()
    connector, hostname = tunnel(server, shared_reference, version)
    count = 100
    results: list[Any] = [None] * count
    ready = threading.Barrier(count)

    def run(n: int) -> None:
        try:
            conn = Caller(caller(server.pki, shared_reference, hostname, timeout=30))
            ready.wait(30)  # every connection is open before the first request goes out
            body = os.urandom(2000 + 500 * n)
            for _ in range(3):
                conn.request("POST", "/echo", body=body)
                response = conn.getresponse()
                assert (response.status, response.read()) == (200, body)
            results[n] = get(conn)["client_ip"]
            conn.close()
        except BaseException as exc:
            results[n] = exc

    threads = [threading.Thread(target=run, args=(n,)) for n in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(45)
    assert results == [CALLER_V4] * count
    assert connector.stats.channels_opened == count
    assert wait_until(lambda: connector.stats.channels_open == 0)
    assert connector.connected


@pytest.mark.timeout(60)
@pytest.mark.parametrize("version", VERSIONS)
def test_slow_callers_do_not_hold_the_others(
    rig: Callable[..., Rig], shared_reference: Reference, version: int
) -> None:
    """Callers that ask for 4 MiB each and read nothing: the tunnel goes on, and they get every byte later."""
    server = rig()
    connector, hostname = tunnel(server, shared_reference, version)
    slow = [caller(server.pki, shared_reference, hostname, timeout=30) for _ in range(6)]
    for sock in slow:
        sock.sendall(f"GET /big HTTP/1.1\r\nHost: {hostname}\r\n\r\n".encode() * 2)
    # While none of them reads, another caller is served at once, many times.
    quick = Caller(caller(server.pki, shared_reference, hostname))
    for _ in range(50):
        assert get(quick)["client_ip"] == CALLER_V4
    assert connector.stats.channels_open == 7
    for sock in slow:
        conn = Caller(sock)
        for _ in range(2):
            response = http.client.HTTPResponse(sock, method="GET")
            response.begin()
            assert (response.status, response.read()) == (200, BIG)
        conn.close()
    assert get(quick, "/big") == BIG
    quick.close()
    assert connector.connected


@pytest.mark.parametrize("version", VERSIONS)
def test_slow_handlers_do_not_hold_the_others(
    rig: Callable[..., Rig], shared_reference: Reference, version: int
) -> None:
    server = rig()
    _connector, hostname = tunnel(server, shared_reference, version)
    waiting = [Caller(caller(server.pki, shared_reference, hostname)) for _ in range(4)]
    for conn in waiting:
        conn.request("GET", "/slow")
    assert server.entered.wait(DEADLINE)
    quick = Caller(caller(server.pki, shared_reference, hostname))
    for _ in range(20):
        assert get(quick)["client_ip"] == CALLER_V4
    server.release.set()
    for conn in waiting:
        response = conn.getresponse()
        assert (response.status, response.read()) == (200, b"done")
        conn.close()
    quick.close()


# ---- the end of a tunnel


def test_the_snitun_server_goes_away(rig: Callable[..., Rig], own_reference: Reference) -> None:
    server = rig()
    connector, hostname = tunnel(server, own_reference, 1)
    conn = Caller(caller(server.pki, own_reference, hostname))
    assert get(conn)["client_ip"] == CALLER_V4
    waiting = server.begin(connector, "wait_disconnected")
    own_reference.stop()
    # The connector reports it and does not reconnect: that is the application's decision.
    assert waiting() is SniTunDisconnectReason.CONNECTION_LOST
    assert not connector.connected and not connector.closed
    assert connector.stats.channels_open == 0
    # The same answer for whoever asks later, without waiting.
    assert server.call(connector, "wait_disconnected", 0) is SniTunDisconnectReason.CONNECTION_LOST
    with pytest.raises(SniTunConnectError) as failed:
        server.call(connector, "connect", own_reference.credentials(hostname, 1))
    assert failed.value.reason is SniTunConnectFailure.CONNECT
    assert isinstance(failed.value, ConnectionError) and str(own_reference.peer_port) in str(failed.value)
    # The listener is untouched, and a new tunnel serves it: here to another SniTun server.
    again = Reference()
    try:
        second, hostname = tunnel(server, again, 2)
        assert get(Caller(caller(server.pki, again, hostname)))["listener"] == "adopted:tunnel"
        assert (second.stats.channels_opened, connector.stats.channels_opened) == (1, 1)
    finally:
        again.stop()


@pytest.mark.parametrize("version", VERSIONS)
def test_disconnect_cuts_open_requests(rig: Callable[..., Rig], shared_reference: Reference, version: int) -> None:
    server = rig()
    connector, hostname = tunnel(server, shared_reference, version)
    conn = Caller(caller(server.pki, shared_reference, hostname))
    conn.request("GET", "/slow")
    assert server.entered.wait(DEADLINE)
    server.call(connector, "disconnect")
    with pytest.raises((http.client.HTTPException, OSError)):
        conn.getresponse().read()
    assert server.call(connector, "wait_disconnected") is SniTunDisconnectReason.STOPPED
    assert connector.stats.channels_open == 0
    server.call(connector, "disconnect")  # nothing to do
    # The same connector connects again, with new credentials for the same name.
    server.release.set()
    server.call(connector, "connect", shared_reference.credentials(hostname, version))
    assert get(Caller(caller(server.pki, shared_reference, hostname)))["client_ip"] == CALLER_V4
    assert connector.stats.channels_opened == 2


@pytest.mark.parametrize("version", VERSIONS)
def test_stopping_the_listener_lets_requests_finish(
    rig: Callable[..., Rig], shared_reference: Reference, version: int
) -> None:
    server = rig()
    connector, hostname = tunnel(server, shared_reference, version)
    idle = Caller(caller(server.pki, shared_reference, hostname))
    assert get(idle)["client_ip"] == CALLER_V4
    busy = Caller(caller(server.pki, shared_reference, hostname))
    busy.request("GET", "/slow")
    assert server.entered.wait(DEADLINE)

    stopped = threading.Event()
    stopper = threading.Thread(target=lambda: (server.stop_listener(grace=8.0), stopped.set()), daemon=True)
    stopper.start()
    # From the stop on the listener takes no caller, and the SniTun server is told so for each.
    assert wait_until(lambda: refused(server.pki, shared_reference, hostname) and connector.stats.refused_closing > 0)
    assert not stopped.is_set() and connector.connected
    server.release.set()
    response = busy.getresponse()
    assert (response.status, response.read()) == (200, b"done")
    stopper.join(DEADLINE)
    assert stopped.is_set()
    assert server.call(connector, "wait_disconnected") is SniTunDisconnectReason.LISTENER_CLOSED
    assert connector.closed and not connector.connected
    with pytest.raises(RuntimeError, match="is closed"):
        server.call(connector, "connect", shared_reference.credentials(hostname, version))
    # The other listeners of the server go on, and a new listener takes a new connector.
    listener = server.start_listener("second")
    second = server.connector(shared_reference, listener=listener)
    server.call(second, "connect", shared_reference.credentials(hostname, version))
    assert get(Caller(caller(server.pki, shared_reference, hostname)))["listener"] == "adopted:second"


def test_a_stop_without_grace_cuts(rig: Callable[..., Rig], shared_reference: Reference) -> None:
    server = rig()
    connector, hostname = tunnel(server, shared_reference, 1)
    conn = Caller(caller(server.pki, shared_reference, hostname))
    conn.request("GET", "/slow")
    assert server.entered.wait(DEADLINE)
    waiting = server.begin(connector, "wait_disconnected")
    server.stop_listener(grace=0.2)
    assert waiting() is SniTunDisconnectReason.LISTENER_CLOSED
    with pytest.raises((http.client.HTTPException, OSError)):
        conn.getresponse().read()
    assert connector.closed and connector.stats.channels_open == 0
    server.release.set()


@pytest.mark.parametrize("version", VERSIONS)
def test_stopping_the_server_ends_the_tunnel(
    rig: Callable[..., Rig], shared_reference: Reference, version: int
) -> None:
    server = rig()
    connector, hostname = tunnel(server, shared_reference, version)
    assert get(Caller(caller(server.pki, shared_reference, hostname)))["client_ip"] == CALLER_V4
    server.stop_server()
    assert server.call(connector, "wait_disconnected", 5) is SniTunDisconnectReason.LISTENER_CLOSED
    assert connector.closed
    # The SniTun server has lost the tunnel: nobody answers for its name.
    assert wait_until(lambda: refused(server.pki, shared_reference, hostname))


def test_a_second_client_replaces_the_tunnel(rig: Callable[..., Rig], shared_reference: Reference) -> None:
    """The SniTun server keeps one tunnel per name: the newer client gets it, the older one is dropped."""
    server = rig()
    first, hostname = tunnel(server, shared_reference, 1)
    waiting = server.begin(first, "wait_disconnected")
    second = server.connector(shared_reference, listener=server.start_listener("second"))
    server.call(second, "connect", shared_reference.credentials(hostname, 1))
    assert waiting() is SniTunDisconnectReason.CONNECTION_LOST
    assert second.connected and not first.connected
    assert wait_until(
        lambda: (
            not refused(server.pki, shared_reference, hostname)
            and get(Caller(caller(server.pki, shared_reference, hostname)))["listener"] == "adopted:second"
        )
    )


# ---- refused by the server


def lost_at_once(server: Rig, connector: SniTunConnector, credentials: Any) -> SniTunConnectFailure | None:
    """``connect()`` with credentials the server drops: how it showed."""
    try:
        server.call(connector, "connect", credentials)
    except SniTunConnectError as failed:
        return failed.reason
    assert server.call(connector, "wait_disconnected", 5) is SniTunDisconnectReason.CONNECTION_LOST
    return None


@pytest.mark.parametrize("version", VERSIONS)
def test_a_wrong_key_gets_no_tunnel(rig: Callable[..., Rig], shared_reference: Reference, version: int) -> None:
    server = rig()
    hostname = shared_reference.hostname()
    connector = server.connector(shared_reference)
    good = shared_reference.credentials(hostname, version)
    wrong = type(good)(token=good.token, aes_key=os.urandom(32), aes_iv=good.aes_iv, protocol_version=version)
    # The protocol has no "accepted": the server reads the answer to its challenge and closes. That is a
    # rejected attempt, or a tunnel that was lost at once, depending on which the connector saw first.
    assert lost_at_once(server, connector, wrong) in (SniTunConnectFailure.REJECTED, None)
    assert not connector.connected
    assert refused(server.pki, shared_reference, hostname)
    # A token the server cannot read is rejected before any challenge.
    unreadable = type(good)(
        token=b"gA" + b"A" * 150, aes_key=good.aes_key, aes_iv=good.aes_iv, protocol_version=version
    )
    with pytest.raises(SniTunConnectError) as failed:
        server.call(connector, "connect", unreadable)
    assert failed.value.reason is SniTunConnectFailure.REJECTED
    # And an expired one.
    expired = shared_reference.credentials(hostname, version, valid_for=-60)
    assert lost_at_once(server, connector, expired) in (SniTunConnectFailure.REJECTED, None)
    # Nothing of it is left behind: the right credentials connect.
    server.call(connector, "connect", good)
    assert get(Caller(caller(server.pki, shared_reference, hostname)))["sni"] == hostname


# ---- who may come through


@pytest.mark.parametrize("version", VERSIONS)
def test_access_list(rig: Callable[..., Rig], shared_reference: Reference, version: int) -> None:
    elsewhere = (ip_network("198.51.100.0/24"), ip_network("2001:db8::/32"))
    here = (ip_network(f"{CALLER_V4}/32"),)
    server = rig()
    connector, hostname = tunnel(server, shared_reference, version, access_list=AccessList(networks=elsewhere))
    assert connector.access_list == AccessList(action=AccessListAction.ALLOW, networks=elsewhere)

    def admitted() -> bool:
        return not refused(server.pki, shared_reference, hostname)

    assert not admitted()
    assert wait_until(lambda: connector.stats.refused_access == 1)
    assert connector.stats.channels_opened == 0
    # A caller that is in holds its connection while the list changes.
    connector.set_access_list(AccessList(networks=(*elsewhere, *here)))
    assert wait_until(admitted)
    kept = Caller(caller(server.pki, shared_reference, hostname))
    assert get(kept)["client_ip"] == CALLER_V4
    connector.set_access_list(AccessList(action=AccessListAction.BLOCK, networks=here))
    assert wait_until(lambda: not admitted())
    assert get(kept)["client_ip"] == CALLER_V4
    connector.set_access_list(AccessList(action=AccessListAction.BLOCK, networks=elsewhere))
    assert wait_until(admitted)
    connector.set_access_list(AccessList())  # nobody
    assert wait_until(lambda: not admitted())
    connector.set_access_list(None)  # everybody
    assert connector.access_list is None
    assert wait_until(admitted)
    # The list outlives the tunnel: the next one starts with it.
    connector.set_access_list(AccessList(networks=elsewhere))
    server.call(connector, "disconnect")
    refusals = connector.stats.refused_access
    server.call(connector, "connect", shared_reference.credentials(hostname, version))
    assert not admitted()
    assert wait_until(lambda: connector.stats.refused_access == refusals + 1)


@pytest.mark.parametrize("version", VERSIONS)
def test_the_servers_limits_count_callers_by_their_address(
    rig: Callable[..., Rig], shared_reference: Reference, version: int
) -> None:
    server = rig(limits=ServerLimits(max_connections_per_client=2))
    connector, hostname = tunnel(server, shared_reference, version)
    held = [Caller(caller(server.pki, shared_reference, hostname)) for _ in range(2)]
    for conn in held:
        assert get(conn)["client_ip"] == CALLER_V4
    # Both come from one address as far as the server knows, so the third does not get in ...
    assert refused(server.pki, shared_reference, hostname)
    assert wait_until(lambda: connector.stats.refused_limit == 1)
    assert connector.stats.channels_open == 2
    # ... until one of them leaves.
    held.pop().close()
    assert wait_until(lambda: not refused(server.pki, shared_reference, hostname))
    assert get(held[0])["client_ip"] == CALLER_V4
    assert connector.connected


def test_a_caller_is_never_a_trusted_proxy(rig: Callable[..., Rig], shared_reference: Reference) -> None:
    """An address inside ``trusted_proxies`` or ``exempt_clients`` is refused: the tunnel only claims it."""
    server = rig(trusted_proxies=(f"{CALLER_V4}/32",))
    connector, hostname = tunnel(server, shared_reference, 1)
    assert refused(server.pki, shared_reference, hostname)
    assert wait_until(lambda: connector.stats.refused_address == 1)
    assert (connector.stats.channels_opened, connector.stats.channels_open) == (0, 0)
    assert connector.connected

    exempt = rig(limits=ServerLimits(exempt_clients=(CALLER_V4,)))
    connector, hostname = tunnel(exempt, shared_reference, 2)
    assert refused(exempt.pki, shared_reference, hostname)
    assert wait_until(lambda: connector.stats.refused_address == 1)
