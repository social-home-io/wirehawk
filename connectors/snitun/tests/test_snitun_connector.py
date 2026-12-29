"""The SniTun connector against the reference SniTun server, in both forms and both execution modes.

A caller's TLS connection enters the reference server's SNI port, travels
through the tunnel to the connector, and is served by a wirehawk server: the
server ends the TLS and answers the HTTP request or the WebSocket. Every byte of
it crosses the tunnel, on protocol versions 0, 1 and 2.

``test_snitun_api.py`` has what needs no SniTun server.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import gc
import hashlib
import http.client
import json
import os
import random
import re
import signal
import socket
import ssl
import struct
import sys
import textwrap
import threading
import time
import types
import warnings
from collections.abc import Callable
from ipaddress import ip_network
from pathlib import Path
from typing import Any, NoReturn

import pytest
from snitun_testing import BIG, CALLER_V4, CALLER_V6, DEADLINE, Reference, Rig, caller, make_pki, wait_until
from wirehawk.plugins import snitun
from wirehawk.plugins.snitun import (
    AccessList,
    AccessListAction,
    AsyncSniTunConnector,
    SniTunConnectError,
    SniTunConnectFailure,
    SniTunConnector,
    SniTunDisconnectReason,
    SyncSniTunConnector,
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
        started = time.monotonic()
        with pytest.raises(TimeoutError):
            server.call(connector, "wait_disconnected", timeout)
        assert time.monotonic() - started < 3  # its own limit, not the one of this test's helper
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
    # What is sent counts when its write is over: the caller can have it before that.
    assert stats.bytes_received > MIB and wait_until(lambda: connector.stats.bytes_sent > len(BIG) + MIB)
    assert wait_until(lambda: connector.stats.channels_open == 0)

    server.call(connector, "disconnect")
    assert not connector.connected and not connector.closed
    assert server.call(connector, "wait_disconnected") is SniTunDisconnectReason.STOPPED


def test_ipv6_callers(rig: Callable[..., Rig], shared_reference: Reference) -> None:
    """Version 2 carries an IPv6 address; before it the tunnel has none to declare, and the caller is refused."""
    if shared_reference.sni_port_v6 is None:
        pytest.skip("this machine has no IPv6 address besides loopback for a caller to come from")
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
    assert connector.stats.bytes_received > len(body)
    assert wait_until(lambda: connector.stats.bytes_sent > len(body))  # counts when the write is over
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


def _threads() -> dict[str, tuple[str, str, int, int]]:
    """Linux: every thread of this process by id, with its name, state, CPU time in ms and major faults."""
    threads = {}
    tick = 1000 // os.sysconf("SC_CLK_TCK")
    for task in Path("/proc/self/task").iterdir():
        with contextlib.suppress(OSError):  # it ended meanwhile
            name, _, fields = (task / "stat").read_text().partition("(")[2].rpartition(") ")
            state, *rest = fields.split()
            threads[task.name] = (name, state, (int(rest[10]) + int(rest[11])) * tick, int(rest[8]))
    return threads


def _socket_state(sock: socket.socket) -> str:
    """Linux: what the kernel says of a socket's sending side (``struct tcp_info``)."""
    try:
        raw = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 232)
    except OSError as exc:
        return f"not known ({exc})"
    info = struct.unpack("=8B24I4Q6I4Q2I2Q4I", raw.ljust(232, b"\0"))
    return (
        f"send window {info[53]} bytes, {info[12]} segments not acknowledged, {info[38]} bytes not sent, "
        f"{info[3]} window probes unanswered, backoff {info[4]}, retransmits {info[2]} now and {info[31]} in all, "
        f"retransmit timeout {info[8] // 1000} ms, last acknowledgement {info[20]} ms ago, "
        f"{info[44] // 1000} ms held by the receiver's window"
    )


def stalled(what: str, connector: SniTunConnector, reference: Reference, sock: socket.socket | None = None) -> str:
    """The message for a caller that cannot send or sends too slowly: where it stands still.

    A tunnel that takes no bytes stops every caller; a SniTun server that does not read one caller
    stops that one. Whether the tunnel's end in this process is busy or waits shows in its threads:
    one that used a whole second of CPU is at work on what it was given, none says that nothing
    arrives. The server's state is taken twice, a second apart, to tell what stands from what moves.
    """
    linux = sys.platform == "linux"
    threads = _threads() if linux else {}
    before, first = connector.stats, reference.state()
    time.sleep(1)
    after, second = connector.stats, reference.state()
    moves = "still takes bytes" if after.bytes_received != before.bytes_received else "takes no bytes"
    lines = [
        f"{what}. The tunnel {moves} (in one second: {before} -> {after}), connected: {connector.connected}.",
        f"SniTun server: {first}",
        f"SniTun server, a second later: {second}",
    ]
    if linux:
        used = []
        for thread, (name, state, cpu, faults) in sorted(_threads().items(), key=lambda item: int(item[0])):
            _, _, cpu_before, faults_before = threads.get(thread, ("", "", 0, 0))
            paged = f" ({faults - faults_before} major faults)" if faults != faults_before else ""
            used.append(f"{name} {state} {cpu - cpu_before} ms{paged}")
        lines.append(f"Threads of this process, state and CPU time in that second: {', '.join(used)}")
        with contextlib.suppress(OSError):  # not in every kernel, nor in every container
            lines.append(f"Memory pressure: {Path('/proc/pressure/memory').read_text().replace(chr(10), '; ')}")
        if sock is not None:
            lines.append(f"The caller's socket: {_socket_state(sock)}")
    return "\n".join(lines)


class Upload:
    """The callers of a test that moves hundreds of MiB, within a time of its own that ends before
    pytest's limit for the test: whatever holds a caller up, the test is still there to say where
    (``stalled()``), with the processes there to be asked."""

    def __init__(self, rig: Rig, connector: SniTunConnector, reference: Reference, hostname: str) -> None:
        self.rig, self.connector, self.reference, self.hostname = rig, connector, reference, hostname
        self.until = time.monotonic() + 24  # of pytest's 30 s: the report takes up to five
        self.sock: ssl.SSLSocket | None = None
        self.progress = ""

    def patience(self) -> float:
        """What one step may take: ``DEADLINE``, or what is left of the test's time."""
        left = self.until - time.monotonic()
        if left <= 0:
            self.fail("the test is out of time")
        return min(DEADLINE, left)

    def fail(self, what: str) -> NoReturn:
        pytest.fail(stalled(f"{what}{self.progress}", self.connector, self.reference, self.sock))

    def send(self, head: bytes, pieces: int, *, held_back_after: float | None = None) -> int:
        """A new caller sends ``head`` and ``pieces`` MiB behind it; how much of them it sent.

        It ends early when the connection is cut, or with ``held_back_after`` when nothing was taken
        for that long. Without it a caller that waits is the failure this class is for.
        """
        sent, started, longest, timeout = 0, time.monotonic(), 0.0, DEADLINE
        try:
            self.sock = caller(self.rig.pki, self.reference, self.hostname, timeout=self.patience())
            self.sock.sendall(head)
            piece = memoryview(bytes(MIB))
            while sent < pieces * MIB:
                # One TLS record at a time: the socket's timeout is for each of them, and the test's
                # time is looked at between them.
                took = time.monotonic() - started
                self.progress = f" ({sent // MIB} MiB in {took:.1f} s, longest wait {longest:.2f} s)"
                timeout = min(self.patience(), held_back_after or DEADLINE)
                self.sock.settimeout(timeout)
                before = time.monotonic()
                sent += self.sock.send(piece[sent % MIB :])
                longest = max(longest, time.monotonic() - before)
        except TimeoutError:
            if self.until - time.monotonic() < 0.1:
                self.fail("the test is out of time")
            if held_back_after is None or self.sock is None:
                self.fail(f"a caller is stuck: nothing was taken for {timeout:g} s")
        except (OSError, ssl.SSLError):
            if self.sock is None:
                raise
        assert self.sock is not None
        self.sock.close()
        self.sock = None
        print(f"caller{self.progress}")  # shown if the test fails: whether the time went evenly or in one place
        return sent

    def wait(self, check: Callable[[], bool], what: str) -> None:
        if not wait_until(check, self.patience()):
            self.fail(what)


def test_what_a_stuck_caller_is_told(rig: Callable[..., Rig], own_reference: Reference) -> None:
    """The report of a test that finds a caller stuck: it names the tunnel's state on both sides."""
    server = rig()
    connector, hostname = tunnel(server, own_reference, 0)
    sock = caller(server.pki, own_reference, hostname)
    conn = Caller(sock)
    assert get(conn)["sni"] == hostname
    report = stalled("a caller is stuck", connector, own_reference, sock).split("\n")
    assert "The tunnel takes no bytes" in report[0] and "connected: True" in report[0]
    states = [json.loads(line.partition(": ")[2]) for line in report[1:3]]
    assert states[0]["at"] < states[1]["at"]
    for state in states:
        assert "error" not in state, state
        (held,) = state["tunnels"]
        assert (held["tunnel"], held["socket_closing"]) == (hostname, False)
        (channel,) = held["channels"].values()
        assert channel == {
            "queued_bytes": 0,
            "queue_holds_caller_back": False,
            "queue_closing": False,
            "caller_not_read": False,
            "held_back_by_own_queue": False,
            "held_back_by_tunnel_end": False,
            "closing": False,
        }
        # Where the server's tasks wait: the two of this caller among them.
        assert any("_proxy_loop" in task for task in state["tasks"]), state["tasks"]
        assert any("_peer_loop" in task for task in state["tasks"]), state["tasks"]
    if sys.platform == "linux":
        assert re.search(r"Threads of this process.*: \S+ [RSD] \d+ ms", report[3]), report[3]
        assert "send window" in report[-1] and "0 window probes unanswered" in report[-1], report[-1]
    conn.close()
    own_reference.process.send_signal(signal.SIGSTOP)  # a server whose loop does not run
    try:
        assert own_reference.state(timeout=0.3) == "no answer in 0.3 s: its loop does not run"
    finally:
        own_reference.process.send_signal(signal.SIGCONT)
    # The answer that comes late is not taken for the answer to the next question.
    asked = time.monotonic()
    assert json.loads(own_reference.state())["at"] >= asked
    own_reference.process.kill()
    assert own_reference.state() == "it has exited with -9"


@pytest.mark.timeout(30)  # some 750 MiB through the tunnel: slow runners need longer
def test_callers_that_send_more_than_their_handlers_read_are_cut(
    rig: Callable[..., Rig], shared_reference: Reference
) -> None:
    """Protocol version 0 has no way to hold a caller back, so the tunnel keeps what arrives for a
    handler that does not read, up to 256 MiB. Beyond it the caller is cut, and what the server had not
    read for it is dropped then and there: not when the handler gets round to it, and not once per
    caller that tries."""
    server = rig(limits=ServerLimits(max_body_size=0))
    connector, hostname = tunnel(server, shared_reference, 0)
    upload = Upload(server, connector, shared_reference, hostname)
    for number in (1, 2, 3):
        sent = upload.send(b"POST /hold HTTP/1.1\r\nhost: tunnel.test\r\ncontent-length: %d\r\n\r\n" % (400 * MIB), 400)
        assert 200 * MIB < sent < 400 * MIB, f"caller {number} sent {sent // MIB} MiB and was not cut"
        upload.wait(lambda: connector.stats.channels_open == 0, "the channel of a caller that was cut stays open")
    assert connector.connected and connector.stats.channels_opened == 3
    # The tunnel carries the others meanwhile, and the handlers that waited find the connection reset
    # after what the server had read ahead for them, not after 256 MiB each.
    assert get(Caller(caller(server.pki, shared_reference, hostname)))["sni"] == hostname
    server.release.set()
    assert wait_until(lambda: len(server.held) == 3), server.held
    for read, error in server.held:
        assert read <= 2 * MIB and error is not None, server.held


@pytest.mark.timeout(30)  # up to 600 MiB through the tunnel: slow runners need longer
@pytest.mark.parametrize("version", [0, 1])
def test_callers_that_close_leave_no_backlog(
    rig: Callable[..., Rig], shared_reference: Reference, version: int
) -> None:
    """Below the tunnel's limit nothing cuts a caller, and once it has closed nothing counts what the
    server holds unread for it. So a caller that sends 200 MiB to a handler that does not read and then
    closes must not leave them behind: several in turn would each add theirs."""
    server = rig(limits=ServerLimits(max_body_size=0))
    connector, hostname = tunnel(server, shared_reference, version)
    upload = Upload(server, connector, shared_reference, hostname)
    head = b"POST /hold HTTP/1.1\r\nhost: tunnel.test\r\ncontent-length: %d\r\n\r\n" % (400 * MIB)
    for _ in range(3):
        if version == 0:
            # Nothing holds this caller back, and it stays below the 256 MiB. Then it closes by itself.
            assert upload.send(head, 200) == 200 * MIB
            upload.wait(lambda: connector.stats.channels_open == 0, "the channel of a caller that closed stays open")
        else:
            # Here the SniTun server holds the caller back, and keeps what it sent and the close behind
            # it until the handler reads: the caller sends until that reaches it, and goes.
            assert upload.send(head, 200, held_back_after=1.5) < 200 * MIB
    assert connector.connected and connector.stats.channels_opened == 3
    server.release.set()
    assert wait_until(lambda: len(server.held) == 3), server.held
    assert wait_until(lambda: connector.stats.channels_open == 0)
    for read, error in server.held:
        assert error is not None, server.held  # none of the requests was whole
        if version == 0:
            # What a handler still gets is what the server took before it said stop, the allowance, and
            # its own read-ahead: never the caller's 200 MiB.
            assert read <= 3 * MIB, server.held
    assert get(Caller(caller(server.pki, shared_reference, hostname)))["sni"] == hostname


@pytest.mark.parametrize("version", VERSIONS)
def test_a_request_sent_just_before_the_caller_closes_is_whole(
    rig: Callable[..., Rig], shared_reference: Reference, version: int
) -> None:
    server = rig()
    connector, hostname = tunnel(server, shared_reference, version)
    body = os.urandom(600 * 1024)  # more than the server takes before it says stop, less than the allowance
    for _ in range(3):
        sock = caller(server.pki, shared_reference, hostname)
        sock.sendall(b"POST /hold HTTP/1.1\r\nhost: tunnel.test\r\ncontent-length: %d\r\n\r\n" % len(body) + body)
        sock.close()  # at once, without waiting for an answer
        assert wait_until(lambda: connector.stats.channels_open == 0)
        assert not server.held  # the handler has not read a byte when the caller is gone
    server.release.set()
    assert wait_until(lambda: len(server.held) == 3), server.held
    assert server.held == [(len(body), None)] * 3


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


def test_disconnect_returns_while_something_else_reconnects(
    rig: Callable[..., Rig], shared_reference: Reference
) -> None:
    """The way to change credentials: ``disconnect()`` returns when the tunnel it saw is down, whatever
    a reconnect loop in another task or thread does next."""
    server = rig()
    connector, hostname = tunnel(server, shared_reference, 1)
    done = threading.Event()
    reasons: list[SniTunDisconnectReason] = []

    if isinstance(connector, AsyncSniTunConnector):

        async def reconnect_async() -> None:
            while True:
                reasons.append(await connector.wait_disconnected())
                if done.is_set():
                    return
                with contextlib.suppress(SniTunConnectError):  # a disconnect() may find the attempt
                    await connector.connect(shared_reference.credentials(hostname, 1))

        loop = server.submit(reconnect_async())
        over = loop.done
        finish = lambda: loop.result(DEADLINE)  # noqa: E731
    else:
        errors: list[BaseException] = []

        def reconnect_sync() -> None:
            assert isinstance(connector, SyncSniTunConnector)
            try:
                while True:
                    reasons.append(connector.wait_disconnected())
                    if done.is_set():
                        return
                    with contextlib.suppress(SniTunConnectError):  # a disconnect() may find the attempt
                        connector.connect(shared_reference.credentials(hostname, 1))
            except BaseException as exc:
                errors.append(exc)

        thread = threading.Thread(target=reconnect_sync, daemon=True)
        thread.start()
        over = lambda: not thread.is_alive()  # noqa: E731

        def finish() -> None:
            assert not errors, errors

    try:
        for number in range(1, 6):
            assert wait_until(lambda n=number: connector._state().attempt >= n and connector.connected)
            started = time.monotonic()
            server.call(connector, "disconnect")
            assert time.monotonic() - started < 3
    finally:
        done.set()

        def ended() -> bool:
            server.call(connector, "disconnect")
            return over()

        # More than one disconnect(): the loop may have looked at `done` just before, and connects once
        # more after one that found nothing to end.
        assert wait_until(ended, DEADLINE / 2)
        finish()
    assert len(reasons) >= 5 and set(reasons) == {SniTunDisconnectReason.STOPPED}


def test_a_connector_that_is_dropped_ends_its_tunnel(rig: Callable[..., Rig], shared_reference: Reference) -> None:
    """Both forms: nothing keeps a tunnel up that nobody can reach any more, and the oversight is named."""
    server = rig()
    connector, hostname = tunnel(server, shared_reference, 1)
    get(Caller(caller(server.pki, shared_reference, hostname)))
    server.connectors.remove(connector)
    watched = connector._fd if isinstance(connector, AsyncSniTunConnector) else -1
    with pytest.warns(ResourceWarning, match=f"unclosed <{server.form.__name__} "):
        del connector
        gc.collect()
    assert wait_until(lambda: refused(server.pki, shared_reference, hostname))
    if watched >= 0:
        # The awaited form watched a pipe on its loop: the loop has let go of it, and it is closed.
        async def still_watched() -> bool:
            await asyncio.sleep(0)
            return asyncio.get_running_loop().remove_reader(watched)

        assert server.submit(still_watched()).result(DEADLINE) is False
        with pytest.raises(OSError):
            os.fstat(watched)
    # The listener is free for the next one, and a closed connector says nothing when it goes.
    connector, hostname = tunnel(server, shared_reference, 1)
    server.connectors.remove(connector)
    server.call(connector, "close")
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        del connector
        gc.collect()


def test_a_new_certificate_while_the_tunnel_is_up(
    rig: Callable[..., Rig], shared_reference: Reference, tmp_path: Path
) -> None:
    pki = make_pki(tmp_path)
    server = rig(pki=pki)
    connector, hostname = tunnel(server, shared_reference, 1)
    before = caller(pki, shared_reference, hostname)
    old = before.getpeercert(binary_form=True)
    kept = Caller(before)
    get(kept)
    make_pki(tmp_path)  # the same files, another CA and certificate
    server._on_loop(server.server, "reload_tls")
    after = caller(pki, shared_reference, hostname)  # trusts the new CA only
    assert after.getpeercert(binary_form=True) != old
    assert get(Caller(after))["sni"] == hostname
    # The tunnel was never down, and a caller from before goes on.
    assert get(kept)["sni"] == hostname
    assert connector.connected and connector._state().attempt == 1
    assert connector.stats.channels_opened == 2


DOCS = Path(__file__).parents[3] / "docs" / "snitun.md"


def documented_loop(form: type[SniTunConnector]) -> str:
    """The reconnect loop of ``docs/snitun.md`` for this form, as it is printed there."""
    wanted = "async def keep_connected" if form is AsyncSniTunConnector else "def keep_connected"
    blocks = re.findall(r"^( *)```python\n(.*?)^\1```", DOCS.read_text(), flags=re.S | re.M)
    found = [textwrap.dedent(body) for _, body in blocks if textwrap.dedent(body).startswith(wanted)]
    assert len(found) == 1, f"docs/snitun.md must have one block that begins with {wanted!r}"
    return found[0]


def test_the_documented_reconnect_loop_does_not_hammer(rig: Callable[..., Rig], own_reference: Reference) -> None:
    """Against a server that drops every tunnel at once (a wrong key), then one that is gone: the loop
    sleeps before every reconnect, longer each time, and starts over only after a tunnel that lasted."""
    if not DOCS.is_file():
        pytest.skip("runs in the repository, where docs/snitun.md is; an installed wheel has no docs")
    server = rig()
    connector = server.connector(own_reference)
    hostname = own_reference.hostname()
    good = own_reference.credentials(hostname, 1)
    wrong = type(good)(token=good.token, aes_key=os.urandom(32), aes_iv=good.aes_iv, protocol_version=1)
    handed_out: list[Any] = []
    sleeps: list[float] = []
    clock = [1000.0]
    is_async = isinstance(connector, AsyncSniTunConnector)

    def next_credentials() -> Any:
        handed_out.append(wrong if len(handed_out) < 3 else good)
        return handed_out[-1]

    def slept(seconds: float) -> bool:
        """Records the pause instead of taking it; after the sixth the application has had enough."""
        sleeps.append(seconds)
        clock[0] += seconds
        return len(sleeps) == 6

    async def fetch_async() -> Any:
        return next_credentials()

    async def sleep_async(seconds: float) -> None:
        if slept(seconds):
            await connector.close()  # type: ignore[misc]

    def sleep_sync(seconds: float) -> None:
        if slept(seconds):
            connector.close()

    namespace: dict[str, Any] = {name: getattr(snitun, name) for name in snitun.__all__}
    namespace.update(
        log=types.SimpleNamespace(warning=lambda *args: None),
        random=random,
        time=types.SimpleNamespace(monotonic=lambda: clock[0], sleep=sleep_sync),
        asyncio=types.SimpleNamespace(sleep=sleep_async),
        fetch_credentials=fetch_async if is_async else next_credentials,
    )
    exec(documented_loop(server.form), namespace)
    keep_connected = namespace["keep_connected"]
    if is_async:
        running = server.submit(keep_connected(connector))
        finish = lambda: running.result(DEADLINE)  # noqa: E731
    else:
        thread = threading.Thread(target=keep_connected, args=(connector,), daemon=True)
        thread.start()

        def finish() -> None:
            thread.join(DEADLINE)
            assert not thread.is_alive()

    try:
        # Three tunnels with the wrong key, each dropped at once; the fourth stays up.
        assert wait_until(lambda: len(handed_out) == 4 and connector.connected and len(sleeps) == 3), (
            handed_out,
            sleeps,
        )
        assert get(Caller(caller(server.pki, own_reference, hostname)))["sni"] == hostname
        clock[0] += 3600  # an hour later the SniTun server goes away
        own_reference.stop()
        finish()
    finally:
        server.call(connector, "close")
    assert len(sleeps) == 6 and len(handed_out) == 6, (sleeps, handed_out)  # one connect per pause, never two
    for pause, base in zip(sleeps, (1, 2, 4, 1, 2, 4), strict=True):
        assert 0.5 * base <= pause <= 1.5 * base, sleeps
    assert len(set(sleeps)) == 6  # jitter: no two installations in step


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


@pytest.mark.parametrize("version", VERSIONS)
def test_a_caller_from_loopback_is_refused(rig: Callable[..., Rig], shared_reference: Reference, version: int) -> None:
    """What a developer meets who reaches the SniTun server through 127.0.0.1: the tunnel declares the
    caller as loopback, which the server trusts as the machine itself and takes from no tunnel."""
    server = rig()
    connector, hostname = tunnel(server, shared_reference, version)
    assert refused(server.pki, shared_reference, hostname, loopback=True)
    assert wait_until(lambda: connector.stats.refused_address == 1)
    assert (connector.stats.channels_opened, connector.stats.channels_open) == (0, 0)
    # The same tunnel, through an address of the machine that is not loopback.
    assert get(Caller(caller(server.pki, shared_reference, hostname)))["client_ip"] == CALLER_V4
    assert connector.stats.refused_address == 1
