"""The byte entry of ``wirehawk/connector.h`` from a plugin, in both forms and modes.

The plugin is the byte test connector (``plugin_connector/_testbyte/``): C
against the header alone, built here with the system's compiler and loaded
with ``ctypes``, as no wheel contains it. For each client it connects to a
socket that the test listens on and relays between that socket and one
connection of the adopted listener, so the test plays the client through the
socket it accepted: the bytes go through ``tcp_*`` and ``conn_*`` in both
directions, on the server's I/O thread and without Python.

The native tests (``core/tests/native/test_connector_host.cpp``) cover every
rule of the interface. This file covers what an application sees of such a
connection: its requests, in handlers of both forms.
"""

from __future__ import annotations

import asyncio
import ctypes
import ipaddress
import json
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from test_adopted_listener import BIG, FORMS, Running, SocketConnection, get, h2_get
from wirehawk.exceptions import ConnectionClosedError
from wirehawk.web import AsyncRequest, ExecutionMode, Listener, Response, ServerLimits, SyncRequest

DEADLINE = 10.0
CAPSULE = b"wirehawk.connector.v1"
ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "plugin_connector" / "_testbyte" / "byte_test_connector.c"

# wirehawk/connector.h
WH_OK, WH_E_STOPPED, WH_E_LISTENER_CLOSED, WH_E_LIMIT, WH_E_ADDRESS = 0, 7, 9, 10, 11
WH_END_DETACHED, WH_END_LISTENER_CLOSED, WH_END_FORCED = 1, 2, 3
# byte_test_get()
OPENED, LAST_OPEN, ENDED, END_REASON = range(4)

_capsule_pointer = ctypes.pythonapi.PyCapsule_GetPointer
_capsule_pointer.argtypes = [ctypes.py_object, ctypes.c_char_p]
_capsule_pointer.restype = ctypes.c_void_p


@pytest.fixture(scope="session")
def library(tmp_path_factory: pytest.TempPathFactory) -> ctypes.CDLL:
    """The byte test connector as a shared library."""
    compiler = os.environ.get("CC") or shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if compiler is None or sys.platform == "win32":
        if os.environ.get("CI"):
            pytest.fail("the byte test connector needs a C compiler")
        pytest.skip("needs a C compiler")
    out = tmp_path_factory.mktemp("testbyte") / "byte_test_connector.so"
    command = [*compiler.split(), "-std=c11", "-O1", "-g", "-fPIC", "-shared", "-fvisibility=hidden"]
    command += ["-Wall", "-Wextra", "-Werror", f"-I{ROOT / 'core' / 'include'}", str(SOURCE), "-o", str(out)]
    built = subprocess.run(command, capture_output=True, text=True, timeout=120, check=False)
    assert built.returncode == 0, built.stderr
    lib = ctypes.CDLL(str(out))
    lib.byte_test_attach.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    lib.byte_test_open.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_uint16,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_uint16,
    ]
    lib.byte_test_get.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.byte_test_detach.argtypes = [ctypes.c_void_p]
    lib.byte_test_release.argtypes = [ctypes.c_void_p]
    lib.byte_test_release.restype = None
    return lib


class Connector:
    """One attachment of the byte test connector, and the socket its tunnel side connects to."""

    def __init__(self, lib: ctypes.CDLL, listener: Listener) -> None:
        self.lib = lib
        self.accepting = socket.create_server(("127.0.0.1", 0))
        self.accepting.settimeout(DEADLINE)
        self.port = int(self.accepting.getsockname()[1])
        self.handle: ctypes.c_void_p | None = ctypes.c_void_p()
        capsule = listener.connector_host()
        assert lib.byte_test_attach(_capsule_pointer(capsule, CAPSULE), ctypes.byref(self.handle)) == WH_OK

    def open(self, ip: str = "203.0.113.7", port: int = 4321) -> socket.socket:
        """A client with the address ``ip``: the socket to play it through."""
        packed = ipaddress.ip_address(ip).packed
        assert self.lib.byte_test_open(self.handle, b"127.0.0.1", self.port, packed, len(packed), port) == WH_OK
        sock, _ = self.accepting.accept()
        sock.settimeout(DEADLINE)
        return sock

    def get(self, which: int) -> int:
        return int(self.lib.byte_test_get(self.handle, which))

    def wait(self, which: int, value: int) -> bool:
        deadline = time.monotonic() + DEADLINE
        while self.get(which) != value and time.monotonic() < deadline:
            time.sleep(0.005)
        return self.get(which) == value

    def detach(self) -> int:
        return int(self.lib.byte_test_detach(self.handle))

    def release(self) -> None:
        if self.handle is not None:
            self.lib.byte_test_release(self.handle)
            self.handle = None
        self.accepting.close()


@pytest.fixture(params=FORMS)
def running(request: pytest.FixtureRequest) -> Iterator[Callable[..., Running]]:
    made: list[Running] = []

    def make(**config: Any) -> Running:
        server = Running(*request.param, **config)
        made.append(server)
        server.call("start")
        return server

    yield make
    for server in made:
        server.close()


@pytest.fixture
def attach(library: ctypes.CDLL) -> Iterator[Callable[[Listener], Connector]]:
    made: list[Connector] = []

    def make(listener: Listener) -> Connector:
        connector = Connector(library, listener)
        made.append(connector)
        return connector

    yield make
    for connector in made:
        connector.release()


def closed_by_peer(sock: socket.socket) -> bool:
    """The other side closed the socket, and sent nothing before."""
    try:
        return sock.recv(1) == b""
    except ConnectionResetError:
        return True


def test_requests_arrive_with_the_declared_address(
    running: Callable[..., Running], attach: Callable[[Listener], Connector]
) -> None:
    server = running()
    listener = server.start_adopted()
    connector = attach(listener)
    conn = SocketConnection(connector.open("203.0.113.7", 4321))
    seen = get(conn, headers={"X-Forwarded-For": "198.51.100.77"})
    assert (seen["kind"], seen["name"], seen["secure"]) == ("adopted", "cloud", False)
    assert (seen["remote"], seen["client_ip"]) == (["203.0.113.7", 4321], "203.0.113.7")
    # The connection stays open for the next request, and its bytes come back whole.
    assert get(conn, "/big") == BIG
    conn.request("POST", "/echo", body=BIG[: 1024 * 1024])
    response = conn.getresponse()
    assert (response.status, response.read()) == (200, BIG[: 1024 * 1024])
    conn.close()
    assert (connector.get(OPENED), connector.get(LAST_OPEN)) == (1, WH_OK)
    # Each client is a connection of its own, with its own address: IPv6, and IPv4 for a mapped one.
    seen = get(SocketConnection(connector.open("2001:db8::7", 80)))
    assert seen["remote"] == ["2001:db8::7", 80]
    seen = get(SocketConnection(connector.open("::ffff:198.51.100.9", 0)))
    assert (seen["remote"], seen["client_ip"]) == (["198.51.100.9", 0], "198.51.100.9")
    assert connector.get(OPENED) == 3


def test_the_server_ends_tls(
    running: Callable[..., Running], attach: Callable[[Listener], Connector], pki: Any
) -> None:
    server = running()
    listener = server.start_adopted(tls=pki.server_tls())
    connector = attach(listener)
    context = ssl.create_default_context(cafile=str(pki.ca))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(["http/1.1"])
    tls = context.wrap_socket(connector.open(), server_hostname="localhost")
    conn = SocketConnection(tls)
    seen = get(conn)
    assert (seen["secure"], seen["alpn"], seen["sni"]) == (True, "http/1.1", "localhost")
    assert seen["remote"] == ["203.0.113.7", 4321]
    assert get(conn, "/big") == BIG
    conn.close()


def test_http2_through_the_byte_entry(
    running: Callable[..., Running], attach: Callable[[Listener], Connector], pki: Any
) -> None:
    """The server speaks HTTP/2 on a connector's connection as on a socket: ALPN, streams, flow control."""
    server = running()
    listener = server.start_adopted(tls=pki.server_tls())
    connector = attach(listener)
    context = ssl.create_default_context(cafile=str(pki.ca))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(["h2", "http/1.1"])
    with context.wrap_socket(connector.open("2001:db8::9", 4433), server_hostname="localhost") as tls:
        assert tls.selected_alpn_protocol() == "h2"
        _, body = h2_get(tls)
    seen = json.loads(body)
    assert (seen["version"], seen["alpn"], seen["secure"]) == ("HTTP/2", "h2", True)
    assert (seen["kind"], seen["name"], seen["remote"]) == ("adopted", "cloud", ["2001:db8::9", 4433])
    # An answer of many frames, more than the window of a stream: whole and in order.
    with context.wrap_socket(connector.open(), server_hostname="localhost") as tls:
        _, body = h2_get(tls, "/big")
    assert body == BIG
    assert (connector.get(OPENED), connector.get(ENDED)) == (2, 0)


def test_addresses_that_the_server_refuses(
    running: Callable[..., Running], attach: Callable[[Listener], Connector]
) -> None:
    """A tunnel's client passes for no trusted proxy, no client without limits, and not for the machine itself."""
    server = running(trusted_proxies=["203.0.113.0/24"], limits=ServerLimits(exempt_clients=["192.0.2.8"]))
    listener = server.start_adopted()
    connector = attach(listener)
    configured = ("203.0.113.7", "::ffff:203.0.113.7", "192.0.2.8")
    for ip in (*configured, "0.0.0.0", "::", "127.0.0.1", "::1", "::ffff:127.0.0.2"):
        assert closed_by_peer(connector.open(ip)), ip
        assert connector.wait(LAST_OPEN, WH_E_ADDRESS), ip
    assert connector.get(OPENED) == 0
    # Every other address is served, and headers from it are not believed.
    seen = get(SocketConnection(connector.open("192.0.2.9")), headers={"X-Forwarded-For": "198.51.100.77"})
    assert (seen["remote"], seen["client_ip"]) == (["192.0.2.9", 4321], "192.0.2.9")
    # The application's own adopted connections may still stand for a trusted proxy.
    seen = get(SocketConnection(server.connect(listener, "203.0.113.7")), headers={"X-Forwarded-For": "198.51.100.77"})
    assert (seen["remote"], seen["client_ip"]) == (["203.0.113.7", 0], "198.51.100.77")
    assert get(SocketConnection(server.connect(listener, "127.0.0.1")))["remote"] == ["127.0.0.1", 0]


def test_the_limit_per_client_counts_the_declared_address(
    running: Callable[..., Running], attach: Callable[[Listener], Connector]
) -> None:
    server = running(limits=ServerLimits(max_connections_per_client=1))
    listener = server.start_adopted()
    connector = attach(listener)
    first = SocketConnection(connector.open("203.0.113.7"))
    assert get(first)["client_ip"] == "203.0.113.7"
    assert closed_by_peer(connector.open("203.0.113.7"))
    assert connector.wait(LAST_OPEN, WH_E_LIMIT)
    assert get(SocketConnection(connector.open("203.0.113.8")))["client_ip"] == "203.0.113.8"
    assert get(first)["client_ip"] == "203.0.113.7"
    first.close()


def test_a_client_that_goes_away(running: Callable[..., Running], attach: Callable[[Listener], Connector]) -> None:
    server = running()
    listener = server.start_adopted()
    connector = attach(listener)
    gone = connector.open()
    gone.sendall(b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n")
    assert server.entered.wait(DEADLINE)
    gone.close()
    server.release.set()
    # The server goes on, and so does the attachment.
    assert get(SocketConnection(connector.open()))["name"] == "cloud"
    assert connector.get(ENDED) == 0


class Holding(Running):
    """A server whose handler on "/held" reads the request body only once the test lets it."""

    def __init__(self, *args: Any, **config: Any) -> None:
        #: What the handler got: the body, or the exception that reading it raised.
        self.outcome: list[bytes | BaseException] = []
        self.read_done = threading.Event()
        super().__init__(*args, **config)

    def _routes(self) -> None:
        super()._routes()
        if self.mode is ExecutionMode.THREADED:

            @self.app.post("/held")
            def held_sync(request: SyncRequest) -> Response:
                self.entered.set()
                self.release.wait(DEADLINE)
                try:
                    self.outcome.append(request.read())
                except Exception as exc:
                    self.outcome.append(exc)
                self.read_done.set()
                return Response(text="read")

        else:

            @self.app.post("/held")
            async def held_async(request: AsyncRequest) -> Response:
                self.entered.set()
                while not self.release.is_set():
                    await asyncio.sleep(0.01)
                try:
                    self.outcome.append(await request.read())
                except Exception as exc:
                    self.outcome.append(exc)
                self.read_done.set()
                return Response(text="read")


@pytest.fixture(params=FORMS)
def holding(request: pytest.FixtureRequest) -> Iterator[Callable[..., Holding]]:
    made: list[Holding] = []

    def make(**config: Any) -> Holding:
        server = Holding(*request.param, **config)
        made.append(server)
        server.call("start")
        return server

    yield make
    for server in made:
        server.close()


def reset(sock: socket.socket) -> None:
    """Close with an RST: what a connection that broke is to the other side."""
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    sock.close()


#: A body that is in the process whole while its handler waits, and not all of it read by the server:
#: more than the server reads ahead of a handler (ServerLimits.body_high_water and one read of 64 KiB),
#: by less than the connector's connection holds before it stops the socket (256 KiB).
HELD_BODY = BIG[: 1024 * 1024 + 160 * 1024]


@pytest.mark.parametrize("secure", [False, True], ids=["plain", "tls"])
@pytest.mark.parametrize("how", ["closed", "reset"])
def test_a_client_that_goes_before_its_body_is_read(
    holding: Callable[..., Holding], attach: Callable[[Listener], Connector], pki: Any, secure: bool, how: str
) -> None:
    """A client that closed has sent its request, and the handler reads all of it. One whose connection
    broke has not: the plugin says so (``conn_close(conn, 1)``), the server drops what it has not read,
    and the handler's read fails as on a socket that was reset."""
    server = holding(limits=ServerLimits(max_body_size=len(BIG)))
    listener = server.start_adopted(tls=pki.server_tls() if secure else None)
    connector = attach(listener)
    raw = connector.open()
    sock: socket.socket = raw
    if secure:
        context = ssl.create_default_context(cafile=str(pki.ca))
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.set_alpn_protocols(["http/1.1"])
        sock = context.wrap_socket(raw, server_hostname="localhost")
    sock.sendall(b"POST /held HTTP/1.1\r\nHost: localhost\r\nContent-Length: %d\r\n\r\n" % len(HELD_BODY))
    sock.sendall(HELD_BODY)
    assert server.entered.wait(DEADLINE)
    time.sleep(0.3)  # the bytes are with the server and the connector; the handler has read none
    if how == "reset":
        reset(sock)
    else:
        sock.close()
    time.sleep(0.3)  # the connector has heard of it
    server.release.set()
    assert server.read_done.wait(DEADLINE)
    (outcome,) = server.outcome
    if how == "reset":
        assert isinstance(outcome, ConnectionClosedError), repr(outcome)
    else:
        assert outcome == HELD_BODY
    assert connector.get(ENDED) == 0  # the attachment goes on


def test_a_reset_ends_the_streams_of_http2(
    holding: Callable[..., Holding], attach: Callable[[Listener], Connector], pki: Any
) -> None:
    """HTTP/2 on a connector's connection that breaks: the handler that reads a stream's body gets the error."""
    h2_connection = pytest.importorskip("h2.connection")
    server = holding()
    listener = server.start_adopted(tls=pki.server_tls())
    connector = attach(listener)
    context = ssl.create_default_context(cafile=str(pki.ca))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(["h2"])
    tls = context.wrap_socket(connector.open(), server_hostname="localhost")
    conn = h2_connection.H2Connection()
    conn.initiate_connection()
    conn.send_headers(1, [(":method", "POST"), (":path", "/held"), (":scheme", "https"), (":authority", "localhost")])
    conn.send_data(1, b"part of the body")
    tls.sendall(conn.data_to_send())
    assert server.entered.wait(DEADLINE)
    reset(tls)
    time.sleep(0.3)
    server.release.set()
    assert server.read_done.wait(DEADLINE)
    (outcome,) = server.outcome
    assert isinstance(outcome, ConnectionClosedError), repr(outcome)
    assert connector.get(ENDED) == 0


def test_the_listener_stop_waits_for_the_request(
    running: Callable[..., Running], attach: Callable[[Listener], Connector]
) -> None:
    server = running()
    listener = server.start_adopted()
    connector = attach(listener)
    idle = SocketConnection(connector.open("203.0.113.8"))
    assert get(idle)["client_ip"] == "203.0.113.8"
    busy = SocketConnection(connector.open())
    busy.request("GET", "/slow")
    assert server.entered.wait(DEADLINE)
    stopped = threading.Event()

    def stop() -> None:
        server.stop_adopted(listener)
        stopped.set()

    thread = threading.Thread(target=stop, daemon=True)
    thread.start()
    # The idle connection closes at once; the request is given its time, and no new client gets in.
    assert idle.sock is not None and closed_by_peer(idle.sock)
    assert not stopped.wait(0.2)
    assert connector.get(ENDED) == 0
    assert closed_by_peer(connector.open("203.0.113.9"))
    assert connector.wait(LAST_OPEN, WH_E_LISTENER_CLOSED)
    server.release.set()
    response = busy.getresponse()
    assert (response.status, response.read()) == (200, b"done")
    assert stopped.wait(DEADLINE)
    thread.join(DEADLINE)
    # The attachment ended when the plugin had closed its last connection.
    assert connector.wait(ENDED, 1)
    assert connector.get(END_REASON) == WH_END_LISTENER_CLOSED
    assert busy.sock is None or closed_by_peer(busy.sock)


def test_the_listener_stop_ends_what_is_open_at_the_deadline(
    running: Callable[..., Running], attach: Callable[[Listener], Connector]
) -> None:
    server = running()
    listener = server.start_adopted()
    connector = attach(listener)
    busy = connector.open()
    busy.sendall(b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n")
    assert server.entered.wait(DEADLINE)
    server.stop_adopted(listener, grace=0.05)
    assert connector.wait(ENDED, 1)
    assert connector.get(END_REASON) in (WH_END_LISTENER_CLOSED, WH_END_FORCED)
    assert closed_by_peer(busy)
    server.release.set()


def test_the_server_stop_ends_the_connector(
    running: Callable[..., Running], attach: Callable[[Listener], Connector]
) -> None:
    server = running()
    listener = server.start_adopted()
    connector = attach(listener)
    idle = SocketConnection(connector.open())
    assert get(idle)["name"] == "cloud"
    server.call("stop")
    assert connector.wait(ENDED, 1)
    assert idle.sock is not None and closed_by_peer(idle.sock)
    # Nothing is begun on an attachment that has ended.
    packed = ipaddress.ip_address("203.0.113.7").packed
    assert connector.lib.byte_test_open(connector.handle, b"127.0.0.1", connector.port, packed, 4, 1) == WH_E_STOPPED


def test_detach_ends_the_connections(running: Callable[..., Running], attach: Callable[[Listener], Connector]) -> None:
    server = running()
    listener = server.start_adopted()
    connector = attach(listener)
    busy = connector.open()
    busy.sendall(b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n")
    assert server.entered.wait(DEADLINE)
    assert connector.detach() == WH_OK
    assert connector.wait(ENDED, 1)
    assert connector.get(END_REASON) == WH_END_DETACHED
    assert closed_by_peer(busy)
    server.release.set()
    # The listener is as it was: the next attachment serves.
    again = attach(listener)
    assert get(SocketConnection(again.open()))["name"] == "cloud"
