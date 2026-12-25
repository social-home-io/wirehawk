"""Adopted listeners: the application hands connections to a running server, in both forms and modes.

Every test that needs only a connection runs twice: with a socket that the
server is handed (``adopt_connection()``) and with a stream in memory
(``adopt_stream()``) that the test bridges to a socket, as an application
would.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import http.client
import ipaddress
import json
import os
import shutil
import socket
import ssl
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from wirehawk import TLSError
from wirehawk.exceptions import ConnectionClosedError
from wirehawk.tls import ClientAuth, TLSConfig
from wirehawk.web import (
    AdoptedListenConfig,
    Application,
    AsyncAdoptedStream,
    AsyncRequest,
    AsyncServer,
    ExecutionConfig,
    ExecutionMode,
    FileResponse,
    HTTP1Config,
    HTTP2Config,
    ListenConfig,
    Listener,
    ListenerKind,
    Response,
    Server,
    ServerConfig,
    ServerLimits,
    ServerTimeouts,
    SyncAdoptedStream,
    SyncRequest,
    SyncServer,
    UnixListenConfig,
    json_response,
)
from wirehawk.web.listener import IP_LISTENER

pytestmark = pytest.mark.skipif(not hasattr(socket, "socketpair"), reason="needs socket.socketpair()")

DEADLINE = 10.0
PEER = "203.0.113.7"
FORMS = [
    pytest.param((form, mode), id=f"{form.__name__}-{mode.name.lower()}")
    for form in (AsyncServer, SyncServer)
    for mode in (ExecutionMode.AUTO, ExecutionMode.THREADED)
]
#: How a connection reaches the server: adopt_connection() or adopt_stream().
SOCKET, STREAM = "socket", "stream"
CARRIED = [
    pytest.param((*form.values[0], carrier), id=f"{form.id}-{carrier}")
    for form in FORMS
    for carrier in (SOCKET, STREAM)
]
OWN_ALT_SVC = 'h3="relay.example:443"; ma=60'
BIG = os.urandom(256 * 1024) * 16  # 4 MiB: more than a socketpair buffers


class Running:
    """A server of either form behind one blocking interface, so every test covers both."""

    def __init__(self, form: type[Server], mode: ExecutionMode, carrier: str = SOCKET, **config: Any) -> None:
        self.mode = mode
        self.carrier = carrier
        self.app = Application()
        #: Handlers on "/slow" wait for this.
        self.release = threading.Event()
        self.entered = threading.Event()
        #: The server's end of every pair that connect() handed over, see still_open().
        self.adopted: set[str] = set()
        self._routes()
        config.setdefault("listen", (ListenConfig(host="127.0.0.1", port=0),))
        cfg = ServerConfig(execution=ExecutionConfig(mode=mode, io_threads=2, handler_threads=4), **config)
        self._loop: asyncio.AbstractEventLoop | None = None
        self.server: Any = form(self.app, cfg)
        if form is AsyncServer:
            self._loop = asyncio.new_event_loop()
            self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
            self._thread.start()

    def _routes(self) -> None:
        app = self.app

        def who(request: AsyncRequest | SyncRequest) -> Response:
            listener = request.listener
            tls = request.tls
            return json_response(
                {
                    "kind": listener.kind,
                    "kind_is_member": type(listener.kind) is ListenerKind,
                    "name": listener.name,
                    "str": str(listener),
                    "index": next(
                        (i for i, known in enumerate(self.server.adopted_listeners) if known is listener),
                        None,
                    ),
                    "remote": [request.remote_address.host, request.remote_address.port],
                    "client_ip": str(request.client_ip),
                    "version": request.http_version,
                    "secure": request.secure,
                    "alpn": tls.alpn if tls else None,
                    "sni": tls.sni if tls else None,
                    "client_cert": bool(tls and tls.peer_certificate),
                }
            )

        if self.mode is ExecutionMode.THREADED:

            @app.get("/who")
            def who_sync(request: SyncRequest) -> Response:
                return who(request)

            @app.get("/slow")
            def slow_sync(request: SyncRequest) -> Response:
                self.entered.set()
                self.release.wait(DEADLINE)
                return Response(text="done")

            @app.get("/big")
            def big_sync(request: SyncRequest) -> Response:
                return Response(body=BIG)

            @app.get("/alt")
            def alt_sync(request: SyncRequest) -> Response:
                return Response(text="own", headers={"Alt-Svc": OWN_ALT_SVC})

            @app.post("/echo")
            def echo_sync(request: SyncRequest) -> Response:
                return Response(body=request.read())

            @app.websocket("/ws")
            def ws_sync(request: SyncRequest) -> None:
                ws = request.websocket()
                ws.send_text(str(request.listener))
                for message in ws:
                    ws.send_text(f"echo:{message.data}")

        else:

            @app.get("/who")
            async def who_async(request: AsyncRequest) -> Response:
                return who(request)

            @app.get("/slow")
            async def slow_async(request: AsyncRequest) -> Response:
                self.entered.set()
                while not self.release.is_set():
                    await asyncio.sleep(0.01)
                return Response(text="done")

            @app.get("/big")
            async def big_async(request: AsyncRequest) -> Response:
                return Response(body=BIG)

            @app.get("/alt")
            async def alt_async(request: AsyncRequest) -> Response:
                return Response(text="own", headers={"Alt-Svc": OWN_ALT_SVC})

            @app.post("/echo")
            async def echo_async(request: AsyncRequest) -> Response:
                return Response(body=await request.read())

            @app.websocket("/ws")
            async def ws_async(request: AsyncRequest) -> None:
                ws = await request.websocket()
                await ws.send_text(str(request.listener))
                async for message in ws:
                    await ws.send_text(f"echo:{message.data}")

    def call(self, method: str, *args: Any, **kwargs: Any) -> Any:
        """``server.method(...)``: awaited on the server's loop for an AsyncServer."""
        if self._loop is None:
            return getattr(self.server, method)(*args, **kwargs)

        async def run() -> Any:
            result = getattr(self.server, method)(*args, **kwargs)
            assert asyncio.iscoroutine(result), f"AsyncServer.{method} must be awaited"
            return await result

        return asyncio.run_coroutine_threadsafe(run(), self._loop).result(DEADLINE)

    def start_adopted(self, name: str = "cloud", **kwargs: Any) -> Listener:
        listener = self.call("start_adopted_listener", AdoptedListenConfig(name=name, **kwargs))
        assert isinstance(listener, Listener)
        return listener

    def stop_adopted(self, listener: Listener, **kwargs: Any) -> None:
        self.call("stop_adopted_listener", listener, **kwargs)

    def adopt(self, listener: Any, sock: Any, **kwargs: Any) -> None:
        """Hand ``sock`` over as a connection of ``listener``; whatever goes wrong, it is left alone."""
        if self.carrier == SOCKET:
            assert self.call("adopt_connection", listener, sock, **kwargs) is None
        elif self._loop is None:
            stream = self.server.adopt_stream(listener, **kwargs)
            assert type(stream) is SyncAdoptedStream
            SyncRelay(stream, socket.socket(fileno=sock.detach()))
        else:

            async def connect() -> None:
                stream = await self.server.adopt_stream(listener, **kwargs)
                assert type(stream) is AsyncAdoptedStream
                own = socket.socket(fileno=sock.detach())
                own.setblocking(False)
                # The stream is a protocol like any other: the event loop's socket transport carries the bytes.
                await asyncio.get_running_loop().create_connection(lambda: stream, sock=own)

            asyncio.run_coroutine_threadsafe(connect(), self._loop).result(DEADLINE)

    def connect(self, listener: Listener, remote_address: Any = PEER) -> socket.socket:
        """A connection of ``listener``: the application's end of a socket pair whose other end the server has."""
        ours, theirs = socket.socketpair()
        ours.settimeout(DEADLINE)
        if os.path.isdir("/proc/self/fd"):
            self.adopted.add(socket_id(theirs))
        try:
            self.adopt(listener, theirs, remote_address=remote_address)
        except BaseException:
            ours.close()
            theirs.close()
            raise
        assert theirs.fileno() == -1, "the adopted socket is the server's (or the bridge's): detached"
        return ours

    @property
    def port(self) -> int:
        return int(self.server.addresses[0].port)

    def close(self) -> None:
        self.release.set()
        try:
            self.call("stop")
        finally:
            if self._loop is not None:
                self._loop.call_soon_threadsafe(self._loop.stop)
                self._thread.join(DEADLINE)
                self._loop.close()


class SyncRelay:
    """What an application does with a SyncAdoptedStream: one thread per direction between it and the peer's socket."""

    def __init__(self, stream: SyncAdoptedStream, sock: socket.socket) -> None:
        self.stream = stream
        self.sock = sock
        self._up = threading.Thread(target=self._to_server, daemon=True)
        self._up.start()
        threading.Thread(target=self._to_peer, daemon=True).start()

    def _to_server(self) -> None:
        try:
            while data := self.sock.recv(65536):
                self.stream.write(data)
            self.stream.write_eof()
        except OSError:  # the peer is gone, or the connection has ended (BrokenPipeError)
            self.stream.close()

    def _to_peer(self) -> None:
        try:
            while data := self.stream.read():
                self.sock.sendall(data)
        except OSError:  # the peer is gone, or the server gave the response up (ConnectionResetError)
            pass
        finally:
            self.stream.close()
            with contextlib.suppress(OSError):
                self.sock.shutdown(socket.SHUT_RDWR)  # ends the recv() of the other thread
            self._up.join(DEADLINE)
            self.sock.close()


def _running(request: pytest.FixtureRequest) -> Iterator[Callable[..., Running]]:
    made: list[Running] = []

    def make(**config: Any) -> Running:
        server = Running(*request.param, **config)
        made.append(server)
        server.call("start")
        return server

    yield make
    for server in made:
        server.close()


@pytest.fixture(params=CARRIED)
def running(request: pytest.FixtureRequest) -> Iterator[Callable[..., Running]]:
    """Servers of one form and mode whose adopted connections are sockets, and then streams."""
    yield from _running(request)


@pytest.fixture(params=FORMS)
def running_sockets(request: pytest.FixtureRequest) -> Iterator[Callable[..., Running]]:
    """The same for tests of what only a socket has: its descriptor, its kind, its state."""
    yield from _running(request)


class SocketConnection(http.client.HTTPConnection):
    """HTTP/1.1 over a socket that is connected already."""

    def __init__(self, sock: socket.socket) -> None:
        super().__init__("localhost", timeout=DEADLINE)
        self.sock = sock

    def connect(self) -> None:
        raise AssertionError("the server closed the connection")


def get(conn: http.client.HTTPConnection, target: str = "/who", headers: dict[str, str] | None = None) -> Any:
    conn.request("GET", target, headers=headers or {})
    response = conn.getresponse()
    body = response.read()
    assert response.status == 200, (response.status, body)
    return json.loads(body) if target == "/who" else body


def sock_get(sock: socket.socket, target: str = "/who", headers: dict[str, str] | None = None) -> Any:
    conn = SocketConnection(sock)
    try:
        return get(conn, target, headers)
    finally:
        conn.close()


def tcp_get(server: Running, target: str = "/who", headers: dict[str, str] | None = None) -> Any:
    conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=DEADLINE)
    try:
        return get(conn, target, headers)
    finally:
        conn.close()


def client_context(pki: Any, *, alpn: tuple[str, ...] = ("http/1.1",), cert: bool = False) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=str(pki.ca))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_alpn_protocols(list(alpn))
    if cert:
        ctx.load_cert_chain(str(pki.client_cert), str(pki.client_key))
    return ctx


def wait_until(check: Callable[[], bool]) -> None:
    deadline = time.monotonic() + DEADLINE
    while not check():
        assert time.monotonic() < deadline, "condition not met in time"
        time.sleep(0.01)


def closed_by_peer(sock: socket.socket, within: float) -> bool:
    """The server closed the connection: nothing more to read, in time."""
    sock.settimeout(within)
    try:
        while True:
            if sock.recv(65536) == b"":
                return True
    except TimeoutError:
        return False
    except (ConnectionError, ssl.SSLError):
        return True


def socket_id(sock: socket.socket) -> str:
    """What names the socket itself, whichever descriptor refers to it (``socket:[inode]``)."""
    return os.readlink(f"/proc/self/fd/{sock.fileno()}")


def still_open(sockets: set[str]) -> set[str]:
    """Those of ``sockets`` that some descriptor of this process still refers to.

    Counting all descriptors would not do: other tests' engines and event
    loops close theirs whenever the garbage collector comes to them.
    """
    found = set()
    for fd in os.listdir("/proc/self/fd"):
        with contextlib.suppress(OSError):  # closed meanwhile
            found.add(os.readlink(f"/proc/self/fd/{fd}"))
    return sockets & found


needs_proc = pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="looks for the sockets in /proc")


def usable(a: socket.socket, b: socket.socket) -> bool:
    """Both ends of a pair are still open and connected to each other."""
    a.sendall(b"ping")
    b.settimeout(DEADLINE)
    return b.recv(4) == b"ping"


# ------------------------------------------------------------ serving and identity
def test_serves_adopted_and_tcp_side_by_side(running: Callable[..., Running]) -> None:
    server = running()
    assert server.server.adopted_listeners == ()
    listener = server.start_adopted("cloud")
    assert listener.kind is ListenerKind.ADOPTED
    assert (listener.name, listener.path, str(listener)) == ("cloud", None, "adopted:cloud")
    assert server.server.adopted_listeners == (listener,)
    assert server.server.unix_listeners == ()

    seen = sock_get(server.connect(listener))
    assert seen["kind"] == "adopted" and seen["kind_is_member"]
    assert (seen["name"], seen["str"]) == ("cloud", "adopted:cloud")
    assert seen["index"] == 0  # request.listener is the object that start_adopted_listener() returned
    assert seen["remote"] == [PEER, 0]
    assert seen["client_ip"] == PEER
    assert (seen["version"], seen["secure"], seen["alpn"]) == ("HTTP/1.1", False, None)

    over_tcp = tcp_get(server)
    assert (over_tcp["kind"], over_tcp["name"], over_tcp["index"]) == ("ip", None, None)
    assert over_tcp["remote"][0] == "127.0.0.1"


def test_keepalive_bodies_and_two_listeners(running: Callable[..., Running]) -> None:
    server = running()
    first, second = server.start_adopted("one"), server.start_adopted("two")
    assert server.server.adopted_listeners == (first, second)
    conn = SocketConnection(server.connect(second, "198.51.100.1"))
    try:
        assert [get(conn)["index"] for _ in range(3)] == [1, 1, 1]
        conn.request("POST", "/echo", body=BIG)
        response = conn.getresponse()
        assert response.read() == BIG
        assert get(conn, "/big") == BIG
    finally:
        conn.close()
    assert sock_get(server.connect(first))["name"] == "one"
    wait_until(lambda: server.server.connection_count == 0)


def test_concurrent_adoptions(running: Callable[..., Running]) -> None:
    server = running()
    listener = server.start_adopted()
    results: list[Any] = []

    def one(i: int) -> None:
        results.append(sock_get(server.connect(listener, f"203.0.113.{i + 1}"))["remote"][0])

    threads = [threading.Thread(target=one, args=(i,)) for i in range(32)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(DEADLINE)
    assert sorted(results) == sorted(f"203.0.113.{i + 1}" for i in range(32))


@pytest.mark.parametrize(
    ("declared", "host", "client_ip"),
    [
        (ipaddress.IPv4Address("192.0.2.9"), "192.0.2.9", "192.0.2.9"),
        (ipaddress.IPv6Address("2001:db8::9"), "2001:db8::9", "2001:db8::9"),
        ("2001:DB8:0::9", "2001:db8::9", "2001:db8::9"),
        # As a dual-stack TCP listener reports an IPv4 peer: mapped for the peer, IPv4 for the client.
        ("::ffff:192.0.2.9", "::ffff:192.0.2.9", "192.0.2.9"),
        (ipaddress.IPv6Address("::ffff:192.0.2.9"), "::ffff:192.0.2.9", "192.0.2.9"),
        ("127.0.0.1", "127.0.0.1", "127.0.0.1"),
    ],
)
def test_declared_address_forms(running: Callable[..., Running], declared: Any, host: str, client_ip: str) -> None:
    server = running()
    listener = server.start_adopted()
    seen = sock_get(server.connect(listener, declared))
    assert seen["remote"] == [host, 0]
    assert seen["client_ip"] == client_ip


def test_zone_of_a_link_local_address(running: Callable[..., Running]) -> None:
    """As for a TCP peer: the zone stays with the peer's address, and the client's has none."""
    server = running()
    listener = server.start_adopted()
    index, name = socket.if_nameindex()[0]
    for zone in (name, str(index)):
        seen = sock_get(server.connect(listener, f"fe80::1%{zone}"))
        assert seen["remote"] == [f"fe80::1%{name}", 0]
        assert seen["client_ip"] == "fe80::1"
    seen = sock_get(server.connect(listener, ipaddress.IPv6Address(f"fe80::2%{name}")))
    assert seen["remote"] == [f"fe80::2%{name}", 0]


def test_headers_do_not_change_the_listener_or_the_peer(running: Callable[..., Running]) -> None:
    server = running()
    listener = server.start_adopted()
    seen = sock_get(server.connect(listener), headers={"X-Forwarded-For": "198.51.100.77", "Forwarded": "for=1.2.3.4"})
    assert (seen["kind"], seen["remote"], seen["client_ip"]) == ("adopted", [PEER, 0], PEER)


def test_declared_address_is_the_connected_peer_for_trusted_proxies(running: Callable[..., Running]) -> None:
    server = running(trusted_proxies=["203.0.113.0/24"])
    listener = server.start_adopted()
    forwarded = {"X-Forwarded-For": "198.51.100.77"}
    seen = sock_get(server.connect(listener, "203.0.113.7"), headers=forwarded)
    assert (seen["remote"], seen["client_ip"]) == (["203.0.113.7", 0], "198.51.100.77")
    # The same headers from a peer that is no trusted proxy are not believed.
    seen = sock_get(server.connect(listener, "192.0.2.1"), headers=forwarded)
    assert (seen["remote"], seen["client_ip"]) == (["192.0.2.1", 0], "192.0.2.1")


def test_http2_prior_knowledge_and_http1_only(running: Callable[..., Running]) -> None:
    server = running()
    listener = server.start_adopted()
    with server.connect(listener) as s:
        s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + b"\x00\x00\x00\x04\x00\x00\x00\x00\x00")
        frame = s.recv(9)
        assert frame[3] == 4  # the server's SETTINGS
    only_h1 = running(http2=HTTP2Config(cleartext=False))
    assert sock_get(only_h1.connect(only_h1.start_adopted()))["version"] == "HTTP/1.1"


def test_an_internet_socket_is_adopted_as_well(running_sockets: Callable[..., Running]) -> None:
    """Any connected stream socket: the declared address is the peer, not the socket's own."""
    server = running_sockets()
    listener = server.start_adopted()
    for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        with socket.socket(family, socket.SOCK_STREAM) as accepting:
            try:
                accepting.bind((host, 0))
            except OSError:
                assert family == socket.AF_INET6  # a machine without IPv6
                continue
            accepting.listen()
            ours = socket.create_connection(accepting.getsockname()[:2], timeout=DEADLINE)
            theirs, _ = accepting.accept()
        server.adopt(listener, theirs, remote_address="198.51.100.5")
        assert theirs.fileno() == -1
        seen = sock_get(ours)
        assert (seen["kind"], seen["remote"], seen["client_ip"]) == ("adopted", ["198.51.100.5", 0], "198.51.100.5")


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
@pytest.mark.parametrize("secure", [False, True])
def test_file_response(tmp_path: Path, pki: Any, mode: ExecutionMode, secure: bool) -> None:
    data = os.urandom(3 * 1024 * 1024 + 17)
    source = tmp_path / "blob.bin"
    source.write_bytes(data)
    app = Application()
    if mode is ExecutionMode.THREADED:

        @app.get("/file")
        def file_sync(request: SyncRequest) -> FileResponse:
            return FileResponse(source)

    else:

        @app.get("/file")
        async def file_async(request: AsyncRequest) -> FileResponse:
            return FileResponse(source)

    server = SyncServer(app, ServerConfig(listen=(ListenConfig(port=0),), execution=ExecutionConfig(mode=mode)))
    server.start()
    try:
        listener = server.start_adopted_listener(
            AdoptedListenConfig(name="files", tls=pki.server_tls() if secure else None)
        )
        ours, theirs = socket.socketpair()
        ours.settimeout(DEADLINE)
        server.adopt_connection(listener, theirs, remote_address=PEER)
        if secure:
            ours = client_context(pki).wrap_socket(ours, server_hostname="localhost")
        assert sock_get(ours, "/file") == data
    finally:
        server.stop()


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
@pytest.mark.parametrize("secure", [False, True])
def test_static_files(tmp_path: Path, pki: Any, mode: ExecutionMode, secure: bool) -> None:
    """add_static(): found by the native threads in AUTO mode, sent over the socket pair (sendfile() or TLS)."""
    data = os.urandom(2 * 1024 * 1024 + 5)
    (tmp_path / "blob.bin").write_bytes(data)
    (tmp_path / "small.txt").write_text("small")
    app = Application()
    app.add_static("/static", tmp_path)
    server = SyncServer(app, ServerConfig(listen=(ListenConfig(port=0),), execution=ExecutionConfig(mode=mode)))
    server.start()
    try:
        listener = server.start_adopted_listener(
            AdoptedListenConfig(name="files", tls=pki.server_tls() if secure else None)
        )
        ours, theirs = socket.socketpair()
        ours.settimeout(DEADLINE)
        server.adopt_connection(listener, theirs, remote_address=PEER)
        if secure:
            ours = client_context(pki).wrap_socket(ours, server_hostname="localhost")
        conn = SocketConnection(ours)
        try:  # one connection, kept alive: a file, a miss, a range and the file again
            assert get(conn, "/static/small.txt") == b"small"
            conn.request("GET", "/static/none.txt")
            missing = conn.getresponse()
            missing.read()
            assert missing.status == 404
            assert get(conn, "/static/blob.bin") == data
            conn.request("GET", "/static/blob.bin", headers={"Range": "bytes=1048570-1048589"})
            part = conn.getresponse()
            assert (part.status, part.read()) == (206, data[1048570:1048590])
            assert get(conn, "/static/blob.bin") == data
        finally:
            conn.close()
    finally:
        server.stop()


# ------------------------------------------------------------ TLS
def tls_connect(
    server: Running, listener: Listener, pki: Any, *, hostname: str = "localhost", **context: Any
) -> ssl.SSLSocket:
    raw = server.connect(listener)
    try:
        return client_context(pki, **context).wrap_socket(raw, server_hostname=hostname)
    except BaseException:
        raw.close()
        raise


def test_tls_is_ended_by_the_server(running: Callable[..., Running], pki: Any) -> None:
    server = running()
    listener = server.start_adopted("cloud", tls=pki.server_tls())
    plain = server.start_adopted("plain")
    tls = tls_connect(server, listener, pki, alpn=("http/1.1",))
    assert tls.selected_alpn_protocol() == "http/1.1"
    assert tls.version() in ("TLSv1.2", "TLSv1.3")
    seen = sock_get(tls)
    assert (seen["kind"], seen["index"], seen["remote"]) == ("adopted", 0, [PEER, 0])
    assert (seen["version"], seen["secure"], seen["alpn"], seen["sni"]) == ("HTTP/1.1", True, "http/1.1", "localhost")
    assert not seen["client_cert"]
    # A client that offers both gets HTTP/2, as on a TLS listener on TCP.
    with tls_connect(server, listener, pki, alpn=("h2", "http/1.1")) as both:
        assert both.selected_alpn_protocol() == "h2"
    # The other listener of the same server stays plaintext.
    assert sock_get(server.connect(plain))["secure"] is False


def h2_get(tls: ssl.SSLSocket, path: str = "/who") -> tuple[list[tuple[str, str]], bytes]:
    """The headers and the body of one HTTP/2 response on a connection made for it."""
    h2_connection = pytest.importorskip("h2.connection")
    h2_events = pytest.importorskip("h2.events")
    conn = h2_connection.H2Connection()
    conn.initiate_connection()
    conn.send_headers(
        1,
        [(":method", "GET"), (":path", path), (":scheme", "https"), (":authority", "localhost")],
        end_stream=True,
    )
    tls.sendall(conn.data_to_send())
    headers: list[tuple[str, str]] = []
    body, ended = b"", False
    while not ended:
        data = tls.recv(65536)
        assert data, "connection closed before the response"
        for event in conn.receive_data(data):
            if isinstance(event, h2_events.ResponseReceived):
                headers = [(_text(k), _text(v)) for k, v in event.headers]
            elif isinstance(event, h2_events.DataReceived):
                body += event.data
                conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            elif isinstance(event, h2_events.StreamEnded):
                ended = True
        tls.sendall(conn.data_to_send())
    assert (":status", "200") in headers, headers
    return headers, body


def _text(value: str | bytes) -> str:
    return value.decode("latin-1") if isinstance(value, bytes) else value


def test_http2_over_tls(running: Callable[..., Running], pki: Any) -> None:
    server = running()
    listener = server.start_adopted("cloud", tls=pki.server_tls())
    with tls_connect(server, listener, pki, alpn=("h2",)) as tls:
        assert tls.selected_alpn_protocol() == "h2"
        _, body = h2_get(tls)
    seen = json.loads(body)
    assert (seen["version"], seen["alpn"], seen["kind"], seen["remote"]) == ("HTTP/2", "h2", "adopted", [PEER, 0])
    assert seen["index"] == 0


def alt_svc_of(conn: http.client.HTTPConnection, target: str = "/who") -> list[str]:
    conn.request("GET", target)
    response = conn.getresponse()
    response.read()
    assert response.status == 200
    return response.headers.get_all("Alt-Svc") or []


def test_http3_is_not_advertised_on_adopted_connections(running: Callable[..., Running], pki: Any) -> None:
    """The client reached another host and port (the relay's): the UDP port of this server means nothing to it."""
    server = running(listen=(ListenConfig(host="127.0.0.1", port=0, tls=pki.server_tls(), http3=True),))
    advertised = [f'h3=":{server.port}"; ma=86400']
    cloud = server.start_adopted("cloud", tls=pki.server_tls())
    plain = server.start_adopted("plain")

    def tcp() -> http.client.HTTPSConnection:
        return http.client.HTTPSConnection("localhost", server.port, timeout=DEADLINE, context=client_context(pki))

    # A TCP connection of the same server is told, before and after: HTTP/1.1 and HTTP/2.
    for _ in range(2):
        conn = tcp()
        assert alt_svc_of(conn) == advertised
        assert alt_svc_of(conn, "/alt") == [OWN_ALT_SVC]
        conn.close()
        raw = socket.create_connection(("127.0.0.1", server.port), timeout=DEADLINE)
        with client_context(pki, alpn=("h2",)).wrap_socket(raw, server_hostname="localhost") as tls:
            assert [v for k, v in h2_get(tls)[0] if k == "alt-svc"] == advertised

        # HTTP/1.1 over an adopted TLS connection and a plaintext one, kept alive.
        for sock in (tls_connect(server, cloud, pki), server.connect(plain)):
            conn = SocketConnection(sock)
            assert alt_svc_of(conn) == []
            assert alt_svc_of(conn, "/alt") == [OWN_ALT_SVC]  # what the handler says itself is its business
            assert alt_svc_of(conn) == []
            conn.close()
        # HTTP/2.
        with tls_connect(server, cloud, pki, alpn=("h2",)) as tls:
            assert [v for k, v in h2_get(tls)[0] if k == "alt-svc"] == []
        with tls_connect(server, cloud, pki, alpn=("h2",)) as tls:
            headers, body = h2_get(tls, "/alt")
            assert ([v for k, v in headers if k == "alt-svc"], body) == ([OWN_ALT_SVC], b"own")


def test_http1_disabled_serves_http2_only(running: Callable[..., Running], pki: Any) -> None:
    server = running(http1=HTTP1Config(enabled=False))
    listener = server.start_adopted("cloud", tls=pki.server_tls())
    with tls_connect(server, listener, pki, alpn=("h2", "http/1.1")) as tls:
        assert tls.selected_alpn_protocol() == "h2"


def test_client_certificates(running: Callable[..., Running], pki: Any) -> None:
    server = running()
    required = server.start_adopted("mtls", tls=pki.server_tls(client_auth=ClientAuth.REQUIRED))
    seen = sock_get(tls_connect(server, required, pki, cert=True))
    assert seen["client_cert"] is True and seen["name"] == "mtls"
    # Without one the handshake fails (TLS 1.3 reports it on the first read).
    with pytest.raises((ssl.SSLError, ConnectionError, http.client.HTTPException)):
        sock_get(tls_connect(server, required, pki))
    optional = server.start_adopted("optional", tls=pki.server_tls(client_auth=ClientAuth.OPTIONAL))
    assert sock_get(tls_connect(server, optional, pki))["client_cert"] is False
    assert sock_get(tls_connect(server, optional, pki, cert=True))["client_cert"] is True


def test_plaintext_on_a_tls_listener_is_no_request(running: Callable[..., Running], pki: Any) -> None:
    server = running()
    listener = server.start_adopted("cloud", tls=pki.server_tls())
    with server.connect(listener) as raw:
        raw.sendall(b"GET /who HTTP/1.1\r\nHost: x\r\n\r\n")
        assert closed_by_peer(raw, DEADLINE)
    assert sock_get(tls_connect(server, listener, pki))["secure"] is True


def test_handshake_timeout(running: Callable[..., Running], pki: Any) -> None:
    server = running(timeouts=ServerTimeouts(tls_handshake=0.3))
    listener = server.start_adopted("cloud", tls=pki.server_tls())
    silent, partial = server.connect(listener), server.connect(listener)
    partial.sendall(b"\x16\x03\x01\x02\x00\x01\x00")  # the start of a ClientHello
    started = time.monotonic()
    try:
        assert closed_by_peer(silent, 5)
        assert closed_by_peer(partial, 5)
        assert 0.2 < time.monotonic() - started < 5
    finally:
        silent.close()
        partial.close()
    assert sock_get(tls_connect(server, listener, pki))["secure"] is True
    wait_until(lambda: server.server.connection_count == 0)


# ------------------------------------------------------------ the peer goes away
@needs_proc
@pytest.mark.parametrize("secure", [False, True])
def test_peer_closes_at_every_stage(running: Callable[..., Running], pki: Any, secure: bool) -> None:
    server = running()
    listener = server.start_adopted("cloud", tls=pki.server_tls() if secure else None)
    assert sock_get(wrapped(server, listener, pki, secure))["kind"] == "adopted"  # everything is warm
    wait_until(lambda: server.server.connection_count == 0)

    # Before a byte, and (TLS) in the middle of the handshake.
    server.connect(listener).close()
    with server.connect(listener) as s:
        s.sendall(b"\x16\x03\x01\x02\x00\x01\x00" if secure else b"GET /wh")
    # In the middle of the request head and of a request body.
    with wrapped(server, listener, pki, secure) as s:
        s.sendall(b"GET /who HTTP/1.1\r\nHost: x\r\nX-Half")
    with wrapped(server, listener, pki, secure) as s:
        s.sendall(b"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 100000\r\n\r\n" + b"x" * 1000)
    # While the handler runs.
    s = wrapped(server, listener, pki, secure)
    s.sendall(b"GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
    assert server.entered.wait(DEADLINE)
    s.close()
    server.release.set()
    # In the middle of a response that the socket could not take at once.
    s = wrapped(server, listener, pki, secure)
    s.sendall(b"GET /big HTTP/1.1\r\nHost: x\r\n\r\n")
    assert s.recv(1000)
    s.close()

    wait_until(lambda: server.server.connection_count == 0)
    wait_until(lambda: not still_open(server.adopted))  # the server closed its end of every one
    assert server.adopted
    assert sock_get(wrapped(server, listener, pki, secure))["kind"] == "adopted"
    assert tcp_get(server)["kind"] == "ip"


def wrapped(server: Running, listener: Listener, pki: Any, secure: bool) -> socket.socket:
    return tls_connect(server, listener, pki) if secure else server.connect(listener)


def test_half_close_gets_the_whole_response(running: Callable[..., Running]) -> None:
    """EOF from the application's end after the request, as a TCP client's FIN: the response still comes."""
    server = running()
    listener = server.start_adopted()
    with server.connect(listener) as s:
        s.sendall(b"GET /big HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        s.shutdown(socket.SHUT_WR)
        data = b""
        while chunk := s.recv(1 << 20):
            data += chunk
    assert data.startswith(b"HTTP/1.1 200")
    assert data.endswith(BIG[-1000:]) and len(data) > len(BIG)


def test_backpressure_through_the_socket_pair(running: Callable[..., Running]) -> None:
    """The kernel's buffers are the only coupling: a response waits for the application to read its end."""
    server = running()
    listener = server.start_adopted()
    with server.connect(listener) as s:
        s.sendall(b"GET /big HTTP/1.1\r\nHost: x\r\n\r\n")
        time.sleep(0.3)  # nobody reads: the server cannot have written 4 MiB into a socket pair
        conn = SocketConnection(s)
        response = http.client.HTTPResponse(s, method="GET")
        response.begin()
        assert response.read() == BIG
        assert get(conn)["kind"] == "adopted"  # and the connection is fine afterwards


class Channel:
    """A tunnel channel as the documentation's pump expects it: chunks in memory, not a socket."""

    def __init__(self, ip_address: str) -> None:
        self.ip_address = ip_address
        self.from_client: asyncio.Queue[bytes] = asyncio.Queue()
        self.to_client = bytearray()

    async def read(self) -> bytes:
        return await self.from_client.get()

    async def write(self, data: bytes) -> None:
        self.to_client += data


async def serve_channel(server: AsyncServer, cloud: Listener, channel: Channel) -> None:
    """The pump of docs/server.md ("Bridging a channel"), as it is printed there."""
    ours, theirs = socket.socketpair()
    try:
        await server.adopt_connection(cloud, theirs, remote_address=channel.ip_address)
    except BaseException:
        ours.close()
        theirs.close()  # not adopted: both ends are still ours
        raise
    reader, writer = await asyncio.open_connection(sock=ours)

    async def to_server() -> None:
        while data := await channel.read():
            writer.write(data)
            await writer.drain()  # waits while the server is not reading
        writer.write_eof()  # the client is done sending; the server may still answer

    upstream = asyncio.create_task(to_server())
    try:
        while data := await reader.read(65536):  # b"": the server closed the connection
            await channel.write(data)
    finally:
        upstream.cancel()
        writer.close()


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
async def test_documented_channel_pump(mode: ExecutionMode) -> None:
    app = Application()
    if mode is ExecutionMode.THREADED:

        @app.post("/echo")
        def echo_sync(request: SyncRequest) -> Response:
            return Response(body=request.read(), headers={"X-Client": str(request.client_ip)})

    else:

        @app.post("/echo")
        async def echo_async(request: AsyncRequest) -> Response:
            return Response(body=await request.read(), headers={"X-Client": str(request.client_ip)})

    config = ServerConfig(listen=(ListenConfig(port=0),), execution=ExecutionConfig(mode=mode))
    server = AsyncServer(app, config)
    await server.start()
    try:
        cloud = await server.start_adopted_listener(AdoptedListenConfig(name="cloud"))
        channel = Channel("203.0.113.7")
        pump = asyncio.create_task(serve_channel(server, cloud, channel))
        head = f"POST /echo HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {len(BIG)}\r\n\r\n"
        channel.from_client.put_nowait(head.encode())
        for start in range(0, len(BIG), 100_000):
            channel.from_client.put_nowait(BIG[start : start + 100_000])
        channel.from_client.put_nowait(b"")  # the end of the channel
        await asyncio.wait_for(pump, DEADLINE)  # the server answered and closed: the pump is done
        response = bytes(channel.to_client)
        assert response.startswith(b"HTTP/1.1 200")
        assert b"x-client: 203.0.113.7" in response.lower()
        assert response.endswith(BIG) and len(response) > len(BIG)

        # A listener that stopped: the pump raises, and it has closed both ends itself.
        await server.stop_adopted_listener(cloud)
        with pytest.raises(RuntimeError, match="not a running adopted listener"):
            await serve_channel(server, cloud, Channel("203.0.113.7"))
    finally:
        await server.stop()


# ------------------------------------------------------------ ownership of the socket
def test_refused_arguments_leave_the_socket_alone(running_sockets: Callable[..., Running], tmp_path: Path) -> None:
    server = running_sockets()
    listener = server.start_adopted()
    equal = Listener(kind=ListenerKind.ADOPTED, name="cloud")  # not the one that the server returned
    ours, theirs = socket.socketpair()
    try:
        cases: list[tuple[type[Exception], str, Any, Any, Any]] = [
            (TypeError, "remote_address must be", listener, theirs, None),
            (TypeError, "remote_address must be", listener, theirs, 3232235777),
            (TypeError, "remote_address must be", listener, theirs, b"192.0.2.1"),
            (ValueError, "IP address", listener, theirs, "cloud.example"),
            (ValueError, "IP address", listener, theirs, "192.0.2.1:443"),
            (ValueError, "IP address", listener, theirs, ""),
            (ValueError, "unspecified", listener, theirs, "::"),
            (ValueError, "unspecified", listener, theirs, "0.0.0.0"),
            (ValueError, "unspecified", listener, theirs, ipaddress.IPv6Address("::")),
            (ValueError, "unspecified", listener, theirs, "::ffff:0.0.0.0"),
            (TypeError, "takes a socket.socket", listener, theirs.fileno(), PEER),
            (TypeError, "takes a socket.socket", listener, None, PEER),
            (TypeError, "takes a Listener", "cloud", theirs, PEER),
            (TypeError, "takes a Listener", None, theirs, PEER),
            (RuntimeError, "not an adopted listener", IP_LISTENER, theirs, PEER),
            (RuntimeError, "not a running adopted listener", equal, theirs, PEER),
        ]
        for error, match, which, sock, address in cases:
            with pytest.raises(error, match=match):
                server.adopt(which, sock, remote_address=address)
            assert theirs.fileno() != -1
        with pytest.raises(TypeError):
            server.call("adopt_connection", listener, theirs)  # the address is required
        with pytest.raises(TypeError):
            server.call("adopt_connection", listener, theirs, PEER)  # and named
        assert usable(ours, theirs) and usable(theirs, ours)
        # After all of that the very same socket is adopted and served.
        server.adopt(listener, theirs, remote_address=PEER)
        assert theirs.fileno() == -1
        ours.settimeout(DEADLINE)
        assert sock_get(ours)["remote"] == [PEER, 0]
    finally:
        ours.close()
        theirs.close()


@pytest.fixture
def sock_dir() -> Iterator[Path]:
    """A short directory: a socket path has room for about 100 bytes only."""
    path = Path(tempfile.mkdtemp(prefix="wh-"))
    yield path
    shutil.rmtree(path, ignore_errors=True)


def test_sockets_that_are_no_connection(running_sockets: Callable[..., Running], sock_dir: Path) -> None:
    server = running_sockets()
    listener = server.start_adopted()
    datagram_a, datagram_b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    unconnected = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    unconnected_tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.connect(("127.0.0.1", 9))
    listening = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listening.bind(("127.0.0.1", 0))
    listening.listen()
    listening_unix = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listening_unix.bind(str(sock_dir / "l.sock"))
    listening_unix.listen()
    closed = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    closed.close()
    try:
        for sock, match in (
            (datagram_a, "stream socket"),
            (udp, "stream socket"),
            (unconnected, "not connected"),
            (unconnected_tcp, "not connected"),
            (listening, "listening"),
            (listening_unix, "listening"),
            (closed, "closed"),
        ):
            with pytest.raises(ValueError, match=match):
                server.adopt(listener, sock, remote_address=PEER)
            assert (sock.fileno() == -1) is (sock is closed)
        assert usable(datagram_a, datagram_b)
        listening.settimeout(0.05)
        with pytest.raises(TimeoutError):
            listening.accept()  # still listening, still ours
    finally:
        for sock in (datagram_a, datagram_b, unconnected, unconnected_tcp, udp, listening, listening_unix):
            sock.close()


def test_listener_of_another_kind_or_server(running: Callable[..., Running], sock_dir: Path) -> None:
    server, other = running(), running()
    listener = server.start_adopted("cloud")
    twin = other.start_adopted("cloud")  # equal, and not the same listener
    assert twin == listener and twin is not listener
    ours, theirs = socket.socketpair()
    try:
        with pytest.raises(RuntimeError, match="not a running adopted listener"):
            server.adopt(twin, theirs, remote_address=PEER)
        if hasattr(socket, "AF_UNIX"):
            unix = server.call("start_unix_listener", UnixListenConfig(path=sock_dir / "a.sock"))
            with pytest.raises(RuntimeError, match="not an adopted listener"):
                server.adopt(unix, theirs, remote_address=PEER)
            # Neither stops what it is not: no error, nothing stopped.
            server.stop_adopted(unix)
            server.call("stop_unix_listener", listener)
            assert server.server.unix_listeners == (unix,)
        server.stop_adopted(twin)
        assert server.server.adopted_listeners == (listener,)
        assert other.server.adopted_listeners == (twin,)
        assert usable(ours, theirs)
    finally:
        ours.close()
        theirs.close()


def test_stopped_listener_and_stopped_server_leave_the_socket_alone(running: Callable[..., Running]) -> None:
    server = running()
    listener, kept = server.start_adopted("gone"), server.start_adopted("kept")
    server.stop_adopted(listener)
    server.stop_adopted(listener)  # stopped already: nothing to do
    assert server.server.adopted_listeners == (kept,)
    ours, theirs = socket.socketpair()
    try:
        with pytest.raises(RuntimeError, match="not a running adopted listener"):
            server.adopt(listener, theirs, remote_address=PEER)
        assert usable(ours, theirs)
        server.call("stop")
        assert server.server.adopted_listeners == ()
        with pytest.raises(RuntimeError, match=r"not a running adopted listener|server is not running"):
            server.adopt(kept, theirs, remote_address=PEER)
        server.stop_adopted(kept)
        assert usable(ours, theirs)
        # A restarted server has none of the old listeners.
        server.call("start")
        with pytest.raises(RuntimeError, match="not a running adopted listener"):
            server.adopt(kept, theirs, remote_address=PEER)
        again = server.start_adopted("kept")
        assert again is not kept
        assert sock_get(server.connect(again))["index"] == 0
        assert usable(ours, theirs)
    finally:
        ours.close()
        theirs.close()


@needs_proc
def test_no_descriptor_is_left_or_closed_twice(running: Callable[..., Running], pki: Any) -> None:
    server = running(limits=ServerLimits(max_connections_per_client=2))
    plain, secure = server.start_adopted("plain"), server.start_adopted("tls", tls=pki.server_tls())
    assert sock_get(server.connect(plain))["kind"] == "adopted"
    assert sock_get(tls_connect(server, secure, pki))["kind"] == "adopted"
    wait_until(lambda: server.server.connection_count == 0)
    # A descriptor that the server closed a second time would be one of these by then: they take the
    # numbers that it has just given back.
    canaries: list[int] = []
    for i in range(20):
        assert sock_get(server.connect(plain, "198.51.100.1"))["kind"] == "adopted"
        # A new client in each round: connection_count leaves out connections in the TLS handshake, so those
        # of the round before may still take the places of theirs.
        client = f"203.0.113.{100 + i}"
        held = [server.connect(plain, client), server.connect(secure, client)]  # two of one client
        refused = server.connect(plain, client)  # the limit closes it at once
        assert closed_by_peer(refused, DEADLINE)
        refused.close()
        canaries += [os.open(os.devnull, os.O_RDONLY) for _ in range(2)]
        for s in held:
            # Until the server has let go of it: the client's two places are free for the next round.
            s.shutdown(socket.SHUT_WR)
            assert closed_by_peer(s, DEADLINE)
            s.close()
        wait_until(lambda: server.server.connection_count == 0)
        canaries += [os.open(os.devnull, os.O_RDONLY) for _ in range(2)]
    time.sleep(0.2)
    for fd in canaries:
        assert os.fstat(fd).st_rdev == os.stat(os.devnull).st_rdev  # still open, and still what it was
        os.close(fd)
    assert server.adopted
    wait_until(lambda: not still_open(server.adopted))


@needs_proc
@pytest.mark.parametrize("what", ["listener", "server"])
def test_adoptions_racing_with_a_stop(running: Callable[..., Running], pki: Any, what: str) -> None:
    """Every socket ends in one of two ways: adopted and closed by the server, or refused and still the caller's."""
    server = running()
    warm = server.start_adopted("warm", tls=pki.server_tls())
    sock_get(tls_connect(server, warm, pki))
    server.stop_adopted(warm)
    wait_until(lambda: server.server.connection_count == 0)
    handed_over: set[str] = set()
    for round_ in range(6):
        if not server.server.running:
            server.call("start")
        listener = server.start_adopted("cloud", tls=pki.server_tls() if round_ % 2 else None)
        taken: list[socket.socket] = []
        refused: list[tuple[socket.socket, socket.socket]] = []
        errors: list[BaseException] = []
        go = threading.Event()

        def adopt_many(
            listener: Listener = listener,
            go: threading.Event = go,
            taken: list[socket.socket] = taken,
            refused: list[tuple[socket.socket, socket.socket]] = refused,
            errors: list[BaseException] = errors,
        ) -> None:
            go.wait(DEADLINE)
            failed = 0
            for i in range(250):
                ours, theirs = socket.socketpair()
                handed_over.add(socket_id(theirs))
                try:
                    server.adopt(listener, theirs, remote_address=PEER)
                except RuntimeError:
                    refused.append((ours, theirs))
                    failed += 1
                    if failed == 3:
                        return
                except BaseException as exc:
                    errors.append(exc)
                    ours.close()
                    theirs.close()
                    return
                else:
                    taken.append(ours)
                if i >= 20:
                    time.sleep(0.0003)  # still at it when the stop comes, without a thousand sockets

        threads = [threading.Thread(target=adopt_many) for _ in range(2)]
        for t in threads:
            t.start()
        go.set()
        time.sleep(0.001 * round_)
        if what == "listener":
            server.stop_adopted(listener, grace=0)
        else:
            server.call("stop")
        for t in threads:
            t.join(DEADLINE)
        assert not errors
        assert refused, "the stop came after every adoption: nothing raced"
        for ours, theirs in refused:
            assert theirs.fileno() != -1 and usable(ours, theirs)  # untouched, and not closed underneath
            ours.close()
            theirs.close()
        for ours in taken:
            assert closed_by_peer(ours, DEADLINE)  # the server closed every one it took
            ours.close()
    # Whatever became of them, no descriptor of the process refers to a socket that was handed over.
    assert handed_over
    wait_until(lambda: not still_open(handed_over))


# ------------------------------------------------------------ connection limits
def test_per_client_limit_counts_the_declared_address(running: Callable[..., Running]) -> None:
    server = running(limits=ServerLimits(max_connections_per_client=2))
    listener = server.start_adopted()
    first, second = server.connect(listener, "203.0.113.7"), server.connect(listener, "203.0.113.7")
    try:
        assert sock_get_keep(first)["remote"] == ["203.0.113.7", 0]
        assert sock_get_keep(second)["remote"] == ["203.0.113.7", 0]
        # Refused as an accepted connection is: closed at once, and no error for the caller.
        third = server.connect(listener, "203.0.113.7")
        assert closed_by_peer(third, DEADLINE)
        third.close()
        # An IPv4-mapped address is the same client; another address is another one.
        mapped = server.connect(listener, "::ffff:203.0.113.7")
        assert closed_by_peer(mapped, DEADLINE)
        mapped.close()
        assert sock_get(server.connect(listener, "203.0.113.8"))["client_ip"] == "203.0.113.8"
        # A TCP client has its own count.
        assert tcp_get(server)["kind"] == "ip"
        first.close()
        wait_until(lambda: server.server.connection_count == 1)
        assert sock_get(server.connect(listener, "203.0.113.7"))["client_ip"] == "203.0.113.7"
    finally:
        first.close()
        second.close()


def sock_get_keep(sock: socket.socket) -> Any:
    """One request on a connection that stays open."""
    sock.sendall(b"GET /who HTTP/1.1\r\nHost: x\r\n\r\n")
    data = b""
    while b"\r\n\r\n" not in data:
        data += sock.recv(65536)
    head, _, body = data.partition(b"\r\n\r\n")
    lengths = [line.split(b":")[1] for line in head.split(b"\r\n") if line.lower().startswith(b"content-length")]
    length = int(lengths[0])
    while len(body) < length:
        body += sock.recv(65536)
    return json.loads(body)


def test_trusted_proxy_address_has_no_per_client_limit(running: Callable[..., Running]) -> None:
    server = running(limits=ServerLimits(max_connections_per_client=1), trusted_proxies=["203.0.113.7"])
    listener = server.start_adopted()
    held = [server.connect(listener) for _ in range(4)]
    try:
        assert [sock_get_keep(s)["remote"][0] for s in held] == [PEER] * 4
    finally:
        for s in held:
            s.close()


def test_max_connections_counts_adopted_and_tcp_together(running: Callable[..., Running]) -> None:
    server = running(limits=ServerLimits(max_connections=2))
    listener = server.start_adopted()
    adopted = server.connect(listener)
    tcp = socket.create_connection(("127.0.0.1", server.port), timeout=DEADLINE)
    try:
        assert sock_get_keep(adopted)["kind"] == "adopted"
        assert sock_get_keep(tcp)["kind"] == "ip"
        full = server.connect(listener, "198.51.100.1")
        assert closed_by_peer(full, DEADLINE)
        full.close()
        adopted.close()
        wait_until(lambda: server.server.connection_count == 1)
        assert sock_get(server.connect(listener))["kind"] == "adopted"
    finally:
        adopted.close()
        tcp.close()


# ------------------------------------------------------------ WebSockets
def ws_frame(text: str) -> bytes:
    payload = text.encode()
    mask = os.urandom(4)
    return bytes([0x81, 0x80 | len(payload)]) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))


@pytest.mark.parametrize("secure", [False, True])
def test_websocket_ends_with_its_listener(running: Callable[..., Running], pki: Any, secure: bool) -> None:
    server = running()
    listener = server.start_adopted("cloud", tls=pki.server_tls() if secure else None)
    with wrapped(server, listener, pki, secure) as s:
        key = base64.b64encode(os.urandom(16)).decode()
        s.sendall(
            f"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
        )
        data = b""
        while b"adopted:cloud" not in data:
            data += s.recv(4096)
        assert data.startswith(b"HTTP/1.1 101")
        s.sendall(ws_frame("hello"))
        data = b""
        while b"echo:hello" not in data:
            data += s.recv(4096)
        # The session counts as the listener's connection: stopping the listener closes it (1001).
        started = time.monotonic()
        stopper = threading.Thread(target=server.stop_adopted, args=(listener,), kwargs={"grace": 5})
        stopper.start()
        tail = b""
        while b"\x88" not in tail:
            chunk = s.recv(4096)
            assert chunk, "connection ended without a close frame"
            tail += chunk
        frame = tail[tail.index(b"\x88") :]
        assert int.from_bytes(frame[2:4], "big") == 1001
        s.close()
        stopper.join(DEADLINE)
        assert not stopper.is_alive()
        assert time.monotonic() - started < 5
    assert tcp_get(server)["kind"] == "ip"


# ------------------------------------------------------------ stopping: drain and force
def test_request_in_flight_finishes_within_the_grace(running: Callable[..., Running]) -> None:
    server = running()
    listener = server.start_adopted()
    answer: list[bytes] = []
    conn = server.connect(listener)
    client = threading.Thread(target=lambda: answer.append(sock_get(conn, "/slow")))
    client.start()
    assert server.entered.wait(DEADLINE)

    stopper = threading.Thread(target=server.stop_adopted, args=(listener,), kwargs={"grace": DEADLINE})
    stopper.start()
    wait_until(lambda: server.server.adopted_listeners == ())  # no new connections at once
    ours, theirs = socket.socketpair()
    with ours, theirs, pytest.raises(RuntimeError, match="not a running adopted listener"):
        server.adopt(listener, theirs, remote_address=PEER)
    assert stopper.is_alive()  # it waits for the request
    assert tcp_get(server)["kind"] == "ip"  # and the rest of the server goes on meanwhile
    server.release.set()
    client.join(DEADLINE)
    stopper.join(DEADLINE)
    assert answer == [b"done"]
    assert not stopper.is_alive()


def test_grace_over_closes_the_connection(running: Callable[..., Running]) -> None:
    server = running()
    listener, other = server.start_adopted("cloud"), server.start_adopted("other")
    tcp_slow = http.client.HTTPConnection("127.0.0.1", server.port, timeout=DEADLINE)
    other_slow = SocketConnection(server.connect(other))
    conn = SocketConnection(server.connect(listener))
    try:
        for c in (conn, tcp_slow, other_slow):
            c.request("GET", "/slow")
            assert server.entered.wait(DEADLINE)
            server.entered.clear()
        started = time.monotonic()
        server.stop_adopted(listener, grace=0.2)
        assert 0.15 < time.monotonic() - started < 5
        with pytest.raises((http.client.HTTPException, OSError)):
            conn.getresponse().read()
        # Only the listener's own connections were closed.
        server.release.set()
        for c in (tcp_slow, other_slow):
            response = c.getresponse()
            assert (response.status, response.read()) == (200, b"done")
    finally:
        conn.close()
        tcp_slow.close()
        other_slow.close()
    for grace in (-1, float("inf"), float("nan"), True, "1"):
        with pytest.raises(ValueError, match="grace must be a finite number"):
            server.stop_adopted(other, grace=grace)
    assert server.server.adopted_listeners == (other,)


@pytest.mark.parametrize("secure", [False, True])
def test_idle_and_unfinished_connections_close_at_once(running: Callable[..., Running], pki: Any, secure: bool) -> None:
    """Idle ones, and those that have no request yet: in the TLS handshake or the HTTP/2 preface sniff."""
    server = running(timeouts=ServerTimeouts(shutdown_grace=DEADLINE, tls_handshake=DEADLINE, request_header=DEADLINE))
    listener = server.start_adopted("cloud", tls=pki.server_tls() if secure else None)
    idle = wrapped(server, listener, pki, secure)
    silent, partial = server.connect(listener), server.connect(listener)
    partial.sendall(b"\x16\x03\x01\x02\x00\x01\x00" if secure else b"PRI * HTTP/2.0\r\n")
    tcp_idle = http.client.HTTPConnection("127.0.0.1", server.port, timeout=DEADLINE)
    try:
        assert sock_get_keep(idle)["kind"] == "adopted"
        assert get(tcp_idle)["kind"] == "ip"
        started = time.monotonic()
        server.stop_adopted(listener)  # the default grace: the server's shutdown_grace
        assert time.monotonic() - started < DEADLINE / 2
        for s in (idle, silent, partial):
            assert closed_by_peer(s, 2)
        assert get(tcp_idle)["kind"] == "ip"  # a kept-alive TCP connection is none of its business
    finally:
        for s in (idle, silent, partial):
            s.close()
        tcp_idle.close()


@pytest.mark.parametrize("secure", [False, True])
def test_server_stop_ends_the_adopted_connections(running: Callable[..., Running], pki: Any, secure: bool) -> None:
    server = running(timeouts=ServerTimeouts(shutdown_grace=0.3, tls_handshake=DEADLINE, request_header=DEADLINE))
    listener = server.start_adopted("cloud", tls=pki.server_tls() if secure else None)
    idle, busy = wrapped(server, listener, pki, secure), wrapped(server, listener, pki, secure)
    silent = server.connect(listener)
    try:
        assert sock_get_keep(idle)["kind"] == "adopted"
        busy.sendall(b"GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
        assert server.entered.wait(DEADLINE)
        # A blocking handler is waited for by the stop, also after its connection was closed.
        releaser = threading.Timer(1.0, server.release.set)
        releaser.start()
        started = time.monotonic()
        server.call("stop")
        assert time.monotonic() - started < 5
        releaser.cancel()
        assert server.server.adopted_listeners == ()
        for s in (idle, silent, busy):
            assert closed_by_peer(s, 2)
    finally:
        for s in (idle, silent, busy):
            s.close()


def test_handler_stops_its_own_listener() -> None:
    """Allowed, but the handler waits for its own request: it gets the grace, then loses the connection."""
    app = Application()
    state: dict[str, Any] = {}

    @app.get("/stop")
    async def stop(request: AsyncRequest) -> Response:
        started = time.monotonic()
        await state["server"].stop_adopted_listener(request.listener, grace=0.2)
        state["waited"] = time.monotonic() - started
        return Response(text="late")

    @app.get("/adopt")
    async def adopt(request: AsyncRequest) -> Response:
        # From a handler, on the loop: it never blocks.
        ours, theirs = socket.socketpair()
        await state["server"].adopt_connection(request.listener, theirs, remote_address="198.51.100.9")
        state["inner"] = ours
        return Response(text="adopted")

    async def main() -> None:
        server = state["server"] = AsyncServer(app, ServerConfig(listen=(ListenConfig(port=0),)))
        await server.start()
        try:
            listener = await server.start_adopted_listener(AdoptedListenConfig(name="cloud"))

            def ask(target: str) -> Any:
                ours, theirs = socket.socketpair()
                ours.settimeout(DEADLINE)
                asyncio.run_coroutine_threadsafe(
                    server.adopt_connection(listener, theirs, remote_address=PEER), loop
                ).result(DEADLINE)
                return sock_get(ours, target)

            loop = asyncio.get_running_loop()
            assert await asyncio.to_thread(ask, "/adopt") == b"adopted"
            state["inner"].settimeout(DEADLINE)
            assert await asyncio.to_thread(sock_get, state["inner"], "/adopt") == b"adopted"
            state["inner"].close()
            with pytest.raises((http.client.HTTPException, OSError)):
                await asyncio.to_thread(ask, "/stop")
            assert server.adopted_listeners == ()
        finally:
            await server.stop()

    asyncio.run(main())
    assert 0.15 < state["waited"] < 5


async def test_cancelled_start_undoes_listener(pki: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    server = AsyncServer(Application(), ServerConfig(listen=(ListenConfig(port=0),)))
    await server.start()
    loop_thread = threading.get_ident()
    entered = asyncio.Event()
    loop = asyncio.get_running_loop()
    release = threading.Event()
    build = TLSConfig.build

    def slow_build(self: TLSConfig, **kwargs: Any) -> Any:
        loop.call_soon_threadsafe(entered.set)
        assert threading.get_ident() != loop_thread  # the files are read off the loop
        assert release.wait(DEADLINE)
        return build(self, **kwargs)

    monkeypatch.setattr(TLSConfig, "build", slow_build)
    task = asyncio.create_task(server.start_adopted_listener(AdoptedListenConfig(name="cloud", tls=pki.server_tls())))
    try:
        await asyncio.wait_for(entered.wait(), DEADLINE)
        task.cancel()
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert server.adopted_listeners == ()
    finally:
        release.set()
        await server.stop()


@pytest.mark.parametrize("restart", [False, True])
def test_server_stopped_while_the_certificate_is_read(pki: Any, monkeypatch: pytest.MonkeyPatch, restart: bool) -> None:
    """A listener that would start on a server stopped meanwhile (or restarted: another one) is refused."""
    stopped = SyncServer(Application(), ServerConfig(listen=(ListenConfig(port=0),)))
    stopped.start()
    build = TLSConfig.build

    def stopping_build(self: TLSConfig, **kwargs: Any) -> Any:
        monkeypatch.setattr(TLSConfig, "build", build)
        stopped.stop()
        if restart:
            stopped.start()
        return build(self, **kwargs)

    monkeypatch.setattr(TLSConfig, "build", stopping_build)
    try:
        with pytest.raises(RuntimeError, match="server is not running"):
            stopped.start_adopted_listener(AdoptedListenConfig(name="cloud", tls=pki.server_tls()))
        assert stopped.adopted_listeners == ()
        assert stopped.running is restart
    finally:
        stopped.stop()


async def test_cancelled_stop_still_finishes() -> None:
    app = Application()
    entered = asyncio.Event()
    release = asyncio.Event()

    @app.get("/slow")
    async def slow(request: AsyncRequest) -> Response:
        entered.set()
        await release.wait()
        return Response(text="done")

    server = AsyncServer(app, ServerConfig(listen=(ListenConfig(port=0),)))
    await server.start()
    try:
        listener = await server.start_adopted_listener(AdoptedListenConfig(name="cloud"))
        ours, theirs = socket.socketpair()
        ours.settimeout(DEADLINE)
        await server.adopt_connection(listener, theirs, remote_address=PEER)
        ours.sendall(b"GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
        await asyncio.wait_for(entered.wait(), DEADLINE)
        task = asyncio.ensure_future(server.stop_adopted_listener(listener, grace=0.3))
        await asyncio.to_thread(wait_until, lambda: not server.adopted_listeners)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        # The cancelled caller was held until the listener's connections were gone.
        assert await asyncio.to_thread(closed_by_peer, ours, 0.5)
        ours.close()
    finally:
        release.set()
        await server.stop()


# ------------------------------------------------------------ starting: checks
def test_not_running() -> None:
    config = AdoptedListenConfig(name="cloud")
    stale = Listener(kind=ListenerKind.ADOPTED, name="cloud")
    ours, theirs = socket.socketpair()
    with ours, theirs:
        sync_server = SyncServer(Application())
        with pytest.raises(RuntimeError, match="server is not running"):
            sync_server.start_adopted_listener(config)
        with pytest.raises(RuntimeError, match="server is not running"):
            sync_server.adopt_connection(stale, theirs, remote_address=PEER)
        sync_server.stop_adopted_listener(stale)
        assert sync_server.adopted_listeners == ()

        async def main() -> None:
            async_server = AsyncServer(Application())
            with pytest.raises(RuntimeError, match="server is not running"):
                await async_server.start_adopted_listener(config)
            with pytest.raises(RuntimeError, match="server is not running"):
                await async_server.adopt_connection(stale, theirs, remote_address=PEER)
            await async_server.stop_adopted_listener(stale)

        asyncio.run(main())
        assert usable(ours, theirs)


def test_startup_hook_is_too_early() -> None:
    app = Application()
    server = SyncServer(app, ServerConfig(listen=(ListenConfig(port=0),)))

    async def hook(_app: Application) -> None:
        server.start_adopted_listener(AdoptedListenConfig(name="cloud"))

    app.on_startup.append(hook)
    with pytest.raises(RuntimeError, match="not from a startup hook"):
        server.start()
    assert not server.running


def test_wrong_argument_and_duplicate_name(running: Callable[..., Running], pki: Any) -> None:
    server = running()
    with pytest.raises(TypeError, match="takes an AdoptedListenConfig, not str"):
        server.call("start_adopted_listener", "cloud")
    with pytest.raises(TypeError, match="takes an AdoptedListenConfig, not UnixListenConfig"):
        server.call("start_adopted_listener", UnixListenConfig(path="/tmp/x.sock"))
    listener = server.start_adopted("cloud")
    with pytest.raises(ValueError, match="an adopted listener named 'cloud' runs already"):
        server.start_adopted("cloud", tls=pki.server_tls())
    assert server.server.adopted_listeners == (listener,)
    server.stop_adopted(listener)
    again = server.start_adopted("cloud")  # the name is free again
    assert again is not listener and server.server.adopted_listeners == (again,)


def test_worker_processes_are_refused(running: Callable[..., Running]) -> None:
    server = running()
    server.server._supervisor = object()  # as in a worker process of WorkersConfig.processes > 1
    try:
        with pytest.raises(RuntimeError, match="one process"):
            server.start_adopted()
    finally:
        server.server._supervisor = None
    assert server.server.adopted_listeners == ()


def test_no_http_version_for_the_listener(running: Callable[..., Running], pki: Any) -> None:
    server = running(
        listen=(ListenConfig(host="127.0.0.1", port=0, tls=pki.server_tls()),),
        http1=HTTP1Config(enabled=False),
        http2=HTTP2Config(cleartext=False),
    )
    with pytest.raises(ValueError, match="no HTTP version for a plaintext listener"):
        server.start_adopted("plain")
    assert server.server.adopted_listeners == ()
    assert server.start_adopted("tls", tls=pki.server_tls()).name == "tls"
    # A server for HTTP/3 only has nothing to serve on a stream socket.
    h3_only = running(
        listen=(ListenConfig(host="127.0.0.1", port=0, tls=pki.server_tls(), http3=True),),
        http1=HTTP1Config(enabled=False),
        http2=HTTP2Config(enabled=False),
    )
    with pytest.raises(ValueError, match="no HTTP version for a TLS listener"):
        h3_only.start_adopted("tls", tls=pki.server_tls())
    with pytest.raises(ValueError, match="no HTTP version for a plaintext listener"):
        h3_only.start_adopted("plain")
    assert h3_only.server.adopted_listeners == ()


def test_bad_certificate_files_fail_the_start(running: Callable[..., Running], tmp_path: Path, pki: Any) -> None:
    server = running()
    missing = TLSConfig(cert_file=tmp_path / "none.pem", key_file=tmp_path / "none.key", use_system_store=False)
    with pytest.raises(TLSError):
        server.start_adopted("cloud", tls=missing)
    assert server.server.adopted_listeners == ()
    assert server.start_adopted("cloud", tls=pki.server_tls()).name == "cloud"


@pytest.mark.parametrize(
    ("kwargs", "error", "match"),
    [
        ({"name": ""}, ValueError, "name must not be empty"),
        ({"name": "two\nlines"}, ValueError, "printable"),
        ({"name": b"cloud"}, TypeError, "name must be a str"),
        ({"name": None}, TypeError, "name must be a str"),
        ({"name": "cloud", "tls": True}, TypeError, "tls must be a TLSConfig or None"),
        ({"name": "cloud", "tls": TLSConfig()}, ValueError, "needs a certificate"),
        ({"name": "cloud", "tls": "pinned"}, ValueError, "pinned_sha256 is for clients only"),
    ],
)
def test_config_checks(pki: Any, kwargs: dict[str, Any], error: type[Exception], match: str) -> None:
    if kwargs.get("tls") == "pinned":
        pinned = TLSConfig(cert_file=pki.server_cert, key_file=pki.server_key, pinned_sha256=["0" * 64])
        kwargs = {**kwargs, "tls": pinned}
    with pytest.raises(error, match=match):
        AdoptedListenConfig(**kwargs)


def test_config_is_keyword_only_and_frozen() -> None:
    config = AdoptedListenConfig(name="cloud")
    assert (config.name, config.tls) == ("cloud", None)
    with pytest.raises(TypeError):
        AdoptedListenConfig("cloud")  # type: ignore[misc]
    with pytest.raises(AttributeError):
        config.name = "other"  # type: ignore[misc]
    assert str(Listener(kind=ListenerKind.ADOPTED, name="cloud")) == "adopted:cloud"
    assert ListenerKind("adopted") is ListenerKind.ADOPTED


# ------------------------------------------------------------ reload_tls()
class Files:
    """The certificate files of a listener, replaced as an ACME client would."""

    def __init__(self, directory: Path, pki: Any) -> None:
        directory.mkdir()
        self.cert, self.key, self.pki = directory / "cert.pem", directory / "key.pem", pki
        self.install("server")

    def tls(self) -> TLSConfig:
        return TLSConfig(cert_file=self.cert, key_file=self.key, use_system_store=False)

    def install(self, stem: str, *, key: bool = True) -> bytes:
        cert = getattr(self.pki, f"{stem}_cert")
        shutil.copy(cert, self.cert)
        if key:
            shutil.copy(getattr(self.pki, f"{stem}_key"), self.key)
        return ssl.PEM_cert_to_DER_cert(cert.read_text())


def certificate_of(sock: socket.socket, pki: Any) -> bytes:
    ctx = ssl.create_default_context(cafile=str(pki.ca))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False  # the "other" certificate is for another name; the CA is checked
    with ctx.wrap_socket(sock) as tls:
        der = tls.getpeercert(binary_form=True)
    assert der is not None
    return der


def test_reload_tls_covers_adopted_listeners(running: Callable[..., Running], tmp_path: Path, pki: Any) -> None:
    tcp_files, cloud_files = Files(tmp_path / "tcp", pki), Files(tmp_path / "cloud", pki)
    server = running(listen=(ListenConfig(host="127.0.0.1", port=0, tls=tcp_files.tls()),))
    cloud = server.start_adopted("cloud", tls=cloud_files.tls())
    plain = server.start_adopted("plain")
    old = ssl.PEM_cert_to_DER_cert(pki.server_cert.read_text())

    def tcp_certificate() -> bytes:
        return certificate_of(socket.create_connection(("127.0.0.1", server.port), timeout=DEADLINE), pki)

    assert certificate_of(server.connect(cloud), pki) == old
    open_before = tls_connect(server, cloud, pki)
    assert sock_get_keep(open_before)["secure"] is True

    new = cloud_files.install("other")
    assert certificate_of(server.connect(cloud), pki) == old  # not before the reload
    server.call("reload_tls")
    assert certificate_of(server.connect(cloud), pki) == new
    assert tcp_certificate() == old  # its own files did not change
    assert sock_get_keep(open_before)["secure"] is True  # open connections carry on
    open_before.close()
    assert sock_get(server.connect(plain))["secure"] is False

    # All or nothing, in both directions: a bad file of either keeps both as they are.
    tcp_new = tcp_files.install("other")
    cloud_files.install("server", key=False)  # does not match the key that is there
    with pytest.raises(TLSError):
        server.call("reload_tls")
    assert (certificate_of(server.connect(cloud), pki), tcp_certificate()) == (new, old)
    cloud_files.install("server")
    tcp_files.cert.write_text("not a certificate")
    with pytest.raises(TLSError):
        server.call("reload_tls")
    assert (certificate_of(server.connect(cloud), pki), tcp_certificate()) == (new, old)
    tcp_files.install("other")
    server.call("reload_tls")
    assert (certificate_of(server.connect(cloud), pki), tcp_certificate()) == (old, tcp_new)

    # A stopped listener's files are not read any more.
    server.stop_adopted(cloud)
    cloud_files.cert.unlink()
    server.call("reload_tls")


def test_reload_tls_with_adopted_tls_only(running: Callable[..., Running], tmp_path: Path, pki: Any) -> None:
    files = Files(tmp_path / "cloud", pki)
    server = running()
    with pytest.raises(RuntimeError, match="no TLS listener"):
        server.call("reload_tls")
    plain = server.start_adopted("plain")
    with pytest.raises(RuntimeError, match="no TLS listener"):
        server.call("reload_tls")
    cloud = server.start_adopted("cloud", tls=files.tls())
    new = files.install("other")
    server.call("reload_tls")
    assert certificate_of(server.connect(cloud), pki) == new
    assert tcp_get(server)["kind"] == "ip"
    server.stop_adopted(cloud)
    with pytest.raises(RuntimeError, match="no TLS listener"):
        server.call("reload_tls")
    assert sock_get(server.connect(plain))["kind"] == "adopted"


# ------------------------------------------------------------ a stop() of the server at the same moment
class _StoppedNative:
    """The native server as a ``stop()`` leaves it for a call that came too late."""

    def open_adopted(self, *args: Any) -> int:
        raise ConnectionClosedError("the server is stopped")

    def adopt(self, *args: Any) -> bool:
        return False


def test_server_stopped_while_the_listener_starts() -> None:
    server = SyncServer(Application(), ServerConfig(listen=(ListenConfig(port=0),)))
    server.start()
    real = server._native
    try:
        listener = server.start_adopted_listener(AdoptedListenConfig(name="early"))
        server._native = _StoppedNative()  # type: ignore[assignment]
        with pytest.raises(RuntimeError, match="server is not running"):
            server.start_adopted_listener(AdoptedListenConfig(name="cloud"))
        assert server.adopted_listeners == (listener,)
        # The native server refuses a socket for a listener that it closed a moment ago.
        ours, theirs = socket.socketpair()
        with ours, theirs:
            with pytest.raises(RuntimeError, match="not a running adopted listener"):
                server.adopt_connection(listener, theirs, remote_address=PEER)
            assert usable(ours, theirs)
    finally:
        server._native = real
        server.stop()


def test_servers_sharing_an_application_keep_their_own_listeners() -> None:
    app = Application()

    @app.get("/")
    def root(request: SyncRequest) -> Response:
        return Response(text=str(request.listener))

    config = ServerConfig(listen=(ListenConfig(port=0),), execution=ExecutionConfig(mode=ExecutionMode.THREADED))
    one, two = SyncServer(app, config), SyncServer(app, config)
    one.start()
    two.start()
    try:
        first = one.start_adopted_listener(AdoptedListenConfig(name="one"))
        second = two.start_adopted_listener(AdoptedListenConfig(name="two"))
        for server, listener, name in ((one, first, "one"), (two, second, "two")):
            ours, theirs = socket.socketpair()
            ours.settimeout(DEADLINE)
            server.adopt_connection(listener, theirs, remote_address=PEER)
            assert sock_get(ours, "/") == f"adopted:{name}".encode()
        ours, theirs = socket.socketpair()
        with ours, theirs, pytest.raises(RuntimeError, match="not a running adopted listener"):
            one.adopt_connection(second, theirs, remote_address=PEER)
    finally:
        one.stop()
        two.stop()
