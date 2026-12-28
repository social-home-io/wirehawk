"""``Application(refusals=RefusalConfig(...))``: what the server refuses by itself, grouped per reason and client."""

from __future__ import annotations

import asyncio
import gc
import logging
import socket
import tempfile
import threading
import time
import weakref
from collections import Counter
from collections.abc import Callable
from ipaddress import IPv4Network, IPv6Network, ip_network
from pathlib import Path
from typing import Any

import h2.config
import h2.connection
import pytest
from wirehawk import _core
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.exceptions import WebSocketHandshakeError
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncServer,
    ExecutionConfig,
    ExecutionMode,
    HTTP2Config,
    ListenConfig,
    RefusalConfig,
    RefusalReason,
    Refusals,
    Response,
    ServerConfig,
    ServerLimits,
    ServerTimeouts,
    SyncRequest,
    SyncServer,
    UnixListenConfig,
)
from wirehawk.web.refusals import RefusalReporter
from wirehawk.websocket import WebSocketConfig

AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
modes = pytest.mark.parametrize("mode", ExecutionMode)
LOCAL = ip_network("127.0.0.1")
CFG = ClientConfig(trust_env=False)
#: No timer fires in a test with it: what is reported comes at the stop.
NEVER = 3600.0


class Reports:
    """Collects what is reported, and sums it up."""

    def __init__(self) -> None:
        self.calls: list[tuple[Refusals, ...]] = []
        self.threads: set[threading.Thread] = set()

    def __call__(self, refusals: tuple[Refusals, ...]) -> None:
        self.threads.add(threading.current_thread())
        self.calls.append(refusals)

    @property
    def total(self) -> Counter[tuple[RefusalReason, Any]]:
        total: Counter[tuple[RefusalReason, Any]] = Counter()
        for call in list(self.calls):
            for r in call:
                total[r.reason, r.client] += r.count
        return total


def make_app(mode: ExecutionMode, reports: Callable[..., Any] | None, **config: Any) -> Application:
    app = Application(refusals=None if reports is None else RefusalConfig(on_refusals=reports, **config))
    if mode is THREADED:

        @app.get("/")
        def index(request: SyncRequest) -> Response:
            return Response(text="ok")

        @app.websocket("/ws")
        def ws(request: SyncRequest) -> None:
            request.websocket()

    else:

        @app.get("/")
        async def index_async(request: AsyncRequest) -> Response:
            return Response(text="ok")

        @app.websocket("/ws")
        async def ws_async(request: AsyncRequest) -> None:
            await request.websocket()

    return app


def exchange(srv: Any, data: bytes) -> bytes:
    """What the server answers to ``data`` until it closes the connection."""
    with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5) as s:
        s.sendall(data)
        answer = b""
        try:
            while chunk := s.recv(65536):
                answer += chunk
        except ConnectionError:
            pass
        return answer


def wait_until(check: Callable[[], bool]) -> None:
    end = time.monotonic() + 8
    while not check():
        assert time.monotonic() < end, "timed out"
        time.sleep(0.01)


# ---------------------------------------------------------------- HTTP/1.1
@modes
@pytest.mark.parametrize(
    ("request_bytes", "status", "reason"),
    [
        (b"nonsense\r\n\r\n", 400, RefusalReason.MALFORMED),
        (b"GET / HTTP/1.1\r\n\r\n", 400, RefusalReason.MALFORMED),
        (b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", 400, RefusalReason.MALFORMED),
        (b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", 501, RefusalReason.MALFORMED),
        (b"GET /" + b"a" * 9000 + b" HTTP/1.1\r\nHost: a\r\n\r\n", 414, RefusalReason.HEAD_TOO_LARGE),
        (b"GET / HTTP/1.1\r\nHost: a\r\nX: " + b"a" * 20000 + b"\r\n\r\n", 431, RefusalReason.HEAD_TOO_LARGE),
        (b"GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n", 421, RefusalReason.UNKNOWN_HOST),
    ],
)
def test_http1(serve, mode, request_bytes, status, reason):
    reports = Reports()
    with serve(make_app(mode, reports, interval=NEVER), mode=mode, allowed_hosts=["a"]) as srv:
        for _ in range(3):
            assert exchange(srv, request_bytes).startswith(b"HTTP/1.1 %d " % status)
        assert reports.calls == []
    assert reports.calls == [(Refusals(reason=reason, client=LOCAL, count=3),)]


@modes
def test_slow_head(serve, mode):
    reports = Reports()
    timeouts = ServerTimeouts(request_header=0.2, keepalive=0.2)
    with serve(make_app(mode, reports, interval=NEVER), mode=mode, timeouts=timeouts) as srv:
        exchange(srv, b"GET / HTTP/1.1\r\n")
        exchange(srv, b"GET / HTTP/1.1\r\nHost: a\r\n\r\nGET / HT")  # the second one of a connection
        assert exchange(srv, b"") == b""  # an idle connection is no refusal
    assert reports.total == {(RefusalReason.SLOW_HEAD, LOCAL): 2}


@modes
def test_bodies_are_the_handlers_matter(serve, mode):
    """Neither one past a limit nor one that turns out malformed under a running handler."""
    reports = Reports()
    app = make_app(mode, reports, interval=NEVER)
    if mode is THREADED:

        @app.post("/read")
        def read(request: SyncRequest) -> Response:
            return Response(text=str(len(request.read())))

    else:

        @app.post("/read")
        async def read_async(request: AsyncRequest) -> Response:
            return Response(text=str(len(await request.read())))

    with serve(app, mode=mode, limits=ServerLimits(max_body_size=10)) as srv:
        head = b"POST /read HTTP/1.1\r\nHost: a\r\n"
        for length in (11, 2**63):
            assert exchange(srv, head + b"Content-Length: %d\r\n\r\n" % length + b"a" * 11)[9:12] == b"413"
        with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5) as s:
            s.sendall(head + b"Transfer-Encoding: chunked\r\n\r\n1\r\na\r\n")
            time.sleep(0.2)  # the handler reads
            s.sendall(b"zz\r\n")
            s.recv(65536)
    assert reports.calls == []


# ---------------------------------------------------------------- HTTP/2
def h2_client() -> h2.connection.H2Connection:
    conn = h2.connection.H2Connection(
        h2.config.H2Configuration(validate_outbound_headers=False, normalize_outbound_headers=False)
    )
    conn.initiate_connection()
    return conn


def h2_request(conn: h2.connection.H2Connection, stream: int, *extra: tuple[str, str], host: str = "a") -> None:
    head = [(":method", "GET"), (":scheme", "http"), (":authority", host), (":path", "/"), *extra]
    conn.send_headers(stream, head, end_stream=True)


def test_http2(serve):
    reports = Reports()
    app = make_app(AUTO, reports, interval=NEVER)
    with serve(app, allowed_hosts=["a"], timeouts=ServerTimeouts(keepalive=0.3)) as srv:
        conn = h2_client()
        h2_request(conn, 1, host="evil.example")
        h2_request(conn, 3, ("x", "a" * 30000))  # past the limit: a 431
        h2_request(conn, 5, *(("x", "a" * 3000) for _ in range(40)))  # far past it: a reset
        h2_request(conn, 7, ("Upper", "case"))  # a malformed field: a reset
        h2_request(conn, 9)
        assert exchange(srv, conn.data_to_send())
        exchange(srv, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + b"\0\0\0\6\0\0\0\0\1")  # no SETTINGS first
        start = h2_client().data_to_send()
        exchange(srv, start + b"\0\0\0\6\0\0\0\0\1")  # a PING on a stream
        exchange(srv, start + b"\0\0\1\1\5\0\0\0\1\xff")  # an invalid header block
    assert reports.total == {
        (RefusalReason.UNKNOWN_HOST, LOCAL): 1,
        (RefusalReason.HEAD_TOO_LARGE, LOCAL): 2,
        (RefusalReason.MALFORMED, LOCAL): 4,
    }


def test_http2_head_past_the_hard_cap(serve):
    """The server's own cap, reached before ``max_header_list_size``."""
    reports = Reports()
    http2, timeouts = HTTP2Config(max_header_list_size=1_000_000), ServerTimeouts(keepalive=0.3)
    with serve(make_app(AUTO, reports, interval=NEVER), http2=http2, timeouts=timeouts) as srv:
        conn = h2_client()
        h2_request(conn, 1, *(("x", "a" * 3000) for _ in range(60)))
        assert exchange(srv, conn.data_to_send())
    assert reports.total == {(RefusalReason.HEAD_TOO_LARGE, LOCAL): 1}


def test_http2_resets_and_slow_head(serve):
    reports = Reports()
    app = make_app(AUTO, reports, interval=NEVER)
    timeouts = ServerTimeouts(request_header=0.3)
    with serve(app, timeouts=timeouts, http2=HTTP2Config(max_rst_per_second=5)) as srv:
        conn = h2_client()
        for stream in range(1, 41, 2):
            h2_request(conn, stream)
            conn.reset_stream(stream)
        exchange(srv, conn.data_to_send())
        conn = h2_client()
        exchange(srv, conn.data_to_send() + b"\0\0\1\1\0\0\0\0\1\x82")  # HEADERS without END_HEADERS
    assert reports.total == {(RefusalReason.TOO_MANY_RESETS, LOCAL): 1, (RefusalReason.SLOW_HEAD, LOCAL): 1}


def test_http2_stream_past_the_concurrency_limit_is_not_malformed(serve):
    """The client may not know the limit yet."""
    reports = Reports()
    app = Application(refusals=RefusalConfig(on_refusals=reports, interval=NEVER))

    @app.get("/")
    async def slow(request: AsyncRequest) -> Response:
        await asyncio.sleep(0.3)
        return Response()

    http2, timeouts = HTTP2Config(max_concurrent_streams=1), ServerTimeouts(keepalive=0.2)
    with serve(app, http2=http2, timeouts=timeouts) as srv:
        conn = h2_client()
        for stream in (1, 3, 5):
            h2_request(conn, stream)
        assert exchange(srv, conn.data_to_send())
    assert reports.calls == []


# ---------------------------------------------------------------- HTTP/3
async def test_http3(serve, pki):
    pytest.importorskip("aioquic")
    from aioquic.h3.connection import FrameType, encode_frame
    from test_http3_hardening import peer

    reports = Reports()
    app = make_app(AUTO, reports, interval=NEVER)
    options: dict[str, Any] = {
        "allowed_hosts": ["localhost"],
        "http2": HTTP2Config(max_rst_per_second=5),
        "timeouts": ServerTimeouts(request_header=0.5),
    }
    with serve(app, tls=pki.server_tls(), http3=True, **options) as srv:
        port, ca = srv.server.addresses[0].port, str(pki.ca)
        async with peer(port, ca) as p:
            assert (await p.wait(p.request("/", [("x", "a" * 24800)])))["headers"][":status"] == "431"
            assert (await p.wait(p.request("/", [("x", "a" * 60000)])))["reset"] is not None
            assert (await p.wait(p.request("/", [("host", "localhost")])))["headers"][":status"] == "200"
            assert (await p.wait(p.request("/", [("host", "evil.example")])))["headers"][":status"] == "400"
        async with peer(port, ca) as p:  # a part of a frame, and then nothing
            sid = p._quic.get_next_available_stream_id()
            p._quic.send_stream_data(sid, encode_frame(FrameType.HEADERS, b"a" * 50)[:10])
            p.transmit()
            await p.wait(sid)
        async with peer(port, ca) as p:  # a repeated Host: closes the connection
            await p.wait(p.request("/", [("host", "localhost"), ("host", "localhost")]))
            assert p.terminated is not None
        async with peer(port, ca) as p:
            head = {":method": "GET", ":scheme": "https", ":authority": "evil.example", ":path": "/"}
            p.h3.send_headers(0, [(k.encode(), v.encode()) for k, v in head.items()], end_stream=True)
            p.transmit()
            assert (await p.wait(0))["headers"][":status"] == "421"
        async with peer(port, ca) as p:
            for _ in range(20):
                sid = p._quic.get_next_available_stream_id()
                p._quic.send_stream_data(sid, b"\1")
                p._quic.reset_stream(sid, 0x10C)
            p.transmit()
            await p.wait(-1)
            assert p.terminated is not None
    assert reports.total == {
        (RefusalReason.HEAD_TOO_LARGE, LOCAL): 2,
        (RefusalReason.MALFORMED, LOCAL): 2,
        (RefusalReason.SLOW_HEAD, LOCAL): 1,
        (RefusalReason.TOO_MANY_RESETS, LOCAL): 1,
        (RefusalReason.UNKNOWN_HOST, LOCAL): 1,
    }


# ---------------------------------------------------------------- connections
@modes
@pytest.mark.parametrize(
    ("limits", "reason"),
    [
        (ServerLimits(max_connections=1), RefusalReason.CONNECTIONS),
        (ServerLimits(max_connections_per_client=1), RefusalReason.CLIENT_CONNECTIONS),
    ],
)
def test_connection_limits(serve, mode, limits, reason):
    reports = Reports()
    with serve(make_app(mode, reports, interval=NEVER), mode=mode, limits=limits) as srv:
        address = ("127.0.0.1", srv.server.addresses[0].port)
        with socket.create_connection(address, timeout=5) as first:
            first.sendall(b"GET /")
            wait_until(lambda: srv.server.connection_count == 1)
            assert [exchange(srv, b"") for _ in range(3)] == [b""] * 3
    assert reports.total == {(reason, LOCAL): 3}


def test_quic_names_no_client_whose_address_may_be_forged(serve, pki):
    pytest.importorskip("aioquic")
    from test_server_connection_limit import CONNECTION_REFUSED, QuicPeer

    reports = Reports()
    app = make_app(AUTO, reports, interval=NEVER)
    limits = ServerLimits(max_connections=1)
    with serve(app, tls=pki.server_tls(), http3=True, limits=limits) as srv:
        with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5), QuicPeer(srv) as peer:
            wait_until(lambda: exchange(srv, b"") == b"")  # the first one has the slot
            assert peer.close_code() == CONNECTION_REFUSED
    total = reports.total
    assert total[RefusalReason.CONNECTIONS, None] == 1
    assert total[RefusalReason.CONNECTIONS, LOCAL] >= 1


# ---------------------------------------------------------------- decided in Python
@modes
@pytest.mark.parametrize("version", [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2])
def test_dispatcher_and_websocket_origin(serve, mode, version):
    reports = Reports()
    options = {
        "strict_paths": True,
        "strict_forwarded": True,
        "websocket": WebSocketConfig(allowed_origins=["https://a.example"], require_origin=True),
    }
    client = ClientConfig(trust_env=False, http_version=version)
    with (
        serve(make_app(mode, reports, interval=NEVER), mode=mode, **options) as srv,
        SyncClient(config=client) as c,
    ):
        assert c.get(srv.url() + "/").status_code == 200
        assert c.get(srv.url() + "/a%2fb").status_code == 404
        assert c.get(srv.url() + "/", headers={"X-Forwarded-For": "192.0.2.1"}).status_code == 400
        for headers in ({}, {"Origin": "https://evil.example"}):
            with pytest.raises(WebSocketHandshakeError):
                c.websocket(srv.url() + "/ws", headers=headers)
        c.websocket(srv.url() + "/ws", headers={"Origin": "https://a.example"}).close()
    assert reports.total == {
        (RefusalReason.AMBIGUOUS_PATH, LOCAL): 1,
        (RefusalReason.FORWARDING_HEADERS, LOCAL): 1,
        (RefusalReason.WEBSOCKET_ORIGIN, LOCAL): 2,
    }


@modes
def test_behind_a_proxy(serve, mode):
    """The proxy is never named; where the server has read its headers, the client is."""
    reports = Reports()
    options = {"strict_paths": True, "strict_forwarded": True, "trusted_proxies": ["127.0.0.1"], "allowed_hosts": ["a"]}
    with serve(make_app(mode, reports, interval=NEVER), mode=mode, **options) as srv:

        def get(path: str, *headers: str, host: str = "a") -> bytes:
            lines = [f"GET {path} HTTP/1.1", f"Host: {host}", "Connection: close", *headers, "", ""]
            return exchange(srv, "\r\n".join(lines).encode())[9:12]

        assert get("/", "X-Forwarded-For: 192.0.2.1", host="evil.example") == b"421"
        assert get("/a%2fb", "X-Forwarded-For: 192.0.2.1") == b"404"
        assert get("/a%2fb", "X-Forwarded-For: 2001:db8::1") == b"404"
        assert get("/", "X-Forwarded-For: nonsense") == b"400"
    assert reports.total == {
        (RefusalReason.UNKNOWN_HOST, None): 1,
        (RefusalReason.AMBIGUOUS_PATH, ip_network("192.0.2.1")): 1,
        (RefusalReason.AMBIGUOUS_PATH, ip_network("2001:db8::/64")): 1,
        (RefusalReason.FORWARDING_HEADERS, None): 1,
    }


def test_unix_socket_has_no_client():
    reports = Reports()
    app = make_app(AUTO, reports, interval=NEVER)

    async def main(path: Path) -> None:
        server = AsyncServer(app, ServerConfig(listen=(ListenConfig(host="127.0.0.1", port=0),)))
        await server.start()
        await server.start_unix_listener(UnixListenConfig(path=path))
        reader, writer = await asyncio.open_unix_connection(path)
        writer.write(b"nonsense\r\n\r\n")
        assert (await reader.read()).startswith(b"HTTP/1.1 400 ")
        writer.close()
        await server.stop()

    with tempfile.TemporaryDirectory(prefix="wh-") as short:  # tmp_path is too long for a socket on macOS
        asyncio.run(main(Path(short) / "s"))
    assert reports.total == {(RefusalReason.MALFORMED, None): 1}


# ---------------------------------------------------------------- the reports
@modes
def test_interval_and_where_it_is_called(serve, mode):
    reports = Reports()
    seen: list[str] = []
    app = make_app(mode, reports, interval=0.05)

    async def startup(app: Application) -> None:
        seen.append(threading.current_thread().name)

    async def cleanup(app: Application) -> None:
        seen.append(f"{len(reports.calls)} calls")

    app.on_startup.append(startup)
    app.on_cleanup.append(cleanup)
    with serve(app, mode=mode) as srv:
        for calls in (1, 2):
            exchange(srv, b"nonsense\r\n\r\n")
            wait_until(lambda n=calls: len(reports.calls) >= n)
        time.sleep(0.2)
        assert len(reports.calls) == 2  # nothing refused, nothing reported
    assert seen[1] == "2 calls"
    assert [t.name for t in reports.threads] == seen[:1]


@pytest.mark.parametrize("last", [False, True], ids=["interval", "stop"])
async def test_callback_cannot_stop_the_server(last):
    """The stop would wait for the call, and the call for the stop."""
    seen: list[str] = []

    async def on_refusals(refusals: tuple[Refusals, ...]) -> None:
        try:
            await server.stop()  # while the server stops already, it does nothing, as in a hook
            seen.append("nothing")
        except RuntimeError as exc:
            seen.append(str(exc))

    app = make_app(AUTO, on_refusals, interval=NEVER if last else 0.02)
    server = AsyncServer(app, ServerConfig(listen=(ListenConfig(host="127.0.0.1", port=0),)))
    async with asyncio.timeout(8):
        await server.start()
        reader, writer = await asyncio.open_connection("127.0.0.1", server.addresses[0].port)
        writer.write(b"nonsense\r\n\r\n")
        await reader.read()
        writer.close()
        while not last and not seen:
            await asyncio.sleep(0.01)
        await server.stop()
    assert len(seen) == 1 and ("nothing" if last else "request_stop()") in seen[0]


@modes
def test_flood_of_clients_is_bounded(serve, mode):
    reports = Reports()
    app = make_app(mode, reports, interval=NEVER, max_clients=2)
    with serve(app, mode=mode, strict_paths=True, trusted_proxies=["127.0.0.1"]) as srv, SyncClient(config=CFG) as c:
        for i in (1, 2, 3, 4, 1):
            c.get(srv.url() + "/a%2fb", headers={"X-Forwarded-For": f"192.0.2.{i}"})
    assert reports.total == {
        (RefusalReason.AMBIGUOUS_PATH, ip_network("192.0.2.1")): 2,
        (RefusalReason.AMBIGUOUS_PATH, ip_network("192.0.2.2")): 1,
        (RefusalReason.AMBIGUOUS_PATH, None): 2,
    }


@modes
def test_failing_callback(serve, mode, caplog):
    calls = []

    async def fail_later() -> None:
        raise LookupError("late")

    def fail(refusals: tuple[Refusals, ...]) -> Any:
        calls.append(refusals)
        if len(calls) == 1:
            raise LookupError("broken")
        return fail_later()

    app = make_app(mode, fail, interval=0.05)
    with caplog.at_level(logging.ERROR, logger="wirehawk.web"), serve(app, mode=mode) as srv:
        for n in (1, 2):
            exchange(srv, b"nonsense\r\n\r\n")
            wait_until(lambda n=n: len(calls) >= n)
        assert exchange(srv, b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").startswith(b"HTTP/1.1 200 ")
    errors = [r for r in caplog.records if "on_refusals" in r.getMessage()]
    assert len(errors) == 1 and "broken" in str(errors[0].exc_info)  # at most one a minute


@modes
def test_restart_and_other_callbacks(serve, mode):
    """A second run reports anew. ``on_security_event`` sees nothing of it."""
    reports = Reports()
    app = make_app(mode, reports, interval=NEVER)
    for run in (1, 2):
        with serve(app, mode=mode) as srv:
            exchange(srv, b"nonsense\r\n\r\n")
        assert reports.total == {(RefusalReason.MALFORMED, LOCAL): run}
    events: list[Any] = []
    silent = make_app(mode, None)
    other = Application(on_security_event=events.append)
    for app in (silent, other):
        with serve(app, mode=mode, strict_paths=True) as srv:
            assert srv.server._refusals is None
            assert exchange(srv, b"nonsense\r\n\r\n").startswith(b"HTTP/1.1 400 ")
            assert exchange(srv, b"GET /a%2fb HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")[9:12] == b"404"
    assert events == []


@modes
def test_failed_start_leaves_no_reporter(mode):
    app = make_app(mode, Reports())
    with socket.create_server(("127.0.0.1", 0)) as taken:
        listen = (ListenConfig(host="127.0.0.1", port=taken.getsockname()[1]),)
        server = SyncServer(app, ServerConfig(listen=listen, execution=ExecutionConfig(mode=mode)))
        with pytest.raises(OSError):
            server.start()
    assert server._refusals is None


@modes
def test_two_servers_of_one_application(serve, mode):
    reports = Reports()
    app = make_app(mode, reports, interval=NEVER)
    websocket = WebSocketConfig(allowed_origins=[])
    with serve(app, mode=mode, websocket=websocket) as first:
        with serve(app, mode=mode, websocket=websocket) as second:
            for srv in (first, second):
                exchange(srv, b"nonsense\r\n\r\n")
        assert reports.total == {(RefusalReason.MALFORMED, LOCAL): 1}
        exchange(first, b"nonsense\r\n\r\n")
        with SyncClient(config=CFG) as c, pytest.raises(WebSocketHandshakeError):
            c.websocket(first.url() + "/ws", headers={"Origin": "https://evil.example"})
    assert reports.total == {(RefusalReason.MALFORMED, LOCAL): 3, (RefusalReason.WEBSOCKET_ORIGIN, LOCAL): 1}


@modes
def test_async_callback(serve, mode, caplog):
    """No second call while one runs; the stop reports the rest and waits, then come the cleanup hooks."""
    done: list[int] = []
    running = 0
    go_on = threading.Event()

    async def on_refusals(refusals: tuple[Refusals, ...]) -> None:
        nonlocal running
        running += 1
        assert running == 1
        while not go_on.is_set():
            await asyncio.sleep(0.01)
        running -= 1
        done.append(sum(r.count for r in refusals))

    app = make_app(mode, on_refusals, interval=0.02)

    async def cleanup(app: Application) -> None:
        done.append(-1)

    app.on_cleanup.append(cleanup)
    with serve(app, mode=mode) as srv:
        exchange(srv, b"nonsense\r\n\r\n")
        wait_until(lambda: running == 1)
        for _ in range(3):
            exchange(srv, b"nonsense\r\n\r\n")
        wait_until(lambda: "still runs" in caplog.text)
        go_on.set()
    assert done == [1, 3, -1]
    assert caplog.text.count("still runs") == 1  # at most one a minute


async def test_dropped_reporter_stops_its_timer():
    config = RefusalConfig(on_refusals=Reports(), interval=0.01)
    reporter = RefusalReporter(config, ServerConfig())
    reporter.start(asyncio.get_running_loop())
    gone = weakref.ref(reporter)
    await asyncio.sleep(0.05)
    timer = reporter.timer
    del reporter
    gc.collect()
    assert gone() is None
    await asyncio.sleep(0.05)
    assert timer is not None and timer.when() < asyncio.get_running_loop().time()


# ---------------------------------------------------------------- configuration
def test_reasons_match_the_core():
    counter = _core.RefusalCounter(100, 56, ["10.0.0.0/8"])
    for reason in RefusalReason:
        counter.count(reason.value, "2001:db8:0:1ff::1")
        counter.count(reason.value, "10.0.0.1")
    taken = counter.take()
    assert {reason for reason, _, _ in taken} == {r.value for r in RefusalReason}
    assert len(taken) == 2 * len(RefusalReason)
    assert {client for _, client, _ in taken} == {None, IPv6Network("2001:db8:0:100::/56").network_address.packed}
    assert counter.take() == []
    with pytest.raises(ValueError, match="unknown refusal reason"):
        counter.count("other", "192.0.2.1")
    with pytest.raises(ValueError, match="trusted_proxies"):
        _core.RefusalCounter(1, 64, ["10.0.0.0"])


def test_validation():
    config = RefusalConfig(on_refusals=print)
    assert (config.interval, config.max_clients) == (10.0, 1000)
    assert Application(refusals=config).refusals is config
    assert Application().refusals is None
    with pytest.raises(TypeError, match="refusals must be"):
        Application(refusals=print)  # type: ignore[arg-type]

    bad: list[tuple[dict[str, Any], type[Exception], str]] = [
        ({"on_refusals": None}, TypeError, "callable"),
        ({"interval": 0}, ValueError, "interval"),
        ({"interval": float("inf")}, ValueError, "interval"),
        ({"interval": True}, TypeError, "interval"),
        ({"interval": "1"}, TypeError, "interval"),
        ({"max_clients": 10_001}, ValueError, "max_clients"),
        ({"max_clients": 0}, ValueError, "max_clients"),
        ({"max_clients": 1.5}, TypeError, "max_clients"),
    ]
    for options, error, match in bad:
        with pytest.raises(error, match=match):
            RefusalConfig(**{"on_refusals": print, **options})


def test_client_is_a_network():
    reports = Reports()
    reporter = RefusalReporter(RefusalConfig(on_refusals=reports), ServerConfig())
    for client in ("192.0.2.1", "::ffff:192.0.2.1", "2001:db8::1"):
        reporter.count(RefusalReason.MALFORMED, client)
    reporter.report()
    assert reports.total == {
        (RefusalReason.MALFORMED, IPv4Network("192.0.2.1")): 2,
        (RefusalReason.MALFORMED, IPv6Network("2001:db8::/64")): 1,
    }
