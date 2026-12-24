"""The opt-in native DNS resolver: ClientConfig(resolver=NativeResolver(...)).

Lookups go to an in-process fake DNS server (UDP and TCP on 127.0.0.1) given
through ``nameservers=``. Every behaviour is checked on both SyncClient and
AsyncClient (the ``kind`` fixture).
"""

from __future__ import annotations

import asyncio
import ipaddress
import math
import select
import socket
import struct
import threading
import time
from collections.abc import AsyncIterator, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager, contextmanager
from typing import Any

import pytest
from wirehawk import (
    AddressBlockedError,
    ConnectError,
    ConnectionClosedError,
    ConnectTimeout,
    InvalidRequestError,
    RequestCancelledError,
    TotalTimeout,
    _core,
)
from wirehawk.client import (
    AsyncClient,
    Client,
    ClientConfig,
    HTTPVersion,
    Limits,
    NativeResolver,
    ProxyConfig,
    Response,
    RetryConfig,
    SyncClient,
    Timeout,
    public_address_only,
)
from wirehawk.web import Application, AsyncRequest, WSMsgType, json_response
from wirehawk.web import Response as WebResponse

ip = ipaddress.ip_address
A, AAAA = 1, 28


# ---------------------------------------------------------------- fake DNS server
class FakeDNSServer:
    """A tiny authoritative DNS responder on 127.0.0.1 (UDP and TCP, same port).

    ``zones`` maps a lower-cased name to its behaviour:

    * ``{"a": [...], "aaaa": [...]}``: answer A / AAAA queries with these;
    * ``"nxdomain"`` / ``"servfail"``: that response code;
    * ``"drop"``: never answer;
    * ``("truncate", {"a": [...]})``: over UDP a truncated (TC) empty answer,
      over TCP the full one;
    * ``("delay", seconds, {"a": [...]})``: that answer, late (UDP only).

    Any other name: NXDOMAIN. ``queries`` records ``(transport, name, qtype)``.
    """

    def __init__(self, zones: dict[str, Any]) -> None:
        self.zones = zones
        self.queries: list[tuple[str, str, int]] = []
        self._lock = threading.Lock()
        self._stop = False
        for _ in range(50):
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp.bind(("127.0.0.1", 0))
            port = udp.getsockname()[1]
            tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                tcp.bind(("127.0.0.1", port))
            except OSError:
                udp.close()
                tcp.close()
                continue
            break
        else:  # pragma: no cover - the OS keeps handing out taken ports
            raise RuntimeError("no free port for the fake DNS server")
        tcp.listen(16)
        self.udp, self.tcp, self.port = udp, tcp, port
        self.address = f"127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def count(self, name: str | None = None, transport: str | None = None) -> int:
        with self._lock:
            return sum(
                1 for t, n, _ in self.queries if (name is None or n == name) and (transport is None or t == transport)
            )

    def close(self) -> None:
        self._stop = True
        self._thread.join(5)
        self.udp.close()
        self.tcp.close()

    def _run(self) -> None:
        while not self._stop:
            ready, _, _ = select.select([self.udp, self.tcp], [], [], 0.05)
            for s in ready:
                if s is self.udp:
                    data, peer = self.udp.recvfrom(4096)
                    reply = self._answer(data, "udp")
                    if isinstance(reply, tuple):
                        timer = threading.Timer(reply[0], self._send_late, args=(reply[1], peer))
                        timer.daemon = True
                        timer.start()
                    elif reply is not None:
                        self.udp.sendto(reply, peer)
                else:
                    conn, _ = self.tcp.accept()
                    threading.Thread(target=self._serve_tcp, args=(conn,), daemon=True).start()

    def _send_late(self, reply: bytes, peer: tuple[str, int]) -> None:
        if not self._stop:
            self.udp.sendto(reply, peer)

    def _serve_tcp(self, conn: socket.socket) -> None:
        conn.settimeout(5)
        with conn:
            try:
                while True:
                    head = _recv_exact(conn, 2)
                    if head is None:
                        return
                    data = _recv_exact(conn, struct.unpack("!H", head)[0])
                    if data is None:
                        return
                    reply = self._answer(data, "tcp")
                    if not isinstance(reply, bytes):
                        return
                    conn.sendall(struct.pack("!H", len(reply)) + reply)
            except OSError:
                return

    def _answer(self, data: bytes, transport: str) -> bytes | tuple[float, bytes] | None:
        qid, _flags, qdcount = struct.unpack("!HHH", data[:6])
        if qdcount != 1:
            return None
        labels, i = [], 12
        while data[i]:
            n = data[i]
            labels.append(data[i + 1 : i + 1 + n].decode("ascii").lower())
            i += 1 + n
        qtype, _qclass = struct.unpack("!HH", data[i + 1 : i + 5])
        question = data[12 : i + 5]
        name = ".".join(labels)
        with self._lock:
            self.queries.append((transport, name, qtype))
        zone = self.zones.get(name, "nxdomain")
        if zone == "drop":
            return None
        delay = 0.0
        if isinstance(zone, tuple) and zone[0] == "delay":
            delay, zone = zone[1], zone[2]
        rcode, tc, answers = 0, 0, []
        if zone == "nxdomain":
            rcode = 3
        elif zone == "servfail":
            rcode = 2
        else:
            if isinstance(zone, tuple):
                zone = zone[1]
                if transport == "udp":
                    tc = 0x0200
                    zone = {}
            for addr in zone.get("a" if qtype == A else "aaaa" if qtype == AAAA else "", []):
                raw = ipaddress.ip_address(addr).packed
                answers.append(struct.pack("!HHHIH", 0xC00C, qtype, 1, 60, len(raw)) + raw)
        flags = 0x8000 | 0x0400 | 0x0100 | 0x0080 | tc | rcode  # QR AA RD RA
        reply = struct.pack("!HHHHHH", qid, flags, 1, len(answers), 0, 0) + question + b"".join(answers)
        return (delay, reply) if delay else reply


def _recv_exact(conn: socket.socket, n: int) -> bytes | None:
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


@contextmanager
def fake_dns(zones: dict[str, Any]) -> Iterator[FakeDNSServer]:
    srv = FakeDNSServer(zones)
    try:
        yield srv
    finally:
        srv.close()


# ---------------------------------------------------------------- clients
def make_app() -> Application:
    app = Application()

    @app.get("/")
    async def index(request: AsyncRequest) -> WebResponse:
        return json_response({"host": request.host, "version": request.http_version})

    @app.websocket("/ws")
    async def ws(request: AsyncRequest) -> None:
        sock = await request.websocket()
        async for msg in sock:
            if msg.type is WSMsgType.TEXT:
                await sock.send_text(f"{request.host}:{msg.data}")

    return app


def port_of(url: str) -> int:
    return int(url.rsplit(":", 1)[1])


@pytest.fixture(params=["sync", "async"])
def kind(request: pytest.FixtureRequest) -> str:
    return str(request.param)


class Driver:
    """The same calls on a SyncClient (in a worker thread) or an AsyncClient."""

    def __init__(self, kind: str, config: ClientConfig) -> None:
        self.client: SyncClient | AsyncClient = (
            SyncClient(config=config) if kind == "sync" else AsyncClient(config=config)
        )

    async def get(self, url: str, **kw: Any) -> Response:
        c = self.client
        if isinstance(c, SyncClient):
            return await asyncio.to_thread(c.get, url, **kw)
        return await c.get(url, **kw)

    async def ws_echo(self, url: str, text: str) -> str:
        c = self.client
        if isinstance(c, SyncClient):

            def run() -> str:
                assert isinstance(c, SyncClient)
                with c.websocket(url) as ws:
                    ws.send_text(text)
                    return ws.receive_text()

            return await asyncio.to_thread(run)
        async with await c.websocket(url) as aws:
            await aws.send_text(text)
            return await aws.receive_text()

    async def close(self) -> None:
        if isinstance(self.client, SyncClient):
            await asyncio.to_thread(self.client.close)
        else:
            await self.client.close()


@asynccontextmanager
async def driver(
    kind: str, dns: FakeDNSServer, resolver_kw: dict[str, Any] | None = None, **kw: Any
) -> AsyncIterator[Driver]:
    resolver = NativeResolver(nameservers=[dns.address], **(resolver_kw or {}))
    d = Driver(kind, ClientConfig(trust_env=False, resolver=resolver, **kw))
    try:
        yield d
    finally:
        await d.close()


def allow_all(host: str, address: Any, port: int) -> bool:
    return True


LOCAL = {"a": ["127.0.0.1"], "aaaa": ["::1"]}


# ---------------------------------------------------------------- configuration
def test_defaults_and_native_options() -> None:
    o = NativeResolver().to_native()
    assert (o.enabled, o.nameservers, o.timeout_ms, o.tries, o.rotate) == (True, [], 0, 0, False)
    r = NativeResolver(
        nameservers=["192.0.2.1", "192.0.2.2:5353", "2001:db8::1", "[2001:db8::2]:53"],
        timeout=0.25,
        tries=2,
        rotate=True,
    )
    assert r.nameservers == ("192.0.2.1", "192.0.2.2:5353", "2001:db8::1", "[2001:db8::2]:53")
    o = r.to_native()
    assert (o.nameservers, o.timeout_ms, o.tries, o.rotate) == (list(r.nameservers), 250, 2, True)
    assert hash(r) == hash(NativeResolver(nameservers=list(r.nameservers), timeout=0.25, tries=2, rotate=True))


@pytest.mark.parametrize(
    ("kw", "exc"),
    [
        ({"nameservers": "192.0.2.1"}, TypeError),
        ({"nameservers": b"192.0.2.1"}, TypeError),
        ({"nameservers": {"192.0.2.1"}}, TypeError),
        ({"nameservers": [53]}, TypeError),
        ({"nameservers": []}, ValueError),
        ({"nameservers": ["dns.example"]}, ValueError),
        ({"nameservers": ["192.0.2.1:0"]}, ValueError),
        ({"nameservers": ["192.0.2.1:65536"]}, ValueError),
        ({"nameservers": ["192.0.2.1:"]}, ValueError),
        ({"nameservers": ["192.0.2.1:x"]}, ValueError),
        ({"nameservers": ["[2001:db8::1"]}, ValueError),
        ({"nameservers": ["[2001:db8::1]53"]}, ValueError),
        ({"nameservers": ["[2001:db8::1]:"]}, ValueError),
        ({"nameservers": ["[192.0.2.1]:53"]}, None),  # bracketed IPv4 is still an address
        ({"nameservers": ["fe80::1%eth0"]}, ValueError),
        ({"nameservers": ["[fe80::1%eth0]:53"]}, ValueError),
        ({"nameservers": ["192.0.2.1"] * 33}, ValueError),
        # Valid syntax, but longer than the core accepts: refused here, not per lookup.
        ({"nameservers": ["192.0.2.1:" + "0" * 60 + "53"]}, ValueError),
        ({"nameservers": ["[" + "0000:" * 7 + "0001]:" + "0" * 21 + "53"]}, ValueError),
        ({"timeout": 0}, ValueError),
        ({"timeout": -1.0}, ValueError),
        ({"timeout": math.nan}, ValueError),
        ({"timeout": math.inf}, ValueError),
        ({"timeout": 301}, ValueError),
        ({"timeout": True}, ValueError),
        ({"timeout": "1"}, ValueError),
        ({"tries": 0}, ValueError),
        ({"tries": 17}, ValueError),
        ({"tries": 1.5}, ValueError),
        ({"tries": True}, ValueError),
        ({"rotate": 1}, TypeError),
    ],
)
def test_invalid_config(kw: dict[str, Any], exc: type[Exception] | None) -> None:
    if exc is None:
        NativeResolver(**kw)
        return
    with pytest.raises(exc):
        NativeResolver(**kw)


def test_native_options_are_checked_again() -> None:
    """The native side does not trust its caller either."""
    o = _core.PoolOptions()
    for bad in (["dns.example"], ["192.0.2.1:99999"], ["[::1"], ["fe80::1%1"], ["192.0.2.1"] * 33):
        d = _core.DnsOptions()
        d.nameservers = bad
        with pytest.raises(InvalidRequestError):
            o.dns = d
    for field, value in (("timeout_ms", -1), ("timeout_ms", 300_001), ("tries", -1), ("tries", 17)):
        d = _core.DnsOptions()
        setattr(d, field, value)
        with pytest.raises(InvalidRequestError):
            o.dns = d


async def test_pool_without_native_resolver_refuses_resolve(kind: str) -> None:
    async with Driver_(kind, ClientConfig(trust_env=False)) as d:
        pool = d.client._pool_for(_url("http://a.test/"))
        if kind == "sync":
            with pytest.raises(InvalidRequestError, match="no native resolver"):
                await asyncio.to_thread(pool.resolve_sync, "a.test", 1.0)
        else:
            bridge = d.client._loop_bridge()
            fut = bridge.loop.create_future()
            pool.resolve("a.test", 1.0, bridge.native, fut)
            with pytest.raises(InvalidRequestError, match="no native resolver"):
                await fut


def test_both_clients_accept_it() -> None:
    """Parity: the same config object for SyncClient and AsyncClient; alone it does not pin."""
    for cls in (SyncClient, AsyncClient):
        c = cls(resolver=NativeResolver(), trust_env=False)
        assert c._pinning is False
        assert cls(resolver=NativeResolver(), address_filter=allow_all)._pinning is True
        pool = c._pool_for(_url("http://a.test/"))
        assert pool is not None


@asynccontextmanager
async def Driver_(kind: str, config: ClientConfig) -> AsyncIterator[Driver]:
    d = Driver(kind, config)
    try:
        yield d
    finally:
        await d.close()


def _url(u: str) -> Any:
    from wirehawk.http import URL

    return URL(u)


# ---------------------------------------------------------------- answers
@pytest.mark.parametrize("filtered", [False, True], ids=["plain", "filtered"])
async def test_request_and_websocket(serve, kind: str, filtered: bool) -> None:
    extra = {"address_filter": allow_all} if filtered else {}
    with fake_dns({"svc.test": LOCAL}) as dns, serve(make_app()) as srv:
        port = port_of(srv.url())
        async with driver(kind, dns, **extra) as c:
            r = await c.get(f"http://svc.test:{port}/")
            assert r.json()["host"] == f"svc.test:{port}"
            assert await c.ws_echo(f"ws://svc.test:{port}/ws", "hi") == f"svc.test:{port}:hi"
    assert {q for t, n, q in dns.queries if n == "svc.test"} == {A, AAAA}


async def test_a_and_aaaa_answers_reach_the_filter_in_order(serve, kind: str) -> None:
    seen: list[Any] = []

    def record(host: str, address: Any, port: int) -> bool:
        seen.append(address)
        return True

    zone = {"a": ["127.0.0.1", "127.0.0.2"], "aaaa": ["::1"]}
    with fake_dns({"svc.test": zone}) as dns, serve(make_app()) as srv:
        async with driver(kind, dns, address_filter=record) as c:
            await c.get(f"http://svc.test:{port_of(srv.url())}/")
    assert set(seen) == {ip("127.0.0.1"), ip("127.0.0.2"), ip("::1")}
    # The A answer keeps its order (RFC 6724 sorting is stable among equals).
    assert seen.index(ip("127.0.0.1")) < seen.index(ip("127.0.0.2"))


@pytest.mark.parametrize("filtered", [False, True], ids=["plain", "filtered"])
@pytest.mark.parametrize(
    ("zone", "message"),
    [("nxdomain", "not found"), ("servfail", "failure"), ({"a": [], "aaaa": []}, "no addresses")],
    ids=["nxdomain", "servfail", "nodata"],
)
async def test_failures_are_connect_errors(kind: str, filtered: bool, zone: Any, message: str) -> None:
    extra = {"address_filter": allow_all} if filtered else {}
    with fake_dns({"bad.test": zone}) as dns:
        async with driver(kind, dns, {"timeout": 0.2, "tries": 1}, **extra) as c:
            with pytest.raises(ConnectError, match=message) as info:
                await c.get("http://bad.test:1/")
    assert not isinstance(info.value, (ConnectTimeout, AddressBlockedError))
    assert "bad.test" in str(info.value)


async def test_filter_rejects_a_resolved_private_address(serve, kind: str) -> None:
    with fake_dns({"evil.test": {"a": ["127.0.0.1"]}}) as dns, serve(make_app()) as srv:
        async with driver(kind, dns, address_filter=public_address_only) as c:
            with pytest.raises(AddressBlockedError) as info:
                await c.get(f"http://evil.test:{port_of(srv.url())}/")
    assert info.value.addresses == (ip("127.0.0.1"),)
    assert info.value.host == "evil.test"


async def test_truncated_answer_falls_back_to_tcp(serve, kind: str) -> None:
    with fake_dns({"big.test": ("truncate", {"a": ["127.0.0.1"]})}) as dns, serve(make_app()) as srv:
        async with driver(kind, dns) as c:
            r = await c.get(f"http://big.test:{port_of(srv.url())}/")
            assert r.status_code == 200
    assert dns.count("big.test", "udp") >= 1
    assert dns.count("big.test", "tcp") >= 1


async def test_localhost_names_never_query_the_server(kind: str) -> None:
    """localhost and names under it, in any case and with the final dot (RFC 6761)."""
    with fake_dns({}) as dns:
        async with driver(kind, dns) as c:
            pool = c.client._pool_for(_url("http://a.test/"))
            for name in ("localhost", "localhost.", "LOCALHOST.", "foo.localhost.", "Foo.LocalHost"):
                if kind == "sync":
                    addresses, _ = await asyncio.to_thread(pool.resolve_sync, name, 1.0)
                else:
                    client = c.client
                    assert isinstance(client, AsyncClient)
                    bridge = client._loop_bridge()
                    fut = bridge.loop.create_future()
                    pool.resolve(name, 1.0, bridge.native, fut)
                    addresses, _ = await fut
                assert addresses and all(ip(a).is_loopback for a in addresses), (name, addresses)
    assert dns.queries == []


async def test_localhost_never_queries_the_server(serve, kind: str) -> None:
    with fake_dns({}) as dns, serve(make_app()) as srv:
        async with driver(kind, dns) as c:
            r = await c.get(f"http://localhost:{port_of(srv.url())}/")
            assert r.status_code == 200
    assert dns.queries == []


async def test_http3(serve, pki, kind: str) -> None:
    base = dict(tls=pki.client_tls(), http3=True, http_version=HTTPVersion.HTTP_3)
    with fake_dns({"other.test": {"a": ["127.0.0.1"]}}) as dns:
        with serve(make_app(), tls=pki.server_tls(other_host=True), http3=True) as srv:
            port = port_of(srv.url())
            for extra in ({}, {"address_filter": allow_all}):
                async with driver(kind, dns, **base, **extra) as c:
                    r = await c.get(f"https://other.test:{port}/")
                    assert r.json() == {"host": f"other.test:{port}", "version": "HTTP/3"}
        with serve(make_app(), tls=pki.server_tls(other_host=True), http3=True) as srv:
            async with driver(kind, dns, {"timeout": 0.2, "tries": 1}, **base) as c:
                with pytest.raises(ConnectError, match=r"nx\.test"):
                    await c.get(f"https://nx.test:{port_of(srv.url())}/")
    assert dns.count("other.test") >= 2


async def test_proxy_host_name_is_resolved_natively(kind: str) -> None:
    with fake_dns({}) as dns:
        proxy = ProxyConfig("http://proxy.test:3128")
        async with driver(kind, dns, {"timeout": 0.2, "tries": 1}, proxy=proxy) as c:
            with pytest.raises(ConnectError, match=r"proxy\.test: Domain name not found"):
                await c.get("http://example.test/")
    assert dns.count("proxy.test") >= 1
    assert dns.count("example.test") == 0  # a forwarding proxy resolves the target itself


# ---------------------------------------------------------------- timeouts, cancellation, close
@pytest.mark.parametrize("filtered", [False, True], ids=["plain", "filtered"])
async def test_unanswered_lookup_times_out_on_time(kind: str, filtered: bool) -> None:
    extra = {"address_filter": allow_all} if filtered else {}
    with fake_dns({"slow.test": "drop"}) as dns:
        async with driver(kind, dns, {"timeout": 0.1, "tries": 16}, timeout=Timeout(connect=0.5), **extra) as c:
            # Threads that already run may exit meanwhile (an idle system-resolver
            # thread left by an earlier test does after 30 s): look for new ones.
            threads = set(threading.enumerate())
            started = time.monotonic()
            with pytest.raises(ConnectTimeout, match=r"slow\.test" if filtered else "connect timeout"):
                await c.get("http://slow.test:1/")
            elapsed = time.monotonic() - started
            if kind == "async":
                assert not set(threading.enumerate()) - threads  # no lookup thread
            asked = dns.count("slow.test")
            await asyncio.sleep(0.4)
            # The lookup ended with the deadline: no retransmissions after it.
            assert dns.count("slow.test") == asked
    assert 0.45 <= elapsed < 2.0
    assert asked >= 2  # c-ares retried within the budget


async def test_lookup_time_counts_against_the_connect_timeout(serve, kind: str, monkeypatch) -> None:
    budgets: list[float] = []
    charge = Client._charge_lookup

    def spy(url: Any, options: Any, elapsed: float) -> Any:
        charged = charge(url, options, elapsed)
        budgets.append(charged.connect_timeout)
        return charged

    monkeypatch.setattr(Client, "_charge_lookup", staticmethod(spy))
    with fake_dns({"svc.test": ("delay", 0.3, LOCAL)}) as dns, serve(make_app()) as srv:
        url = f"http://svc.test:{port_of(srv.url())}/"
        async with driver(kind, dns, address_filter=allow_all, timeout=Timeout(connect=1.0)) as c:
            assert (await c.get(url)).status_code == 200
        assert len(budgets) == 1 and 0.5 < budgets[0] <= 0.71  # the connect gets what the lookup left
        async with driver(kind, dns, address_filter=allow_all, timeout=Timeout(connect=0.2)) as c:
            with pytest.raises(ConnectTimeout, match="resolving"):
                await c.get(url)


async def test_dns_timeout_before_connect_timeout_is_a_connect_timeout(kind: str) -> None:
    with fake_dns({"slow.test": "drop"}) as dns:
        async with driver(kind, dns, {"timeout": 0.1, "tries": 1}, timeout=Timeout(connect=10)) as c:
            started = time.monotonic()
            with pytest.raises(ConnectTimeout):
                await c.get("http://slow.test:1/")
            assert time.monotonic() - started < 5


@pytest.mark.parametrize("filtered", [False, True], ids=["plain", "filtered"])
async def test_cancel_mid_lookup_ends_it(filtered: bool) -> None:
    """Async cancellation (the sync client's counterpart is close(), below)."""
    extra = {"address_filter": allow_all} if filtered else {}
    with fake_dns({"slow.test": "drop"}) as dns:
        async with driver("async", dns, {"timeout": 0.1, "tries": 16}, timeout=Timeout(connect=10), **extra) as c:
            task = asyncio.create_task(c.get("http://slow.test:1/"))
            while dns.count("slow.test") == 0:
                await asyncio.sleep(0.01)
            task.cancel()
            started = time.monotonic()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert time.monotonic() - started < 0.5
            await asyncio.sleep(0.15)  # a retransmission already on its way
            asked = dns.count("slow.test")
            await asyncio.sleep(0.4)
            assert dns.count("slow.test") == asked  # no lookup left behind
            # The client still works afterwards (same name, fresh lookup).
            dns.zones["slow.test"] = {"a": ["127.0.0.1"]}
            with pytest.raises(ConnectError):
                await c.get("http://slow.test:1/")  # resolves; nothing listens on port 1


@pytest.mark.parametrize("filtered", [False, True], ids=["plain", "filtered"])
async def test_close_mid_lookup(kind: str, filtered: bool) -> None:
    extra = {"address_filter": allow_all} if filtered else {}
    with fake_dns({"slow.test": "drop"}) as dns:
        d = Driver(
            kind,
            ClientConfig(
                trust_env=False,
                resolver=NativeResolver(nameservers=[dns.address], timeout=0.1, tries=16),
                timeout=Timeout(connect=10),
                **extra,
            ),
        )
        task = asyncio.create_task(d.get("http://slow.test:1/"))
        while dns.count("slow.test") == 0:
            await asyncio.sleep(0.01)
        started = time.monotonic()
        await d.close()
        with pytest.raises(ConnectionClosedError, match="client closed"):
            await task
        assert time.monotonic() - started < 2
        await asyncio.sleep(0.15)
        asked = dns.count("slow.test")
        await asyncio.sleep(0.4)
        assert dns.count("slow.test") == asked


# ---------------------------------------------------------------- Timeout.total
@pytest.mark.parametrize("filtered", [False, True], ids=["plain", "filtered"])
@pytest.mark.parametrize("total_first", [True, False], ids=["total-first", "connect-first"])
async def test_silent_server_ends_at_the_earlier_deadline(kind: str, total_first: bool, filtered: bool) -> None:
    """The lookup waits at most min(connect, total); the earlier one names the error.

    Filtered: the client resolves (and its lookup is bounded) itself. Plain:
    the pool's dial resolves, and the request's total deadline abandons it.
    """
    timeout = Timeout(connect=5, total=0.3) if total_first else Timeout(connect=0.3, total=5)
    extra = {"address_filter": allow_all} if filtered else {}
    with fake_dns({"slow.test": "drop"}) as dns:
        async with driver(kind, dns, {"timeout": 0.1, "tries": 16}, timeout=timeout, **extra) as c:
            started = time.monotonic()
            with pytest.raises(TotalTimeout if total_first else ConnectTimeout) as info:
                await c.get("http://slow.test:1/")
            elapsed = time.monotonic() - started
            await asyncio.sleep(0.15)
            asked = dns.count("slow.test")
            await asyncio.sleep(0.4)
            assert dns.count("slow.test") == asked  # the lookup ended with the deadline
    assert 0.25 <= elapsed < 1.3
    if total_first and filtered:
        assert isinstance(info.value.__cause__, ConnectTimeout)
    if not total_first:
        assert not isinstance(info.value, TotalTimeout)


async def test_queued_lookup_ends_at_the_total_deadline(kind: str) -> None:
    """A lookup queued for a slot (all 256 busy) is bounded by Timeout.total too."""
    with fake_dns({f"n{i}.test": "drop" for i in range(256)} | {"late.test": "drop"}) as dns:
        async with driver(
            kind,
            dns,
            {"timeout": 1.0, "tries": 16},
            address_filter=allow_all,
            io_threads=1,
            timeout=Timeout(connect=10, total=0.3),
        ) as c:
            pool = c.client._pool_for(_url("http://n0.test/"))
            with ThreadPoolExecutor(max_workers=256) as busy:
                loop = asyncio.get_running_loop()
                holders = [loop.run_in_executor(busy, pool.resolve_sync, f"n{i}.test", 30.0) for i in range(256)]
                while sum(dns.count(f"n{i}.test") > 0 for i in range(256)) < 256:
                    await asyncio.sleep(0.01)
                started = time.monotonic()
                with pytest.raises(TotalTimeout):
                    await c.get("http://late.test:1/")
                elapsed = time.monotonic() - started
                assert dns.count("late.test") == 0  # never left the queue
                await c.close()
                done = await asyncio.gather(*holders, return_exceptions=True)
    assert all(isinstance(e, ConnectionClosedError) for e in done)
    assert 0.25 <= elapsed < 1.3


@pytest.mark.parametrize("fail_first", [False, True], ids=["first-attempt", "retry"])
async def test_pinned_retries_resolve_natively_within_total(kind: str, monkeypatch, fail_first: bool) -> None:
    """Every attempt resolves through the native resolver, is vetted and pinned, inside Timeout.total."""
    refusal = ConnectError("first pinned dial refused")
    pins: list[list[str]] = []
    vetted: list[Any] = []
    original = Client._pool_for

    class RecordingPool:
        def __init__(self, pool: Any) -> None:
            self.pool = pool

        def __getattr__(self, name: str) -> Any:
            return getattr(self.pool, name)  # resolve / resolve_sync: the native resolver

        def record(self, connect_to: list[str]) -> None:
            pins.append(connect_to)
            if fail_first and len(pins) == 1:
                raise refusal

        def request(self, *args: Any, connect_to: list[str]) -> Any:
            self.record(connect_to)
            return self.pool.request(*args, connect_to=connect_to)

        def request_sync(self, *args: Any, connect_to: list[str]) -> Any:
            self.record(connect_to)
            return self.pool.request_sync(*args, connect_to=connect_to)

    def vet(host: str, address: Any, port: int) -> bool:
        vetted.append(address)
        return True

    monkeypatch.setattr(Client, "_pool_for", lambda self, *args: RecordingPool(original(self, *args)))
    with fake_dns({"svc.test": {"a": ["127.0.0.1"]}}) as dns, socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen()  # TCP connects, but no response arrives before the deadline
        port = sock.getsockname()[1]
        async with driver(
            kind,
            dns,
            address_filter=vet,
            dns_cache_ttl=None,  # every attempt looks the name up again
            retries=RetryConfig(connect_retries=10, backoff_factor=0.05),
            timeout=Timeout(total=0.4),
        ) as c:
            started = time.monotonic()
            with pytest.raises(TotalTimeout) as info:
                await c.get(f"http://svc.test:{port}/")
            elapsed = time.monotonic() - started
    attempts = 2 if fail_first else 1
    assert pins == [["127.0.0.1"]] * attempts
    assert vetted == [ip("127.0.0.1")] * attempts
    assert dns.count("svc.test") == 2 * attempts  # A + AAAA, natively, per attempt
    assert info.value.__cause__ is (refusal if fail_first else None)
    assert elapsed < 1.4


# ---------------------------------------------------------------- the client's DNS cache
async def test_cache_hits_and_clear(serve, kind: str) -> None:
    with fake_dns({"svc.test": LOCAL}) as dns, serve(make_app()) as srv:
        url = f"http://svc.test:{port_of(srv.url())}/"
        async with driver(kind, dns, address_filter=allow_all) as c:
            await c.get(url)
            asked = dns.count("svc.test")
            assert asked == 2  # A + AAAA
            await c.get(url)
            await c.get(url)
            assert dns.count("svc.test") == asked  # cached (dns_cache_ttl)
            c.client.clear_dns_cache("svc.test")
            await c.get(url)
            assert dns.count("svc.test") == 2 * asked
            c.client.clear_dns_cache()
            await c.get(url)
            assert dns.count("svc.test") == 3 * asked
        async with driver(kind, dns, address_filter=allow_all, dns_cache_ttl=None) as c:
            await c.get(url)
            await c.get(url)
            assert dns.count("svc.test") == 5 * asked  # no caching


async def test_concurrent_lookups_share_one_query(serve, kind: str) -> None:
    with fake_dns({"svc.test": ("delay", 0.3, LOCAL)}) as dns, serve(make_app()) as srv:
        url = f"http://svc.test:{port_of(srv.url())}/"
        async with driver(kind, dns, address_filter=allow_all) as c:
            rs = await asyncio.gather(*(c.get(url) for _ in range(5)))
            assert [r.status_code for r in rs] == [200] * 5
    assert dns.count("svc.test") == 2


async def test_lookup_started_before_clear_is_not_cached(serve, kind: str) -> None:
    """A request that joins a lookup started before clear_dns_cache() does not cache its answer."""
    with fake_dns({"svc.test": ("delay", 0.4, LOCAL)}) as dns, serve(make_app()) as srv:
        url = f"http://svc.test:{port_of(srv.url())}/"
        async with driver(kind, dns, address_filter=allow_all) as c:
            first = asyncio.create_task(c.get(url))
            while dns.count("svc.test") < 2:
                await asyncio.sleep(0.01)
            c.client.clear_dns_cache()
            second = asyncio.create_task(c.get(url))  # joins the running lookup
            await asyncio.gather(first, second)
            assert dns.count("svc.test") == 2
            await c.get(url)
            assert dns.count("svc.test") == 4  # neither answer was cached


# ---------------------------------------------------------------- bounds
def _async_pool(c: Driver) -> tuple[Any, Any]:
    client = c.client
    assert isinstance(client, AsyncClient)
    return client._pool_for(_url("http://n0.test/")), client._loop_bridge()


async def test_lookups_beyond_the_limit_queue() -> None:
    """At most 256 names resolve at once per pool; callers for more wait for a slot."""
    with fake_dns({}) as dns:
        dns.zones.update({f"n{i}.test": "drop" for i in range(300)})
        dns.zones["late.test"] = {"a": ["192.0.2.7"]}
        async with driver("async", dns, {"timeout": 1.0, "tries": 1}, io_threads=1) as c:
            pool, bridge = _async_pool(c)

            def resolve(name: str, timeout: float) -> tuple[Any, asyncio.Future[Any]]:
                fut = bridge.loop.create_future()
                return pool.resolve(name, timeout, bridge.native, fut), fut

            busy = [resolve(f"n{i}.test", 30.0) for i in range(256)]
            queued_handle, queued = resolve("late.test", 30.0)
            _, timed = resolve("n299.test", 0.2)
            cancelled_handle, cancelled = resolve("n298.test", 30.0)
            await asyncio.sleep(0.3)
            assert not queued.done()  # waits instead of failing
            assert dns.count("late.test") == 0
            # A queued caller's own deadline still applies.
            with pytest.raises(ConnectTimeout):
                await timed
            # Cancelling a queued caller ends its wait at once.
            cancelled_handle.cancel()
            with pytest.raises(RequestCancelledError):
                await asyncio.wait_for(cancelled, 1)
            # A slot frees: the queued name is looked up and answers.
            busy[0][0].cancel()
            assert await asyncio.wait_for(queued, 5) == (["192.0.2.7"], 0)
            assert dns.count("n298.test") == dns.count("n299.test") == 0  # left the queue unasked
            for h, _ in busy:
                h.cancel()
            done = await asyncio.gather(*(f for _, f in busy), return_exceptions=True)
            assert all(isinstance(e, RequestCancelledError) for e in done)
            del queued_handle


async def test_waiters_are_bounded() -> None:
    """Callers resolving or queued are bounded (4096 per pool); beyond that they fail at once."""
    with fake_dns({f"w{i}.test": "drop" for i in range(4097)}) as dns:
        async with driver("async", dns, {"timeout": 5.0, "tries": 1}, io_threads=1) as c:
            pool, bridge = _async_pool(c)
            futs = []
            for i in range(4097):
                fut = bridge.loop.create_future()
                pool.resolve(f"w{i}.test", 30.0, bridge.native, fut)
                futs.append(fut)
            with pytest.raises(ConnectError, match="too many DNS lookups"):
                await futs[-1]
            assert not any(f.done() for f in futs[:-1])
        # Closing the client fails every waiter, queued ones included.
        done = await asyncio.gather(*futs[:-1], return_exceptions=True)
        assert all(isinstance(e, ConnectionClosedError) for e in done)


async def test_many_concurrent_names_all_resolve(serve, kind: str) -> None:
    """More distinct names than lookup slots at once (address_filter fan-out): all succeed."""
    names = [f"peer{i}.test" for i in range(300)]
    with fake_dns({n: ("delay", 0.3, {"a": ["127.0.0.1"]}) for n in names}) as dns, serve(make_app()) as srv:
        port = port_of(srv.url())
        async with driver(kind, dns, address_filter=allow_all, io_threads=1, limits=Limits(max_connections=400)) as c:
            client = c.client
            if isinstance(client, SyncClient):
                with ThreadPoolExecutor(max_workers=len(names)) as pool:
                    loop = asyncio.get_running_loop()
                    rs = await asyncio.gather(
                        *(loop.run_in_executor(pool, client.get, f"http://{n}:{port}/") for n in names)
                    )
            else:
                rs = await asyncio.gather(*(client.get(f"http://{n}:{port}/") for n in names))
    assert [r.status_code for r in rs] == [200] * len(names)
    assert all(dns.count(n) >= 1 for n in names)


# ---------------------------------------------------------------- the pool gives up abandoned lookups
async def test_websocket_connect_cancelled_mid_lookup_ends_it() -> None:
    with fake_dns({"slow.test": "drop"}) as dns:
        async with driver("async", dns, {"timeout": 0.1, "tries": 16}, timeout=Timeout(connect=10)) as c:
            client = c.client
            assert isinstance(client, AsyncClient)
            task = asyncio.create_task(client.websocket("ws://slow.test:1/ws"))
            while dns.count("slow.test") == 0:
                await asyncio.sleep(0.01)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            await asyncio.sleep(0.15)
            asked = dns.count("slow.test")
            await asyncio.sleep(0.4)
            assert dns.count("slow.test") == asked


async def test_dial_lookup_lives_while_a_request_waits_for_it() -> None:
    with fake_dns({"slow.test": "drop"}) as dns:
        async with driver("async", dns, {"timeout": 0.1, "tries": 16}, timeout=Timeout(connect=10)) as c:
            client = c.client
            assert isinstance(client, AsyncClient)
            a = asyncio.create_task(client.get("http://slow.test:1/"))
            b = asyncio.create_task(client.get("http://slow.test:1/"))
            while dns.count("slow.test") == 0:
                await asyncio.sleep(0.01)
            a.cancel()
            await asyncio.gather(a, return_exceptions=True)
            asked = dns.count("slow.test")
            # c-ares retries after 0.1 s, then backs off (doubling, with jitter).
            await asyncio.sleep(0.35)
            assert dns.count("slow.test") > asked  # b still waits: the lookup goes on
            assert not b.done()
            b.cancel()
            await asyncio.gather(b, return_exceptions=True)
            await asyncio.sleep(0.15)
            asked = dns.count("slow.test")
            # A live lookup would retry within ~0.8-1.5 s of its first query.
            await asyncio.sleep(1.4)
            assert dns.count("slow.test") == asked  # nobody waits: the lookup ended


async def test_request_after_an_abandoned_dial_gets_its_own(serve) -> None:
    with fake_dns({"svc.test": "drop"}) as dns, serve(make_app()) as srv:
        url = f"http://svc.test:{port_of(srv.url())}/"
        async with driver("async", dns, {"timeout": 0.1, "tries": 16}, timeout=Timeout(connect=10, pool=10)) as c:
            client = c.client
            assert isinstance(client, AsyncClient)
            first = asyncio.create_task(client.get(url))
            while dns.count("svc.test") == 0:
                await asyncio.sleep(0.01)
            # In one go: the first request leaves (its dial is abandoned) and a
            # second one arrives while that dial is still being torn down.
            first.cancel()
            dns.zones["svc.test"] = {"a": ["127.0.0.1"]}
            second = asyncio.create_task(client.get(url))
            await asyncio.gather(first, return_exceptions=True)
            r = await asyncio.wait_for(second, 5)
            assert r.status_code == 200


async def test_invalid_names_never_reach_the_server(kind: str) -> None:
    with fake_dns({}) as dns:
        async with driver(kind, dns) as c:
            pool = c.client._pool_for(_url("http://a.test/"))
            for bad in ("", "localhost..", "a..localhost", ".localhost", "a b.test", "a\x00.test", "x" * 300, "é.test"):
                if kind == "sync":
                    with pytest.raises(InvalidRequestError):
                        await asyncio.to_thread(pool.resolve_sync, bad, 1.0)
                else:
                    client = c.client
                    assert isinstance(client, AsyncClient)
                    bridge = client._loop_bridge()
                    fut = bridge.loop.create_future()
                    pool.resolve(bad, 1.0, bridge.native, fut)
                    with pytest.raises(InvalidRequestError):
                        await fut
            # IP literals need no lookup at all.
            if kind == "sync":
                assert await asyncio.to_thread(pool.resolve_sync, "::ffff:192.0.2.1", 1.0) == (["192.0.2.1"], 0)
    assert dns.queries == []
