"""Client address filter and DNS pinning (SSRF guard): ClientConfig(address_filter=, resolver=).

Every behaviour is checked on both Client and AsyncClient (the ``kind`` fixture).
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import socketserver
import struct
import threading
import time
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager, contextmanager, suppress
from typing import Any

import pytest
from wirehawk import AddressBlockedError, ConnectError, ConnectTimeout, InvalidRequestError, TLSError
from wirehawk.client import (
    AsyncClient,
    Client,
    ClientConfig,
    HTTPVersion,
    Limits,
    ProxyConfig,
    Response,
    RetryConfig,
    Timeout,
    _dns,
    async_client,
    is_public_address,
    public_address_only,
    sync_client,
)
from wirehawk.web import Application, Request, WSMsgType, json_response
from wirehawk.web import Response as WebResponse

IP = ipaddress.IPv4Address | ipaddress.IPv6Address
ip = ipaddress.ip_address


# ---------------------------------------------------------------- helpers
def make_app(hits: list[str] | None = None, alt_svc: str | None = None) -> Application:
    app = Application()
    seen = hits if hits is not None else []

    @app.get("/")
    async def index(request: Request) -> WebResponse:
        seen.append("/")
        r = json_response({"host": request.host, "version": request.http_version})
        if alt_svc:
            r.headers["Alt-Svc"] = alt_svc
        return r

    @app.get("/redirect")
    async def redirect(request: Request) -> WebResponse:
        seen.append("/redirect")
        return WebResponse(status=302, headers={"Location": request.query["to"]})

    @app.get("/target")
    async def target(request: Request) -> WebResponse:
        seen.append("/target")
        return WebResponse(text="reached")

    @app.websocket("/ws")
    async def ws(request: Request) -> None:
        sock = await request.websocket()
        async for msg in sock:
            if msg.type is WSMsgType.TEXT:
                await sock.send_text(f"{request.host}:{msg.data}")

    return app


class Recorder:
    """An address filter that records every call and allows what ``allow`` says."""

    def __init__(self, allow: Callable[[str, IP, int], bool]) -> None:
        self.allow = allow
        self.calls: list[tuple[str, IP, int]] = []

    def __call__(self, host: str, address: IP, port: int) -> bool:
        self.calls.append((host, address, port))
        return self.allow(host, address, port)


def static_resolver(table: dict[str, list[str]]) -> Callable[[str, int], list[str]]:
    def resolve(host: str, port: int) -> list[str]:
        try:
            return table[host]
        except KeyError:
            raise OSError(f"no such host {host}") from None

    return resolve


def cfg(**kw: Any) -> ClientConfig:
    return ClientConfig(trust_env=False, **kw)


def port_of(url: str) -> int:
    return int(url.rsplit(":", 1)[1])


@pytest.fixture(params=["sync", "async"])
def kind(request: pytest.FixtureRequest) -> str:
    return str(request.param)


class Driver:
    """The same calls on a Client (in a worker thread) or an AsyncClient."""

    def __init__(self, kind: str, config: ClientConfig) -> None:
        self.client: Client | AsyncClient = Client(config=config) if kind == "sync" else AsyncClient(config=config)

    async def get(self, url: str, **kw: Any) -> Response:
        c = self.client
        if isinstance(c, Client):
            return await asyncio.to_thread(c.get, url, **kw)
        return await c.get(url, **kw)

    async def ws_echo(self, url: str, text: str) -> str:
        c = self.client
        if isinstance(c, Client):

            def run() -> str:
                assert isinstance(c, Client)
                with c.websocket(url) as ws:
                    ws.send_text(text)
                    return ws.receive_text()

            return await asyncio.to_thread(run)
        async with await c.websocket(url) as aws:
            await aws.send_text(text)
            return await aws.receive_text()

    def connections(self) -> int:
        return sum(p.connection_count for g in self.client._pools.values() for p in g.pools)

    async def close(self) -> None:
        if isinstance(self.client, Client):
            self.client.close()
        else:
            await self.client.aclose()


@asynccontextmanager
async def driver(kind: str, **kw: Any) -> AsyncIterator[Driver]:
    d = Driver(kind, cfg(**kw))
    try:
        yield d
    finally:
        await d.close()


class FakeDNS:
    """Stands in for getaddrinfo behind the clients' system resolver."""

    def __init__(self, table: dict[str, list[str]], slow: dict[str, float] | None = None) -> None:
        self.table = table
        self.slow = slow or {}
        self.calls: list[str] = []
        self._lock = threading.Lock()

    def __call__(self, host: str) -> tuple[IP, ...]:
        with self._lock:
            self.calls.append(host)
        time.sleep(self.slow.get(host, 0.0))
        if host not in self.table:
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        return tuple(ip(a) for a in self.table[host])


@pytest.fixture
def fake_dns(monkeypatch: pytest.MonkeyPatch) -> Callable[..., FakeDNS]:
    def install(table: dict[str, list[str]], slow: dict[str, float] | None = None) -> FakeDNS:
        fake = FakeDNS(table, slow)
        resolver = _dns.SystemResolver(fake)
        monkeypatch.setattr(sync_client, "system_resolver", resolver)
        monkeypatch.setattr(async_client, "system_resolver", resolver)
        return fake

    return install


# ---------------------------------------------------------------- the helper policy
@pytest.mark.parametrize(
    "value",
    [
        "127.0.0.1",
        "127.255.255.254",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",  # cloud metadata
        "100.64.0.1",  # CGNAT
        "0.0.0.0",
        "0.1.2.3",
        "255.255.255.255",
        "240.0.0.1",
        "224.0.0.1",
        "192.0.2.1",  # documentation
        "198.18.0.1",  # benchmarking
        "::",
        "::1",
        "fe80::1",
        "fc00::1",
        "fd12:3456::1",
        "fec0::1",  # site-local
        "ff02::1",
        "ff0e::1",  # global-scope multicast
        "::ffff:127.0.0.1",  # IPv4-mapped
        "::ffff:10.0.0.1",
        "::127.0.0.1",  # IPv4-compatible (deprecated)
        "64:ff9b::7f00:1",  # NAT64 well-known prefix -> 127.0.0.1
        "64:ff9b::a00:1",  # NAT64 -> 10.0.0.1
        "64:ff9b:1::1",  # NAT64 local-use prefix
        "2002:7f00:1::1",  # 6to4 of 127.0.0.1
        "2002:c0a8:101::1",  # 6to4 of 192.168.1.1
        "2001:0:4136:e378:8000:63bf:80ff:fffe",  # Teredo, client 127.0.0.1
        "2001:db8::1",  # documentation
        "100::1",  # discard-only
    ],
)
def test_public_address_only_rejects(value: str) -> None:
    assert not is_public_address(ip(value))
    assert public_address_only("example.com", ip(value), 443) is False


@pytest.mark.parametrize(
    "value",
    ["8.8.8.8", "1.1.1.1", "93.184.215.14", "2606:4700:4700::1111", "2001:4860:4860::8888", "64:ff9b::808:808"],
)
def test_public_address_only_accepts(value: str) -> None:
    assert is_public_address(ip(value))
    assert public_address_only("example.com", ip(value), 443) is True


def test_public_address_only_rejects_scoped_address() -> None:
    assert not is_public_address(ipaddress.IPv6Address("fe80::1%1"))
    assert not is_public_address(ipaddress.IPv6Address("2001:4860:4860::8888%1"))


# ---------------------------------------------------------------- literal IPs and localhost
async def test_ip_literal_blocked_before_connecting(serve, kind: str) -> None:
    hits: list[str] = []
    with serve(make_app(hits)) as srv:
        async with driver(kind, address_filter=public_address_only) as c:
            with pytest.raises(AddressBlockedError) as info:
                await c.get(srv.url() + "/")
    assert hits == []
    err = info.value
    assert isinstance(err, ConnectError)
    assert err.host == "127.0.0.1" and err.port == port_of(srv.url())
    assert err.addresses == (ip("127.0.0.1"),)
    assert "127.0.0.1" in str(err)


@pytest.mark.parametrize("literal", ["[::ffff:127.0.0.1]", "[::ffff:7f00:1]", "0x7f.1", "2130706433", "127.1"])
async def test_ip_literal_spellings_are_vetted_as_the_address(serve, kind: str, literal: str) -> None:
    rec = Recorder(public_address_only)
    with serve(make_app()) as srv:
        async with driver(kind, address_filter=rec) as c:
            with pytest.raises(AddressBlockedError):
                await c.get(f"http://{literal}:{port_of(srv.url())}/")
    # The filter sees the IPv4 address, never the mapped IPv6 spelling.
    assert [call[1] for call in rec.calls] == [ip("127.0.0.1")]


async def test_localhost_resolves_to_loopback_and_is_blocked(serve, kind: str) -> None:
    # The real system resolver (no fake): localhost is loopback.
    rec = Recorder(public_address_only)
    hits: list[str] = []
    with serve(make_app(hits)) as srv:
        async with driver(kind, address_filter=rec) as c:
            with pytest.raises(AddressBlockedError) as info:
                await c.get(srv.url(host="localhost") + "/")
    assert hits == []
    seen = {call[1] for call in rec.calls}
    assert ip("127.0.0.1") in seen
    assert all(call[0] == "localhost" and call[2] == port_of(srv.url()) for call in rec.calls)
    assert set(info.value.addresses) == seen


async def test_allowed_address_is_the_one_connected_to(serve, kind: str) -> None:
    """Only addresses the filter passed are dialled: no fallback to a rejected one."""
    with serve(make_app()) as srv:  # listens on 127.0.0.1 only
        url = srv.url(host="localhost") + "/"
        async with driver(kind, address_filter=lambda h, a, p: a == ip("127.0.0.1")) as c:
            r = await c.get(url)
            assert r.status_code == 200 and r.remote_address.host == "127.0.0.1"
        # Allow only ::1 (nothing listens there): the request must fail
        # instead of falling back to the rejected 127.0.0.1.
        resolver = static_resolver({"localhost": ["127.0.0.1", "::1"]})
        async with driver(kind, address_filter=lambda h, a, p: a == ip("::1"), resolver=resolver) as c:
            with pytest.raises(ConnectError) as info:
                await c.get(url)
            assert not isinstance(info.value, AddressBlockedError)


# ---------------------------------------------------------------- mixed answers, resolvers
async def test_mixed_answers_only_passing_ones_used(serve, kind: str) -> None:
    resolver = static_resolver({"svc.test": ["192.0.2.10", "::1", "::ffff:127.0.0.1", "2001:db8::5"]})
    rec = Recorder(lambda h, a, p: a == ip("127.0.0.1"))
    with serve(make_app()) as srv:
        async with driver(kind, address_filter=rec, resolver=resolver) as c:
            r = await c.get(f"http://svc.test:{port_of(srv.url())}/")
            assert r.json()["host"] == f"svc.test:{port_of(srv.url())}"
            assert r.remote_address.host == "127.0.0.1"
    # The mapped answer reaches the filter as IPv4.
    assert [call[1] for call in rec.calls] == [ip("192.0.2.10"), ip("::1"), ip("127.0.0.1"), ip("2001:db8::5")]


async def test_async_resolver_with_async_client(serve) -> None:
    async def resolver(host: str, port: int) -> list[IP]:
        assert host == "svc.test"
        return [ip("127.0.0.1"), ip("10.0.0.1")]

    rec = Recorder(lambda h, a, p: a == ip("127.0.0.1"))
    with serve(make_app()) as srv:
        async with AsyncClient(config=cfg(address_filter=rec, resolver=resolver)) as c:
            r = await c.get(f"http://svc.test:{port_of(srv.url())}/")
            assert r.remote_address.host == "127.0.0.1"
    assert [call[1] for call in rec.calls] == [ip("127.0.0.1"), ip("10.0.0.1")]


async def test_async_resolver_bounded_by_connect_timeout() -> None:
    async def resolver(host: str, port: int) -> list[str]:
        await asyncio.sleep(10)
        return ["127.0.0.1"]

    async with AsyncClient(config=cfg(resolver=resolver, timeout=Timeout(connect=0.2))) as c:
        with pytest.raises(ConnectTimeout, match="resolving"):
            await c.get("http://svc.test/")


def test_sync_client_refuses_async_resolver_at_construction() -> None:
    """The one documented sync/async difference: Client cannot await a resolver."""

    async def resolver(host: str, port: int) -> list[str]:
        return ["127.0.0.1"]

    class Callable_:
        async def __call__(self, host: str, port: int) -> list[str]:
            return ["127.0.0.1"]

    for r in (resolver, Callable_()):
        with pytest.raises(TypeError, match="AsyncClient"):
            Client(config=cfg(resolver=r))
    AsyncClient(config=cfg(resolver=resolver))  # fine


def test_sync_client_refuses_awaitable_from_plain_function() -> None:
    async def inner() -> list[str]:
        return ["127.0.0.1"]

    with Client(config=cfg(resolver=lambda h, p: inner())) as c, pytest.raises(TypeError, match="AsyncClient"):
        c.get("http://svc.test:1/")


# ---------------------------------------------------------------- filter / resolver misbehaviour
async def test_filter_exception_rejects_and_surfaces(serve, kind: str) -> None:
    def boom(host: str, address: IP, port: int) -> bool:
        raise RuntimeError("policy store unavailable")

    hits: list[str] = []
    with serve(make_app(hits)) as srv:
        async with driver(kind, address_filter=boom) as c:
            with pytest.raises(AddressBlockedError) as info:
                await c.get(srv.url() + "/")
    assert isinstance(info.value.__cause__, RuntimeError)
    assert hits == []


@pytest.mark.parametrize("answer", [None, 1, "yes", [True]])
async def test_filter_must_return_true(serve, kind: str, answer: object) -> None:
    with serve(make_app()) as srv:
        async with driver(kind, address_filter=lambda h, a, p: answer) as c:
            with pytest.raises(AddressBlockedError):
                await c.get(srv.url() + "/")


async def test_resolver_errors(kind: str) -> None:
    def times_out(host: str, port: int) -> list[str]:
        raise TimeoutError("resolver gave up")

    cases: list[tuple[Any, type[Exception], str]] = [
        (static_resolver({}), ConnectError, "resolve"),
        (lambda h, p: [], ConnectError, "no addresses"),
        (lambda h, p: ["not an ip"], ConnectError, "invalid"),
        (lambda h, p: "127.0.0.1", TypeError, "iterable"),
        (times_out, ConnectTimeout, "resolving"),
    ]
    for resolver, exc, match in cases:
        async with driver(kind, resolver=resolver) as c:
            with pytest.raises(exc, match=match):
                await c.get("http://nowhere.test/")


async def test_unresolvable_host_with_system_resolver(kind: str) -> None:
    async with driver(kind, address_filter=public_address_only) as c:
        with pytest.raises(ConnectError, match="resolve") as info:
            await c.get("http://does-not-exist.invalid/")
    assert not isinstance(info.value, AddressBlockedError)


async def test_blocked_address_is_not_retried(serve, kind: str) -> None:
    rec = Recorder(public_address_only)
    with serve(make_app()) as srv:
        retries = RetryConfig(connect_retries=3, backoff_factor=0.01)
        async with driver(kind, address_filter=rec, retries=retries) as c:
            with pytest.raises(AddressBlockedError):
                await c.get(srv.url() + "/")
    assert len(rec.calls) == 1


# ---------------------------------------------------------------- redirects
async def test_redirect_to_blocked_literal(serve, kind: str) -> None:
    hits: list[str] = []
    rec = Recorder(lambda h, a, p: h == "svc.test")
    resolver = static_resolver({"svc.test": ["127.0.0.1"]})
    with serve(make_app(hits)) as srv:
        port = port_of(srv.url())
        async with driver(kind, address_filter=rec, resolver=resolver) as c:
            with pytest.raises(AddressBlockedError) as info:
                await c.get(f"http://svc.test:{port}/redirect?to=http://127.0.0.1:{port}/target")
            assert info.value.host == "127.0.0.1"
    assert hits == ["/redirect"]


async def test_redirect_to_name_resolving_to_blocked_address(serve, kind: str) -> None:
    hits: list[str] = []
    rec = Recorder(lambda h, a, p: h == "svc.test")
    resolver = static_resolver({"svc.test": ["127.0.0.1"], "evil.test": ["127.0.0.1"]})
    with serve(make_app(hits)) as srv:
        port = port_of(srv.url())
        async with driver(kind, address_filter=rec, resolver=resolver) as c:
            with pytest.raises(AddressBlockedError) as info:
                await c.get(f"http://svc.test:{port}/redirect?to=http://evil.test:{port}/target")
            assert info.value.host == "evil.test"
            assert (await c.get(f"http://svc.test:{port}/target")).text == "reached"
    assert hits == ["/redirect", "/target"]


async def test_redirect_hops_each_resolved_and_vetted(serve, kind: str) -> None:
    rec = Recorder(lambda h, a, p: True)
    resolver = static_resolver({"a.test": ["127.0.0.1"], "b.test": ["127.0.0.1"]})
    with serve(make_app()) as srv:
        port = port_of(srv.url())
        async with driver(kind, address_filter=rec, resolver=resolver) as c:
            r = await c.get(f"http://a.test:{port}/redirect?to=http://b.test:{port}/")
            assert r.json()["host"] == f"b.test:{port}"
    assert [call[0] for call in rec.calls] == ["a.test", "b.test"]


# ---------------------------------------------------------------- pinning with TLS
@pytest.mark.parametrize("version", [HTTPVersion.AUTO, HTTPVersion.HTTP_1_1])
async def test_pinned_tls_verifies_against_host_name(serve, pki, kind: str, version: HTTPVersion) -> None:
    resolver = static_resolver({"other.test": ["127.0.0.1"], "localhost": ["127.0.0.1"]})
    # The certificate only covers DNS:other.test.
    with serve(make_app(), tls=pki.server_tls(other_host=True)) as srv:
        port = port_of(srv.url())
        async with driver(
            kind, tls=pki.client_tls(), resolver=resolver, address_filter=lambda h, a, p: True, http_version=version
        ) as c:
            r = await c.get(f"https://other.test:{port}/")
            expected = "HTTP/2" if version is HTTPVersion.AUTO else "HTTP/1.1"
            assert r.json() == {"host": f"other.test:{port}", "version": expected}
            assert r.remote_address.host == "127.0.0.1"
            # Same address, but a name the certificate does not cover: refused.
            with pytest.raises(TLSError):
                await c.get(f"https://localhost:{port}/")


# ---------------------------------------------------------------- pooled connections
async def test_pooled_connection_not_reused_for_other_addresses(serve, kind: str) -> None:
    answers = {"svc.test": ["127.0.0.1"]}
    with serve(make_app()) as srv:
        async with driver(kind, resolver=static_resolver(answers)) as c:
            url = f"http://svc.test:{port_of(srv.url())}/"
            assert (await c.get(url)).status_code == 200
            # The name now points elsewhere (nothing listens on 127.0.0.2): the
            # keep-alive connection to 127.0.0.1 must not be reused for it.
            answers["svc.test"] = ["127.0.0.2"]
            with pytest.raises(ConnectError):
                await c.get(url)
            answers["svc.test"] = ["127.0.0.1"]
            assert (await c.get(url)).status_code == 200


async def test_pooled_connection_reused_when_its_peer_is_vetted(serve, kind: str) -> None:
    """Rotating DNS answers keep the keep-alive connection, and the per-host limit holds."""
    answers = {"svc.test": ["127.0.0.1"]}
    with serve(make_app()) as srv:
        limits = Limits(max_connections_per_host=1, pool_shards=1)
        async with driver(kind, resolver=static_resolver(answers), limits=limits) as c:
            url = f"http://svc.test:{port_of(srv.url())}/"
            assert (await c.get(url)).status_code == 200
            for rotated in (["127.0.0.3", "127.0.0.1"], ["127.0.0.1", "127.0.0.4"], ["::1", "127.0.0.1"]):
                answers["svc.test"] = rotated
                r = await c.get(url)
                assert r.status_code == 200 and r.remote_address.host == "127.0.0.1"
                assert c.connections() == 1


async def test_filter_change_applies_to_pooled_connections(serve, kind: str) -> None:
    allowed = {ip("127.0.0.1")}
    with serve(make_app()) as srv:
        async with driver(kind, address_filter=lambda h, a, p: a in allowed) as c:
            url = srv.url(host="localhost") + "/"
            assert (await c.get(url)).status_code == 200
            allowed.clear()
            with pytest.raises(AddressBlockedError):
                await c.get(url)


# ---------------------------------------------------------------- system resolver: cache, sharing, concurrency
async def test_answers_cached_but_filter_runs_every_time(serve, kind: str, fake_dns) -> None:
    dns = fake_dns({"svc.test": ["127.0.0.1"]})
    rec = Recorder(lambda h, a, p: True)
    with serve(make_app()) as srv:
        async with driver(kind, address_filter=rec) as c:
            for _ in range(3):
                assert (await c.get(f"http://svc.test:{port_of(srv.url())}/")).status_code == 200
    assert dns.calls == ["svc.test"]
    assert len(rec.calls) == 3


async def test_cached_answer_expires(serve, kind: str, fake_dns, monkeypatch) -> None:
    monkeypatch.setattr(_dns, "TTL", 0.05)
    dns = fake_dns({"svc.test": ["127.0.0.1"]})
    with serve(make_app()) as srv:
        async with driver(kind, address_filter=lambda h, a, p: True) as c:
            await c.get(f"http://svc.test:{port_of(srv.url())}/")
            await asyncio.sleep(0.1)
            await c.get(f"http://svc.test:{port_of(srv.url())}/")
    assert dns.calls == ["svc.test", "svc.test"]


async def test_concurrent_lookups_of_one_name_are_shared(serve, kind: str, fake_dns) -> None:
    dns = fake_dns({"svc.test": ["127.0.0.1"]}, slow={"svc.test": 0.3})
    with serve(make_app()) as srv:
        async with driver(kind, address_filter=lambda h, a, p: True) as c:
            url = f"http://svc.test:{port_of(srv.url())}/"
            results = await asyncio.gather(*(c.get(url) for _ in range(8)))
    assert all(r.status_code == 200 for r in results)
    assert dns.calls == ["svc.test"]


async def test_slow_name_does_not_stall_other_requests(serve, kind: str, fake_dns) -> None:
    dns = fake_dns(
        {"pooled.test": ["127.0.0.1"], "fresh.test": ["127.0.0.1"], "slow.test": ["127.0.0.1"]},
        slow={"slow.test": 3.0},
    )
    with serve(make_app()) as srv:
        port = port_of(srv.url())
        async with driver(kind, address_filter=lambda h, a, p: True, timeout=Timeout(connect=1.0)) as c:
            await c.get(f"http://pooled.test:{port}/")  # warm connection + cached answer
            slow = asyncio.ensure_future(c.get(f"http://slow.test:{port}/"))
            await asyncio.sleep(0.1)  # the slow lookup is running
            start = time.monotonic()
            assert (await c.get(f"http://pooled.test:{port}/")).status_code == 200
            assert (await c.get(f"http://fresh.test:{port}/")).status_code == 200  # needs its own lookup
            assert time.monotonic() - start < 0.8
            with pytest.raises(ConnectTimeout, match=r"resolving slow\.test"):
                await slow
    assert dns.calls.count("slow.test") == 1


def test_system_resolver_bounds_threads_and_cache(monkeypatch) -> None:
    monkeypatch.setattr(_dns, "MAX_ENTRIES", 4)
    gate = threading.Event()

    def lookup(host: str) -> tuple[IP, ...]:
        gate.wait(5)
        return (ip("127.0.0.1"),)

    r = _dns.SystemResolver(lookup)
    futures = [r.lookup(f"h{i}.test") for i in range(_dns.MAX_WORKERS + 5)]
    assert r._threads == _dns.MAX_WORKERS  # the rest queue
    gate.set()
    for f in futures:
        assert not isinstance(f, tuple)
        assert f.result(5) == (ip("127.0.0.1"),)
    assert len(r._cache) == 4
    cached = next(iter(r._cache))
    assert r.lookup(cached) == (ip("127.0.0.1"),)  # answered from the cache, no thread


# ---------------------------------------------------------------- WebSocket
async def test_websocket_blocked_and_pinned(serve, kind: str) -> None:
    with serve(make_app()) as srv:
        port = port_of(srv.url())
        async with driver(kind, address_filter=public_address_only) as c:
            with pytest.raises(AddressBlockedError):
                await c.ws_echo(f"ws://localhost:{port}/ws", "hi")
        resolver = static_resolver({"svc.test": ["127.0.0.1"]})
        async with driver(kind, resolver=resolver, address_filter=lambda h, a, p: True) as c:
            assert await c.ws_echo(f"ws://svc.test:{port}/ws", "hi") == f"svc.test:{port}:hi"


# ---------------------------------------------------------------- HTTP/3
async def test_http3_pinned_and_blocked(serve, pki, kind: str) -> None:
    resolver = static_resolver({"other.test": ["127.0.0.1"]})
    base = dict(tls=pki.client_tls(), http3=True, http_version=HTTPVersion.HTTP_3)
    with serve(make_app(), tls=pki.server_tls(other_host=True), http3=True) as srv:
        port = port_of(srv.url())
        async with driver(kind, resolver=resolver, **base) as c:
            r = await c.get(f"https://other.test:{port}/")
            assert r.json() == {"host": f"other.test:{port}", "version": "HTTP/3"}
        async with driver(kind, address_filter=public_address_only, **base) as c:
            with pytest.raises(AddressBlockedError):
                await c.get(f"https://localhost:{port}/")


async def test_pinned_request_ignores_alt_svc_on_another_port(serve, pki, kind: str) -> None:
    """The filter vetted (address, origin port): an Alt-Svc port was never vetted."""
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    udp.setblocking(False)
    try:
        app = make_app(alt_svc=f'h3=":{udp.getsockname()[1]}"; ma=60')
        resolver = static_resolver({"other.test": ["127.0.0.1"]})
        with serve(app, tls=pki.server_tls(other_host=True)) as srv:
            port = port_of(srv.url())
            async with driver(kind, tls=pki.client_tls(), http3=True, resolver=resolver) as c:
                for _ in range(5):
                    r = await c.get(f"https://other.test:{port}/")
                    assert r.http_version == "HTTP/2"
                    await asyncio.sleep(0.05)
        with pytest.raises(BlockingIOError):
            udp.recv(2048)  # no QUIC packet was ever sent there
    finally:
        udp.close()


# ---------------------------------------------------------------- proxies
class _Proxy(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _ProxyHandler)
        self.targets: list[str] = []


class _ProxyHandler(socketserver.BaseRequestHandler):
    server: _Proxy

    def _read_exact(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = self.request.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("short read")
            buf += chunk
        return buf

    def handle(self) -> None:
        first = self.request.recv(1, socket.MSG_PEEK)
        if first == b"\x05":
            host, port = self._socks5()
        else:
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = self.request.recv(4096)
                if not chunk:
                    return
                data += chunk
            line = data.split(b"\r\n", 1)[0].decode()
            self.server.targets.append(line)
            method, target, _ = line.split(" ")
            if method != "CONNECT":
                self.request.sendall(b"HTTP/1.1 405 No\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            host, _, p = target.rpartition(":")
            host, port = host.strip("[]"), int(p)
        try:
            upstream = socket.create_connection((host, port), timeout=5)
        except OSError:
            return
        if first != b"\x05":
            self.request.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        else:
            self.request.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", port))
        self._relay(upstream)

    def _socks5(self) -> tuple[str, int]:
        _ver, n = self._read_exact(2)
        self._read_exact(n)
        self.request.sendall(b"\x05\x00")
        _ver, _cmd, _rsv, atyp = self._read_exact(4)
        if atyp == 1:
            host = socket.inet_ntoa(self._read_exact(4))
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, self._read_exact(16))
        else:
            host = self._read_exact(self._read_exact(1)[0]).decode()
        (port,) = struct.unpack("!H", self._read_exact(2))
        self.server.targets.append(f"SOCKS {atyp} {host}:{port}")
        return host, port

    def _relay(self, upstream: socket.socket) -> None:
        def pump(src: socket.socket, dst: socket.socket) -> None:
            try:
                while data := src.recv(65536):
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                for s in (src, dst):
                    with suppress(OSError):
                        s.shutdown(socket.SHUT_RDWR)

        t = threading.Thread(target=pump, args=(upstream, self.request), daemon=True)
        t.start()
        pump(self.request, upstream)
        t.join(5)
        upstream.close()


@contextmanager
def proxy_server() -> Iterator[_Proxy]:
    srv = _Proxy()
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()


async def test_https_through_connect_proxy_tunnels_to_vetted_address(serve, pki, kind: str) -> None:
    resolver = static_resolver({"other.test": ["127.0.0.1"]})
    with serve(make_app(), tls=pki.server_tls(other_host=True)) as srv, proxy_server() as px:
        port = port_of(srv.url())
        proxy = ProxyConfig(f"http://127.0.0.1:{px.server_address[1]}")
        rec = Recorder(lambda h, a, p: h == "other.test")
        async with driver(kind, tls=pki.client_tls(), proxy=proxy, resolver=resolver, address_filter=rec) as c:
            r = await c.get(f"https://other.test:{port}/")
            assert r.json()["host"] == f"other.test:{port}"
            await c.get(f"https://other.test:{port}/")  # pooled: the tunnel's peer is the vetted address
        # The proxy was asked for the vetted address, never the name; the
        # proxy's own address was not put through the filter.
        assert px.targets == [f"CONNECT 127.0.0.1:{port} HTTP/1.1"]
        assert [call[0] for call in rec.calls] == ["other.test", "other.test"]


async def test_plain_http_through_proxy_is_tunnelled_when_pinned(serve, kind: str) -> None:
    resolver = static_resolver({"svc.test": ["127.0.0.1"]})
    with serve(make_app()) as srv, proxy_server() as px:
        port = port_of(srv.url())
        proxy = ProxyConfig(f"http://127.0.0.1:{px.server_address[1]}")
        async with driver(kind, proxy=proxy, resolver=resolver) as c:
            r = await c.get(f"http://svc.test:{port}/")
            assert r.json()["host"] == f"svc.test:{port}"
        # Not "GET http://svc.test/..." (the proxy would resolve the name itself).
        assert px.targets == [f"CONNECT 127.0.0.1:{port} HTTP/1.1"]


async def test_blocked_target_never_reaches_the_proxy(serve, kind: str) -> None:
    with serve(make_app()) as srv, proxy_server() as px:
        proxy = ProxyConfig(f"http://127.0.0.1:{px.server_address[1]}")
        async with driver(kind, proxy=proxy, address_filter=public_address_only) as c:
            with pytest.raises(AddressBlockedError):
                await c.get(srv.url(host="localhost") + "/")
        assert px.targets == []


@pytest.mark.parametrize("ipv6", [False, True])
async def test_socks5_sends_the_vetted_address(serve, kind: str, ipv6: bool) -> None:
    answer = "::ffff:127.0.0.1" if ipv6 else "127.0.0.1"
    resolver = static_resolver({"svc.test": [answer]})
    with serve(make_app()) as srv, proxy_server() as px:
        port = port_of(srv.url())
        proxy = ProxyConfig(f"socks5://127.0.0.1:{px.server_address[1]}")
        async with driver(kind, proxy=proxy, resolver=resolver) as c:
            r = await c.get(f"http://svc.test:{port}/")
            assert r.json()["host"] == f"svc.test:{port}"
        # The mapped answer is normalised to IPv4 (address type 1).
        assert px.targets == [f"SOCKS 1 127.0.0.1:{port}"]


async def test_socks5h_refused_for_names_allowed_for_literals(serve, kind: str) -> None:
    with serve(make_app()) as srv, proxy_server() as px:
        port = port_of(srv.url())
        proxy = ProxyConfig(f"socks5h://127.0.0.1:{px.server_address[1]}")
        async with driver(kind, proxy=proxy, address_filter=lambda h, a, p: True) as c:
            with pytest.raises(InvalidRequestError, match="socks5h"):
                await c.get(f"http://localhost:{port}/")
            # An IP literal needs no lookup: vetted locally, sent as an address.
            assert (await c.get(f"http://127.0.0.1:{port}/")).status_code == 200
        async with driver(kind, proxy=proxy, address_filter=public_address_only) as c:
            with pytest.raises(AddressBlockedError):
                await c.get(f"http://127.0.0.1:{port}/")
        assert px.targets == [f"SOCKS 1 127.0.0.1:{port}"]


async def test_proxy_with_http3_still_refused(kind: str) -> None:
    proxy = ProxyConfig("http://127.0.0.1:9")
    async with driver(kind, proxy=proxy, resolver=static_resolver({"a.test": ["127.0.0.1"]}), http3=True) as c:
        with pytest.raises(InvalidRequestError, match="proxy"):
            await c.get("https://a.test/", http_version=HTTPVersion.HTTP_3)


# ---------------------------------------------------------------- native validation
def test_native_pin_validation() -> None:
    from wirehawk import _core

    with Client(config=cfg()) as c:
        pool = c._pool_for(c._merge_url("http://a.test/"))
        opts = _core.RequestOptions()
        for bad in (["not-an-ip"], ["127.0.0.1:80"], ["[::1]"], [""], ["127.0.0.1"] * 65):
            with pytest.raises(InvalidRequestError):
                pool.request_sync("GET", "http", "a.test", 80, "/", [], None, opts, connect_to=bad)
