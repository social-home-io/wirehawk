"""SyncClient address filter and DNS pinning (SSRF guard): ClientConfig(address_filter=, resolver=).

Every behaviour is checked on both SyncClient and AsyncClient (the ``kind`` fixture).
"""

from __future__ import annotations

import asyncio
import errno
import http.server
import ipaddress
import socket
import socketserver
import struct
import threading
import time
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import ExitStack, asynccontextmanager, contextmanager, suppress
from dataclasses import replace
from functools import partial
from typing import Any

import pytest
from wirehawk import AddressBlockedError, ConnectError, ConnectTimeout, InvalidRequestError, TLSError, TotalTimeout
from wirehawk.client import (
    AsyncClient,
    Client,
    ClientConfig,
    HTTPVersion,
    Limits,
    ProxyConfig,
    Response,
    RetryConfig,
    SyncClient,
    Timeout,
    _dns,
    async_client,
    is_public_address,
    public_address_only,
    sync_client,
)
from wirehawk.web import Application, AsyncRequest, WSMsgType, json_response
from wirehawk.web import Response as WebResponse

IP = ipaddress.IPv4Address | ipaddress.IPv6Address
ip = ipaddress.ip_address


# ---------------------------------------------------------------- helpers
def make_app(hits: list[str] | None = None, alt_svc: str | None = None) -> Application:
    app = Application()
    seen = hits if hits is not None else []

    @app.get("/")
    async def index(request: AsyncRequest) -> WebResponse:
        seen.append("/")
        r = json_response({"host": request.host, "version": request.http_version})
        if alt_svc:
            r.headers["Alt-Svc"] = alt_svc
        return r

    @app.get("/redirect")
    async def redirect(request: AsyncRequest) -> WebResponse:
        seen.append("/redirect")
        return WebResponse(status=302, headers={"Location": request.query["to"]})

    @app.get("/target")
    async def target(request: AsyncRequest) -> WebResponse:
        seen.append("/target")
        return WebResponse(text="reached")

    @app.websocket("/ws")
    async def ws(request: AsyncRequest) -> None:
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


def _find_second_loopback() -> str | None:
    """A loopback address other than 127.0.0.1 that a socket can bind to: 127.0.0.2 where
    the whole 127/8 is local (Linux), else ``::1`` (macOS lo0 only has 127.0.0.1)."""
    for family, address in ((socket.AF_INET, "127.0.0.2"), (socket.AF_INET6, "::1")):
        try:
            with socket.socket(family, socket.SOCK_STREAM) as s:
                s.bind((address, 0))
        except OSError:
            continue
        return address
    return None


_SECOND_LOOPBACK = _find_second_loopback()


def second_loopback() -> str:
    """See :func:`_find_second_loopback`; skips the test if there is none."""
    if _SECOND_LOOPBACK is None:
        pytest.skip("needs a second loopback address: 127.0.0.2 is not assignable and IPv6 loopback is unavailable")
    return _SECOND_LOOPBACK


def any_address_for(address: str) -> str:
    """The wildcard to listen on so that both 127.0.0.1 and ``address`` reach the server
    (``::`` is dual-stack: the servers here clear IPV6_V6ONLY)."""
    return "::" if ip(address).version == 6 else "0.0.0.0"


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

    def connections(self) -> int:
        return sum(p.connection_count for g in self.client._pool._groups.values() for p in g.pools)

    async def close(self) -> None:
        if isinstance(self.client, SyncClient):
            self.client.close()
        else:
            await self.client.close()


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
        self.resolver = _dns.SystemResolver(self)
        #: Clear it to hold the lookups until it is set again.
        self.go_on = threading.Event()
        self.go_on.set()

    def __call__(self, host: str) -> tuple[IP, ...]:
        with self._lock:
            self.calls.append(host)
        self.go_on.wait(10)
        time.sleep(self.slow.get(host, 0.0))
        if host not in self.table:
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        return tuple(ip(a) for a in self.table[host])


@pytest.fixture
def fake_dns(monkeypatch: pytest.MonkeyPatch) -> Callable[..., FakeDNS]:
    def install(table: dict[str, list[str]], slow: dict[str, float] | None = None) -> FakeDNS:
        fake = FakeDNS(table, slow)
        monkeypatch.setattr(sync_client, "system_resolver", fake.resolver)
        monkeypatch.setattr(async_client, "system_resolver", fake.resolver)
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
    """The one documented sync/async difference: SyncClient cannot await a resolver."""

    async def resolver(host: str, port: int) -> list[str]:
        return ["127.0.0.1"]

    class Callable_:
        async def __call__(self, host: str, port: int) -> list[str]:
            return ["127.0.0.1"]

    for r in (resolver, Callable_()):
        with pytest.raises(TypeError, match="AsyncClient"):
            SyncClient(config=cfg(resolver=r))
    AsyncClient(config=cfg(resolver=resolver))  # fine


def test_sync_client_refuses_awaitable_from_plain_function() -> None:
    async def inner() -> list[str]:
        return ["127.0.0.1"]

    with SyncClient(config=cfg(resolver=lambda h, p: inner())) as c, pytest.raises(TypeError, match="AsyncClient"):
        c.get("http://svc.test:1/")


# ---------------------------------------------------------------- async filters
async def test_async_filter(serve) -> None:
    """It is awaited for names and literals, one address after the other, and only ``True`` counts."""
    rec, answers = Recorder(lambda h, a, p: a == ip("127.0.0.1")), {}

    async def vetted(host: str, address: IP, port: int) -> bool:
        await asyncio.sleep(0)
        return answers.get(host, rec(host, address, port))

    resolver = static_resolver({"svc.test": ["192.0.2.10", "127.0.0.1"], "no.test": ["127.0.0.1"]})
    with serve(make_app()) as srv:
        port = port_of(srv.url())
        async with AsyncClient(config=cfg(address_filter=vetted, resolver=resolver)) as c:
            assert (await c.get(f"http://svc.test:{port}/")).remote_address.host == "127.0.0.1"
            assert [call[1] for call in rec.calls] == [ip("192.0.2.10"), ip("127.0.0.1")]
            assert (await c.get(f"http://127.0.0.1:{port}/")).status_code == 200
            for answer in (False, None, 1, "yes"):
                answers["no.test"] = answers["127.0.0.1"] = answer
                for host in ("no.test", "127.0.0.1"):
                    with pytest.raises(AddressBlockedError) as info:
                        await c.get(f"http://{host}:{port}/")
                    assert info.value.addresses == (ip("127.0.0.1"),)


async def test_async_filter_for_a_websocket(serve) -> None:
    allowed = True

    async def vetted(host: str, address: IP, port: int) -> bool:
        return allowed and address == ip("127.0.0.1")

    app = Application()

    @app.websocket("/echo")
    async def echo(request: AsyncRequest) -> None:
        ws = await request.websocket()
        await ws.send_text("hi")

    resolver = static_resolver({"svc.test": ["192.0.2.10", "127.0.0.1"]})
    with serve(app) as srv:
        async with AsyncClient(config=cfg(address_filter=vetted, resolver=resolver)) as c:
            url = f"ws://svc.test:{port_of(srv.url())}/echo"
            async with await c.websocket(url) as ws:
                assert await ws.receive_text() == "hi"
            allowed = False
            with pytest.raises(AddressBlockedError):
                await c.websocket(url)


@pytest.mark.parametrize("host", ["127.0.0.1", "svc.test"])
async def test_a_plain_filter_counts_against_the_connect_timeout(kind: str, host: str) -> None:
    """The same for names and literals, in both clients."""

    def slow(host: str, address: IP, port: int) -> bool:
        time.sleep(0.1)
        return True

    resolver = static_resolver({"svc.test": ["127.0.0.1"]})
    for timeout, error in ((Timeout(connect=0.05), ConnectTimeout), (Timeout(connect=5, total=0.05), TotalTimeout)):
        async with driver(kind, address_filter=slow, resolver=resolver, timeout=timeout) as c:
            with pytest.raises(error):
                await c.get(f"http://{host}:1/")


@pytest.mark.parametrize("error", [RuntimeError("db"), TimeoutError("db")])
async def test_async_filter_that_fails_rejects(error: Exception) -> None:
    async def boom(host: str, address: IP, port: int) -> bool:
        raise error

    async with AsyncClient(config=cfg(address_filter=boom)) as c:
        with pytest.raises(AddressBlockedError) as info:
            await c.get("http://127.0.0.1:1/")
        assert info.value.__cause__ is error


@pytest.mark.parametrize("host", ["127.0.0.1", "svc.test"])
@pytest.mark.parametrize(
    ("timeout", "error"), [(Timeout(connect=0.1), ConnectTimeout), (Timeout(connect=5, total=0.1), TotalTimeout)]
)
async def test_async_filter_bounded_by_the_timeouts(host: str, timeout: Timeout, error: type[Exception]) -> None:
    cancelled: list[str] = []

    async def slow(host: str, address: IP, port: int) -> bool:
        try:
            await asyncio.sleep(30)
        except asyncio.CancelledError:
            cancelled.append(host)
            raise
        return True

    resolver = static_resolver({"svc.test": ["127.0.0.1"]})
    async with AsyncClient(config=cfg(address_filter=slow, resolver=resolver, timeout=timeout)) as c:
        with pytest.raises(error):
            await c.get(f"http://{host}:1/")
    assert cancelled == [host]


def test_sync_client_refuses_an_async_filter() -> None:
    async def vetted(host: str, address: IP, port: int) -> bool:
        raise AssertionError("asked")

    for function in (vetted, partial(vetted)):
        with pytest.raises(TypeError, match="async address_filter needs AsyncClient"):
            SyncClient(config=cfg(address_filter=function))


@pytest.mark.filterwarnings("error")
def test_sync_client_refuses_an_awaitable_answer() -> None:
    async def inner() -> bool:
        raise AssertionError("awaited")

    with (
        SyncClient(config=cfg(address_filter=lambda h, a, p: inner())) as c,
        pytest.raises(AddressBlockedError) as info,
    ):
        c.get("http://127.0.0.1:1/")
    assert "needs AsyncClient" in str(info.value.__cause__)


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
        (lambda h, p: ["127.0.0.1", 42], ConnectError, r"invalid address \(int\)"),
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
    other = second_loopback()
    answers = {"svc.test": ["127.0.0.1"]}
    with serve(make_app()) as srv:
        async with driver(kind, resolver=static_resolver(answers)) as c:
            url = f"http://svc.test:{port_of(srv.url())}/"
            assert (await c.get(url)).status_code == 200
            # The name now points elsewhere (nothing listens on `other`; the
            # server is bound to 127.0.0.1 only): the keep-alive connection to
            # 127.0.0.1 must not be reused for it.
            answers["svc.test"] = [other]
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


async def test_cached_answer_expires(serve, kind: str, fake_dns) -> None:
    dns = fake_dns({"svc.test": ["127.0.0.1"]})
    rec = Recorder(lambda h, a, p: True)
    with serve(make_app()) as srv:
        async with driver(kind, address_filter=rec, dns_cache_ttl=0.2) as c:
            url = f"http://svc.test:{port_of(srv.url())}/"
            await c.get(url)
            await c.get(url)  # cached
            assert dns.calls == ["svc.test"]
            await asyncio.sleep(0.3)
            await c.get(url)
    assert dns.calls == ["svc.test", "svc.test"]
    assert len(rec.calls) == 3


@pytest.mark.parametrize("ttl", [0, 0.0, None])
async def test_dns_cache_disabled(serve, kind: str, fake_dns, ttl: float | None) -> None:
    dns = fake_dns({"svc.test": ["127.0.0.1"]})
    with serve(make_app()) as srv:
        async with driver(kind, address_filter=lambda h, a, p: True, dns_cache_ttl=ttl) as c:
            for _ in range(3):
                await c.get(f"http://svc.test:{port_of(srv.url())}/")
    assert dns.calls == ["svc.test"] * 3


async def test_clear_dns_cache_one_host_and_all(serve, kind: str, fake_dns) -> None:
    dns = fake_dns({"a.test": ["127.0.0.1"], "b.test": ["127.0.0.1"]})
    rec = Recorder(lambda h, a, p: True)
    with serve(make_app()) as srv:
        port = port_of(srv.url())
        async with driver(kind, address_filter=rec) as c, driver(kind, address_filter=rec) as other:
            for client in (c, other):
                await client.get(f"http://a.test:{port}/")
                await client.get(f"http://b.test:{port}/")
            assert dns.calls.count("a.test") == 2 and dns.calls.count("b.test") == 2  # one per client
            c.client.clear_dns_cache("A.test")  # one host, any case
            for client in (c, other):
                await client.get(f"http://a.test:{port}/")
                await client.get(f"http://b.test:{port}/")
            assert dns.calls.count("a.test") == 3 and dns.calls.count("b.test") == 2  # the other client kept its
            c.client.clear_dns_cache()  # everything
            await c.get(f"http://a.test:{port}/")
            await c.get(f"http://b.test:{port}/")
            assert dns.calls.count("a.test") == 4 and dns.calls.count("b.test") == 3
            c.client.clear_dns_cache("never-seen.test")  # harmless
    assert len(rec.calls) == 10  # the filter ran on every request, cached or not


@pytest.mark.parametrize("ttl", [-1, float("nan"), float("inf"), "10", True])
def test_dns_cache_ttl_validated(ttl: object) -> None:
    with pytest.raises(ValueError, match="dns_cache_ttl"):
        ClientConfig(dns_cache_ttl=ttl)  # type: ignore[arg-type]


async def test_custom_resolver_is_not_cached(serve, kind: str) -> None:
    calls: list[str] = []

    def resolver(host: str, port: int) -> list[str]:
        calls.append(host)
        return ["127.0.0.1"]

    with serve(make_app()) as srv:
        async with driver(kind, resolver=resolver) as c:
            for _ in range(2):
                await c.get(f"http://a.test:{port_of(srv.url())}/")
    assert calls == ["a.test", "a.test"]


def test_dns_cache_unit() -> None:
    cache = _dns.DNSCache(60)
    answer = (ip("127.0.0.1"),)
    cache.put("A.test", answer, time.monotonic_ns())
    assert cache.get("a.test") == answer
    stale = time.monotonic_ns()
    cache.clear("other.test")
    cache.put("b.test", answer, stale)  # a lookup that started before a clear is not stored
    assert cache.get("b.test") is None and cache.get("a.test") == answer
    cache.put("[::1]", answer, time.monotonic_ns())
    assert cache.get("::1") == answer


async def test_lookup_joined_after_clear_is_not_cached(serve, kind: str, fake_dns) -> None:
    # A request made right after clear_dns_cache() may join a lookup that
    # started before the clear: it uses that answer, but must not cache it.
    dns = fake_dns({"svc.test": ["127.0.0.1"]})
    dns.go_on.clear()
    inflight = dns.resolver._inflight
    with serve(make_app()) as srv:
        url = f"http://svc.test:{port_of(srv.url())}/"
        async with driver(kind, address_filter=lambda h, a, p: True) as c:
            early = asyncio.ensure_future(c.get(url))
            await asyncio.to_thread(_wait_until, lambda: dns.calls == ["svc.test"])  # the lookup is running
            c.client.clear_dns_cache()
            joined = asyncio.ensure_future(c.get(url))
            await asyncio.to_thread(_wait_until, lambda: inflight["svc.test"].waiters == 2)
            dns.go_on.set()
            assert (await early).status_code == 200 and (await joined).status_code == 200
            assert dns.calls == ["svc.test"]  # joined, not a second lookup
            assert (await c.get(url)).status_code == 200
            assert dns.calls == ["svc.test", "svc.test"]  # the pre-clear answer was not cached
            assert (await c.get(url)).status_code == 200
            assert dns.calls == ["svc.test", "svc.test"]  # a post-clear lookup is cached


def test_dns_cache_is_bounded(monkeypatch) -> None:
    monkeypatch.setattr(_dns, "MAX_ENTRIES", 4)
    cache = _dns.DNSCache(60)
    for i in range(10):
        cache.put(f"h{i}.test", (ip("127.0.0.1"),), time.monotonic_ns())
    assert len(cache) == 4
    assert cache.get("h9.test") is not None and cache.get("h0.test") is None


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


def test_system_resolver_bounds_threads() -> None:
    gate = threading.Event()

    def lookup(host: str) -> tuple[IP, ...]:
        gate.wait(5)
        return (ip("127.0.0.1"),)

    r = _dns.SystemResolver(lookup)
    claims = [r.lookup(f"h{i}.test") for i in range(_dns.MAX_WORKERS + 5)]
    assert r._threads == _dns.MAX_WORKERS  # the rest queue
    gate.set()
    for claim in claims:
        assert claim.wait(5) == (ip("127.0.0.1"),)


class StuckDNS:
    """Lookups of ``stuck*`` names block until released one by one; everything else answers at once."""

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.release = threading.Semaphore(0)

    def __call__(self, host: str) -> tuple[IP, ...]:
        self.calls.append(host)
        if host.startswith("stuck"):
            self.release.acquire(timeout=10)
        return (ip("127.0.0.1"),)


def _wait_until(cond: Callable[[], bool], timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not cond():
        assert time.monotonic() < deadline, "condition not reached"
        time.sleep(0.01)


async def test_abandoned_lookups_do_not_starve_later_ones(kind: str) -> None:
    dns = StuckDNS()
    r = _dns.SystemResolver(dns)
    stuck = [r.lookup(f"stuck{i}.test") for i in range(_dns.MAX_WORKERS)]
    _wait_until(lambda: r._busy == _dns.MAX_WORKERS)  # every thread is held
    # Callers that give up (timeout, or cancellation for async ones) on names
    # still waiting for a thread: those lookups must never run.
    for i in range(100):
        claim = r.lookup(f"abandoned{i}.test")
        assert isinstance(claim, _dns.Pending)
        if kind == "sync":
            with pytest.raises(TimeoutError):
                claim.wait(0.001)
        else:
            task = asyncio.ensure_future(claim.wait_async(10))
            await asyncio.sleep(0)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
    assert len(r._pending) == 0 and len(r._inflight) == _dns.MAX_WORKERS
    fresh = r.lookup("fresh.test")
    assert isinstance(fresh, _dns.Pending)
    dns.release.release()  # one thread frees up
    start = time.monotonic()
    answer = await asyncio.to_thread(fresh.wait, 2) if kind == "sync" else await fresh.wait_async(2)
    assert answer == (ip("127.0.0.1"),)
    assert time.monotonic() - start < 1.0
    assert not any(c.startswith("abandoned") for c in dns.calls)
    for _ in stuck:
        dns.release.release()
    for claim in stuck:
        assert isinstance(claim, _dns.Pending)
        claim.wait(5)


async def test_cancelled_async_waiter_is_released_at_once() -> None:
    dns = StuckDNS()
    r = _dns.SystemResolver(dns)
    claim = r.lookup("stuck.test")
    assert isinstance(claim, _dns.Pending)
    task = asyncio.ensure_future(claim.wait_async(10))
    await asyncio.sleep(0.05)
    lk = r._inflight["stuck.test"]
    assert lk.waiters == 1 and len(lk.callbacks) == 1
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert lk.waiters == 0 and lk.callbacks == []  # no reference to the dead future is kept
    dns.release.release()


def test_pending_lookups_are_bounded(monkeypatch) -> None:
    monkeypatch.setattr(_dns, "MAX_WORKERS", 1)
    monkeypatch.setattr(_dns, "MAX_PENDING", 2)
    dns = StuckDNS()
    r = _dns.SystemResolver(dns)
    held = [r.lookup("stuck0.test")]
    _wait_until(lambda: r._busy == 1)
    held += [r.lookup("stuck1.test"), r.lookup("stuck2.test")]
    start = time.monotonic()
    with pytest.raises(ConnectError, match="too many DNS lookups pending"):
        r.lookup("one-more.test")
    assert time.monotonic() - start < 0.5
    assert isinstance(r.lookup("stuck1.test"), _dns.Pending)  # joining a pending name is fine
    for _ in range(3):
        dns.release.release()
    for claim in held:
        assert isinstance(claim, _dns.Pending)
        claim.wait(5)


def test_idle_lookup_threads_exit(monkeypatch) -> None:
    monkeypatch.setattr(_dns, "IDLE_TIMEOUT", 0.05)
    r = _dns.SystemResolver(lambda host: (ip("127.0.0.1"),))
    claim = r.lookup("a.test")
    assert isinstance(claim, _dns.Pending)
    claim.wait(5)
    _wait_until(lambda: r._threads == 0)
    claim = r.lookup("b.test")  # a new thread is started
    assert isinstance(claim, _dns.Pending)
    assert claim.wait(5) == (ip("127.0.0.1"),)


@pytest.mark.parametrize("total_first", [True, False])
@pytest.mark.parametrize("system", [True, False])
async def test_lookup_uses_earlier_deadline(kind: str, fake_dns, total_first: bool, system: bool) -> None:
    # The elapsed bound must beat both the later deadline and the 2 s DNS answer.
    timeout = Timeout(connect=2 if total_first else 0.4, total=0.4 if total_first else 2)
    cancelled = False

    async def slow_async(host: str, port: int) -> list[str]:
        nonlocal cancelled
        try:
            await asyncio.sleep(2)
        except asyncio.CancelledError:
            cancelled = True
            raise
        return ["127.0.0.1"]

    def slow_sync(host: str, port: int) -> list[str]:
        time.sleep(0.6)  # A blocking resolver must return before its deadline is checked.
        return ["127.0.0.1"]

    fake_dns({"svc.test": ["127.0.0.1"]}, {"svc.test": 2})
    resolver = None if system else slow_async if kind == "async" else slow_sync
    async with driver(kind, resolver=resolver, address_filter=lambda *_: True, timeout=timeout) as c:
        # Build the pool before starting the clock. Otherwise a slow first use
        # can exhaust total before DNS starts, with no lookup timeout as cause.
        url = "http://svc.test/"
        c.client._pool_for(c.client._merge_url(url))
        start = time.monotonic()
        with pytest.raises(TotalTimeout if total_first else ConnectTimeout) as info:
            await c.get(url)
        assert time.monotonic() - start < 1.5
    if total_first:
        assert isinstance(info.value.__cause__, ConnectTimeout)
    if not system and kind == "async":
        assert cancelled


@pytest.mark.parametrize("fail_first", [False, True], ids=["first-attempt", "retry"])
async def test_pinned_retries_share_total(kind: str, monkeypatch, fail_first: bool) -> None:
    refusal = ConnectError("first pinned dial refused")
    pins = []
    original = Client._pool_for

    class RecordingPool:
        def __init__(self, pool):
            self.pool = pool

        def record(self, connect_to):
            pins.append(connect_to)
            # A bound but non-listening port need not refuse before the deadline.
            if fail_first and len(pins) == 1:
                raise refusal

        def request(self, *args, connect_to):
            self.record(connect_to)
            return self.pool.request(*args, connect_to=connect_to)

        def request_sync(self, *args, connect_to):
            self.record(connect_to)
            return self.pool.request_sync(*args, connect_to=connect_to)

    monkeypatch.setattr(Client, "_pool_for", lambda self, *args: RecordingPool(original(self, *args)))
    rec = Recorder(lambda *_: True)
    retries = RetryConfig(connect_retries=10, backoff_factor=0.05)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen()  # TCP connects, but no response arrives before the native deadline.
        port = sock.getsockname()[1]
        async with driver(
            kind,
            resolver=static_resolver({"svc.test": ["127.0.0.1"]}),
            address_filter=rec,
            retries=retries,
            timeout=Timeout(total=0.4),
        ) as c:
            start = time.monotonic()
            with pytest.raises(TotalTimeout) as info:
                await c.get(f"http://svc.test:{port}/")
            assert time.monotonic() - start < 1.5
    attempts = 2 if fail_first else 1
    assert len(rec.calls) == attempts
    assert pins == [["127.0.0.1"]] * attempts
    assert info.value.__cause__ is (refusal if fail_first else None)


async def test_total_preserves_filter_and_resolver_errors(kind: str) -> None:
    resolver = static_resolver({"svc.test": ["127.0.0.1"]})
    async with driver(kind, resolver=resolver, address_filter=public_address_only, timeout=Timeout(total=1)) as c:
        with pytest.raises(AddressBlockedError):
            await c.get("http://svc.test/")
        with pytest.raises(ConnectError, match="no such host"):
            await c.get("http://missing.test/")


async def test_lookup_time_counts_against_the_connect_timeout(serve, kind: str, monkeypatch) -> None:
    budgets: list[float] = []
    charge = Client._charge_lookup

    def spy(url: Any, options: Any, elapsed: float) -> Any:
        charged = charge(url, options, elapsed)
        budgets.append(charged.connect_timeout)
        return charged

    monkeypatch.setattr(Client, "_charge_lookup", staticmethod(spy))

    def slow(host: str, port: int) -> list[str]:
        time.sleep(0.3)
        return ["127.0.0.1"]

    with serve(make_app()) as srv:
        async with driver(kind, resolver=slow, timeout=Timeout(connect=1.0)) as c:
            r = await c.get(f"http://svc.test:{port_of(srv.url())}/")
            assert r.status_code == 200
    assert len(budgets) == 1 and 0.5 < budgets[0] <= 0.71  # the connect gets what the lookup left
    async with driver(kind, resolver=lambda h, p: time.sleep(0.3) or ["127.0.0.1"], timeout=Timeout(connect=0.2)) as c:
        with pytest.raises(ConnectTimeout, match="resolving"):
            await c.get("http://svc.test/")


def test_charge_lookup_keeps_other_options() -> None:
    from wirehawk import _core
    from wirehawk.http import URL

    o = _core.RequestOptions()
    o.connect_timeout, o.read_timeout, o.stream, o.version, o.max_body_size = 5.0, 7.0, True, 2, 123
    assert Client._charge_lookup(URL.parse("http://a.test/"), o, 0.0) is o  # nothing spent: shared object
    c = Client._charge_lookup(URL.parse("http://a.test/"), o, 2.0)
    assert c is not o and c.connect_timeout == 3.0
    assert (c.read_timeout, c.stream, c.version, c.max_body_size) == (7.0, True, 2, 123)
    assert o.connect_timeout == 5.0


# ---------------------------------------------------------------- pool: several pins for one host
class _PeerHTTP(socketserver.ThreadingTCPServer):
    daemon_threads = True
    # HTTPServer resolves the host name on bind, which can stall on macOS.
    allow_reuse_address = True


class _PeerHTTP6(_PeerHTTP):
    address_family = socket.AF_INET6

    def server_bind(self) -> None:
        with suppress(OSError):  # dual-stack "::": IPv4 clients too
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


class _PeerHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        local = ipaddress.ip_address(self.connection.getsockname()[0].split("%")[0])
        if isinstance(local, ipaddress.IPv6Address) and local.ipv4_mapped:  # IPv4 via a dual-stack socket
            local = local.ipv4_mapped
        body = str(local).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        pass


@contextmanager
def peer_server(host: str, port: int = 0) -> Iterator[int]:
    srv = (_PeerHTTP6 if ":" in host else _PeerHTTP)((host, port), _PeerHandler)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    try:
        yield srv.server_address[1]
    finally:
        srv.shutdown()
        srv.server_close()


def test_peer_server_binds_without_reverse_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    def unexpected_lookup(host: str) -> str:
        pytest.fail(f"unexpected reverse lookup for {host}")

    monkeypatch.setattr(socket, "getfqdn", unexpected_lookup)
    with peer_server("127.0.0.1") as port:
        assert port > 0


async def test_disjoint_rotation_with_one_connection_per_host(kind: str) -> None:
    """An idle connection to an address no longer vetted gives way under max_connections_per_host."""
    other = second_loopback()
    answers = iter(["127.0.0.1", other] * 3)
    limits = Limits(max_connections_per_host=1, pool_shards=1)
    with peer_server(any_address_for(other)) as port:
        async with driver(
            kind, resolver=lambda h, p: [next(answers)], limits=limits, timeout=Timeout(connect=2, pool=2)
        ) as c:
            for expected in ["127.0.0.1", other] * 3:
                r = await c.get(f"http://rot.test:{port}/")
                assert r.text == expected
                assert c.connections() == 1


async def test_blocked_pin_group_does_not_stop_later_groups(serve, pki, kind: str) -> None:
    """Under max_connections_per_host, a request that can neither use nor evict the idle connection
    (HTTP/1.1 forced, the idle one is HTTP/2 to its own address) must not keep a request with
    another pin from evicting it; once that one is done, the first gets its turn."""
    other = second_loopback()
    proto = serve(make_app(), tls=pki.server_tls(other_host=True))
    listen = replace(proto.config.listen[0], host=any_address_for(other))
    answers = {"other.test": ["127.0.0.1"]}
    limits = Limits(max_connections_per_host=1, pool_shards=1)
    with type(proto)(proto.app, replace(proto.config, listen=(listen,))) as srv:
        url = f"https://other.test:{port_of(srv.url())}/"
        async with driver(
            kind, tls=pki.client_tls(), resolver=static_resolver(answers), limits=limits, timeout=Timeout(pool=5)
        ) as c:
            r = await c.get(url)  # an idle HTTP/2 connection to 127.0.0.1
            assert r.http_version == "HTTP/2" and r.remote_address.host == "127.0.0.1"
            first = asyncio.ensure_future(c.get(url, http_version=HTTPVersion.HTTP_1_1))
            await asyncio.sleep(0.2)  # queued first, can neither use nor evict it
            answers["other.test"] = [other]
            start = time.monotonic()
            second = await c.get(url)
            assert ip(second.remote_address.host) == ip(other) and time.monotonic() - start < 2
            r1 = await first
            assert r1.http_version == "HTTP/1.1" and r1.remote_address.host == "127.0.0.1"
            assert c.connections() == 1


def test_retry_port_in_use(retry_port_in_use, recwarn: pytest.WarningsRecorder) -> None:
    """A port that another process has on the second address costs an attempt, not the test."""
    other = second_loopback()
    family = socket.AF_INET6 if ":" in other else socket.AF_INET
    tried: list[socket.socket] = []

    def setup(stack: ExitStack) -> int:
        first = stack.enter_context(socket.socket())
        first.bind(("127.0.0.1", 0))
        port = first.getsockname()[1]
        tried.append(first)
        if len(tried) == 1:
            competitor.bind((other, port))
            competitor.listen()
        return stack.enter_context(peer_server(other, port))

    with socket.socket(family, socket.SOCK_STREAM) as competitor:
        with retry_port_in_use(setup) as port:
            # At least one more attempt: a parallel test may have the next port as well.
            *failed, last = tried
            assert failed and all(s.fileno() == -1 for s in failed)  # failed attempts are undone
            assert last.getsockname()[1] == port != competitor.getsockname()[1]
            assert any("port taken" in str(w.message) for w in recwarn)
        assert last.fileno() == -1


@pytest.mark.parametrize(("code", "attempts"), [(errno.EADDRINUSE, 16), (errno.EACCES, 1)])
def test_retry_port_in_use_reports_a_lasting_error(
    retry_port_in_use, recwarn: pytest.WarningsRecorder, code: int, attempts: int
) -> None:
    calls: list[int] = []

    def setup(stack: ExitStack) -> None:
        calls.append(1)
        raise OSError(code, f"attempt {len(calls)}")  # recwarn drops repeated texts

    with pytest.raises(OSError) as info, retry_port_in_use(setup):
        pytest.fail("the setup never succeeded")
    assert info.value.errno == code and len(calls) == attempts
    assert sum("port taken" in str(w.message) for w in recwarn) == attempts - 1


def test_retry_port_in_use_leaves_errors_of_the_test_alone(retry_port_in_use) -> None:
    calls: list[int] = []
    with pytest.raises(OSError), retry_port_in_use(lambda stack: calls.append(1)):
        raise OSError(errno.EADDRINUSE, "from the test")
    assert len(calls) == 1


async def test_failed_dial_fails_only_requests_with_that_pin(retry_port_in_use, kind: str) -> None:
    """Concurrent requests pinned to different addresses are dialled, and fail, separately."""
    other = second_loopback()
    calls: list[int] = []
    lock = threading.Lock()

    def resolver(host: str, port: int) -> list[str]:
        with lock:
            calls.append(1)
            return ["127.0.0.1"] if len(calls) == 1 else [other]  # only the first gets the dead one

    def setup(stack: ExitStack) -> int:
        # Reserve the unused endpoint without listening so another worker cannot serve it.
        refused = stack.enter_context(socket.socket())
        refused.bind(("127.0.0.1", 0))
        return stack.enter_context(peer_server(other, refused.getsockname()[1]))

    with retry_port_in_use(setup) as port:
        async with driver(kind, resolver=resolver, timeout=Timeout(connect=2, pool=3)) as c:

            async def one() -> str:
                try:
                    return (await c.get(f"http://mix.test:{port}/")).text
                except (ConnectError, ConnectTimeout):
                    # A bound, non-listening socket can time out instead of refusing the dial.
                    return "failed"

            results = await asyncio.gather(*(one() for _ in range(3)))
    assert sorted(results) == sorted([other, other, "failed"])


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

    with SyncClient(config=cfg()) as c:
        pool = c._pool_for(c._merge_url("http://a.test/"))
        opts = _core.RequestOptions()
        for bad in (["not-an-ip"], ["127.0.0.1:80"], ["[::1]"], [""], ["127.0.0.1"] * 65):
            with pytest.raises(InvalidRequestError):
                pool.request_sync("GET", "http", "a.test", 80, "/", [], None, opts, connect_to=bad)


def test_system_lookup_limits_unique_valid_addresses(monkeypatch: pytest.MonkeyPatch) -> None:
    from unittest.mock import Mock

    def info(address: str) -> tuple[int, int, int, str, tuple[str, int]]:
        return (socket.AF_INET, socket.SOCK_STREAM, 0, "", (address, 0))

    monkeypatch.setattr(_dns, "MAX_ADDRESSES", 2)
    results = Mock(return_value=[info(a) for a in ["bad", "192.0.2.1", "192.0.2.1", "192.0.2.2", "192.0.2.3"]])
    monkeypatch.setattr(socket, "getaddrinfo", results)
    assert _dns._getaddrinfo("svc.test") == (ip("192.0.2.1"), ip("192.0.2.2"))

    results.return_value = [info("bad")]
    with pytest.raises(socket.gaierror) as exc:
        _dns._getaddrinfo("svc.test")
    assert exc.value.errno == socket.EAI_NONAME


def test_custom_resolver_limits_addresses(monkeypatch: pytest.MonkeyPatch) -> None:
    from wirehawk.client import addresses

    monkeypatch.setattr(addresses, "MAX_ADDRESSES", 2)
    result = addresses.check_resolver_result("svc.test", ["192.0.2.1", "::1", "192.0.2.3"])
    assert result == [ip("192.0.2.1"), ip("::1")]


def test_dns_cache_reclaims_expired_entries_before_evicting_live_ones(monkeypatch: pytest.MonkeyPatch) -> None:
    from unittest.mock import Mock

    clock = Mock()
    monkeypatch.setattr(_dns, "time", clock)
    monkeypatch.setattr(_dns, "MAX_ENTRIES", 3)
    cache = _dns.DNSCache(10)
    answer = (ip("192.0.2.1"),)
    clock.monotonic.return_value = 0
    for host in ("first", "second"):
        cache.put(host, answer, 1)
    # Refresh the oldest entry while there is still room.
    clock.monotonic.return_value = 5
    cache.put("first", answer, 2)
    cache.put("third", answer, 2)
    clock.monotonic.return_value = 10
    cache.put("fourth", answer, 3)
    assert len(cache) == 3
    assert cache.get("first") == cache.get("third") == cache.get("fourth") == answer


async def test_async_wait_after_lookup_finished() -> None:
    answer = (ip("192.0.2.1"),)
    resolver = _dns.SystemResolver(lambda host: answer)
    claim = resolver.lookup("svc.test")
    assert await asyncio.to_thread(claim._lookup.done.wait, 2)
    assert await claim.wait_async(0) == answer
    assert claim._lookup.waiters == 0
