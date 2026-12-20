"""Client address filter and DNS pinning (SSRF guard): ClientConfig(address_filter=, resolver=)."""

from __future__ import annotations

import ipaddress
import socket
import socketserver
import struct
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from typing import Any

import pytest
from wirehawk import AddressBlockedError, ConnectError, InvalidRequestError, TLSError
from wirehawk.client import (
    AsyncClient,
    Client,
    ClientConfig,
    HTTPVersion,
    ProxyConfig,
    RetryConfig,
    is_public_address,
    public_address_only,
)
from wirehawk.web import Application, Request, Response, WSMsgType, json_response

IP = ipaddress.IPv4Address | ipaddress.IPv6Address
ip = ipaddress.ip_address


# ---------------------------------------------------------------- helpers
def make_app(hits: list[str] | None = None) -> Application:
    app = Application()
    seen = hits if hits is not None else []

    @app.get("/")
    async def index(request: Request) -> Response:
        seen.append("/")
        return json_response({"host": request.host, "version": request.http_version})

    @app.get("/redirect")
    async def redirect(request: Request) -> Response:
        seen.append("/redirect")
        return Response(status=302, headers={"Location": request.query["to"]})

    @app.get("/target")
    async def target(request: Request) -> Response:
        seen.append("/target")
        return Response(text="reached")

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


# ---------------------------------------------------------------- literal IPs and localhost
def test_ip_literal_blocked_before_connecting(serve) -> None:
    hits: list[str] = []
    with serve(make_app(hits)) as srv, Client(config=cfg(address_filter=public_address_only)) as c:
        with pytest.raises(AddressBlockedError) as info:
            c.get(srv.url() + "/")
    assert hits == []
    err = info.value
    assert isinstance(err, ConnectError)
    assert err.host == "127.0.0.1" and err.port == port_of(srv.url())
    assert err.addresses == (ip("127.0.0.1"),)
    assert "127.0.0.1" in str(err)


async def test_ip_literal_blocked_async(serve) -> None:
    hits: list[str] = []
    with serve(make_app(hits)) as srv:
        async with AsyncClient(config=cfg(address_filter=public_address_only)) as c:
            with pytest.raises(AddressBlockedError):
                await c.get(srv.url() + "/")
    assert hits == []


@pytest.mark.parametrize("literal", ["[::ffff:127.0.0.1]", "[::ffff:7f00:1]", "0x7f.1", "2130706433", "127.1"])
def test_ip_literal_spellings_are_vetted_as_the_address(serve, literal: str) -> None:
    rec = Recorder(public_address_only)
    with serve(make_app()) as srv, Client(config=cfg(address_filter=rec)) as c:
        with pytest.raises(AddressBlockedError):
            c.get(f"http://{literal}:{port_of(srv.url())}/")
    # The filter sees the IPv4 address, never the mapped IPv6 spelling.
    assert [call[1] for call in rec.calls] == [ip("127.0.0.1")]


def test_localhost_resolves_to_loopback_and_is_blocked(serve) -> None:
    rec = Recorder(public_address_only)
    hits: list[str] = []
    with serve(make_app(hits)) as srv, Client(config=cfg(address_filter=rec)) as c:
        url = srv.url(host="localhost") + "/"
        with pytest.raises(AddressBlockedError) as info:
            c.get(url)
    assert hits == []
    seen = {call[1] for call in rec.calls}
    assert ip("127.0.0.1") in seen
    assert all(call[0] == "localhost" and call[2] == port_of(srv.url()) for call in rec.calls)
    assert set(info.value.addresses) == seen


async def test_localhost_blocked_async(serve) -> None:
    rec = Recorder(public_address_only)
    with serve(make_app()) as srv:
        async with AsyncClient(config=cfg(address_filter=rec)) as c:
            with pytest.raises(AddressBlockedError):
                await c.get(srv.url(host="localhost") + "/")
    assert ip("127.0.0.1") in {call[1] for call in rec.calls}


def test_allowed_address_is_the_one_connected_to(serve) -> None:
    """Only addresses the filter passed are dialled: no fallback to a rejected one."""
    with serve(make_app()) as srv:  # listens on 127.0.0.1 only
        url = srv.url(host="localhost") + "/"
        only_v4 = Recorder(lambda h, a, p: a == ip("127.0.0.1"))
        with Client(config=cfg(address_filter=only_v4)) as c:
            r = c.get(url)
            assert r.status_code == 200
            assert r.remote_address.host == "127.0.0.1"
        # Allow only ::1 (nothing listens there): the request must fail
        # instead of falling back to the rejected 127.0.0.1.
        only_v6 = Recorder(lambda h, a, p: a == ip("::1"))
        resolver = static_resolver({"localhost": ["127.0.0.1", "::1"]})
        with Client(config=cfg(address_filter=only_v6, resolver=resolver)) as c:
            with pytest.raises(ConnectError) as info:
                c.get(url)
            assert not isinstance(info.value, AddressBlockedError)


# ---------------------------------------------------------------- mixed answers
def test_mixed_answers_only_passing_ones_used(serve) -> None:
    resolver = static_resolver({"svc.test": ["192.0.2.10", "::1", "127.0.0.1", "2001:db8::5"]})
    rec = Recorder(lambda h, a, p: a == ip("127.0.0.1"))
    with serve(make_app()) as srv, Client(config=cfg(address_filter=rec, resolver=resolver)) as c:
        r = c.get(f"http://svc.test:{port_of(srv.url())}/")
        assert r.status_code == 200
        assert r.json()["host"] == f"svc.test:{port_of(srv.url())}"
        assert r.remote_address.host == "127.0.0.1"
    assert [call[1] for call in rec.calls] == [ip("192.0.2.10"), ip("::1"), ip("127.0.0.1"), ip("2001:db8::5")]


async def test_mixed_answers_async_resolver(serve) -> None:
    async def resolver(host: str, port: int) -> list[IP]:
        assert host == "svc.test"
        return [ip("::ffff:127.0.0.1"), ip("10.0.0.1")]

    rec = Recorder(lambda h, a, p: not a.is_private or a == ip("127.0.0.1"))
    with serve(make_app()) as srv:
        async with AsyncClient(config=cfg(address_filter=rec, resolver=resolver)) as c:
            r = await c.get(f"http://svc.test:{port_of(srv.url())}/")
            assert r.status_code == 200 and r.remote_address.host == "127.0.0.1"
    # The mapped form reaches the filter as IPv4.
    assert [call[1] for call in rec.calls] == [ip("127.0.0.1"), ip("10.0.0.1")]


def test_sync_client_rejects_async_resolver() -> None:
    async def resolver(host: str, port: int) -> list[str]:
        return ["127.0.0.1"]

    with Client(config=cfg(resolver=resolver)) as c, pytest.raises(TypeError, match="AsyncClient"):
        c.get("http://svc.test:1/")


async def test_async_client_accepts_sync_resolver(serve) -> None:
    with serve(make_app()) as srv:
        resolver = static_resolver({"svc.test": ["127.0.0.1"]})
        async with AsyncClient(config=cfg(resolver=resolver)) as c:
            r = await c.get(f"http://svc.test:{port_of(srv.url())}/")
            assert r.json()["host"] == f"svc.test:{port_of(srv.url())}"


# ---------------------------------------------------------------- filter misbehaviour
def test_filter_exception_rejects_and_surfaces(serve) -> None:
    def boom(host: str, address: IP, port: int) -> bool:
        raise RuntimeError("policy store unavailable")

    hits: list[str] = []
    with serve(make_app(hits)) as srv, Client(config=cfg(address_filter=boom)) as c:
        with pytest.raises(AddressBlockedError) as info:
            c.get(srv.url() + "/")
    assert isinstance(info.value.__cause__, RuntimeError)
    assert hits == []


@pytest.mark.parametrize("answer", [None, 1, "yes", [True]])
def test_filter_must_return_true(serve, answer: object) -> None:
    with serve(make_app()) as srv, Client(config=cfg(address_filter=lambda h, a, p: answer)) as c:
        with pytest.raises(AddressBlockedError):
            c.get(srv.url() + "/")


def test_resolver_errors(serve) -> None:
    with Client(config=cfg(resolver=static_resolver({}))) as c, pytest.raises(ConnectError, match="resolve"):
        c.get("http://nowhere.test/")
    with Client(config=cfg(resolver=lambda h, p: [])) as c, pytest.raises(ConnectError, match="no addresses"):
        c.get("http://nowhere.test/")
    with Client(config=cfg(resolver=lambda h, p: ["not an ip"])) as c, pytest.raises(ConnectError, match="invalid"):
        c.get("http://nowhere.test/")


def test_unresolvable_host_with_native_resolution() -> None:
    with Client(config=cfg(address_filter=public_address_only)) as c:
        with pytest.raises(ConnectError, match="resolve") as info:
            c.get("http://does-not-exist.invalid/")
    assert not isinstance(info.value, AddressBlockedError)


def test_blocked_address_is_not_retried(serve) -> None:
    rec = Recorder(public_address_only)
    config = cfg(address_filter=rec, retries=RetryConfig(connect_retries=3, backoff_factor=0.01))
    with serve(make_app()) as srv, Client(config=config) as c, pytest.raises(AddressBlockedError):
        c.get(srv.url() + "/")
    assert len(rec.calls) == 1


# ---------------------------------------------------------------- redirects
def test_redirect_to_blocked_literal(serve) -> None:
    hits: list[str] = []
    # Allow the first hop (named svc.test), refuse anything else.
    rec = Recorder(lambda h, a, p: h == "svc.test")
    resolver = static_resolver({"svc.test": ["127.0.0.1"]})
    with serve(make_app(hits)) as srv, Client(config=cfg(address_filter=rec, resolver=resolver)) as c:
        port = port_of(srv.url())
        with pytest.raises(AddressBlockedError) as info:
            c.get(f"http://svc.test:{port}/redirect?to=http://127.0.0.1:{port}/target")
        assert info.value.host == "127.0.0.1"
    assert hits == ["/redirect"]


async def test_redirect_to_name_resolving_to_blocked_address(serve) -> None:
    hits: list[str] = []
    rec = Recorder(lambda h, a, p: h == "svc.test")
    resolver = static_resolver({"svc.test": ["127.0.0.1"], "evil.test": ["127.0.0.1"]})
    with serve(make_app(hits)) as srv:
        port = port_of(srv.url())
        async with AsyncClient(config=cfg(address_filter=rec, resolver=resolver)) as c:
            with pytest.raises(AddressBlockedError) as info:
                await c.get(f"http://svc.test:{port}/redirect?to=http://evil.test:{port}/target")
            assert info.value.host == "evil.test"
            # The allowed hop works on the same client afterwards.
            assert (await c.get(f"http://svc.test:{port}/target")).text == "reached"
    assert hits == ["/redirect", "/target"]


def test_redirect_hops_each_resolved_and_vetted(serve) -> None:
    rec = Recorder(lambda h, a, p: True)
    resolver = static_resolver({"a.test": ["127.0.0.1"], "b.test": ["127.0.0.1"]})
    with serve(make_app()) as srv, Client(config=cfg(address_filter=rec, resolver=resolver)) as c:
        port = port_of(srv.url())
        r = c.get(f"http://a.test:{port}/redirect?to=http://b.test:{port}/")
        assert r.json()["host"] == f"b.test:{port}"
    assert [call[0] for call in rec.calls] == ["a.test", "b.test"]


# ---------------------------------------------------------------- pinning with TLS
def test_pinned_tls_verifies_against_host_name(serve, pki) -> None:
    resolver = static_resolver({"other.test": ["127.0.0.1"], "localhost": ["127.0.0.1"]})
    config = cfg(tls=pki.client_tls(), resolver=resolver, address_filter=lambda h, a, p: True)
    # The certificate only covers DNS:other.test.
    with serve(make_app(), tls=pki.server_tls(other_host=True)) as srv, Client(config=config) as c:
        port = port_of(srv.url())
        r = c.get(f"https://other.test:{port}/")
        assert r.status_code == 200
        assert r.json() == {"host": f"other.test:{port}", "version": "HTTP/2"}
        assert r.remote_address.host == "127.0.0.1"
        # Same address, but a name the certificate does not cover: refused.
        with pytest.raises(TLSError):
            c.get(f"https://localhost:{port}/")


async def test_pinned_tls_async_http1(serve, pki) -> None:
    resolver = static_resolver({"other.test": ["127.0.0.1"]})
    config = cfg(tls=pki.client_tls(), resolver=resolver, http_version=HTTPVersion.HTTP_1_1)
    with serve(make_app(), tls=pki.server_tls(other_host=True)) as srv:
        port = port_of(srv.url())
        async with AsyncClient(config=config) as c:
            r = await c.get(f"https://other.test:{port}/")
            assert r.json() == {"host": f"other.test:{port}", "version": "HTTP/1.1"}


def test_pooled_connection_not_reused_across_pins(serve) -> None:
    answers = {"svc.test": ["127.0.0.1"]}
    with serve(make_app()) as srv, Client(config=cfg(resolver=static_resolver(answers))) as c:
        url = f"http://svc.test:{port_of(srv.url())}/"
        assert c.get(url).status_code == 200
        # The name now points elsewhere (nothing listens on 127.0.0.2): the
        # keep-alive connection to 127.0.0.1 must not be reused for it.
        answers["svc.test"] = ["127.0.0.2"]
        with pytest.raises(ConnectError):
            c.get(url)
        answers["svc.test"] = ["127.0.0.1"]
        assert c.get(url).status_code == 200


def test_filter_change_applies_to_pooled_connections(serve) -> None:
    allowed = {ip("127.0.0.1")}
    with serve(make_app()) as srv, Client(config=cfg(address_filter=lambda h, a, p: a in allowed)) as c:
        url = srv.url(host="localhost") + "/"
        assert c.get(url).status_code == 200
        allowed.clear()
        with pytest.raises(AddressBlockedError):
            c.get(url)


# ---------------------------------------------------------------- WebSocket
def test_websocket_blocked_and_pinned(serve) -> None:
    hits: list[str] = []
    with serve(make_app(hits)) as srv:
        ws_url = srv.url().replace("http", "ws") + "/ws"
        with Client(config=cfg(address_filter=public_address_only)) as c, pytest.raises(AddressBlockedError):
            c.websocket(ws_url)
        resolver = static_resolver({"svc.test": ["127.0.0.1"]})
        port = port_of(srv.url())
        with Client(config=cfg(resolver=resolver, address_filter=lambda h, a, p: True)) as c:
            with c.websocket(f"ws://svc.test:{port}/ws") as ws:
                ws.send_text("hi")
                assert ws.receive_text() == f"svc.test:{port}:hi"


async def test_websocket_async(serve) -> None:
    with serve(make_app()) as srv:
        port = port_of(srv.url())
        async with AsyncClient(config=cfg(address_filter=public_address_only)) as c:
            with pytest.raises(AddressBlockedError):
                await c.websocket(f"ws://localhost:{port}/ws")
        resolver = static_resolver({"svc.test": ["127.0.0.1"]})
        async with AsyncClient(config=cfg(resolver=resolver)) as c:
            async with await c.websocket(f"ws://svc.test:{port}/ws") as ws:
                await ws.send_text("hi")
                assert await ws.receive_text() == f"svc.test:{port}:hi"


# ---------------------------------------------------------------- HTTP/3
async def test_http3_pinned_and_blocked(serve, pki) -> None:
    resolver = static_resolver({"other.test": ["127.0.0.1"]})
    base = dict(tls=pki.client_tls(), http3=True, http_version=HTTPVersion.HTTP_3)
    with serve(make_app(), tls=pki.server_tls(other_host=True), http3=True) as srv:
        port = port_of(srv.url())
        async with AsyncClient(config=cfg(resolver=resolver, **base)) as c:
            r = await c.get(f"https://other.test:{port}/")
            assert r.json() == {"host": f"other.test:{port}", "version": "HTTP/3"}
        async with AsyncClient(config=cfg(address_filter=public_address_only, **base)) as c:
            with pytest.raises(AddressBlockedError):
                await c.get(f"https://localhost:{port}/")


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


def test_https_through_connect_proxy_tunnels_to_vetted_address(serve, pki) -> None:
    resolver = static_resolver({"other.test": ["127.0.0.1"]})
    with serve(make_app(), tls=pki.server_tls(other_host=True)) as srv, proxy_server() as px:
        port = port_of(srv.url())
        proxy = ProxyConfig(f"http://127.0.0.1:{px.server_address[1]}")
        rec = Recorder(lambda h, a, p: h == "other.test")
        with Client(config=cfg(tls=pki.client_tls(), proxy=proxy, resolver=resolver, address_filter=rec)) as c:
            r = c.get(f"https://other.test:{port}/")
            assert r.json()["host"] == f"other.test:{port}"
        # The proxy was asked for the vetted address, never the name; the
        # proxy's own address was not put through the filter.
        assert px.targets == [f"CONNECT 127.0.0.1:{port} HTTP/1.1"]
        assert [call[0] for call in rec.calls] == ["other.test"]


async def test_plain_http_through_proxy_is_tunnelled_when_pinned(serve) -> None:
    resolver = static_resolver({"svc.test": ["127.0.0.1"]})
    with serve(make_app()) as srv, proxy_server() as px:
        port = port_of(srv.url())
        proxy = ProxyConfig(f"http://127.0.0.1:{px.server_address[1]}")
        async with AsyncClient(config=cfg(proxy=proxy, resolver=resolver)) as c:
            r = await c.get(f"http://svc.test:{port}/")
            assert r.json()["host"] == f"svc.test:{port}"
        # Not "GET http://svc.test/..." (the proxy would resolve the name itself).
        assert px.targets == [f"CONNECT 127.0.0.1:{port} HTTP/1.1"]


def test_blocked_target_never_reaches_the_proxy(serve) -> None:
    with serve(make_app()) as srv, proxy_server() as px:
        proxy = ProxyConfig(f"http://127.0.0.1:{px.server_address[1]}")
        with Client(config=cfg(proxy=proxy, address_filter=public_address_only)) as c:
            with pytest.raises(AddressBlockedError):
                c.get(srv.url(host="localhost") + "/")
        assert px.targets == []


@pytest.mark.parametrize("ipv6", [False, True])
def test_socks5_sends_the_vetted_address(serve, ipv6: bool) -> None:
    answer = "::ffff:127.0.0.1" if ipv6 else "127.0.0.1"
    resolver = static_resolver({"svc.test": [answer]})
    with serve(make_app()) as srv, proxy_server() as px:
        port = port_of(srv.url())
        proxy = ProxyConfig(f"socks5://127.0.0.1:{px.server_address[1]}")
        with Client(config=cfg(proxy=proxy, resolver=resolver)) as c:
            r = c.get(f"http://svc.test:{port}/")
            assert r.json()["host"] == f"svc.test:{port}"
        # The mapped answer is normalised to IPv4 (address type 1).
        assert px.targets == [f"SOCKS 1 127.0.0.1:{port}"]


def test_socks5h_refused_with_address_filter() -> None:
    proxy = ProxyConfig("socks5h://127.0.0.1:9")
    with Client(config=cfg(proxy=proxy, address_filter=public_address_only)) as c:
        with pytest.raises(InvalidRequestError, match="socks5h"):
            c.get("http://example.com/")


def test_proxy_with_http3_still_refused() -> None:
    proxy = ProxyConfig("http://127.0.0.1:9")
    config = cfg(proxy=proxy, resolver=static_resolver({"a.test": ["127.0.0.1"]}), http3=True)
    with Client(config=config) as c, pytest.raises(InvalidRequestError, match="proxy"):
        c.get("https://a.test/", http_version=HTTPVersion.HTTP_3)


# ---------------------------------------------------------------- native validation
def test_native_pin_validation() -> None:
    from wirehawk import _core

    with Client(config=cfg()) as c:
        pool = c._pool_for(c._merge_url("http://a.test/"))
        opts = _core.RequestOptions()
        for bad in (["not-an-ip"], ["127.0.0.1:80"], ["[::1]"], [""], ["127.0.0.1"] * 65):
            with pytest.raises(InvalidRequestError):
                pool.request_sync("GET", "http", "a.test", 80, "/", [], None, opts, connect_to=bad)
