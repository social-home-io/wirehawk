"""``RedirectConfig(zones=...)``: a redirect must not lead to a more private address than it came from.

Every behaviour is checked on both SyncClient and AsyncClient (the ``kind`` fixture).
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from dataclasses import replace
from typing import Any

import pytest
from test_address_filter import (
    Driver,
    Recorder,
    _Proxy,
    any_address_for,
    driver,
    fake_dns,
    kind,
    make_app,
    port_of,
    proxy_server,
    second_loopback,
    static_resolver,
)
from wirehawk import URL, AddressBlockedError, InvalidRequestError
from wirehawk.client import (
    ClientConfig,
    HTTPVersion,
    NativeResolver,
    ProxyConfig,
    RedirectConfig,
    RedirectZones,
    RetryConfig,
    SyncClient,
    _base,
)
from wirehawk.client.addresses import AddressZone, address_zone
from wirehawk.testing import MockRouter
from wirehawk.web import Application

__all__ = ["fake_dns", "kind"]  # fixtures

ZONES = RedirectConfig(zones=RedirectZones.NO_MORE_PRIVATE)
LOOPBACK, PRIVATE, PUBLIC = AddressZone


def listening(serve: Any, app: Application, host: str) -> Any:
    """``serve(app)`` on another address than 127.0.0.1."""
    server = serve(app)
    listen = replace(server.config.listen[0], host=host)
    return type(server)(server.app, replace(server.config, listen=(listen,)))


# ---------------------------------------------------------------- zones
@pytest.mark.parametrize(
    ("zone", "addresses"),
    [
        (LOOPBACK, ["127.0.0.1", "127.8.8.8", "::1", "0.0.0.0", "::", "::ffff:127.0.0.1", "64:ff9b::7f00:1"]),
        (
            PRIVATE,
            [
                *("10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "224.0.0.1", "240.0.0.1"),
                *("fd00::1", "fe80::1", "fe80::1%lo", "::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:c0a8:101::1"),
                "::127.0.0.1",
            ],
        ),
        (PUBLIC, ["8.8.8.8", "2606:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808"]),
    ],
)
def test_zone_of_an_address(zone: AddressZone, addresses: list[str]) -> None:
    for address in addresses:
        assert address_zone(ipaddress.ip_address(address)) is zone, address


def test_the_option() -> None:
    assert ClientConfig().redirects.zones is RedirectZones.ANY
    with pytest.raises(TypeError, match="zones must be a RedirectZones, not str"):
        RedirectConfig(zones="no-more-private")  # type: ignore[arg-type]


# ---------------------------------------------------------------- without a proxy
@pytest.fixture
def pretend(monkeypatch: pytest.MonkeyPatch) -> Callable[[dict[str, AddressZone]], None]:
    """Give the loopback addresses that a test can listen on another zone."""

    def install(zones: dict[str, AddressZone]) -> None:
        monkeypatch.setattr(_base, "address_zone", lambda address: zones[str(address)])

    return install


@pytest.mark.parametrize("source", AddressZone)
@pytest.mark.parametrize("target", AddressZone)
@pytest.mark.parametrize("by_name", [False, True])
async def test_every_pair_of_zones(
    serve, kind: str, pretend, source: AddressZone, target: AddressZone, by_name: bool
) -> None:
    there = second_loopback()
    pretend({"127.0.0.1": source, there: target})
    # Without a resolver the first request isn't pinned: the native connect looks up its host.
    resolver = static_resolver({"a.test": ["127.0.0.1"], "b.test": [there]}) if by_name else None
    hits: list[str] = []
    with listening(serve, make_app(hits), any_address_for(there)) as srv:
        port = port_of(srv.url())
        shown = f"[{there}]" if ":" in there else there
        first, second = ("a.test", "b.test") if by_name else ("127.0.0.1", shown)
        async with driver(kind, redirects=ZONES, resolver=resolver) as c:
            url = f"http://{first}:{port}/redirect?to=http://{second}:{port}/target"
            if target >= source:
                assert (await c.get(url)).text == "reached"
                return
            with pytest.raises(AddressBlockedError) as info:
                await c.get(url)
            assert hits == ["/redirect"]
            assert (info.value.host, info.value.port) == (second.strip("[]"), port)
            assert info.value.addresses == (ipaddress.ip_address(there),)
            assert info.value.redirect_from == source.name.lower()
            assert f"NO_MORE_PRIVATE after a redirect from a {source.name.lower()} address ({there})" in str(info.value)
            # Each request starts anew: one that names the address itself is fine, and so is not following.
            assert (await c.get(f"http://{second}:{port}/target")).text == "reached"
            assert (await c.get(url, follow_redirects=False)).status_code == 302


async def test_off_by_default(serve, kind: str, pretend) -> None:
    there = second_loopback()
    pretend({})  # not asked
    with listening(serve, make_app(), any_address_for(there)) as srv:
        port = port_of(srv.url())
        shown = f"[{there}]" if ":" in there else there
        async with driver(kind) as c:
            url = f"http://127.0.0.1:{port}/redirect?to=http://{shown}:{port}/target"
            assert (await c.get(url)).text == "reached"


async def test_only_allowed_addresses_of_the_next_host_are_used(serve, kind: str, pretend, fake_dns) -> None:
    there = second_loopback()
    pretend({"127.0.0.1": PUBLIC, there: PRIVATE})
    fake_dns({"both.test": [there, "127.0.0.1"]})
    with listening(serve, make_app(), any_address_for(there)) as srv:
        port = port_of(srv.url())
        async with driver(kind, redirects=ZONES) as c:
            r = await c.get(f"http://127.0.0.1:{port}/redirect?to=http://both.test:{port}/target")
            assert r.remote_address.host.removeprefix("::ffff:") == "127.0.0.1"


async def test_a_name_that_changes_its_address(serve, kind: str, pretend) -> None:
    """DNS rebinding: the redirect stays on the host, whose name leads into the local network by then."""
    there = second_loopback()
    pretend({"127.0.0.1": PUBLIC, there: PRIVATE})
    answers = [["127.0.0.1"], [there]]
    hits: list[str] = []
    with listening(serve, make_app(hits), any_address_for(there)) as srv:
        async with driver(kind, redirects=ZONES, resolver=lambda host, port: answers.pop(0)) as c:
            with pytest.raises(AddressBlockedError):
                await c.get(f"http://evil.test:{port_of(srv.url())}/redirect?to=/target")
    assert hits == ["/redirect"]


async def test_each_redirect_counts_from_the_one_before(serve, kind: str, pretend, fake_dns) -> None:
    """Private to public is fine, and back again is not."""
    there = second_loopback()
    pretend({"127.0.0.1": PUBLIC, there: PRIVATE})
    fake_dns({"lan.test": [there], "public.test": ["127.0.0.1"]})
    hits: list[str] = []
    with listening(serve, make_app(hits), any_address_for(there)) as srv:
        port = port_of(srv.url())
        shown = f"[{there}]" if ":" in there else there
        async with driver(kind, redirects=ZONES) as c:
            back = f"http://public.test:{port}/redirect?to=http://lan.test:{port}/target"
            with pytest.raises(AddressBlockedError):
                await c.get(f"http://{shown}:{port}/redirect", params={"to": back})
    assert hits == ["/redirect", "/redirect"]


async def test_following_one_request_only(serve, kind: str, pretend) -> None:
    there = second_loopback()
    pretend({"127.0.0.1": PUBLIC, there: PRIVATE})
    config = replace(ZONES, follow=False)
    with listening(serve, make_app(), any_address_for(there)) as srv:
        port = port_of(srv.url())
        shown = f"[{there}]" if ":" in there else there
        async with driver(kind, redirects=config) as c:
            url = f"http://127.0.0.1:{port}/redirect?to=http://{shown}:{port}/target"
            assert (await c.get(url)).status_code == 302
            with pytest.raises(AddressBlockedError):
                await c.get(url, follow_redirects=True)


async def test_a_connect_retry_is_checked_too(serve, kind: str, pretend) -> None:
    """The name has another address by then."""
    there = second_loopback()
    pretend({"127.0.0.1": PUBLIC, there: PRIVATE})
    answers = [["127.0.0.1"], ["127.0.0.1"], [there]]  # the first is for the redirecting host itself
    with socket.socket() as closed:  # bound, but nobody listens
        closed.bind(("127.0.0.1", 0))
        with serve(make_app()) as srv:
            retries = RetryConfig(connect_retries=3, backoff_factor=0)
            async with driver(kind, redirects=ZONES, retries=retries, resolver=lambda h, p: answers.pop(0)) as c:
                with pytest.raises(AddressBlockedError):
                    await c.get(f"{srv.url()}/redirect?to=http://evil.test:{closed.getsockname()[1]}/")
    assert answers == []


@pytest.mark.parametrize("version", [HTTPVersion.HTTP_2, HTTPVersion.HTTP_3])
async def test_other_http_versions(serve, pki, kind: str, pretend, version: HTTPVersion) -> None:
    pretend({"127.0.0.1": PUBLIC, "::1": PRIVATE})
    with serve(make_app(), tls=pki.server_tls(), http3=version is HTTPVersion.HTTP_3) as srv:
        async with driver(kind, tls=pki.client_tls(), redirects=ZONES, http_version=version) as c:
            url = srv.url(host="127.0.0.1")
            r = await c.get(f"{url}/redirect?to=/target")
            assert (r.text, r.http_version) == ("reached", f"HTTP/{version.value}")
            with pytest.raises(AddressBlockedError):
                await c.get(f"{url}/redirect?to=https://[::1]:{port_of(url)}/target")


def test_a_peer_that_is_not_known_any_more_counts_as_public() -> None:
    """The native side tells "" when the socket has no peer address any more."""
    with SyncClient(trust_env=False) as client:
        guard = _base.ZoneGuard(client)
        url = URL.parse("http://a.test/")
        guard.answered(url, ("", 0), None)
        guard.redirected()
        assert guard.narrow(url, ["10.0.0.1", "8.8.8.8"]) == ["8.8.8.8"]


async def test_a_request_without_a_redirect_is_not_resolved_here(serve, kind: str, fake_dns) -> None:
    dns = fake_dns({})
    with serve(make_app()) as srv:
        async with driver(kind, redirects=ZONES) as c:
            assert (await c.get(srv.url(host="localhost") + "/target")).text == "reached"
    assert dns.calls == []


async def test_with_an_address_filter(serve, kind: str, pretend) -> None:
    """Both have to allow an address, and the filter sees every request."""
    there = second_loopback()
    pretend({"127.0.0.1": PUBLIC, there: PRIVATE})
    rec = Recorder(lambda host, address, port: host != "refused.test")
    names = {"a.test": ["127.0.0.1"], "lan.test": [there], "refused.test": ["127.0.0.1"]}
    with listening(serve, make_app(), any_address_for(there)) as srv:
        port = port_of(srv.url())
        async with driver(kind, redirects=ZONES, resolver=static_resolver(names), address_filter=rec) as c:
            for name, by in (("lan.test", "NO_MORE_PRIVATE"), ("refused.test", "address_filter")):
                with pytest.raises(AddressBlockedError, match=by) as info:
                    await c.get(f"http://a.test:{port}/redirect?to=http://{name}:{port}/target")
                assert info.value.redirect_from == ("public" if name == "lan.test" else None)
    assert [call[0] for call in rec.calls] == ["a.test", "lan.test", "a.test", "refused.test"]


async def test_with_the_native_resolver(serve, kind: str) -> None:
    with serve(make_app()) as srv:
        port = port_of(srv.url())
        async with driver(kind, redirects=ZONES, resolver=NativeResolver()) as c:
            r = await c.get(f"http://localhost:{port}/redirect?to=http://localhost:{port}/target")
            assert r.text == "reached"


async def test_from_the_local_network_to_this_machine(serve, kind: str) -> None:
    """With real addresses, if this machine has one in a private network."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))  # sends nothing, only picks the address
        except OSError:
            pytest.skip("no route")
        mine = s.getsockname()[0]
    if address_zone(ipaddress.ip_address(mine)) is not PRIVATE:
        pytest.skip("no address in a private network")
    hits: list[str] = []
    with listening(serve, make_app(hits), "0.0.0.0") as srv:
        port = port_of(srv.url())
        async with driver(kind, redirects=ZONES) as c:
            for target in ("127.0.0.1", "localhost", "[::1]", "0.0.0.0", "0x7f.1"):
                with pytest.raises(AddressBlockedError):
                    await c.get(f"http://{mine}:{port}/redirect?to=http://{target}:{port}/target")
            assert "/target" not in hits
            assert (await c.get(f"http://127.0.0.1:{port}/redirect?to=http://{mine}:{port}/target")).text == "reached"


# ---------------------------------------------------------------- proxies, sockets and mocks
@pytest.fixture
def everything_leads_to(monkeypatch: pytest.MonkeyPatch) -> Callable[[int], None]:
    """The proxy connects to a port of this machine, whatever address it is asked for."""
    connect = socket.create_connection

    def install(port: int) -> None:
        def connect_here(address: Any, *args: Any, **kwargs: Any) -> socket.socket:
            return connect(("127.0.0.1", port), *args, **kwargs)

        monkeypatch.setattr(socket, "create_connection", connect_here)

    return install


@pytest.mark.parametrize("scheme", ["http", "socks5"])
async def test_through_a_proxy(serve, kind: str, everything_leads_to, scheme: str) -> None:
    """Its own address says nothing, so what counts is where the tunnel leads."""
    names = {"public.test": ["8.8.8.8"], "lan.test": ["10.0.0.7"], "other.test": ["10.0.0.8", "8.8.4.4"]}
    with serve(make_app()) as srv, proxy_server() as px:
        everything_leads_to(port_of(srv.url()))
        proxy = ProxyConfig(f"{scheme}://127.0.0.1:{px.server_address[1]}")
        async with driver(kind, proxy=proxy, redirects=ZONES, resolver=static_resolver(names)) as c:
            for blocked in ("http://lan.test/target", "http://127.0.0.1/target", "http://[fd00::1]/target"):
                with pytest.raises(AddressBlockedError):
                    await c.get(f"http://public.test/redirect?to={blocked}")
            for start, target in (("public", "other"), ("lan", "public"), ("lan", "lan")):
                r = await c.get(f"http://{start}.test/redirect?to=http://{target}.test/target")
                assert r.text == "reached"
        assert asked(px) == {"8.8.8.8:80", "8.8.4.4:80", "10.0.0.7:80"}


def asked(px: _Proxy) -> set[str]:
    return {line.split(" ")[-1] if line.startswith("SOCKS") else line.split(" ")[1] for line in px.targets}


@pytest.mark.parametrize("scheme", ["http", "socks5"])
@pytest.mark.parametrize("decoy", ["10.0.0.9", "127.0.0.1"])
async def test_a_reused_tunnel(serve, kind: str, everything_leads_to, scheme: str, decoy: str) -> None:
    """The host claims a second address, in the local network. Its tunnel to the public one must not count for it."""
    answers = {"evil.test": ["8.8.8.8"], "lan.test": ["10.0.0.7"]}
    with serve(make_app()) as srv, proxy_server() as px:
        everything_leads_to(port_of(srv.url()))
        proxy = ProxyConfig(f"{scheme}://127.0.0.1:{px.server_address[1]}")
        async with driver(kind, proxy=proxy, redirects=ZONES, resolver=static_resolver(answers)) as c:
            assert (await c.get("http://evil.test/target")).text == "reached"
            answers["evil.test"] = [decoy, "8.8.8.8"]
            r = await c.get("http://evil.test/redirect?to=http://lan.test/target")
            assert r.text == "reached"  # this answer did come from the local network, through a tunnel of its own
            assert asked(px) == {"8.8.8.8:80", f"{decoy}:80", "10.0.0.7:80"}
            answers["evil.test"] = ["8.8.8.8", decoy]
            with pytest.raises(AddressBlockedError):
                await c.get("http://evil.test/redirect?to=http://lan.test/target")


@pytest.mark.parametrize("first_by_proxy", [False, True])
async def test_a_proxy_for_some_hosts_only(
    serve, kind: str, everything_leads_to, monkeypatch: pytest.MonkeyPatch, first_by_proxy: bool
) -> None:
    """``NO_PROXY``: one of the two requests goes to the proxy, the other doesn't."""
    with serve(make_app()) as srv, proxy_server() as px:
        port = port_of(srv.url())
        everything_leads_to(port)
        for name in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY", "NO_PROXY"):
            monkeypatch.delenv(name, raising=False)
        monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{px.server_address[1]}")
        monkeypatch.setenv("no_proxy", "127.0.0.1")
        # Not proxied: loopback. Proxied: whatever the name leads to.
        resolver = static_resolver({"far.test": ["10.0.0.7"]})
        c = Driver(kind, ClientConfig(redirects=ZONES, resolver=resolver))
        try:
            if first_by_proxy:
                with pytest.raises(AddressBlockedError):
                    await c.get(f"http://far.test:{port}/redirect?to=http://127.0.0.1:{port}/target")
            else:
                r = await c.get(f"http://127.0.0.1:{port}/redirect?to=http://far.test:{port}/target")
                assert r.text == "reached"
        finally:
            await c.close()
        assert asked(px) == {f"10.0.0.7:{port}"}


async def test_through_a_proxy_without_following(kind: str) -> None:
    """No redirect to check, so the request goes to the proxy as always, and is not resolved here."""
    with proxy_server() as px:
        proxy = ProxyConfig(f"http://127.0.0.1:{px.server_address[1]}")
        async with driver(kind, proxy=proxy, redirects=ZONES) as c:
            assert (await c.get("http://public.test/", follow_redirects=False)).status_code == 405
        assert px.targets == ["GET http://public.test/ HTTP/1.1"]


async def test_a_proxy_that_resolves_names_itself_is_refused(kind: str) -> None:
    async with driver(kind, proxy=ProxyConfig("socks5h://127.0.0.1:9"), redirects=ZONES) as c:
        with pytest.raises(InvalidRequestError, match=r"socks5h.*RedirectZones"):
            await c.get("http://public.test/")


async def test_a_client_for_a_unix_socket(serve, kind: str, tmp_path) -> None:
    async with driver(kind, unix_path=str(tmp_path / "none.sock"), redirects=ZONES) as c:
        assert c.client._begin_send(c.client.build_request("GET", "http://x/"), None, True).zones is None


async def test_a_redirect_from_a_mock(kind: str) -> None:
    with MockRouter() as router:
        router.get("http://public.test/", status=302, headers={"Location": "http://127.0.0.1/"})
        router.get("http://127.0.0.1/", text="mocked")
        async with driver(kind, redirects=ZONES) as c:
            assert (await c.get("http://public.test/")).text == "mocked"
