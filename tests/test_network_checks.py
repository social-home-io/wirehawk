"""The answers of networks checks that are remembered: never stale, never of another list, never without bound."""

from __future__ import annotations

import gc
import random
import threading
import weakref
from concurrent.futures import ThreadPoolExecutor
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from typing import Any

import pytest
from wirehawk.testing import make_mocked_sync_request
from wirehawk.web import (
    Application,
    NetworkList,
    RateLimit,
    RateLimitKey,
    Request,
    Response,
    RouteTableDef,
    ServerConfig,
    ServerLimits,
)
from wirehawk.web._dispatch import _DispatchBase
from wirehawk.web._networks import FixedNetworks
from wirehawk.web.auth import check_networks
from wirehawk.web.rate_limit import _client
from wirehawk.web.throttle import _stored

PROXY = "10.0.0.1"


def raw(text: str) -> list[str | int | bytes]:
    """``text`` as the peer of a connection, and as a trusted proxy names it."""
    ip = ip_address(text)
    return [text, int(ip) if isinstance(ip, IPv4Address) else ip.packed]


def test_the_same_answers_as_ipaddress() -> None:
    rng = random.Random(1)
    lists = []
    for _ in range(30):
        texts = [f"10.{rng.randrange(4)}.0.0/{rng.choice([14, 16])}" for _ in range(3)]
        texts += [f"fd0{rng.randrange(4)}::/16", f"2001:db8:{rng.randrange(4)}::/48"]
        lists.append(FixedNetworks(ip_network(text, strict=False) for text in rng.sample(texts, 3)))
    addresses = [f"10.{n}.0.7" for n in range(6)] + [f"fd0{n}::7" for n in range(6)]
    addresses += [f"2001:db8:{n}::7" for n in range(6)]
    for _ in range(2):  # asked, then remembered
        for networks in lists:
            for text in addresses:
                expected = any(ip_address(text) in network for network in networks)
                assert [networks.has(address) for address in raw(text)] == [expected] * 2


def test_no_mix_up_of_kinds() -> None:
    """A number, text and bytes that look alike are different clients."""
    networks = FixedNetworks([ip_network("0.0.0.1/32")])
    for _ in range(2):
        assert networks.has(1)
        assert not networks.has(bytes(15) + b"\1")  # ::1
        assert not networks.has("::1")
        assert networks.has("::ffff:0.0.0.1")


def check(app: Application, networks: Any, peer: str, forwarded: str | None = None) -> bool:
    headers = {} if forwarded is None else {"X-Forwarded-For": forwarded}
    request = make_mocked_sync_request("GET", "/", headers, remote=peer, app=app)
    checked = check_networks(networks)
    assert checked is not None
    return _DispatchBase(app, None).in_networks(request, checked)


@pytest.mark.parametrize("proxied", [False, True])
def test_a_list_that_changes_forgets_its_answers(proxied) -> None:
    app = Application(config=ServerConfig(trusted_proxies=[PROXY] if proxied else []))
    home, other = NetworkList(["192.168.0.0/16"]), NetworkList(["192.168.0.0/16"])
    for text in ("192.168.1.20", "fd00::7"):
        client = (PROXY, text) if proxied else (text,)
        home.replace(["192.168.0.0/16", "fd00::/8"])
        assert [check(app, home, *client) for _ in range(2)] == [True, True]
        home.replace(["172.16.0.0/12"])
        assert [check(app, home, *client) for _ in range(2)] == [False, False]
        assert check(app, other, *client) == (text != "fd00::7")  # another list has answers of its own


def test_a_change_while_others_ask() -> None:
    """One network is in every version of the list, one in none: neither answer may ever waver."""
    versions = [["10.0.0.0/8", "11.0.0.0/8"], ["10.0.0.0/8"], ["12.0.0.0/8", "10.0.0.0/8"]]
    home = NetworkList(versions[0])
    app = Application()
    done = threading.Event()

    def ask() -> set[tuple[bool, bool]]:
        found = set()
        while not done.is_set():
            found.add((check(app, home, "10.1.2.3"), check(app, home, "192.0.2.1")))
        return found

    with ThreadPoolExecutor(4) as pool:
        asking = [pool.submit(ask) for _ in range(4)]
        try:
            for n in range(3000):
                home.replace(versions[n % 3])
        finally:
            done.set()
        assert [found.result() for found in asking] == [{(True, False)}] * 4


def test_many_addresses_do_not_fill_the_memory() -> None:
    networks = FixedNetworks([ip_network("fd00::/8")])
    most = 0
    for n in range(5000):
        assert not networks.has(IPv6Address((0x20010DB8 << 96) + n).packed)
        most = max(most, len(networks._answers))
    assert most == 1024
    assert networks.has("fd00::1")


def test_a_replaced_list_is_gone() -> None:
    """A long list that is replaced again and again must not pile up behind its answers."""
    network = ip_network("10.0.0.0/8")
    gone = weakref.ref(network)
    home, app = NetworkList([network]), Application()
    assert check(app, home, "10.1.2.3")
    del network
    home.replace(["11.0.0.0/8"])
    gc.collect()
    assert gone() is None


def test_a_list_of_ones_own() -> None:
    """A subclass says what it has now, as a plain tuple too."""

    class Own(NetworkList):
        @property
        def networks(self) -> Any:
            return (ip_network("11.0.0.0/8"),)

    app = Application()
    assert [check(app, Own(["10.0.0.0/8"]), peer) for peer in ("10.1.2.3", "11.1.2.3")] == [False, True]
    route = app.add_route("GET", "/", lambda request: Response(), networks=["10.0.0.0/8"])
    route.networks = (ip_network("11.0.0.0/8"),)
    request = make_mocked_sync_request("GET", "/", remote="11.1.2.3", app=app)
    assert _DispatchBase(app, None).in_networks(request, route.networks)


def test_routes_of_a_table_share_the_answers() -> None:
    table = RouteTableDef(networks=["10.0.0.0/8"])
    one, two = (table.add_route("GET", path, lambda request: Response()) for path in ("/1", "/2"))
    assert one.networks is two.networks


def test_fixed_networks_are_a_tuple() -> None:
    app = Application(networks=["10.0.0.0/8", "::ffff:192.168.0.0/112"])
    assert app.networks == (ip_network("10.0.0.0/8"), ip_network("192.168.0.0/16"))
    assert isinstance(app.networks, tuple) and repr(app.networks) == repr(tuple(app.networks))
    route = app.add_route("GET", "/", lambda request: Response(), networks=app.networks)
    assert route.networks == app.networks


@pytest.mark.parametrize("text", ["192.0.2.7", "2001:db8::7", "::ffff:192.0.2.7", "fe80::1%eth0"])
def test_one_client_is_one_key_with_and_without_a_proxy(text) -> None:
    direct = make_mocked_sync_request("GET", "/", remote=text, app=Application())
    app = Application(config=ServerConfig(trusted_proxies=[PROXY]))
    proxied = make_mocked_sync_request("GET", "/", {"X-Forwarded-For": text}, remote=PROXY, app=app)
    unproxied = make_mocked_sync_request("GET", "/", remote=text, app=app)
    requests: list[Request] = [direct, unproxied] if "%" in text else [direct, proxied, unproxied]
    assert len({r.client_ip for r in requests}) == len({r.client_network for r in requests}) == 1
    for request in requests:
        for key in (RateLimitKey.PRINCIPAL, RateLimitKey.CLIENT, lambda request: None):
            assert RateLimit(1, 1, key=key)._key(request, None) == _client(request) == _stored(direct.client_network)


def test_the_size_of_a_client_network_is_part_of_the_key() -> None:
    keys = set()
    for prefix in (48, 64):
        app = Application(config=ServerConfig(limits=ServerLimits(client_ipv6_prefix=prefix)))
        keys.add(_client(make_mocked_sync_request("GET", "/", remote="2001:db8::7", app=app)))
    assert len(keys) == 2
