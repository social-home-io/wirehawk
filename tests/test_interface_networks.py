"""``InterfaceNetworks``: the networks of this machine's interfaces, and which of them count."""

from __future__ import annotations

import copy
import errno
import logging
import os
import pickle
import re
import socket
import struct
import subprocess
import sys
import textwrap
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from ipaddress import ip_address, ip_network
from typing import Any

import pytest
from wirehawk.client import AsyncClient, ClientConfig, SyncClient
from wirehawk.web import (
    Application,
    AsyncRequest,
    ExecutionMode,
    InterfaceNetwork,
    InterfaceNetworks,
    NetworkList,
    RateLimit,
    RateLimitTier,
    RateLimitTiers,
    Response,
    SyncRequest,
    _netlink,
    interfaces,
)
from wirehawk.web._netlink import Address, Interfaces, Link, Route
from wirehawk.web.interfaces import select

linux_only = pytest.mark.skipif(sys.platform != "linux", reason="reads the interfaces on Linux only")


def machine(*links: tuple[str, str | None, list[str], bool], ether: int = 1) -> Interfaces:
    """Interfaces as (name, kind, addresses with prefix, has a default route), each with its on-link routes."""
    found: list[Link] = []
    addresses: list[Address] = []
    routes: list[Route] = []
    for index, (name, kind, own, default) in enumerate(links, 1):
        found.append(Link(index=index, name=name, type=ether, kind=kind))
        for text in own:
            addresses.append(Address(link=index, ip=ip_address(text.split("/")[0])))
            routes.append(Route(network=ip_network(text, strict=False), links=(index,), routed=False))
        if default:
            routes.append(Route(network=ip_network("0.0.0.0/0"), links=(index,), routed=True))
    return Interfaces(links=tuple(found), addresses=tuple(addresses), routes=tuple(routes))


def chosen(seen: Interfaces, names: set[str] | None = None, public: bool = False) -> list[str]:
    return [str(entry.network) for entry in select(seen, None if names is None else frozenset(names), public)[0]]


HOME = ["192.168.1.5/24", "2001:db8:1:2::5/64", "fd12:3456::5/64", "fe80::5/64"]
HOME_NETWORKS = ["192.168.1.0/24", "2001:db8:1:2::/64", "fd12:3456::/64"]


# ---------------------------------------------------------------- which networks count
@pytest.mark.parametrize("kind", [None, "bridge", "bond", "team", "vlan", "macvlan", "ipvlan"])
def test_the_network_at_home(kind: str | None) -> None:
    assert chosen(machine(("eth0", kind, HOME, True))) == HOME_NETWORKS


def test_several_prefixes_and_interfaces_count() -> None:
    seen = machine(("eth0", None, [*HOME, "2001:db8:9::5/64"], True), ("wlan0", None, ["192.168.1.6/24"], True))
    found, reasons = select(seen)
    assert reasons == ()
    assert [(e.interface, str(e.network)) for e in found if e.network.version == 4] == [
        ("eth0", "192.168.1.0/24"),
        ("wlan0", "192.168.1.0/24"),
    ]
    assert ip_network("2001:db8:9::/64") in [e.network for e in found]


@pytest.mark.parametrize(
    ("link", "reason"),
    [
        (("docker0", "bridge", ["172.17.0.1/16"], False), "no default route"),
        (("eth1", None, ["10.9.0.1/24"], False), "no default route"),
        (("eth0", "veth", ["172.17.0.2/16"], True), r"virtual interface or tunnel \(veth\)"),
        (("tailscale0", "tun", ["10.1.0.2/24"], True), "tunnel"),
        (("wg0", "wireguard", ["10.8.0.2/24"], True), "tunnel"),
        (("eth0", None, ["203.0.113.7/24"], True), "public"),  # a data centre
        (("eth0", None, ["203.0.113.7/24", "2001:db8::7/64"], True), "public"),
        (("eth0", None, ["2001:db8::7/64"], True), "public"),
        (("wan", None, ["100.64.3.4/10", "2001:db8::7/64"], True), "public"),  # an address of the provider's
        (("eth0", None, ["10.0.0.2/31"], True), "has no network"),
        (("eth0", None, ["10.0.0.2/32", "2001:db8::7/64"], True), "public"),
        (("eth0", None, ["10.0.0.2/32", "2001:db8::7/127"], True), "has no network"),
        (("eth0", None, ["169.254.7.7/16", "fe80::7/64"], True), "has no network"),
        (("eth0", None, ["224.0.0.5/24", "ff02::1/64", "240.0.0.1/8"], True), "has no network"),
        (("eth0", None, ["10.0.0.2/7", "fd00::1/8"], True), "has no network"),
        (("eth0", None, [], True), "has no network"),
    ],
)
def test_what_does_not_count_by_itself(link: Any, reason: str) -> None:
    found, reasons = select(machine(link))
    assert found == ()
    (text,) = map(str, reasons)
    assert text.startswith(link[0] + ": ")
    assert re.search(reason, text)


def test_a_public_ipv4_address_beside_the_private_one_keeps_global_ipv6_out() -> None:
    seen = machine(("eth0", None, ["10.0.0.5/24", "203.0.113.7/24", "2001:db8::7/64"], True))
    assert chosen(seen) == ["10.0.0.0/24"]


def test_a_link_local_address_beside_the_private_one_does_not_matter() -> None:
    assert chosen(machine(("eth0", None, [*HOME, "169.254.7.7/16"], True))) == HOME_NETWORKS


def test_other_hardware_than_ethernet_does_not_count() -> None:
    assert chosen(machine(("ppp0", None, HOME, True), ether=512)) == []


def test_a_prefix_without_an_address_or_with_a_router_does_not_count() -> None:
    seen = machine(("eth0", None, HOME, True))
    more = (
        Route(network=ip_network("10.0.0.0/8"), links=(1,), routed=False),  # no address in it
        Route(network=ip_network("192.168.0.0/16"), links=(1,), routed=True),
        Route(network=ip_network("192.168.0.0/17"), links=(1, 2), routed=True),
    )
    assert chosen(Interfaces(links=seen.links, addresses=seen.addresses, routes=seen.routes + more)) == HOME_NETWORKS


def test_an_ipv6_address_without_its_prefix() -> None:
    """DHCPv6 gives a /128; the router's announcement says that the /64 is on the link."""
    seen = machine(("eth0", None, ["192.168.1.5/24", "2001:db8::7/128"], True))
    route = Route(network=ip_network("2001:db8::/64"), links=(1,), routed=False)
    seen = Interfaces(links=seen.links, addresses=seen.addresses, routes=(*seen.routes, route))
    assert chosen(seen) == ["192.168.1.0/24", "2001:db8::/64"]


def test_named_interfaces() -> None:
    seen = machine(
        ("lo", None, ["127.0.0.1/8", "::1/128"], False),
        ("eth0", "veth", HOME, True),
        ("wg0", "wireguard", ["10.8.0.1/24"], False),
        ("wan", None, ["203.0.113.7/24", "2001:db8:5::7/64"], True),
    )
    assert chosen(seen, {"eth0"}) == HOME_NETWORKS
    assert chosen(seen, {"wg0"}) == ["10.8.0.0/24"]
    assert chosen(seen, {"lo"}) == []  # stated as a network, or not at all
    assert chosen(seen, {"lo"}, public=True) == []
    assert chosen(seen, {"wan"}) == []
    assert chosen(seen, {"wan"}, public=True) == ["203.0.113.0/24", "2001:db8:5::/64"]
    found, reasons = select(seen, frozenset({"wg0", "eth7"}))
    assert [str(entry) for entry in found] == ["10.8.0.0/24 (wg0)"]
    assert [str(reason) for reason in reasons] == ["eth7: no such interface"]


def test_no_interface_at_all() -> None:
    assert select(machine(("lo", None, ["127.0.0.1/8"], False))) == ((), ())


# ---------------------------------------------------------------- the list
class Kernel:
    """Stands for the kernel: what is there, and whether that changed."""

    def __init__(self) -> None:
        self.seen = machine(("eth0", None, HOME, True))
        self.error: OSError | None = None
        self.has_changed = False
        self.reads = self.watches = self.closed = 0

    def set(self, seen: Interfaces) -> None:
        self.seen, self.has_changed = seen, True

    def read(self) -> Interfaces:
        self.reads += 1
        if self.error is not None:
            raise self.error
        return self.seen

    def watch(self) -> Kernel:
        self.watches += 1
        return self

    def changed(self) -> bool:
        changed, self.has_changed = self.has_changed, False
        return changed

    def close(self) -> None:
        self.closed += 1


@pytest.fixture
def kernel(monkeypatch: pytest.MonkeyPatch) -> Kernel:
    kernel = Kernel()
    monkeypatch.setattr(interfaces, "read_interfaces", kernel.read)
    monkeypatch.setattr(interfaces, "Watch", kernel.watch)
    monkeypatch.setattr(sys, "platform", "linux")
    return kernel


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    now = [1000.0]
    monkeypatch.setattr(interfaces.time, "monotonic", lambda: now[0])
    return now


def texts(networks: NetworkList) -> list[str]:
    return [str(network) for network in networks.networks]


def test_fixed_and_found(kernel: Kernel) -> None:
    home = InterfaceNetworks(["127.0.0.0/8", "::ffff:10.8.0.0/120", "192.168.1.0/24"])
    assert isinstance(home, NetworkList)
    assert [str(network) for network in home.fixed] == ["127.0.0.0/8", "10.8.0.0/24", "192.168.1.0/24"]
    assert home.found[0] == InterfaceNetwork(interface="eth0", network=ip_network("192.168.1.0/24"))
    assert texts(home) == ["127.0.0.0/8", "10.8.0.0/24", *HOME_NETWORKS]  # each once
    assert repr(InterfaceNetworks(["::1"])).startswith("InterfaceNetworks(['::1/128'], found: 192.168.1.0/24 (eth0)")


def test_a_change_is_seen_within_a_second(kernel: Kernel, clock: list[float], caplog: Any) -> None:
    home = InterfaceNetworks()
    before = home.networks
    kernel.set(machine(("eth0", None, ["192.168.1.5/24", "2001:db8:ffff::5/64"], True)))
    caplog.set_level(logging.INFO, "wirehawk.web")
    clock[0] += 0.9
    assert home.networks is before and kernel.reads == 1
    clock[0] += 0.2
    assert texts(home) == ["192.168.1.0/24", "2001:db8:ffff::/64"] and kernel.reads == 2
    (record,) = caplog.records
    assert "added 2001:db8:ffff::/64 (eth0)" in record.message and "removed 2001:db8:1:2::/64 (eth0)" in record.message


def test_without_a_change_nothing_is_read_and_the_answers_stay(kernel: Kernel, clock: list[float]) -> None:
    home = InterfaceNetworks()
    before = home.networks
    for _ in range(5):
        clock[0] += 60
        assert home.networks is before
    assert kernel.reads == 1
    clock[0] += 600  # to be sure, once in ten minutes
    assert home.networks is before and home.found and kernel.reads == 2


def test_found_looks_as_well(kernel: Kernel, clock: list[float]) -> None:
    home = InterfaceNetworks()
    kernel.set(machine(("eth0", None, [], True)))
    clock[0] += 2
    assert home.found == () and home.networks == ()


def test_replace_changes_the_fixed_ones_only(kernel: Kernel) -> None:
    home = InterfaceNetworks(["10.8.0.0/24"])
    home.replace(["10.9.0.0/24"])
    assert texts(home) == ["10.9.0.0/24", *HOME_NETWORKS]
    with pytest.raises(ValueError, match="networks"):
        home.replace(["nonsense"])
    assert texts(home) == ["10.9.0.0/24", *HOME_NETWORKS]


def test_refresh(kernel: Kernel, clock: list[float]) -> None:
    home = InterfaceNetworks()
    kernel.set(machine(("eth0", None, ["10.0.0.5/24"], True)))
    home.refresh()
    assert texts(home) == ["10.0.0.0/24"]
    kernel.error = OSError(errno.EPERM, "no")
    with pytest.raises(OSError, match="no"):
        home.refresh()
    assert texts(home) == ["10.0.0.0/24"]


def test_an_error_keeps_the_last_networks(kernel: Kernel, clock: list[float], caplog: Any) -> None:
    caplog.set_level(logging.INFO, "wirehawk.web")
    home = InterfaceNetworks()
    caplog.clear()
    kernel.error, kernel.has_changed = OSError(errno.ENOBUFS, "no memory"), True
    for _ in range(3):
        clock[0] += 2
        assert texts(home) == HOME_NETWORKS
    assert [(r.levelname, "no memory" in r.message) for r in caplog.records] == [("ERROR", True)]  # once
    assert kernel.closed == 3 and kernel.watches == 3  # a new socket after each error
    kernel.error = None
    clock[0] += 2
    assert texts(home) == HOME_NETWORKS
    assert caplog.records[-1].message == "the network interfaces can be read again"


def test_an_error_at_the_start_does_not_raise(kernel: Kernel, caplog: Any) -> None:
    kernel.error = OSError(errno.EAFNOSUPPORT, "Address family not supported by protocol")
    home = InterfaceNetworks(["10.8.0.0/24"])
    assert texts(home) == ["10.8.0.0/24"]
    assert [r.levelname for r in caplog.records] == ["ERROR"]


def test_nothing_found_is_a_warning_with_the_reasons(kernel: Kernel, clock: list[float], caplog: Any) -> None:
    kernel.seen = machine(("eth0", "veth", ["172.17.0.2/16"], True), ("eth1", None, ["10.0.0.1/24"], False))
    home = InterfaceNetworks()
    assert home.networks == ()
    clock[0] += 700  # read again, with the same result
    assert home.networks == ()
    (record,) = caplog.records
    assert record.levelname == "WARNING"
    assert "eth0: a virtual interface or tunnel (veth); eth1: it has no default route" in record.message
    kernel.set(machine(("eth0", None, HOME, True), ("eth1", None, ["10.0.0.1/24"], False)))
    clock[0] += 2
    assert texts(home) == HOME_NETWORKS and len(caplog.records) == 1  # eth1 needn't have any


def test_containers_that_come_and_go_are_no_news(kernel: Kernel, clock: list[float], caplog: Any) -> None:
    def seen(count: int, kind: str = "veth") -> Interfaces:
        containers = [(f"veth{n}", "veth", ["fe80::1/64"], False) for n in range(count)]
        return machine(("eth0", kind, ["172.17.0.2/16"], True), ("docker0", "bridge", [], False), *containers)

    kernel.seen = seen(300)
    home = InterfaceNetworks()
    (record,) = caplog.records
    assert "eth0: " in record.message and record.message.count("(veth)") == 7 and "; and 294 more" in record.message
    for count in (0, 5):
        kernel.set(seen(count))
        clock[0] += 2
        assert home.networks == () and len(caplog.records) == 1
    kernel.set(seen(5, "tun"))  # the interface that matters
    clock[0] += 2
    assert home.networks == () and len(caplog.records) == 2


def test_the_warning_comes_again_after_a_network_was_lost(kernel: Kernel, clock: list[float], caplog: Any) -> None:
    home = InterfaceNetworks()
    for lost in (True, False, True):
        kernel.set(machine(("eth0", None, [] if lost else HOME, True)))
        clock[0] += 2
        assert (home.networks == ()) is lost
    assert len(caplog.records) == 2


def test_no_interface_is_a_warning_too(kernel: Kernel, caplog: Any) -> None:
    kernel.seen = machine(("lo", None, ["127.0.0.1/8"], False))
    InterfaceNetworks()
    (record,) = caplog.records
    assert "found no network (there is no interface)" in record.message


def test_it_cannot_be_copied(kernel: Kernel) -> None:
    home = InterfaceNetworks()
    for copying in (copy.copy, copy.deepcopy, pickle.dumps):
        with pytest.raises(TypeError, match="cannot be copied or pickled"):
            copying(home)


def test_a_named_interface_without_a_network_is_a_warning(kernel: Kernel, caplog: Any) -> None:
    home = InterfaceNetworks(interfaces=["eth0", "eth9"])
    assert texts(home) == HOME_NETWORKS
    (record,) = caplog.records
    assert "eth9: no such interface" in record.message


def test_other_systems_have_the_fixed_networks(monkeypatch: pytest.MonkeyPatch, kernel: Kernel, caplog: Any) -> None:
    monkeypatch.setattr(sys, "platform", "darwin")
    home = InterfaceNetworks(["10.8.0.0/24"])
    home.refresh()
    home._after_fork()
    assert texts(home) == ["10.8.0.0/24"] and home.found == () and kernel.reads == 0
    assert [r.levelname for r in caplog.records] == ["WARNING"]


@pytest.mark.parametrize(
    ("options", "error", "match"),
    [
        ({"interfaces": "eth0"}, TypeError, "collection of names"),
        ({"interfaces": b"eth0"}, TypeError, "collection of names"),
        ({"interfaces": 1}, TypeError, "collection of names"),
        ({"interfaces": [1]}, TypeError, "expected a string"),
        ({"interfaces": [""]}, ValueError, "empty name"),
        ({"interfaces": []}, ValueError, "must not be empty"),
        ({"public": True}, ValueError, r"needs interfaces=\[\.\.\.\]"),
        ({"interfaces": ["eth0"], "public": 1}, TypeError, "public must be a bool"),
        ({"networks": "10.0.0.0/8"}, TypeError, "networks"),
        ({"networks": ["nonsense"]}, ValueError, "networks"),
    ],
)
def test_wrong_options(kernel: Kernel, options: Any, error: type[Exception], match: str) -> None:
    with pytest.raises(error, match=match):
        InterfaceNetworks(**options)


def test_checks_go_on_while_a_thread_reads(kernel: Kernel, clock: list[float], monkeypatch: Any) -> None:
    home = InterfaceNetworks()
    reading, go = threading.Event(), threading.Event()

    def slow() -> Interfaces:
        reading.set()
        assert go.wait(5)
        return machine(("eth0", None, ["10.0.0.5/24"], True))

    monkeypatch.setattr(interfaces, "read_interfaces", slow)
    kernel.has_changed = True
    clock[0] += 2
    with ThreadPoolExecutor(1) as pool:
        first = pool.submit(lambda: texts(home))
        assert reading.wait(5)
        clock[0] += 2
        assert texts(home) == HOME_NETWORKS  # the old ones, at once
        go.set()
        assert first.result() == ["10.0.0.0/24"]


# ---------------------------------------------------------------- on the server
@pytest.mark.parametrize("form", ["async", "sync", "threaded"])
def test_routes_follow_the_interfaces(serve: Any, kernel: Kernel, form: str, monkeypatch: Any) -> None:
    """The client is on loopback, which never counts: so the rules are told that it is an ordinary network."""
    monkeypatch.setattr(interfaces, "_PRIVATE_4", (ip_network("127.0.0.0/8"), *interfaces._PRIVATE_4))
    near = machine(("eth0", None, ["127.0.0.1/8"], True))
    home = InterfaceNetworks()

    async def awaiting(request: AsyncRequest) -> Response:
        return Response(text="ok")

    def blocking(request: SyncRequest) -> Response:
        return Response(text="ok")

    app = Application()
    app.add_route("GET", "/", awaiting if form == "async" else blocking, networks=home)
    with (
        serve(app, mode=ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO) as srv,
        SyncClient(config=ClientConfig(trust_env=False)) as client,
    ):
        assert client.get(srv.url() + "/").status_code == 403
        home.replace(["127.0.0.0/8"])
        assert client.get(srv.url() + "/").status_code == 200
        home.replace([])
        assert client.get(srv.url() + "/").status_code == 403
        kernel.seen = near
        home.refresh()
        assert client.get(srv.url() + "/").status_code == 200
        kernel.set(machine(("eth0", None, HOME, True)))
        end = time.monotonic() + 5
        while client.get(srv.url() + "/").status_code == 200:  # by itself, within a second
            assert time.monotonic() < end
            time.sleep(0.05)


async def test_as_a_tier_and_for_plain_http(serve: Any, kernel: Kernel) -> None:
    home = InterfaceNetworks(["127.0.0.0/8"])
    tiers = RateLimitTiers([RateLimitTier(None, networks=home)], default=RateLimit(1, 60))
    app = Application(plain_http=home, rate_limit=tiers)
    app.add_route("GET", "/", lambda request: Response(text="ok"))
    (route,) = app.protection_report()
    assert route.networks is None and [str(n) for n in route.plain_http] == ["127.0.0.0/8", *HOME_NETWORKS]
    with serve(app) as srv:
        async with AsyncClient(config=ClientConfig(trust_env=False)) as client:
            assert [(await client.get(srv.url() + "/")).status_code for _ in range(3)] == [200] * 3


# ---------------------------------------------------------------- what the kernel sends
def attribute(kind: int, data: bytes) -> bytes:
    return (struct.pack("=HH", 4 + len(data), kind) + data).ljust((4 + len(data) + 3) & ~3, b"\0")


def message(kind: int, body: bytes, sequence: int = 1, flags: int = 0) -> bytes:
    return struct.pack("=IHHII", 16 + len(body), kind, flags, sequence, 0) + body


def link_body(index: int, name: str, kind: str | None = None) -> bytes:
    info = b"" if kind is None else attribute(18 | 0x8000, attribute(1, kind.encode()))
    return struct.pack("=BxHiII", 0, 1, index, 1, 0) + attribute(3, name.encode() + b"\0") + info


def route_body(prefix: int, *attributes: bytes, family: int = socket.AF_INET, table: int = 254, kind: int = 1) -> bytes:
    return struct.pack("=BBBBBBBBI", family, prefix, 0, 0, table, 2, 0, kind, 0) + b"".join(attributes)


def number(value: int) -> bytes:
    return struct.pack("=i", value)


def packed(text: str) -> bytes:
    return ip_address(text).packed


def test_parse_links() -> None:
    assert _netlink.parse_link(memoryview(link_body(3, "br0", "bridge"))) == Link(
        index=3, name="br0", type=1, kind="bridge"
    )
    assert _netlink.parse_link(memoryview(link_body(2, "eth0"))) == Link(index=2, name="eth0", type=1)


def test_a_name_cannot_forge_log_lines() -> None:
    assert _netlink.parse_link(memoryview(link_body(2, "a\x1b[2J\n"))).name == "a?[2J?"


def test_only_the_kernel_is_believed(monkeypatch: pytest.MonkeyPatch) -> None:
    sock = FakeSocket([message(16, link_body(1, "eth0")) + message(3, number(0))])
    forged = [(message(2, number(-1)), [], 0, (4711, 0))]
    real = sock.recvmsg
    sock.recvmsg = lambda size: forged.pop() if forged else real(size)  # type: ignore[method-assign]
    monkeypatch.setattr(_netlink, "_open", lambda: sock)
    assert [link.name for link in _netlink.read_interfaces().links] == ["eth0"]


def test_parse_addresses() -> None:
    head = struct.pack("=BBBBI", socket.AF_INET, 24, 0, 0, 2)
    peer = head + attribute(1, packed("10.0.0.9")) + attribute(2, packed("10.0.0.1"))
    assert _netlink.parse_address(memoryview(peer)) == Address(link=2, ip=ip_address("10.0.0.1"))
    six = struct.pack("=BBBBI", socket.AF_INET6, 64, 0, 0, 2) + attribute(1, packed("fd00::1"))
    assert _netlink.parse_address(memoryview(six)) == Address(link=2, ip=ip_address("fd00::1"))
    assert _netlink.parse_address(memoryview(head)) is None
    assert _netlink.parse_address(memoryview(struct.pack("=BBBBI", 99, 0, 0, 0, 2))) is None


def test_parse_routes() -> None:
    def parse(body: bytes) -> Route | None:
        return _netlink.parse_route(memoryview(body))

    on_link = route_body(24, attribute(1, packed("10.0.0.0")), attribute(4, number(2)))
    assert parse(on_link) == Route(network=ip_network("10.0.0.0/24"), links=(2,), routed=False)
    default = route_body(0, attribute(5, packed("fe80::1")), attribute(4, number(2)), family=socket.AF_INET6)
    assert parse(default) == Route(network=ip_network("::/0"), links=(2,), routed=True)
    via = route_body(0, attribute(18, b"\0" * 18), attribute(4, number(2)))
    assert parse(via) == Route(network=ip_network("0.0.0.0/0"), links=(2,), routed=True)
    tunnel = route_body(24, attribute(1, packed("10.0.0.0")), attribute(4, number(2)), attribute(22, b"\0" * 4))
    assert parse(tunnel) == Route(network=ip_network("10.0.0.0/24"), links=(2,), routed=True)
    hops = b"".join(struct.pack("=HBBi", 16, 0, 0, i) + attribute(5, packed("10.0.0.1")) for i in (2, 3))
    assert parse(route_body(0, attribute(9, hops))) == Route(network=ip_network("0.0.0.0/0"), links=(2, 3), routed=True)
    assert parse(route_body(0, attribute(15, number(52)))) is None  # another table
    assert parse(route_body(0, table=255)) is None
    assert parse(route_body(0, kind=6)) is None  # a blackhole
    assert parse(route_body(0, family=99)) is None
    with pytest.raises(OSError, match="malformed"):
        parse(route_body(0, attribute(9, struct.pack("=HBBi", 0, 0, 0, 2))))


class FakeSocket:
    """Answers each request with the next list of datagrams."""

    def __init__(self, *answers: list[bytes]) -> None:
        self.sender = 0  # the kernel
        self.answers, self.queue, self.asked = list(answers), list[bytes](), 0

    def __enter__(self) -> FakeSocket:
        return self

    def __exit__(self, *exc: object) -> None:
        pass

    def settimeout(self, timeout: float) -> None:
        pass

    def send(self, data: bytes) -> None:
        self.asked += 1
        self.queue += self.answers.pop(0) if self.answers else [message(3, number(0), self.asked)]

    def recvmsg(self, size: int) -> tuple[bytes, list[Any], int, tuple[int, int]]:
        return self.queue.pop(0), [], 0, (self.sender, 0)


def read(monkeypatch: pytest.MonkeyPatch, *answers: list[bytes]) -> Interfaces:
    monkeypatch.setattr(_netlink, "_open", lambda: FakeSocket(*answers))
    return _netlink.read_interfaces()


def test_a_list_that_changed_meanwhile_is_read_again(monkeypatch: pytest.MonkeyPatch) -> None:
    interrupted = [message(16, link_body(1, "old"), 1, flags=0x10), message(3, number(0), 1)]
    again = [message(16, link_body(9, "late"), 1) + message(16, link_body(2, "new"), 2), message(3, number(0), 2)]
    assert [link.name for link in read(monkeypatch, interrupted, again).links] == ["new"]
    changing = [[message(3, number(0), n, flags=0x10)] for n in range(1, 9)]
    with pytest.raises(OSError, match="change all the time"):
        read(monkeypatch, *changing)


@pytest.mark.parametrize(
    ("answer", "match"),
    [
        (message(2, number(-errno.EPERM)), "Operation not permitted"),
        (message(4, b""), "No buffer space"),
        (b"", "malformed"),
        (message(16, link_body(1, "eth0"))[:-4], "malformed"),  # cut off
        (struct.pack("=IHHII", 3, 16, 0, 1, 0), "malformed"),  # shorter than its header
        (message(16, b"\0\0") + message(3, number(0)), "malformed"),
        (message(16, link_body(1, "eth0")[:16]) + message(3, number(0)), "malformed"),  # no name
        (message(16, link_body(1, "eth0")[:16] + struct.pack("=HH", 90, 3)) + message(3, number(0)), "malformed"),
        (message(16, link_body(1, "eth0")[:16] + struct.pack("=HH", 1, 3)) + message(3, number(0)), "malformed"),
    ],
)
def test_wrong_answers_are_an_error(monkeypatch: pytest.MonkeyPatch, answer: bytes, match: str) -> None:
    with pytest.raises(OSError, match=match):
        read(monkeypatch, [answer])


def test_a_malformed_address_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    body = struct.pack("=BBBBI", socket.AF_INET, 24, 0, 0, 2) + attribute(1, b"abc")
    with pytest.raises(OSError, match="malformed"):
        read(monkeypatch, [message(3, number(0), 1)], [message(20, body, 2) + message(3, number(0), 2)])


class NoticeSocket(FakeSocket):
    def __init__(self, *results: bytes | OSError) -> None:
        super().__init__()
        self.results, self.closed = list(results), False

    def setblocking(self, flag: bool) -> None:
        assert not flag

    def bind(self, address: tuple[int, int]) -> None:
        if self.results and isinstance(self.results[0], PermissionError):
            raise self.results[0]

    def recv(self, size: int) -> bytes:
        result = self.results.pop(0) if self.results else BlockingIOError()
        if isinstance(result, OSError):
            raise result
        return result

    def close(self) -> None:
        self.closed = True


def test_watch(monkeypatch: pytest.MonkeyPatch) -> None:
    def watch(*results: bytes | OSError) -> _netlink.Watch:
        monkeypatch.setattr(_netlink, "_open", lambda: NoticeSocket(*results))
        return _netlink.Watch()

    assert not watch().changed()
    assert watch(b"a", b"b").changed()
    assert watch(OSError(errno.ENOBUFS, "lost some")).changed()
    with pytest.raises(OSError, match="malformed"):
        watch(b"").changed()
    with pytest.raises(OSError, match="bad"):
        watch(OSError(errno.EBADF, "bad")).changed()
    sock = NoticeSocket(PermissionError("not here"))
    monkeypatch.setattr(_netlink, "_open", lambda: sock)
    with pytest.raises(PermissionError):
        _netlink.Watch()
    assert sock.closed


def test_a_fork_child_looks_again(kernel: Kernel, clock: list[float]) -> None:
    home = InterfaceNetworks()
    home._lock.acquire()  # another thread of the parent holds it
    kernel.set(machine(("eth0", None, ["10.0.0.5/24"], True)))
    interfaces._reset_after_fork()
    assert texts(home) == ["10.0.0.0/24"] and kernel.closed >= 1


# ---------------------------------------------------------------- the real kernel
@linux_only
def test_this_machine() -> None:
    seen = _netlink.read_interfaces()
    assert {link.name: link.index for link in seen.links} == {name: index for index, name in socket.if_nameindex()}
    assert any(address.ip == ip_address("127.0.0.1") for address in seen.addresses)
    watch = _netlink.Watch()
    watch.changed()
    watch.close()
    with pytest.raises(OSError):
        watch.changed()
    InterfaceNetworks().refresh()


LIVE = """
import logging, os, subprocess, sys, time
from wirehawk.web import InterfaceNetworks

def ip(*args):
    subprocess.run(["ip", *args], check=True)

def wait(expected):
    end = time.monotonic() + 8
    while (now := sorted(str(e.network) for e in home.found)) != expected:
        assert time.monotonic() < end, (now, expected)
        time.sleep(0.05)

ip("link", "set", "lo", "up")
ip("link", "add", "br0", "type", "bridge")
ip("link", "add", "port0", "type", "dummy")
ip("link", "set", "port0", "master", "br0", "up")
ip("link", "set", "br0", "up")
home = InterfaceNetworks(["127.0.0.0/8"])
assert home.found == ()
ip("addr", "add", "192.168.7.2/24", "dev", "br0")
ip("route", "add", "default", "via", "192.168.7.1")
wait(["192.168.7.0/24"])
ip("-6", "addr", "add", "2001:db8:1::2/64", "dev", "br0", "nodad")
wait(["192.168.7.0/24", "2001:db8:1::/64"])
ip("-6", "addr", "del", "2001:db8:1::2/64", "dev", "br0")
ip("-6", "addr", "add", "2001:db8:2::2/64", "dev", "br0", "nodad")
wait(["192.168.7.0/24", "2001:db8:2::/64"])
pid = os.fork()
if pid == 0:
    try:
        ip("addr", "add", "10.3.0.2/24", "dev", "br0")
        wait(["10.3.0.0/24", "192.168.7.0/24", "2001:db8:2::/64"])
    except BaseException as exc:
        print("child:", repr(exc), flush=True)
        os._exit(1)
    os._exit(0)
assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 0
wait(["10.3.0.0/24", "192.168.7.0/24", "2001:db8:2::/64"])  # the child did not take the parent's news
ip("link", "del", "br0")
wait([])
print("done")
"""


@linux_only
@pytest.mark.timeout(40)
def test_a_real_interface_that_changes() -> None:
    """In a network namespace of its own."""
    unshare = ["unshare", "-Urn"]
    try:
        allowed = subprocess.run([*unshare, "ip", "link"], capture_output=True, check=False).returncode == 0
    except FileNotFoundError:
        allowed = False
    if not allowed and "WIREHAWK_REQUIRE_NETNS" not in os.environ:
        pytest.skip("this system allows no network namespaces, or has no ip command")
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    done = subprocess.run(
        [*unshare, sys.executable, "-W", "ignore::DeprecationWarning", "-c", textwrap.dedent(LIVE)],
        capture_output=True,
        text=True,
        timeout=35,
        env=env,
        check=False,
    )
    assert done.stdout == "done\n", done.stdout + done.stderr
