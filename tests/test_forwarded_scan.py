"""The native scan of the forwarding headers agrees with :mod:`ipaddress` and never outlives the headers it read."""

from __future__ import annotations

import copy
import dataclasses
import pickle
import random
from ipaddress import IPv4Address, IPv6Address, IPv6Network, ip_address, ip_network
from typing import NamedTuple

import pytest
from wirehawk import _core
from wirehawk._origin import HOST
from wirehawk.exceptions import InvalidURL
from wirehawk.http import URL
from wirehawk.testing import make_mocked_async_request, make_mocked_sync_request
from wirehawk.web import Application, HTTPBadRequest, ServerConfig, ServerLimits
from wirehawk.web._forwarded import forwarded_host, pack_networks

FORMS = pytest.mark.parametrize("make", [make_mocked_async_request, make_mocked_sync_request], ids=["async", "sync"])
PROXY = "10.0.0.1"
XFF = "X-Forwarded-For"
NETWORKS = tuple(map(ip_network, ("10.0.0.0/8", "192.0.2.128/25", "2001:db8::/33", "fe80::/10", "::1/128")))
RULES = pack_networks(NETWORKS)


class Scan(NamedTuple):
    ip: IPv4Address | IPv6Address
    passed: int
    trusted: bool
    refused: bool
    protos: list[str]
    hosts: list[str]


def scan(headers: list, peer: str, trusted: bytes, hops: int | None, *, strict: bool = False) -> Scan:
    address, *rest = _core.scan_forwarded(headers, peer, trusted, hops, strict)
    return Scan(IPv4Address(address) if isinstance(address, int) else IPv6Address(address), *rest)


# ---------------------------------------------------------------- the reference, in plain Python


def parse(text: str) -> IPv4Address | IPv6Address | None:
    try:
        ip = ip_address(text)
    except ValueError:
        return None
    if isinstance(ip, IPv4Address):
        return ip
    return ip.ipv4_mapped or IPv6Address(int(ip))


def parse_entry(entry: str) -> IPv4Address | IPv6Address | None:
    entry = entry.strip(" \t")
    if entry.startswith("["):
        host, bracket, port = entry[1:].partition("]")
        if not bracket or ":" not in host or (port and not port.startswith(":")):
            return None
        port = port[1:] if port else "0"
    elif entry.count(":") == 1:
        host, _, port = entry.partition(":")
    else:
        return parse(entry)
    return parse(host) if port.isascii() and port.isdigit() and len(port) <= 5 else None


def reference(lines: list[str], hops: int | None) -> tuple[IPv4Address | IPv6Address, int, bool]:
    ip: IPv4Address | IPv6Address = ip_address(PROXY)
    entries = ",".join(lines).split(",") if lines else []
    passed = 0
    for n, entry in enumerate(reversed(entries), 1):
        hop = parse_entry(entry)
        if hop is None:
            break
        ip, passed = hop, n
        if n == hops or not any(ip in network for network in NETWORKS):
            break
    return ip, passed, any(parse_entry(entry) is None for entry in entries)


def found(lines: list[str], hops: int | None = None) -> tuple[IPv4Address | IPv6Address, int, bool]:
    result = scan([(XFF, line) for line in lines], PROXY, RULES, hops, strict=True)
    assert result.trusted
    return result.ip, result.passed, result.refused


# ---------------------------------------------------------------- addresses

SPELLINGS = [
    *("0.0.0.0", "255.255.255.255", "256.1.1.1", "01.1.1.1", "00.1.1.1", "1.1.1", "1.1.1.1.1", "1..1.1", ".1.1.1.1"),
    *(
        "1.1.1.1.",
        "1.1.1.1 ",
        "+1.1.1.1",
        "1.1.1.0001",
        "1.1.1.-1",
        "1.1.1.1/32",
        "1.1.1.1%a",
        "1.1.1.1:80",
        "1.1.1.1:",
    ),
    *("::", ":", ":::", "::1", "1::", "1:::2", ":1::2", "1::2:", ":1:2:3:4:5:6:7", "1:2:3:4:5:6:7:", "::1::", "::/64"),
    *("1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8", "1::3:4:5:6:7:8"),
    *("1:2:3:4::5:6:7:8", "::1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8::", "00001::", "g::", "ABCD::ef01", "0:0:0:0:0:0:0:0"),
    *("::1.2.3.4", "::ffff:1.2.3.4", "::FFFF:0102:0304", "::ffff:1.2.3.4%x", "::ffff:1.2.3", "::ffff:01.2.3.4"),
    *("1:2:3:4:5:6:1.2.3.4", "1:2:3:4:5:6:7:1.2.3.4", "1:2:3:4:5:6::1.2.3.4", "1:2:3:4:5::1.2.3.4", "::1.2.3.4:5"),
    *(
        "1.2.3.4::",
        "::1.2.3.4.5",
        "fe80::1%eth0",
        "fe80::1%",
        "fe80::1%a%b",
        "fe80::1%a/b",
        "fe80::1%\xe9",
        "%a",
        "::%a",
    ),
    *(
        "fe80::1%\u20ac",
        "fe80::1%\ud800",
        "::\u0661",
        "\u0661.1.1.1",
        "\xa01.1.1.1",
        "[::1]",
        "[::1]:1",
        "[::1]:",
        "[::1]x",
    ),
    *(
        "[::1%a]",
        "[::1%a:b]:1",
        "[::1%]]",
        "[1.1.1.1]",
        "[1.1.1.1]:1",
        "[]",
        "[",
        "]",
        "[:]",
        "[[::1]]",
        "[::1]:123456",
    ),
    *(
        "[::1]:99999",
        "[::1]:\u0661",
        "[::1]:1:2",
        "1.1.1.1:99999",
        "1.1.1.1:000001",
        "1.1.1.1:+1",
        "1.1.1.1\x00",
        "\n1.1.1.1",
    ),
    *("", " ", "\t", "\t1.1.1.1 \t", "unknown", "_x", "1:2", "1", "::ffff:0:0", "::fffe:1.2.3.4", "1::ffff:1.2.3.4"),
]


@pytest.mark.parametrize("entry", SPELLINGS, ids=ascii)
def test_every_spelling_is_read_as_ipaddress_does(entry: str) -> None:
    for lines in ([entry], [f"{entry},10.0.0.2"], [entry, "10.0.0.2"], [f"8.8.8.8,{entry}"]):
        assert found(lines) == reference(lines, None)


def test_random_addresses_are_read_as_ipaddress_does() -> None:
    rng = random.Random(179)
    valid = 0
    for _ in range(40_000):
        if rng.random() < 0.5:  # few characters: many near misses
            text = "".join(
                rng.choices("01:.%[]af g", (4, 4, 9, 3, 0.3, 0.3, 0.3, 1, 1, 0.3, 0.1), k=rng.randint(1, 20))
            )
        else:  # a real address with a mistake or none
            bits = rng.choice((32, 128))
            ip = (IPv4Address if bits == 32 else IPv6Address)(rng.getrandbits(bits) & rng.getrandbits(bits))
            text = rng.choice((str(ip), ip.exploded, ip.compressed.upper()))
            if rng.random() < 0.5:
                at = rng.randrange(len(text) + 1)
                text = (
                    text[:at] + rng.choice(("", ":", "::", ".", "0", "1", "%a", " ")) + text[at + rng.randint(0, 2) :]
                )
        want = reference([text], None)
        assert found([text]) == want, ascii(text)
        valid += want[1]
    assert 5_000 < valid < 35_000  # both outcomes are covered


def test_random_chains_are_walked_as_before() -> None:
    rng = random.Random(207)
    pool = ["10.0.0.2", "10.9.9.9:1", "192.0.2.129", "192.0.2.1", "[2001:db8::1]:2", "2001:db8:8000::1", "fe80::1%x"]
    pool += ["::ffff:10.1.1.1", "::1", "8.8.8.8", "junk", ""]
    for _ in range(10_000):
        lines = [
            rng.choice((",", " ,\t")).join(rng.choices(pool, k=rng.randint(1, 5))) for _ in range(rng.randint(0, 3))
        ]
        hops = rng.choice((None, 1, 2, 3, 10**30))
        assert found(lines, hops) == reference(lines, hops), (lines, hops)


@pytest.mark.parametrize("network", ["0.0.0.0/0", "10.0.0.0/7", "10.0.0.0/9", "10.0.0.1/32", "::/0", "a00::/8", "::/1"])
def test_membership_matches_ipaddress(network: str) -> None:
    net = ip_network(network)
    for text in ("10.0.0.1", "10.127.255.255", "10.128.0.0", "11.255.255.255", "12.0.0.0", "a00::1", "::1", "ffff::"):
        assert scan([], text, pack_networks([net]), None).trusted is (ip_address(text) in net)


# ---------------------------------------------------------------- header fields


def test_names_are_matched_in_any_case_and_collected_in_order() -> None:
    fields = [
        ("x-FORWARDED-proto", "a"),
        ("X-Forwarded-Host", "h"),
        ("X-Forwarded-Proto", "b"),
        ("X-Forwarded-For", "::2"),
    ]
    result = scan(fields, PROXY, RULES, None)
    assert (result.protos, result.hosts, str(result.ip)) == (["a", "b"], ["h"], "::2")
    none = scan([("X-Forwarded-Fo", "::2"), ("X-Forwarded-Forr", "::3"), ("", ""), ("\u0130", "")], PROXY, RULES, None)
    assert (none.protos, none.hosts, str(none.ip)) == ([], [], PROXY)


@pytest.mark.parametrize(
    ("name", "refused"),
    [
        ("Forwarded", True),
        ("X-REAL-IP", True),
        ("x-forwarded-", True),
        ("X-Forwarded-\xe9", True),
        ("X-Forwarded-\u20ac", True),
        ("X-Forwarded", False),
        ("Forwarded-For", False),
        ("X-Real-IP2", False),
        ("", False),
    ],
)
def test_fields_an_untrusted_peer_may_not_send(name: str, refused: bool) -> None:
    assert scan([("Host", "x"), (name, "")], "8.8.8.8", RULES, None, strict=True).refused is refused


def test_items_that_a_middleware_wrote_by_hand() -> None:
    items = [["X-Forwarded-Proto", "https"], (b"x-forwarded-for", b"::9"), (XFF, "::2")]
    result = scan(items, PROXY, RULES, None)  # type: ignore[arg-type]
    assert (result.protos, str(result.ip)) == (["https"], "::2")
    with pytest.raises(TypeError, match="header value"):
        scan([(XFF, 1)], PROXY, RULES, None)  # type: ignore[list-item]
    with pytest.raises(ValueError, match="pair"):
        scan([(XFF,)], PROXY, RULES, None)  # type: ignore[list-item]


def test_an_item_that_empties_the_list_while_it_is_read() -> None:
    items: list = [(XFF, "".join(["::", "2"]))]

    class Pair:
        def __iter__(self):
            items.clear()
            return iter(("X-Forwarded-Proto", "https"))

    items += [Pair(), ("X-Forwarded-Proto", "http")]
    result = scan(items, PROXY, RULES, None)
    assert (str(result.ip), result.protos) == ("::2", ["https"])


def test_bad_arguments() -> None:
    with pytest.raises(ValueError, match="not an IP address: 'unix'"):
        scan([], "unix", RULES, None)
    with pytest.raises(ValueError, match="networks"):
        _core.scan_forwarded([], PROXY, b"x", None, False)
    with pytest.raises(ValueError, match="networks"):
        _core.scan_forwarded([], PROXY, bytes((4, 33)) + bytes(16), None, False)
    with pytest.raises(ValueError, match="networks"):
        _core.scan_forwarded([], PROXY, bytes((5, 8)) + bytes(16), None, False)


@FORMS
def test_changed_headers_are_read_again(make) -> None:
    config = ServerConfig(trusted_proxies=["10.0.0.0/8"], forwarded_origin=True)
    request = make("GET", "/", [("Host", "a"), (XFF, "8.8.8.8")], app=Application(config=config), remote=PROXY)
    raw = request.headers.raw()
    assert (str(request.client_ip), request.public_origin) == ("8.8.8.8", "http://a")
    raw[1] = (XFF, "9.9.9.9")
    raw.append(("X-Forwarded-Host", "b.example"))
    assert (str(request.client_ip), request.public_origin) == ("9.9.9.9", "http://b.example")
    request.headers["X-Forwarded-Host"] = "c.example"  # replaces the list raw() gave
    del request.headers[XFF]
    assert (str(request.client_ip), request.public_origin) == (PROXY, "http://c.example")
    request.headers.add("X-Forwarded-Host", "d.example")
    with pytest.raises(HTTPBadRequest):
        _ = request.public_origin


# ---------------------------------------------------------------- hosts, networks and the configuration


def slow_host(value: str) -> str | None:
    if not HOST.fullmatch(value):
        return None
    try:
        URL.parse(f"http://{value}", strict=True)
    except InvalidURL:
        return None
    return value


def test_common_hosts_skip_the_url_parser_with_the_same_result() -> None:
    rng = random.Random(3)
    parts = [
        "app",
        "example",
        "xn--",
        "xn--a",
        "XN--bcher-kva",
        "0x7f",
        "1",
        "a1",
        "1a",
        "_a",
        "-a",
        "a-",
        "ab--c",
        "z" * 70,
    ]
    parts += ["", "\u017f", "\u212a", "a\n"]
    values = [".".join(rng.choices(parts, k=rng.randint(1, 5))) + rng.choice(("", "", ".")) for _ in range(8_000)]
    values += [
        value + rng.choice((":", ":0", ":080", ":80", ":8080", ":65535", ":65536", ":99999")) for value in values
    ]
    values += ["[::1]", "[::1]:80", "1.2.3.4", "1.2.3", "a." * 200 + "b", "a\n", "a:1\n", "A" * 5000]
    accepted = 0
    for value in values:
        assert forwarded_host([value]) == slow_host(value), ascii(value)
        accepted += slow_host(value) is not None
    assert 1_000 < accepted < 15_000


@FORMS
@pytest.mark.parametrize("prefix", [1, 48, 64, 65, 127, 128])
@pytest.mark.parametrize("ip", ["2001:db8:1:2:3:4:5:6", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "::"])
def test_client_network_is_the_one_ipaddress_builds(make, prefix: int, ip: str) -> None:
    app = Application(config=ServerConfig(limits=ServerLimits(client_ipv6_prefix=prefix)))
    network = make("GET", "/", app=app, remote=ip).client_network
    want = IPv6Network((ip, prefix), strict=False)
    assert (network, str(network), network.netmask, network.prefixlen) == (want, str(want), want.netmask, prefix)
    if prefix == 128:
        assert list(network.hosts()) == list(want.hosts())


def test_the_packed_networks_follow_the_configuration() -> None:
    config = ServerConfig(trusted_proxies=["10.0.0.0/8"])
    other = dataclasses.replace(config, trusted_proxies=["::ffff:11.0.0.0/104"])
    assert other._trusted == pack_networks([ip_network("11.0.0.0/8")]) != config._trusted
    assert dataclasses.replace(other, debug=True)._trusted == other._trusted
    assert copy.deepcopy(config)._trusted == pickle.loads(pickle.dumps(config))._trusted == config._trusted
    assert "_trusted" not in repr(config)
