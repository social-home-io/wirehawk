"""``RateLimiter`` and ``BanList`` against simple models of them: their tables are built for speed."""

from __future__ import annotations

import random
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address, ip_network
from typing import Any

import pytest
from wirehawk.web import BanList, RateLimiter
from wirehawk.web._forwarded import client_network


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.mark.parametrize("limit", [1, 3, 700, 2000])  # below and above what is moved at once
def test_a_limiter_counts_like_a_list(limit: int) -> None:
    rng, clock = random.Random(limit), Clock()
    limiter = RateLimiter(limit, 10, clock=clock)
    keys: list[Any] = [ip_network("192.0.2.1"), ip_network("2001:db8::/64"), "ann", ("a", 1)]
    model: dict[Any, list[float]] = {key: [] for key in keys}
    refused = 0
    for _ in range(12_000):
        clock.now += rng.expovariate(limit / 5)  # about twice the limit for the first key
        key = rng.choices(keys, (20, 2, 2, 1))[0]
        hits = model[key] = [hit for hit in model[key] if clock.now - hit < 10]
        now = rng.choice([limit, limit, limit, max(1, limit // 2)])
        wait = 0.0 if len(hits) < now else 10 - (clock.now - hits[len(hits) - now])
        action = rng.random()
        if action < 0.9:
            assert limiter.hit(key, now) == pytest.approx(wait)
            refused += wait > 0
            if not wait:
                hits.append(clock.now)
        elif action < 0.95:
            assert limiter.retry_after(key, now) == pytest.approx(wait)
        elif hits and action < 0.97:
            limiter._take_back(key, hits.pop(rng.randrange(len(hits))))
        elif action < 0.99:
            limiter.refund(key)
            del hits[-1:]
        elif action > 0.9995:
            limiter.reset(key)
            hits.clear()
    assert refused > 100


def test_old_hits_take_no_memory_for_long() -> None:
    clock = Clock()
    limiter = RateLimiter(10**6, 1, clock=clock)
    for _ in range(20_000):
        clock.now += 0.001
        assert limiter.hit("a") == 0
    (hits,) = limiter._free.values()
    assert len(hits.times) - hits.first <= 1001
    assert len(hits.times) < 1400


def test_a_hit_that_left_the_window_is_not_taken_back_twice() -> None:
    clock = Clock()
    limiter = RateLimiter(1000, 1, clock=clock)
    first = limiter._reserve("a", 1000)[1]
    for _ in range(600):
        clock.now += 0.001
        limiter.hit("a")
    clock.now = first + 1.0
    limiter._take_back("a", first)
    assert limiter.retry_after("a", 600) > 0  # the 600 others are still there
    assert limiter.retry_after("a", 601) == 0


@pytest.mark.parametrize("version", [4, 6])
def test_bans_are_found_like_in_a_list_of_networks(version: int) -> None:
    rng, clock = random.Random(version), Clock()
    bans = BanList(exempt=(), max_bans=60, clock=clock)
    base, sizes = (
        (int(ip_address("10.0.0.0")), (8, 24, 30, 32)) if version == 4 else (0x20010DB8 << 96, (32, 56, 64, 128))
    )
    make: Any = IPv4Network if version == 4 else IPv6Network
    single: Any = IPv4Address if version == 4 else IPv6Address
    model: dict[Any, float] = {}
    found = 0

    def address() -> int:
        return base + (rng.randrange(40) << (0 if version == 4 else 62)) + rng.randrange(3)

    for _ in range(6000):
        clock.now += rng.random()
        model = {network: end for network, end in model.items() if end > clock.now}
        number, action = address(), rng.random()
        if action < 0.03 and len(model) < 60:
            prefix = rng.choice(sizes[1:] if rng.random() < 0.95 else sizes)
            shift = (32 if version == 4 else 128) - prefix
            network = make((number >> shift << shift, prefix))
            duration = rng.choice([5.0, 50.0])
            bans.ban(network, duration)
            model[network] = clock.now + duration
        elif action < 0.04 and model:
            network = rng.choice(list(model))
            assert bans.unban(network)
            del model[network]
        else:
            ip = single(number)
            expected = any(ip in network for network in model)
            found += expected
            assert bans.is_banned(ip) is expected
            assert bans.is_banned(make(ip)) is expected
            assert bans.is_banned(str(ip)) is expected
        assert sum(map(len, bans._sizes.values())) == len(bans._bans)
    assert 200 < found < 5500


def test_a_mapped_address_is_its_ipv4_address() -> None:
    bans = BanList(exempt=("192.0.2.7",))
    bans.ban("192.0.2.0/24")
    assert bans.is_banned(IPv6Address("::ffff:192.0.2.1"))
    assert not bans.is_banned(IPv6Address("::ffff:192.0.2.7"))
    assert not bans.is_banned(IPv6Address("::192.0.2.1"))
    assert not bans.is_banned(IPv6Address("::ffff:198.51.100.1"))


def test_the_network_of_a_client() -> None:
    assert client_network(IPv4Address("192.0.2.1"), 64) == IPv4Network("192.0.2.1/32")
    assert client_network(IPv6Address("2001:db8::1"), 64) == IPv6Network("2001:db8::/64")
    assert client_network(IPv6Address("2001:db8::1"), 128) == IPv6Network("2001:db8::1/128")


class Subnet4(IPv4Network):
    """Of an application: equal to the plain network."""


class Subnet6(IPv6Network):
    """The same for IPv6."""


class ByOwner(IPv4Network):
    """With an idea of its own which keys are equal."""

    def __eq__(self, other: object) -> bool:
        return isinstance(other, ByOwner)

    def __hash__(self) -> int:
        return 1


NETWORKS: list[Any] = [
    IPv4Network("192.0.2.1"),
    Subnet4("192.0.2.1"),
    IPv4Network("192.0.2.0/24"),
    IPv4Network("0.0.0.1"),
    IPv6Network("::1"),
    IPv6Network("2001:db8::/64"),
    Subnet6("2001:db8::/64"),
    IPv6Network("fe80::1"),
    IPv6Network("fe80::1%eth0"),
    Subnet6("fe80::1%eth0"),
    IPv6Network("fe80::1%eth1"),
    ByOwner("192.0.2.1"),
    ByOwner("198.51.100.1"),
    (IPv4Network, int(IPv4Address("192.0.2.1")), 32),
]


@pytest.mark.parametrize("wrap", [lambda key: key, lambda key: ("login", key)], ids=["alone", "in-a-tuple"])
def test_networks_share_a_limit_exactly_if_they_are_the_same_key_of_a_dict(wrap: Any) -> None:
    for first in NETWORKS:
        for second in NETWORKS:
            limiter = RateLimiter(1, 10, clock=Clock())
            assert limiter.hit(wrap(first)) == 0
            assert (limiter.hit(wrap(second)) > 0) is (second in {first: 0}), (first, second)
