"""``BanList(widen=...)``: many banned networks inside a larger one get that banned."""

from __future__ import annotations

import logging
import math
import random
import threading
from ipaddress import IPv4Network, IPv6Network, ip_network
from typing import Any

import pytest
from wirehawk.client import SyncClient
from wirehawk.testing import make_mocked_sync_request
from wirehawk.web import (
    Application,
    AsyncRequest,
    BanList,
    ExecutionMode,
    HTTPUnauthorized,
    LoginProtection,
    RateLimiter,
    Response,
    SecurityEvent,
    SecurityEventKind,
    SecurityEventOutcome,
    SecurityEventReason,
    ServerConfig,
    SyncRequest,
    WiderBan,
)


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock() -> Clock:
    return Clock()


def v6(customer: int, subnet: int = 0) -> IPv6Network:
    """A /64: ``subnet`` (0 to 255) of the /56 number ``customer`` (0 to 255) of one /48."""
    return IPv6Network((0x20010DB8 << 96 | customer << 72 | subnet << 64, 64))


def v4(host: int) -> str:
    return f"203.0.113.{host}"


def names(bans: BanList) -> set[str]:
    return set(map(str, bans.active()))


def strike(bans: BanList, *clients: Any) -> None:
    for client in clients:
        assert bans.strike(client), client


def test_it_is_off_by_default() -> None:
    bans = BanList(strikes=1)
    strike(bans, *(v6(0, n) for n in range(100)), *map(v4, range(100)))
    assert len(bans.active()) == 200 and bans.widen == ()
    assert BanList(widen=False).widen == ()


def test_four_networks_of_an_ipv6_customer_ban_it_whole() -> None:
    bans = BanList(strikes=1, widen=True)
    strike(bans, v6(1, 0), v6(1, 1), v6(1, 2))
    assert not bans.is_banned(v6(1, 9))
    strike(bans, v6(1, 3))
    assert bans.is_banned(v6(1, 9)) and bans.is_banned("2001:db8:0:1ff::1")
    assert not bans.is_banned(v6(2)) and not bans.is_banned(v6(0))
    assert "2001:db8:0:100::/56" in names(bans)
    assert not bans.strike(v6(1, 9))  # it is banned already


def test_and_so_on() -> None:
    bans = BanList(strikes=1, widen=True)
    for customer in range(4):
        assert not bans.is_banned(v6(200))
        strike(bans, *(v6(customer, n) for n in range(4)))
    assert "2001:db8::/48" in names(bans)
    assert bans.is_banned(v6(200)) and not bans.is_banned("2001:db8:1::1")


def test_networks_spread_over_customers_count_for_the_next_larger_one() -> None:
    bans = BanList(strikes=1, widen=True)
    strike(bans, *(v6(customer) for customer in range(15)))
    assert not bans.is_banned(v6(200))
    strike(bans, v6(15))
    assert bans.is_banned(v6(200)) and "2001:db8::/48" in names(bans)
    assert not any(name.endswith("/56") for name in names(bans))


def test_eight_ipv4_addresses_ban_their_24() -> None:
    bans = BanList(strikes=1, widen=True)
    strike(bans, *map(v4, range(7)))
    assert not bans.is_banned(v4(99))
    strike(bans, v4(7))
    assert bans.is_banned(v4(99)) and not bans.is_banned("203.0.114.1")
    assert "203.0.113.0/24" in names(bans)


def test_only_bans_at_the_same_time_count(clock: Clock) -> None:
    bans = BanList(strikes=1, duration=100, widen=True, clock=clock)
    strike(bans, v6(1, 0), v6(1, 1), v6(1, 2))
    clock.now += 100
    strike(bans, v6(1, 3), v6(1, 4), v6(1, 5))
    assert not bans.is_banned(v6(1, 9))
    clock.now += 50
    strike(bans, v6(1, 6))
    clock.now += 50  # the three are over, the wide ban is not
    assert names(bans) == {"2001:db8:0:106::/64", "2001:db8:0:100::/56"}
    clock.now += 50
    assert not bans.active()
    strike(bans, v6(1, 0), v6(1, 1), v6(1, 2))  # starts afresh
    assert not bans.is_banned(v6(1, 9))


def test_bans_by_hand_do_not_count() -> None:
    bans = BanList(strikes=1, widen=True)
    for n in range(20):
        bans.ban(v6(1, n))
    strike(bans, v6(1, 20), v6(1, 21), v6(1, 22))
    bans.ban(v6(1, 22))  # takes the place of an automatic one
    strike(bans, v6(1, 23))
    assert not bans.is_banned(v6(1, 99))
    strike(bans, v6(1, 24))
    assert bans.is_banned(v6(1, 99))


def test_unban_lifts_what_the_wider_ban_stands_for() -> None:
    bans = BanList(strikes=1, widen=True)
    bans.ban(v6(1, 50), math.inf)
    strike(bans, *(v6(1, n) for n in range(4)), v6(2))
    assert bans.unban("2001:db8:0:100::/56")
    assert names(bans) == {str(v6(1, 50)), str(v6(2))}  # not the one by hand, nor those elsewhere
    strike(bans, v6(1, 0))  # one more doesn't ban all of it again
    assert not bans.is_banned(v6(1, 9))


def test_unban_lifts_the_wider_bans_inside_too() -> None:
    bans = BanList(strikes=1, widen=True)
    for customer in range(4):
        strike(bans, *(v6(customer, n) for n in range(4)))
    assert {"2001:db8::/48", "2001:db8::/56"} <= names(bans)
    assert bans.unban("2001:db8::/48")
    assert not bans.active() and not bans._struck and not bans._inside


def test_unban_of_one_leaves_the_wider_ban() -> None:
    bans = BanList(strikes=1, widen=True)
    strike(bans, *(v6(1, n) for n in range(4)))
    assert bans.unban(v6(1, 0))
    assert bans.is_banned(v6(1, 0))  # as part of the /56


def test_unban_of_one_by_hand_lifts_no_others() -> None:
    bans = BanList(strikes=1, widen=True)
    strike(bans, v6(1, 0))
    bans.ban("2001:db8:0:100::/56")
    assert bans.unban("2001:db8:0:100::/56")
    assert names(bans) == {str(v6(1, 0))}


def test_a_wider_ban_changed_by_hand_is_lifted_as_a_whole(clock: Clock) -> None:
    bans = BanList(strikes=1, widen=True, clock=clock)
    strike(bans, *(v6(1, n) for n in range(4)))
    bans.ban("2001:db8:0:100::/56", 60)
    assert bans.active()[ip_network("2001:db8:0:100::/56")] == 60
    assert bans.unban("2001:db8:0:100::/56") and not bans.active()


def test_a_ban_by_hand_stays_when_a_larger_one_is_lifted() -> None:
    bans = BanList(strikes=1, widen=True)
    for customer in range(4):
        strike(bans, *(v6(customer, n) for n in range(4)))
    bans.ban("2001:db8::/56", math.inf)  # was an automatic one
    assert bans.unban("2001:db8::/48")
    assert names(bans) == {"2001:db8::/56"}


def test_the_steps_stay_as_they_are() -> None:
    """The counts depend on them."""
    bans = BanList()
    with pytest.raises(AttributeError):
        bans.widen = True  # type: ignore[misc, assignment]


def test_threads(caplog: pytest.LogCaptureFixture) -> None:
    bans = BanList(strikes=1, widen=True)
    start = threading.Barrier(8)
    banned: list[int] = []

    def worker() -> None:
        start.wait()
        banned.append(sum(bans.strike(v6(customer, n)) for customer in range(3) for n in range(8)))

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(banned) == 12  # four of each customer, once
    assert len(caplog.records) == 3 and len(bans.active()) == 15
    assert set(bans._inside.values()) == {4, 12}


@pytest.mark.parametrize("widen", [False, True])
def test_a_failed_login_calls_the_strike_of_a_subclass(widen: bool) -> None:
    struck: list[Any] = []

    class Noted(BanList):
        def strike(self, client: Any) -> bool:
            struck.append(client)
            return super().strike(client)

    protection = LoginProtection(
        networks=RateLimiter(9, 60), accounts=RateLimiter(9, 60), bans=Noted(strikes=1, widen=widen)
    )
    request = make_mocked_sync_request("GET", "/", remote=v4(1), app=Application(login_protection=protection))
    with request.login_attempt(None) as attempt:
        assert attempt.failed()
    assert struck == [ip_network(v4(1))]


def test_exempt_clients_keep_their_larger_networks_from_a_ban() -> None:
    bans = BanList(strikes=1, widen=True, exempt=["203.0.113.200", "2001:db8:0:1ff::1"])
    strike(bans, *map(v4, range(20)), *(v6(1, n) for n in range(20)))
    assert not bans.is_banned(v4(99)) and not bans.is_banned(v6(1, 99))


@pytest.mark.parametrize(
    "network",
    [
        "10.0.0.0/24",
        "127.0.0.0/24",
        "172.31.5.0/24",
        "192.168.1.0/24",
        "169.254.1.0/24",
        "100.64.0.0/24",
        "fd00::/48",
        "fe80::/48",
    ],
)
def test_a_local_network_is_never_banned_whole(network: str) -> None:
    """The administrator may be in there, too."""
    bans = BanList(strikes=1, widen=True)
    whole = ip_network(network)
    clients = list(whole.subnets(new_prefix=32 if whole.version == 4 else 56))[:60]
    bans.exempt = ()
    strike(bans, *(c if c.version == 4 else IPv6Network((int(c.network_address), 64)) for c in clients))
    assert len(bans.active()) == len(clients)


def test_the_addresses_of_one_64_are_one_client() -> None:
    bans = BanList(strikes=1, widen=True)
    strike(bans, *(f"2001:db8::{n}" for n in range(1, 40)))
    assert len(bans.active()) == 39 and not bans.is_banned("2001:db8::ffff")


def test_steps_of_your_own() -> None:
    steps = [WiderBan(version=6, prefix=48, bans=3), WiderBan(version=6, prefix=56, bans=2)]
    bans = BanList(strikes=1, widen=steps)
    assert [step.prefix for step in bans.widen] == [56, 48]
    strike(bans, *map(v4, range(100)))
    assert not bans.is_banned(v4(200))  # no step for IPv4
    strike(bans, v6(1, 0), v6(1, 1))
    assert bans.is_banned(v6(1, 9)) and not bans.is_banned(v6(2))
    strike(bans, v6(2))
    assert bans.is_banned(v6(3))


def test_the_wider_ban_is_the_only_change_and_logged(caplog: pytest.LogCaptureFixture) -> None:
    calls: list[int] = []
    bans = BanList(strikes=1, widen=True, on_change=lambda: calls.append(len(bans.active())))
    with caplog.at_level(logging.WARNING, "wirehawk.web"):
        strike(bans, *(v6(1, n) for n in range(4)))
    assert calls == [1, 2, 3, 5]
    (record,) = caplog.records
    assert "2001:db8:0:100::/56" in record.getMessage() and "4 " in record.getMessage()


def test_a_full_list_forgets_its_counts_too(clock: Clock) -> None:
    bans = BanList(strikes=1, widen=True, max_bans=3, clock=clock)
    for n in range(50):
        clock.now += 1
        strike(bans, v6(1, n))
    assert len(bans.active()) == 3 and not bans.is_banned(v6(1, 99))
    assert len(bans._struck) == 3 and set(bans._inside.values()) == {3}


def inside(network: Any, other: Any) -> bool:
    return network.version == other.version and network.subnet_of(other)


def test_against_a_plain_model(clock: Clock) -> None:
    rng = random.Random(5)
    bans = BanList(strikes=1, duration=40, widen=True, clock=clock)
    model: dict[IPv4Network | IPv6Network, tuple[float, str]] = {}  # -> its end, and how it came about
    steps = [(6, 56, 4), (6, 48, 16), (4, 24, 8)]
    for _ in range(20_000):
        clock.now += rng.choice([0, 0, 1])
        model = {n: ban for n, ban in model.items() if ban[0] > clock.now}
        client: Any = (
            v6(rng.randrange(8), rng.randrange(8)) if rng.random() < 0.6 else ip_network(v4(rng.randrange(40)))
        )
        what = rng.random()
        if what < 0.03:
            bans.ban(client, 5)
            model[client] = (clock.now + 5, "hand")
        elif what < 0.06:
            network = client.supernet(new_prefix=rng.choice([32, 24] if client.version == 4 else [64, 56, 48]))
            ban = model.pop(network, None)
            assert bans.unban(network) == (ban is not None)
            if ban is not None and ban[1] == "wide":
                model = {n: b for n, b in model.items() if b[1] == "hand" or not inside(n, network)}
        else:
            free = not any(client.version == n.version and client.subnet_of(n) for n in model)
            assert bans.strike(client) == free
            if free:
                model[client] = (clock.now + 40, "strike")
                wide = [
                    (client.supernet(new_prefix=prefix), count)
                    for version, prefix, count in steps
                    if version == client.version
                ]
                struck = [n for n, b in model.items() if b[1] == "strike"]
                reached = [w for w, count in wide if sum(inside(n, w) for n in struck) >= count]
                if reached:
                    model[reached[-1]] = (clock.now + 40, "wide")
        assert bans.active() == {n: end - clock.now for n, (end, _) in model.items()}
    clock.now += 100
    assert not bans.active()
    assert not bans._struck and not bans._inside and not bans._widened


@pytest.mark.parametrize(
    ("widen", "error", "match"),
    [
        (1, TypeError, "widen must be"),
        (WiderBan(version=6, prefix=56, bans=4), TypeError, "widen must be"),
        ([56], TypeError, "WiderBan"),
        ([], ValueError, "widen is empty"),
        ([WiderBan(version=6, prefix=56, bans=4)] * 2, ValueError, "two steps"),
        ([WiderBan(version=6, prefix=56, bans=4), WiderBan(version=6, prefix=48, bans=4)], ValueError, "more bans"),
    ],
)
def test_widen_is_checked(widen: Any, error: type[Exception], match: str) -> None:
    with pytest.raises(error, match=match):
        BanList(widen=widen)


@pytest.mark.parametrize(
    ("kwargs", "error", "match"),
    [
        ({"version": 5, "prefix": 24, "bans": 4}, ValueError, "version"),
        ({"version": 4, "prefix": 32, "bans": 4}, ValueError, "prefix"),
        ({"version": 4, "prefix": 0, "bans": 4}, ValueError, "prefix"),
        ({"version": 6, "prefix": 64, "bans": 4}, ValueError, "prefix"),
        ({"version": 6, "prefix": True, "bans": 4}, TypeError, "prefix"),
        ({"version": 6, "prefix": 56, "bans": 1}, ValueError, "bans"),
        ({"version": 6, "prefix": 56, "bans": 4.0}, TypeError, "bans"),
    ],
)
def test_a_step_is_checked(kwargs: Any, error: type[Exception], match: str) -> None:
    with pytest.raises(error, match=match):
        WiderBan(**kwargs)


@pytest.mark.parametrize("form", ["async", "sync", "threaded"])
def test_failed_logins(serve, form: str) -> None:
    events: list[SecurityEvent] = []
    protection = LoginProtection(
        networks=RateLimiter(100, 60), accounts=RateLimiter(100, 60), bans=BanList(strikes=1, widen=True)
    )
    app = Application(
        config=ServerConfig(trusted_proxies=["127.0.0.1"]),
        login_protection=protection,
        on_security_event=events.append,
    )

    def check(request: AsyncRequest | SyncRequest) -> Response:
        with request.login_attempt(None) as attempt:
            assert attempt.failed()
        raise HTTPUnauthorized()

    async def login_async(request: AsyncRequest) -> Response:
        return check(request)

    def login(request: SyncRequest) -> Response:
        return check(request)

    app.get("/login")(login_async if form == "async" else login)
    mode = ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO
    with serve(app, mode=mode) as srv, SyncClient(trust_env=False) as c:

        def status(subnet: int) -> int:
            address = str(v6(1, subnet).network_address + 1)
            return c.get(srv.url() + "/login", headers={"X-Forwarded-For": address}).status_code

        assert [status(n) for n in range(6)] == [401] * 4 + [403] * 2
    imposed = [(e.reason, str(e.client)) for e in events if e.outcome is SecurityEventOutcome.IMPOSED]
    assert imposed == [
        *((SecurityEventReason.TOO_MANY_FAILURES, str(v6(1, n))) for n in range(4)),
        (SecurityEventReason.MANY_BANS, "2001:db8:0:100::/56"),
    ]
    assert events[-1].kind is SecurityEventKind.BAN and events[-1].reason is SecurityEventReason.BANNED
