"""``RateLimiter``, ``BanList`` and the ban middlewares."""

from __future__ import annotations

import asyncio
import functools
import math
import random
import threading
import time
from collections import defaultdict
from collections.abc import Iterator
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network
from typing import Any, NamedTuple

import pytest
from wirehawk.client import AsyncClient, ClientConfig, SyncClient
from wirehawk.exceptions import WebSocketHandshakeError
from wirehawk.web import (
    Application,
    AsyncBanMiddleware,
    AsyncRequest,
    BanList,
    BanMiddleware,
    ExecutionMode,
    HTTPTooManyRequests,
    HTTPUnauthorized,
    LoginProtection,
    RateLimiter,
    Response,
    ServerConfig,
    SyncBanMiddleware,
    SyncRequest,
    WhenFull,
    throttle,
)

CFG = ClientConfig(trust_env=False)


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock() -> Clock:
    return Clock()


# ---------------------------------------------------------------- RateLimiter
def test_sliding_window(clock: Clock) -> None:
    limiter = RateLimiter(2, 10, clock=clock)
    assert limiter.retry_after("a") == 0
    assert limiter.hit("a") == 0
    clock.now += 4
    assert limiter.hit("a") == 0
    assert limiter.retry_after("a") == limiter.hit("a") == 6  # when the first hit leaves the window
    assert limiter.hit("b") == 0  # another key
    clock.now += 5.5
    assert limiter.hit("a") == 0.5
    clock.now += 0.5  # exactly then; refused hits didn't count
    assert limiter.hit("a") == 0
    assert limiter.hit("a") == 4
    clock.now += 100
    assert limiter.retry_after("a") == 0


def test_refund_and_reset(clock: Clock) -> None:
    limiter = RateLimiter(2, 10, clock=clock)
    for key in ("a", "never hit"):
        limiter.refund(key)
        limiter.reset(key)
    limiter.hit("a")
    clock.now += 1
    limiter.hit("a")
    limiter.refund("a")  # the newest
    assert limiter.retry_after("a") == 0
    assert limiter.hit("a") == 0
    assert limiter.hit("a") == 9
    limiter.reset("a")
    assert [limiter.hit("a") for _ in range(3)] == [0, 0, 10]


def test_a_limit_of_one(clock: Clock) -> None:
    limiter = RateLimiter(1, 10, clock=clock)
    assert [limiter.hit("a"), limiter.hit("a")] == [0, 10]
    limiter.refund("a")
    assert limiter.hit("a") == 0


def test_only_failures_add_up(clock: Clock) -> None:
    limiter = RateLimiter(3, 10, clock=clock)
    for _ in range(50):
        assert limiter.hit("a") == 0
        limiter.refund("a")
    assert [limiter.hit("a") for _ in range(4)] == [0, 0, 0, 10]


def size(limiter: RateLimiter) -> int:
    return len(limiter._free) + len(limiter._used_up)


def test_max_keys_forgets_the_key_hit_longest_ago(clock: Clock) -> None:
    limiter = RateLimiter(2, 10, max_keys=3, clock=clock)
    for key in "abcad":  # b is the one hit longest ago
        limiter.hit(key)
    assert size(limiter) == 3
    assert limiter.retry_after("a") > 0
    limiter.hit("b")
    assert limiter.retry_after("b") == 0  # its first hit was forgotten


def test_a_flood_of_new_keys_does_not_free_a_key_that_is_used_up(clock: Clock) -> None:
    limiter = RateLimiter(2, 10, max_keys=10, clock=clock)
    limiter.hit("victim")
    limiter.hit("victim")
    for i in range(1000):
        limiter.hit(i)
    assert limiter.retry_after("victim") > 0
    assert size(limiter) == 10


class Login(NamedTuple):
    client: str
    user: object


def stored(limiter: RateLimiter) -> list[object]:
    """Every key the limiter holds, the parts of tuples one by one."""
    keys = [*limiter._free, *limiter._used_up, *(entry[2] for entry in limiter._frees)]
    return [part for key in keys for part in (key if isinstance(key, tuple) else (key,))]


@pytest.mark.parametrize("limit", [1, 2])  # used up by the first hit, or not
@pytest.mark.parametrize(
    "key",
    [
        "hunter2" * 10_000,
        b"hunter2" * 10_000,
        ("10.0.0.1", "hunter2" * 10_000),
        Login("10.0.0.1", "hunter2" * 10_000),
    ],
)
def test_text_keys_are_kept_as_a_short_digest(clock: Clock, key, limit: int) -> None:
    limiter = RateLimiter(limit, 10, clock=clock)
    assert limiter.hit(key) == 0
    parts = stored(limiter)
    assert parts and all(isinstance(part, bytes) and len(part) == 16 for part in parts)


@pytest.mark.parametrize("key", ["ada", b"ada", ("ada", 1, (b"x", "y")), "\ud800", WhenFull.REFUSE])
def test_every_method_finds_a_digested_key(clock: Clock, key) -> None:
    limiter = RateLimiter(1, 10, clock=clock)
    assert (limiter.hit(key), limiter.hit(key), limiter.retry_after(key)) == (0, 10, 10)
    limiter.refund(key)
    assert (limiter.retry_after(key), limiter.hit(key), limiter.hit(key)) == (0, 0, 10)
    limiter.reset(key)
    assert limiter.hit(key) == 0


def test_digested_keys_are_equal_as_the_keys_are(clock: Clock) -> None:
    class AnyCase(str):
        __slots__ = ()

        def __eq__(self, other: object) -> bool:
            return isinstance(other, str) and self.casefold() == other.casefold()

        def __hash__(self) -> int:
            return hash(self.casefold())

    class Plain(str):
        __slots__ = ()

    limiter = RateLimiter(1, 10, clock=clock)
    assert [limiter.hit(key) for key in ("a", b"a", ("a",), (b"a",), ("a", "b"), ("ab",))] == [0] * 6
    assert limiter.hit(Plain("a")) == 10
    assert limiter.hit("refuse") == 0 and limiter.hit(WhenFull.REFUSE) == 10  # a StrEnum member is its string
    assert limiter.hit(AnyCase("Ada")) == 0 and limiter.hit(AnyCase("ADA")) == 10


def test_a_named_tuple_is_the_same_key_as_the_plain_one(clock: Clock) -> None:
    class ByUser(Login):
        """Has its own idea of equal keys, so it is kept as it is."""

        __slots__ = ()

        def __eq__(self, other: object) -> bool:
            return isinstance(other, ByUser) and self.user == other.user

        def __hash__(self) -> int:
            return hash(self.user)

    limiter = RateLimiter(1, 10, clock=clock)
    for named, plain in [(Login("a", 1), ("a", 1)), (("x", Login("a", b"b")), ("x", ("a", b"b")))]:
        assert limiter.hit(named) == 0 and limiter.hit(plain) == 10
        limiter.reset(plain)
        assert limiter.retry_after(named) == 0
    assert limiter.hit(ByUser("a", "ada")) == 0 and limiter.hit(ByUser("b", "ada")) == 10


def test_a_tuple_is_the_key_that_it_holds_not_what_it_iterates(clock: Clock) -> None:
    class Hidden(tuple[str, ...]):
        __slots__ = ()

        def __iter__(self) -> Iterator[str]:
            return iter(("same",))

    limiter = RateLimiter(1, 10, clock=clock)
    assert limiter.hit(Hidden(("a", "b"))) == 0 and limiter.hit(Hidden(("c", "d"))) == 0
    assert limiter.hit(("a", "b")) == 10


@pytest.mark.parametrize("key", ["ada", b"ada"])
def test_the_digest_depends_on_the_secret_of_the_process(monkeypatch: pytest.MonkeyPatch, key) -> None:
    before = throttle._stored(key)
    assert throttle._stored(key) == before
    monkeypatch.setattr(throttle, "_DIGEST_KEY", bytes(32))
    assert throttle._stored(key) != before


@pytest.mark.parametrize("when_full", list(WhenFull))
def test_a_full_table_treats_text_keys_like_others(clock: Clock, when_full: WhenFull) -> None:
    limiter = RateLimiter(1, 10, max_keys=2, when_full=when_full, clock=clock)
    assert [limiter.hit(key) for key in ("a", "b", "c")] == [0, 0, 10 if when_full is WhenFull.REFUSE else 0]
    assert size(limiter) == 2
    assert limiter.retry_after("a") == (10 if when_full is WhenFull.REFUSE else 0)
    assert limiter.retry_after("b") == 10


def test_newcomers_are_never_refused_for_a_full_table(clock: Clock) -> None:
    limiter = RateLimiter(1, 10, max_keys=3, clock=clock)
    assert [limiter.hit(i) for i in range(10)] == [0] * 10  # all used up: the oldest goes
    assert size(limiter) == 3
    assert limiter.retry_after(9) > 0 and limiter.retry_after(0) == 0


def test_expired_keys_go(clock: Clock) -> None:
    limiter = RateLimiter(2, 10, clock=clock)
    for i in range(100):
        limiter.hit(i)
        limiter.hit(-i)
    clock.now += 10
    for i in range(100):
        limiter.hit(1000 + i % 2)
        limiter.reset(1000 + i % 2)
    assert size(limiter) == 0


def test_a_limit_per_call(clock: Clock) -> None:
    limiter = RateLimiter(2, 10, clock=clock)
    for want in (0, 0, 0):
        assert limiter.hit("a", 3) == want
        clock.now += 1
    assert limiter.retry_after("a", limit=3) == limiter.hit("a", limit=3) == 7
    # Fewer: more than one hit has to leave the window.
    assert limiter.retry_after("a", 1) == limiter.hit("a", 1) == 9
    assert limiter.retry_after("a") == limiter.hit("a") == 8  # its own limit again
    # More: the hits counted before stay.
    assert [limiter.hit("a", 5) for _ in range(3)] == [0, 0, 7]
    clock.now += 7
    assert limiter.hit("a", 5) == 0


@pytest.mark.parametrize(("limit", "error"), [(0, ValueError), (-1, ValueError), (1.5, TypeError), (True, TypeError)])
def test_a_limit_per_call_is_checked(limit, error: type[Exception]) -> None:
    limiter = RateLimiter(1, 1)
    for method in (limiter.hit, limiter.retry_after):
        with pytest.raises(error, match="limit"):
            method("a", limit)


@pytest.mark.parametrize("when_full", WhenFull)
@pytest.mark.parametrize("method", ["hit", "retry_after"])
def test_a_key_over_a_lower_limit_is_not_flushed(clock: Clock, when_full, method: str) -> None:
    limiter = RateLimiter(4, 10, max_keys=5, when_full=when_full, clock=clock)
    for _ in range(3):
        limiter.hit("victim")
    assert getattr(limiter, method)("victim", 1) > 0
    limiter.refund("victim")  # two hits: still over the limit of 1
    for i in range(100):
        limiter.hit(i)
    assert limiter.retry_after("victim", 1) > 0


def test_a_lockout_that_is_over_goes_before_one_that_is_not(clock: Clock) -> None:
    """Also if nobody asked for that key since: its first hit left the window, the second didn't."""
    limiter = RateLimiter(2, 10, max_keys=2, clock=clock)
    limiter.hit("over")
    clock.now += 5
    limiter.hit("victim")
    limiter.hit("victim")
    limiter.hit("over")  # the one hit last
    clock.now += 5
    limiter.hit("new")
    assert limiter.retry_after("victim") == 5
    assert size(limiter) == 2


def test_when_full_refuse_keeps_every_lockout(clock: Clock) -> None:
    limiter = RateLimiter(2, 10, max_keys=3, when_full=WhenFull.REFUSE, clock=clock)
    for key in "abc":
        limiter.hit(key)
        clock.now += 1
    for key in "cab":
        limiter.hit(key)
    # All used up. The first that may pass again is "a", not the one hit longest ago.
    assert limiter.retry_after("new") == limiter.hit("new") == limiter.retry_after("a") == 7
    assert [limiter.retry_after(key) for key in "bc"] == [8, 9]
    assert size(limiter) == 3
    clock.now += 7
    assert limiter.retry_after("new") == 0 == limiter.hit("new")  # in place of "a"
    assert [limiter.retry_after(key) for key in "bc"] == [1, 2]
    limiter.hit("new")
    assert limiter.hit("newer") == 1
    limiter.reset("c")
    assert limiter.hit("newer") == 0


def test_when_full_refuse_forgets_keys_that_are_not_used_up(clock: Clock) -> None:
    limiter = RateLimiter(2, 10, max_keys=3, when_full=WhenFull.REFUSE, clock=clock)
    for key in ("a", "a", "b", "c", "d"):
        assert limiter.hit(key) == 0
    assert size(limiter) == 3 and limiter.retry_after("a") == 10
    assert (limiter.when_full, RateLimiter(1, 1).when_full) == (WhenFull.REFUSE, WhenFull.FORGET)


def test_when_full_refuse_uses_no_memory_for_keys_that_are_gone(clock: Clock) -> None:
    limiter = RateLimiter(1, 10, when_full=WhenFull.REFUSE, clock=clock)
    for i in range(5000):
        limiter.hit(i % 7)
        limiter.refund(i % 7)
        limiter.hit("a", 1 + i % 2)
    assert len(limiter._frees) < 100


@pytest.mark.parametrize("max_keys", [2, 5])
@pytest.mark.parametrize("when_full", WhenFull)
def test_against_a_plain_model(clock: Clock, when_full, max_keys: int) -> None:
    """Five keys: with room for all, both options are the same."""
    rng = random.Random(7)
    limiter = RateLimiter(3, 10, max_keys=max_keys, when_full=when_full, clock=clock)
    model: dict[int, list[float]] = defaultdict(list)
    held: dict[int, int] = {}  # the limit each key was last held to
    refused = 0

    def wait(key: int, limit: int) -> float:
        over = len(model[key]) - limit
        return model[key][over] + 10 - clock.now if over >= 0 else 0

    for _ in range(20_000):
        clock.now += rng.choice([0, 0.25, 1, 5] if max_keys == 5 else [0, 0.25])
        for k in range(5):
            model[k] = [t for t in model[k] if clock.now - t < 10]
        key, limit = rng.randrange(5), rng.choice([1, 2, 3, 3, 3, 4])
        want = wait(key, limit)
        others = [k for k in model if model[k]]
        if when_full is WhenFull.REFUSE and not model[key] and len(others) == max_keys:
            want = min(wait(k, held[k]) for k in others)
            refused += want > 0
        op = rng.randrange(6)
        if op and wait(key, limit):
            held[key] = limit
        match op:
            case 0:
                limiter.refund(key)
                del model[key][-1:]
            case 1:
                assert limiter.retry_after(key, limit) == want
            case 2 if not wait(key, limit) and rng.random() < 0.2:
                limiter.reset(key)
                model[key].clear()
            case _:
                assert limiter.hit(key, limit) == want
                if not want:
                    model[key].append(clock.now)
                    held[key] = limit
        if max_keys < 5:  # which key is forgotten has its own tests: here, never a used-up one with "refuse"
            for k in range(5):
                tables = limiter._free.get(k) or limiter._used_up.get(k)
                if model[k] and tables is None:
                    assert when_full is WhenFull.FORGET or not wait(k, held[k])
                    model[k].clear()
    assert size(limiter) <= max_keys
    assert (refused > 100) == (when_full is WhenFull.REFUSE and max_keys < 5)


@pytest.mark.parametrize("when_full", WhenFull)
def test_a_clock_that_goes_back_stands_still(clock: Clock, when_full) -> None:
    limiter = RateLimiter(2, 10, max_keys=1, when_full=when_full, clock=clock)
    limiter.hit("a")
    clock.now -= 5
    limiter.hit("a")
    assert limiter.hit("a", 1) == 10
    clock.now += 10
    assert limiter.hit("b") == (5 if when_full is WhenFull.REFUSE else 0)
    clock.now += 5
    assert limiter.hit("c") == 0


def test_threads_fill_the_table() -> None:
    limiter = RateLimiter(2, 600, max_keys=50, when_full=WhenFull.REFUSE)
    passed: list[int] = []
    start = threading.Barrier(8)

    def worker() -> None:
        start.wait()
        passed.extend(key for key in range(200) for _ in range(3) if limiter.hit(key) == 0)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert size(limiter) == 50 == len(limiter._used_up)
    assert all(passed.count(key) == 2 for key in limiter._used_up)
    assert limiter.hit("new") > 0


def test_threads_share_the_limit() -> None:
    limiter = RateLimiter(500, 600)
    passed: list[float] = []
    start = threading.Barrier(8)

    def worker() -> None:
        start.wait()
        passed.extend(w for w in [limiter.hit("a") for _ in range(200)] if w == 0)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(passed) == 500


@pytest.mark.parametrize(
    ("args", "error"),
    [
        ((0, 1), ValueError),
        ((-1, 1), ValueError),
        ((1.5, 1), TypeError),
        ((True, 1), TypeError),
        ((1, 0), ValueError),
        ((1, -1), ValueError),
        ((1, math.inf), ValueError),
        ((1, math.nan), ValueError),
    ],
)
def test_limiter_arguments(args, error: type[Exception]) -> None:
    with pytest.raises(error):
        RateLimiter(*args)
    with pytest.raises(ValueError, match="max_keys"):
        RateLimiter(1, 1, max_keys=0)
    with pytest.raises(TypeError, match=r"when_full must be a WhenFull"):
        RateLimiter(1, 1, when_full="refuse")  # type: ignore[arg-type]


# ---------------------------------------------------------------- BanList
CLIENT = ip_network("203.0.113.7/32")


def test_strikes_ban_for_a_while(clock: Clock) -> None:
    bans = BanList(strikes=3, window=10, duration=100, clock=clock)
    assert [bans.strike(CLIENT) for _ in range(5)] == [False, False, True, False, False]  # True once
    assert bans.is_banned(CLIENT)
    assert not bans.is_banned("203.0.113.8")
    clock.now += 99.5
    assert bans.active() == {CLIENT: 0.5}
    clock.now += 0.5
    assert not bans.is_banned(CLIENT) and bans.active() == {}
    assert [bans.strike(CLIENT) for _ in range(3)] == [False, False, True]  # starts afresh


def test_old_strikes_do_not_count(clock: Clock) -> None:
    bans = BanList(strikes=2, window=10, clock=clock)
    assert not bans.strike(CLIENT)
    clock.now += 10
    assert not bans.strike(CLIENT)
    assert bans.strike(CLIENT)


def test_ban_and_unban(clock: Clock) -> None:
    bans = BanList(duration=100, clock=clock)
    bans.ban("203.0.113.7")
    bans.ban("2001:db8:1::/48", 5)
    bans.ban("198.51.100.0/24", math.inf)
    assert bans.active() == {
        IPv6Network("2001:db8:1::/48"): 5,
        IPv4Network("203.0.113.7/32"): 100,
        IPv4Network("198.51.100.0/24"): math.inf,
    }
    for client in ("203.0.113.7", "2001:db8:1:2::3", ip_network("2001:db8:1:2::/64"), ip_address("198.51.100.9")):
        assert bans.is_banned(client), client
    for client in ("203.0.113.6", "2001:db8:2::1", "2001:db8::/32", "198.51.101.1"):  # the /32 is only partly banned
        assert not bans.is_banned(client), client
    clock.now += 1e9
    assert bans.active() == {IPv4Network("198.51.100.0/24"): math.inf}
    assert not bans.unban("198.51.100.9")  # part of a banned network
    assert bans.unban("198.51.100.0/24")
    assert not bans.unban("198.51.100.0/24")
    assert not bans.is_banned("198.51.100.9")


def test_a_ban_replaces_the_one_before(clock: Clock) -> None:
    bans = BanList(clock=clock)
    bans.ban(CLIENT, 100)
    bans.ban(CLIENT, 10)
    clock.now += 10
    assert not bans.is_banned(CLIENT)
    bans.ban(CLIENT, 10)
    bans.ban(CLIENT, 200)
    clock.now += 100
    assert bans.is_banned(CLIENT)


def test_unban_forgets_the_strikes(clock: Clock) -> None:
    bans = BanList(strikes=2, clock=clock)
    bans.strike(CLIENT)
    assert not bans.unban(CLIENT)
    assert not bans.strike(CLIENT)


def test_restore(clock: Clock) -> None:
    bans = BanList(clock=clock)
    bans.ban(CLIENT, 50)
    bans.ban("2001:db8::/64", math.inf)
    clock.now += 20
    restored = BanList(clock=clock)
    for network, left in bans.active().items():
        restored.ban(str(network), left)
    assert restored.active() == {CLIENT: 30, IPv6Network("2001:db8::/64"): math.inf}


@pytest.mark.parametrize(
    ("ban", "client"),
    [
        ("::ffff:203.0.113.7", "203.0.113.7"),
        ("203.0.113.7", "::ffff:203.0.113.7"),
        ("203.0.113.7", ip_address("::ffff:203.0.113.7")),
        ("fe80::1", ip_address("fe80::1%eth0")),
    ],
)
def test_spellings_of_a_client(ban: str, client) -> None:
    bans = BanList()
    bans.ban(ban)
    assert bans.is_banned(client)


def test_exempt_clients_are_never_banned() -> None:
    bans = BanList(strikes=1)
    for client in ("127.0.0.1", "127.9.9.9", "::1", "::/64"):  # ::/64: request.client_network of ::1
        assert not bans.strike(client) and not bans.strike(client)
    bans.ban("0.0.0.0/0")
    assert not bans.is_banned("127.0.0.1")
    assert bans.is_banned("203.0.113.7")
    assert bans.active() == {IPv4Network("0.0.0.0/0"): pytest.approx(3600, abs=60)}

    bans = BanList(strikes=1, exempt=["2001:db8::1", "10.0.0.0/8"])
    assert not bans.strike("10.1.2.3") and not bans.strike("2001:db8::/64")
    assert bans.strike("127.0.0.1")  # the default is replaced


def test_max_bans_drops_the_one_that_ends_first(clock: Clock) -> None:
    bans = BanList(max_bans=3, clock=clock)
    bans.ban("198.51.100.0/24", math.inf)
    bans.ban("203.0.113.1", 30)
    bans.ban("203.0.113.2", 10)
    bans.ban("203.0.113.3", 20)
    assert not bans.is_banned("203.0.113.2")
    bans.ban("203.0.113.3", 25)  # already there: nothing has to go
    assert sorted(map(str, bans.active())) == ["198.51.100.0/24", "203.0.113.1/32", "203.0.113.3/32"]


def test_replaced_and_lifted_bans_use_no_memory(clock: Clock) -> None:
    bans = BanList(clock=clock)
    for i in range(5000):
        bans.ban(CLIENT, 1000 + i)
        bans.ban("203.0.113.8", math.inf)
        bans.unban("203.0.113.8")
    assert len(bans._expiry) < 100 and list(bans.active()) == [CLIENT]
    assert {size: len(ends) for size, ends in bans._sizes.items()} == {(4, 32): 1}


def test_bans_against_a_plain_model(clock: Clock) -> None:
    rng = random.Random(3)
    bans = BanList(clock=clock)
    model: dict[IPv4Network | IPv6Network, float] = {}
    pool = [ip_network(n) for n in ("192.0.2.0/24", "192.0.2.0/25", "192.0.2.1/32", "2001:db8::/32", "2001:db8::/64")]
    clients = [ip_address(a) for a in ("192.0.2.1", "192.0.2.200", "192.0.3.1", "2001:db8::1", "2001:db8:1::1")]
    for _ in range(5000):
        clock.now += rng.choice([0, 1, 3])
        model = {n: end for n, end in model.items() if end > clock.now}
        network = rng.choice(pool)
        if rng.random() < 0.3:
            duration = rng.choice([1, 5, 20, math.inf])
            bans.ban(network, duration)
            model[network] = clock.now + duration
        elif rng.random() < 0.2:
            assert bans.unban(network) == (model.pop(network, None) is not None)
        for client in clients:
            assert bans.is_banned(client) == any(client in n for n in model)


def test_parallel_strikes_ban_once() -> None:
    bans = BanList(strikes=100, window=600)
    banned: list[bool] = []
    start = threading.Barrier(8)

    def worker() -> None:
        start.wait()
        banned.extend(bans.strike(CLIENT) for _ in range(50))

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert banned.count(True) == 1 and bans.is_banned(CLIENT)


def test_ban_list_arguments() -> None:
    for kwargs in ({"strikes": 0}, {"window": 0}, {"window": math.inf}, {"duration": 0}, {"max_bans": 0}):
        with pytest.raises(ValueError):
            BanList(**kwargs)
    with pytest.raises(ValueError, match="exempt: "):
        BanList(exempt=["proxy.example"])
    with pytest.raises(TypeError, match="exempt must be a sequence"):
        BanList(exempt="10.0.0.0/8")
    assert BanList(duration=math.inf).duration == math.inf
    bans = BanList()
    for duration in (0, -1, math.nan):
        with pytest.raises(ValueError, match="duration"):
            bans.ban(CLIENT, duration)
    with pytest.raises(ValueError, match="client: "):
        bans.strike("example.org")
    with pytest.raises(TypeError, match="client: "):
        bans.ban(7)  # type: ignore[arg-type]
    for ban in (None, CLIENT):  # also while there are no bans
        if ban:
            bans.ban(ban)
        with pytest.raises(ValueError, match="client: "):
            bans.is_banned("example.org")


# ---------------------------------------------------------------- BanList.on_change
def test_on_change_follows_every_change(clock: Clock) -> None:
    seen: list[dict[IPv4Network | IPv6Network, float]] = []
    bans = BanList(strikes=2, duration=100, clock=clock, on_change=lambda: seen.append(bans.active()))
    bans.strike(CLIENT)
    assert seen == []  # a strike alone bans nobody
    assert bans.strike(CLIENT)
    assert seen.pop() == {CLIENT: 100}
    bans.strike(CLIENT)  # banned already
    bans.ban(CLIENT, 10)  # shorter
    assert seen.pop() == {CLIENT: 10}
    bans.ban("2001:db8::/64", math.inf)
    assert seen.pop() == {CLIENT: 10, IPv6Network("2001:db8::/64"): math.inf}
    assert bans.unban(CLIENT)
    assert seen.pop() == {IPv6Network("2001:db8::/64"): math.inf}
    assert not bans.unban(CLIENT)  # not banned any more
    with pytest.raises(ValueError):
        bans.ban(CLIENT, 0)
    assert seen == []


def test_on_change_is_not_called_for_exempt_strikes_or_expired_bans(clock: Clock) -> None:
    calls: list[None] = []
    bans = BanList(strikes=1, clock=clock, on_change=lambda: calls.append(None))
    assert not bans.strike("127.0.0.1")
    bans.ban(CLIENT, 5)
    assert len(calls) == 1
    clock.now += 5
    assert bans.active() == {} and not bans.is_banned(CLIENT) and not bans.unban(CLIENT)
    assert len(calls) == 1


def test_on_change_sees_the_ban_that_had_to_go(clock: Clock) -> None:
    seen: list[set[str]] = []
    bans = BanList(max_bans=1, clock=clock, on_change=lambda: seen.append(set(map(str, bans.active()))))
    bans.ban("203.0.113.1")
    bans.ban("203.0.113.2")
    assert seen == [{"203.0.113.1/32"}, {"203.0.113.2/32"}]


def test_on_change_runs_on_the_calling_thread_without_the_lock() -> None:
    ran_on: list[int] = []

    def changed() -> None:
        ran_on.append(threading.get_ident())
        # Another thread can use the list meanwhile: the lock isn't merely reentrant.
        other = threading.Thread(target=lambda: ran_on.append(len(bans.active())), daemon=True)
        other.start()
        other.join(10)
        assert not other.is_alive()

    bans = BanList(on_change=changed)
    bans.ban(CLIENT)
    assert ran_on == [threading.get_ident(), 1]


@pytest.mark.parametrize("change", ["strike", "ban", "unban"])
def test_a_failing_on_change_is_logged_and_changes_nothing(change: str, caplog: pytest.LogCaptureFixture) -> None:
    def broken() -> None:
        raise OSError("disk full")

    bans = BanList(strikes=1)
    if change == "unban":
        bans.ban(CLIENT)
    bans.on_change = broken
    assert getattr(bans, change)(CLIENT) is (None if change == "ban" else True)
    assert bans.is_banned(CLIENT) is (change != "unban")
    (record,) = caplog.records
    assert (record.name, record.levelname) == ("wirehawk.web", "ERROR")
    assert record.exc_info is not None and "disk full" in str(record.exc_info[1])


def test_on_change_can_be_set_and_removed() -> None:
    calls: list[None] = []
    bans = BanList()
    assert bans.on_change is None
    bans.ban(CLIENT)
    bans.on_change = hook = lambda: calls.append(None)
    assert bans.on_change is hook
    bans.ban(CLIENT)
    bans.on_change = None
    bans.unban(CLIENT)
    assert len(calls) == 1


def test_async_on_change_needs_a_loop() -> None:
    async def changed() -> None: ...

    class Changed:
        async def __call__(self) -> None: ...

    bans = BanList()
    for hook in (changed, Changed(), functools.partial(changed)):
        with pytest.raises(RuntimeError, match=r"on_change.*on_startup"):
            BanList(on_change=hook)
        with pytest.raises(RuntimeError, match=r"on_change.*on_startup"):
            bans.on_change = hook
    with pytest.raises(TypeError, match="on_change must be callable"):
        BanList(on_change=7)  # type: ignore[arg-type]
    assert bans.on_change is None


async def test_async_on_change() -> None:
    """On the loop it was set on, from any thread, one call at a time; changes meanwhile are one more call."""
    seen: list[int] = []
    go_on = asyncio.Event()
    loop = asyncio.get_running_loop()

    async def changed() -> None:
        assert asyncio.get_running_loop() is loop
        seen.append(len(bans.active()))
        await go_on.wait()

    bans = BanList(on_change=changed)
    assert bans.on_change is changed
    await asyncio.to_thread(bans.ban, "198.51.100.1")
    async with asyncio.timeout(10):
        while not seen:
            await asyncio.sleep(0.001)
        for i in range(2, 6):
            await asyncio.to_thread(bans.ban, f"198.51.100.{i}")
        bans.ban("198.51.100.6")
        assert seen == [1]
        go_on.set()
        while len(seen) < 2:
            await asyncio.sleep(0.001)
        await asyncio.sleep(0.01)
        assert seen == [1, 6]
        bans.unban("198.51.100.6")
        while len(seen) < 3:
            await asyncio.sleep(0.001)
    assert seen == [1, 6, 5]


async def test_removed_async_on_change_is_not_called_again() -> None:
    calls: list[str] = []

    async def first() -> None:
        calls.append("first")

    async def second() -> None:
        calls.append("second")

    bans = BanList(on_change=first)
    bans.ban(CLIENT)
    bans.on_change = second
    bans.ban(CLIENT)
    await asyncio.sleep(0.01)
    assert calls == ["second"]
    bans.ban(CLIENT)
    bans.on_change = None
    await asyncio.sleep(0.01)
    assert calls == ["second"]


async def test_failing_async_on_change(caplog: pytest.LogCaptureFixture) -> None:
    calls: list[None] = []

    async def broken() -> None:
        calls.append(None)
        if len(calls) == 2:
            raise asyncio.CancelledError
        raise OSError("disk full")

    bans = BanList(on_change=broken)
    for n in (1, 2, 3):
        bans.ban(CLIENT)
        await asyncio.sleep(0.01)
        assert len(calls) == n
    assert [r.levelname for r in caplog.records if "BanList.on_change" in r.getMessage()] == ["ERROR"] * 3
    assert bans.is_banned(CLIENT)


@pytest.mark.parametrize("during", [False, True], ids=["idle", "during a call"])
def test_async_on_change_after_its_loop_closed(caplog: pytest.LogCaptureFixture, during: bool) -> None:
    async def changed() -> None:
        await asyncio.sleep(30)

    async def main() -> BanList:
        return BanList(on_change=changed)

    loop = asyncio.new_event_loop()
    loop.set_exception_handler(lambda *_: None)
    bans = loop.run_until_complete(main())
    if during:
        bans.ban(CLIENT)
        loop.run_until_complete(asyncio.sleep(0.01))
        tasks = asyncio.all_tasks(loop)
        assert len(tasks) == 1
    loop.close()
    for _ in range(2):
        bans.ban(CLIENT)
    assert bans.is_banned(CLIENT)
    errors = [r for r in caplog.records if r.name == "wirehawk.web"]
    assert len(errors) == 2 and all("BanList.on_change" in r.getMessage() for r in errors)


def test_the_last_save_has_every_change() -> None:
    """The recipe in docs/protection.md: snapshots taken one at a time, however the threads interleave."""
    stored: set[str] = set()
    saving = threading.Lock()

    def save() -> None:
        nonlocal stored
        with saving:
            stored = set(map(str, bans.active()))

    bans = BanList(on_change=save)
    start = threading.Barrier(8)

    def worker(n: int) -> None:
        start.wait()
        for i in range(100):
            bans.ban(f"198.51.{n}.{i}")
            if i % 2:
                bans.unban(f"198.51.{n}.{i}")

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert stored == set(map(str, bans.active())) and len(stored) == 400


@pytest.mark.parametrize("hook", ["async", "def"])
@pytest.mark.parametrize("handler", ["async", "def", "threaded"])
def test_bans_kept_by_the_application(serve, handler: str, hook: str) -> None:
    """Strikes on the loop and on worker threads reach the application's writer; a new server starts with the bans."""
    mode = ExecutionMode.THREADED if handler == "threaded" else ExecutionMode.AUTO
    stored: dict[str, float] = {}  # -> the time of day it ends
    saved = threading.Event()

    def make_app() -> Application:
        bans = BanList(strikes=1, exempt=())

        def save() -> None:
            now = time.time()
            snapshot = {str(network): now + left for network, left in bans.active().items()}
            stored.clear()
            stored.update(snapshot)
            saved.set()

        async def async_startup(app: Application) -> None:
            for network, end in stored.items():
                bans.ban(network, end - time.time())
            loop = asyncio.get_running_loop()

            def on_loop() -> None:
                assert asyncio.get_running_loop() is loop
                save()

            async def changed() -> None:
                on_loop()

            bans.on_change = changed if hook == "async" else lambda: loop.call_soon_threadsafe(on_loop)

        def sync_startup(app: Application) -> None:
            for network, end in stored.items():
                bans.ban(network, end - time.time())
            bans.on_change = save

        app = Application(
            middlewares=[SyncBanMiddleware(bans) if mode is ExecutionMode.THREADED else AsyncBanMiddleware(bans)]
        )
        app.on_startup.append(sync_startup if handler == "threaded" and hook == "def" else async_startup)

        async def async_strike(request: AsyncRequest) -> Response:
            return Response(text=str(bans.strike(request.client_network)))

        def sync_strike(request: SyncRequest) -> Response:
            return Response(text=str(bans.strike(request.client_network)))

        app.get("/strike")(async_strike if handler == "async" else sync_strike)
        return app

    with SyncClient(config=CFG) as client:
        with serve(make_app(), mode=mode) as srv:
            assert client.get(srv.url() + "/strike").text == "True"
            assert saved.wait(10)
        assert list(stored) == ["127.0.0.1/32"] and stored["127.0.0.1/32"] == pytest.approx(time.time() + 3600, abs=60)
        with serve(make_app(), mode=mode) as srv:
            assert client.get(srv.url() + "/strike").status_code == 403


# ---------------------------------------------------------------- in a server
def test_the_base_has_no_form() -> None:
    with pytest.raises(TypeError, match=r"AsyncBanMiddleware.*SyncBanMiddleware"):
        BanMiddleware(BanList())
    for cls in (AsyncBanMiddleware, SyncBanMiddleware):
        assert isinstance(cls(BanList()), BanMiddleware)


def login_app(mode: ExecutionMode, bans: BanList, attempts: RateLimiter) -> Application:
    """``POST /login`` with a slow password check, throttled and with strikes; ``GET /`` for everyone."""
    app = Application()

    def begin(request: AsyncRequest | SyncRequest) -> None:
        if wait := attempts.hit(request.client_network):
            raise HTTPTooManyRequests(headers={"Retry-After": str(math.ceil(wait))})

    def finish(request: AsyncRequest | SyncRequest, password: str) -> Response:
        if password != "right":
            bans.strike(request.client_network)
            raise HTTPUnauthorized()
        attempts.refund(request.client_network)
        return Response(text="in")

    if mode is ExecutionMode.AUTO:
        app.middlewares.append(AsyncBanMiddleware(bans))

        @app.post("/login")
        async def login(request: AsyncRequest) -> Response:
            begin(request)
            password = await request.text()
            await asyncio.sleep(0.2)
            return finish(request, password)

        @app.get("/")
        async def index(request: AsyncRequest) -> Response:
            return Response(text="hi")
    else:
        app.middlewares.append(SyncBanMiddleware(bans))

        @app.post("/login")
        def sync_login(request: SyncRequest) -> Response:
            begin(request)
            password = request.text()
            threading.Event().wait(0.2)
            return finish(request, password)

        @app.get("/")
        def sync_index(request: SyncRequest) -> Response:
            return Response(text="hi")

    return app


def via(client: str) -> dict[str, str]:
    return {"X-Forwarded-For": client}


@pytest.mark.parametrize("mode", ExecutionMode)
def test_banned_clients_get_403_everywhere(serve, mode: ExecutionMode) -> None:
    bans = BanList(strikes=3)
    app = login_app(mode, bans, RateLimiter(100, 60))
    with serve(app, mode=mode, trusted_proxies=["127.0.0.1"]) as srv, SyncClient(config=CFG) as client:

        def status(ip: str, path: str = "/") -> int:
            return client.get(srv.url() + path, headers=via(ip)).status_code

        # Other addresses of the same /64 count as the same client.
        for i in range(3):
            r = client.post(srv.url() + "/login", content="wrong", headers=via(f"2001:db8:0:1::{i}"))
            assert r.status_code == 401
        assert status("2001:db8:0:1::99") == status("2001:db8:0:1::", "/no-such-route") == 403
        assert status("2001:db8:0:2::1") == status("203.0.113.7") == 200
        bans.ban("2001:db8:0:2::1")  # less than a client network
        assert (status("2001:db8:0:2::1"), status("2001:db8:0:2::2")) == (403, 200)
        assert bans.unban("2001:db8:0:1::/64")
        assert status("2001:db8:0:1::99") == 200


@pytest.mark.parametrize("mode", ExecutionMode)
async def test_parallel_guesses_do_not_slip_through(serve, mode: ExecutionMode) -> None:
    """All of them arrive while the first password is still being checked."""
    app = login_app(mode, BanList(strikes=1000), RateLimiter(3, 60))
    with serve(app, mode=mode, trusted_proxies=["127.0.0.1"], handler_threads=16) as srv:
        async with AsyncClient(config=CFG, base_url=srv.url()) as client:

            async def login(password: str, ip: str = "203.0.113.7") -> tuple[int, str | None]:
                r = await client.post("/login", content=password, headers=via(ip))
                return r.status_code, r.headers.get("retry-after")

            answers = await asyncio.gather(*(login("wrong") for _ in range(10)))
            assert sorted(status for status, _ in answers) == [401] * 3 + [429] * 7
            assert all(retry is not None and 1 <= int(retry) <= 60 for status, retry in answers if status == 429)
            for _ in range(5):  # successes don't add up
                assert await login("right", "203.0.113.8") == (200, None)


@pytest.mark.parametrize("mode", ExecutionMode)
def test_a_login_does_not_clear_strikes(serve, mode: ExecutionMode) -> None:
    """Otherwise anyone with an account can guess the passwords of others for ever."""
    app = login_app(mode, BanList(strikes=3), RateLimiter(100, 60))
    with serve(app, mode=mode, trusted_proxies=["127.0.0.1"]) as srv, SyncClient(config=CFG) as client:

        def login(password: str) -> int:
            return client.post(srv.url() + "/login", content=password, headers=via("203.0.113.7")).status_code

        assert [login(p) for p in ("wrong", "wrong", "right", "wrong", "right")] == [401, 401, 200, 401, 403]


@pytest.mark.parametrize("mode", ExecutionMode)
def test_a_trusted_proxy_is_never_refused(serve, mode: ExecutionMode) -> None:
    """It stands for all clients it doesn't name."""
    bans = BanList(exempt=())
    bans.ban("127.0.0.0/8")
    bans.ban("203.0.113.7")
    app = login_app(mode, bans, RateLimiter(100, 60))
    with serve(app, mode=mode, trusted_proxies=["127.0.0.1"]) as srv, SyncClient(config=CFG) as client:
        assert client.get(srv.url() + "/").status_code == 200
        assert client.get(srv.url() + "/", headers=via("unknown")).status_code == 200
        assert client.get(srv.url() + "/", headers=via("203.0.113.7")).status_code == 403
    with serve(login_app(mode, bans, RateLimiter(100, 60)), mode=mode) as srv, SyncClient(config=CFG) as client:
        assert client.get(srv.url() + "/").status_code == 403


def test_def_handlers_behind_the_async_middleware(serve) -> None:
    bans = BanList(exempt=())
    app = Application(middlewares=[AsyncBanMiddleware(bans)])

    @app.get("/")
    def index(request: SyncRequest) -> Response:
        return Response(text="hi")

    with serve(app) as srv, SyncClient(config=CFG) as client:
        assert client.get(srv.url()).status_code == 200
        bans.ban("127.0.0.1")
        assert client.get(srv.url()).status_code == 403


async def test_a_ban_refuses_new_websockets_and_leaves_open_ones(serve) -> None:
    bans = BanList(exempt=())
    app = Application(middlewares=[AsyncBanMiddleware(bans)])

    @app.websocket("/ws")
    async def echo(request: AsyncRequest) -> None:
        ws = await request.websocket()
        async for message in ws:
            await ws.send_text(message.data)

    with serve(app) as srv:
        url = srv.url() + "/ws"
        async with AsyncClient(config=CFG) as client, await client.websocket(url) as ws:
            bans.ban("127.0.0.1")
            await ws.send_text("still here")
            assert await ws.receive_text() == "still here"
            with pytest.raises(WebSocketHandshakeError):
                await client.websocket(url)


@pytest.mark.parametrize("mode", ExecutionMode)
@pytest.mark.parametrize("hops", [None, 1])
def test_a_shared_gateway_in_a_trusted_network_is_never_refused(serve, mode: ExecutionMode, hops: int | None) -> None:
    """Docker's NAT, for example: the proxy sees all clients come from one address."""
    bans = BanList(strikes=2)
    app = login_app(mode, bans, RateLimiter(100, 60))
    options = {"trusted_proxies": ["127.0.0.0/8", "172.16.0.0/12"], "proxy_hops": hops}
    with serve(app, mode=mode, **options) as srv, SyncClient(config=CFG) as client:
        for _ in range(3):
            assert client.post(srv.url() + "/login", content="wrong", headers=via("172.17.0.1")).status_code == 401
        assert bans.is_banned("172.17.0.1")
        assert client.get(srv.url() + "/", headers=via("172.17.0.1")).status_code == 200


@pytest.mark.parametrize("by", ["async middleware", "sync middleware", "application"])
def test_a_list_of_your_own_is_asked(serve, by):
    """A subclass may know bans from elsewhere, so it is asked also while the list itself is empty."""

    class Shared(BanList):
        def is_banned(self, client: Any) -> bool:
            return str(client) == "203.0.113.7" or super().is_banned(client)

    options: dict[str, Any] = {
        "async middleware": lambda: {"middlewares": [AsyncBanMiddleware(Shared())]},
        "sync middleware": lambda: {"middlewares": [SyncBanMiddleware(Shared())]},
        "application": lambda: {
            "login_protection": LoginProtection(networks=RateLimiter(9, 60), accounts=RateLimiter(9, 60), bans=Shared())
        },
    }[by]()
    app = Application(config=ServerConfig(trusted_proxies=["127.0.0.1"]), **options)

    @app.get("/")
    def index(request: SyncRequest) -> Response:
        return Response()

    mode = ExecutionMode.THREADED if by == "sync middleware" else ExecutionMode.AUTO
    with serve(app, mode=mode) as srv, SyncClient(base_url=srv.url()) as c:
        for client, status in (("203.0.113.7", 403), ("198.51.100.9", 200)):
            assert c.get("/", headers={"X-Forwarded-For": client}).status_code == status
