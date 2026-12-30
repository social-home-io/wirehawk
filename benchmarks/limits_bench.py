"""Time of the checks that limits and bans make for each request, without a server.

``python benchmarks/limits_bench.py``. To compare two versions, run it with each of them on PYTHONPATH.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Hashable
from ipaddress import ip_address

from wirehawk.testing import make_mocked_sync_request
from wirehawk.web import (
    Application,
    AuthConfig,
    AuthPolicy,
    BanList,
    RateLimit,
    RateLimiter,
    RateLimitKey,
    RateLimitTier,
    RateLimitTiers,
    RequestKey,
    Response,
    ServerConfig,
)
from wirehawk.web._dispatch import _DispatchBase
from wirehawk.web.rate_limit import count

CALLS, ROUNDS = 5_000, 7
USER: RequestKey[str] = RequestKey("user")
AUTH = AuthConfig(principal=USER, verify=lambda request: "", challenges=["Bearer"])


def best(call: Callable[[], object]) -> float:
    """Nanoseconds per call, of the fastest round."""
    rounds = []
    for _ in range(ROUNDS):
        start = time.perf_counter()
        for _ in range(CALLS):
            call()
        rounds.append((time.perf_counter() - start) / CALLS * 1e9)
    return min(rounds)


def hit(key: Hashable, held: int) -> float:
    """``RateLimiter.hit()`` at a steady rate, with ``held`` hits in the window."""
    now = 0.0
    limiter = RateLimiter(10**6, 1.0, clock=lambda: now)

    def step() -> None:
        nonlocal now
        now += 1.0 / held
        limiter.hit(key)

    for _ in range(held + 1):
        step()
    return best(step)


def option(*limits: RateLimit) -> float:
    """What ``rate_limit=`` adds to a request of a user who has logged in, with 200 hits in the window."""
    now = 0.0

    def clock() -> float:
        nonlocal now
        now += 1.0 / 200
        return now

    for limit in limits:
        limit._limiter._clock = clock
    request = make_mocked_sync_request("GET", "/")
    request[USER] = "0c8f7f0e-user"
    return best(lambda: count(limits, request, AUTH))


HOME = ["10.0.0.0/8", "192.168.0.0/16", "fd00::/8"]
PROXY, INSIDE, OUTSIDE = "10.0.0.1", "192.168.1.20", "203.0.113.7"


def many() -> RateLimit:
    return RateLimit(10**6, 0.0002)


def caller(rate_limit: object, client: str, user: str | None = None, *, proxy: bool = False) -> float:
    """What the server does for ``rate_limit=`` after the login, for a request of ``client``."""
    app = Application(auth=AUTH, config=ServerConfig(trusted_proxies=[PROXY] if proxy else []))
    route = app.add_route(
        "GET", "/", lambda request: Response(), auth_policy=AuthPolicy.OPTIONAL, rate_limit=rate_limit
    )
    headers = [("Host", "example.org"), *((f"X-Test-{n}", "test") for n in range(12))]
    if proxy:
        headers.append(("X-Forwarded-For", client))
    request = make_mocked_sync_request("GET", "/", headers, remote=PROXY if proxy else client, app=app)
    if user is not None:
        request[USER] = user
    dispatcher = _DispatchBase(app, None)
    after = dispatcher.limits_of(route).after
    return best(lambda: dispatcher.limited(request, route, after))


def tiers() -> None:
    def home(limit: RateLimit | None, networks: list[str] = HOME) -> RateLimitTiers:
        return RateLimitTiers([RateLimitTier(limit, networks=networks)], default=many())

    login = RateLimitTiers([RateLimitTier(many(), authenticated=True)], default=many())
    both = RateLimitTiers(
        [RateLimitTier(many(), networks=HOME), RateLimitTier(many(), authenticated=True)], default=many()
    )
    long = [f"172.16.{n}.0/24" for n in range(30)]
    for name, rate_limit, client, user, proxy in (
        ("one limit, user", many(), OUTSIDE, "ann", False),
        ("one limit, nobody", many(), OUTSIDE, None, False),
        ("authenticated tier, user", login, OUTSIDE, "ann", False),
        ("authenticated tier, nobody", login, OUTSIDE, None, False),
        ("home tier, home", home(many()), INSIDE, None, False),
        ("home tier, elsewhere", home(many()), OUTSIDE, None, False),
        ("home tier, behind a proxy", home(many()), INSIDE, None, True),
        ("home tier, IPv6", home(many()), "fd00::7", None, False),
        ("30 networks, elsewhere", home(many(), long), OUTSIDE, None, False),
        ("no limit at home, home", home(None), INSIDE, None, False),
        ("home + authenticated, user elsewhere", both, OUTSIDE, "ann", False),
        ("two groups, elsewhere", [home(many()), home(many())], OUTSIDE, None, False),
    ):
        print(f"by caller: {name:36} {caller(rate_limit, client, user, proxy=proxy):6.0f} ns")


def main() -> None:
    request = make_mocked_sync_request("GET", "/")
    network = request.client_network
    print(f"client_network                      {best(lambda: request.client_network):6.0f} ns")
    for name, key in (("network", network), ("text", "ann"), ("number", 7)):
        for held in (100, 600, 40_000):
            print(f"hit() {name:8} {held:6} in the window {hit(key, held):6.0f} ns")
    for name, key in (
        ("principal", RateLimitKey.PRINCIPAL),
        ("client", RateLimitKey.CLIENT),
        ("function", lambda _: 7),
    ):
        print(f"rate_limit= by {name:12}         {option(RateLimit(10**6, 1.0, key=key)):6.0f} ns")
    two = RateLimit(10**6, 1.0), RateLimit(10**6, 1.0, key=lambda _: "all")
    print(f"rate_limit= with two limits         {option(*two):6.0f} ns")
    tiers()
    for banned in (1, 10_000):
        bans = BanList()
        for i in range(banned):
            bans.ban(ip_address(0x0B000000 + i))
        bans.ban("2001:db8::/64")
        for text in ("198.51.100.1", "2001:db8:1::1"):
            ip = ip_address(text)
            print(
                f"is_banned() {text:13} {banned:6} bans   {best(lambda ip=ip, bans=bans: bans.is_banned(ip)):6.0f} ns"
            )


if __name__ == "__main__":
    main()
