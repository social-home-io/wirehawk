"""Time of the checks that limits and bans make for each request, without a server.

``python benchmarks/limits_bench.py``. To compare two versions, run it with each of them on PYTHONPATH.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Hashable
from ipaddress import ip_address

from wirehawk.testing import make_mocked_sync_request
from wirehawk.web import BanList, RateLimiter

CALLS, ROUNDS = 5_000, 7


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


def main() -> None:
    request = make_mocked_sync_request("GET", "/")
    network = request.client_network
    print(f"client_network                      {best(lambda: request.client_network):6.0f} ns")
    for name, key in (("network", network), ("text", "ann"), ("number", 7)):
        for held in (100, 600, 40_000):
            print(f"hit() {name:8} {held:6} in the window {hit(key, held):6.0f} ns")
    for count in (1, 10_000):
        bans = BanList()
        for i in range(count):
            bans.ban(ip_address(0x0B000000 + i))
        bans.ban("2001:db8::/64")
        for text in ("198.51.100.1", "2001:db8:1::1"):
            ip = ip_address(text)
            print(f"is_banned() {text:13} {count:6} bans   {best(lambda ip=ip, bans=bans: bans.is_banned(ip)):6.0f} ns")


if __name__ == "__main__":
    main()
