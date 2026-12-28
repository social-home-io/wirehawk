"""Time per request that ``Application(login_protection=...)`` takes.

The ban check of every request, a login attempt, and a RateLimiter hit per kind of key.

No network. ``no login_protection`` is what every request without the feature pays.
"""

from __future__ import annotations

import time
from ipaddress import ip_network
from statistics import median
from typing import Any

from wirehawk.testing import make_mocked_sync_request
from wirehawk.web import Application, BanList, BanScope, LoginProtection, RateLimiter, Request, Response, ServerConfig
from wirehawk.web._dispatch import _DispatchBase
from wirehawk.web.routing import RouteMatch

REQUESTS = 4096
ROUNDS = 51
PROXY, CLIENT, OTHER = "10.0.0.1", "203.0.113.7", "198.51.100.9"


def protection(scope: BanScope | None, *, bans: bool = True) -> LoginProtection:
    return LoginProtection(
        networks=RateLimiter(1_000_000, 900),
        accounts=RateLimiter(1_000_000, 900),
        bans=BanList(strikes=1_000_000) if bans else None,
        ban_scope=scope,
    )


#: Name: (the protection, ServerConfig, addresses to ban first)
CASES: dict[str, tuple[LoginProtection | None, dict[str, Any], tuple[str, ...]]] = {
    "no login_protection": (None, {}, ()),
    "limits only (no bans)": (protection(None, bans=False), {}, ()),
    "BanScope.LOGIN": (protection(BanScope.LOGIN), {}, (OTHER,)),
    "BanScope.APPLICATION, no ban": (protection(BanScope.APPLICATION), {}, ()),
    "BanScope.APPLICATION, another client banned": (protection(BanScope.APPLICATION), {}, (OTHER,)),
    "the same behind a trusted proxy": (protection(BanScope.APPLICATION), {"trusted_proxies": [PROXY]}, (OTHER,)),
    "BanScope.APPLICATION, refused": (protection(BanScope.APPLICATION), {}, (CLIENT,)),
}


def requests(app: Application, config: dict[str, Any]) -> list[Request]:
    headers = [("Host", "example.org"), *((f"X-Test-{n}", "test") for n in range(12))]
    peer = CLIENT
    if config:
        headers.append(("X-Forwarded-For", CLIENT))
        peer = PROXY
    made: list[Request] = [make_mocked_sync_request("GET", "/", headers, remote=peer, app=app) for _ in range(REQUESTS)]
    for request in made:
        _ = request.headers.raw()  # not measured: most handlers read them
    return made


def per_request(run: Any, made: list[Any]) -> float:
    """Median microseconds per request."""
    times = []
    for _ in range(ROUNDS):
        start = time.perf_counter()
        for request in made:
            run(request)
        times.append(time.perf_counter() - start)
    return median(times) / len(made) * 1e6


def main() -> None:
    print("| Every request | us per request |\n|---|---:|")
    for name, (login_protection, config, banned) in CASES.items():
        app = Application(config=ServerConfig(**config), login_protection=login_protection)
        route = app.add_route("GET", "/", lambda request: Response())
        if login_protection is not None and login_protection.bans is not None:
            for address in banned:
                login_protection.bans.ban(address)
        dispatcher = _DispatchBase(app, None)
        match = RouteMatch(route, {}, frozenset())

        def check(request: Request, dispatcher: _DispatchBase = dispatcher, match: RouteMatch = match) -> None:
            # As the dispatchers do, which also look at the networks of the path's routes: this one has none.
            if dispatcher.bars:
                dispatcher.barred(request, match)

        print(f"| {name} | {per_request(check, requests(app, config)):.3f} |")

    print("\n| A login attempt | us per attempt |\n|---|---:|")
    for name, login_protection in (
        ("limits only, failed", protection(None, bans=False)),
        ("with bans, failed", protection(BanScope.APPLICATION)),
        ("with bans, succeeded", protection(BanScope.APPLICATION)),
    ):
        app = Application(login_protection=login_protection)
        succeeded = name.endswith("succeeded")

        def attempt(request: Request, succeeded: bool = succeeded) -> None:
            with request.login_attempt("ada") as login:
                if succeeded:
                    login.succeeded()
                else:
                    login.failed()

        print(f"| {name} | {per_request(attempt, requests(app, {})):.3f} |")

    print("\n| RateLimiter.hit() and refund(), by key | us |\n|---|---:|")
    for name, key in (
        ("IPv4 network", ip_network(CLIENT)),
        ("account name", "ada"),
        ("(address, account name)", (CLIENT, "ada")),
        ("text of 8 KiB", "a" * 8192),
    ):
        limiter = RateLimiter(1_000_000, 900)

        def hit(_: Any, limiter: RateLimiter = limiter, key: Any = key) -> None:
            limiter.hit(key)
            limiter.refund(key)

        print(f"| {name} | {per_request(hit, [None] * REQUESTS):.3f} |")


if __name__ == "__main__":
    main()
