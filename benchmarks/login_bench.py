"""Time per request that ``AuthConfig`` takes with and without ``identify``, from the resolved route on.

No network, and a verifier that only compares strings: what remains is the guard
itself. ``no identify`` is what every request without the feature pays, and
``by hand`` the same attempt opened inside ``verify``. On a version without
``identify`` only those two run, for a comparison of before and after.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from contextlib import suppress
from statistics import median
from typing import Any

import wirehawk.web
from wirehawk.testing import make_mocked_sync_request
from wirehawk.web import (
    Application,
    AuthConfig,
    BanList,
    HTTPUnauthorized,
    LoginProtection,
    RateLimiter,
    RequestKey,
    Response,
    SyncRequest,
)

REQUESTS = 4096
ROUNDS = 51
USER = RequestKey("user", str)
NOBODY: frozenset[str] = frozenset()
MANAGED = hasattr(wirehawk.web, "LoginCredentials")


def token(request: SyncRequest) -> str | None:
    scheme, _, value = request.headers.get("Authorization", "").partition(" ")
    return value if scheme == "Bearer" and value else None


def verify(request: SyncRequest) -> str | None:
    return "ada" if token(request) == "ada.right" else None


def by_hand(request: SyncRequest) -> str | None:
    value = token(request)
    if value is None:
        return None
    with request.login_attempt(value.partition(".")[0]) as attempt:
        user = verify(request)
        if user is None:
            attempt.failed()
        else:
            attempt.succeeded()
    return user


def identify(request: SyncRequest) -> Any:
    value = token(request)
    return None if value is None else wirehawk.web.LoginCredentials(account=value.partition(".")[0])


#: Name: (the verifier, whether identify is set, the Authorization field)
CASES: dict[str, tuple[Callable[[SyncRequest], str | None], bool, str | None]] = {
    "no identify, principal": (verify, False, "Bearer ada.right"),
    "no identify, no credentials": (verify, False, None),
    "by hand, principal": (by_hand, False, "Bearer ada.right"),
    "by hand, wrong": (by_hand, False, "Bearer ada.wrong"),
    "identify, principal": (verify, True, "Bearer ada.right"),
    "identify, wrong": (verify, True, "Bearer ada.wrong"),
    "identify, no credentials": (verify, True, None),
}


def measure(auth: AuthConfig[str], protection: LoginProtection, made: list[SyncRequest]) -> float:
    """Median microseconds per request."""
    times = []
    for _ in range(ROUNDS):
        protection.networks.reset(made[0].client_network)
        protection.accounts.reset("ada")
        start = time.perf_counter()
        for request in made:
            with suppress(HTTPUnauthorized):
                auth._check_sync(request, NOBODY)
        times.append(time.perf_counter() - start)
    return median(times) / len(made) * 1e6


def main() -> None:
    print("| Case | us per request |\n|---|---:|")
    for name, (verifier, managed, authorization) in CASES.items():
        if managed and not MANAGED:
            continue
        # Limits that are never reached: a refusal would end the measurement of the verification.
        protection = LoginProtection(
            networks=RateLimiter(REQUESTS + 1, 3600), accounts=RateLimiter(REQUESTS + 1, 3600), bans=BanList()
        )
        options: dict[str, Any] = {"identify": identify} if managed else {}
        auth = AuthConfig(principal=USER, verify=verifier, challenges=["Bearer"], **options)
        app = Application(auth=auth, login_protection=protection)
        app.add_route("GET", "/", lambda request: Response())
        headers = [("Host", "example.org"), *((f"X-Test-{n}", "test") for n in range(12))]
        if authorization:
            headers.append(("Authorization", authorization))
        made = [make_mocked_sync_request("GET", "/", headers, remote="127.0.0.1", app=app) for _ in range(REQUESTS)]
        for request in made:
            _ = request.headers.raw()  # not measured: most handlers read them
        print(f"| {name} | {measure(auth, protection, made):.3f} |")


if __name__ == "__main__":
    main()
