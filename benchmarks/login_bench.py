"""Time per request that ``AuthConfig`` takes with and without ``identify``, from the resolved route on.

No network, and a verifier that only compares strings: what remains is the guard
itself. ``no identify`` is what every request without the feature pays, and
``by hand`` the same attempt opened inside ``verify``. On a version without
``identify`` only those two run, for a comparison of before and after.

``fallback`` adds a second credential source (``AuthConfig(fallbacks=...)``) that
reads an ``X-Key`` field, and ``optional`` is a route with ``AuthPolicy.OPTIONAL``.
On a version without them those cases are left out as well.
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
SOURCES = hasattr(wirehawk.web, "CredentialSource")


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


def verify_key(request: SyncRequest) -> str | None:
    return "key" if request.headers.get("X-Key") == "right" else None


def identify_key(request: SyncRequest) -> Any:
    return wirehawk.web.LoginCredentials() if "X-Key" in request.headers else None


#: Name: (the Authorization field, the X-Key field, whether the route is optional)
SOURCE_CASES: dict[str, tuple[str | None, str | None, bool]] = {
    "fallback, first accepts": ("Bearer ada.right", None, False),
    "fallback, second accepts": (None, "right", False),
    "fallback, second accepts after a wrong first": ("Bearer ada.wrong", "right", False),
    "fallback, all wrong": ("Bearer ada.wrong", "wrong", False),
    "fallback, no credentials": (None, None, False),
    "optional, principal": ("Bearer ada.right", None, True),
    "optional, wrong": ("Bearer ada.wrong", None, True),
    "optional, no credentials": (None, None, True),
}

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


def measure(
    auth: AuthConfig[str], protection: LoginProtection, made: list[SyncRequest], optional: bool = False
) -> float:
    """Median microseconds per request."""
    times = []
    check: Callable[[SyncRequest], None] = lambda request: auth._check_sync(request, NOBODY)  # noqa: E731
    if optional:
        check = lambda request: auth._check_sync(request, NOBODY, True)  # noqa: E731
    for _ in range(ROUNDS):
        protection.networks.reset(made[0].client_network)
        protection.accounts.reset("ada")
        start = time.perf_counter()
        for request in made:
            with suppress(HTTPUnauthorized):
                check(request)
        times.append(time.perf_counter() - start)
    return median(times) / len(made) * 1e6


def run(name: str, options: dict[str, Any], fields: dict[str, str | None], optional: bool = False) -> None:
    # Limits that are never reached: a refusal would end the measurement of the verification.
    protection = LoginProtection(
        networks=RateLimiter(REQUESTS + 1, 3600), accounts=RateLimiter(REQUESTS + 1, 3600), bans=BanList()
    )
    auth = AuthConfig(principal=USER, challenges=["Bearer"], **options)
    app = Application(auth=auth, login_protection=protection)
    app.add_route("GET", "/", lambda request: Response())
    headers = [("Host", "example.org"), *((f"X-Test-{n}", "test") for n in range(12))]
    headers += [(field, value) for field, value in fields.items() if value]
    made = [make_mocked_sync_request("GET", "/", headers, remote="127.0.0.1", app=app) for _ in range(REQUESTS)]
    for request in made:
        _ = request.headers.raw()  # not measured: most handlers read them
    print(f"| {name} | {measure(auth, protection, made, optional):.3f} |")


def main() -> None:
    print("| Case | us per request |\n|---|---:|")
    for name, (verifier, managed, authorization) in CASES.items():
        if managed and not MANAGED:
            continue
        options: dict[str, Any] = {"verify": verifier} | ({"identify": identify} if managed else {})
        run(name, options, {"Authorization": authorization})
    if not SOURCES:
        return
    for name, (authorization, key, optional) in SOURCE_CASES.items():
        options = {"verify": verify, "identify": identify}
        if not optional:
            options["fallbacks"] = [wirehawk.web.CredentialSource(verify=verify_key, identify=identify_key)]
        run(name, options, {"Authorization": authorization, "X-Key": key}, optional)


if __name__ == "__main__":
    main()
