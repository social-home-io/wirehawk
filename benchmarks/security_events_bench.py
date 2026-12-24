"""Time per request that the route guard takes, without and with ``Application(on_security_event=...)``.

No network. ``no callback`` is what every guarded request pays for the events while nobody listens.
"""

from __future__ import annotations

import time
from contextlib import suppress
from statistics import median

from wirehawk.testing import make_mocked_sync_request
from wirehawk.web import Application, AuthConfig, HTTPException, RequestKey, SecurityEvent, SyncRequest

REQUESTS = 4096
ROUNDS = 51
USER = RequestKey("user", str)

#: Name: (X-User, the permissions of the route)
CASES: dict[str, tuple[str | None, frozenset[str]]] = {
    "verified": ("ann", frozenset()),
    "verified and permitted": ("ann", frozenset({"ann"})),
    "unauthenticated": (None, frozenset()),
    "forbidden": ("bob", frozenset({"ann"})),
}


def verify(request: SyncRequest) -> str | None:
    return request.headers.get("x-user")


def authorize(request: SyncRequest, user: str, permissions: frozenset[str]) -> bool:
    return user in permissions


def ignore(event: SecurityEvent) -> None: ...


def measure(app: Application, auth: AuthConfig[str], user: str | None, permissions: frozenset[str]) -> float:
    """Median microseconds per request."""
    headers = [("Host", "example.org"), *([("X-User", user)] if user else [])]
    made = [make_mocked_sync_request("GET", "/", headers, app=app) for _ in range(REQUESTS)]
    times = []
    for _ in range(ROUNDS):
        start = time.perf_counter()
        for request in made:
            with suppress(HTTPException):
                auth._check_sync(request, permissions)
        times.append(time.perf_counter() - start)
    return median(times) / len(made) * 1e6


def main() -> None:
    auth = AuthConfig(principal=USER, verify=verify, authorize=authorize, challenges=["Bearer"])
    print("| Case | no callback, us | callback, us |\n|---|---:|---:|")
    for name, (user, permissions) in CASES.items():
        off = measure(Application(auth=auth), auth, user, permissions)
        on = measure(Application(auth=auth, on_security_event=ignore), auth, user, permissions)
        print(f"| {name} | {off:.3f} | {on:.3f} |")


if __name__ == "__main__":
    main()
