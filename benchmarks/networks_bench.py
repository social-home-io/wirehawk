"""Time per request that the checks before middlewares take, from the resolved route on.

``networks``, ``plain_http``, ``cross_site``, ``max_requests_per_client`` and ``max_websockets``.
No network. ``no networks`` is what every request without the feature pays.
"""

from __future__ import annotations

import logging
import time
from statistics import median
from typing import Any

from wirehawk.testing import make_mocked_sync_request
from wirehawk.web import (
    Application,
    CrossSiteConfig,
    InterfaceNetworks,
    NetworkList,
    PlainHTTP,
    Request,
    Response,
    Route,
    ServerConfig,
    ServerLimits,
)
from wirehawk.web._dispatch import _DispatchBase
from wirehawk.web.routing import RouteMatch

REQUESTS = 5000  # more than the addresses that the server remembers
ROUNDS = 51
LIMITS = ServerLimits(max_requests_per_client=REQUESTS * ROUNDS)  # counts every request and refuses none
LAN = ["10.0.0.0/8", "192.168.0.0/16", "fd00::/8"]
LONG = [f"172.16.{n}.0/24" for n in range(30)]
PROXY, CLIENT, OUTSIDE = "10.0.0.1", "192.168.1.20", "203.0.113.7"

#: Name: (ServerConfig, the application's networks, the route's, peer, X-Forwarded-For)
CASES: dict[str, tuple[dict[str, Any], Any, Any, str, str | None]] = {
    "no networks": ({}, None, None, CLIENT, None),
    "route list": ({}, None, LAN, CLIENT, None),
    "route list, strict_forwarded": ({"strict_forwarded": True}, None, LAN, CLIENT, None),
    "NetworkList": ({}, None, NetworkList(LAN), CLIENT, None),
    "InterfaceNetworks": ({}, None, InterfaceNetworks(LAN), CLIENT, None),
    "application default": ({}, LAN, None, CLIENT, None),
    "opened route": ({}, LAN, ["0.0.0.0/0", "::/0"], OUTSIDE, None),
    "trusted proxy": ({"trusted_proxies": [PROXY]}, None, LAN, PROXY, CLIENT),
    "unlisted proxy": ({}, None, LAN, PROXY, OUTSIDE),
    "requests per client": ({"limits": LIMITS}, None, None, CLIENT, None),
    "requests per client, trusted proxy": (
        {"limits": LIMITS, "trusted_proxies": [PROXY]},
        None,
        None,
        PROXY,
        CLIENT,
    ),
    "WebSocket limit, ordinary request": ({"limits": ServerLimits(max_websockets=1)}, None, None, CLIENT, None),
    "refused": ({}, None, LAN, OUTSIDE, None),
    "30 networks, refused": ({}, None, LONG, OUTSIDE, None),
    # As in an attack from many addresses: no answer is remembered long enough.
    "each request another address, refused": ({}, None, LAN, "", None),
    "each request another address, 30 networks": ({}, None, LONG, "", None),
}


def measure(dispatcher: _DispatchBase, route: Route, made: list[Request]) -> float:
    """Median microseconds per request."""
    times = []
    match, table = RouteMatch(route, {}), dispatcher.router._table
    for _ in range(ROUNDS):
        start = time.perf_counter()
        for request in made:
            if dispatcher.bars or table.bars:
                dispatcher.barred(request, match)
        times.append(time.perf_counter() - start)
    return median(times) / len(made) * 1e6


def main() -> None:
    logging.getLogger("wirehawk.web").setLevel(logging.ERROR)  # the warning about an unlisted proxy
    print("| Case | us per request |\n|---|---:|")
    for name, (config, default, networks, peer, forwarded) in CASES.items():
        app = Application(config=ServerConfig(**config), networks=default)
        route = app.add_route("GET", "/", lambda request: Response(), networks=networks)
        headers = [("Host", "example.org"), *((f"X-Test-{n}", "test") for n in range(12))]
        if forwarded:
            headers.append(("X-Forwarded-For", forwarded))
        made: list[Request] = [
            make_mocked_sync_request("GET", "/", headers, remote=peer or f"203.0.{n >> 8}.{n & 255}", app=app)
            for n in range(REQUESTS)
        ]
        for request in made:
            _ = request.headers.raw()  # not measured: most handlers read them
        print(f"| {name} | {measure(_DispatchBase(app, None), route, made):.3f} |")

    # Over HTTPS, but for the last two.
    print("\n| plain_http | us per request |\n|---|---:|")
    proxied = {"trusted_proxies": [PROXY]}
    for name, config, plain_http, peer, scheme, sent in (
        ("not used", {}, PlainHTTP.ALLOW, CLIENT, "https", []),
        ("HTTPS", {}, PlainHTTP.REDIRECT, CLIENT, "https", []),
        ("HTTPS, trusted proxy", proxied, PlainHTTP.REDIRECT, PROXY, "http", [("X-Forwarded-Proto", "https")]),
        ("HTTP, allowed network", {}, LAN, CLIENT, "http", []),
        ("HTTP, redirected", {}, PlainHTTP.REDIRECT, CLIENT, "http", []),
    ):
        app = Application(config=ServerConfig(**config), plain_http=plain_http)
        route = app.add_route("GET", "/", lambda request: Response())
        headers = [("Host", "example.org"), *((f"X-Test-{n}", "test") for n in range(12)), *sent]
        made = [
            make_mocked_sync_request("GET", "/", headers, remote=peer, scheme=scheme, app=app) for _ in range(REQUESTS)
        ]
        for request in made:
            _ = request.headers.raw()
        print(f"| {name} | {measure(_DispatchBase(app, None), route, made):.3f} |")

    # A POST with the headers of a browser, on a route without networks.
    print("\n| Cross-site check | us per request |\n|---|---:|")
    own, other = "https://app.example", "https://other.example"
    for name, cross_site, sent in (
        ("off", None, {"Sec-Fetch-Site": "same-origin", "Origin": own}),
        ("same origin", CrossSiteConfig(), {"Sec-Fetch-Site": "same-origin", "Origin": own}),
        ("same origin, by Origin only", CrossSiteConfig(), {"Origin": own}),
        ("trusted origin", CrossSiteConfig(trusted_origins=[other]), {"Sec-Fetch-Site": "cross-site", "Origin": other}),
        ("neither header", CrossSiteConfig(), {}),
        ("refused", CrossSiteConfig(), {"Sec-Fetch-Site": "cross-site", "Origin": other}),
    ):
        app = Application(config=ServerConfig(public_origin=own), cross_site=cross_site)
        route = app.add_route("POST", "/", lambda request: Response())
        headers = [("Host", "app.example"), *((f"X-Test-{n}", "test") for n in range(12)), *sent.items()]
        made = [make_mocked_sync_request("POST", "/", headers, app=app) for _ in range(REQUESTS)]
        for request in made:
            _ = request.headers.raw()
        print(f"| {name} | {measure(_DispatchBase(app, None), route, made):.3f} |")


if __name__ == "__main__":
    main()
