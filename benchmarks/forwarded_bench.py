"""Time per request that ``strict_forwarded``, ``client_ip``, ``client_network`` and ``public_origin`` take.

No network. ``varying`` gives every request another client, so nothing that
remembers addresses can help; ``same`` repeats one.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from ipaddress import IPv4Address, IPv6Address
from statistics import median
from types import SimpleNamespace

from wirehawk.testing import make_mocked_sync_request
from wirehawk.web import Application, Request, ServerConfig
from wirehawk.web._dispatch import _DispatchBase

REQUESTS = 4096
ROUNDS = 25
PEER = "10.0.0.1"
#: Entries of X-Forwarded-For by the client's number. No proxy: the clients are the peers.
CHAINS: dict[str, Callable[[int], list[str]]] = {
    "direct": lambda n: [],
    "1 proxy, IPv4": lambda n: [str(IPv4Address(0xC6120000 + n))],
    "2 proxies, IPv6": lambda n: [str(IPv6Address((0x20010DB8 << 96) + (n << 64) + n)), "10.0.0.2"],
}


def requests(chain: Callable[[int], list[str]], clients: int) -> tuple[ServerConfig, list[Request]]:
    hops = len(chain(0))
    config = ServerConfig(
        strict_forwarded=True,
        trusted_proxies=["10.0.0.0/8"] if hops else [],
        proxy_hops=hops or None,
        forwarded_origin=bool(hops),
    )
    app = Application(config=config)
    made: list[Request] = []
    for i in range(REQUESTS):
        headers = [("Host", "example.org"), *((f"X-Test-{n}", "test") for n in range(12))]
        if hops:
            headers += [("X-Forwarded-For", ", ".join(chain(i % clients)))]
            headers += [("X-Forwarded-Proto", "https"), ("X-Forwarded-Host", "app.example")]
        peer = PEER if hops else str(IPv4Address(0xC6120000 + i % clients))
        made.append(make_mocked_sync_request("GET", "/api/hello", headers, remote=peer, app=app))
        _ = made[-1].headers.raw()  # not measured: every request has them
    return config, made


def measure(work: Callable[[Request], object], made: list[Request]) -> float:
    """Median microseconds per request."""
    times = []
    for _ in range(ROUNDS):
        start = time.perf_counter()
        for request in made:
            work(request)
        times.append(time.perf_counter() - start)
    return median(times) / len(made) * 1e6


def main() -> None:
    names = ("strict check", "client_ip", "client_network", "public_origin", "all")
    print("| us per request | clients |", " | ".join(names), "|")
    print("|---|---|" + "---:|" * len(names))
    for name, chain in CHAINS.items():
        for label, clients in (("same", 1), ("varying", REQUESTS)):
            config, made = requests(chain, clients)
            dispatcher = SimpleNamespace(config=config, forwarding_errors={})

            def check(request: Request, dispatcher: SimpleNamespace = dispatcher) -> str | None:
                return _DispatchBase.forwarding_error(dispatcher, request)  # type: ignore[arg-type]

            def everything(request: Request, check: Callable[[Request], str | None] = check) -> None:
                assert check(request) is None
                _ = (request.client_network, request.public_origin)

            work: tuple[Callable[[Request], object], ...] = (
                check,
                lambda r: r.client_ip,
                lambda r: r.client_network,
                lambda r: r.public_origin,
                everything,
            )
            print(f"| {name} | {label} |", " | ".join(f"{measure(w, made):.2f}" for w in work), "|")


if __name__ == "__main__":
    main()
