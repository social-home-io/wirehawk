"""Route lookups and route updates, for an application with and without ``runtime_routes``.

``python benchmarks/route_updates_bench.py``. The table has 100 static paths and 300
patterns, the shape of a large application whose integrations register their own routes.

The first part times the lookup that the server makes for each request. It must cost the
same whether the routes were fixed at the start, or arrived in updates while the server ran.
To compare two versions of the server, run the script with each of them on PYTHONPATH, in
turns: a version without ``runtime_routes`` runs the ``fixed`` column only.

The second part times publishing an update, which builds a new table: it grows with the
number of routes, not with the size of the update.
"""

from __future__ import annotations

import functools
import statistics
import time
from collections.abc import Callable
from typing import Any

from wirehawk.web import Response
from wirehawk.web.routing import Route, Router

STATIC, PATTERNS = 100, 300
LOOPS, ROUNDS = 20_000, 7
LOOKUPS = (
    ("static path", "GET", "/static/50"),
    ("first pattern", "GET", "/api/0/abc"),
    ("pattern 100", "GET", "/api/99/abc"),
    ("last pattern", "GET", "/api/299/abc"),
    ("405 on a pattern", "PUT", "/api/150/abc"),
    ("404", "GET", "/nothing/here"),
)


def handler(request: Any) -> Response:
    return Response()


def routes(first: int = 0, static: int = STATIC, patterns: int = PATTERNS) -> list[Route]:
    made = [Route("GET", f"/static/{first + i}", handler) for i in range(static)]
    made += [Route("GET", f"/api/{first + i}/{{id}}", handler) for i in range(patterns)]
    return made


def fixed() -> Router:
    router = Router()
    for route in routes():
        router.add(route)
    router.freeze()
    return router


def updated() -> Router:
    """The same table, but every route arrived after the start, and as many others came and went."""
    router = Router(runtime_routes=True)
    router.freeze()
    all_routes = routes()
    for start in range(0, len(all_routes), 20):
        with router.update_routes() as update:
            for route in all_routes[start : start + 20]:
                update._add(route)
            passing = [update._add(route) for route in routes(10_000 + start, 5, 5)]
        with router.update_routes() as update:
            for route in passing:
                update.remove(route)
    # Routes are tried in the order of fixed(): static paths first, then the patterns.
    assert [r.path for r in router] == [r.path for r in all_routes]
    return router


def best(call: Callable[[], object], loops: int = LOOPS) -> float:
    """Microseconds per call: the median of the rounds."""
    times = []
    for _ in range(ROUNDS):
        start = time.perf_counter()
        for _ in range(loops):
            call()
        times.append((time.perf_counter() - start) / loops * 1e6)
    return statistics.median(times)


def lookup(router: Router, method: str, path: str) -> object:
    """What the dispatcher does per request: take the table, then look the route up in it."""
    return getattr(router, "_table", router).resolve(method, path)


def lookups() -> None:
    runtime = hasattr(Router(), "runtime_routes")
    columns = {"fixed": fixed()} | ({"updated": updated()} if runtime else {})
    print(f"lookup, µs ({STATIC} static paths, {PATTERNS} patterns)".ljust(44) + "".join(f"{c:>10}" for c in columns))
    for label, method, path in LOOKUPS:
        row = label.ljust(44)
        for router in columns.values():
            row += f"{best(functools.partial(lookup, router, method, path)):10.2f}"
        print(row)


def updates() -> None:
    if not hasattr(Router(), "runtime_routes"):
        return
    print("\nupdate, µs".ljust(45) + f"{'1 route':>10}{'50 routes':>10}")
    for size in (100, 400, 2000, 10_000):
        router = Router(runtime_routes=True)
        for route in routes(0, size // 4, size - size // 4):
            router.add(route)
        router.freeze()
        row = f"table of {size} routes".ljust(44)
        for count in (1, 50):

            def add_and_remove(count: int = count, router: Router = router) -> None:
                with router.update_routes() as update:
                    added = [update.add_route("GET", f"/new/{i}/{{id}}", handler) for i in range(count)]
                with router.update_routes() as update:
                    for route in added:
                        update.remove(route)

            row += f"{best(add_and_remove, 20) / 2:10.0f}"
        print(row)


if __name__ == "__main__":
    lookups()
    updates()
