"""CPU time of the server per request, for routes with and without a signed link or a rate limit.

``python benchmarks/signed_routes.py [case ...]``. Cases: ``plain`` (no link), ``manual``
(``links.check(request)`` in the handler), ``signed`` (``signed=links``), ``hit``
(``RateLimiter.hit()`` in the handler) and ``limited`` (``rate_limit=``). To compare
two versions of the server, run ``plain`` with each of them on PYTHONPATH, in turns.
"""

from __future__ import annotations

import multiprocessing
import os
import socket
import statistics
import sys
import time
from multiprocessing.connection import Connection
from typing import Any

from wirehawk.web import (
    AccessLogConfig,
    Application,
    ExecutionConfig,
    ExecutionMode,
    ListenConfig,
    RateLimit,
    RateLimiter,
    Response,
    ServerConfig,
    SignedLinks,
)

CASES = ("plain", "manual", "signed", "hit", "limited")
FORMS = ("async", "def", "threaded")
CONNECTIONS = 32
REQUESTS = 40_000  # per round
ROUNDS = 5
links = SignedLinks(bytes(range(32)))
# Never reached. The window holds a few hundred requests, as that of a real limit does.
limiter = RateLimiter(10**6, 0.01)


def make_app(form: str, case: str) -> Application:
    app = Application(
        config=ServerConfig(
            listen=[ListenConfig(host="127.0.0.1", port=0)],
            execution=ExecutionConfig(mode=ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO),
            access_log=AccessLogConfig(enabled=False),
        )
    )
    options: dict[str, Any] = {"signed": links} if case == "signed" else {}
    if case == "limited":
        options["rate_limit"] = RateLimit(10**6, 0.01)

    def check(request: Any) -> None:
        if case == "manual":
            links.check(request)
        elif case == "hit":
            limiter.hit(request.client_network)

    if form == "async":

        async def async_handler(request: Any) -> Response:
            check(request)
            return Response(text="ok")

        app.get("/files/{name}", **options)(async_handler)
    else:

        def sync_handler(request: Any) -> Response:
            check(request)
            return Response(text="ok")

        app.get("/files/{name}", **options)(sync_handler)
    return app


def serve(form: str, case: str, pipe: Connection) -> None:
    server = make_app(form, case).make_sync_server()
    server.start()
    pipe.send(server.addresses[0].port)
    while pipe.recv():
        pipe.send(time.process_time())  # all threads
    server.stop()


def load(sockets: list[socket.socket], request: bytes, count: int) -> None:
    for _ in range(count // len(sockets)):
        for sock in sockets:
            sock.sendall(request)
        for sock in sockets:
            data = sock.recv(4096)
            while not data.endswith(b"\r\n\r\nok"):
                more = sock.recv(4096)
                if not more:
                    raise ConnectionError(data)
                data += more
            if not data.startswith(b"HTTP/1.1 200"):
                raise RuntimeError(data)


def measure(form: str, case: str, rounds: int) -> list[float]:
    """Microseconds of CPU time per request, one value per round."""
    ours, theirs = multiprocessing.get_context("spawn").Pipe()
    process = multiprocessing.get_context("spawn").Process(target=serve, args=(form, case, theirs))
    process.start()
    port = ours.recv()
    target = links.sign("/files/report.pdf?v=1", 3600)  # the same request in every case
    request = f"GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode()
    sockets = [socket.create_connection(("127.0.0.1", port)) for _ in range(CONNECTIONS)]

    def cpu() -> float:
        ours.send(True)
        used: float = ours.recv()
        return used

    try:
        load(sockets, request, REQUESTS // 4)
        results = []
        for _ in range(rounds):
            before = cpu()
            load(sockets, request, REQUESTS)
            results.append((cpu() - before) / (REQUESTS // CONNECTIONS * CONNECTIONS) * 1e6)
        return results
    finally:
        for sock in sockets:
            sock.close()
        ours.send(False)
        process.join()


def main() -> None:
    cases = sys.argv[1:] or list(CASES)
    if unknown := set(cases) - set(CASES):
        raise SystemExit(f"unknown case: {', '.join(sorted(unknown))}")
    rounds = int(os.environ.get("ROUNDS", ROUNDS))
    for form in FORMS:
        for case in cases:
            times = measure(form, case, rounds)
            print(f"{form:<9} {case:<7} {statistics.median(times):6.2f} us/request (min {min(times):.2f})", flush=True)


if __name__ == "__main__":
    main()
