"""What one request costs the calling thread, for several installations of wirehawk.

``python client_overhead.py <url> [--headers N] [--rounds N] [PYTHON ...]``

Runs ``get()`` with each interpreter in turn (default: this one), so that an
environment with a change can be compared with one without it on the same
machine. The order alternates and the medians are shown. The CPU time is that
of the thread that calls the client. It varies less than the requests per
second, which also depend on the server and the I/O threads.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import statistics
import subprocess
import sys
import time

CONCURRENCY = 64  # of the async client
SECONDS = 1.0


def fields(n: int) -> dict[str, str] | None:
    return {f"X-Name-{i}": f"value {i}" for i in range(n)} or None


def sync_run(url: str, headers: dict[str, str] | None) -> tuple[float, float]:
    from wirehawk.client import SyncClient

    n = 0
    with SyncClient(trust_env=False) as client:
        for _ in range(300):
            client.get(url, headers=headers)
        cpu, start = time.thread_time(), time.perf_counter()
        while time.perf_counter() - start < SECONDS:
            for _ in range(100):
                _ = client.get(url, headers=headers).content
            n += 100
        return n / (time.perf_counter() - start), (time.thread_time() - cpu) / n * 1e6


async def async_run(url: str, headers: dict[str, str] | None) -> tuple[float, float]:
    from wirehawk.client import AsyncClient

    n = 0
    async with AsyncClient(trust_env=False) as client:

        async def worker(end: float) -> None:
            nonlocal n
            while time.perf_counter() < end:
                _ = (await client.get(url, headers=headers)).content
                n += 1

        await asyncio.gather(*(worker(time.perf_counter() + 0.2) for _ in range(CONCURRENCY)))
        n = 0
        cpu, start = time.thread_time(), time.perf_counter()
        await asyncio.gather(*(worker(start + SECONDS) for _ in range(CONCURRENCY)))
        return n / (time.perf_counter() - start), (time.thread_time() - cpu) / n * 1e6


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("url")
    parser.add_argument("pythons", nargs="*", default=[sys.executable], metavar="PYTHON")
    parser.add_argument("--headers", type=int, default=0, help="fields passed with each request")
    parser.add_argument("--rounds", type=int, default=10)
    parser.add_argument("--child", choices=("sync", "async"), help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.child:
        headers = fields(args.headers)
        result = sync_run(args.url, headers) if args.child == "sync" else asyncio.run(async_run(args.url, headers))
        print(json.dumps(result))
        return
    results: dict[tuple[str, str], list[tuple[float, float]]] = {}
    for i in range(args.rounds):
        for form in ("sync", "async"):
            for python in args.pythons[:: -1 if i % 2 else 1]:
                command = [python, __file__, args.url, "--headers", str(args.headers), "--child", form]
                out = subprocess.run(command, capture_output=True, text=True, check=True).stdout
                results.setdefault((form, python), []).append(tuple(json.loads(out)))
    print(f"{'form':6}{'req/s':>9}{'CPU us/request':>16}  (min-max)     python")
    for form in ("sync", "async"):
        for python in args.pythons:
            rates, cpus = zip(*results[form, python], strict=True)
            spread = f"({min(cpus):.2f}-{max(cpus):.2f})"
            print(f"{form:6}{statistics.median(rates):9.0f}{statistics.median(cpus):16.2f}  {spread:14}{python}")


if __name__ == "__main__":
    main()
