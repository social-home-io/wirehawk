"""What one request costs the calling thread, for several installations of wirehawk.

``python client_overhead.py <url> [--headers N] [--rounds N] [--max-connections N] [--shards N] [PYTHON ...]``

Runs ``get()`` with each interpreter in turn (default: this one), so that an
environment with a change can be compared with one without it on the same
machine. The order alternates. The CPU time is that of the thread that calls
the client: the least and the median of many short batches. Go by the least one
if other programs are running. The requests per second (median) also depend on
the server and the I/O threads, and vary much more. ``--max-connections`` and
``--shards`` (I/O threads that share the connections) replace the defaults of
``Limits``, for example to see what waiting for a connection costs.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import statistics
import subprocess
import sys
import time
from typing import Any

CONCURRENCY = 64  # of the async client
BATCHES = 10  # per process
SECONDS = 0.1  # per batch
Batch = tuple[float, float]  # requests per second, CPU time per request in microseconds


def fields(n: int) -> dict[str, str] | None:
    return {f"X-Name-{i}": f"value {i}" for i in range(n)} or None


def sync_run(url: str, headers: dict[str, str] | None, limits: dict[str, Any]) -> list[Batch]:
    from wirehawk.client import Limits, SyncClient

    batches: list[Batch] = []
    with SyncClient(trust_env=False, limits=Limits(**limits)) as client:
        for _ in range(300):
            client.get(url, headers=headers)
        for _ in range(BATCHES):
            n = 0
            cpu, start = time.thread_time(), time.perf_counter()
            while time.perf_counter() - start < SECONDS:
                for _ in range(20):
                    _ = client.get(url, headers=headers).content
                n += 20
            batches.append((n / (time.perf_counter() - start), (time.thread_time() - cpu) / n * 1e6))
    return batches


async def async_run(url: str, headers: dict[str, str] | None, limits: dict[str, Any]) -> list[Batch]:
    from wirehawk.client import AsyncClient, Limits

    n = 0
    batches: list[Batch] = []
    async with AsyncClient(trust_env=False, limits=Limits(**limits)) as client:

        async def worker(end: float) -> None:
            nonlocal n
            while time.perf_counter() < end:
                _ = (await client.get(url, headers=headers)).content
                n += 1

        await asyncio.gather(*(worker(time.perf_counter() + 0.2) for _ in range(CONCURRENCY)))
        for _ in range(BATCHES):
            n = 0
            cpu, start = time.thread_time(), time.perf_counter()
            await asyncio.gather(*(worker(start + SECONDS) for _ in range(CONCURRENCY)))
            batches.append((n / (time.perf_counter() - start), (time.thread_time() - cpu) / n * 1e6))
    return batches


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("url")
    parser.add_argument("pythons", nargs="*", default=[sys.executable], metavar="PYTHON")
    parser.add_argument("--headers", type=int, default=0, help="fields passed with each request")
    parser.add_argument("--rounds", type=int, default=10)
    parser.add_argument("--max-connections", type=int)
    parser.add_argument("--shards", type=int)
    parser.add_argument("--child", choices=("sync", "async"), help=argparse.SUPPRESS)
    args = parser.parse_args()
    given = {"max_connections": args.max_connections, "pool_shards": args.shards}
    limits = {name: value for name, value in given.items() if value is not None}
    if args.child:
        run = (args.url, fields(args.headers), limits)
        result = sync_run(*run) if args.child == "sync" else asyncio.run(async_run(*run))
        print(json.dumps(result))
        return
    results: dict[tuple[str, str], list[Batch]] = {}
    for i in range(args.rounds):
        for form in ("sync", "async"):
            for python in args.pythons[:: -1 if i % 2 else 1]:
                command = [python, __file__, args.url, "--headers", str(args.headers), "--child", form]
                for option, value in (("--max-connections", args.max_connections), ("--shards", args.shards)):
                    command += [] if value is None else [option, str(value)]
                out = subprocess.run(command, capture_output=True, text=True, check=True).stdout
                results.setdefault((form, python), []).extend(json.loads(out))
    print(f"{'form':6}{'req/s':>9}{'least CPU us':>14}{'median':>8}  python")
    for form in ("sync", "async"):
        for python in args.pythons:
            rates, cpus = zip(*results[form, python], strict=True)
            print(f"{form:6}{statistics.median(rates):9.0f}{min(cpus):14.2f}{statistics.median(cpus):8.2f}  {python}")


if __name__ == "__main__":
    main()
