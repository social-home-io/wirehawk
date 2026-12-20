"""SyncClient throughput and memory: ``python client_bench.py <url> [requests] [concurrency]``.

Each client runs in a fresh subprocess so RSS numbers are independent.
"""

from __future__ import annotations

import asyncio
import json
import resource
import subprocess
import sys
import time


def peak_mib() -> float:
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024


async def async_run(name: str, url: str, n: int, conc: int) -> float:
    sem_n = n // conc
    if name == "wirehawk":
        from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion

        client = AsyncClient(config=ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1))

        async def get():
            return (await client.get(url)).content

        close = client.close
    elif name == "aiohttp":
        import aiohttp

        client = aiohttp.ClientSession(connector=aiohttp.TCPConnector(limit=conc))

        async def get():
            async with client.get(url) as r:
                return await r.read()

        close = client.close
    else:
        import httpx

        client = httpx.AsyncClient(limits=httpx.Limits(max_connections=conc), trust_env=False)

        async def get():
            return (await client.get(url)).content

        close = client.aclose

    async def worker():
        for _ in range(sem_n):
            await get()

    await asyncio.gather(*(get() for _ in range(conc)))  # warm-up / connect
    start = time.perf_counter()
    await asyncio.gather(*(worker() for _ in range(conc)))
    elapsed = time.perf_counter() - start
    await close()
    return sem_n * conc / elapsed


def sync_run(name: str, url: str, n: int) -> float:
    if name == "wirehawk":
        from wirehawk.client import ClientConfig, HTTPVersion, SyncClient

        s = SyncClient(config=ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1))
    elif name == "requests":
        import requests

        s = requests.Session()
        s.trust_env = False
    else:
        import httpx

        s = httpx.Client(trust_env=False)
    s.get(url)
    start = time.perf_counter()
    for _ in range(n):
        _ = s.get(url).content
    return n / (time.perf_counter() - start)


def child(kind: str, name: str, url: str, n: int, conc: int) -> None:
    if kind == "async":
        try:
            import uvloop

            rps = uvloop.run(async_run(name, url, n, conc))
        except ImportError:
            rps = asyncio.run(async_run(name, url, n, conc))
    else:
        rps = sync_run(name, url, n)
    print(json.dumps({"rps": rps, "peak_mib": peak_mib()}))


def main() -> None:
    url = sys.argv[1]
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 20000
    conc = int(sys.argv[3]) if len(sys.argv) > 3 else 64
    print(f"{'mode':6} {'client':10} {'req/s':>10} {'peak MiB':>9}")
    for kind, names, count in (
        ("async", ("aiohttp", "httpx", "wirehawk"), n),
        ("sync", ("requests", "httpx", "wirehawk"), n // 4),
    ):
        for name in names:
            out = subprocess.run(
                [sys.executable, __file__, "--child", kind, name, url, str(count), str(conc)],
                capture_output=True,
                text=True,
                check=False,
            )
            if out.returncode:
                print(f"{kind:6} {name:10} failed: {out.stderr.strip().splitlines()[-1:]}")
                continue
            r = json.loads(out.stdout.strip().splitlines()[-1])
            print(f"{kind:6} {name:10} {r['rps']:>10.0f} {r['peak_mib']:>9.1f}")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--child":
        child(sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]), int(sys.argv[6]))
    else:
        main()
