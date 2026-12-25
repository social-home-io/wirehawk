"""Client throughput and memory: ``python client_bench.py <url> [requests] [concurrency] [--unix PATH]``.

Each client runs in a fresh subprocess so RSS numbers are independent.
``--unix PATH`` sends the requests to that Unix domain socket instead of the
URL's address (``WH_UNIX=PATH python servers.py wirehawk-async <port>`` listens
on one); ``requests`` has no such option and is left out then.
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


async def async_run(name: str, url: str, n: int, conc: int, unix: str | None) -> float:
    sem_n = n // conc
    if name == "wirehawk":
        from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion

        extra = {"unix_path": unix} if unix else {}
        client = AsyncClient(config=ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1, **extra))

        async def get():
            return (await client.get(url)).content

        close = client.close
    elif name == "aiohttp":
        import aiohttp

        connector = aiohttp.UnixConnector(path=unix, limit=conc) if unix else aiohttp.TCPConnector(limit=conc)
        client = aiohttp.ClientSession(connector=connector)

        async def get():
            async with client.get(url) as r:
                return await r.read()

        close = client.close
    else:
        import httpx

        limits = httpx.Limits(max_connections=conc)
        transport = httpx.AsyncHTTPTransport(uds=unix, limits=limits) if unix else None
        client = httpx.AsyncClient(limits=limits, trust_env=False, transport=transport)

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


def sync_run(name: str, url: str, n: int, unix: str | None) -> float:
    if name == "wirehawk":
        from wirehawk.client import ClientConfig, HTTPVersion, SyncClient

        extra = {"unix_path": unix} if unix else {}
        s = SyncClient(config=ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1, **extra))
    elif name == "requests":
        import requests

        s = requests.Session()
        s.trust_env = False
    else:
        import httpx

        s = httpx.Client(trust_env=False, transport=httpx.HTTPTransport(uds=unix) if unix else None)
    s.get(url)
    start = time.perf_counter()
    for _ in range(n):
        _ = s.get(url).content
    return n / (time.perf_counter() - start)


def child(kind: str, name: str, url: str, n: int, conc: int, unix: str | None) -> None:
    if kind == "async":
        try:
            import uvloop

            rps = uvloop.run(async_run(name, url, n, conc, unix))
        except ImportError:
            rps = asyncio.run(async_run(name, url, n, conc, unix))
    else:
        rps = sync_run(name, url, n, unix)
    print(json.dumps({"rps": rps, "peak_mib": peak_mib()}))


def take_unix(args: list[str]) -> str | None:
    """Remove ``--unix PATH`` from ``args`` and return the path."""
    if "--unix" not in args:
        return None
    at = args.index("--unix")
    path = args[at + 1]
    del args[at : at + 2]
    return path


def main(args: list[str], unix: str | None) -> None:
    url = args[0]
    n = int(args[1]) if len(args) > 1 else 20000
    conc = int(args[2]) if len(args) > 2 else 64
    print(f"{'mode':6} {'client':10} {'req/s':>10} {'peak MiB':>9}")
    for kind, names, count in (
        ("async", ("aiohttp", "httpx", "wirehawk"), n),
        ("sync", ("httpx", "wirehawk") if unix else ("requests", "httpx", "wirehawk"), n // 4),
    ):
        for name in names:
            out = subprocess.run(
                [sys.executable, __file__, "--child", kind, name, url, str(count), str(conc)]
                + (["--unix", unix] if unix else []),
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
    argv = sys.argv[1:]
    unix_path = take_unix(argv)
    if argv and argv[0] == "--child":
        child(argv[1], argv[2], argv[3], int(argv[4]), int(argv[5]), unix_path)
    else:
        main(argv, unix_path)
