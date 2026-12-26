"""Client throughput and memory: ``python client_bench.py <url> [requests] [concurrency] [options]``.

Each client runs in a fresh subprocess so RSS numbers are independent.
``--unix PATH`` sends the requests to that Unix domain socket instead of the
URL's address (``WH_UNIX=PATH python servers.py wirehawk-async <port>`` listens
on one); ``requests`` has no such option and is left out then.
``--max-connections N`` and ``--shards N`` are the ``Limits`` of wirehawk's
clients; with fewer connections than ``concurrency``, requests wait for one. The
other clients keep one connection for each request.
"""

from __future__ import annotations

import asyncio
import json
import resource
import subprocess
import sys
import time
from typing import Any

Options = dict[str, Any]  # by the names in FLAGS, those that were given
FLAGS = {"--unix": ("unix", str), "--max-connections": ("max_connections", int), "--shards": ("pool_shards", int)}


def peak_mib() -> float:
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024


def config(options: Options) -> Any:
    from wirehawk.client import ClientConfig, HTTPVersion, Limits

    limits = Limits(**{key: value for key, value in options.items() if key != "unix"})
    extra = {"unix_path": options["unix"]} if "unix" in options else {}
    return ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1, limits=limits, **extra)


async def async_run(name: str, url: str, n: int, conc: int, options: Options) -> float:
    sem_n = n // conc
    unix = options.get("unix")
    if name == "wirehawk":
        from wirehawk.client import AsyncClient

        client = AsyncClient(config=config(options))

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


def sync_run(name: str, url: str, n: int, options: Options) -> float:
    unix = options.get("unix")
    if name == "wirehawk":
        from wirehawk.client import SyncClient

        s = SyncClient(config=config(options))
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


def child(kind: str, name: str, url: str, n: int, conc: int, options: Options) -> None:
    if kind == "async":
        try:
            import uvloop

            rps = uvloop.run(async_run(name, url, n, conc, options))
        except ImportError:
            rps = asyncio.run(async_run(name, url, n, conc, options))
    else:
        rps = sync_run(name, url, n, options)
    print(json.dumps({"rps": rps, "peak_mib": peak_mib()}))


def take_options(args: list[str]) -> Options:
    """Remove the options with their values from ``args`` and return them."""
    options: Options = {}
    for flag, (key, kind) in FLAGS.items():
        if flag in args:
            at = args.index(flag)
            options[key] = kind(args[at + 1])
            del args[at : at + 2]
    return options


def main(args: list[str], options: Options) -> None:
    given = [arg for flag, (key, _) in FLAGS.items() if key in options for arg in (flag, str(options[key]))]
    url = args[0]
    n = int(args[1]) if len(args) > 1 else 20000
    conc = int(args[2]) if len(args) > 2 else 64
    print(f"{'mode':6} {'client':10} {'req/s':>10} {'peak MiB':>9}")
    for kind, names, count in (
        ("async", ("aiohttp", "httpx", "wirehawk"), n),
        ("sync", ("httpx", "wirehawk") if "unix" in options else ("requests", "httpx", "wirehawk"), n // 4),
    ):
        for name in names:
            out = subprocess.run(
                [sys.executable, __file__, "--child", kind, name, url, str(count), str(conc), *given],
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
    chosen = take_options(argv)
    if argv and argv[0] == "--child":
        child(argv[1], argv[2], argv[3], int(argv[4]), int(argv[5]), chosen)
    else:
        main(argv, chosen)
