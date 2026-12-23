"""Compare ways to pass requests on to another HTTP server.

python benchmarks/proxy_bench.py

Needs h2load (nghttp2) and uvloop, and aiohttp for its case. Every server is
one process on loopback, HTTP/1.1 on both sides. Per case: requests with a
13-byte answer from 64 connections, then 64 MiB downloads on 4 connections.
CPU time is that of the proxy process alone. The better of two runs counts.
"""

from __future__ import annotations

import re
import socket
import subprocess
import sys
import time
import urllib.request

MIB = 1 << 20
BIG = 64
DOWNLOADS = 48
CASES = ("direct", "aiohttp", "wirehawk-python", "ProxyResponse-async", "ProxyResponse-def")
SKIPPED = {"host", "content-length", "transfer-encoding", "connection"}


def serve_aiohttp(port: int, upstream: str) -> None:
    from collections.abc import AsyncIterator

    import aiohttp
    import uvloop
    from aiohttp import web

    key = web.AppKey("session", aiohttp.ClientSession)

    async def handler(request: web.Request) -> web.StreamResponse:
        async with request.app[key].request(
            request.method,
            upstream + request.path_qs,
            headers={k: v for k, v in request.headers.items() if k.lower() not in SKIPPED},
            allow_redirects=False,
            data=request.content if request.body_exists else None,
        ) as answer:
            headers = {k: v for k, v in answer.headers.items() if k.lower() not in SKIPPED}
            if (answer.content_length or 0) < 4 * MIB:
                return web.Response(status=answer.status, headers=headers, body=await answer.read())
            response = web.StreamResponse(status=answer.status, headers=headers)
            await response.prepare(request)
            async for chunk, _ in answer.content.iter_chunks():
                await response.write(chunk)
            return response

    async def session(app: web.Application) -> AsyncIterator[None]:
        async with aiohttp.ClientSession(
            connector=aiohttp.TCPConnector(limit=0), auto_decompress=False, cookie_jar=aiohttp.DummyCookieJar()
        ) as app[key]:
            yield

    app = web.Application()
    app.cleanup_ctx.append(session)
    app.router.add_route("*", "/{path:.*}", handler)
    web.run_app(app, host="127.0.0.1", port=port, access_log=None, loop=uvloop.new_event_loop())


def serve_wirehawk(case: str, port: int, upstream: str) -> None:
    import uvloop
    from wirehawk.client import AsyncClient, SyncClient
    from wirehawk.web import (
        Application,
        AsyncRequest,
        AsyncStreamResponse,
        ExecutionConfig,
        ListenConfig,
        ProxyResponse,
        Response,
        ServerConfig,
        StreamResponse,
        SyncRequest,
    )

    config = ServerConfig(
        listen=(ListenConfig(host="127.0.0.1", port=port),),
        execution=ExecutionConfig(loop_factory=uvloop.new_event_loop),
    )
    app = Application(config=config)
    if case == "upstream":
        big = b"x" * (BIG * MIB)

        @app.get("/")
        async def small(request: AsyncRequest) -> Response:
            return Response(text="Hello, World!")

        @app.get("/big")
        async def download(request: AsyncRequest) -> Response:
            return Response(body=big)

    elif case == "ProxyResponse-async":
        client = AsyncClient(trust_env=False)

        @app.route("*", "/{path:.*}")
        async def proxy(request: AsyncRequest) -> ProxyResponse:
            return ProxyResponse(client, upstream)

    elif case == "ProxyResponse-def":
        sync_client = SyncClient(trust_env=False)

        @app.route("*", "/{path:.*}")
        def sync_proxy(request: SyncRequest) -> ProxyResponse:
            return ProxyResponse(sync_client, upstream)

    else:
        client = AsyncClient(trust_env=False, decompress=False, cookie_jar=False)

        @app.route("*", "/{path:.*}")
        async def by_hand(request: AsyncRequest) -> StreamResponse:
            headers = [(k, v) for k, v in request.headers.multi_items() if k.lower() not in SKIPPED]
            content = request.iter_chunks() if request.body_exists else None
            async with client.stream(
                request.method, upstream + request.path_qs, headers=headers, content=content, follow_redirects=False
            ) as answer:
                passed = [(k, v) for k, v in answer.headers.multi_items() if k.lower() not in SKIPPED]
                if int(answer.headers.get("content-length", "0")) < 4 * MIB:
                    return Response(status=answer.status_code, headers=passed, body=await answer.read())
                response = AsyncStreamResponse(status=answer.status_code, headers=passed)
                await response.prepare(request)
                async for chunk in answer.iter_bytes():
                    await response.write(chunk)
                return response

    app.run()


def start(case: str, upstream: str = "") -> tuple[subprocess.Popen[bytes], str]:
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
    process = subprocess.Popen(
        [sys.executable, __file__, "--serve", case, str(port), upstream], stdout=subprocess.DEVNULL
    )
    url = f"http://127.0.0.1:{port}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for _ in range(100):
        try:
            with opener.open(url + "/", timeout=5) as r:
                assert r.read() == b"Hello, World!"
            return process, url
        except OSError:
            time.sleep(0.1)
    process.kill()
    raise SystemExit(f"{case} did not start")


def cpu(pid: int) -> float:
    """User and system seconds of a process (Linux)."""
    with open(f"/proc/{pid}/stat") as f:
        fields = f.read().rpartition(")")[2].split()
    return (int(fields[11]) + int(fields[12])) / 100


def load(pid: int, *args: str) -> tuple[int, float, float]:
    """Requests answered with a 2xx, wall seconds and the server's CPU seconds of one h2load run."""
    before, begin = cpu(pid), time.perf_counter()
    out = subprocess.run(["h2load", "--h1", *args], capture_output=True, text=True, check=True, timeout=60).stdout
    wall, used = time.perf_counter() - begin, cpu(pid) - before
    status = re.search(r"status codes: (\d+) 2xx, (\d+) 3xx, (\d+) 4xx, (\d+) 5xx", out)
    failed = re.search(r"(\d+) failed, (\d+) errored", out)
    if status is None or failed is None or any(map(int, (*status.groups()[1:], *failed.groups()))):
        raise SystemExit(f"h2load reports failures:\n{out}")
    return int(status[1]), wall, used


def main() -> None:
    upstream, up_url = start("upstream")
    print(f"{'case':<22}{'req/s':>10}{'CPU us/req':>12}{'GB/s':>8}{'CPU s/GiB':>11}")
    try:
        for case in CASES:
            process, url = (upstream, up_url) if case == "direct" else start(case, up_url)
            try:
                load(process.pid, "-c64", "-t4", "-n2000", url + "/")  # warm-up
                small = [load(process.pid, "-c64", "-t4", "-D3", url + "/") for _ in range(2)]
                big = [load(process.pid, "-c4", "-t2", f"-n{DOWNLOADS}", url + "/big") for _ in range(2)]
            finally:
                if process is not upstream:
                    process.terminate()
                    process.wait(10)
            rate, per_request = max(n / 3 for n, _, _ in small), min(used / n for n, _, used in small)
            speed = max(n * BIG * MIB / wall for n, wall, _ in big)
            per_gib = min(used / (n * BIG / 1024) for n, _, used in big)
            print(f"{case:<22}{rate:>10,.0f}{per_request * 1e6:>12.0f}{speed / 1e9:>8.1f}{per_gib:>11.2f}", flush=True)
    finally:
        upstream.terminate()
        upstream.wait(10)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--serve"]:
        _case, _port, _upstream = sys.argv[2:]
        if _case == "aiohttp":
            serve_aiohttp(int(_port), _upstream)
        else:
            serve_wirehawk(_case, int(_port), _upstream)
    else:
        main()
