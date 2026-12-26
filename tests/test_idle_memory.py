"""What an open connection costs that receives next to nothing: its receive buffer has no pages of its own yet."""

from __future__ import annotations

import ctypes
import os
import resource
import subprocess
import sys

import pytest

ASAN = hasattr(ctypes.CDLL(None), "__asan_init")  # its own memory for each allocation would count

# In a process of its own, whose heap no other test has used: the server, and the clients.
MEASURE = """
import asyncio, ctypes, os, socket, sys
from pathlib import Path

from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, Limits
from wirehawk.tls import TLSConfig
from wirehawk.web import Application, AsyncRequest, AsyncServer, ListenConfig, Response, ServerConfig, WebSocketConfig

kind, cert, key, ca = sys.argv[1:]
N = 12 if kind == "http3" else 100
PREFACE = b"PRI * HTTP/2.0\\r\\n\\r\\nSM\\r\\n\\r\\n" + bytes.fromhex("000000040000000000")
UPGRADE = (
    b"GET /ws HTTP/1.1\\r\\nHost: x\\r\\nConnection: Upgrade\\r\\nUpgrade: websocket\\r\\n"
    b"Sec-WebSocket-Version: 13\\r\\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\\r\\n\\r\\n"
)


PR_SET_THP_DISABLE = 41  # a huge page would count the parts that nobody touched
ctypes.CDLL(None).prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0)


def private_kib() -> int:
    lines = Path("/proc/self/smaps_rollup").read_text().splitlines()
    return next(int(line.split()[1]) for line in lines if line.startswith("Private_Dirty:"))


async def main() -> None:
    app = Application()
    waiting = 0

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        return Response(text="ok")

    @app.get("/wait")
    async def wait(request: AsyncRequest) -> Response:
        nonlocal waiting
        waiting += 1
        await asyncio.Event().wait()
        raise AssertionError

    @app.websocket("/ws")
    async def echo(request: AsyncRequest) -> None:
        async with await request.websocket() as ws:
            async for _ in ws:
                pass

    secure = kind in ("https", "http3")
    tls = TLSConfig(cert_file=cert, key_file=key) if secure else None
    config = ServerConfig(
        listen=[ListenConfig(host="127.0.0.1", port=0, tls=tls, http3=kind == "http3")],
        websocket=WebSocketConfig(ping_interval=None, compression=False),
    )
    server = AsyncServer(app, config)
    await server.start()
    port, loop = server.addresses[0].port, asyncio.get_running_loop()
    opened: list[object] = []

    async def raw(count: int) -> None:
        for _ in range(count):
            sock = socket.create_connection(("127.0.0.1", port))
            sock.setblocking(False)
            await loop.sock_sendall(sock, PREFACE if kind == "http2" else UPGRADE)
            assert await loop.sock_recv(sock, 4096)
            opened.append(sock)

    async def http3(count: int) -> None:
        for _ in range(count):
            client = AsyncClient(
                config=ClientConfig(
                    trust_env=False, http3=True, http_version=HTTPVersion.HTTP_3,
                    tls=TLSConfig(ca_file=ca, use_system_store=False),
                )
            )
            assert (await client.get(f"https://127.0.0.1:{port}/")).http_version == "HTTP/3"
            opened.append(client)

    trust = TLSConfig(ca_file=ca, use_system_store=False)
    client = AsyncClient(
        config=ClientConfig(
            trust_env=False, tls=trust, limits=Limits(max_connections=2 * N),
            http_version=HTTPVersion.HTTP_1_1,  # a connection for each request
        )
    )
    scheme = "https" if secure else "http"
    tasks: list[asyncio.Task[object]] = []

    async def http1(count: int) -> None:
        tasks.extend(asyncio.create_task(client.get(f"{scheme}://127.0.0.1:{port}/wait")) for _ in range(count))
        while waiting < len(tasks):
            await asyncio.sleep(0.01)

    connect = {"http1": http1, "https": http1, "http2": raw, "websocket": raw, "http3": http3}[kind]
    await connect(N // 4)  # what is allocated once
    before = private_kib()
    await connect(N)
    print((private_kib() - before) / N, flush=True)
    os._exit(0)  # nothing is closed


asyncio.run(main())
"""


@pytest.mark.skipif(not os.path.exists("/proc/self/smaps_rollup"), reason="needs smaps_rollup")
@pytest.mark.skipif(resource.getpagesize() != 4096, reason="a page is as large as a buffer")
@pytest.mark.skipif(ASAN, reason="AddressSanitizer needs memory of its own")
@pytest.mark.parametrize(
    ("kind", "limit"),
    # KiB for both ends in this process. The buffer alone has 64 (HTTP/3: 256).
    [("http1", 50), ("https", 90), ("http2", 50), ("websocket", 50), ("http3", 300)],
)
def test_an_idle_connection_does_not_touch_its_receive_buffer(pki, kind, limit):
    args = [sys.executable, "-c", MEASURE, kind, str(pki.server_cert), str(pki.server_key), str(pki.ca)]
    done = subprocess.run(args, check=False, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    assert float(done.stdout) < limit
