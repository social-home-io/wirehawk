"""Compare plaintext file responses sent by the connection (sendfile) with streamed ones.

python benchmarks/file_send.py

A server process with one I/O thread serves a cached 32 MiB file over HTTP/1.1
loopback; the clients live in this process. Each case reports
the median of five runs after a warm-up, alternating the order.
"""

from __future__ import annotations

import json
import os
import resource
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

MIB = 1 << 20
SIZE = 32 * MIB
MODES = ("stream", "sendfile")


def serve(root: str, mode: str) -> None:
    from wirehawk.web import (
        Application,
        AsyncRequest,
        ExecutionConfig,
        FileResponse,
        ListenConfig,
        Response,
        ServerConfig,
        SyncServer,
        json_response,
    )
    from wirehawk.web._channel import AsyncChannel

    if mode == "stream":
        AsyncChannel.can_send_file = False  # type: ignore[method-assign,assignment]
    app = Application()

    @app.get("/file")
    async def file(request: AsyncRequest) -> FileResponse:
        return FileResponse(Path(root, "file"))

    @app.get("/cpu")
    async def cpu(request: AsyncRequest) -> Response:
        used = resource.getrusage(resource.RUSAGE_SELF)
        return json_response(used.ru_utime + used.ru_stime)

    config = ServerConfig(listen=(ListenConfig(host="127.0.0.1", port=0),), execution=ExecutionConfig(io_threads=1))
    server = SyncServer(app, config)
    server.start()
    print(server.addresses[0].port, flush=True)
    sys.stdin.read()
    server.stop()


def fetch(s: socket.socket, path: str, buf: memoryview) -> bytes:
    """GET `path`; the start of its body (a short body completely)."""
    s.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
    got = b""
    while b"\r\n\r\n" not in got:
        if not (n := s.recv_into(buf)):
            raise RuntimeError("connection closed")
        got += bytes(buf[:n])
    head, _, body = got.partition(b"\r\n\r\n")
    if not head.startswith(b"HTTP/1.1 200"):
        raise RuntimeError(head.decode())
    fields = dict(line.lower().split(b": ", 1) for line in head.split(b"\r\n")[1:])
    left = int(fields[b"content-length"]) - len(body)
    while left:
        if not (n := s.recv_into(buf)):
            raise RuntimeError("connection closed")
        left -= n
        if len(body) < 100:
            body += bytes(buf[:n])
    return body


class Server:
    def __init__(self, root: str, mode: str) -> None:
        self.process = subprocess.Popen(
            [sys.executable, __file__, "serve", root, mode], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
        )
        assert self.process.stdout
        self.address = ("127.0.0.1", int(self.process.stdout.readline()))

    def run(self, clients: int, requests: int) -> tuple[float, float]:
        """Seconds taken and server CPU seconds used."""
        ready = threading.Barrier(clients + 1, timeout=30)

        def client() -> None:
            buf = memoryview(bytearray(MIB))
            with socket.create_connection(self.address) as s:
                ready.wait()
                for _ in range(requests // clients):
                    fetch(s, "/file", buf)

        buf = memoryview(bytearray(65536))
        with socket.create_connection(self.address) as s, ThreadPoolExecutor(clients) as pool:
            cpu = float(json.loads(fetch(s, "/cpu", buf)))
            jobs = [pool.submit(client) for _ in range(clients)]
            ready.wait()
            start = time.perf_counter()
            for job in jobs:
                job.result()
            seconds = time.perf_counter() - start
            return seconds, float(json.loads(fetch(s, "/cpu", buf))) - cpu

    def close(self) -> None:
        self.process.communicate()


def main() -> None:
    print("| clients | mode | MiB/s | server CPU ms/GiB |\n|---|---|---|---|")
    with tempfile.TemporaryDirectory() as root:
        Path(root, "file").write_bytes(os.urandom(SIZE))
        servers = {mode: Server(root, mode) for mode in MODES}
        for clients, requests in ((1, 32), (8, 64)):
            rows: dict[str, list[tuple[float, float]]] = {mode: [] for mode in MODES}
            for trial in range(6):
                for mode in MODES[:: 1 if trial % 2 else -1]:
                    result = servers[mode].run(clients, requests)
                    if trial:
                        rows[mode].append(result)
            for mode, runs in rows.items():
                seconds = statistics.median(r[0] for r in runs)
                cpu = statistics.median(r[1] for r in runs)
                total = requests * SIZE / MIB
                print(
                    f"| {clients} | {mode} | {total / seconds:.0f} | {1000 * cpu / total * 1024:.0f} |",
                    flush=True,
                )
        for server in servers.values():
            server.close()


if __name__ == "__main__":
    if sys.argv[1:2] == ["serve"]:
        serve(sys.argv[2], sys.argv[3])
    else:
        main()
