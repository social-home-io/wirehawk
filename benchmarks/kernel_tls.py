"""Large files over HTTPS (HTTP/1.1) with the server's own TLS and with kernel TLS.

python benchmarks/kernel_tls.py

Needs Linux with the `tls` module loaded. A server process with one I/O thread serves cached files over
loopback; the clients are processes with the TLS of Python (OpenSSL). Each case reports the median of five runs
after a warm-up and their range, alternating the order. "own (A/A)" is a second server like the first one: what
differs between these two is noise.
"""

from __future__ import annotations

import json
import multiprocessing
import os
import resource
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

MIB = 1 << 20
FILES = {"1MiB": MIB, "8MiB": 8 * MIB, "64MiB": 64 * MIB}
MODES = ("own", "own (A/A)", "kernel")


def serve(root: str, mode: str) -> None:
    from wirehawk.tls import TLSConfig
    from wirehawk.web import (
        Application,
        AsyncRequest,
        ExecutionConfig,
        KernelTLSConfig,
        ListenConfig,
        Response,
        ServerConfig,
        SyncServer,
        json_response,
    )

    app = Application()
    app.add_static("/files", root)

    @app.get("/cpu")
    async def cpu(request: AsyncRequest) -> Response:
        used = resource.getrusage(resource.RUSAGE_SELF)
        return json_response(used.ru_utime + used.ru_stime)

    config = ServerConfig(
        listen=(
            ListenConfig(host="127.0.0.1", port=0, tls=TLSConfig(cert_file=f"{root}/cert", key_file=f"{root}/key")),
        ),
        execution=ExecutionConfig(io_threads=1),
        kernel_tls=KernelTLSConfig() if mode == "kernel" else None,
    )
    server = SyncServer(app, config)
    server.start()
    print(server.addresses[0].port, flush=True)
    sys.stdin.read()
    server.stop()


def connect(port: int) -> ssl.SSLSocket:
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context.wrap_socket(socket.create_connection(("127.0.0.1", port)))


def fetch(s: ssl.SSLSocket, path: str, buf: memoryview) -> bytes:
    """GET `path`; the start of its body (a short body completely)."""
    s.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
    got = b""
    while b"\r\n\r\n" not in got:
        got += bytes(buf[: s.recv_into(buf)])
    head, _, body = got.partition(b"\r\n\r\n")
    if not head.startswith(b"HTTP/1.1 200"):
        raise RuntimeError(head.decode())
    left = int(head.lower().partition(b"content-length: ")[2].split(b"\r\n")[0]) - len(body)
    while left:
        if not (n := s.recv_into(buf)):
            raise RuntimeError("connection closed")
        left -= n
        if len(body) < 100:
            body += bytes(buf[:n])
    return body


def client(port: int, name: str, times: int, ready: object) -> None:
    buf = memoryview(bytearray(256 * 1024))
    with connect(port) as s:
        fetch(s, f"/files/{name}", buf)
        ready.wait()  # type: ignore[attr-defined]
        for _ in range(times):
            fetch(s, f"/files/{name}", buf)


class Server:
    def __init__(self, root: str, mode: str) -> None:
        self.process = subprocess.Popen(
            [sys.executable, __file__, "serve", root, mode], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
        )
        assert self.process.stdout
        self.port = int(self.process.stdout.readline())

    def cpu(self) -> float:
        with connect(self.port) as s:
            return float(json.loads(fetch(s, "/cpu", memoryview(bytearray(65536)))))

    def run(self, clients: int, name: str, times: int) -> tuple[float, float]:
        """GiB per second, and server CPU seconds per GiB."""
        ready = multiprocessing.Barrier(clients + 1)
        jobs = [multiprocessing.Process(target=client, args=(self.port, name, times, ready)) for _ in range(clients)]
        for job in jobs:
            job.start()
        ready.wait(30)
        cpu, start = self.cpu(), time.perf_counter()
        for job in jobs:
            job.join()
        seconds = time.perf_counter() - start
        if any(job.exitcode for job in jobs):
            raise RuntimeError("a client failed")
        total = clients * times * FILES[name] / 1024**3
        return total / seconds, (self.cpu() - cpu) / total

    def close(self) -> None:
        self.process.communicate()


def main() -> None:
    from wirehawk import _core

    if not _core.kernel_tls_available():
        raise SystemExit("this system has no kernel TLS: load the `tls` module")
    print(f"Linux {os.uname().release}, {os.cpu_count()} CPUs\n")
    print("| file | clients | encrypted by | GiB/s | server CPU s/GiB |\n|---|---|---|---|---|")
    with tempfile.TemporaryDirectory() as root:
        for name, size in FILES.items():
            Path(root, name).write_bytes(os.urandom(size))
        subprocess.run(
            "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 "
            f"-subj /CN=localhost -keyout {root}/key -out {root}/cert".split(),
            check=True,
            capture_output=True,
        )
        servers = {mode: Server(root, mode) for mode in MODES}
        for name, size in FILES.items():
            for clients in (1, 4):
                rows: dict[str, list[tuple[float, float]]] = {mode: [] for mode in MODES}
                for trial in range(6):
                    for mode in MODES[:: 1 if trial % 2 else -1]:
                        result = servers[mode].run(clients, name, max(1, 512 * MIB // size // clients))
                        if trial:
                            rows[mode].append(result)
                for mode, runs in rows.items():
                    cells = [
                        f"{statistics.median(values):.2f} ({min(values):.2f}-{max(values):.2f})"
                        for values in zip(*runs, strict=True)
                    ]
                    print(f"| {name} | {clients} | {mode} | {cells[0]} | {cells[1]} |", flush=True)
        for server in servers.values():
            server.close()


if __name__ == "__main__":
    if sys.argv[1:2] == ["serve"]:
        serve(sys.argv[2], sys.argv[3])
    else:
        main()
