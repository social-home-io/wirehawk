"""Upload throughput and server CPU: ``save_body()`` and ``part.save()`` against reading only and a loop of one's own.

The server runs in a process of its own; the client sends a prepared body over plain sockets.
``read only`` and ``write only`` (without a server) are what no way to the disk can save.

    python benchmarks/save_uploads.py [--dir DIR] [--mib 512] [--clients 1 4]
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import multiprocessing
import os
import resource
import socket
import tempfile
import threading
import time
from multiprocessing.connection import Connection
from statistics import median
from typing import Any

from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncServer,
    ExecutionConfig,
    ListenConfig,
    Response,
    ServerConfig,
    ServerLimits,
    SyncRequest,
)

MIB = 1024 * 1024
HEAD = b'--xx\r\nContent-Disposition: form-data; name="file"; filename="f"\r\n\r\n'
TAIL = b"\r\n--xx--\r\n"
ROUTES = (
    "/async/read-only",
    "/async/own-loop",
    "/async/save_body",
    "/async/save_body-digest",
    "/async-part/read-only",
    "/async-part/save",
    "/def/read-only",
    "/def/save_body",
    "/def/save_body-digest",
)


def make_app(directory: str) -> Application:
    app = Application()

    def path() -> str:
        return os.path.join(directory, f"{time.monotonic_ns()}-{threading.get_ident()}-{os.urandom(4).hex()}")

    @app.post("/async/read-only")
    async def read_only(request: AsyncRequest) -> Response:
        async for _ in request.content.iter_any():
            pass
        return Response()

    @app.post("/async/own-loop")
    async def own_loop(request: AsyncRequest) -> Response:
        name = path()
        with open(name, "wb") as file:
            async for chunk in request.content.iter_any():
                await asyncio.to_thread(file.write, chunk)
        os.unlink(name)
        return Response()

    @app.post("/async/save_body")
    async def save_body(request: AsyncRequest) -> Response:
        name = path()
        await request.save_body(name)
        os.unlink(name)
        return Response()

    @app.post("/async/save_body-digest")
    async def save_body_digest(request: AsyncRequest) -> Response:
        name = path()
        await request.save_body(name, digest=hashlib.sha256())
        os.unlink(name)
        return Response()

    @app.post("/async-part/read-only")
    async def part_read_only(request: AsyncRequest) -> Response:
        async for part in await request.multipart():
            await part.release()
        return Response()

    @app.post("/async-part/save")
    async def part_save(request: AsyncRequest) -> Response:
        async for part in await request.multipart():
            name = path()
            await part.save(name)
            os.unlink(name)
        return Response()

    @app.post("/def/read-only")
    def sync_read_only(request: SyncRequest) -> Response:
        for _ in request.content.iter_any():
            pass
        return Response()

    @app.post("/def/save_body")
    def sync_save_body(request: SyncRequest) -> Response:
        name = path()
        request.save_body(name)
        os.unlink(name)
        return Response()

    @app.post("/def/save_body-digest")
    def sync_save_body_digest(request: SyncRequest) -> Response:
        name = path()
        request.save_body(name, digest=hashlib.sha256())
        os.unlink(name)
        return Response()

    return app


def serve(directory: str, pipe: Connection) -> None:
    async def main() -> None:
        config = ServerConfig(
            listen=(ListenConfig(host="127.0.0.1", port=0),),
            limits=ServerLimits(max_body_size=1 << 40),
            execution=ExecutionConfig(handler_threads=8),
        )
        server = AsyncServer(make_app(directory), config)
        await server.start()
        pipe.send(server.addresses[0].port)
        while await asyncio.to_thread(pipe.recv):
            usage = resource.getrusage(resource.RUSAGE_SELF)
            pipe.send(usage.ru_utime + usage.ru_stime)
        await server.stop()

    asyncio.run(main())


def upload(port: int, route: str, size: int) -> None:
    piece = memoryview(b"x" * MIB)
    part = "part" in route
    length = size + (len(HEAD) + len(TAIL) if part else 0)
    kind = "multipart/form-data; boundary=xx" if part else "application/octet-stream"
    with socket.create_connection(("127.0.0.1", port)) as peer:
        head = f"POST {route} HTTP/1.1\r\nHost: a\r\nContent-Type: {kind}\r\nContent-Length: {length}\r\n\r\n"
        peer.sendall(head.encode() + (HEAD if part else b""))
        for _ in range(size // MIB):
            peer.sendall(piece)
        if part:
            peer.sendall(TAIL)
        answer = peer.recv(100)
        if not answer.startswith(b"HTTP/1.1 200 "):
            raise SystemExit(f"{route}: {answer!r}")


def measure(pipe: Any, port: int, route: str, size: int, clients: int) -> tuple[float, float]:
    pipe.send(True)
    cpu = pipe.recv()
    start = time.perf_counter()
    threads = [threading.Thread(target=upload, args=(port, route, size)) for _ in range(clients)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    seconds = time.perf_counter() - start
    pipe.send(True)
    total = size * clients / MIB
    return total / seconds, (pipe.recv() - cpu) / total * 1e6


def write_only(directory: str, size: int) -> tuple[float, float]:
    """The same blocks as ``save_body()``, without a server."""
    block, name = b"x" * (256 * 1024), os.path.join(directory, "write-only")
    start, cpu = time.perf_counter(), time.process_time()
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    for _ in range(size // len(block)):
        os.write(fd, block)
    os.close(fd)
    os.unlink(name)
    total = size / MIB
    return total / (time.perf_counter() - start), (time.process_time() - cpu) / total * 1e6


def report(clients: str, results: dict[str, list[tuple[float, float]]]) -> None:
    for route, runs in results.items():
        cpu = sorted(run[1] for run in runs)
        speed = median(run[0] for run in runs)
        print(f"| {clients} | {route} | {speed:.0f} | {median(cpu):.0f} ({cpu[0]:.0f} to {cpu[-1]:.0f}) |")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", default=None, help="where to write (default: the temporary directory)")
    parser.add_argument("--mib", type=int, default=512, help="size of one upload")
    parser.add_argument("--clients", type=int, nargs="+", default=[1, 4])
    parser.add_argument("--rounds", type=int, default=5)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=args.dir) as directory:
        ours, theirs = multiprocessing.get_context("spawn").Pipe()
        process = multiprocessing.get_context("spawn").Process(target=serve, args=(directory, theirs))
        process.start()
        port = ours.recv()
        writes = [write_only(directory, args.mib * MIB) for _ in range(args.rounds)]
        print("| Clients | Route | MiB/s | CPU, µs/MiB (lowest to highest) |\n|---:|---|---:|---:|")
        results = {"write only": writes}
        report("-", results)
        for clients in args.clients:
            results = {route: [] for route in ROUTES}
            for _ in range(args.rounds):
                for route in ROUTES:
                    results[route].append(measure(ours, port, route, args.mib * MIB // clients, clients))
            report(str(clients), results)
        ours.send(False)
        process.join()


if __name__ == "__main__":
    main()
