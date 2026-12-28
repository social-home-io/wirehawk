"""Upload throughput and server CPU: ``save_body()`` and ``part.save()`` against reading only and a loop of one's own.

The server runs in a process of its own; the client sends a prepared body over plain sockets.
``read only`` is the upper bound: what a faster way to the disk could reach at most.

    python benchmarks/save_uploads.py [--dir DIR] [--mib 512] [--clients 1 4]
"""

from __future__ import annotations

import argparse
import asyncio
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
    "/async-part/read-only",
    "/async-part/save",
    "/def/read-only",
    "/def/save_body",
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
        print("| Clients | Route | MiB/s | server CPU, µs/MiB |\n|---:|---|---:|---:|")
        for clients in args.clients:
            results: dict[str, list[tuple[float, float]]] = {route: [] for route in ROUTES}
            for _ in range(args.rounds):
                for route in ROUTES:
                    results[route].append(measure(ours, port, route, args.mib * MIB // clients, clients))
            for route, runs in results.items():
                speed, cpu = (median(run[i] for run in runs) for i in (0, 1))
                print(f"| {clients} | `{route}` | {speed:.0f} | {cpu:.0f} |")
        ours.send(False)
        process.join()


if __name__ == "__main__":
    main()
