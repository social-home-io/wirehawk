"""Compare native workers and asyncio executors, then plaintext HTTP/1.1 writes."""

from __future__ import annotations

import asyncio
import os
import statistics
import tempfile
import time
from pathlib import Path
from typing import BinaryIO

from wirehawk import _core, _files

MIB = 1024 * 1024
SIZE = 32 * MIB
ROUNDS = 7


async def worker_read(pool: _core.WorkerPool, file: BinaryIO) -> bytes:
    loop = asyncio.get_running_loop()
    done: asyncio.Future[bytes] = loop.create_future()

    def read() -> None:
        try:
            data = file.read(MIB)
        except Exception as exc:
            loop.call_soon_threadsafe(done.set_exception, exc)
        else:
            loop.call_soon_threadsafe(done.set_result, data)

    pool.submit(read)
    return await _files._wait(done)


async def disk(path: Path, pool: _core.WorkerPool | None, mode: str) -> None:
    with path.open("rb") as file:
        loop = asyncio.get_running_loop()
        reader = _files.AsyncFileReader(file) if mode.endswith("ring") else None
        if reader and mode == "private ring":
            reader.ring = _files._Queue(_core.FileRing())
        total = 0
        while total < SIZE:
            if reader:
                data = await reader.read(MIB)
            elif pool:
                data = await worker_read(pool, file)
            else:
                data = await _files._wait(loop.run_in_executor(None, file.read, MIB))
            if not data:
                raise EOFError
            total += len(data)
            del data
            await asyncio.sleep(0)  # interleave streams even when a cached read completes inline
        assert total == SIZE


async def workers(path: Path) -> None:
    pool = _core.WorkerPool(8)
    try:
        for count in (1, 8):
            modes = ["executor", "native workers"]
            if _files._ring() is not None:
                modes.extend(["private ring", "shared ring"])
            results: dict[str, list[float]] = {mode: [] for mode in modes}
            for trial in range(ROUNDS + 1):
                for mode in modes:
                    start = time.perf_counter()
                    await asyncio.gather(
                        *(disk(path, pool if mode == "native workers" else None, mode) for _ in range(count))
                    )
                    elapsed = time.perf_counter() - start
                    if trial:
                        results[mode].append(count * SIZE / MIB / elapsed)
                modes.append(modes.pop(0))
            for name, rates in results.items():
                print(f"{count} streams {name}: {statistics.median(rates):.1f} MiB/s")
    finally:
        pool.stop()


async def http(path: Path) -> None:
    """Isolate the write path with identical framing and the same TCP transport."""
    loop = asyncio.get_running_loop()
    results: dict[str, list[float]] = {"chunks": [], "sendfile": []}
    cpu: dict[str, list[float]] = {"chunks": [], "sendfile": []}
    completed: asyncio.Queue[Exception | None] = asyncio.Queue()

    async def respond(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        error = None
        try:
            request = await reader.readuntil(b"\r\n\r\n")
            writer.write(f"HTTP/1.1 200 OK\r\nContent-Length: {SIZE}\r\nConnection: close\r\n\r\n".encode())
            with path.open("rb") as file:
                if request.startswith(b"GET /sendfile "):
                    assert await loop.sendfile(writer.transport, file, 0, SIZE, fallback=False) == SIZE
                else:
                    source = _files.AsyncFileReader(file)
                    while chunk := await source.read(MIB):
                        writer.write(chunk)
                        await writer.drain()
                        del chunk
        except Exception as exc:
            error = exc
        finally:
            writer.close()
            completed.put_nowait(error)

    async with await asyncio.start_server(respond, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        for trial in range(ROUNDS + 1):
            for mode in list(results)[:: 1 if trial % 2 else -1]:
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                try:
                    start = time.perf_counter()
                    cpu_start = time.process_time()
                    writer.write(f"GET /{mode} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
                    await reader.readuntil(b"\r\n\r\n")
                    received = 0
                    while data := await reader.read(MIB):
                        received += len(data)
                    elapsed = time.perf_counter() - start
                    error = await completed.get()
                    if error:
                        raise error
                    assert received == SIZE
                    if trial:
                        cpu[mode].append(1000 * (time.process_time() - cpu_start))
                        results[mode].append(SIZE / MIB / elapsed)
                finally:
                    writer.close()
                    await writer.wait_closed()
    for name, rates in results.items():
        print(f"HTTP/1.1 {name}: {statistics.median(rates):.1f} MiB/s, {statistics.median(cpu[name]):.1f} ms CPU")


async def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "data"
        with path.open("wb") as file:
            block = os.urandom(MIB)
            for _ in range(SIZE // MIB):
                file.write(block)
        await workers(path)
        await http(path)


if __name__ == "__main__":
    asyncio.run(main())
