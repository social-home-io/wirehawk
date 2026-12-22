"""Compare file reads and HTTP/1.1 loopback transfers on Linux."""

from __future__ import annotations

import argparse
import asyncio
import os
import statistics
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

from wirehawk import _files
from wirehawk.client import AsyncClient, ClientConfig, SyncClient
from wirehawk.web import Application, AsyncRequest, FileResponse, ListenConfig, Response, ServerConfig

MIB = 32
CHUNK = 256 * 1024
ROUNDS = 11


async def run(path: Path, evict: bool, chunk_size: int) -> None:
    app = Application()
    size = path.stat().st_size

    @app.post("/")
    async def count(request: AsyncRequest) -> Response:
        total = 0
        async for chunk in request.content.iter_chunked(CHUNK):
            total += len(chunk)
        return Response(text=str(total))

    @app.get("/")
    async def download(request: AsyncRequest) -> FileResponse:
        return FileResponse(path)

    server = app.make_async_server(ServerConfig(file_chunk_size=chunk_size, listen=(ListenConfig(port=0),)))
    await server.start()
    url = server.addresses[0].url
    cfg = ClientConfig(trust_env=False, file_chunk_size=chunk_size)
    default = _files._ring
    samples: dict[tuple[str, bool], list[float]] = {}

    def before_transfer() -> None:
        if evict:
            with path.open("rb") as source:
                os.posix_fadvise(source.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)

    def sync_upload() -> float:
        rates = []
        with SyncClient(cfg) as client:
            for i in range(ROUNDS + 1):
                before_transfer()
                start = time.perf_counter()
                with path.open("rb") as file:
                    received = int(client.post(url, content=file).text)
                elapsed = time.perf_counter() - start
                if received != size:
                    raise RuntimeError(f"expected {size}, received {received}")
                if i:
                    rates.append(MIB / elapsed)
        return statistics.median(rates)

    try:
        print(f"{chunk_size // 1024} KiB      fallback  io_uring")
        print(f"sync upload    {await asyncio.to_thread(sync_upload):8.1f} MiB/s (direct)")
        async with AsyncClient(cfg) as ac:

            async def transfer(case: str, native: bool) -> int:
                if case == "download":
                    async with ac.stream("GET", url) as response:
                        return sum([len(chunk) async for chunk in response.iter_bytes()])
                with path.open("rb") as file:
                    if case == "async upload":
                        return int((await ac.post(url, content=file)).text)
                    total = 0
                    reader = _files.AsyncFileReader(file)
                    while data := await reader.read(chunk_size):
                        total += len(data)
                        del data
                    if (reader.ring is not None) != native:
                        raise RuntimeError("io_uring unavailable for this file")
                    return total

            for case in ("async read", "async upload", "download"):
                for i in range(ROUNDS + 1):
                    for native in (bool(i % 2), not bool(i % 2)):
                        with patch.object(_files, "_ring", default if native else lambda: None):
                            before_transfer()
                            start = time.perf_counter()
                            received = await transfer(case, native)
                            elapsed = time.perf_counter() - start
                            if received != size:
                                raise RuntimeError(f"expected {size}, received {received}")
                            if i:
                                samples.setdefault((case, native), []).append(MIB / elapsed)
                old, new = (statistics.median(samples[case, key]) for key in (False, True))
                print(f"{case:14} {old:8.1f} {new:8.1f} MiB/s {new / old - 1:+.1%}", flush=True)
    finally:
        await server.stop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evict", action="store_true", help="request cache eviction before each timed transfer")
    parser.add_argument(
        "--chunk-kib",
        type=int,
        nargs="+",
        choices=(16, 32, 64, 128, 256, 512, 1024, 2048, 4096),
        default=[_files.DEFAULT_FILE_CHUNK_SIZE // 1024],
        help="file chunk sizes to benchmark in KiB",
    )
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "input"
        with path.open("wb") as output:
            block = os.urandom(1024 * 1024)
            for _ in range(MIB):
                output.write(block)
            output.flush()
            os.fsync(output.fileno())
        for kib in args.chunk_kib:
            asyncio.run(run(path, args.evict, kib * 1024))
