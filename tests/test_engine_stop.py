"""A request in flight ends when its engine is stopped.

Nothing in wirehawk stops an engine that is in use: ``_core.Engine.stop()`` is for
embedders and tests. A stopped engine runs nothing that would ever end a request, so
the pool ends its requests itself: whoever waits for one gets an error, in both forms.
"""

from __future__ import annotations

import asyncio
import contextlib
import socket
import threading
import time
from collections.abc import Iterator

import pytest
from wirehawk import AsyncClient, SyncClient, WirehawkError
from wirehawk.client import Client


@contextlib.contextmanager
def silent_server() -> Iterator[int]:
    """Takes connections and never answers."""
    listener = socket.create_server(("127.0.0.1", 0))
    taken: list[socket.socket] = []
    done = threading.Event()

    def serve() -> None:
        listener.settimeout(0.05)
        while not done.is_set():
            try:
                taken.append(listener.accept()[0])
            except TimeoutError:
                continue

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1]
    finally:
        done.set()
        thread.join()
        for conn in taken:
            conn.close()
        listener.close()


def stop_engine_of(client: Client) -> None:
    engine = client._pool._engine
    assert engine is not None
    engine.stop()


# A close waits for the I/O thread to say that it is done, for a few seconds at most. A
# stopped engine has no thread that would say so: the close is told at once.
CLOSE_IS_TOLD = 2.0


def test_sync_request_ends_when_its_engine_stops() -> None:
    with silent_server() as port:
        client = SyncClient(io_threads=1, timeout=30)
        try:
            stopper = threading.Timer(0.3, stop_engine_of, [client])
            stopper.start()
            with pytest.raises(WirehawkError):
                client.get(f"http://127.0.0.1:{port}/")
            stopper.join()
            # Nothing new is begun on it either, and nobody waits for ever.
            with pytest.raises(WirehawkError):
                client.get(f"http://127.0.0.1:{port}/")
        finally:
            began = time.monotonic()
            client.close()
            assert time.monotonic() - began < CLOSE_IS_TOLD


async def test_async_request_ends_when_its_engine_stops() -> None:
    with silent_server() as port:
        client = AsyncClient(io_threads=1, timeout=30)
        try:
            request = asyncio.ensure_future(client.get(f"http://127.0.0.1:{port}/"))
            await asyncio.sleep(0.3)
            await asyncio.to_thread(stop_engine_of, client)
            with pytest.raises(WirehawkError):
                await asyncio.wait_for(request, 10)
            with pytest.raises(WirehawkError):
                await asyncio.wait_for(client.get(f"http://127.0.0.1:{port}/"), 10)
        finally:
            began = time.monotonic()
            await asyncio.wait_for(client.close(), 10)
            assert time.monotonic() - began < CLOSE_IS_TOLD
