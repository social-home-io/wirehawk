"""FileResponse._send_async cancelled during a file operation: the file is closed, after the operation."""

from __future__ import annotations

import asyncio
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any, BinaryIO

import pytest
from wirehawk.http import Headers
from wirehawk.web import FileResponse, MatchInfo, ServerConfig

SIZE = FileResponse.INLINE_LIMIT + 1  # streamed, not sent inline


class TrackedFile:
    """A real file whose open/read can be held, recording how it is closed."""

    def __init__(self, f: BinaryIO, gate: Gate) -> None:
        self._f = f
        self._gate = gate
        self.reading = False
        self.closed_during_read = False

    def seek(self, offset: int) -> int:
        return self._f.seek(offset)

    def read(self, n: int) -> bytes:
        self.reading = True
        try:
            self._gate.hold("read")
            return self._f.read(n)
        finally:
            self.reading = False

    def close(self) -> None:
        self.closed_during_read |= self.reading
        self._f.close()

    @property
    def closed(self) -> bool:
        return self._f.closed


class Gate:
    """Blocks one kind of operation in the executor until released."""

    def __init__(self, op: str) -> None:
        self.op = op
        self.entered = threading.Event()
        self.release = threading.Event()

    def hold(self, op: str) -> None:
        if op == self.op:
            self.entered.set()
            assert self.release.wait(10)


class FakeChannel:
    can_send_file = False
    started = False  # no response started yet: FileResponse sends this one
    responding = None  # the handler returned it: no respond()

    async def start(self, status: int, headers: Any, write_timeout: float | None = None) -> bool:
        return True

    async def write(self, data: bytes) -> None:
        pass

    async def finish(self, trailers: Any) -> None:
        pass


@pytest.fixture
def big_file(tmp_path: Path) -> Path:
    path = tmp_path / "big.bin"
    path.write_bytes(b"x" * SIZE)
    return path


@pytest.mark.parametrize("op", ["open", "read"])
async def test_cancel_during_file_operation_closes_after_it(big_file, monkeypatch, op):
    gate = Gate(op)
    opened: list[TrackedFile] = []
    real_reader = FileResponse._reader

    def tracked_reader(fd: int, offset: int) -> Any:
        f = real_reader(fd, offset)
        gate.hold("open")
        tracked = TrackedFile(f, gate)
        opened.append(tracked)
        return tracked

    monkeypatch.setattr(FileResponse, "_reader", staticmethod(tracked_reader))
    request = SimpleNamespace(
        headers=Headers(),
        method="GET",
        _channel=FakeChannel(),
        app=SimpleNamespace(cors=None),
        _config=ServerConfig(),
        _prepare=None,
        match_info=MatchInfo(),
    )
    task = asyncio.ensure_future(FileResponse(big_file)._send_async(request))  # type: ignore[arg-type]
    assert await asyncio.to_thread(gate.entered.wait, 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    gate.release.set()
    for _ in range(200):  # the close runs in the executor once the operation returned
        if opened and opened[0].closed:
            break
        await asyncio.sleep(0.01)
    (f,) = opened
    assert f.closed, "the file stays open until garbage collection"
    assert not f.closed_during_read


async def test_cancel_while_close_is_queued_still_closes(big_file):
    """The final ``close()`` waits in the executor queue; cancelling it there must not leak the file."""
    from concurrent.futures import ThreadPoolExecutor

    from wirehawk.web.response import _ExecutorFile

    loop = asyncio.get_running_loop()
    file = _ExecutorFile(loop, big_file.open("rb"))
    f = file._file
    assert f is not None
    busy = threading.Event()
    with ThreadPoolExecutor(1) as executor:
        loop.set_default_executor(executor)
        blocker = loop.run_in_executor(None, busy.wait, 5)  # occupies the only worker
        closing = asyncio.ensure_future(file.close())
        await asyncio.sleep(0.01)  # close() is queued behind the blocker
        closing.cancel()
        with pytest.raises(asyncio.CancelledError):
            await closing
        busy.set()
        await blocker
        for _ in range(200):
            if f.closed:
                break
            await asyncio.sleep(0.01)
    assert f.closed, "the file stays open until garbage collection"
