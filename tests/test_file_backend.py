import asyncio
import io
import sys

import pytest
from wirehawk import _files


@pytest.mark.parametrize("native", [False, True])
@pytest.mark.parametrize("blocking", [False, True])
async def test_file_reader(tmp_path, monkeypatch, native, blocking):
    path = tmp_path / "input"
    path.write_bytes(b"0123456789")
    if not native:
        monkeypatch.setattr(_files, "_ring", lambda: None)
    with path.open("rb") as f:
        assert f.read(1) == b"0"  # leave buffered data ahead of the logical position
        if blocking:
            reader = _files.SyncFileReader(f)
            assert reader.read(4) == b"1234"
            assert f.tell() == 5
            assert reader.read(100) == b"56789"
            assert reader.read(4) == b""
        else:
            reader = _files.AsyncFileReader(f)
            assert await reader.read(4) == b"1234"
            assert f.tell() == 5
            assert await reader.read(100) == b"56789"
            assert await reader.read(4) == b""
        assert f.tell() == 10 and not f.closed
        if blocking or not native or sys.platform != "linux":
            assert reader.ring is None


async def test_unsupported_file_operation(tmp_path, monkeypatch):
    class Unsupported:
        fd = 123

        def submit(self, fd, offset, size):
            return -1

    monkeypatch.setattr(_files, "_ring", lambda: _files._Queue(Unsupported()))
    path = tmp_path / "input"
    path.write_bytes(b"abcdefgh")
    with path.open("rb") as f:
        reader = _files.AsyncFileReader(f)
        assert await reader.read(4) == b"abcd"
        assert await reader.read(4) == b"efgh"


async def test_custom_file_keeps_read_method():
    class Wrapped(io.BytesIO):
        def read(self, size=-1):
            return super().read(size).upper()

    reader = _files.AsyncFileReader(Wrapped(b"abc"))
    assert reader.ring is None
    assert await reader.read(3) == b"ABC"


async def test_short_final_read_has_bounded_allocation(tmp_path):
    import tracemalloc

    path = tmp_path / "tail"
    path.write_bytes(b"x" * 65536)
    with path.open("rb") as file:
        reader = _files.AsyncFileReader(file)
        if _files._ring() is None:
            pytest.skip("io_uring unavailable")
        if tracemalloc.is_tracing():
            pytest.skip("an external allocation tracer is running")
        tracemalloc.start()
        try:
            data = await reader.read(4 * 1024 * 1024)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert len(data) == 65536
        assert peak < 128 * 1024


@pytest.mark.parametrize("blocking", [False, True])
async def test_native_file_growth(tmp_path, blocking):
    path = tmp_path / "growing"
    path.write_bytes(b"abc")
    with path.open("rb") as file:
        reader = _files.SyncFileReader(file) if blocking else _files.AsyncFileReader(file)
        with path.open("ab") as out:
            out.write(b"def")
        chunk = reader.read(6) if blocking else await reader.read(6)
        assert chunk == b"abcdef"


async def test_unsupported_completion_retries_same_offset(tmp_path, monkeypatch):
    class Unsupported:
        fd = 123

        def submit(self, fd, offset, size):
            return 0

        def front(self):
            return 0

        def finish(self):
            return None

    monkeypatch.setattr(_files, "_ring", lambda: _files._Queue(Unsupported()))
    path = tmp_path / "input"
    path.write_bytes(b"abcdef")
    with path.open("rb") as file:
        file.seek(2)
        reader = _files.AsyncFileReader(file)
        assert await reader.read(3) == b"cde"
        assert reader.ring is None
        assert file.tell() == 5


async def test_ring_wait_without_fd_watch(monkeypatch):
    class Pending:
        fd = 123

        def front(self):
            return -1

        def finish(self):
            return b"ok"

    def unsupported(*args):
        raise NotImplementedError

    monkeypatch.setattr(asyncio.get_running_loop(), "add_reader", unsupported)
    assert await _files._Queue(Pending()).completion(0) == b"ok"


@pytest.mark.parametrize("failure", ["read", "teardown", None])
async def test_cancel_pending_ring_read(failure):
    import os

    read_fd, write_fd = os.pipe()
    started = asyncio.Event()
    drained = asyncio.Event()
    loop = asyncio.get_running_loop()

    class Pending:
        fd = read_fd

        def front(self):
            if started.is_set():
                return 0
            started.set()
            return -1

        def finish(self):
            loop.call_soon_threadsafe(drained.set)
            if failure == "teardown":
                self.fd = -1
                return None
            if failure == "read":
                raise OSError("read failed while cancelling")
            return b"ok"

    try:
        task = asyncio.create_task(_files._Queue(Pending()).completion(0))
        await started.wait()
        task.cancel()
        os.write(write_fd, b"x")
        with pytest.raises(asyncio.CancelledError):
            await task
        assert drained.is_set()
        assert not loop.remove_reader(read_fd)
    finally:
        os.close(read_fd)
        os.close(write_fd)


async def test_unavailable_ring(monkeypatch):
    class Unavailable:
        fd = -1

    monkeypatch.setattr(_files._core, "FileRing", Unavailable)
    assert _files._ring() is None


async def test_nonblocking_file_without_data_is_not_eof():
    import os

    read_fd, write_fd = os.pipe()
    try:
        os.set_blocking(read_fd, False)
        with os.fdopen(read_fd, "rb", buffering=0) as source:
            with pytest.raises(BlockingIOError):
                _files.SyncFileReader(source).read(16)
            with pytest.raises(BlockingIOError):
                await _files.AsyncFileReader(source).read(16)
    finally:
        os.close(write_fd)


async def test_shared_file_queue(tmp_path):
    from contextlib import ExitStack

    if _files._ring() is None:
        pytest.skip("io_uring unavailable")
    path = tmp_path / "concurrent"
    path.write_bytes(bytes(range(64)) * 4096)
    with ExitStack() as stack:
        files = [stack.enter_context(path.open("rb")) for _ in range(48)]
        readers = [_files.AsyncFileReader(file) for file in files]
        for i, file in enumerate(files):
            file.seek(i)
        chunks = await asyncio.gather(*(reader.read(65536) for reader in readers))
        assert [chunk[0] for chunk in chunks] == list(range(48))
        assert [file.tell() for file in files] == [65536 + i for i in range(48)]
        assert len({reader.ring for reader in readers if reader.ring is not None}) == 1


def test_native_ring_capacity_and_completion_routing(tmp_path):
    ring = _files._core.FileRing()
    if ring.fd < 0:
        pytest.skip("io_uring unavailable")
    import select

    path = tmp_path / "slots"
    path.write_bytes(bytes(range(33)))
    with path.open("rb") as file:
        slots = {ring.submit(file.fileno(), i, 1): i for i in range(32)}
        assert len(slots) == 32 and -1 not in slots
        assert ring.submit(file.fileno(), 32, 1) == -1
        while slots:
            assert select.select([ring.fd], [], [], 2)[0]
            i = slots.pop(ring.front())
            assert ring.finish() == bytes([i])
        assert ring.submit(file.fileno(), 32, 1) >= 0
        assert ring.finish() == b" "


async def test_reverse_completions_do_not_cross_streams(monkeypatch):
    loop = asyncio.get_running_loop()
    callbacks = []
    monkeypatch.setattr(loop, "add_reader", lambda fd, callback: callbacks.append(callback))
    monkeypatch.setattr(loop, "remove_reader", lambda fd: callbacks.pop())
    ready = []

    class Ring:
        fd = 10

        def front(self):
            return ready[0] if ready else -1

        def finish(self):
            return bytes([ready.pop(0)])

    queue = _files._Queue(Ring())
    tasks = [asyncio.create_task(queue.completion(i)) for i in range(3)]
    await asyncio.sleep(0)
    assert len(callbacks) == 1
    tasks[1].cancel()
    ready.extend([2, 1, 0])
    callbacks[0]()
    assert not callbacks
    assert await tasks[0] == bytes([0])
    with pytest.raises(asyncio.CancelledError):
        await tasks[1]
    assert await tasks[2] == bytes([2])


async def test_repeated_cancellation_does_not_cancel_shared_completion():
    future = asyncio.get_running_loop().create_future()
    task = asyncio.create_task(_files._wait(future))
    await asyncio.sleep(0)
    task.cancel()
    await asyncio.sleep(0)
    task.cancel()
    await asyncio.sleep(0)
    assert not future.cancelled()
    future.set_result(b"ok")
    with pytest.raises(asyncio.CancelledError):
        await task


@pytest.mark.skipif(sys.platform != "linux", reason="io_uring is Linux-only")
async def test_reader_reacquires_retired_queue(tmp_path, monkeypatch):
    class Ring:
        fd = 123

        def submit(self, fd, offset, size):
            assert self.fd >= 0
            self.fd = -1
            return -1

    monkeypatch.setattr(_files, "_ring", lambda: _files._Queue(Ring()))
    path = tmp_path / "input"
    path.write_bytes(b"abcd")
    with path.open("rb") as file:
        reader = _files.AsyncFileReader(file)
        assert await reader.read(2) == b"ab"
        first = reader.ring
        assert await reader.read(2) == b"cd"
        assert reader.ring is not first
