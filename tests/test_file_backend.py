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
        if not native or sys.platform != "linux":
            assert reader.ring is None


async def test_unsupported_file_operation(tmp_path, monkeypatch):
    class Unsupported:
        def submit(self, fd, offset, size):
            return False

    monkeypatch.setattr(_files, "_ring", Unsupported)
    path = tmp_path / "input"
    path.write_bytes(b"abcdefgh")
    with path.open("rb") as f:
        reader = _files.AsyncFileReader(f)
        assert await reader.read(4) == b"abcd"
        assert reader.ring is None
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
        if reader.ring is None:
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
        def submit(self, fd, offset, size):
            return True

        def ready(self):
            return True

        def finish(self):
            return None

    monkeypatch.setattr(_files, "_ring", Unsupported)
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

        def ready(self):
            return False

        def finish(self):
            return b"ok"

    def unsupported(*args):
        raise NotImplementedError

    monkeypatch.setattr(asyncio.get_running_loop(), "add_reader", unsupported)
    assert await _files._completion(Pending()) == b"ok"


@pytest.mark.parametrize("failure", ["read", "teardown", None])
async def test_cancel_pending_ring_read(failure):
    import os

    read_fd, write_fd = os.pipe()
    started = asyncio.Event()
    drained = asyncio.Event()
    loop = asyncio.get_running_loop()

    class Pending:
        fd = read_fd

        def ready(self):
            started.set()
            return False

        def finish(self):
            loop.call_soon_threadsafe(drained.set)
            if failure == "teardown":
                self.fd = -1
                return None
            if failure == "read":
                raise OSError("read failed while cancelling")
            return b"ok"

    try:
        task = asyncio.create_task(_files._completion(Pending()))
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert drained.is_set()
        assert not loop.remove_reader(read_fd)
    finally:
        os.close(read_fd)
        os.close(write_fd)


def test_unavailable_ring(monkeypatch):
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


@pytest.mark.skipif(sys.platform != "linux", reason="io_uring is Linux-only")
def test_sync_ring_uses_logical_offset_and_retries_rejected_read(tmp_path, monkeypatch):
    calls = []

    class Ring:
        def submit(self, fd, offset, size):
            calls.append((fd, offset, size))
            return True

        def finish(self):
            return b"bc" if len(calls) == 1 else None

    monkeypatch.setattr(_files, "_ring", Ring)
    path = tmp_path / "input"
    path.write_bytes(b"abcdef")
    with path.open("rb") as file:
        assert file.read(1) == b"a"
        reader = _files.SyncFileReader(file)
        assert reader.read(2) == b"bc"
        assert file.tell() == 3
        assert reader.read(2) == b"de"
        assert reader.ring is None
        assert reader.read(2) == b"f"
        assert calls == [(file.fileno(), 1, 2), (file.fileno(), 3, 2)]
