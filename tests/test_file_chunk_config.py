import pytest
from wirehawk import _files
from wirehawk.client import ClientConfig, SyncClient
from wirehawk.web import Application, ExecutionMode, FileResponse, ServerConfig, StaticFiles
from wirehawk.web._channel import AsyncChannel, SyncChannel


@pytest.mark.parametrize("size", [0, -1, True, 1.5])
def test_invalid_file_chunk_size(size, tmp_path):
    for config in (ClientConfig, ServerConfig):
        with pytest.raises(ValueError, match="file_chunk_size"):
            config(file_chunk_size=size)
    for response in (FileResponse, StaticFiles):
        with pytest.raises(ValueError, match="chunk_size"):
            response(tmp_path, chunk_size=size)


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_server_chunk_size(serve, tmp_path, mode, monkeypatch):
    path = tmp_path / "data"
    data = b"x" * (256 * 1024 + 7)
    path.write_bytes(data)
    (tmp_path / "small").write_bytes(data[:65537])
    app = Application()
    app.add_static("/files", tmp_path)
    app.add_static("/override", tmp_path, chunk_size=128 * 1024)

    @app.get("/")
    def file(request):
        return FileResponse(path)

    reads = []
    sync_read = _files.SyncFileReader.read
    async_read = _files.AsyncFileReader.read

    def track_sync(self, size):
        reads.append(size)
        return sync_read(self, size)

    async def track_async(self, size):
        reads.append(size)
        return await async_read(self, size)

    # Connections send files natively: follow the path of a response with another framing.
    monkeypatch.setattr(AsyncChannel, "can_send_file", False)
    monkeypatch.setattr(SyncChannel, "can_send_file", False)
    monkeypatch.setattr(_files.SyncFileReader, "read", track_sync)
    monkeypatch.setattr(_files.AsyncFileReader, "read", track_async)
    with serve(app, mode=mode, file_chunk_size=65536) as srv, SyncClient(trust_env=False) as client:
        for route, size in [("/", 65536), ("/files/data", 65536), ("/override/data", 131072)]:
            reads.clear()
            assert client.get(srv.url().rstrip("/") + route).content == data
            assert reads == [size] * (262144 // size) + [7]
        reads.clear()
        assert client.get(srv.url().rstrip("/") + "/files/small").content == data[:65537]
        assert reads == [65536, 1]


def test_default_chunk_sizes():
    assert ClientConfig().file_chunk_size == ServerConfig().file_chunk_size == 1024 * 1024
