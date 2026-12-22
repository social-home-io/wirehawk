import asyncio

import pytest
from wirehawk import InvalidRequestError, WebSocketHandshakeError
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import Application, Response, ServerTimeouts

CFG = ClientConfig(trust_env=False)


@pytest.fixture
def peer(serve):
    app = Application()

    @app.post("/")
    async def echo(request):
        return Response(body=await request.read(), reason="Fine")

    @app.get("/no")
    async def refuse(request):
        return Response(status=403, reason="Space Banned", headers={"Retry-After": "3"}, body=b"no")

    @app.websocket("/ws")
    async def socket(request):
        ws = await request.websocket()
        async for _ in ws:
            pass

    with serve(app, timeouts=ServerTimeouts(shutdown_grace=0.3)) as srv:
        yield srv.url()


def check_error(exc):
    assert exc.value.status_code == 403
    assert exc.value.headers["retry-after"] == "3"
    assert exc.value.body == b"no"


def test_sync_metadata(peer):
    with SyncClient(CFG) as c:
        assert c.get(peer + "/no").reason_phrase == "Space Banned"
        with pytest.raises(WebSocketHandshakeError) as exc:
            c.websocket(peer + "/no")
        check_error(exc)


async def test_async_metadata(peer):
    async with AsyncClient(CFG) as c:
        assert (await c.get(peer + "/no")).reason_phrase == "Space Banned"
        with pytest.raises(WebSocketHandshakeError) as exc:
            await c.websocket(peer + "/no")
        check_error(exc)


def test_sync_close(peer):
    with SyncClient(CFG) as c:
        ws = c.websocket(peer + "/ws")
    assert ws.closed


async def test_async_close(peer):
    async with AsyncClient(CFG) as c:
        ws = await c.websocket(peer + "/ws")
    assert ws.closed


@pytest.mark.parametrize("size", [None, 2, 1, 3])
def test_sync_upload(peer, size):
    with SyncClient(CFG) as c:
        headers = {} if size is None else {"Content-Length": str(size)}
        data = iter([b"a", b"", b"b"])
        if size in (1, 3):
            with pytest.raises(InvalidRequestError, match="Content-Length"):
                c.post(peer, content=data, headers=headers)
        else:
            assert c.post(peer, content=data, headers=headers).content == b"ab"


async def test_async_upload(peer):
    async def chunks():
        yield b"a"
        await asyncio.sleep(0)
        yield b"b"

    async with AsyncClient(CFG) as c:
        assert (await c.post(peer, content=chunks())).content == b"ab"


@pytest.mark.parametrize("version", [HTTPVersion.HTTP_2, HTTPVersion.HTTP_3])
@pytest.mark.parametrize("known", [False, True])
async def test_mux_upload(serve, pki, version, known):
    app = Application()

    @app.post("/")
    async def echo(request):
        return Response(body=await request.read())

    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=True, http_version=version)
    payload = b"x" * 180000
    headers = {"Content-Length": str(len(payload) + 2)} if known else {}
    with serve(app, tls=pki.server_tls(), http3=True) as srv:
        async with AsyncClient(cfg) as c:
            r = await c.post(srv.url(host="localhost"), content=iter([b"a", payload, b"b"]), headers=headers)
            assert r.content == b"a" + payload + b"b"
            assert r.http_version == f"HTTP/{version.value}"


async def test_abort_upload(peer):
    started = asyncio.Event()

    async def chunks():
        yield b"a"
        started.set()
        await asyncio.Event().wait()

    async with AsyncClient(CFG) as c:
        task = asyncio.create_task(c.post(peer, content=chunks()))
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert (await c.post(peer, content=b"again")).content == b"again"


async def test_failed_upload(peer):
    async def chunks():
        yield b"a"
        raise LookupError("producer")

    async with AsyncClient(CFG) as c:
        with pytest.raises(LookupError, match="producer"):
            await c.post(peer, content=chunks())
        with pytest.raises(TypeError, match="chunks"):
            await c.post(peer, content=iter(["oops"]))


@pytest.mark.parametrize("length", ["0", "1"])
async def test_exact_boundary_overrun(peer, length):
    async def chunks():
        if length == "1":
            yield b"x"
        await asyncio.sleep(0.05)
        yield b"extra"

    async with AsyncClient(CFG) as c:
        with pytest.raises(InvalidRequestError, match="Content-Length"):
            await c.post(peer, headers={"Content-Length": length}, content=chunks())


async def test_redirect_upload(serve):
    app = Application()

    @app.post("/")
    async def redirect(request):
        await request.read()
        return Response(status=307, headers={"Location": "/again"})

    with serve(app) as srv:
        async with AsyncClient(CFG) as c:
            with pytest.raises(InvalidRequestError, match="replay"):
                await c.post(srv.url(), content=iter([b"a"]), follow_redirects=True)


def test_refusal_cap(serve):
    app = Application()

    @app.get("/")
    async def refuse(request):
        return Response(status=503, body=b"x" * 70000)

    with serve(app) as srv, SyncClient(CFG) as c:
        with pytest.raises(WebSocketHandshakeError) as exc:
            c.websocket(srv.url())
        assert exc.value.body == b"x" * 16384


def test_bad_length(peer):
    with SyncClient(CFG) as c:
        with pytest.raises(InvalidRequestError, match="Content-Length"):
            c.post(peer, content=iter([b"a"]), headers={"Content-Length": "-1"})


def test_client_owns_socket_until_close(serve):
    import threading

    app = Application()
    closed = threading.Event()
    seen = []

    @app.websocket("/")
    async def handler(request):
        ws = await request.websocket()
        msg = await ws.receive()
        seen.append(msg.close_code)
        closed.set()

    with serve(app, timeouts=ServerTimeouts(shutdown_grace=0.2)) as srv:
        with SyncClient(CFG) as c:
            c.websocket(srv.url())
        assert closed.wait(1)
        assert seen == [1001]


async def test_response_head_during_upload():
    sent = asyncio.Event()

    async def peer(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n")
            await writer.drain()
            sent.set()
            if await reader.readuntil(b"0\r\n\r\n") != b"1\r\na\r\n1\r\nb\r\n0\r\n\r\n":
                return
            writer.write(b"ok")
            await writer.drain()
        finally:
            writer.close()

    async def chunks():
        yield b"a"
        await sent.wait()
        await asyncio.sleep(0.05)
        yield b"b"

    async with await asyncio.start_server(peer, "127.0.0.1", 0) as server, AsyncClient(CFG) as c:
        url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}/"
        async with c.stream("POST", url, content=chunks(), timeout=1) as response:
            assert await response.read() == b"ok"


def test_wrong_form_before_dial():
    async def chunks():
        yield b""

    with SyncClient(CFG) as c, pytest.raises(TypeError, match="AsyncClient"):
        c.post("http://127.0.0.1:1/", content=chunks())


@pytest.mark.parametrize("async_client", [True, False])
async def test_connect_retry_before_first_chunk(peer, async_client):
    from wirehawk.client import RetryConfig

    attempts = []

    def resolve(host, port):
        attempts.append(host)
        if len(attempts) == 1:
            raise OSError("retry")
        return ["127.0.0.1"]

    cfg = ClientConfig(trust_env=False, resolver=resolve, retries=RetryConfig(connect_retries=1, backoff_factor=0))
    url = peer.replace("127.0.0.1", "example.test")
    body = iter([b"a"])
    if async_client:
        async with AsyncClient(cfg) as ac:
            assert (await ac.post(url, content=body)).content == b"a"
    else:
        with SyncClient(cfg) as sc:
            assert sc.post(url, content=body).content == b"a"
    assert len(attempts) == 2


def test_close_on_new_loop(peer):
    client = AsyncClient(CFG)
    ws = asyncio.run(client.websocket(peer + "/ws"))
    asyncio.run(client.close())
    assert ws.closed


@pytest.mark.parametrize("version", [HTTPVersion.HTTP_2, HTTPVersion.HTTP_3])
async def test_early_response_stops_upload_and_releases_stream(serve, pki, version):
    app = Application()

    @app.post("/")
    async def reject(request):
        await request.content.readexactly(1)
        return Response(status=413)

    @app.get("/")
    async def again(request):
        return Response(body=b"ok")

    stopped = asyncio.Event()

    async def chunks():
        try:
            yield b"a"
            await asyncio.Event().wait()
        finally:
            stopped.set()

    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=True, http_version=version)
    with serve(app, tls=pki.server_tls(), http3=True, timeouts=ServerTimeouts(shutdown_grace=0.3)) as srv:
        base = srv.url(host="localhost")
        async with AsyncClient(cfg) as client:
            assert (await client.post(base, content=chunks(), timeout=2)).status_code == 413
            assert stopped.is_set()
            assert (await client.get(base)).content == b"ok"


async def test_http3_waiting_for_producer_only_uses_total_timeout(serve, pki):
    from wirehawk.client import Timeout

    app = Application()

    @app.post("/")
    async def echo(request):
        return Response(body=await request.read())

    async def chunks():
        yield b"a"
        # The next pull follows the ACK. Pause longer than both phase budgets combined.
        await asyncio.sleep(0.8)
        yield b"b"

    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=True, http_version=HTTPVersion.HTTP_3)
    with serve(app, tls=pki.server_tls(), http3=True, timeouts=ServerTimeouts(shutdown_grace=0.3)) as srv:
        async with AsyncClient(cfg) as client:
            timeout = Timeout(read=0.25, write=0.25, total=5)
            response = await client.post(srv.url(host="localhost"), content=chunks(), timeout=timeout)
            assert response.content == b"ab"


@pytest.mark.parametrize("use_async", [False, True])
@pytest.mark.parametrize("kind", ["raw", "named", "spooled"])
@pytest.mark.parametrize("chunk_size", [65536, 256 * 1024])
async def test_file_upload_reads_bounded_chunks(peer, tmp_path, use_async, kind, monkeypatch, chunk_size):
    import io
    import tempfile
    import threading
    from functools import partial

    path = tmp_path / "data"
    payload = b"x" * (512 * 1024 + 17)
    path.write_bytes(payload)
    reads = []
    caller = threading.get_ident()

    factory = {
        "raw": partial(io.FileIO, path, "rb"),
        "named": tempfile.NamedTemporaryFile,
        "spooled": partial(tempfile.SpooledTemporaryFile, max_size=1024),
    }[kind]
    with factory() as file:
        if kind != "raw":
            file.write(payload)
        read = file.read

        def tracked_read(size=-1):
            reads.append((size, threading.get_ident()))
            return read(size)

        monkeypatch.setattr(file, "read", tracked_read)
        file.seek(3)
        if use_async:
            async with AsyncClient(ClientConfig(trust_env=False, file_chunk_size=chunk_size)) as ac:
                response = await ac.post(peer, content=file)
        else:
            with SyncClient(ClientConfig(trust_env=False, file_chunk_size=chunk_size)) as sc:
                response = sc.post(peer, content=file)
        assert response.content == payload[3:]
        assert not file.closed and file.tell() == len(payload)
    assert [size for size, _ in reads] == [chunk_size] * (len(payload) // chunk_size + 2)
    assert all((thread != caller) == use_async for _, thread in reads)


async def test_cancel_file_upload_waits_for_read(peer):
    import io
    import threading

    entered = asyncio.Event()
    loop = asyncio.get_running_loop()
    release = threading.Event()

    class File(io.BytesIO):
        def read(self, size=-1):
            loop.call_soon_threadsafe(entered.set)
            assert release.wait(3)
            return super().read(size)

    async with AsyncClient(CFG) as c:
        with File(b"hello") as file:
            task = asyncio.create_task(c.post(peer, content=file))
            try:
                await asyncio.wait_for(entered.wait(), 1)
                task.cancel()
                done, _ = await asyncio.wait([task], timeout=0.05)
                assert not done
            finally:
                release.set()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert not file.closed and file.tell() == 5


@pytest.mark.parametrize("use_async", [False, True])
async def test_text_upload_requires_binary_mode(tmp_path, use_async):
    url = "http://127.0.0.1:1/"
    with (tmp_path / "example").open("w+") as file, pytest.raises(TypeError, match="rb"):
        if use_async:
            async with AsyncClient(CFG) as ac:
                await ac.post(url, content=file)
        else:
            with SyncClient(CFG) as sc:
                sc.post(url, content=file)
