"""``request.content``: the cancel-safe body stream, ``can_read_body`` and ``body_exists``."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import threading
from collections.abc import Callable
from typing import Any

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import (
    Application,
    AsyncBodyReader,
    AsyncRequest,
    Response,
    SyncBodyReader,
    SyncRequest,
    json_response,
)
from wirehawk.web._channel import AsyncChannel

CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)


# ------------------------------------------------------------------ fakes
class FakeExchange:
    """A native exchange whose body reads complete when the test says so."""

    response_claimed = False

    def __init__(self, inline: bytes = b"", *, complete: bool = False, content_length: int = -1) -> None:
        self.inline = inline
        self.has_inline_body = bool(inline)
        self.empty_stream = False
        self.body_complete = complete
        self.content_length = content_length
        self.futs: list[asyncio.Future[bytes]] = []
        self.queue: list[bytes] = []  # chunks delivered on the next read, in order

    def take_body(self) -> bytes:
        body, self.inline = self.inline, b""
        return body

    def read(self, bridge: object, fut: asyncio.Future[bytes]) -> None:
        self.futs.append(fut)
        if self.queue:
            fut.get_loop().call_soon(fut.set_result, self.queue.pop(0))

    def read_sync(self) -> bytes:
        return self.queue.pop(0) if self.queue else b""


class FakeBridge:
    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self.loop = loop
        self.native = object()


def areader(ex: FakeExchange) -> AsyncBodyReader:
    return AsyncBodyReader(AsyncChannel(ex, FakeBridge(asyncio.get_running_loop())))  # type: ignore[arg-type]


class FakeSyncChannel:
    def __init__(self, ex: FakeExchange) -> None:
        self.exchange = ex

    def read(self) -> bytes:
        return self.exchange.read_sync()


def sreader(ex: FakeExchange) -> SyncBodyReader:
    return SyncBodyReader(FakeSyncChannel(ex))  # type: ignore[arg-type]


def streamed(*chunks: bytes) -> FakeExchange:
    ex = FakeExchange()
    ex.queue = [*chunks, b""]
    return ex


# ------------------------------------------------------------------ unit: async
async def test_readany_read_readexactly_over_chunks() -> None:
    r = areader(streamed(b"abc", b"defg", b"h"))
    assert r.body_exists and not r.at_eof()
    assert await r.read(2) == b"ab"  # at most n
    assert await r.read(10) == b"c"  # what is buffered, not more
    assert await r.readexactly(3) == b"def"  # across chunks
    assert await r.readany() == b"g"
    assert await r.read(0) == b""
    assert await r.read() == b"h"
    assert await r.readany() == b"" and await r.read() == b"" and await r.read(5) == b""
    assert r.at_eof()


async def test_readexactly_at_end_raises_with_partial() -> None:
    r = areader(streamed(b"ab", b"c"))
    with pytest.raises(asyncio.IncompleteReadError) as exc:
        await r.readexactly(5)
    assert exc.value.partial == b"abc" and exc.value.expected == 5
    assert await r.readexactly(0) == b""
    with pytest.raises(ValueError):
        await r.readexactly(-1)


@pytest.mark.parametrize("size", [1, 2, 3, 5, 7, 64])
async def test_iter_chunked_yields_fixed_sizes(size: int) -> None:
    data = bytes(range(23))
    r = areader(streamed(data[:4], data[4:5], data[5:17], data[17:]))
    chunks = [c async for c in r.iter_chunked(size)]
    assert b"".join(chunks) == data
    assert all(len(c) == size for c in chunks[:-1]) and 0 < len(chunks[-1]) <= size
    with pytest.raises(ValueError):
        [c async for c in r.iter_chunked(0)]


async def test_inline_body_and_iter_any() -> None:
    r = areader(FakeExchange(b"inline body", complete=True, content_length=11))
    assert r.body_exists
    assert await r.readexactly(6) == b"inline"
    assert [c async for c in r.iter_any()] == [b" body"]
    assert r.at_eof() and r.body_exists  # still "exists" once read


@pytest.mark.parametrize(
    ("ex", "exists"),
    [
        (FakeExchange(b"x", complete=True), True),  # inline without Content-Length
        (FakeExchange(complete=True), False),  # no body
        (FakeExchange(complete=True, content_length=0), False),
        (FakeExchange(b"x", complete=True, content_length=1), True),
        (streamed(b""), True),  # chunked: may turn out empty, still "exists" (aiohttp)
    ],
)
async def test_body_exists_and_at_eof(ex: FakeExchange, exists: bool) -> None:
    inline = ex.inline
    r = areader(ex)
    assert r.body_exists is exists
    assert r.at_eof() is not exists
    assert ex.inline == inline


async def test_at_eof_once_content_length_bytes_were_read() -> None:
    ex = streamed(b"abc", b"de")
    ex.content_length = 6
    ex.inline = b"x"  # a first piece taken with the head counts too
    r = areader(ex)
    assert await r.read(1) == b"x" and not r.at_eof()
    assert await r.readexactly(4) == b"abcd" and not r.at_eof()
    assert await r.readany() == b"e"
    assert r.at_eof()  # no read returned b"" yet: the length says it all arrived
    assert await r.readany() == b"" and r.at_eof()
    # Chunked (no Content-Length): only the read that sees the end can tell.
    r = areader(streamed(b"ab"))
    assert await r.read() == b"ab" and r.at_eof()
    r = areader(streamed(b"ab"))
    assert await r.readexactly(2) == b"ab" and not r.at_eof()
    assert await r.readany() == b"" and r.at_eof()
    s = sreader(streamed(b"abc"))
    s._channel.exchange.content_length = 3  # type: ignore[union-attr]
    assert s.readany() == b"abc" and s.at_eof()


async def test_readany_cancelled_by_wait_for_loses_nothing() -> None:
    """The slow-sender guard: ``wait_for(readany(), t)`` times out, data arrives later."""
    ex = FakeExchange()
    r = areader(ex)
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(r.readany(), 0.01)
    assert len(ex.futs) == 1
    ex.futs[0].set_result(b"late")
    assert await asyncio.wait_for(r.readany(), 1) == b"late"
    assert len(ex.futs) == 1  # the pending native read was reused, not repeated
    ex.queue = [b""]
    assert await r.readany() == b""


async def test_result_and_cancel_in_same_tick_keeps_the_chunk() -> None:
    ex = FakeExchange()
    r = areader(ex)
    task = asyncio.ensure_future(r.readany())
    await asyncio.sleep(0)
    ex.futs[0].set_result(b"chunk")
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert await asyncio.wait_for(r.readany(), 1) == b"chunk"


@pytest.mark.parametrize("how", ["readexactly", "read-all", "iter_chunked"])
async def test_cancelled_collecting_read_puts_bytes_back(how: str) -> None:
    ex = FakeExchange()
    r = areader(ex)

    async def collect() -> bytes:
        if how == "readexactly":
            return await r.readexactly(10)
        if how == "read-all":
            return await r.read()
        return b"".join([c async for c in r.iter_chunked(10)])

    task = asyncio.ensure_future(collect())
    await asyncio.sleep(0)
    ex.futs[0].set_result(b"0123")
    await asyncio.sleep(0)
    await asyncio.sleep(0)
    assert len(ex.futs) == 2  # waiting for more
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert not r.at_eof()
    ex.futs[1].set_result(b"456789")
    ex.queue = [b"!", b""]
    assert await r.readexactly(10) == b"0123456789"
    assert await r.read() == b"!"


async def test_read_error_keeps_collected_bytes() -> None:
    ex = FakeExchange()
    r = areader(ex)
    task = asyncio.ensure_future(r.readexactly(4))
    await asyncio.sleep(0)
    ex.futs[0].set_result(b"ab")
    await asyncio.sleep(0)
    await asyncio.sleep(0)
    ex.futs[1].set_exception(OSError("reset"))
    with pytest.raises(OSError, match="reset"):
        await task
    assert await r.readany() == b"ab"


async def test_buffered_reader() -> None:
    r = AsyncBodyReader._buffered(b"kept")
    assert r.body_exists and await r.read(2) == b"ke" and await r.read() == b"pt" and r.at_eof()
    assert not AsyncBodyReader._buffered(b"").body_exists


# ------------------------------------------------------------------ unit: sync
def test_sync_reader() -> None:
    r = sreader(streamed(b"abc", b"defg", b"h"))
    assert r.body_exists
    assert r.read(2) == b"ab"
    assert r.readexactly(3) == b"cde"
    assert list(r.iter_chunked(2)) == [b"fg", b"h"]
    assert r.readany() == b"" and r.at_eof()
    r = sreader(streamed(b"abc"))
    with pytest.raises(asyncio.IncompleteReadError) as exc:
        r.readexactly(4)
    assert exc.value.partial == b"abc"
    r = sreader(FakeExchange(b"xyz", complete=True, content_length=3))
    assert list(r.iter_any()) == [b"xyz"] and r.read() == b""
    with pytest.raises(ValueError):
        list(r.iter_chunked(-1))
    with pytest.raises(ValueError):
        r.readexactly(-2)


def test_sync_reader_error_keeps_collected_bytes() -> None:
    ex = streamed(b"ab")
    ex.queue = [b"ab"]  # then a failing read

    def fail() -> bytes:
        if ex.queue:
            return ex.queue.pop(0)
        raise OSError("reset")

    ex.read_sync = fail  # type: ignore[method-assign]
    r = sreader(ex)
    with pytest.raises(OSError):
        r.read()
    assert r.read(5) == b"ab"


# ------------------------------------------------------------------ server
def make_app() -> Application:
    app = Application()

    def describe(request: Any) -> dict[str, Any]:
        return {"exists": request.body_exists, "can": request.can_read_body}

    @app.route("*", "/a/flags")
    async def a_flags(request: AsyncRequest) -> Response:
        before = describe(request)
        await request.read()
        return json_response({"before": before, "after": describe(request)})

    @app.route("*", "/s/flags")
    def s_flags(request: SyncRequest) -> Response:
        before = describe(request)
        request.read()
        return json_response({"before": before, "after": describe(request)})

    @app.post("/a/exact")
    async def a_exact(request: AsyncRequest) -> Response:
        n = request.content_length or 0
        await request.content.readexactly(n)
        return json_response({"can": request.can_read_body})

    @app.post("/s/exact")
    def s_exact(request: SyncRequest) -> Response:
        request.content.readexactly(request.content_length or 0)
        return json_response({"can": request.can_read_body})

    @app.post("/a/mixed")
    async def a_mixed(request: AsyncRequest) -> Response:
        c = request.content
        head = await c.readexactly(4)
        sizes = [len(x) async for x in c.iter_chunked(1000)]
        try:
            await c.readexactly(1)
            tail = None
        except asyncio.IncompleteReadError as exc:
            tail = exc.partial.decode()
        return json_response({"head": head.decode(), "sizes": sizes, "tail": tail, "read": len(await request.read())})

    @app.post("/s/mixed")
    def s_mixed(request: SyncRequest) -> Response:
        c = request.content
        head = c.readexactly(4)
        sizes = [len(x) for x in c.iter_chunked(1000)]
        try:
            c.readexactly(1)
            tail = None
        except asyncio.IncompleteReadError as exc:
            tail = exc.partial.decode()
        return json_response({"head": head.decode(), "sizes": sizes, "tail": tail, "read": len(request.read())})

    @app.post("/a/head-then-read")
    async def a_head_then_read(request: AsyncRequest) -> Response:
        head = await request.content.read(3)
        rest = await request.read()
        chunks = [len(x) async for x in request.iter_chunks()]  # read() kept the rest: replayed
        return json_response({"head": len(head), "rest": len(rest), "chunks": chunks})

    @app.post("/s/head-then-read")
    def s_head_then_read(request: SyncRequest) -> Response:
        head = request.content.read(3)
        rest = request.read()
        chunks = [len(x) for x in request.iter_chunks()]
        return json_response({"head": len(head), "rest": len(rest), "chunks": chunks})

    @app.post("/a/chunks-then-content")
    async def a_chunks_then_content(request: AsyncRequest) -> Response:
        total = sum([len(x) async for x in request.iter_chunks()])
        return json_response({"total": total, "content": len(await request.content.read())})

    return app


@pytest.mark.parametrize("side", ["a", "s"])
def test_flags_without_and_with_body(serve: Callable[..., Any], side: str) -> None:
    with serve(make_app()) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        got = c.get(f"/{side}/flags").json()
        assert got == {"before": {"exists": False, "can": False}, "after": {"exists": False, "can": False}}
        got = c.post(f"/{side}/flags", content=b"").json()
        assert got["before"] == {"exists": False, "can": False}
        got = c.post(f"/{side}/flags", content=b"x").json()
        assert got == {"before": {"exists": True, "can": True}, "after": {"exists": True, "can": False}}
        got = c.post(f"/{side}/flags", content=os.urandom(1024 * 1024)).json()  # streamed
        assert got == {"before": {"exists": True, "can": True}, "after": {"exists": True, "can": False}}


def chunked_request(
    srv: Any,
    path: str,
    body: bytes,
    piece: int,
    *,
    before_chunk: Callable[[int], None] | None = None,
    ctype: str = "application/octet-stream",
) -> tuple[bytes, bytes]:
    """POST ``body`` with ``Transfer-Encoding: chunked`` in ``piece``-byte chunks (streamed to the
    handler); return the response (head, body)."""
    with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=10) as s:
        s.sendall(
            f"POST {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Type: {ctype}\r\n"
            "Transfer-Encoding: chunked\r\n\r\n".encode()
        )
        for i in range(0, len(body), piece):
            if before_chunk is not None:
                before_chunk(i)
            part = body[i : i + piece]
            s.sendall(b"%x\r\n%s\r\n" % (len(part), part))
        s.sendall(b"0\r\n\r\n")
        out = b""
        while chunk := s.recv(65536):
            out += chunk
    head, _, payload = out.partition(b"\r\n\r\n")
    return head, payload


@pytest.mark.parametrize("side", ["a", "s"])
@pytest.mark.parametrize("size", [4, 2500, 1024 * 1024 + 7])
@pytest.mark.parametrize("chunked", [False, True])
def test_mixed_reads(serve: Callable[..., Any], side: str, size: int, chunked: bool) -> None:
    payload = b"HEAD" + b"x" * (size - 4)
    with serve(make_app()) as srv:
        if chunked:
            head, body = chunked_request(srv, f"/{side}/mixed", payload, 777)
            assert head.startswith(b"HTTP/1.1 200"), head
            got = json.loads(body)
        else:
            with SyncClient(config=CFG, base_url=srv.url()) as c:
                got = c.post(f"/{side}/mixed", content=payload).json()
    rest = size - 4
    expected = [1000] * (rest // 1000) + ([rest % 1000] if rest % 1000 else [])
    assert got == {"head": "HEAD", "sizes": expected, "tail": "", "read": 0}


@pytest.mark.parametrize("side", ["a", "s"])
@pytest.mark.parametrize("size", [10, 600 * 1024])
def test_read_returns_the_rest_and_is_kept(serve: Callable[..., Any], side: str, size: int) -> None:
    with serve(make_app()) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        got = c.post(f"/{side}/head-then-read", content=os.urandom(size)).json()
        assert got == {"head": 3, "rest": size - 3, "chunks": [size - 3]}
        got = c.post("/a/chunks-then-content", content=os.urandom(size)).json()
        assert got == {"total": size, "content": 0}


def test_readany_under_wait_for_keeps_every_byte(serve: Callable[..., Any]) -> None:
    """A trickling sender: many wait_for timeouts between chunks, no byte lost."""
    body = b"0123456789abcdefghij"
    piece = 4
    app = Application()
    # Release each chunk only after the handler timed out at that byte offset.
    # A fixed sender delay can expire before the handler even starts.
    waiting = {i: threading.Event() for i in range(0, len(body), piece)}

    def wait_for_timeout(offset: int) -> None:
        assert waiting[offset].wait(2), f"no read timeout at byte {offset}"

    @app.post("/a/slowloris")
    async def a_slowloris(request: AsyncRequest) -> Response:
        """socialhome's progress guard: readany() under wait_for, timeouts tolerated."""
        buf = bytearray()
        timeouts = 0
        while True:
            try:
                chunk = await asyncio.wait_for(request.content.readany(), 0.05)
            except TimeoutError:
                if len(buf) in waiting:
                    waiting[len(buf)].set()
                timeouts += 1
                if timeouts > 200:
                    return Response(status=408)
                continue
            if not chunk:
                break
            buf += chunk
        return json_response({"len": len(buf), "timeouts": timeouts, "body": buf.decode()})

    with serve(app) as srv:
        head, payload = chunked_request(srv, "/a/slowloris", body, piece, before_chunk=wait_for_timeout)
    assert head.startswith(b"HTTP/1.1 200"), head
    got = json.loads(payload)
    assert got["body"] == body.decode() and got["timeouts"] >= len(waiting)


def test_sync_content_from_threads(serve: Callable[..., Any]) -> None:
    """Concurrent blocking handlers each read their own body."""
    payloads = [b"HEAD" + os.urandom(300 * 1024 - 4) for _ in range(4)]
    results: list[Any] = [None] * len(payloads)
    with serve(make_app()) as srv:

        def send(i: int) -> None:
            with SyncClient(config=CFG, base_url=srv.url()) as c:
                results[i] = c.post("/s/mixed", content=payloads[i]).json()

        threads = [threading.Thread(target=send, args=(i,)) for i in range(len(payloads))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    assert all(r["tail"] == "" and sum(r["sizes"]) == 300 * 1024 - 4 for r in results)


@pytest.mark.parametrize("side", ["a", "s"])
def test_over_http2(serve: Callable[..., Any], pki: Any, side: str) -> None:
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http_version=HTTPVersion.HTTP_2)
    with serve(make_app(), tls=pki.server_tls()) as srv, SyncClient(config=cfg) as c:
        got = c.get(srv.url() + f"/{side}/flags").json()
        assert got["before"] == {"exists": False, "can": False}
        for size in (10, 1024 * 1024):  # inline, streamed
            got = c.post(srv.url() + f"/{side}/flags", content=b"x" * size).json()
            assert got == {"before": {"exists": True, "can": True}, "after": {"exists": True, "can": False}}
            got = c.post(srv.url() + f"/{side}/mixed", content=b"HEAD" + b"y" * (size - 4)).json()
            assert got["head"] == "HEAD" and sum(got["sizes"]) == size - 4 and got["tail"] == ""


@pytest.mark.parametrize("side", ["a", "s"])
def test_can_read_body_is_false_after_content_length_bytes(serve: Callable[..., Any], side: str) -> None:
    with serve(make_app()) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        for size in (10, 1024 * 1024 + 3):  # inline, streamed
            assert c.post(f"/{side}/exact", content=os.urandom(size)).json() == {"can": False}


@pytest.mark.parametrize("reader", [areader, sreader])
async def test_streamed_zero_length_before_read(reader):
    ex = FakeExchange(content_length=0)
    body = reader(ex)
    assert body.at_eof()
    assert not ex.futs
