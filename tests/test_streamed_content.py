"""``StreamResponse(content=...)``, ``EventSourceResponse`` and ``write()``: chunks are handed over a few at a time.

The server doesn't wait for each chunk to be written. What the application and
the client can tell stays as if it did: order and content, what an abort or an
error leaves on the wire, which error is raised and logged, and when content is
stopped. Only how far fast content runs ahead of a slow client is new, and
bounded.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import queue
import socket
import subprocess
import sys
import threading
import time
from collections.abc import AsyncIterator, Callable, Iterator
from typing import Any

import h2.config
import h2.connection
import h2.events
import h2.settings
import pytest
from wirehawk.client import ClientConfig, HTTPVersion, Limits, SyncClient
from wirehawk.exceptions import ConnectionClosedError, InvalidRequestError, WirehawkError
from wirehawk.testing import make_mocked_async_request, make_mocked_sync_request
from wirehawk.web import (
    AccessLogConfig,
    Application,
    AsyncRequest,
    AsyncStreamResponse,
    ClientDisconnect,
    EventSourceResponse,
    ExecutionMode,
    Request,
    ServerTimeouts,
    StreamResponse,
    SyncRequest,
    SyncStreamResponse,
    _channel,
)

WINDOW_BYTES = 64 * 1024  # Exchange::kAheadBytes
WINDOW_CHUNKS = 16  # Exchange::kAheadChunks

#: Async generator, generator in an ``async def`` handler, ``def`` handler, threaded mode.
FORMS = ["agen", "gen", "def", "threaded"]
VERSIONS = ["h1", "h2", "h3"]


@pytest.fixture(params=FORMS)
def form(request: pytest.FixtureRequest) -> str:
    return str(request.param)


@pytest.fixture
def always_ahead(monkeypatch: pytest.MonkeyPatch) -> None:
    """As many chunks ahead as the window allows, however slow this machine is."""
    monkeypatch.setattr(_channel, "_AHEAD_SECONDS", 3600.0)


def mode(form: str) -> ExecutionMode:
    return ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO


def add(
    app: Application,
    form: str,
    path: str,
    chunks: Callable[[Request], Iterator[Any]],
    respond: Callable[[Any], StreamResponse] = lambda content: StreamResponse(content=content),
) -> None:
    """Route ``path`` to ``respond(chunks(request))`` in one form."""
    if form in ("def", "threaded"):

        def handler(request: SyncRequest) -> StreamResponse:
            return respond(chunks(request))

        app.get(path)(handler)
        return

    async def agen(request: AsyncRequest) -> AsyncIterator[Any]:
        for chunk in chunks(request):
            yield chunk

    async def ahandler(request: AsyncRequest) -> StreamResponse:
        return respond(agen(request) if form == "agen" else chunks(request))

    app.get(path)(ahandler)


def start(serve, pki, app: Application, form: str, version: str = "h1", **config: Any):
    h3 = version == "h3"
    config.setdefault("access_log", AccessLogConfig(enabled=True))
    return serve(app, tls=pki.server_tls() if h3 else None, http3=h3, mode=mode(form), **config)


def client(pki, version: str) -> SyncClient:
    versions = {"h1": HTTPVersion.HTTP_1_1, "h2": HTTPVersion.HTTP_2, "h3": HTTPVersion.HTTP_3}
    return SyncClient(
        config=ClientConfig(
            trust_env=False, tls=pki.client_tls(), http3=version == "h3", http_version=versions[version]
        )
    )


class RawH1:
    """One request on a socket. The client reads only when told to."""

    def __init__(self, srv, path: str, method: str = "GET") -> None:
        address = srv.server.addresses[0]
        self.sock = socket.create_connection((address.host, address.port), timeout=10)
        self.sock.sendall(f"{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())

    def body(self) -> bytes:
        """The body, until the connection ends. Of a chunked one, what arrived in complete chunks."""
        out = b""
        try:
            while data := self.sock.recv(65536):
                out += data
        except ConnectionResetError:
            pass
        head, _, rest = out.partition(b"\r\n\r\n")
        if b"transfer-encoding: chunked" not in head.lower():
            return rest
        data = b""
        while rest:
            size, _, rest = rest.partition(b"\r\n")
            n = int(size or b"0", 16)
            if n == 0 or len(rest) < n + 2:
                break
            data, rest = data + rest[:n], rest[n + 2 :]
        return data

    def skip(self) -> None:
        """Nothing to read: ``leave()`` closed the socket."""

    def leave(self) -> None:
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
        self.sock.close()  # RST: the server's next write fails


class RawH2:
    """One request on an HTTP/2 connection. ``window``: how much of the body the client takes unasked."""

    def __init__(self, srv, path: str, method: str = "GET", window: int = 1 << 24) -> None:
        address = srv.server.addresses[0]
        self.sock = socket.create_connection((address.host, address.port), timeout=10)
        self.conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
        self.conn.initiate_connection()
        self.conn.update_settings({h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: window})
        self.conn.increment_flow_control_window((1 << 24) - 65535)
        head = [(":method", method), (":path", path), (":scheme", "http"), (":authority", "x")]
        self.conn.send_headers(1, head, end_stream=True)
        self.sock.sendall(self.conn.data_to_send())
        self.data = b""
        self.ended = False

    def body(self) -> bytes:
        """The body, until the stream ends or is reset."""
        over = False
        while not over and (data := self.sock.recv(65536)):
            for event in self.conn.receive_data(data):
                if isinstance(event, h2.events.DataReceived):
                    self.data += event.data
                elif isinstance(event, h2.events.StreamEnded | h2.events.StreamReset):
                    self.ended = isinstance(event, h2.events.StreamEnded)
                    over = True
            self.sock.sendall(self.conn.data_to_send())
        return self.data

    def skip(self) -> None:
        """Take what is there off the connection, without a look at it."""
        self.sock.settimeout(0)
        with contextlib.suppress(BlockingIOError):
            self.sock.recv(1 << 20)

    def leave(self) -> None:
        """Reset the stream. The connection stays, and the server's output for it still wants to be read."""
        self.conn.reset_stream(1)
        self.sock.sendall(self.conn.data_to_send())


RAW: dict[str, Any] = {"h1": RawH1, "h2": RawH2}


@pytest.fixture(params=list(RAW))
def raw(request: pytest.FixtureRequest) -> Any:
    return RAW[request.param]


def eventually(cond: Callable[[], bool], seconds: float = 10) -> bool:
    deadline = time.monotonic() + seconds
    while not cond() and time.monotonic() < deadline:
        time.sleep(0.005)
    return cond()


def stable(count: Callable[[], int], quiet: float = 0.3) -> int:
    """``count()`` once it stops changing."""
    last, since = count(), time.monotonic()
    while time.monotonic() - since < quiet:
        time.sleep(0.01)
        if (now := count()) != last:
            last, since = now, time.monotonic()
    return last


def server_lines(caplog: pytest.LogCaptureFixture, level: int = logging.WARNING) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.name.startswith("wirehawk") and r.levelno >= level]


def logged_error(caplog: pytest.LogCaptureFixture) -> BaseException | None:
    """What the server logged as the handler's error."""
    error = next(r for r in caplog.records if r.levelno >= logging.ERROR).exc_info
    return error[1] if error is not None else None


# --------------------------------------------------------- order and content
@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.usefixtures("always_ahead")
def test_every_chunk_arrives_in_order(serve, pki, form, version):
    sizes = [1, 0, 5000, WINDOW_BYTES + 1, 7, 300_000, *[3] * 100, WINDOW_BYTES, WINDOW_BYTES, 2]
    parts = [bytes([65 + i % 26]) * n for i, n in enumerate(sizes)]
    app = Application()
    add(app, form, "/", lambda request: iter(parts))
    add(app, form, "/text", lambda request: iter(["é", "", "x" * 5000]))
    with start(serve, pki, app, form, version) as srv, client(pki, version) as c:
        url = srv.url(host="localhost")
        assert c.get(url + "/").content == b"".join(parts)
        assert c.get(url + "/text").text == "é" + "x" * 5000


@pytest.mark.usefixtures("always_ahead")
def test_content_may_reuse_its_buffer(serve, pki, form):
    """The content goes on before its last chunk is written, so a mutable chunk is copied."""

    def chunks(request: Request) -> Iterator[Any]:
        buffer = bytearray(6000)
        for i in range(12):
            buffer[:] = bytes([65 + i]) * 6000
            yield memoryview(buffer) if i % 2 else buffer

    app = Application()
    add(app, form, "/", chunks)
    with start(serve, pki, app, form) as srv, client(pki, "h1") as c:
        assert c.get(srv.url() + "/").content == b"".join(bytes([65 + i]) * 6000 for i in range(12))


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.usefixtures("always_ahead")
def test_a_chunk_is_sent_at_once(serve, pki, form, version):
    """Each event reaches the client while the content is held back: nothing waits for a later chunk."""
    release: queue.Queue[None] = queue.Queue()

    def events(request: Request) -> Iterator[str]:
        for i in range(5):
            yield f"event {i}"
            release.get(timeout=10)

    app = Application()
    add(app, form, "/", events, EventSourceResponse)
    with start(serve, pki, app, form, version) as srv, client(pki, version) as c:
        with c.stream("GET", srv.url(host="localhost") + "/") as response:
            got = b""
            body = response.iter_bytes()
            for i in range(5):
                while not got.endswith(b"data: event %d\n\n" % i):
                    got += next(body)
                release.put(None)
            assert list(body) == []


@pytest.mark.usefixtures("always_ahead")
def test_responses_without_a_body(serve, pki, caplog, form, raw):
    """HEAD and 204: nothing of the content is sent, and it is closed (over HTTP/2 at the first chunk)."""
    closed: list[str] = []

    def chunks(request: Request) -> Iterator[bytes]:
        try:
            for _ in range(40):
                yield b"x" * 5000
        finally:
            closed.append(request.path)

    app = Application()
    add(app, form, "/head", chunks)
    add(app, form, "/empty", chunks, lambda content: StreamResponse(status=204, content=content))
    with start(serve, pki, app, form) as srv:
        assert raw(srv, "/head", method="HEAD").body() == b""
        assert eventually(lambda: closed == ["/head"])
        assert raw(srv, "/empty").body() == b""
        assert eventually(lambda: closed == ["/head", "/empty"])
    assert server_lines(caplog) == []


# ------------------------------------------------------- a client that is slow
@pytest.mark.parametrize(
    ("size", "ahead"),
    [(10, WINDOW_CHUNKS), (10_000, WINDOW_BYTES // 10_000), (WINDOW_BYTES, 1), (WINDOW_BYTES + 1, 0)],
)
@pytest.mark.usefixtures("always_ahead")
def test_a_stalled_client_bounds_what_is_handed_over(serve, pki, caplog, form, size, ahead):
    """The window, and the one chunk that is waited for. Then the write timeout ends the response."""
    caplog.set_level(logging.DEBUG)
    taken: list[int] = []
    closed = threading.Event()

    def chunks(request: Request) -> Iterator[bytes]:
        try:
            while True:
                taken.append(size)
                yield b"x" * size
        finally:
            closed.set()

    app = Application()
    add(app, form, "/", chunks)
    with start(serve, pki, app, form, timeouts=ServerTimeouts(write=2.0)) as srv:
        stalled = RawH2(srv, "/", window=0)  # takes not one byte of the body
        assert eventually(lambda: len(taken) == ahead + 1)
        assert stable(lambda: len(taken)) == ahead + 1
        assert not closed.is_set()
        assert closed.wait(10)
        assert len(taken) == ahead + 1
        assert eventually(lambda: "Aborted GET /: response write timeout" in server_lines(caplog, logging.DEBUG))
        stalled.sock.close()
    assert server_lines(caplog) == []


def add_writer(app: Application, kind: str, chunks: Callable[[], Iterator[bytes]], log: list[object]) -> None:
    """Route ``/`` to a handler that writes ``chunks()`` by hand and logs each call that returned or failed."""

    async def stream(request: AsyncRequest) -> StreamResponse:
        response = AsyncStreamResponse()
        await response.prepare(request)
        try:
            for i, chunk in enumerate(chunks()):
                await response.write(chunk)
                log.append(i)
            await response.write_eof()
            log.append("eof")
        except ConnectionClosedError:
            log.append("closed")
            raise
        return response

    def sync_stream(request: SyncRequest) -> StreamResponse:
        response = SyncStreamResponse()
        response.prepare(request)
        try:
            for i, chunk in enumerate(chunks()):
                response.write(chunk)
                log.append(i)
            response.write_eof()
            log.append("eof")
        except ConnectionClosedError:
            log.append("closed")
            raise
        return response

    app.get("/")(stream if kind == "async" else sync_stream)


@pytest.mark.parametrize("kind", ["async", "sync", "threaded"])
@pytest.mark.parametrize(
    ("size", "ahead"), [(1, WINDOW_CHUNKS), (10_000, WINDOW_BYTES // 10_000), (WINDOW_BYTES + 1, 0)]
)
@pytest.mark.usefixtures("always_ahead")
def test_write_has_the_window_of_content(serve, pki, kind, size, ahead):
    """Small chunks don't wait, a stalled client still does hold the handler back, and it learns of the failure."""
    log: list[object] = []
    app = Application()
    add_writer(app, kind, lambda: (b"x" * size for _ in range(WINDOW_CHUNKS * 2)), log)
    with start(serve, pki, app, kind if kind == "threaded" else "agen", timeouts=ServerTimeouts(write=1.0)) as srv:
        stalled = RawH2(srv, "/", window=0)  # takes not one byte of the body
        assert eventually(lambda: len(log) == ahead)
        assert stable(lambda: len(log)) == ahead
        stalled.body()  # ends with the write timeout
        assert eventually(lambda: log[-1:] == ["closed"])
        assert log == [*range(ahead), "closed"]


@pytest.mark.parametrize("kind", ["async", "sync", "threaded"])
@pytest.mark.usefixtures("always_ahead")
def test_write_eof_reports_a_chunk_that_was_not_sent(serve, pki, kind):
    """No write() follows to raise the error."""
    log: list[object] = []
    app = Application()
    add_writer(app, kind, lambda: iter([b"x"] * 3), log)
    with start(serve, pki, app, kind if kind == "threaded" else "agen", timeouts=ServerTimeouts(write=1.0)) as srv:
        RawH2(srv, "/", window=0).body()
        assert eventually(lambda: log[-1:] == ["closed"])
        assert log == [0, 1, 2, "closed"]
        log.clear()
        assert RawH2(srv, "/").body() == b"xxx"
        # The client has the end of the body before write_eof() returns to the handler.
        assert eventually(lambda: log[-1:] == ["eof"])
        assert log == [0, 1, 2, "eof"]


@pytest.mark.parametrize("kind", ["async", "sync", "threaded"])
def test_slow_writes_wait_for_their_chunk(serve, pki, monkeypatch, kind):
    """So the first one after the client left is the one that fails."""
    monkeypatch.setattr(_channel, "_AHEAD_SECONDS", 0.0)  # every chunk comes too late
    log: list[object] = []
    app = Application()
    add_writer(app, kind, lambda: iter([b"x"] * 3), log)
    with start(serve, pki, app, kind if kind == "threaded" else "agen", timeouts=ServerTimeouts(write=1.0)) as srv:
        RawH2(srv, "/", window=0).body()
        assert eventually(lambda: log[-1:] == ["closed"])
        assert log == ["closed"]


@pytest.mark.parametrize("ends", [True, False])
@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("kind", ["async", "sync", "threaded"])
@pytest.mark.usefixtures("always_ahead")
def test_written_chunks_arrive_in_order(serve, pki, kind, version, ends):
    """Small and large ones mixed, with ``write_eof()`` or ended by the server when the handler returns."""
    sizes = [1, 10, 70_000, 1, 1, 65_536, 65_537, 3, 200_000, *range(1, 40)]
    chunks = [bytes([i % 251]) * size for i, size in enumerate(sizes)]
    app = Application()

    async def stream(request: AsyncRequest) -> StreamResponse:
        response = AsyncStreamResponse()
        await response.prepare(request)
        for chunk in chunks:
            await response.write(chunk)
        if ends:
            await response.write_eof()
        return response

    def sync_stream(request: SyncRequest) -> StreamResponse:
        response = SyncStreamResponse()
        response.prepare(request)
        for chunk in chunks:
            response.write(chunk)
        if ends:
            response.write_eof()
        return response

    app.get("/")(stream if kind == "async" else sync_stream)
    form = kind if kind == "threaded" else "agen"
    with start(serve, pki, app, form, version) as srv, client(pki, version) as c:
        for _ in range(2):
            assert c.get(srv.url()).content == b"".join(chunks)


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("kind", ["async", "sync", "threaded"])
@pytest.mark.usefixtures("always_ahead")
def test_a_write_beyond_the_content_length_fails_itself(serve, pki, kind, version):
    """And costs nothing else: the response that was declared is complete."""
    errors: list[object] = []
    app = Application()
    headers = {"Content-Length": "4"}

    async def stream(request: AsyncRequest) -> StreamResponse:
        response = AsyncStreamResponse(headers=headers)
        await response.prepare(request)
        await response.write(b"abcd")
        with pytest.raises(InvalidRequestError, match="declared Content-Length"):
            await response.write(b"more")
        await response.write_eof()
        errors.append(None)
        return response

    def sync_stream(request: SyncRequest) -> StreamResponse:
        response = SyncStreamResponse(headers=headers)
        response.prepare(request)
        response.write(b"abcd")
        with pytest.raises(InvalidRequestError, match="declared Content-Length"):
            response.write(b"more")
        response.write_eof()
        errors.append(None)
        return response

    app.get("/")(stream if kind == "async" else sync_stream)
    with start(serve, pki, app, "agen", version) as srv, client(pki, version) as c:
        assert c.get(srv.url()).content == b"abcd"
        assert eventually(lambda: errors == [None])


# ------------------------------------------------------- a client that is gone
def test_slow_content_stops_at_the_first_event_after_the_client_left(serve, pki, caplog, form, raw):
    """As if each chunk were waited for: the next event is not asked for."""
    caplog.set_level(logging.DEBUG)
    events: queue.Queue[int] = queue.Queue()
    asked: list[int] = []
    closed = threading.Event()

    def content(request: Request) -> Iterator[str]:
        try:
            while True:
                asked.append(len(asked))
                yield f"event {events.get(timeout=10)}"
        finally:
            closed.set()

    app = Application()
    add(app, form, "/", content, EventSourceResponse)
    with start(serve, pki, app, form) as srv:
        c = raw(srv, "/")
        for i in range(3):
            events.put(i)
            assert eventually(lambda n=i + 2: len(asked) == n)
        c.leave()
        time.sleep(0.2)  # the server's kernel or HTTP/2 session knows, and _AHEAD_SECONDS are over
        events.put(3)
        assert closed.wait(5)
        assert len(asked) == 4
        assert eventually(
            lambda: any(line.startswith("Aborted GET /: ") for line in server_lines(caplog, logging.DEBUG))
        )
        c.sock.close()
    assert server_lines(caplog) == []


def test_slow_content_stops_at_the_first_event_after_an_http3_client_left(serve, pki, caplog, form):
    """The client resets the stream (one that just vanishes is found out by the idle timeout only)."""
    events: queue.Queue[int] = queue.Queue()
    asked: list[int] = []
    closed = threading.Event()

    def content(request: Request) -> Iterator[str]:
        try:
            while True:
                asked.append(len(asked))
                yield f"event {events.get(timeout=10)}"
        finally:
            closed.set()

    app = Application()
    add(app, form, "/", content, EventSourceResponse)
    with start(serve, pki, app, form, "h3") as srv, client(pki, "h3") as c:
        with c.stream("GET", srv.url(host="localhost") + "/"):
            for i in range(3):
                events.put(i)
                assert eventually(lambda n=i + 2: len(asked) == n)
        time.sleep(0.2)  # the server knows, and _AHEAD_SECONDS are over
        events.put(3)
        assert closed.wait(5)
        assert len(asked) == 4
    assert server_lines(caplog) == []


#: One HTTP/3 request; says so when the first bytes of the body are there, and waits to be killed.
VANISHING_CLIENT = """
import sys, time
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient, TLSConfig

config = ClientConfig(trust_env=False, tls=TLSConfig(ca_file=sys.argv[2]), http3=True, http_version=HTTPVersion.HTTP_3)
with SyncClient(config=config) as client, client.stream("GET", sys.argv[1]) as response:
    next(response.iter_bytes())
    print("reading", flush=True)
    time.sleep(60)
"""


@pytest.mark.parametrize("end", ["raise", "abort", "short"])
@pytest.mark.usefixtures("always_ahead")
def test_content_that_fails_after_an_http3_client_vanished(serve, pki, caplog, form, end):
    """Nothing acknowledges the chunks any more. The handler doesn't wait for that, and its error is logged."""
    vanished = threading.Event()

    def content(request: Request) -> Iterator[bytes]:
        yield b"first"
        vanished.wait(20)
        for _ in range(4):
            yield b"x" * 100
        if end == "short":
            return
        if end == "abort":
            request.abort()
        raise RuntimeError("content failed")

    headers = {"Content-Length": "1000"} if end == "short" else None
    app = Application()
    add(app, form, "/", content, lambda c: StreamResponse(headers=headers, content=c))
    # The write timeout (60 s) and the idle timeout (30 s) stay as they are; only stopping needn't wait for the client.
    with start(serve, pki, app, form, "h3", timeouts=ServerTimeouts(shutdown_grace=0.2)) as srv:
        url = srv.url(host="localhost") + "/"
        with subprocess.Popen([sys.executable, "-c", VANISHING_CLIENT, url, str(pki.ca)], stdout=subprocess.PIPE) as c:
            assert c.stdout is not None
            assert c.stdout.readline() == b"reading\n"
            c.kill()
        since = time.monotonic()
        vanished.set()
        assert eventually(lambda: server_lines(caplog) != [], 15)
        assert time.monotonic() - since < 3  # it takes milliseconds; less than Exchange::kAbortGrace
    assert server_lines(caplog) == ["Error handling GET /"]
    if end == "short":
        assert str(logged_error(caplog)) == "response ended before the declared Content-Length was sent"
    else:
        assert type(logged_error(caplog)) is RuntimeError


def test_fast_content_stops_when_the_client_leaves(serve, pki, caplog, form, raw):
    count = 0
    closed = threading.Event()

    def content(request: Request) -> Iterator[bytes]:
        nonlocal count
        try:
            while True:
                count += 1
                yield b"x" * 100
        finally:
            closed.set()

    app = Application()
    add(app, form, "/", content)
    with start(serve, pki, app, form) as srv:
        c = raw(srv, "/")
        assert eventually(lambda: count > 100)
        c.leave()

        def stopped() -> bool:
            # Where the socket buffers are small, the output of the HTTP/2 connection has stalled by now. The chunk in
            # it is waited for until the client reads on, whether its stream is reset or not.
            c.skip()
            return closed.is_set()

        assert eventually(stopped)
        c.sock.close()
    assert server_lines(caplog) == []


@pytest.mark.usefixtures("always_ahead")
def test_a_failure_of_the_last_chunk_is_no_handler_error(serve, pki, caplog, form, raw):
    """The content is over before the server hears that its last chunk had no client: finishing tells."""
    caplog.set_level(logging.DEBUG)
    go = threading.Event()

    def content(request: Request) -> Iterator[bytes]:
        yield b"first"
        go.wait(10)
        yield b"last"

    app = Application()
    add(app, form, "/", content)
    with start(serve, pki, app, form) as srv:
        c = raw(srv, "/")
        c.sock.recv(1)
        c.leave()
        time.sleep(0.2)
        go.set()
        assert eventually(lambda: any('"GET / HTTP/' in line for line in server_lines(caplog, logging.INFO)))
        c.sock.close()
    assert any(line.startswith("Aborted GET /: ") for line in server_lines(caplog, logging.DEBUG))
    assert any("aborted" in line for line in server_lines(caplog, logging.INFO))
    assert server_lines(caplog) == []


# ----------------------------------------------- abort, errors, cancellation
@pytest.mark.usefixtures("always_ahead")
def test_chunks_before_an_abort_reach_the_client(serve, pki, caplog, form, raw):
    def content(request: Request) -> Iterator[bytes]:
        for i in range(12):
            yield bytes([65 + i]) * 5000
        request.abort()
        after.append("resumed")
        yield b"never sent"
        after.append("too far")  # the first chunk after an abort fails

    after: list[str] = []
    app = Application()
    add(app, form, "/", content)
    with start(serve, pki, app, form) as srv:
        for _ in range(10):
            assert raw(srv, "/").body() == b"".join(bytes([65 + i]) * 5000 for i in range(12))
        assert eventually(lambda: len(after) == 10)
    assert set(after) == {"resumed"}
    assert server_lines(caplog) == []


@pytest.mark.usefixtures("always_ahead")
def test_an_error_after_an_abort_is_logged(serve, pki, caplog, form, raw):
    """A bug in the content, not the closed connection that the abort leaves."""

    def content(request: Request) -> Iterator[bytes]:
        yield b"1234"
        request.abort()
        raise RuntimeError("content failed after abort")

    app = Application()
    add(app, form, "/", content)
    with start(serve, pki, app, form) as srv:
        assert raw(srv, "/").body() == b"1234"
        assert eventually(lambda: server_lines(caplog) != [])
    assert server_lines(caplog) == ["Error handling GET /"]
    assert type(logged_error(caplog)) is RuntimeError


@pytest.mark.usefixtures("always_ahead")
def test_chunks_before_an_error_reach_the_client(serve, pki, caplog, form, raw):
    def content(request: Request) -> Iterator[bytes]:
        for i in range(12):
            yield bytes([65 + i]) * 5000
        raise RuntimeError("content failed")

    app = Application()
    add(app, form, "/", content)
    with start(serve, pki, app, form) as srv:
        c = raw(srv, "/")
        assert c.body() == b"".join(bytes([65 + i]) * 5000 for i in range(12))
        assert raw is RawH1 or not c.ended
        assert eventually(lambda: server_lines(caplog) != [])
    assert server_lines(caplog) == ["Error handling GET /"]
    assert type(logged_error(caplog)) is RuntimeError


@pytest.mark.parametrize("end", ["abort", "raise", "short"])
@pytest.mark.usefixtures("always_ahead")
def test_a_reset_does_not_overtake_the_chunks_on_http3(serve, pki, form, end):
    """A QUIC stream that is reset drops what it has not sent."""
    parts = [bytes([65 + i]) * 5000 for i in range(12)]

    def content(request: Request) -> Iterator[bytes]:
        yield from parts
        if end == "abort":
            request.abort()
        elif end == "raise":
            raise RuntimeError("content failed")

    headers = {"Content-Length": "70000"} if end == "short" else None
    app = Application()
    add(app, form, "/", content, lambda c: StreamResponse(headers=headers, content=c))
    with start(serve, pki, app, form, "h3") as srv, client(pki, "h3") as c:
        for _ in range(20):
            got = b""
            with pytest.raises(WirehawkError), c.stream("GET", srv.url(host="localhost") + "/") as response:
                for chunk in response.iter_bytes():
                    got += chunk
            assert got == b"".join(parts)


@pytest.mark.usefixtures("always_ahead")
def test_chunks_before_a_refused_one_reach_the_client(serve, pki, caplog, form, raw):
    """The last chunk is too large to go ahead, and refused at once: the others may still be under way."""
    parts = [bytes([65 + i]) * 5000 for i in range(8)]

    def content(request: Request) -> Iterator[bytes]:
        yield from parts
        yield b"z" * 80_000  # 60000 are left of the declared length

    app = Application()
    add(app, form, "/", content, lambda c: StreamResponse(headers={"Content-Length": "100000"}, content=c))
    rounds = 60
    with start(serve, pki, app, form) as srv:
        for _ in range(rounds):
            assert raw(srv, "/").body() == b"".join(parts)
        assert eventually(lambda: len(server_lines(caplog)) == rounds)
    assert str(logged_error(caplog)) == "write exceeds the declared Content-Length"


@pytest.mark.usefixtures("always_ahead")
def test_an_abort_of_the_connection_outlives_the_stream(serve, pki, form):
    """The client can't save its connection by a reset of the stream while the chunks before the abort are under way."""
    aborted = threading.Event()

    def content(request: Request) -> Iterator[bytes]:
        for _ in range(3):
            yield b"x"
        request.abort(connection=True)
        aborted.set()

    app = Application()
    add(app, form, "/", content)
    with start(serve, pki, app, form) as srv:
        c = RawH2(srv, "/", window=0)  # the chunks can't go out
        assert aborted.wait(5)
        c.leave()
        c.sock.settimeout(3)
        events: list[Any] = []
        while data := c.sock.recv(65536):
            events += c.conn.receive_data(data)
        assert any(isinstance(event, h2.events.ConnectionTerminated) and event.error_code == 2 for event in events)


@pytest.mark.usefixtures("always_ahead")
def test_an_abort_of_the_connection_outlives_the_http3_stream(serve, pki, form):
    """The same over HTTP/3: another stream of the connection fails, long before the grace of the abort is over."""
    aborted = threading.Event()

    def content(request: Request) -> Iterator[bytes]:
        for _ in range(4):
            yield b"x" * 10_000
        request.abort(connection=True)
        aborted.set()

    async def other(request: AsyncRequest) -> StreamResponse:
        response = AsyncStreamResponse()
        await response.prepare(request)
        await asyncio.sleep(20)
        return response

    def sync_other(request: SyncRequest) -> StreamResponse:
        response = SyncStreamResponse()
        response.prepare(request)
        aborted.wait(10)
        while not request.disconnected:
            time.sleep(0.01)
        return response

    app = Application()
    add(app, form, "/", content)
    app.get("/other")(sync_other if form in ("def", "threaded") else other)
    config = ClientConfig(
        trust_env=False,
        tls=pki.client_tls(),
        http3=True,
        http_version=HTTPVersion.HTTP_3,
        limits=Limits(h3_initial_max_stream_data=20_000),  # the last chunks can't go out
    )
    with (
        start(serve, pki, app, form, "h3", timeouts=ServerTimeouts(shutdown_grace=0.2)) as srv,
        SyncClient(config=config) as c,
        c.stream("GET", srv.url(host="localhost") + "/other") as response,
    ):
        with c.stream("GET", srv.url(host="localhost") + "/"):
            assert aborted.wait(5)
        since = time.monotonic()
        with pytest.raises(WirehawkError):
            next(response.iter_bytes())
        assert time.monotonic() - since < 3  # less than Exchange::kAbortGrace


@pytest.mark.usefixtures("always_ahead")
def test_a_second_abort_does_not_weaken_the_first(serve, pki):
    """The dispatcher aborts the exchange itself after a cancellation. The connection's abort still counts."""

    def content(request: Request) -> Iterator[bytes]:
        for _ in range(8):
            yield b"x" * 2000
        request.abort(connection=True)
        for _ in range(delay):
            pass
        request._channel._ex.abort()

    app = Application()
    add(app, "def", "/", content)
    with start(serve, pki, app, "def") as srv:
        for i in range(200):
            delay = i * 20  # the second one comes before, while or after the chunks are written
            c = RawH2(srv, "/")
            c.sock.settimeout(3)
            events: list[Any] = []
            with contextlib.suppress(ConnectionResetError):
                while data := c.sock.recv(65536):
                    events += c.conn.receive_data(data)
            c.sock.close()
            assert any(isinstance(event, h2.events.ConnectionTerminated) and event.error_code == 2 for event in events)


@pytest.mark.parametrize("then", ["raise", "return", "more"])
@pytest.mark.usefixtures("always_ahead")
def test_a_chunk_beyond_the_content_length(serve, pki, caplog, form, raw, then):
    """The refused chunk is the error, unless the content itself raises first. Nothing follows it."""

    def content(request: Request) -> Iterator[bytes]:
        yield b"1234"
        yield b"too long for that"
        if then == "raise":
            raise RuntimeError("content failed")
        if then == "more":
            yield b"567890"  # would fit

    app = Application()
    add(app, form, "/", content, lambda c: StreamResponse(headers={"Content-Length": "10"}, content=c))
    with start(serve, pki, app, form) as srv:
        assert raw(srv, "/").body() == b"1234"
        assert eventually(lambda: server_lines(caplog) != [])
    assert server_lines(caplog) == ["Error handling GET /"]
    error = logged_error(caplog)
    if then == "raise":
        assert type(error) is RuntimeError
    else:
        assert isinstance(error, WirehawkError)
        assert str(error) == "write exceeds the declared Content-Length"


@pytest.mark.usefixtures("always_ahead")
def test_content_that_ends_early(serve, pki, caplog, form, raw):
    app = Application()
    respond = lambda c: StreamResponse(headers={"Content-Length": "10"}, content=c)  # noqa: E731
    add(app, form, "/", lambda request: iter([b"12", b"34"]), respond)
    with start(serve, pki, app, form) as srv:
        assert raw(srv, "/").body() == b"1234"
        assert eventually(lambda: server_lines(caplog) != [])
    assert str(logged_error(caplog)) == "response ended before the declared Content-Length was sent"


@pytest.mark.usefixtures("always_ahead")
def test_cancelled_content(serve, pki, caplog, raw):
    """CANCEL: the handler's task is cancelled where the content waits, with chunks handed over."""
    caplog.set_level(logging.DEBUG)
    waiting, cancelled = threading.Event(), threading.Event()
    app = Application()

    async def content() -> AsyncIterator[bytes]:
        for _ in range(3):
            yield b"x"
        waiting.set()
        try:
            await asyncio.sleep(10)
        except asyncio.CancelledError:
            cancelled.set()
            raise

    @app.get("/")
    async def handler(request: AsyncRequest) -> StreamResponse:
        return StreamResponse(content=content())

    with start(serve, pki, app, "agen", client_disconnect=ClientDisconnect.CANCEL) as srv:
        c = raw(srv, "/")
        assert waiting.wait(5)
        c.leave()
        assert cancelled.wait(5)
        assert eventually(
            lambda: "Cancelled GET /: client disconnected" in server_lines(caplog, logging.DEBUG),
        )
        c.sock.close()
    assert server_lines(caplog) == []


@pytest.mark.usefixtures("always_ahead")
def test_chunks_before_a_cancellation_reach_the_client(serve, pki, raw):
    """Cancelled while the content waits for something else: what it yielded is not lost."""

    async def content() -> AsyncIterator[bytes]:
        for i in range(12):
            yield bytes([65 + i]) * 5000
        task = asyncio.current_task()
        assert task is not None
        task.cancel()
        await asyncio.sleep(10)

    app = Application()

    @app.get("/")
    async def handler(request: AsyncRequest) -> StreamResponse:
        return StreamResponse(content=content())

    with start(serve, pki, app, "agen") as srv:
        for _ in range(10):
            assert raw(srv, "/").body() == b"".join(bytes([65 + i]) * 5000 for i in range(12))


def test_content_that_never_waits_gives_way_to_the_event_loop(serve, pki):
    """Slow blocking content in an ``async def`` handler: other tasks run between its chunks, as before."""
    turns: list[int] = []
    app = Application()

    @app.get("/")
    async def handler(request: AsyncRequest) -> StreamResponse:
        ticks = 0
        loop = asyncio.get_running_loop()

        def tick() -> None:
            nonlocal ticks
            ticks += 1
            if len(turns) < 5:
                loop.call_soon(tick)

        def content() -> Iterator[bytes]:
            for _ in range(5):
                time.sleep(_channel._AHEAD_SECONDS * 2)
                turns.append(ticks)
                yield b"x"

        loop.call_soon(tick)
        return StreamResponse(content=content())

    with start(serve, pki, app, "gen") as srv, client(pki, "h1") as c:
        assert c.get(srv.url() + "/").content == b"xxxxx"
    assert sorted(set(turns)) == turns  # more ticks before each chunk


# --------------------------------------------------------------- mocked requests
async def test_mocked_async_request() -> None:
    request = make_mocked_async_request("GET", "/")
    seen: list[int] = []

    async def content() -> AsyncIterator[bytes]:
        for i in range(40):
            seen.append(i)
            if i == 30:
                request.abort()
            yield b"x"

    with pytest.raises(ConnectionClosedError):
        await StreamResponse(content=content())._send_async(request)
    assert seen == list(range(31))


def test_mocked_sync_request() -> None:
    request = make_mocked_sync_request("GET", "/")
    seen: list[int] = []

    def content() -> Iterator[bytes]:
        for i in range(40):
            seen.append(i)
            if i == 30:
                request.abort()
            yield b"x"

    with pytest.raises(ConnectionClosedError):
        StreamResponse(content=content())._send_sync(request)
    assert seen == list(range(31))
