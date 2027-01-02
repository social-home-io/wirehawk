"""HTTP/2: handlers whose stream was reset still count against ``max_concurrent_streams``."""

from __future__ import annotations

import asyncio
import contextlib
import socket
import threading
import time
from collections.abc import Callable
from typing import Any

import h2.config
import h2.connection
import h2.errors
import h2.events
import pytest
from wirehawk.web import Application, AsyncRequest, ExecutionMode, HTTP2Config, Response, SyncRequest

STREAMS = 8
WAIT = 10.0


class Work:
    """Handlers that run until ``go``."""

    def __init__(self, form: str) -> None:
        self.go = threading.Event()
        self.lock = threading.Lock()
        self.running = self.peak = self.started = 0
        self.app = Application()
        handler: Any = self._async if form == "async" else self._sync
        self.app.route("*", "/slow")(handler)
        self.app.get("/fast")(lambda request: Response(text="fast"))

    def _count(self, n: int) -> None:
        with self.lock:
            self.running += n
            self.started += n > 0
            self.peak = max(self.peak, self.running)

    async def _async(self, request: AsyncRequest) -> Response:
        self._count(1)
        try:
            while not self.go.is_set():
                await asyncio.sleep(0.01)
        finally:
            self._count(-1)
        return Response(text="slow")

    def _sync(self, request: SyncRequest) -> Response:
        self._count(1)
        try:
            self.go.wait(WAIT)
        finally:
            self._count(-1)
        return Response(text="slow")


class Peer:
    def __init__(self, srv: Any) -> None:
        self.sock = socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=WAIT)
        config = h2.config.H2Configuration(header_encoding="utf-8", validate_outbound_headers=False)
        self.h2 = h2.connection.H2Connection(config)
        self.h2.initiate_connection()
        self.resets: dict[int, int] = {}
        self.ended: set[int] = set()
        self.closed = False
        self.send()

    def send(self) -> None:
        self.sock.sendall(self.h2.data_to_send())

    def request(self, path: str = "/slow", *extra: tuple[str, str], method: str = "GET", end: bool = True) -> int:
        stream = self.h2.get_next_available_stream_id()
        head = [(":method", method), (":scheme", "http"), (":authority", "x"), (":path", path), *extra]
        self.h2.send_headers(stream, head, end_stream=end)
        self.send()
        return stream

    def read(self, until: Callable[[], bool], seconds: float = WAIT) -> bool:
        end = time.monotonic() + seconds
        while not until() and not self.closed:
            self.sock.settimeout(0.01)
            with contextlib.suppress(TimeoutError):
                data = self.sock.recv(65536)
                self.closed = not data
                for event in self.h2.receive_data(data):
                    if isinstance(event, h2.events.StreamReset) and event.remote_reset:
                        self.resets[event.stream_id] = int(event.error_code)
                    elif isinstance(event, h2.events.StreamEnded):
                        self.ended.add(event.stream_id)
                    elif isinstance(event, h2.events.ConnectionTerminated):
                        self.closed = True
                self.send()
            if time.monotonic() > end:
                break
        return until()


def reset_by_the_client(peer: Peer, work: Work) -> int:
    started = work.started
    stream = peer.request()
    assert peer.read(lambda: work.started > started or stream in peer.resets)
    if stream not in peer.resets:
        peer.h2.reset_stream(stream, h2.errors.ErrorCodes.CANCEL)
        peer.send()
    return stream


def reset_by_the_server(peer: Peer, work: Work) -> int:
    """The body ends before its Content-Length: the server resets the stream."""
    started = work.started
    stream = peer.request("/slow", ("content-length", "300000"), method="POST", end=False)
    assert peer.read(lambda: work.started > started or stream in peer.resets)
    if stream not in peer.resets:
        # A DATA frame without content and with END_STREAM; h2 itself would check the length.
        peer.sock.sendall(b"\0\0\0\0\1" + stream.to_bytes(4, "big"))
        assert peer.read(lambda: stream in peer.resets)
    return stream


@pytest.mark.parametrize("reset", [reset_by_the_client, reset_by_the_server])
@pytest.mark.parametrize("form", ["async", "sync", "threaded"])
def test_handlers_of_reset_streams_keep_their_place(serve: Any, form: str, reset: Callable[[Peer, Work], int]) -> None:
    work = Work(form)
    mode = ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO
    http2 = HTTP2Config(max_concurrent_streams=STREAMS, max_rst_per_second=100_000)
    with serve(work.app, mode=mode, http2=http2, handler_threads=4 * STREAMS) as srv:
        peer = Peer(srv)
        try:
            streams = [reset(peer, work) for _ in range(3 * STREAMS)]
            assert work.peak == STREAMS
            refused = [s for s in streams if peer.resets.get(s) == h2.errors.ErrorCodes.REFUSED_STREAM]
            assert refused == streams[STREAMS:]
            # The places are free again when the handlers ended, and the connection goes on.
            work.go.set()
            end = time.monotonic() + WAIT
            while True:
                stream = peer.request("/fast")
                assert peer.read(lambda s=stream: s in peer.ended or s in peer.resets)
                if stream in peer.ended or time.monotonic() > end:
                    break
            assert stream in peer.ended
        finally:
            work.go.set()
            peer.sock.close()


def test_places_come_back_one_by_one(serve: Any) -> None:
    """Requests that were answered take none, however many there were."""
    work = Work("async")
    with serve(work.app, http2=HTTP2Config(max_concurrent_streams=2, max_rst_per_second=100_000)) as srv:
        peer = Peer(srv)
        try:
            reset_by_the_client(peer, work)
            for _ in range(50):  # next to the one that is left behind
                stream = peer.request("/fast")
                assert peer.read(lambda s=stream: s in peer.ended or s in peer.resets)
                assert stream in peer.ended
        finally:
            work.go.set()
            peer.sock.close()


@pytest.mark.parametrize("held", [1, 2, 3])
def test_requests_that_arrive_together_get_all_free_places(serve: Any, held: int) -> None:
    """Only those over the limit are refused, not each one because of the others."""
    work = Work("async")
    with serve(work.app, http2=HTTP2Config(max_concurrent_streams=4, max_rst_per_second=100_000)) as srv:
        peer = Peer(srv)
        try:
            for _ in range(held):
                reset_by_the_client(peer, work)
            send, peer.send = peer.send, lambda: None  # type: ignore[method-assign]
            streams = [peer.request("/slow") for _ in range(4)]
            peer.send = send  # type: ignore[method-assign]
            peer.send()
            assert peer.read(lambda: len(peer.resets) >= held)
            free = 4 - held
            assert [peer.resets.get(s) for s in streams] == [None] * free + [h2.errors.ErrorCodes.REFUSED_STREAM] * held
            end = time.monotonic() + WAIT
            while work.running < 4 and time.monotonic() < end:
                time.sleep(0.01)
            assert (work.running, work.peak) == (4, 4)
        finally:
            work.go.set()
            peer.sock.close()
