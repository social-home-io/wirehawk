"""Adopted streams against adopted socket pairs and TCP, for a peer whose bytes are in the process already.

``python benchmarks/adopted_stream_bench.py [seconds] [connections] [--only async|sync]``

The client is the application itself, as with a tunnel that carries many
peers over one connection: it holds each peer's bytes in memory and has to get
them to the server and the answers back.

- ``stream``: ``adopt_stream()``. The async form is fed on the event loop
  (``data_received()``), the sync form from one thread per connection
  (``write()`` / ``read()``).
- ``socketpair``: ``adopt_connection()`` with one end of a
  ``socket.socketpair()``; the application drives the other end, with an
  asyncio transport or a blocking socket.
- ``tcp``: the same client over a TCP connection to the server's port, for
  scale. It is the figure to compare across versions.

Workloads, each on ``connections`` connections at once:

- ``small``: one small request after the other, each waiting for its answer
  (requests per second).
- ``batch``: 16 pipelined requests at a time (requests per second).
- ``down``: a 4 MiB response body (MiB per second).
- ``up``: a 4 MiB request body that the handler reads (MiB per second).

In the async form everything shares one thread: the event loop serves the
client and, for ``stream``, the connections too, so its figures say how much
work one core does in total. Run it a few times on a quiet machine; the
figures move by several percent.
"""

from __future__ import annotations

import argparse
import asyncio
import socket
import threading
import time
from collections.abc import Awaitable, Callable
from typing import Any

from wirehawk.web import (
    AccessLogConfig,
    AdoptedListenConfig,
    Application,
    AsyncRequest,
    AsyncServer,
    ExecutionConfig,
    ExecutionMode,
    ListenConfig,
    Response,
    ServerConfig,
    ServerLimits,
    SyncAdoptedStream,
    SyncRequest,
    SyncServer,
)

PEER = "203.0.113.7"
BATCH = 16
MIB = 1 << 20
BODY = bytes(4 * MIB)
SMALL = b"GET / HTTP/1.1\r\nHost: bench\r\n\r\n"
DOWN = b"GET /big HTTP/1.1\r\nHost: bench\r\n\r\n"
UP = f"POST /up HTTP/1.1\r\nHost: bench\r\nContent-Length: {len(BODY)}\r\n\r\n".encode()
#: workload -> (what one round sends, responses per round, what a round counts for, unit)
WORKLOADS: dict[str, tuple[tuple[bytes, ...], int, float, str]] = {
    "small": ((SMALL,), 1, 1, "req/s"),
    "batch": ((SMALL * BATCH,), BATCH, BATCH, "req/s"),
    "down": ((DOWN,), 1, len(BODY) / MIB, "MiB/s"),
    "up": ((UP, BODY), 1, len(BODY) / MIB, "MiB/s"),
}


def config(mode: ExecutionMode) -> ServerConfig:
    return ServerConfig(
        listen=(ListenConfig(host="127.0.0.1", port=0),),
        execution=ExecutionConfig(mode=mode, io_threads=2, handler_threads=4),
        access_log=AccessLogConfig(enabled=False),
        limits=ServerLimits(max_body_size=1 << 30),
    )


def make_app(mode: ExecutionMode, *, sync_handlers: bool) -> Application:
    app = Application(config=config(mode))
    ok, big = Response(text="ok"), Response(body=BODY)
    if sync_handlers:

        @app.get("/")
        def index_sync(request: SyncRequest) -> Response:
            return ok

        @app.get("/big")
        def big_sync(request: SyncRequest) -> Response:
            return big

        @app.post("/up")
        def up_sync(request: SyncRequest) -> Response:
            n = sum(len(chunk) for chunk in request.iter_chunks())
            return Response(text=str(n))

        return app

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        return ok

    @app.get("/big")
    async def big_async(request: AsyncRequest) -> Response:
        return big

    @app.post("/up")
    async def up(request: AsyncRequest) -> Response:
        n = 0
        async for chunk in request.iter_chunks():
            n += len(chunk)
        return Response(text=str(n))

    return app


class Responses:
    """Counts complete responses (all have a Content-Length) in the bytes of one connection."""

    __slots__ = ("_body", "_head", "done")

    def __init__(self) -> None:
        self.done = 0
        self._head = bytearray()
        self._body = 0  # bytes of the current body still to come

    def feed(self, data: bytes) -> None:
        view = memoryview(data)
        while view:
            if self._body:
                n = min(self._body, len(view))
                self._body -= n
                view = view[n:]
                if not self._body:
                    self.done += 1
                continue
            self._head += view
            end = self._head.find(b"\r\n\r\n")
            if end < 0:
                return
            head = bytes(self._head[:end]).lower()
            rest = bytes(self._head[end + 4 :])
            self._head.clear()
            at = head.index(b"content-length:") + 15
            self._body = int(head[at : head.index(b"\r\n", at) if b"\r\n" in head[at:] else len(head)])
            if not self._body:
                self.done += 1
            view = memoryview(rest)


# --------------------------------------------------------------------------------------------------------------- async
class Peer(asyncio.Protocol):
    """One peer of the async client: sends a round, waits for its responses, and again until the time is over."""

    def __init__(self, workload: str, until: float) -> None:
        self.parts, self.per_round, _, _ = WORKLOADS[workload]
        self.until = until
        self.responses = Responses()
        self.rounds = 0
        self.finished: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        self.transport: asyncio.Transport | None = None
        self._can_write = asyncio.Event()
        self._can_write.set()
        self._task: asyncio.Task[None] | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        assert isinstance(transport, asyncio.Transport)
        self.transport = transport
        self._round()

    def _round(self) -> None:
        if time.monotonic() >= self.until:
            if not self.finished.done():
                self.finished.set_result(None)
            return
        assert self.transport is not None
        if len(self.parts) == 1:
            self.transport.write(self.parts[0])
        else:  # a big body: in pieces, at the pace of the transport
            self._task = asyncio.ensure_future(self._send())

    async def _send(self) -> None:
        assert self.transport is not None
        self.transport.write(self.parts[0])
        body = memoryview(self.parts[1])
        for i in range(0, len(body), 65536):
            await self._can_write.wait()
            self.transport.write(bytes(body[i : i + 65536]))

    def pause_writing(self) -> None:
        self._can_write.clear()

    def resume_writing(self) -> None:
        self._can_write.set()

    def data_received(self, data: bytes) -> None:
        self.responses.feed(data)
        if self.responses.done >= self.per_round:
            self.responses.done -= self.per_round
            self.rounds += 1
            self._round()

    def connection_lost(self, exc: Exception | None) -> None:
        if not self.finished.done():
            self.finished.set_exception(exc or ConnectionError("the server closed the connection"))


class StreamTransport(asyncio.Transport):
    """What a tunnel is to the server: the transport of an AsyncAdoptedStream, with the peer at its other end.

    Both directions are calls on the event loop's thread. A real channel
    would put the bytes into its own frames here.
    """

    #: As a channel would: what the peer may have unread before the server is asked to wait.
    HIGH = 256 * 1024

    def __init__(self, stream: Any, peer: Peer) -> None:
        super().__init__()
        self.stream = stream
        self.peer = peer
        self._reading = True
        self._backlog: list[bytes] = []
        self._loop = asyncio.get_running_loop()
        self._closed = False

    # The server's side.
    def write(self, data: bytes) -> None:  # type: ignore[override]
        self.peer.data_received(data)

    def pause_reading(self) -> None:
        self._reading = False
        self.peer.pause_writing()

    def resume_reading(self) -> None:
        self._reading = True
        backlog, self._backlog = self._backlog, []
        for data in backlog:
            self._feed(data)
        if self._reading:
            self.peer.resume_writing()

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._loop.call_soon(self.stream.connection_lost, None)
            self.peer.connection_lost(None)

    abort = close

    # The peer's side.
    def _feed(self, data: bytes) -> None:
        if self._reading:
            self.stream.data_received(data)
        else:
            self._backlog.append(data)


class PeerEnd(asyncio.Transport):
    """The transport that the peer writes to: its bytes go to the server's protocol."""

    def __init__(self, channel: StreamTransport) -> None:
        super().__init__()
        self.channel = channel

    def write(self, data: bytes) -> None:  # type: ignore[override]
        self.channel._feed(data)

    def close(self) -> None:
        self.channel.close()


async def run_async(carrier: str, workload: str, seconds: float, connections: int) -> float:
    server = AsyncServer(make_app(ExecutionMode.AUTO, sync_handlers=False))
    await server.start()
    try:
        listener = await server.start_adopted_listener(AdoptedListenConfig(name="bench"))
        loop = asyncio.get_running_loop()
        port = server.addresses[0].port

        async def connect(until: float) -> Peer:
            peer = Peer(workload, until)
            if carrier == "stream":
                stream = await server.adopt_stream(listener, remote_address=PEER)
                channel = StreamTransport(stream, peer)
                stream.connection_made(channel)
                peer.connection_made(PeerEnd(channel))
            elif carrier == "socketpair":
                ours, theirs = socket.socketpair()
                await server.adopt_connection(listener, theirs, remote_address=PEER)
                await loop.create_connection(lambda: peer, sock=ours)
            else:
                await loop.create_connection(lambda: peer, "127.0.0.1", port)
            return peer

        async def measure(duration: float) -> float:
            started = time.monotonic()
            peers = [await connect(started + duration) for _ in range(connections)]
            await asyncio.gather(*(peer.finished for peer in peers))
            elapsed = time.monotonic() - started
            for peer in peers:
                assert peer.transport is not None
                peer.transport.close()
            return sum(peer.rounds for peer in peers) * WORKLOADS[workload][2] / elapsed

        await measure(min(0.3, seconds))  # warm-up
        return await measure(seconds)
    finally:
        await server.stop()


# ---------------------------------------------------------------------------------------------------------------- sync
def run_sync(mode: ExecutionMode, carrier: str, workload: str, seconds: float, connections: int) -> float:
    server = SyncServer(make_app(mode, sync_handlers=True))
    server.start()
    try:
        listener = server.start_adopted_listener(AdoptedListenConfig(name="bench"))
        port = server.addresses[0].port
        parts, per_round, value, _ = WORKLOADS[workload]

        def client(until: float, rounds: list[int], i: int) -> None:
            responses = Responses()
            send: Callable[[bytes], Any]
            receive: Callable[[], bytes]
            close: Callable[[], Any]
            if carrier == "stream":
                stream: SyncAdoptedStream = server.adopt_stream(listener, remote_address=PEER)
                send, receive, close = stream.write, stream.read, stream.close
            else:
                if carrier == "socketpair":
                    sock, theirs = socket.socketpair()
                    server.adopt_connection(listener, theirs, remote_address=PEER)
                else:
                    sock = socket.create_connection(("127.0.0.1", port))
                send, receive, close = sock.sendall, lambda: sock.recv(262144), sock.close
            try:
                while time.monotonic() < until:
                    for part in parts:
                        send(part)
                    while responses.done < per_round:
                        data = receive()
                        if not data:
                            raise ConnectionError("the server closed the connection")
                        responses.feed(data)
                    responses.done -= per_round
                    rounds[i] += 1
            finally:
                close()

        def measure(duration: float) -> float:
            rounds = [0] * connections
            started = time.monotonic()
            threads = [
                threading.Thread(target=client, args=(started + duration, rounds, i)) for i in range(connections)
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            return sum(rounds) * value / (time.monotonic() - started)

        measure(min(0.3, seconds))  # warm-up
        return measure(seconds)
    finally:
        server.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("seconds", nargs="?", type=float, default=2.0)
    parser.add_argument("connections", nargs="?", type=int, default=8)
    parser.add_argument("--only", choices=("async", "sync"), help="one form only")
    parser.add_argument("--workloads", default=",".join(WORKLOADS), help="comma-separated, default all")
    args = parser.parse_args()
    workloads = args.workloads.split(",")
    carriers = ("stream", "socketpair", "tcp")
    runs: list[tuple[str, Callable[[str, str], float | Awaitable[float]]]] = []
    if args.only != "sync":
        runs.append(("AsyncServer auto", lambda c, w: asyncio.run(run_async(c, w, args.seconds, args.connections))))
    if args.only != "async":
        for mode in (ExecutionMode.AUTO, ExecutionMode.THREADED):
            runs.append(
                (
                    f"SyncServer {mode.name.lower()}",
                    lambda c, w, mode=mode: run_sync(mode, c, w, args.seconds, args.connections),  # type: ignore[misc]
                )
            )
    print(f"{'server':<20} {'workload':<8} {'unit':<6} " + " ".join(f"{c:>11}" for c in carriers) + "  stream/pair")
    for name, run in runs:
        for workload in workloads:
            figures = [float(run(carrier, workload)) for carrier in carriers]  # type: ignore[arg-type]
            unit = WORKLOADS[workload][3]
            print(
                f"{name:<20} {workload:<8} {unit:<6} "
                + " ".join(f"{f:>11.0f}" for f in figures)
                + f"  {figures[0] / figures[1]:>10.2f}x",
                flush=True,
            )


if __name__ == "__main__":
    main()
