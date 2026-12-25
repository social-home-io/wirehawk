"""Requests per second over TCP, a Unix domain socket and adopted socket pairs, on one running server.

``python benchmarks/unix_listener_bench.py [seconds] [connections]``

Each connection is kept alive and sends pipelined batches of ``BATCH`` requests,
so that the server, not this client, does most of the work. The TCP figure is
the one to compare across versions: a Unix or adopted listener must not make
requests on TCP any slower. ``adopted`` hands the server one end of a
``socket.socketpair()`` per connection and drives the other end. Run it a few
times; the figures move by a few percent.
"""

from __future__ import annotations

import socket
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path

from wirehawk.web import (
    AccessLogConfig,
    Application,
    ExecutionConfig,
    ExecutionMode,
    ListenConfig,
    Response,
    ServerConfig,
    SyncRequest,
    SyncServer,
)

BATCH = 16
REQUEST = b"GET / HTTP/1.1\r\nHost: bench\r\n\r\n" * BATCH


def make_server(mode: ExecutionMode) -> SyncServer:
    app = Application(
        config=ServerConfig(
            listen=(ListenConfig(host="127.0.0.1", port=0),),
            execution=ExecutionConfig(mode=mode, io_threads=2, handler_threads=4),
            access_log=AccessLogConfig(enabled=False),
        )
    )
    body = Response(text="ok")

    @app.get("/")
    def index(request: SyncRequest) -> Response:
        return body

    return SyncServer(app)


def drive(connect: Callable[[], socket.socket], seconds: float, connections: int) -> float:
    """Requests per second of ``connections`` clients for ``seconds``."""
    counts = [0] * connections
    stop = time.monotonic() + seconds
    # One response, to know how many bytes a batch of answers has.
    with connect() as probe:
        probe.sendall(REQUEST[: len(REQUEST) // BATCH])
        size = len(probe.recv(65536))

    def client(i: int) -> None:
        with connect() as s:
            expected = size * BATCH
            while time.monotonic() < stop:
                s.sendall(REQUEST)
                got = 0
                while got < expected:
                    chunk = s.recv(65536)
                    if not chunk:
                        raise ConnectionError("the server closed the connection")
                    got += len(chunk)
                counts[i] += BATCH

    threads = [threading.Thread(target=client, args=(i,)) for i in range(connections)]
    started = time.monotonic()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return sum(counts) / (time.monotonic() - started)


def main() -> None:
    seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 5.0
    connections = int(sys.argv[2]) if len(sys.argv) > 2 else 8
    print(f"{'mode':<10} {'listener':<10} {'req/s':>12}")
    for mode in (ExecutionMode.THREADED, ExecutionMode.AUTO):
        server = make_server(mode)
        server.start()
        try:
            port = server.addresses[0].port

            def tcp(port: int = port) -> socket.socket:
                return socket.create_connection(("127.0.0.1", port))

            drive(tcp, 0.5, connections)  # warm-up
            print(f"{mode.name.lower():<10} {'tcp':<10} {drive(tcp, seconds, connections):>12.0f}")
            if not hasattr(server, "start_unix_listener"):  # a version without Unix listeners, to compare with
                continue
            adopted_listener = None
            if hasattr(server, "start_adopted_listener"):  # not in every version either
                from wirehawk.web import AdoptedListenConfig

                adopted_listener = server.start_adopted_listener(AdoptedListenConfig(name="bench"))

                def adopted(listener: object = adopted_listener, server: SyncServer = server) -> socket.socket:
                    ours, theirs = socket.socketpair()
                    server.adopt_connection(listener, theirs, remote_address="203.0.113.7")
                    return ours

            from wirehawk.web import UnixListenConfig

            with tempfile.TemporaryDirectory(prefix="wh-") as directory:
                path = str(Path(directory) / "bench.sock")
                server.start_unix_listener(UnixListenConfig(path=path))

                def unix(path: str = path) -> socket.socket:
                    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    s.connect(path)
                    return s

                drive(unix, 0.5, connections)
                print(f"{mode.name.lower():<10} {'unix':<10} {drive(unix, seconds, connections):>12.0f}")
                if adopted_listener is not None:
                    drive(adopted, 0.5, connections)
                    print(f"{mode.name.lower():<10} {'adopted':<10} {drive(adopted, seconds, connections):>12.0f}")
                # With the other listeners running: TCP again.
                print(f"{mode.name.lower():<10} {'tcp+others':<10} {drive(tcp, seconds, connections):>12.0f}")
        finally:
            server.stop()


if __name__ == "__main__":
    main()
