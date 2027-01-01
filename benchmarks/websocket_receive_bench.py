"""Text messages that a server receives: wall time and CPU of the server per message, by language and size.

``python benchmarks/websocket_receive_bench.py [--form async|sync]``

Every text message is checked for UTF-8, which costs more for some texts than for
others. The client is a child process that sends frames it made before, so the
numbers are the server's alone. Compare runs on the same machine only.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import os
import socket
import struct
import subprocess
import sys
import threading
import time
from statistics import median

from wirehawk.web import (
    AccessLogConfig,
    Application,
    AsyncRequest,
    AsyncServer,
    ListenConfig,
    ServerConfig,
    SyncRequest,
    SyncServer,
    WebSocketConfig,
)

ROUNDS = 7
SIZES = (450, 4096, 65000)
TEXTS = {
    "ASCII JSON": '{"entity_id":"sensor.temperature","state":"21.5","attributes":{"friendly_name":"Living room"}},',
    "JSON, umlauts": '{"entity_id":"sensor.temperature","state":"21.5","attributes":{"unit":"°C","name":"Küche Tür"}},',
    "Russian": "Привет мир ",
    "Japanese": "日本語のテキスト、",
}


def frame(name: str, size: int) -> bytes:
    unit = TEXTS[name].encode()
    data = unit * (size // len(unit))
    return b"\x81" + struct.pack("!BH", 254, len(data)) + bytes(4) + data  # a mask of zeros


def send(port: int, name: str, size: int, batch: int, batches: int) -> None:
    """The child: ``batches`` times ``batch`` messages, then it waits for an answer, for each round."""
    with socket.create_connection(("127.0.0.1", port)) as s:
        key = base64.b64encode(os.urandom(16)).decode()
        s.sendall(
            f"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
        )
        while b"\r\n\r\n" not in s.recv(4096):
            pass
        data = frame(name, size) * batch
        for _ in range(ROUNDS):
            for _ in range(batches):
                s.sendall(data)
            s.recv(100)


def measure(form: str, name: str, size: int) -> tuple[float, float]:
    batch = max(1, 262_144 // size)
    batches = max(1, min(20_000, 100_000_000 // (size + 2000)) // batch)
    count = batch * batches
    rounds: list[tuple[float, float]] = []
    done = threading.Event()
    app = Application(
        config=ServerConfig(
            listen=[ListenConfig(host="127.0.0.1", port=0)],
            access_log=AccessLogConfig(enabled=False),
            websocket=WebSocketConfig(ping_interval=None),
        )
    )

    def note(wall: float, cpu: float) -> None:
        rounds.append(((time.perf_counter() - wall) / count, (time.process_time() - cpu) / count))

    def client(port: int) -> subprocess.Popen[bytes]:
        args = [str(port), name, str(size), str(batch), str(batches)]
        return subprocess.Popen([sys.executable, __file__, "--send", *args])

    if form == "async":

        @app.websocket("/ws")
        async def receive(request: AsyncRequest) -> None:
            ws = await request.websocket()
            for _ in range(ROUNDS):
                await ws.receive()
                start = time.perf_counter(), time.process_time()
                for _ in range(count - 1):
                    await ws.receive()
                note(*start)
                await ws.send_text("next")
            done.set()

        async def run() -> None:
            server = AsyncServer(app)
            await server.start()
            child = client(server.addresses[0].port)
            await asyncio.to_thread(done.wait, 60)
            child.wait()
            await server.stop()

        asyncio.run(run())
    else:

        @app.websocket("/ws")
        def receive_sync(request: SyncRequest) -> None:
            ws = request.websocket()
            for _ in range(ROUNDS):
                ws.receive()
                start = time.perf_counter(), time.process_time()
                for _ in range(count - 1):
                    ws.receive()
                note(*start)
                ws.send_text("next")
            done.set()

        server = SyncServer(app)
        server.start()
        child = client(server.addresses[0].port)
        done.wait(60)
        child.wait()
        server.stop()
    wall, cpu = (median(r[i] for r in rounds) * 1e6 for i in range(2))
    return wall, cpu


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--form", choices=("async", "sync"), default="async")
    parser.add_argument("--send", nargs=5, help=argparse.SUPPRESS)
    options = parser.parse_args()
    if options.send:
        send_port, text, *numbers = options.send
        send(int(send_port), text, *map(int, numbers))
        sys.exit()
    print(f"{'text':<14} {'bytes':>6} {'wall, µs':>9} {'CPU, µs':>9}")
    for text in TEXTS:
        for bytes_ in SIZES:
            wall_, cpu_ = measure(options.form, text, bytes_)
            print(f"{text:<14} {bytes_:>6} {wall_:>9.2f} {cpu_:>9.2f}", flush=True)
