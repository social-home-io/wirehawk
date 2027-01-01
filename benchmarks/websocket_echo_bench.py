"""WebSocket echo over loopback: messages per second, latency and the server's CPU time per message.

``python benchmarks/websocket_echo_bench.py [--mode auto|threaded|asgi|uvicorn]
[--sockets 1,8] [--messages 20000] [--rounds 3]``

The server runs in a child process, so its CPU time (user and system, all of its
threads) is the server's alone; this process is the client. Every socket sends a
400-byte text message, waits for the echo and sends the next one, so ``--sockets 1``
measures the latency of one round trip and more sockets the throughput. ``auto``
serves with an ``async def`` handler on the event loop, ``threaded`` with a ``def``
handler on a handler thread. ``asgi`` and ``uvicorn`` serve one ASGI application
with ``wirehawk.asgi`` and with uvicorn, both on uvloop. Compare runs on the same machine only.
"""

from __future__ import annotations

import argparse
import base64
import os
import selectors
import socket
import struct
import subprocess
import sys
import threading
import time
from statistics import median

from wirehawk.json import dumps
from wirehawk.web import (
    AccessLogConfig,
    Application,
    AsyncRequest,
    ExecutionConfig,
    ExecutionMode,
    ListenConfig,
    ServerConfig,
    SyncRequest,
    SyncServer,
    WebSocketConfig,
)

#: A state change as Home Assistant sends it, about 400 bytes of ASCII.
MESSAGE = dumps(
    {
        "id": 2,
        "type": "event",
        "event": {
            "event_type": "state_changed",
            "data": {
                "entity_id": "sensor.living_room_temperature",
                "new_state": {
                    "entity_id": "sensor.living_room_temperature",
                    "state": "21.4",
                    "attributes": {"unit_of_measurement": "C", "device_class": "temperature", "friendly_name": "Room"},
                    "last_changed": "2026-01-01T12:00:00.000000+00:00",
                    "last_updated": "2026-01-01T12:00:00.000000+00:00",
                },
            },
            "origin": "LOCAL",
            "time_fired": "2026-01-01T12:00:00.000000+00:00",
        },
    }
)
#: Masked with a zero key, which leaves the payload as it is.
FRAME = bytes([0x81, 0x80 | 126]) + struct.pack(">H", len(MESSAGE)) + bytes(4) + MESSAGE
ECHO = bytes([0x81, 126]) + struct.pack(">H", len(MESSAGE)) + MESSAGE


# ---- the child: the server ---------------------------------------------------------------------------------


async def asgi_echo(scope, receive, send) -> None:  # type: ignore[no-untyped-def]
    await receive()
    await send({"type": "websocket.accept"})
    while (message := await receive())["type"] == "websocket.receive":
        await send({"type": "websocket.send", "text": message["text"]})


def serve_uvicorn() -> None:
    import uvicorn

    sock = socket.create_server(("127.0.0.1", 0))
    server = uvicorn.Server(
        uvicorn.Config(
            asgi_echo,
            loop="uvloop",
            lifespan="off",
            log_level="warning",
            ws_ping_interval=None,
            ws_per_message_deflate=False,
        )
    )

    def stop() -> None:
        sys.stdin.read()
        server.should_exit = True

    threading.Thread(target=stop, daemon=True).start()
    print(sock.getsockname()[1], flush=True)
    server.run(sockets=[sock])


def serve(mode: str, sockets: int) -> None:
    if mode == "uvicorn":
        serve_uvicorn()
        return
    loop_factory = None
    if mode == "asgi":
        import uvloop

        loop_factory = uvloop.new_event_loop
    threaded = mode == "threaded"
    app = Application()
    config = ServerConfig(
        listen=[ListenConfig(host="127.0.0.1", port=0)],
        access_log=AccessLogConfig(enabled=False),
        execution=ExecutionConfig(
            mode=ExecutionMode.THREADED if threaded else ExecutionMode.AUTO,
            handler_threads=sockets + 4,
            loop_factory=loop_factory,
        ),
        websocket=WebSocketConfig(ping_interval=None, compression=False),
    )
    if threaded:

        @app.websocket("/echo")
        def echo_sync(request: SyncRequest) -> None:
            with request.websocket() as ws:
                for message in ws:
                    ws.send_text(message.data)

    elif mode == "asgi":
        from wirehawk.asgi import ASGIConfig, Lifespan, mount_asgi

        mount_asgi(app, asgi_echo, config=ASGIConfig(lifespan=Lifespan.OFF))
    else:

        @app.websocket("/echo")
        async def echo_async(request: AsyncRequest) -> None:
            async with await request.websocket() as ws:
                async for message in ws:
                    await ws.send_text(message.data)

    server = SyncServer(app, config)
    server.start()
    try:
        print(server.addresses[0].port, flush=True)
        sys.stdin.read()
    finally:
        server.stop()


def cpu_seconds(pid: int) -> float:
    """User and system time of a process, all threads."""
    with open(f"/proc/{pid}/stat", "rb") as f:
        fields = f.read().rsplit(b") ", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


# ---- this process: the client ------------------------------------------------------------------------------


def connect(port: int) -> socket.socket:
    s = socket.create_connection(("127.0.0.1", port))
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall(
        f"GET /echo HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
    )
    head = b""
    while b"\r\n\r\n" not in head:
        head += s.recv(1)
    assert head.startswith(b"HTTP/1.1 101"), head
    assert b"permessage-deflate" not in head, head
    return s


def echo(socks: list[socket.socket], messages: int) -> tuple[float, list[float]]:
    """Send ``messages`` in all, one at a time per socket. Returns the seconds it took and every round trip."""
    sel = selectors.DefaultSelector()
    sent: dict[socket.socket, float] = {}
    got: dict[socket.socket, int] = {}
    left = messages
    trips: list[float] = []
    clock = time.perf_counter
    start = clock()
    for s in socks:
        sel.register(s, selectors.EVENT_READ)
        got[s] = 0
        sent[s] = clock()
        s.sendall(FRAME)
        left -= 1
    open_ = len(socks)
    while open_:
        for key, _ in sel.select():
            s: socket.socket = key.fileobj  # type: ignore[assignment]
            data = s.recv(65536)
            assert data, "the server closed the socket"
            got[s] += len(data)
            if got[s] < len(ECHO):
                continue
            assert got[s] == len(ECHO)
            got[s] = 0
            now = clock()
            trips.append(now - sent[s])
            if left > 0:
                left -= 1
                sent[s] = now
                s.sendall(FRAME)
            else:
                sel.unregister(s)
                open_ -= 1
    return clock() - start, trips


def run(mode: str, sockets: int, messages: int, rounds: int) -> None:
    child = subprocess.Popen(
        [sys.executable, __file__, "--serve", "--mode", mode, "--sockets", str(sockets)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    assert child.stdout is not None and child.stdin is not None
    try:
        port = int(child.stdout.readline())
        socks = [connect(port) for _ in range(sockets)]
        echo(socks, max(sockets, messages // 10))  # warm-up
        samples = []
        for _ in range(rounds):
            cpu = cpu_seconds(child.pid)
            seconds, trips = echo(socks, messages)
            cpu = cpu_seconds(child.pid) - cpu
            trips.sort()
            p50, p99 = trips[len(trips) // 2], trips[len(trips) * 99 // 100]
            samples.append((messages / seconds, cpu / messages * 1e6, p50 * 1e6, p99 * 1e6))
        rate, cpu, p50, p99 = (median(s[i] for s in samples) for i in range(4))
        print(
            f"{mode:<9} {sockets:3d} sockets  {rate:8.0f} msg/s  {cpu:6.1f} µs server CPU/msg  "
            f"p50 {p50:6.1f} µs  p99 {p99:6.1f} µs",
            flush=True,
        )
        for s in socks:
            s.close()
    finally:
        child.stdin.close()
        child.wait(timeout=30)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--mode", choices=["auto", "threaded", "asgi", "uvicorn"], action="append")
    p.add_argument("--sockets", default="1,8", help="comma-separated numbers of sockets (default 1,8)")
    p.add_argument("--messages", type=int, default=20000, help="messages per round, all sockets together")
    p.add_argument("--rounds", type=int, default=3, help="rounds per case; the median is reported")
    p.add_argument("--serve", action="store_true", help=argparse.SUPPRESS)
    args = p.parse_args()
    if args.serve:
        serve(args.mode[0], int(args.sockets))
        return
    for mode in args.mode or ["auto", "threaded"]:
        for sockets in (int(n) for n in args.sockets.split(",")):
            run(mode, sockets, args.messages, args.rounds)


if __name__ == "__main__":
    main()
