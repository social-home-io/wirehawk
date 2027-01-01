"""Fan-out of JSON events to many WebSockets: what encoding once saves, and what one slow consumer costs.

``python benchmarks/websocket_fanout_bench.py [--form async|sync] [--sockets 30] [--deflate] [--slow]``

A child process opens the sockets over loopback and reads them empty, so the
numbers are the server's alone. Each case sends the same events to every socket
with ``send_*()``, which waits for the write only when much is queued already:

* ``send_json(event)``: encoded for every socket.
* ``send_json(event)``, all differ: as replies are, which no two sockets share.
* ``send_text(str)``: encoded and decoded once, the ``str`` goes to every socket.
* ``send_text(bytes)``: encoded once, the UTF-8 bytes go to every socket.
* ``dumps + decode, send_text(str)``: what ``send_json`` did before it passed the bytes on.

``--slow`` adds a socket that never reads, and compares a broadcast that awaits
every socket in turn with one bounded queue and one writer per socket.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import itertools
import os
import queue
import selectors
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from statistics import median
from typing import Any

from wirehawk.json import dumps
from wirehawk.web import (
    AccessLogConfig,
    Application,
    AsyncRequest,
    AsyncServer,
    ExecutionConfig,
    ListenConfig,
    ServerConfig,
    SyncRequest,
    SyncServer,
    WebSocketConfig,
)
from wirehawk.websocket import AsyncWebSocket, SyncWebSocket

ROUNDS = 15
IDS = itertools.count(1_000_000)
#: A state change as Home Assistant sends it, about 400 bytes of ASCII.
SMALL = {
    "id": 2,
    "type": "event",
    "event": {
        "event_type": "state_changed",
        "data": {
            "entity_id": "sensor.living_room_temperature",
            "new_state": {
                "entity_id": "sensor.living_room_temperature",
                "state": "21.4",
                "attributes": {"unit_of_measurement": "C", "device_class": "temperature", "friendly_name": "Living"},
                "last_changed": "2026-01-01T12:00:00.000000+00:00",
                "last_updated": "2026-01-01T12:00:00.000000+00:00",
            },
        },
        "origin": "LOCAL",
        "time_fired": "2026-01-01T12:00:00.000000+00:00",
    },
}
EVENTS: dict[str, tuple[Any, int]] = {  # name: (event, messages per socket and round)
    "400 B ASCII": (SMALL, 300),
    "400 B with umlauts": ({**SMALL, "name": "Wohnzimmer Kühlschrank Tür geöffnet"}, 300),
    "16 KiB ASCII": ({"id": 3, "type": "result", "result": [SMALL] * 36}, 100),
    "66 KiB ASCII": ({"id": 3, "type": "result", "result": [SMALL] * 150}, 40),
    "200 KiB ASCII": ({"id": 3, "type": "result", "result": [SMALL] * 450}, 15),
    "300 KiB ASCII": ({"id": 3, "type": "result", "result": [SMALL] * 690}, 10),
}


# ---- the child: sockets that read everything, and ones that read nothing -------------------------------------


def drain(port: int, count: int, slow: int, deflate: bool) -> None:
    sel = selectors.DefaultSelector()
    held = []
    for i in range(count + slow):
        s = socket.socket()
        if i >= count:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        s.connect(("127.0.0.1", port))
        key = base64.b64encode(os.urandom(16)).decode()
        ext = "Sec-WebSocket-Extensions: permessage-deflate\r\n" if deflate else ""
        s.sendall(
            f"GET /events HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n{ext}\r\n".encode()
        )
        head = b""
        while b"\r\n\r\n" not in head:
            head += s.recv(1)
        assert head.startswith(b"HTTP/1.1 101"), head
        held.append(s)
        if i < count:
            s.setblocking(False)
            sel.register(s, selectors.EVENT_READ)
    sel.register(sys.stdin, selectors.EVENT_READ)
    print("ready", flush=True)
    while True:
        for key_, _ in sel.select():
            if key_.fileobj is sys.stdin:
                return
            with contextlib.suppress(OSError):
                key_.fileobj.recv(1 << 20)  # type: ignore[union-attr]


def spawn(port: int, count: int, slow: int, deflate: bool) -> subprocess.Popen[str]:
    child = subprocess.Popen(
        [sys.executable, __file__, "--drain", str(port), "--sockets", str(count), "--slow-count", str(slow)]
        + (["--deflate"] if deflate else []),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    assert child.stdout is not None
    assert child.stdout.readline().strip() == "ready"
    return child


def config(count: int, **ws: Any) -> ServerConfig:
    return ServerConfig(
        listen=[ListenConfig(host="127.0.0.1", port=0)],
        access_log=AccessLogConfig(enabled=False),
        execution=ExecutionConfig(handler_threads=count + 8),
        websocket=WebSocketConfig(ping_interval=None, **ws),
    )


def report(name: str, samples: list[tuple[float, float, float]], sends: int) -> None:
    wall, loop, cpu = (median(s[i] for s in samples) / sends * 1e6 for i in range(3))
    print(f"  {name:<40} {wall:7.2f} µs wall  {loop:7.2f} µs caller CPU  {cpu:7.2f} µs process CPU")


def timed() -> tuple[float, float, float]:
    return time.perf_counter(), time.thread_time(), time.process_time()


def since(start: tuple[float, float, float]) -> tuple[float, float, float]:
    now = timed()
    return now[0] - start[0], now[1] - start[1], now[2] - start[2]


# ---- the cases --------------------------------------------------------------------------------------------------


async def async_before(sockets: list[AsyncWebSocket], event: Any) -> None:
    for ws in sockets:
        await ws.send_text(dumps(event).decode("utf-8"))


async def async_json(sockets: list[AsyncWebSocket], event: Any) -> None:
    for ws in sockets:
        await ws.send_json(event)


async def async_json_differ(sockets: list[AsyncWebSocket], event: Any) -> None:
    for ws in sockets:
        await ws.send_json(event | {"id": next(IDS)})


async def async_once_str(sockets: list[AsyncWebSocket], event: Any) -> None:
    data = dumps(event).decode("utf-8")
    for ws in sockets:
        await ws.send_text(data)


async def async_once_bytes(sockets: list[AsyncWebSocket], event: Any) -> None:
    data = dumps(event)
    for ws in sockets:
        await ws.send_text(data)


def sync_before(sockets: list[SyncWebSocket], event: Any) -> None:
    for ws in sockets:
        ws.send_text(dumps(event).decode("utf-8"))


def sync_json(sockets: list[SyncWebSocket], event: Any) -> None:
    for ws in sockets:
        ws.send_json(event)


def sync_json_differ(sockets: list[SyncWebSocket], event: Any) -> None:
    for ws in sockets:
        ws.send_json(event | {"id": next(IDS)})


def sync_once_str(sockets: list[SyncWebSocket], event: Any) -> None:
    data = dumps(event).decode("utf-8")
    for ws in sockets:
        ws.send_text(data)


def sync_once_bytes(sockets: list[SyncWebSocket], event: Any) -> None:
    data = dumps(event)
    for ws in sockets:
        ws.send_text(data)


NAMES = (
    "dumps + decode, send_text(str) each",
    "send_json(event) each",
    "send_json(event) each, all differ",
    "encode once, send_text(str)",
    "encode once, send_text(bytes)",
)
ASYNC_CASES = dict(
    zip(NAMES, (async_before, async_json, async_json_differ, async_once_str, async_once_bytes), strict=True)
)
SYNC_CASES = dict(zip(NAMES, (sync_before, sync_json, sync_json_differ, sync_once_str, sync_once_bytes), strict=True))


# ---- async ----------------------------------------------------------------------------------------------------


async def run_async(args: argparse.Namespace) -> None:
    sockets: list[AsyncWebSocket] = []
    app = Application(config=config(args.sockets, write_timeout=args.write_timeout))

    @app.websocket("/events")
    async def events(request: AsyncRequest) -> None:
        ws = await request.websocket()
        sockets.append(ws)
        async for _ in ws:
            pass

    server = AsyncServer(app)
    await server.start()
    port = server.addresses[0].port
    child = await asyncio.to_thread(spawn, port, args.sockets, 1 if args.slow else 0, args.deflate)
    while len(sockets) < args.sockets + (1 if args.slow else 0):
        await asyncio.sleep(0.01)
    try:
        if args.slow:
            await slow_async(sockets, args)
            return
        for label, (event, count) in EVENTS.items():
            encoded = dumps(event)
            print(f"{label} ({len(encoded)} bytes), {len(sockets)} sockets, {count} events per round:")

            cases = ASYNC_CASES
            samples: dict[str, list[tuple[float, float, float]]] = {name: [] for name in cases}
            for _ in range(ROUNDS):  # the cases in turn, so that a busy moment of the machine hits them all
                for name, case in cases.items():
                    start = timed()
                    for _ in range(count):
                        await case(sockets, event)
                    samples[name].append(since(start))
            for name in cases:
                report(name, samples[name], count * len(sockets))
    finally:
        assert child.stdin is not None
        child.stdin.close()
        child.wait()
        await server.stop()


async def slow_async(sockets: list[AsyncWebSocket], args: argparse.Namespace) -> None:
    """One of the sockets never reads. Events for ``args.seconds``; how many reach the others?"""
    slow, healthy = sockets[-1], sockets[:-1]
    data = dumps(EVENTS["66 KiB ASCII"][0])
    print(f"{len(healthy)} sockets that read and one that doesn't, {len(data)} bytes per event, {args.seconds} s:")

    # 1. Await every socket in turn: the broadcast waits for the slow one.
    sent = 0

    async def in_turn() -> None:
        nonlocal sent
        while True:
            for ws in sockets:
                await ws.send_text(data)
            sent += 1

    start = time.perf_counter()
    task = asyncio.ensure_future(in_turn())
    if not args.write_timeout:
        await asyncio.sleep(args.seconds)
        print(f"  awaited in turn:    {sent:6d} events reached every reader, then it waits for the slow one for ever")
        task.cancel()
        slow.abort()
        return
    try:
        await task  # ends when write_timeout aborts the slow socket
    except Exception as e:
        took = time.perf_counter() - start
        print(f"  awaited in turn:    {sent:6d} events reached every reader; ended after {took:.1f} s by")
        print(f"                      {type(e).__name__}: {e}")


async def queues_async(args: argparse.Namespace) -> None:
    """The same with a bounded queue and a writer per socket: the slow one fills its own queue, and is dropped."""
    sockets: list[AsyncWebSocket] = []
    app = Application(config=config(args.sockets, write_timeout=args.write_timeout))

    @app.websocket("/events")
    async def events(request: AsyncRequest) -> None:
        ws = await request.websocket()
        sockets.append(ws)
        async for _ in ws:
            pass

    server = AsyncServer(app)
    await server.start()
    child = await asyncio.to_thread(spawn, server.addresses[0].port, args.sockets, 1, args.deflate)
    while len(sockets) < args.sockets + 1:
        await asyncio.sleep(0.01)
    data = dumps(EVENTS["66 KiB ASCII"][0])
    delivered = [0] * len(sockets)
    dropped: list[int] = []
    outboxes: list[asyncio.Queue[bytes]] = [asyncio.Queue(args.queue) for _ in sockets]

    async def writer(i: int) -> None:
        while True:
            await sockets[i].send_text(await outboxes[i].get())
            delivered[i] += 1

    writers = [asyncio.ensure_future(writer(i)) for i in range(len(sockets))]
    published = 0
    end = time.perf_counter() + args.seconds
    while time.perf_counter() < end:
        for i, outbox in enumerate(outboxes):
            if i in dropped:
                continue
            try:
                outbox.put_nowait(data)
            except asyncio.QueueFull:
                dropped.append(i)
                writers[i].cancel()
                sockets[i].abort()
        published += 1
        await asyncio.sleep(1 / args.rate)
    await asyncio.sleep(0.2)  # what is queued for the readers
    print(
        f"  queue of {args.queue} per socket: {min(delivered[:-1]):6d} of {published} events reached every reader; "
        f"dropped: socket {dropped} (the slow one is {len(sockets) - 1}) after it took {delivered[-1]} events, "
        f"with at most {args.queue * len(data) // 1024} KiB queued for it"
    )
    for w in writers:
        w.cancel()
    assert child.stdin is not None
    child.stdin.close()
    child.wait()
    await server.stop()


# ---- sync -----------------------------------------------------------------------------------------------------


def run_sync(args: argparse.Namespace) -> None:
    sockets: list[SyncWebSocket] = []
    app = Application(config=config(args.sockets, write_timeout=args.write_timeout))

    @app.websocket("/events")
    def events(request: SyncRequest) -> None:
        ws = request.websocket()
        sockets.append(ws)
        for _ in ws:
            pass

    server = SyncServer(app)
    server.start()
    child = spawn(server.addresses[0].port, args.sockets, 1 if args.slow else 0, args.deflate)
    while len(sockets) < args.sockets + (1 if args.slow else 0):
        time.sleep(0.01)
    try:
        if args.slow:
            slow_sync(sockets, args)
            return
        for label, (event, count) in EVENTS.items():
            encoded = dumps(event)
            print(f"{label} ({len(encoded)} bytes), {len(sockets)} sockets, {count} events per round:")

            sync_cases = SYNC_CASES
            samples: dict[str, list[tuple[float, float, float]]] = {name: [] for name in sync_cases}
            for _ in range(ROUNDS):
                for name, sync_case in sync_cases.items():
                    start = timed()
                    for _ in range(count):
                        sync_case(sockets, event)
                    samples[name].append(since(start))
            for name in sync_cases:
                report(name, samples[name], count * len(sockets))
    finally:
        assert child.stdin is not None
        child.stdin.close()
        child.wait()
        server.stop()


def slow_sync(sockets: list[SyncWebSocket], args: argparse.Namespace) -> None:
    healthy = sockets[:-1]
    data = dumps(EVENTS["66 KiB ASCII"][0])
    print(f"{len(healthy)} sockets that read and one that doesn't, {len(data)} bytes per event, {args.seconds} s:")
    if not args.write_timeout:
        delivered = [0] * len(sockets)
        dropped: list[int] = []
        outboxes: list[queue.Queue[bytes]] = [queue.Queue(args.queue) for _ in sockets]

        def writer(i: int) -> None:
            try:
                while True:
                    sockets[i].send_text(outboxes[i].get())
                    delivered[i] += 1
            except Exception:
                pass  # aborted below

        for i in range(len(sockets)):
            threading.Thread(target=writer, args=(i,), daemon=True).start()
        published = 0
        end = time.perf_counter() + args.seconds
        while time.perf_counter() < end:
            for i, outbox in enumerate(outboxes):
                if i in dropped:
                    continue
                try:
                    outbox.put_nowait(data)
                except queue.Full:
                    dropped.append(i)
                    sockets[i].abort()
            published += 1
            time.sleep(1 / args.rate)
        time.sleep(0.2)
        print(
            f"  queue of {args.queue} per socket: {min(delivered[:-1]):6d} of {published} events reached every "
            f"reader; dropped: socket {dropped} (the slow one is {len(sockets) - 1}) after it took "
            f"{delivered[-1]} events, with at most {args.queue * len(data) // 1024} KiB queued for it"
        )
        return
    sent = 0
    start = time.perf_counter()
    try:
        while True:
            for ws in sockets:
                ws.send_text(data)
            sent += 1
    except Exception as e:
        took = time.perf_counter() - start
        print(f"  sent in turn:       {sent:6d} events reached every reader; ended after {took:.1f} s by")
        print(f"                      {type(e).__name__}: {e}")


def prepare() -> None:
    """No network: the time to turn an encoded event into what the session takes, per message."""
    from wirehawk.websocket import _utf8

    print("Per message, without sending it:")
    for label, (event, _) in EVENTS.items():
        data = dumps(event)
        loops = 2_000_000 // max(len(data) // 64, 1)
        cases: dict[str, Callable[[], object]] = {
            "decode to str (before)": lambda data=data: data.decode("utf-8"),  # type: ignore[misc]
            "check the bytes (now)": lambda data=data: _utf8(data),  # type: ignore[misc]
            "dumps(event)": lambda event=event: dumps(event),  # type: ignore[misc]
        }
        for name, case in cases.items():
            best = []
            for _ in range(ROUNDS):
                start = time.perf_counter()
                for _ in range(loops):
                    case()
                best.append((time.perf_counter() - start) / loops * 1e9)
            print(f"  {label:<20} {name:<26} {median(best):10.0f} ns")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--form", choices=("async", "sync"), default="async")
    parser.add_argument("--sockets", type=int, default=30)
    parser.add_argument("--deflate", action="store_true", help="the sockets negotiate permessage-deflate")
    parser.add_argument("--slow", action="store_true", help="one more socket never reads")
    parser.add_argument("--seconds", type=float, default=3.0, help="how long the --slow cases publish")
    parser.add_argument("--queue", type=int, default=64, help="messages per socket in the --slow queue case")
    parser.add_argument("--rate", type=float, default=100.0, help="events per second in the --slow queue case")
    parser.add_argument("--write-timeout", type=float, default=0.0, help="WebSocketConfig.write_timeout (0: none)")
    parser.add_argument("--uvloop", action="store_true")
    parser.add_argument("--drain", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--slow-count", type=int, default=0, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.drain:
        drain(args.drain, args.sockets, args.slow_count, args.deflate)
        return
    if not args.slow:
        prepare()
    if args.form == "sync":
        run_sync(args)
        return
    factory = None
    if args.uvloop:
        import uvloop

        factory = uvloop.new_event_loop
    with asyncio.Runner(loop_factory=factory) as runner:
        runner.run(run_async(args))
        if args.slow and not args.write_timeout:
            runner.run(queues_async(args))


if __name__ == "__main__":
    main()
