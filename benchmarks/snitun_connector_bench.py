"""The ways a wirehawk server is reached through a SniTun tunnel, next to no tunnel at all.

``python benchmarks/snitun_connector_bench.py piece <variant> <protocol> --out results.jsonl``
``python benchmarks/snitun_connector_bench.py report results.jsonl``

Variants, all with the same application, certificate and reference SniTun server, and with
TLS ended by wirehawk:

- ``python-tcp``: the ``snitun`` Python client on the application's event loop; it forwards
  every caller to the server's TLS port over a loopback TCP connection.
- ``forward-tcp``: ``snitun_forward`` of snitun_client, a process of its own, which does the
  same natively. Its path comes from ``--forward`` or ``SNITUN_FORWARD``.
- ``plugin``: ``wirehawk.plugins.snitun`` on an adopted listener.
- ``direct``: the callers connect to the server's TLS port; no tunnel. The upper bound.

One ``piece`` starts three groups of processes, measures every cell once and ends them:
(A) the reference SniTun server (``connectors/snitun/tests/snitun_reference_server.py``,
which needs the server installed as docs/development.md says), (B) the application, and
(C) the callers, up to four processes of ``asyncio`` TLS clients.

Cells: 1000 idle callers (resident memory of B); small GETs on kept connections and with a
new TLS connection per request, with 1, 100 and 1000 callers; an 8 MiB response and an 8 MiB
request body on 4 callers; WebSocket echo of 212-byte messages with 1 and 100 callers.
In those the callers send as fast as they are answered. The ``paced`` cells send at a fixed
rate instead, at times that do not depend on the answers (exponential gaps), and their
latency counts from the time a request was due: 200 a second on 20 kept connections for a
GET with an ``async def`` handler, for a GET with a ``def`` handler (a worker thread) and
for WebSocket messages, and two a second on 4 connections for the 8 MiB bodies.
``--cell paced`` measures those only; a cell's name without its last part selects its group.

``--busy 5/10`` keeps the application's event loop busy while the cells run: a task computes
for 5 ms, in Python and so with the interpreter lock held, then sleeps 5 ms, again and
again. That is an application that leaves its loop half of the time, in steps of the length
of one slow callback. The loop is the one the ``async def`` handlers run on, and the
``snitun`` Python client forwards on it. The task's CPU time, half a core, is in the
application's: under ``--busy`` the latency compares the variants, not the CPU time.

For every cell: operations per second, the callers' latency (p50, p99), the CPU time B used
per operation (and ``snitun_forward``, which is B's helper), and how much of a core A and C
used. A and C are Python: where A is near one core the rate says how fast A is, not B, and
only the CPU time per operation compares the variants. ``report`` marks those cells.

Run the pieces in turn, several rounds, on a quiet machine; ``report`` gives the median and
the range over the rounds.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import json
import os
import random
import socket
import ssl
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
REFERENCE = ROOT / "connectors/snitun/tests/snitun_reference_server.py"
VARIANTS = ("python-tcp", "forward-tcp", "plugin", "direct")
DOMAIN = "tunnel.test"
BODY = 8 * 1024 * 1024
MESSAGE = 212
SMALL = b"GET /small HTTP/1.1\r\nhost: bench\r\n\r\n"
THREAD = b"GET /thread HTTP/1.1\r\nhost: bench\r\n\r\n"
TICK = os.sysconf("SC_CLK_TCK")
#: (cell, kind, callers, operations a second of all callers or 0: as fast as they are answered);
#: the first runs on a fresh B.
CELLS = (
    ("idle-1000", "idle", 1000, 0),
    ("keep-1", "keep", 1, 0),
    ("keep-100", "keep", 100, 0),
    ("keep-1000", "keep", 1000, 0),
    ("new-1", "new", 1, 0),
    ("new-100", "new", 100, 0),
    ("new-1000", "new", 1000, 0),
    ("down-4", "down", 4, 0),
    ("up-4", "up", 4, 0),
    ("ws-1", "ws", 1, 0),
    ("ws-100", "ws", 100, 0),
    ("paced-get", "keep", 20, 200),
    ("paced-thread", "thread", 20, 200),
    ("paced-ws", "ws", 20, 200),
    ("paced-down", "down", 4, 2),
    ("paced-up", "up", 4, 2),
)


# ---- (B) the application


async def serve(spec: dict[str, Any]) -> None:
    from wirehawk.web import (
        AdoptedListenConfig,
        Application,
        AsyncRequest,
        AsyncServer,
        ExecutionConfig,
        ListenConfig,
        Response,
        ServerConfig,
        SyncRequest,
        TLSConfig,
    )

    app = Application()
    body = bytes(BODY)

    @app.get("/small")
    async def small(request: AsyncRequest) -> Response:
        return Response(text="hello through the tunnel\n")

    @app.get("/thread")
    def thread(request: SyncRequest) -> Response:
        return Response(text="hello through the tunnel\n")

    @app.get("/down")
    async def down(request: AsyncRequest) -> Response:
        return Response(body=body)

    @app.post("/up")
    async def up(request: AsyncRequest) -> Response:
        return Response(text=str(len(await request.read())))

    @app.websocket("/ws")
    async def ws(request: AsyncRequest) -> None:
        session = await request.websocket()
        async for message in session:
            await session.send_bytes(message.data)

    tls = TLSConfig(cert_file=spec["cert"], key_file=spec["key"])
    config = ServerConfig(
        listen=(ListenConfig(host="127.0.0.1", port=0, tls=tls),), execution=ExecutionConfig(io_threads=1)
    )
    server = AsyncServer(app, config)
    await server.start()
    port = server.addresses[0].port
    key, iv, token = bytes.fromhex(spec["aes_key"]), bytes.fromhex(spec["aes_iv"]), spec["token"].encode()
    keep: list[Any] = []
    if spec["variant"] == "plugin":
        from wirehawk.plugins.snitun import AsyncSniTunConnector, SniTunConfig, SniTunCredentials

        listener = await server.start_adopted_listener(AdoptedListenConfig(name="tunnel", tls=tls))
        connector = AsyncSniTunConnector(listener, SniTunConfig(host="127.0.0.1", port=spec["peer_port"]))
        await connector.connect(
            SniTunCredentials(token=token, aes_key=key, aes_iv=iv, protocol_version=spec["protocol"])
        )
        keep.append(connector)
    elif spec["variant"] == "python-tcp":
        from snitun.client.client_peer import ClientPeer
        from snitun.client.connector import EndpointConnector

        peer = ClientPeer("127.0.0.1", spec["peer_port"])
        await peer.start(EndpointConnector("127.0.0.1", port), token, key, iv, protocol_version=spec["protocol"])
        keep.append(peer)
    if spec["busy"]:
        block, pause = spec["busy"][0] / 1e3, (spec["busy"][1] - spec["busy"][0]) / 1e3

        async def busy() -> None:
            while True:
                until = time.perf_counter() + block
                while time.perf_counter() < until:
                    pass
                await asyncio.sleep(pause)

        keep.append(asyncio.create_task(busy()))
    print(json.dumps({"port": port}), flush=True)
    await asyncio.get_running_loop().run_in_executor(None, sys.stdin.read)  # until the parent closes it
    os._exit(0)


# ---- (C) the callers


class Caller:
    """One caller of a load process."""

    def __init__(self, spec: dict[str, Any], context: ssl.SSLContext) -> None:
        self.spec = spec
        self.context = context
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None
        self.latencies: list[float] = []
        self.operations = 0
        self.errors = 0
        self.kinds: dict[str, int] = {}

    async def open(self) -> None:
        spec = self.spec
        self.reader, self.writer = await asyncio.open_connection(
            spec["host"], spec["port"], ssl=self.context, server_hostname=spec["sni"]
        )
        sock = self.writer.get_extra_info("socket")
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def close(self) -> None:
        if self.writer is not None:
            self.writer.close()
        self.reader = self.writer = None

    async def exchange(self, request: bytes, body: bytes = b"") -> int:
        """One HTTP/1.1 request on the open connection; the size of the response body."""
        assert self.reader is not None and self.writer is not None
        self.writer.write(request)
        if body:
            self.writer.write(body)
            await self.writer.drain()
        head = await self.reader.readuntil(b"\r\n\r\n")
        if not head.startswith(b"HTTP/1.1 200"):
            raise RuntimeError(head[:40].decode("latin-1"))
        at = head.lower().index(b"content-length:") + 15
        size = int(head[at : head.index(b"\r\n", at)])
        left = size
        while left > 0:  # readexactly() would join 8 MiB into one object
            left -= len(await self.reader.read(min(left, 1 << 20)))
        return size

    async def upgrade(self) -> None:
        assert self.reader is not None and self.writer is not None
        self.writer.write(
            b"GET /ws HTTP/1.1\r\nhost: bench\r\nupgrade: websocket\r\nconnection: Upgrade\r\n"
            b"sec-websocket-version: 13\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        )
        head = await self.reader.readuntil(b"\r\n\r\n")
        if not head.startswith(b"HTTP/1.1 101"):
            raise RuntimeError(head[:40].decode("latin-1"))

    async def echo(self, frame: bytes) -> None:
        assert self.reader is not None and self.writer is not None
        self.writer.write(frame)
        await self.reader.readexactly(4 + MESSAGE)  # binary, 16-bit length, not masked

    async def run(self, until: float) -> None:
        kind = self.spec["kind"]
        upload = b"POST /up HTTP/1.1\r\nhost: bench\r\ncontent-length: %d\r\n\r\n" % BODY
        payload = bytes(BODY) if kind == "up" else b""
        mask = b"\x01\x02\x03\x04"
        frame = b"\x82\xfe" + struct.pack("!H", MESSAGE) + mask + bytes(mask[i % 4] for i in range(MESSAGE))
        gap = self.spec["gap"]  # the mean time between two operations of a paced caller
        due = time.perf_counter()
        while time.perf_counter() < until:
            if gap:
                due += random.expovariate(1 / gap)
                if due >= until:
                    return
                await asyncio.sleep(max(0.0, due - time.perf_counter()))
            try:
                start = due if gap else time.perf_counter()  # a caller that is behind sends at once
                if kind == "keep":
                    await self.exchange(SMALL)
                elif kind == "thread":
                    await self.exchange(THREAD)
                elif kind == "new":
                    await self.open()
                    await self.exchange(SMALL)
                    self.close()
                elif kind == "down":
                    await self.exchange(b"GET /down HTTP/1.1\r\nhost: bench\r\n\r\n")
                elif kind == "up":
                    await self.exchange(upload, payload)
                else:
                    await self.echo(frame)
                self.latencies.append(time.perf_counter() - start)
                self.operations += 1
            except (OSError, RuntimeError, asyncio.IncompleteReadError, ssl.SSLError) as error:
                self.errors += 1
                step = "open" if self.writer is None else "exchange"
                label = f"{step}: {type(error).__name__}: {str(error)[:60]}"
                self.kinds[label] = self.kinds.get(label, 0) + 1
                self.close()
                if kind != "new":  # the other kinds have one connection, and it is gone
                    return
                await asyncio.sleep(0.01)  # a server that refuses at once is not asked in a hot loop


async def load(spec: dict[str, Any]) -> None:
    loop = asyncio.get_running_loop()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # the server's work is the same; the callers' is not measured
    context.set_alpn_protocols(["http/1.1"])
    callers = [Caller(spec, context) for _ in range(spec["callers"])]
    gate = asyncio.Semaphore(32)
    failed = 0

    async def prepare(caller: Caller) -> None:
        nonlocal failed
        async with gate:
            try:
                await caller.open()
                await caller.exchange(SMALL)
                if spec["kind"] == "ws":
                    await caller.upgrade()
            except (OSError, RuntimeError, asyncio.IncompleteReadError, ssl.SSLError):
                failed += 1

    if spec["kind"] != "new":
        await asyncio.gather(*(prepare(caller) for caller in callers))
    print(json.dumps({"ready": True, "failed": failed}), flush=True)
    await loop.run_in_executor(None, sys.stdin.readline)
    if spec["kind"] != "idle":
        until = time.perf_counter() + spec["seconds"]
        await asyncio.gather(*(caller.run(until) for caller in callers))
    latencies = sorted(latency for caller in callers for latency in caller.latencies)
    step = max(1, len(latencies) // 20000)
    kinds: dict[str, int] = {}
    for caller in callers:
        for kind, count in caller.kinds.items():
            kinds[kind] = kinds.get(kind, 0) + count
    result = {
        "kinds": kinds,
        "operations": sum(caller.operations for caller in callers),
        "errors": failed + sum(caller.errors for caller in callers),
        "latencies": latencies[::step],
    }
    print(json.dumps(result), flush=True)
    await loop.run_in_executor(None, sys.stdin.readline)  # the connections stay until the parent has measured
    os._exit(0)


# ---- one piece


def cpu_seconds(pid: int) -> float:
    fields = Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()
    return (int(fields[11]) + int(fields[12])) / TICK


def thread_seconds(pid: int) -> dict[str, float]:
    """CPU seconds by thread name."""
    out: dict[str, float] = {}
    for task in Path(f"/proc/{pid}/task").iterdir():
        try:
            name, _, rest = (task / "stat").read_text().partition("(")[2].rpartition(")")
        except OSError:
            continue
        fields = rest.split()
        out[name] = out.get(name, 0.0) + (int(fields[11]) + int(fields[12])) / TICK
    return out


def rss_kib(pid: int) -> int:
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1])
    return 0


def own_address() -> str:
    """An address of this machine that is not loopback: where callers reach the SniTun server."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect(("192.0.2.1", 9))
        return str(probe.getsockname()[0])


def certificate(directory: Path) -> tuple[str, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "bench")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=2))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(f"*.{DOMAIN}")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_file, key_file = directory / "cert.pem", directory / "key.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return str(cert_file), str(key_file)


def child(*args: str, **kwargs: Any) -> subprocess.Popen[str]:
    return subprocess.Popen([sys.executable, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, **kwargs)


def line(process: subprocess.Popen[str]) -> str:
    assert process.stdout is not None
    text = process.stdout.readline()
    if not text:
        raise RuntimeError(f"{process.args!r} ended early")
    return text


def piece(
    variant: str,
    protocol: int,
    seconds: float,
    forward: str | None,
    out: Path,
    round_: int,
    only: list[str],
    busy: tuple[float, float] | None,
) -> None:
    from cryptography.fernet import Fernet

    processes: list[subprocess.Popen[str]] = []
    with tempfile.TemporaryDirectory() as tmp:
        try:
            cert, key = certificate(Path(tmp))
            fernet = Fernet.generate_key()
            outside = own_address()
            reference = child(str(REFERENCE), f"--fernet-key={fernet.decode()}", f"--caller-v4={outside}")
            processes.append(reference)
            ports = json.loads(line(reference))
            hostname = f"bench.{DOMAIN}"
            aes_key, aes_iv = os.urandom(32), os.urandom(16)
            token = Fernet(fernet).encrypt(
                json.dumps(
                    {
                        "valid": time.time() + 3600,
                        "hostname": hostname,
                        "aes_key": aes_key.hex(),
                        "aes_iv": aes_iv.hex(),
                        "protocol_version": protocol,
                    }
                ).encode()
            )
            spec = {
                "variant": variant,
                "protocol": protocol,
                "cert": cert,
                "key": key,
                "peer_port": ports["peer_port"],
                "token": token.decode(),
                "aes_key": aes_key.hex(),
                "aes_iv": aes_iv.hex(),
                "busy": busy,
            }
            application = child(__file__, "serve", json.dumps(spec))
            processes.append(application)
            port = json.loads(line(application))["port"]
            helper: subprocess.Popen[str] | None = None
            if variant == "forward-tcp":
                if not forward:
                    raise SystemExit("forward-tcp needs --forward or SNITUN_FORWARD: the snitun_forward binary")
                credentials = Path(tmp) / "credentials"
                credentials.write_text(
                    f"token={token.decode()}\naes_key={aes_key.hex()}\naes_iv={aes_iv.hex()}\n"
                    f"protocol_version={protocol}\n"
                )
                helper = subprocess.Popen(
                    [forward, str(credentials), "127.0.0.1", str(ports["peer_port"]), "127.0.0.1", str(port)],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.DEVNULL,
                    text=True,
                )
                processes.append(helper)
            target = ("127.0.0.1", port) if variant == "direct" else (outside, ports["sni_port"])
            time.sleep(0.5)  # the tunnel is known to the SniTun server

            for cell, kind, callers, rate in CELLS:
                if only and cell not in only and cell.rpartition("-")[0] not in only:
                    continue
                count = min(4, callers)
                workers = []
                for index in range(count):
                    share = callers // count + (1 if index < callers % count else 0)
                    load_spec = {
                        "kind": kind,
                        "callers": share,
                        "seconds": seconds,
                        "gap": callers / rate if rate else 0,
                        "host": target[0],
                        "port": target[1],
                        "sni": hostname,
                    }
                    workers.append(child(__file__, "load", json.dumps(load_spec)))
                processes.extend(workers)
                rss_before = rss_kib(application.pid), rss_kib(helper.pid) if helper else 0
                failed = sum(json.loads(line(worker))["failed"] for worker in workers)
                if kind == "idle":
                    time.sleep(2.0)
                watched = {"app": application.pid, "reference": reference.pid}
                if helper:
                    watched["helper"] = helper.pid
                before = {name: cpu_seconds(pid) for name, pid in watched.items()}
                load_before = sum(cpu_seconds(worker.pid) for worker in workers)
                threads_before = thread_seconds(application.pid)
                start = time.perf_counter()
                for worker in workers:
                    assert worker.stdin is not None
                    worker.stdin.write("go\n")
                    worker.stdin.flush()
                results = [json.loads(line(worker)) for worker in workers]
                took = time.perf_counter() - start
                after = {name: cpu_seconds(pid) for name, pid in watched.items()}
                load_after = sum(cpu_seconds(worker.pid) for worker in workers)
                threads_after = thread_seconds(application.pid)
                rss_after = rss_kib(application.pid), rss_kib(helper.pid) if helper else 0
                for worker in workers:
                    assert worker.stdin is not None
                    worker.stdin.close()
                for worker in workers:
                    worker.wait(30)
                    processes.remove(worker)
                latencies = sorted(value for result in results for value in result["latencies"])
                record = {
                    "variant": variant,
                    "protocol": protocol,
                    "round": round_,
                    "busy": busy,
                    "cell": cell,
                    "callers": callers,
                    "seconds": took,
                    "operations": sum(result["operations"] for result in results),
                    "errors": failed + sum(result["errors"] for result in results),
                    "error_kinds": {
                        kind: sum(result["kinds"].get(kind, 0) for result in results)
                        for kind in sorted({kind for result in results for kind in result["kinds"]})
                    },
                    "p50": latencies[len(latencies) // 2] if latencies else None,
                    "p99": latencies[min(len(latencies) - 1, len(latencies) * 99 // 100)] if latencies else None,
                    "cpu": {name: after[name] - before[name] for name in watched},
                    "cpu_load": load_after - load_before,
                    "threads": {
                        name: round(value - threads_before.get(name, 0.0), 3)
                        for name, value in threads_after.items()
                        if value - threads_before.get(name, 0.0) >= 0.01
                    },
                    "rss_before": rss_before,
                    "rss_after": rss_after,
                }
                with out.open("a", encoding="utf-8") as file:
                    file.write(json.dumps(record) + "\n")
                time.sleep(0.3)  # the callers' connections are gone from every process
        finally:
            for process in processes:
                process.kill()
            for process in processes:
                process.wait()
                for pipe in (process.stdin, process.stdout):
                    if pipe is not None:
                        pipe.close()


# ---- the table


def spread(values: list[float], digits: int = 0) -> str:
    if not values:
        return "-"
    middle = statistics.median(values)
    if len(values) == 1:
        return f"{middle:.{digits}f}"
    return f"{middle:.{digits}f} ({min(values):.{digits}f} to {max(values):.{digits}f})"


def report(path: Path) -> None:
    records = [json.loads(text) for text in path.read_text(encoding="utf-8").splitlines() if text]
    for r in records:
        r["busy"] = tuple(r.get("busy") or ())
    columns = sorted(
        {(r["variant"], r["protocol"], r["busy"]) for r in records}, key=lambda c: (c[2], VARIANTS.index(c[0]), c[1])
    )
    rounds = len({r["round"] for r in records})
    print(f"{rounds} rounds; median (lowest to highest). CPU: of the application's process per operation.")
    print("* the reference server used more than 0.85 of a core: the rate is its limit.\n")
    for cell, kind, callers, _rate in CELLS:
        if not any(r["cell"] == cell for r in records):
            continue
        print(f"### {cell}\n")
        if kind == "idle":
            print("| variant | resident memory with 1000 idle callers, MiB | growth per caller, KiB | helper, KiB |")
            print("|---|---|---|---|")
        else:
            unit = "MiB/s" if kind in ("down", "up") else "ops/s"
            per = "ms/MiB" if kind in ("down", "up") else "µs/op"
            print(f"| variant | {unit} | p50 ms | p99 ms | app {per} | helper {per} | A cores | C cores | errors |")
            print("|---|---|---|---|---|---|---|---|---|")
        for column in columns:
            variant, protocol, busy = column
            rows = [r for r in records if (r["cell"], r["variant"], r["protocol"], r["busy"]) == (cell, *column)]
            if not rows:
                continue
            name = variant if variant == "direct" else f"{variant} v{protocol}"
            if busy:
                name += f", busy {busy[0]:g}/{busy[1]:g}"
            if kind == "idle":
                total = [r["rss_after"][0] / 1024 for r in rows]
                growth = [(r["rss_after"][0] - r["rss_before"][0]) / callers for r in rows]
                helper = [(r["rss_after"][1] - r["rss_before"][1]) / callers for r in rows]
                print(f"| {name} | {spread(total, 1)} | {spread(growth, 1)} | {spread(helper, 1)} |")
                continue
            scale = BODY / (1024 * 1024) if kind in ("down", "up") else 1.0
            units = [r["operations"] * scale for r in rows]
            rate = [u / r["seconds"] for u, r in zip(units, rows, strict=True)]
            per_op = 1e3 if kind in ("down", "up") else 1e6
            app = [r["cpu"]["app"] / u * per_op for u, r in zip(units, rows, strict=True) if u]
            helper = [r["cpu"].get("helper", 0.0) / u * per_op for u, r in zip(units, rows, strict=True) if u]
            a_cores = [r["cpu"]["reference"] / r["seconds"] for r in rows]
            c_cores = [r["cpu_load"] / r["seconds"] for r in rows]
            limited = "*" if variant != "direct" and statistics.median(a_cores) > 0.85 else ""
            print(
                f"| {name} | {spread(rate, 1 if kind in ('down', 'up') else 0)}{limited} "
                f"| {spread([r['p50'] * 1e3 for r in rows if r['p50']], 2)} "
                f"| {spread([r['p99'] * 1e3 for r in rows if r['p99']], 2)} "
                f"| {spread(app, 1)} | {spread(helper, 1) if variant == 'forward-tcp' else '-'} "
                f"| {statistics.median(a_cores):.2f} | {statistics.median(c_cores):.2f} "
                f"| {sum(r['errors'] for r in rows)} |"
            )
        print()


def busy_loop(text: str) -> tuple[float, float]:
    block, _, period = text.partition("/")
    try:
        value = float(block), float(period)
    except ValueError:
        value = 0.0, 0.0
    if not 0 < value[0] < value[1]:
        raise argparse.ArgumentTypeError("the milliseconds computed and the period, as in 5/10")
    return value


def main() -> None:
    if len(sys.argv) == 3 and sys.argv[1] == "serve":
        asyncio.run(serve(json.loads(sys.argv[2])))
        return
    if len(sys.argv) == 3 and sys.argv[1] == "load":
        asyncio.run(load(json.loads(sys.argv[2])))
        return
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("piece", help="measure every cell once for one variant")
    run.add_argument("variant", choices=VARIANTS)
    run.add_argument("protocol", type=int, choices=(0, 1, 2))
    run.add_argument("--out", type=Path, required=True, help="results are appended, one JSON object a line")
    run.add_argument("--seconds", type=float, default=3.0, help="per cell")
    run.add_argument("--round", type=int, default=1)
    run.add_argument("--cell", action="append", default=[], help="only this cell or group of cells; may be repeated")
    run.add_argument(
        "--busy",
        type=busy_loop,
        metavar="MS/PERIOD",
        help="the application's event loop computes for MS of every PERIOD milliseconds, as in 5/10",
    )
    run.add_argument("--forward", default=os.environ.get("SNITUN_FORWARD"))
    table = commands.add_parser("report", help="the table of a results file")
    table.add_argument("results", type=Path)
    args = parser.parse_args()
    if args.command == "piece":
        piece(args.variant, args.protocol, args.seconds, args.forward, args.out, args.round, args.cell, args.busy)
    else:
        report(args.results)


if __name__ == "__main__":
    main()
