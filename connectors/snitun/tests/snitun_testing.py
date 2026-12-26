"""What the SniTun connector's tests share: certificates, the reference server, and a rig.

The rig is a wirehawk server of one form with an adopted TLS listener and a
connector of the same form, behind one blocking interface, so that each test is
written once and runs with ``AsyncSniTunConnector`` on an ``AsyncServer`` and
with ``SyncSniTunConnector`` on a ``SyncServer``, each in both execution modes.

The folder is self-contained (the wheel tests run it against installed wheels,
without the repository's ``tests/``).
"""

from __future__ import annotations

import asyncio
import datetime as dt
import importlib.util
import ipaddress
import json
import os
import select
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from wirehawk.plugins.snitun import (
    AsyncSniTunConnector,
    SniTunConfig,
    SniTunConnector,
    SniTunCredentials,
    SyncSniTunConnector,
)
from wirehawk.tls import TLSConfig
from wirehawk.web import (
    AdoptedListenConfig,
    Application,
    AsyncRequest,
    AsyncServer,
    ExecutionConfig,
    ExecutionMode,
    ListenConfig,
    Listener,
    Response,
    ServerConfig,
    SyncRequest,
    SyncServer,
    json_response,
)

HERE = Path(__file__).parent
DEADLINE = 10.0
#: Every tunnel of a test run has a name of its own below this one; the certificate is for all of them.
DOMAIN = "tunnel.test"
BIG = os.urandom(256 * 1024) * 16  # 4 MiB: more than the tunnel and its sockets buffer


@dataclass(frozen=True)
class PKI:
    ca: Path
    cert: Path
    key: Path

    def server_tls(self) -> TLSConfig:
        return TLSConfig(cert_file=self.cert, key_file=self.key, ca_file=self.ca, use_system_store=False)

    def client_context(self, alpn: tuple[str, ...] = ("http/1.1",)) -> ssl.SSLContext:
        context = ssl.create_default_context(cafile=str(self.ca))
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.set_alpn_protocols(list(alpn))
        return context


def _certificate(
    subject: str,
    key: ec.EllipticCurvePrivateKey,
    issuer: tuple[x509.Certificate, ec.EllipticCurvePrivateKey] | None,
) -> x509.Certificate:
    now = dt.datetime.now(dt.UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer[0].subject if issuer else name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=issuer is None, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    )
    if issuer is None:
        usage = x509.KeyUsage(
            digital_signature=False,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=True,
            crl_sign=True,
            encipher_only=False,
            decipher_only=False,
        )
        builder = builder.add_extension(usage, critical=True)
    else:
        names = [x509.DNSName(f"*.{DOMAIN}"), x509.DNSName(DOMAIN)]
        builder = (
            builder.add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer[1].public_key()), critical=False
            )
            .add_extension(x509.SubjectAlternativeName(names), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        )
    return builder.sign(issuer[1] if issuer else key, hashes.SHA256())


def make_pki(directory: Path) -> PKI:
    ca_key, key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca = _certificate("wirehawk snitun test CA", ca_key, None)
    cert = _certificate("tunnel", key, (ca, ca_key))
    paths = PKI(directory / "ca.pem", directory / "server.pem", directory / "server.key")
    paths.ca.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    paths.cert.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    paths.key.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return paths


# ---- the reference server


def _own_address(family: socket.AddressFamily, towards: str) -> str | None:
    """An address of this machine that is not loopback: the one it would send from. Nothing is sent."""
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            probe.connect((towards, 9))
            address = str(probe.getsockname()[0])
        if ipaddress.ip_address(address).is_loopback or ipaddress.ip_address(address).is_link_local:
            return None
        with socket.socket(family, socket.SOCK_STREAM) as bound:
            bound.bind((address, 0))
    except (OSError, ValueError):
        return None
    return address


#: Where callers connect to the SniTun server, and so the address they have for it and for wirehawk. A
#: caller from loopback is one the server refuses from a tunnel: its rules trust loopback.
CALLER_V4 = _own_address(socket.AF_INET, "192.0.2.1") or ""
CALLER_V6 = _own_address(socket.AF_INET6, "2001:db8::1")


class Reference:
    """The reference SniTun server in a process of its own."""

    def __init__(self) -> None:
        self.fernet_key = Fernet.generate_key()
        # "=": a key may begin with "-". The process ends when its standard input closes.
        command = [sys.executable, str(HERE / "snitun_reference_server.py"), f"--fernet-key={self.fernet_key.decode()}"]
        command.append(f"--caller-v4={CALLER_V4}")
        if CALLER_V6:
            command.append(f"--caller-v6={CALLER_V6}")
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        assert self.process.stdout is not None
        line = self.process.stdout.readline()
        assert line, "the reference SniTun server did not start"
        ports = json.loads(line)
        self.peer_port: int = ports["peer_port"]
        self.sni_port: int = ports["sni_port"]
        self.sni_port_v6: int | None = ports["sni_port_v6"]
        self.sni_port_loopback: int = ports["sni_port_loopback"]
        self._names = 0
        self._answers = b""  # of state(): read and not handed out yet

    def hostname(self) -> str:
        """A name no other tunnel of this server has."""
        self._names += 1
        return f"t{os.getpid()}-{self._names}.{DOMAIN}"

    def token(self, *, hostname: str, version: int, key: bytes, iv: bytes, valid_for: float = 300) -> bytes:
        """What the service that manages the server issues: a Fernet token over these fields."""
        payload = {
            "valid": time.time() + valid_for,
            "hostname": hostname,
            "aes_key": key.hex(),
            "aes_iv": iv.hex(),
            "protocol_version": version,
        }
        return Fernet(self.fernet_key).encrypt(json.dumps(payload).encode())

    def credentials(self, hostname: str, version: int, **token: Any) -> SniTunCredentials:
        key, iv = os.urandom(32), os.urandom(16)
        return SniTunCredentials(
            token=self.token(hostname=hostname, version=version, key=key, iv=iv, **token),
            aes_key=key,
            aes_iv=iv,
            protocol_version=version,
        )

    def state(self, timeout: float = 1.5) -> str:
        """What the server holds for its tunnels, for the message of a test that found a caller stuck."""
        assert self.process.stdout is not None
        answers = self.process.stdout.fileno()  # read here, so that select() knows of every line there is
        asked = time.monotonic()
        self.process.send_signal(signal.SIGUSR1)
        while True:
            line, newline, rest = self._answers.partition(b"\n")
            if newline:
                self._answers = rest
                # An answer to an earlier question that came too late for it is not the answer to this one.
                if json.loads(line)["at"] >= asked:
                    return line.decode()
            elif not select.select([answers], [], [], max(0.0, asked + timeout - time.monotonic()))[0]:
                return f"no answer in {timeout:g} s: its loop does not run"
            elif more := os.read(answers, 65536):
                self._answers += more
            else:
                self.process.kill()  # it is gone already; this makes the wait a short one in any case
                return f"it has exited with {self.process.wait()}"

    def stop(self) -> None:
        self.process.kill()
        self.process.wait()
        for pipe in (self.process.stdin, self.process.stdout):
            if pipe is not None:
                pipe.close()


def reference_available() -> bool:
    missing = None
    if importlib.util.find_spec("snitun") is None:
        missing = "the reference SniTun server is not installed (connectors/snitun/tests/requirements-snitun.txt)"
    elif not CALLER_V4:
        missing = "this machine has no IPv4 address besides loopback for the callers to come from"
    if missing is None:
        return True
    if os.environ.get("WH_SNITUN_REFERENCE_REQUIRED") == "1":
        pytest.fail(missing)
    return False


# ---- the rig

FORMS = [
    pytest.param((connector, server, mode), id=f"{name}-{mode.name.lower()}")
    for name, connector, server in (
        ("async", AsyncSniTunConnector, AsyncServer),
        ("sync", SyncSniTunConnector, SyncServer),
    )
    for mode in (ExecutionMode.AUTO, ExecutionMode.THREADED)
]


class Rig:
    """A server, its adopted TLS listener and connectors of one form, driven by blocking calls."""

    def __init__(
        self, connector: type[SniTunConnector], server: type[Any], mode: ExecutionMode, pki: PKI, **config: Any
    ) -> None:
        self.form = connector
        self.mode = mode
        self.pki = pki
        self.app = Application()
        #: Handlers on "/slow" set `entered` and wait for `release`.
        self.entered = threading.Event()
        self.release = threading.Event()
        #: Handlers on "/hold" wait for `release` as well, then read their request body: how many bytes
        #: they got, and the name of the error that ended the reading (None: the body was whole).
        self.held: list[tuple[int, str | None]] = []
        self.connectors: list[SniTunConnector] = []
        self._routes()
        config.setdefault("listen", (ListenConfig(host="127.0.0.1", port=0),))
        cfg = ServerConfig(execution=ExecutionConfig(mode=mode, io_threads=2, handler_threads=8), **config)
        self._loop: asyncio.AbstractEventLoop | None = None
        self.server: Any = server(self.app, cfg)
        if server is AsyncServer:
            self._loop = asyncio.new_event_loop()
            self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
            self._thread.start()
        self._on_loop(self.server, "start")
        self.listener: Listener = self.start_listener("tunnel")

    def _routes(self) -> None:
        app = self.app

        def who(request: AsyncRequest | SyncRequest) -> Response:
            tls = request.tls
            return json_response(
                {
                    "listener": str(request.listener),
                    "remote": [request.remote_address.host, request.remote_address.port],
                    "client_ip": str(request.client_ip),
                    "version": request.http_version,
                    "secure": request.secure,
                    "alpn": tls.alpn if tls else None,
                    "sni": tls.sni if tls else None,
                }
            )

        if self.mode is ExecutionMode.THREADED:

            @app.get("/who")
            def who_sync(request: SyncRequest) -> Response:
                return who(request)

            @app.get("/slow")
            def slow_sync(request: SyncRequest) -> Response:
                self.entered.set()
                self.release.wait(DEADLINE)
                return Response(text="done")

            @app.post("/hold")
            def hold_sync(request: SyncRequest) -> Response:
                self.release.wait(3 * DEADLINE)
                read, error = 0, None
                try:
                    for chunk in request.iter_chunks():
                        read += len(chunk)
                except Exception as exc:
                    error = type(exc).__name__
                self.held.append((read, error))
                return Response(text="held")

            @app.get("/big")
            def big_sync(request: SyncRequest) -> Response:
                return Response(body=BIG)

            @app.post("/echo")
            def echo_sync(request: SyncRequest) -> Response:
                return Response(body=request.read())

            @app.websocket("/ws")
            def ws_sync(request: SyncRequest) -> None:
                ws = request.websocket()
                for message in ws:
                    if isinstance(message.data, bytes):
                        ws.send_bytes(message.data)
                    else:
                        ws.send_text(str(message.data))

        else:

            @app.get("/who")
            async def who_async(request: AsyncRequest) -> Response:
                return who(request)

            @app.get("/slow")
            async def slow_async(request: AsyncRequest) -> Response:
                self.entered.set()
                while not self.release.is_set():
                    await asyncio.sleep(0.01)
                return Response(text="done")

            @app.post("/hold")
            async def hold_async(request: AsyncRequest) -> Response:
                while not self.release.is_set():
                    await asyncio.sleep(0.01)
                read, error = 0, None
                try:
                    async for chunk in request.iter_chunks():
                        read += len(chunk)
                except Exception as exc:
                    error = type(exc).__name__
                self.held.append((read, error))
                return Response(text="held")

            @app.get("/big")
            async def big_async(request: AsyncRequest) -> Response:
                return Response(body=BIG)

            @app.post("/echo")
            async def echo_async(request: AsyncRequest) -> Response:
                return Response(body=await request.read())

            @app.websocket("/ws")
            async def ws_async(request: AsyncRequest) -> None:
                ws = await request.websocket()
                async for message in ws:
                    if isinstance(message.data, bytes):
                        await ws.send_bytes(message.data)
                    else:
                        await ws.send_text(str(message.data))

    def _on_loop(self, target: Any, method: str, *args: Any, timeout: float = DEADLINE, **kwargs: Any) -> Any:
        """``target.method(...)``: called directly in the sync form, awaited on the rig's loop in the async form."""
        if self._loop is None:
            return getattr(target, method)(*args, **kwargs)

        async def run() -> Any:
            result = getattr(target, method)(*args, **kwargs)
            assert asyncio.iscoroutine(result), f"{type(target).__name__}.{method} must be awaited"
            return await result

        return self.submit(run()).result(timeout)

    def submit(self, coroutine: Any) -> Any:
        """Schedule ``coroutine`` on the rig's loop (async form): a ``concurrent.futures.Future``."""
        assert self._loop is not None
        return asyncio.run_coroutine_threadsafe(coroutine, self._loop)

    def start_listener(self, name: str, *, tls: bool = True) -> Listener:
        config = AdoptedListenConfig(name=name, tls=self.pki.server_tls() if tls else None)
        listener = self._on_loop(self.server, "start_adopted_listener", config)
        assert isinstance(listener, Listener)
        return listener

    def stop_listener(self, listener: Listener | None = None, **kwargs: Any) -> None:
        self._on_loop(self.server, "stop_adopted_listener", listener or self.listener, **kwargs)

    def stop_server(self, **kwargs: Any) -> None:
        self._on_loop(self.server, "stop", **kwargs)

    def connector(
        self, reference: Reference | None = None, *, listener: Listener | None = None, **config: Any
    ) -> SniTunConnector:
        """A connector of the rig's form. Without ``host`` and ``port`` it points at ``reference``."""
        if reference is not None:
            config.setdefault("host", "127.0.0.1")
            config.setdefault("port", reference.peer_port)
        config.setdefault("connect_timeout", DEADLINE)
        made = self.form(listener or self.listener, SniTunConfig(**config))
        self.connectors.append(made)
        return made

    def call(self, connector: SniTunConnector, method: str, *args: Any, **kwargs: Any) -> Any:
        """``connector.method(...)``, blocking in both forms."""
        return self._on_loop(connector, method, *args, **kwargs)

    def begin(self, connector: SniTunConnector, method: str, *args: Any) -> Callable[[], Any]:
        """Start ``connector.method(...)`` without waiting for it; the result's ``()`` waits and returns."""
        if self._loop is not None:
            future = self.submit(getattr(connector, method)(*args))
            return lambda: future.result(DEADLINE)
        box: list[Any] = []

        def run() -> None:
            try:
                box.append((True, getattr(connector, method)(*args)))
            except BaseException as exc:
                box.append((False, exc))

        thread = threading.Thread(target=run, daemon=True)
        thread.start()

        def wait() -> Any:
            thread.join(DEADLINE)
            assert box, f"{method} did not return"
            ok, value = box[0]
            if not ok:
                raise value
            return value

        return wait

    def close(self) -> None:
        self.release.set()
        try:
            for connector in self.connectors:
                self.call(connector, "close")
            self.stop_server()
        finally:
            if self._loop is not None:
                self._loop.call_soon_threadsafe(self._loop.stop)
                self._thread.join(DEADLINE)
                self._loop.close()


# ---- callers: what an end user's browser is to the tunnel


def caller(
    pki: PKI,
    reference: Reference,
    hostname: str,
    *,
    alpn: tuple[str, ...] = ("http/1.1",),
    v6: bool = False,
    loopback: bool = False,
    timeout: float = DEADLINE,
) -> ssl.SSLSocket:
    """A TLS connection to the SniTun server for the tunnel ``hostname``: wirehawk ends the TLS.

    It comes from ``CALLER_V4``, or ``CALLER_V6`` with ``v6``, or 127.0.0.1 with ``loopback``.
    """
    address: tuple[str | None, int | None] = (CALLER_V4, reference.sni_port)
    if v6:
        address = (CALLER_V6, reference.sni_port_v6)
    elif loopback:
        address = ("127.0.0.1", reference.sni_port_loopback)
    raw = socket.create_connection(address, timeout=timeout)
    try:
        return pki.client_context(alpn).wrap_socket(raw, server_hostname=hostname)
    except BaseException:
        raw.close()
        raise


def wait_until(check: Callable[[], bool], timeout: float = DEADLINE) -> bool:
    deadline = time.monotonic() + timeout
    while not check():
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.005)
    return True
