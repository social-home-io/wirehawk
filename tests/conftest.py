"""Shared fixtures: generated PKI and servers running on a background event loop."""

from __future__ import annotations

import asyncio
import functools
import os
import shutil
import subprocess
import threading
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path

import pytest
from wirehawk.client import ClientConfig
from wirehawk.tls import ClientAuth, TLSConfig
from wirehawk.web import Application, ExecutionConfig, ExecutionMode, ListenConfig, Server, ServerConfig


@dataclass(frozen=True)
class PKI:
    ca: Path
    server_cert: Path
    server_key: Path
    client_cert: Path
    client_key: Path
    other_cert: Path  # valid chain, but only for DNS:other.test
    other_key: Path

    def server_tls(self, *, client_auth: ClientAuth = ClientAuth.NONE, other_host: bool = False) -> TLSConfig:
        return TLSConfig(
            cert_file=self.other_cert if other_host else self.server_cert,
            key_file=self.other_key if other_host else self.server_key,
            ca_file=self.ca,
            use_system_store=False,
            client_auth=client_auth,
        )

    def client_tls(self, *, with_cert: bool = False) -> TLSConfig:
        extra = {"cert_file": self.client_cert, "key_file": self.client_key} if with_cert else {}
        return TLSConfig(ca_file=self.ca, use_system_store=False, **extra)


# macOS ships LibreSSL as `openssl`, whose certificates AWS-LC does not chain
# to the test CA; prefer an OpenSSL 3 CLI (Homebrew's on the macOS runners).
_OPENSSL_CANDIDATES = (
    "/opt/homebrew/opt/openssl@3/bin/openssl",
    "/usr/local/opt/openssl@3/bin/openssl",
)


@functools.cache
def _openssl_cli() -> str:
    explicit = os.environ.get("WIREHAWK_TEST_OPENSSL")
    if explicit:
        return explicit
    found = shutil.which("openssl")
    candidates = [*_OPENSSL_CANDIDATES, *([found] if found else [])]
    for cli in candidates:
        if not Path(cli).is_file():
            continue
        version = subprocess.run([cli, "version"], check=False, capture_output=True, text=True).stdout
        if version.startswith("OpenSSL"):
            return cli
    raise RuntimeError(f"the test PKI needs an OpenSSL CLI (not LibreSSL); tried {candidates}")


def _openssl(*args: str, cwd: Path) -> None:
    subprocess.run([_openssl_cli(), *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture(scope="session")
def pki(tmp_path_factory: pytest.TempPathFactory) -> PKI:
    d = tmp_path_factory.mktemp("pki")
    _openssl(
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
        "-days",
        "2",
        "-subj",
        "/CN=wirehawk test CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign",
        cwd=d,
    )
    for name, ext in (
        ("server", "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth"),
        ("client", "extendedKeyUsage=clientAuth"),
        ("other", "subjectAltName=DNS:other.test\nextendedKeyUsage=serverAuth"),
    ):
        (d / f"{name}.ext").write_text(ext + "\n")
        _openssl(
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            f"{name}.key",
            "-out",
            f"{name}.csr",
            "-subj",
            f"/CN={name}",
            cwd=d,
        )
        _openssl(
            "x509",
            "-req",
            "-in",
            f"{name}.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            f"{name}.pem",
            "-days",
            "2",
            "-extfile",
            f"{name}.ext",
            cwd=d,
        )
    return PKI(
        d / "ca.pem",
        d / "server.pem",
        d / "server.key",
        d / "client.pem",
        d / "client.key",
        d / "other.pem",
        d / "other.key",
    )


class ServerThread:
    """Runs an application on its own event loop thread (usable from sync and async tests)."""

    def __init__(self, app: Application, config: ServerConfig) -> None:
        self.app = app
        self.config = config
        self.server: Server | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._ready = threading.Event()
        self._error: BaseException | None = None
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        if self.config.execution.mode is ExecutionMode.THREADED:
            try:
                self.server = Server(self.app, self.config)
                self.server.start_threaded()
            except BaseException as exc:
                self._error = exc
            self._ready.set()
            return
        loop = asyncio.new_event_loop()
        self._loop = loop

        async def start() -> None:
            self.server = Server(self.app, self.config)
            await self.server.start()

        try:
            loop.run_until_complete(start())
        except BaseException as exc:
            self._error = exc
            self._ready.set()
            return
        self._ready.set()
        loop.run_forever()
        loop.close()

    def __enter__(self) -> ServerThread:
        self._thread.start()
        self._ready.wait(30)
        if self._error:
            raise self._error
        return self

    def __exit__(self, *exc: object) -> None:
        assert self.server is not None
        if self._loop is None:
            self.server.stop_threaded()
            return
        fut = asyncio.run_coroutine_threadsafe(self.server.stop(), self._loop)
        fut.result(30)
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(30)

    def url(self, index: int = 0, host: str | None = None) -> str:
        assert self.server is not None
        a = self.server.addresses[index]
        return f"{a.scheme}://{host or a.host}:{a.port}"


ServeFn = Callable[..., ServerThread]


@pytest.fixture
def serve() -> ServeFn:
    """``with serve(app, tls=..., mode=...) as srv: srv.url()``"""

    def make(
        app: Application,
        *,
        tls: TLSConfig | None = None,
        http3: bool = False,
        mode: ExecutionMode = ExecutionMode.AUTO,
        handler_threads: int = 0,
        **config: object,
    ) -> ServerThread:
        base = replace(
            app.config,
            listen=(ListenConfig(host="127.0.0.1", port=0, tls=tls, http3=http3),),
            execution=ExecutionConfig(mode=mode, handler_threads=handler_threads),
            **config,
        )
        return ServerThread(app, base)

    return make


@pytest.fixture
def client_config() -> ClientConfig:
    return ClientConfig(trust_env=False)
