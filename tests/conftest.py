"""Shared fixtures: generated PKI and servers running on a background event loop."""

from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
import threading
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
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


# Test certificates are made with `cryptography` (installed with aioquic), not
# the openssl CLI: its output depends on the installed version and default
# config (OpenSSL 1.1 and LibreSSL duplicate basicConstraints, which AWS-LC
# rightly rejects).
SERVER_AUTH = ExtendedKeyUsageOID.SERVER_AUTH
CLIENT_AUTH = ExtendedKeyUsageOID.CLIENT_AUTH


def _key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _write(d: Path, stem: str, cert: x509.Certificate, key: ec.EllipticCurvePrivateKey) -> tuple[Path, Path]:
    cert_path, key_path = d / f"{stem}.pem", d / f"{stem}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return cert_path, key_path


def _issue(
    subject: str,
    key: ec.EllipticCurvePrivateKey,
    issuer: tuple[x509.Certificate, ec.EllipticCurvePrivateKey] | None,
    *,
    ca: bool = False,
    san: list[x509.GeneralName] | None = None,
    usage: x509.ObjectIdentifier | None = None,
) -> x509.Certificate:
    now = dt.datetime.now(dt.UTC)
    issuer_name, signing_key = (issuer[0].subject, issuer[1]) if issuer else (_name(subject), key)
    b = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    )
    if ca:
        b = b.add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    if issuer:
        b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer[1].public_key()), critical=False)
    if san:
        b = b.add_extension(x509.SubjectAlternativeName(san), critical=False)
    if usage:
        b = b.add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
    return b.sign(signing_key, hashes.SHA256())


@pytest.fixture(scope="session")
def pki(tmp_path_factory: pytest.TempPathFactory) -> PKI:
    d = tmp_path_factory.mktemp("pki")
    ca_key = _key()
    ca_cert = _issue("wirehawk test CA", ca_key, None, ca=True)
    ca_path, _ = _write(d, "ca", ca_cert, ca_key)
    issuer = (ca_cert, ca_key)
    local = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    server, client, other = _key(), _key(), _key()
    paths = {
        "server": _write(d, "server", _issue("server", server, issuer, san=local, usage=SERVER_AUTH), server),
        "client": _write(d, "client", _issue("client", client, issuer, usage=CLIENT_AUTH), client),
        # A valid chain, but for another name only (hostname-mismatch tests).
        "other": _write(
            d, "other", _issue("other", other, issuer, san=[x509.DNSName("other.test")], usage=SERVER_AUTH), other
        ),
    }
    return PKI(ca_path, *paths["server"], *paths["client"], *paths["other"])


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
        if not self._ready.wait(30):
            raise TimeoutError(f"test server did not start within 30 s ({self.config.execution.mode.value} mode)")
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
