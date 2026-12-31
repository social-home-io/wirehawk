"""Shared fixtures: generated PKI and servers running on a background event loop."""

from __future__ import annotations

import asyncio
import datetime as dt
import errno
import ipaddress
import socket
import warnings
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, ExitStack, contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from wirehawk.client import ClientConfig
from wirehawk.tls import ClientAuth, TLSConfig
from wirehawk.web import (
    Application,
    BoundAddress,
    ExecutionConfig,
    ExecutionMode,
    ListenConfig,
    ServerConfig,
    SyncServer,
)


@dataclass(frozen=True)
class PKI:
    ca: Path
    server_cert: Path
    server_key: Path
    client_cert: Path
    client_key: Path
    other_cert: Path  # valid chain, but only for DNS:other.test
    other_key: Path
    foreign_cert: Path  # for the same names as server_cert, but not from the CA (self-signed)
    foreign_key: Path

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
    server, client, other, foreign = _key(), _key(), _key(), _key()
    paths = {
        "server": _write(d, "server", _issue("server", server, issuer, san=local, usage=SERVER_AUTH), server),
        "client": _write(d, "client", _issue("client", client, issuer, usage=CLIENT_AUTH), client),
        # A valid chain, but for another name only (hostname-mismatch tests).
        "other": _write(
            d, "other", _issue("other", other, issuer, san=[x509.DNSName("other.test")], usage=SERVER_AUTH), other
        ),
        "foreign": _write(d, "foreign", _issue("foreign", foreign, None, san=local, usage=SERVER_AUTH), foreign),
    }
    return PKI(ca_path, *paths["server"], *paths["client"], *paths["other"], *paths["foreign"])


def _quic_on_localhost_is_another(address: BoundAddress) -> bool:
    """Whether another program has the UDP port of an HTTP/3 server on ``::1``.

    The servers of the tests listen on 127.0.0.1, and a client asks ``localhost`` on ``::1`` first.
    The kernel picks a port that is free on 127.0.0.1 only: a program of macOS answers QUIC on one of
    these ports on IPv6, and every request over HTTP/3 then goes to that program.
    """
    if not address.http3 or address.host != "127.0.0.1":
        return False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as probe:
            probe.bind(("::1", address.port))
    except OSError as exc:
        return exc.errno == errno.EADDRINUSE
    return False


class ServerThread:
    """Runs an application on a :class:`SyncServer` (usable from sync and async tests)."""

    def __init__(self, app: Application, config: ServerConfig) -> None:
        self.app = app
        self.config = config
        self.server: SyncServer | None = None

    @property
    def _loop(self) -> asyncio.AbstractEventLoop | None:
        """The server's event loop (AUTO mode)."""
        assert self.server is not None
        loop_thread = self.server._loop_thread
        return loop_thread.loop if loop_thread is not None else None

    def __enter__(self) -> ServerThread:
        for attempts_left in reversed(range(16)):
            self.server = SyncServer(self.app, self.config)
            self.server.start()
            if not attempts_left or not any(map(_quic_on_localhost_is_another, self.server.addresses)):
                break
            self.server.stop()
        return self

    def __exit__(self, *exc: object) -> None:
        assert self.server is not None
        self.server.stop()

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
        io_threads: int = 0,
        file_threads: int = 4,
        **config: object,
    ) -> ServerThread:
        base = replace(
            app.config,
            listen=(ListenConfig(host="127.0.0.1", port=0, tls=tls, http3=http3),),
            execution=ExecutionConfig(
                mode=mode, handler_threads=handler_threads, io_threads=io_threads, file_threads=file_threads
            ),
            **config,
        )
        return ServerThread(app, base)

    return make


def _reserved_tcp_port(*, reuse_port: bool) -> Iterator[int]:
    """Reserve a TCP port that refuses new connections on Linux and macOS."""
    # XNU silently drops SYNs matching a bound, unconnected socket (TCPS_CLOSED).
    # An established connection holds its source port against other pytest workers
    # but only matches its own peer. New dials to that port get a reset.
    with socket.create_server(("127.0.0.1", 0)) as listener, socket.socket() as client:
        listener.settimeout(2)
        client.settimeout(2)
        if reuse_port:
            client.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        client.bind(("127.0.0.1", 0))
        client.connect(listener.getsockname())
        with listener.accept()[0]:
            yield int(client.getsockname()[1])


@contextmanager
def _retry_port_in_use[T](setup: Callable[[ExitStack], T]) -> Iterator[T]:
    for attempts_left in reversed(range(16)):
        with ExitStack() as stack:
            try:
                value = setup(stack)
            except OSError as exc:
                if exc.errno != errno.EADDRINUSE or not attempts_left:
                    raise
                # Shown in the pytest summary: many of these would point at a bug in the setup.
                warnings.warn(f"port taken, trying another one: {exc}", stacklevel=1)
                continue
            yield value
            return


@pytest.fixture
def retry_port_in_use() -> Callable[[Callable[[ExitStack], Any]], AbstractContextManager[Any]]:
    """Run a setup that needs one port number on several addresses, again with a new port if it is taken.

    The kernel picks a port that is free on one address only; another pytest worker may have the
    same number on the next one. ``setup`` enters what it opens on the stack it gets, so a failed
    attempt is undone. Errors in the ``with`` body are never retried.
    """
    return _retry_port_in_use


@pytest.fixture
def refused_port() -> Iterator[int]:
    yield from _reserved_tcp_port(reuse_port=False)


@pytest.fixture
def worker_port() -> Iterator[int]:
    # Only the workers listen on this port, with ListenConfig(reuse_port=True).
    # Before they start, connection probes should be refused immediately.
    yield from _reserved_tcp_port(reuse_port=True)


@pytest.fixture
def client_config() -> ClientConfig:
    return ClientConfig(trust_env=False)


@pytest.fixture
def _reset_defaults() -> Iterator[None]:
    """Isolate tests that exercise process-wide clients and their exit hooks."""
    import atexit

    from wirehawk.client.api import DefaultClient
    from wirehawk.client.async_api import DefaultAsyncClient

    def reset() -> None:
        for owner in (DefaultClient, DefaultAsyncClient):
            atexit.unregister(owner._close_at_exit)
            if owner._client is not None:
                owner._client._close_pools()
            owner._client = None

    reset()
    yield
    reset()
