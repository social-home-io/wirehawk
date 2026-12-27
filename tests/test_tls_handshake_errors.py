"""What a client says about a TLS handshake that failed: the certificate only if it was the certificate."""

from __future__ import annotations

import asyncio
import contextlib
import datetime as dt
import ipaddress
import socket
import ssl
import struct
import threading
from collections.abc import AsyncIterator, Callable, Iterator
from dataclasses import replace
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from wirehawk import TLSError
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient
from wirehawk.tls import TLSConfig, TLSVersion

DEADLINE = 10.0
CERTIFICATE = "certificate verify failed"
Script = Callable[[socket.socket], None]


@pytest.fixture(params=["sync", "async"])
def form(request: pytest.FixtureRequest) -> str:
    return str(request.param)


def config_for(tls: TLSConfig, *, http3: bool = False) -> ClientConfig:
    if http3:
        return ClientConfig(trust_env=False, tls=tls, http3=True, http_version=HTTPVersion.HTTP_3)
    return ClientConfig(trust_env=False, tls=tls)


async def failure(form: str, url: str, config: ClientConfig) -> str:
    """The message of the TLSError that a request ends with."""

    def blocking() -> None:
        with SyncClient(config=config) as c:
            c.get(url)

    with pytest.raises(TLSError) as info:
        if form == "sync":
            await asyncio.to_thread(blocking)
        else:
            async with AsyncClient(config=config) as c:
                await c.get(url)
    message = str(info.value)
    assert "TLS handshake failed: " in message
    return message


# ------------------------------------------------------------------ a server that ends the handshake at a known point
@contextlib.contextmanager
def peer(script: Script) -> Iterator[str]:
    """Runs `script` on each connection. What it waits for is what the client sent, so nothing here depends on time."""
    over = threading.Event()
    with socket.create_server(("127.0.0.1", 0)) as listener:

        def run() -> None:
            while True:
                conn, _ = listener.accept()
                with conn, contextlib.suppress(OSError):
                    if over.is_set():
                        return
                    conn.settimeout(DEADLINE)
                    script(conn)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        try:
            yield f"https://127.0.0.1:{listener.getsockname()[1]}/"
        finally:
            # A connection wakes accept(). Not every system does that for a listener that is shut down or closed.
            over.set()
            socket.create_connection(listener.getsockname(), DEADLINE).close()
            thread.join(DEADLINE)


def read_client_hello(conn: socket.socket) -> None:
    """All of it: closing a socket with unread bytes would send a reset instead of an end."""
    with conn.makefile("rb") as f:
        header = f.read(5)
        f.read(int.from_bytes(header[3:5]))


def reset(conn: socket.socket) -> None:
    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    conn.close()


def reset_before_certificate(conn: socket.socket) -> None:
    read_client_hello(conn)
    reset(conn)


def close_before_certificate(conn: socket.socket) -> None:
    read_client_hello(conn)


def alert_before_certificate(conn: socket.socket) -> None:
    read_client_hello(conn)
    conn.sendall(b"\x15\x03\x03\x00\x02\x02\x28")  # fatal, handshake_failure


def reset_after_certificate(cert: Path, key: Path) -> Script:
    """TLS 1.2: the client answers the certificate, and only then the connection is reset."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)

    def script(conn: socket.socket) -> None:
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = context.wrap_bio(incoming, outgoing, server_side=True)
        while not outgoing.pending:
            data = conn.recv(65536)
            if not data:
                return  # the client gave up
            incoming.write(data)
            with contextlib.suppress(ssl.SSLWantReadError):
                tls.do_handshake()
        conn.sendall(outgoing.read())  # with the certificate
        conn.recv(1)  # the client has looked at it
        reset(conn)

    return script


BEFORE = [
    pytest.param(reset_before_certificate, "reset by peer", id="reset"),
    pytest.param(close_before_certificate, "stream truncated", id="close"),
    pytest.param(alert_before_certificate, "ALERT_HANDSHAKE_FAILURE", id="alert"),
]


@pytest.mark.parametrize("verify", [True, False], ids=["verify", "no-verify"])
@pytest.mark.parametrize(("script", "cause"), BEFORE)
async def test_failure_before_the_certificate(form, pki, script: Script, cause: str, verify: bool) -> None:
    with peer(script) as url:
        message = await failure(form, url, config_for(replace(pki.client_tls(), verify=verify)))
    assert cause.lower() in message.lower()
    assert "certificate" not in message.lower()


@pytest.mark.parametrize("verify", [True, False], ids=["verify", "no-verify"])
async def test_no_common_protocol_version(form, pki, verify: bool) -> None:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(pki.server_cert, pki.server_key)

    def script(conn: socket.socket) -> None:
        with context.wrap_socket(conn, server_side=True):
            pass

    tls = replace(pki.client_tls(), verify=verify, minimum_version=TLSVersion.TLSv1_3)
    with peer(script) as url:
        message = await failure(form, url, config_for(tls))
    assert "protocol_version" in message.lower()
    assert "certificate" not in message.lower()


async def test_reset_after_an_unverified_certificate(form, pki) -> None:
    """verify=False: the certificate would not have passed, but nobody asked."""
    with peer(reset_after_certificate(pki.foreign_cert, pki.foreign_key)) as url:
        message = await failure(form, url, config_for(TLSConfig(verify=False)))
    assert "reset by peer" in message.lower()
    assert "certificate" not in message.lower()


async def test_reset_after_a_good_certificate(form, pki) -> None:
    with peer(reset_after_certificate(pki.server_cert, pki.server_key)) as url:
        message = await failure(form, url, config_for(pki.client_tls()))
    assert "reset by peer" in message.lower()
    assert "certificate" not in message.lower()


# ------------------------------------------------------------------ certificates that don't pass
@pytest.fixture(scope="module")
def forged(pki, tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    """In the name of the CA, but signed with another key.

    Here the TLS library reports the bad signature first and that the verification failed only after it. Without an
    authority key identifier, which would give it away as the certificate of another CA before that.
    """
    ca = x509.load_pem_x509_certificate(pki.ca.read_bytes())
    key, wrong = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.UTC)
    names = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([]))
        .issuer_name(ca.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=2))
        .add_extension(x509.SubjectAlternativeName(names), critical=True)
        .sign(wrong, hashes.SHA256())
    )
    d = tmp_path_factory.mktemp("forged")
    (d / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (d / "key.pem").write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return d / "cert.pem", d / "key.pem"


REASONS = {
    "untrusted": "self signed certificate",
    "wrong-name": "IP address mismatch",
    "forged": "certificate signature failure",
}


def bad_certificate(which: str, pki, forged: tuple[Path, Path]) -> tuple[Path, Path]:
    return {
        "untrusted": (pki.foreign_cert, pki.foreign_key),
        "wrong-name": (pki.other_cert, pki.other_key),
        "forged": forged,
    }[which]


@pytest.mark.parametrize("version", [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3], ids=["tls1.2", "tls1.3"])
@pytest.mark.parametrize("which", REASONS)
async def test_certificate_failure_says_so(form, pki, forged, which: str, version: ssl.TLSVersion) -> None:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = version
    context.load_cert_chain(*bad_certificate(which, pki, forged))

    def script(conn: socket.socket) -> None:
        with context.wrap_socket(conn, server_side=True) as tls:
            tls.recv(1)

    with peer(script) as url:
        message = await failure(form, url, config_for(pki.client_tls()))
    assert f"{CERTIFICATE}: {REASONS[which]}" in message


# ------------------------------------------------------------------ HTTP/3
@contextlib.asynccontextmanager
async def quic_peer(cert: Path, key: Path, *, alpn: list[str] | None, wrong_key: bool = False) -> AsyncIterator[str]:
    """With `wrong_key` it signs the handshake with another key than the certificate's."""
    pytest.importorskip("aioquic")
    from aioquic.asyncio import serve
    from aioquic.quic.configuration import QuicConfiguration

    config = QuicConfiguration(is_client=False, alpn_protocols=alpn)
    config.load_cert_chain(cert, key)
    if wrong_key:
        config.private_key = ec.generate_private_key(ec.SECP256R1())
    server = await serve("127.0.0.1", 0, configuration=config)
    try:
        yield f"https://127.0.0.1:{server._transport.get_extra_info('sockname')[1]}/"
    finally:
        server.close()


@pytest.mark.parametrize("verify", [True, False], ids=["verify", "no-verify"])
async def test_http3_failure_before_the_certificate(form, pki, verify: bool) -> None:
    """The server chose no protocol, which it says ahead of its certificate."""
    tls = replace(pki.client_tls(), verify=verify)
    async with quic_peer(pki.server_cert, pki.server_key, alpn=None) as url:
        message = await failure(form, url, config_for(tls, http3=True))
    assert "alert no application protocol" in message
    assert "certificate" not in message.lower()


async def test_http3_failure_after_an_unverified_certificate(form, pki) -> None:
    """verify=False, and the server does not have the key of its self-signed certificate."""
    async with quic_peer(pki.foreign_cert, pki.foreign_key, alpn=["h3"], wrong_key=True) as url:
        message = await failure(form, url, config_for(TLSConfig(verify=False), http3=True))
    assert "alert decrypt error" in message
    assert "certificate" not in message.lower()


@pytest.mark.parametrize("which", REASONS)
async def test_http3_certificate_failure_says_so(form, pki, forged, which: str) -> None:
    async with quic_peer(*bad_certificate(which, pki, forged), alpn=["h3"]) as url:
        message = await failure(form, url, config_for(pki.client_tls(), http3=True))
    assert f"{CERTIFICATE}: {REASONS[which]}" in message
