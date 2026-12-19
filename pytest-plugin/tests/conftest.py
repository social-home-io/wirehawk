"""Fixtures for the pytest-wirehawk tests."""

from __future__ import annotations

import datetime as dt
import ipaddress
from dataclasses import dataclass
from importlib.metadata import entry_points
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from wirehawk.tls import TLSConfig

pytest_plugins = ["pytester"]

#: Whether pytest-wirehawk is installed (pytest11 entry point) rather than only on PYTHONPATH.
PLUGIN_INSTALLED = any(ep.value == "wirehawk.testing.plugin" for ep in entry_points(group="pytest11"))


def pytest_configure(config: pytest.Config) -> None:
    # The repository's pytest.ini disables the entry point (-p no:wirehawk) so that
    # wirehawk is first imported after pytest-cov starts measuring; load it here.
    if not config.pluginmanager.has_plugin("wirehawk") and not config.pluginmanager.has_plugin(
        "wirehawk.testing.plugin"
    ):
        config.pluginmanager.import_plugin("wirehawk.testing.plugin")


@pytest.fixture
def plugin_args() -> list[str]:
    """Extra arguments so pytester runs load the plugin even without the entry point."""
    return [] if PLUGIN_INSTALLED else ["-p", "wirehawk.testing.plugin"]


@dataclass(frozen=True)
class SelfSigned:
    cert: Path
    key: Path

    def server_tls(self) -> TLSConfig:
        return TLSConfig(cert_file=self.cert, key_file=self.key, use_system_store=False)


@pytest.fixture(scope="session")
def self_signed(tmp_path_factory: pytest.TempPathFactory) -> SelfSigned:
    d = tmp_path_factory.mktemp("tls")
    # `cryptography` (installed with aioquic), not the openssl CLI: see tests/conftest.py.
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.UTC)
    san = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=2))
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
        .sign(key, hashes.SHA256())
    )
    (d / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (d / "key.pem").write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return SelfSigned(d / "cert.pem", d / "key.pem")
