"""Fixtures for the pytest-wirehawk tests."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from importlib.metadata import entry_points
from pathlib import Path

import pytest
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
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
            "-days",
            "2",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ],
        cwd=d,
        check=True,
        capture_output=True,
    )
    return SelfSigned(d / "cert.pem", d / "key.pem")
