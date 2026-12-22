"""A NUL byte in a path of ``TLSConfig`` is refused: the C library would open the file named by the part before it."""

from __future__ import annotations

import os
import stat
from dataclasses import replace
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.serialization import BestAvailableEncryption, load_pem_private_key, pkcs12
from cryptography.x509 import load_pem_x509_certificate
from wirehawk import ConnectionPool, TLSError
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient
from wirehawk.tls import ClientAuth, TLSConfig
from wirehawk.web import Application, AsyncServer, ListenConfig, ServerConfig, SyncServer

SUFFIX = "SUFFIX"  # what comes after the NUL byte
FIELDS = ["ca_file", "ca_path", "cert_file", "key_file", "pkcs12_file", "keylog_file"]
#: (server, quic)
ROLES = pytest.mark.parametrize(("server", "quic"), [(False, False), (False, True), (True, False), (True, True)])


def message(field: str) -> str:
    """The whole error: only the name of the field, nothing of the path."""
    return f"invalid {field}: the path contains a NUL byte"


def build(tls: TLSConfig, *, server: bool = False, quic: bool = False) -> object:
    return tls.build(server=server, alpn=["h3"] if quic else ["http/1.1"], quic=quic)


def refused(tls: TLSConfig, field: str, **role: bool) -> None:
    with pytest.raises(TLSError) as info:
        build(tls, **role)
    assert str(info.value) == message(field)


@pytest.fixture(autouse=True)
def _in_tmp_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Some paths below are relative: were they opened, a key log would be created there."""
    monkeypatch.chdir(tmp_path)


@pytest.fixture(scope="module")
def p12(pki, tmp_path_factory: pytest.TempPathFactory) -> Path:
    key = load_pem_private_key(pki.server_key.read_bytes(), None)
    cert = load_pem_x509_certificate(pki.server_cert.read_bytes())
    path = tmp_path_factory.mktemp("p12") / "server.p12"
    path.write_bytes(pkcs12.serialize_key_and_certificates(b"x", key, cert, None, BestAvailableEncryption(b"dummy")))
    return path


@pytest.fixture
def valid(pki, p12: Path, tmp_path: Path) -> dict[str, TLSConfig]:
    """For each path field, settings that use a valid one (in both roles)."""
    base = TLSConfig(cert_file=pki.server_cert, key_file=pki.server_key, use_system_store=False)
    (tmp_path / "ca").mkdir()
    key_log = tmp_path / "keys.log"
    key_log.write_bytes(b"# earlier\n")
    key_log.chmod(0o600)
    verify = {"client_auth": ClientAuth.REQUIRED}
    return {
        "ca_file": replace(base, ca_file=pki.ca, **verify),
        "ca_path": replace(base, ca_path=tmp_path / "ca", **verify),
        "cert_file": base,
        "key_file": base,
        "pkcs12_file": TLSConfig(pkcs12_file=p12, pkcs12_password="dummy", verify=False),
        "keylog_file": replace(base, keylog_file=key_log),
    }


@ROLES
@pytest.mark.parametrize("kind", [str, Path])
@pytest.mark.parametrize("field", FIELDS)
def test_nul_byte_after_a_valid_path(
    valid: dict[str, TLSConfig], field: str, kind: type[str] | type[Path], server: bool, quic: bool
) -> None:
    tls = valid[field]
    build(tls, server=server, quic=quic)
    path = os.fspath(getattr(tls, field))
    refused(replace(tls, **{field: kind(f"{path}\0{SUFFIX}")}), field, server=server, quic=quic)


@pytest.mark.parametrize("server", [False, True])
@pytest.mark.parametrize("value", ["\0", f"\0{SUFFIX}", "missing\0", f"missing\0{SUFFIX}", "a\0b\0c"])
@pytest.mark.parametrize("field", FIELDS)
def test_nul_byte_anywhere(valid: dict[str, TLSConfig], field: str, value: str, server: bool) -> None:
    refused(replace(valid[field], **{field: value}), field, server=server)
    assert sorted(os.listdir()) == ["ca", "keys.log"]  # no new file


def test_unused_paths_are_checked_too(pki, p12: Path) -> None:
    nul = f"x\0{SUFFIX}"
    pem, key = pki.server_cert.read_text(), pki.server_key.read_text()
    refused(TLSConfig(verify=False, ca_file=nul), "ca_file")
    refused(TLSConfig(verify=False, ca_path=nul), "ca_path")
    data = TLSConfig(cert_data=pem, key_data=key, verify=False)
    for server in (False, True):  # a server without client_auth reads no CA either
        refused(replace(data, ca_file=nul), "ca_file", server=server)
        refused(replace(data, cert_file=nul), "cert_file", server=server)
        refused(replace(data, key_file=nul), "key_file", server=server)
        refused(TLSConfig(pkcs12_data=p12.read_bytes(), pkcs12_file=nul), "pkcs12_file", server=server)


@pytest.mark.parametrize("field", ["ca_file", "ca_path", "cert_file", "key_file"])
def test_nothing_is_opened_before_the_check(valid: dict[str, TLSConfig], tmp_path: Path, field: str) -> None:
    new = tmp_path / "new.log"
    refused(replace(valid[field], **{field: f"x\0{SUFFIX}"}, keylog_file=new), field)
    assert not new.exists()
    # The other files are missing, which is not noticed.
    missing = TLSConfig(ca_file="missing", cert_file="missing", key_file="missing", keylog_file=f"{new}\0{SUFFIX}")
    refused(missing, "keylog_file")
    assert not new.exists()


@pytest.mark.parametrize("server", [False, True])
def test_other_settings_are_as_before(pki, server: bool) -> None:
    tls = pki.server_tls()
    build(replace(tls, key_password="a\0b", pkcs12_password="a\0b"), server=server)
    build(replace(tls, ca_file=None, ca_data=pki.ca.read_text() + "\0"), server=server)
    build(replace(tls, ca_file="", ca_path="", pkcs12_file="", keylog_file="", verify=False), server=server)  # unset


# ================================================================== the key log


def descriptors(path: Path) -> int:
    count = 0
    for fd in os.listdir("/proc/self/fd"):
        try:
            count += os.readlink(f"/proc/self/fd/{fd}") == str(path)
        except OSError:  # the listing's own descriptor
            continue
    return count


@ROLES
@pytest.mark.parametrize("kind", [str, Path])
def test_key_log_named_before_the_nul_byte_is_untouched(
    pki, tmp_path: Path, kind: type[str] | type[Path], server: bool, quic: bool
) -> None:
    path, absent = tmp_path / "keys.log", tmp_path / "absent.log"
    path.write_bytes(b"# earlier\n")
    path.chmod(0o600)
    for prefix in (path, absent):
        tls = replace(pki.server_tls(), keylog_file=kind(f"{prefix}\0{SUFFIX}"))
        refused(tls, "keylog_file", server=server, quic=quic)
    assert path.read_bytes() == b"# earlier\n" and stat.S_IMODE(path.stat().st_mode) == 0o600
    assert os.listdir(tmp_path) == ["keys.log"]
    if Path("/proc/self/fd").exists():
        assert descriptors(path) == 0


# ================================================================== clients and servers


@pytest.mark.parametrize("form", [SyncClient, AsyncClient])
@pytest.mark.parametrize("shared", [False, True])
@pytest.mark.parametrize("version", [HTTPVersion.AUTO, HTTPVersion.HTTP_3])
async def test_client_raises_on_the_first_request(pki, form, shared: bool, version: HTTPVersion) -> None:
    # verify= takes a path as well.
    config = ClientConfig(trust_env=False, http_version=version, tls=TLSConfig(use_system_store=False))
    pool = ConnectionPool(config, verify=f"{pki.ca}\0{SUFFIX}") if shared else None
    client = form(pool=pool) if shared else form(config, verify=f"{pki.ca}\0{SUFFIX}")
    url = "https://127.0.0.1:9/"  # never connected to
    try:
        with pytest.raises(TLSError) as info:
            client.get(url) if isinstance(client, SyncClient) else await client.get(url)
        assert str(info.value) == message("ca_file")
    finally:
        if isinstance(client, SyncClient):
            client.close()
        else:
            await client.close()
        if pool is not None:
            pool.close()


@pytest.mark.parametrize("form", [SyncServer, AsyncServer])
@pytest.mark.parametrize("field", ["cert_file", "keylog_file"])
async def test_server_does_not_start(valid: dict[str, TLSConfig], form, field: str) -> None:
    tls = replace(valid[field], **{field: f"{getattr(valid[field], field)}\0{SUFFIX}"})
    server = form(Application(), ServerConfig(listen=(ListenConfig(host="127.0.0.1", port=0, tls=tls),)))
    with pytest.raises(TLSError) as info:
        server.start() if isinstance(server, SyncServer) else await server.start()
    assert str(info.value) == message(field)
