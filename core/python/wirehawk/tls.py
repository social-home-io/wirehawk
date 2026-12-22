"""TLS configuration shared by client and server (backed by AWS-LC)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import TYPE_CHECKING

from . import _core

if TYPE_CHECKING:
    from collections.abc import Sequence

__all__ = ["ClientAuth", "TLSConfig", "TLSInfo", "TLSVersion"]

StrPath = str | os.PathLike[str]


class TLSVersion(IntEnum):
    """Protocol versions (TLS 1.0/1.1 are intentionally unsupported)."""

    TLSv1_2 = 0x0303
    TLSv1_3 = 0x0304


class ClientAuth(str, Enum):
    """Server policy for client certificates (mutual TLS)."""

    NONE = "none"
    OPTIONAL = "optional"
    REQUIRED = "required"


def _path(p: StrPath | None) -> str:
    return os.fspath(p) if p is not None else ""


@dataclass(frozen=True, slots=True, kw_only=True)
class TLSConfig:
    """TLS settings for a client or a server listener.

    Client example (mutual TLS with a private CA)::

        TLSConfig(ca_file="ca.pem", cert_file="client.pem", key_file="client.key")

    Server example (require client certificates)::

        TLSConfig(cert_file="server.pem", key_file="server.key",
                  ca_file="clients-ca.pem", client_auth=ClientAuth.REQUIRED)
    """

    # ---- peer verification
    verify: bool = True
    check_hostname: bool = True
    use_system_store: bool = True
    ca_file: StrPath | None = None
    ca_path: StrPath | None = None
    ca_data: str | None = None
    #: Client only: the server certificate must have one of these public keys
    #: (base64 SHA-256). A server refuses the setting: it verifies client
    #: certificates with ``ca_file`` and ``client_auth``.
    pinned_sha256: Sequence[str] = ()
    # ---- own identity (server certificate, or client certificate for mTLS)
    cert_file: StrPath | None = None
    key_file: StrPath | None = None
    key_password: str | None = field(default=None, repr=False)
    cert_data: str | None = field(default=None, repr=False)  # may hold the private key too
    key_data: str | None = field(default=None, repr=False)
    pkcs12_file: StrPath | None = None
    pkcs12_data: bytes | None = field(default=None, repr=False)
    pkcs12_password: str | None = field(default=None, repr=False)
    # ---- server only
    client_auth: ClientAuth = ClientAuth.NONE
    # ---- protocol
    minimum_version: TLSVersion = TLSVersion.TLSv1_2
    maximum_version: TLSVersion | None = None
    ciphers: str | None = None
    #: Debugging only: append the secrets of every session to this file (NSS key
    #: log format, for Wireshark). Whoever reads it can decrypt the traffic. It
    #: is created with mode 0600, which the umask can only restrict further. An
    #: existing one must be a regular file of this user that has no other hard
    #: links and gives neither group nor others any access. Anything else
    #: raises TLSError when the TLS context is created.
    keylog_file: StrPath | None = None

    def __post_init__(self) -> None:
        if self.key_file and not (self.cert_file or self.cert_data):
            raise ValueError("key_file given without cert_file")
        if self.pkcs12_file and self.cert_file:
            raise ValueError("use either pkcs12_file or cert_file/key_file, not both")

    @property
    def has_identity(self) -> bool:
        return bool(self.cert_file or self.cert_data or self.pkcs12_file or self.pkcs12_data)

    def _check_server(self) -> None:
        if self.pinned_sha256:
            raise ValueError(
                "pinned_sha256 is for clients only: a server verifies client certificates with ca_file and client_auth"
            )

    def to_native(self, *, server: bool, alpn: Sequence[str] = (), quic: bool = False) -> _core.TlsOptions:
        """Translate to the native option struct (``ValueError`` for settings the role does not support)."""
        if server:
            self._check_server()
        o = _core.TlsOptions()
        o.server = server
        o.verify = self.verify
        o.check_hostname = self.check_hostname
        o.use_system_store = self.use_system_store
        o.ca_file = _path(self.ca_file)
        o.ca_dir = _path(self.ca_path)
        o.ca_data = self.ca_data or ""
        o.pins_sha256 = list(self.pinned_sha256)
        o.cert_file = _path(self.cert_file)
        o.key_file = _path(self.key_file)
        o.cert_data = self.cert_data or ""
        o.key_data = self.key_data or ""
        o.key_password = self.key_password or ""
        o.pkcs12_file = _path(self.pkcs12_file)
        if self.pkcs12_data:
            o.set_pkcs12_data(self.pkcs12_data)
        o.pkcs12_password = self.pkcs12_password or ""
        o.client_auth = ClientAuth(self.client_auth).value
        o.min_version = int(self.minimum_version)
        o.max_version = int(self.maximum_version) if self.maximum_version else 0
        o.ciphers = self.ciphers or ""
        o.alpn = list(alpn)
        o.keylog_file = _path(self.keylog_file)
        o.quic = quic
        return o

    def build(self, *, server: bool, alpn: Sequence[str] = (), quic: bool = False) -> _core.TlsContext:
        """Create the native TLS context (raises TLSError on bad material)."""
        return _core.TlsContext.create(self.to_native(server=server, alpn=alpn, quic=quic))


@dataclass(frozen=True, slots=True)
class TLSInfo:
    """Details of an established TLS session."""

    version: str
    cipher: str
    alpn: str
    sni: str
    session_reused: bool
    peer_certificate: bytes | None
    peer_chain: tuple[bytes, ...]

    @classmethod
    def from_native(cls, info: _core.TlsInfo | None) -> TLSInfo | None:
        if info is None:
            return None
        return cls(
            version=info.version,
            cipher=info.cipher,
            alpn=info.alpn,
            sni=info.sni,
            session_reused=info.session_reused,
            peer_certificate=info.peer_cert_der,
            peer_chain=tuple(info.peer_chain_der),
        )
