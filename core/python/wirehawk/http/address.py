"""Network endpoints and protocol version labels shared by client and server."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

__all__ = ["Address", "http_version_label"]


@dataclass(frozen=True, slots=True)
class Address:
    """A transport endpoint: host (name or IP literal) and port.

    ``str(address)`` is ``host:port``, with IPv6 literals in brackets.
    """

    host: str
    port: int

    @classmethod
    def from_native(cls, pair: tuple[str, int]) -> Address:
        """Wrap the ``(host, port)`` pair the native layer reports."""
        return cls(pair[0], pair[1])

    def __str__(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"


_VERSION_LABELS: Final = {"1.0": "HTTP/1.0", "1.1": "HTTP/1.1", "2": "HTTP/2", "3": "HTTP/3"}


def http_version_label(native: str) -> str:
    """``"HTTP/1.1"``, ``"HTTP/2"`` or ``"HTTP/3"`` for the native ``"1.1"`` / ``"2"`` / ``"3"``."""
    return _VERSION_LABELS.get(native) or f"HTTP/{native}"
