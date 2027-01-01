"""How an ASGI application is run."""

from __future__ import annotations

import enum
from dataclasses import dataclass

__all__ = ["ASGIConfig", "Lifespan"]


class Lifespan(enum.StrEnum):
    """Whether the application is told that the server starts and stops (ASGI's ``lifespan`` protocol)."""

    #: It is, and one that doesn't know the protocol (it raises, or returns at once) is served without.
    AUTO = "auto"
    #: It is, and one that doesn't know the protocol keeps the server from starting.
    ON = "on"
    #: It isn't.
    OFF = "off"


@dataclass(frozen=True, slots=True, kw_only=True)
class ASGIConfig:
    """How :func:`~wirehawk.asgi.mount_asgi` runs an application."""

    #: The path under which clients know this server if a reverse proxy takes it off: ``"/shop"`` for a proxy
    #: that passes ``/shop/cart`` on as ``/cart``. The application gets it back, in front of ``path`` and
    #: ``root_path``. The prefix of a mount is no part of it.
    root_path: str = ""
    lifespan: Lifespan = Lifespan.AUTO

    def __post_init__(self) -> None:
        if not isinstance(self.root_path, str):
            raise TypeError(f"root_path must be a str, not {type(self.root_path).__name__}")
        root_path = self.root_path.rstrip("/")
        if root_path and not root_path.startswith("/"):
            raise ValueError(f"root_path must start with '/', got {self.root_path!r}")
        if not root_path.isascii() or "%" in root_path:
            raise ValueError(f"root_path must be ASCII without percent-encoding, got {self.root_path!r}")
        object.__setattr__(self, "root_path", root_path)
        object.__setattr__(self, "lifespan", Lifespan(self.lifespan))
