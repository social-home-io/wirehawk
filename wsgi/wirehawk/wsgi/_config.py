"""How a WSGI application is run."""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["WSGIConfig"]


@dataclass(frozen=True, slots=True, kw_only=True)
class WSGIConfig:
    """How :func:`~wirehawk.wsgi.mount_wsgi` runs an application."""

    #: The path under which clients know this server if a reverse proxy takes it off: ``"/shop"`` for a proxy
    #: that passes ``/shop/cart`` on as ``/cart``. The application gets it in front of its ``SCRIPT_NAME``, for
    #: the links that it makes. The prefix of a mount is no part of it.
    script_name: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.script_name, str):
            raise TypeError(f"script_name must be a str, not {type(self.script_name).__name__}")
        script_name = self.script_name.rstrip("/")
        if script_name and not script_name.startswith("/"):
            raise ValueError(f"script_name must start with '/', got {self.script_name!r}")
        if not script_name.isascii() or "%" in script_name:
            raise ValueError(f"script_name must be ASCII without percent-encoding, got {self.script_name!r}")
        object.__setattr__(self, "script_name", script_name)
