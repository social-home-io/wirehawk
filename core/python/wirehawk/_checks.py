"""Checks shared by the config dataclasses of the packages."""

from __future__ import annotations

import sys
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .tls import TLSConfig


def check_duration(name: str, seconds: float, *, allow_zero: bool = False) -> None:
    """Refuse a duration that is not finite (NaN, infinity, an ``int`` beyond every ``float``) or not positive."""
    if not abs(seconds) <= sys.float_info.max:  # also true for NaN; an int is compared without a conversion
        raise ValueError(f"{name} must be a finite number of seconds")
    if seconds < 0 or (seconds == 0 and not allow_zero):
        raise ValueError(f"{name} must be {'>= 0' if allow_zero else '> 0'}, got {seconds!r}")


def check_type(name: str, value: object, expected: type) -> None:
    """Refuse a section that is no ``expected``. The error leaves the value out: it could hold credentials."""
    if not isinstance(value, expected):
        article = "an" if expected.__name__[0] in "AEIOU" else "a"
        raise TypeError(f"{name} must be {article} {expected.__name__}, not {type(value).__name__}")


def check_server_tls(tls: TLSConfig) -> None:
    """Refuse the TLS settings that are for clients only: on a server they would not apply."""
    if tls.pinned_sha256:
        raise ValueError(
            "pinned_sha256 is for clients only: a server verifies client certificates with ca_file and client_auth"
        )
