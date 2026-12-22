"""Checks shared by the config dataclasses of the packages."""

from __future__ import annotations

import sys


def check_duration(name: str, seconds: float, *, allow_zero: bool = False) -> None:
    """Refuse a duration that is not finite (NaN, infinity, an ``int`` beyond every ``float``) or not positive."""
    if not abs(seconds) <= sys.float_info.max:  # also true for NaN; an int is compared without a conversion
        raise ValueError(f"{name} must be a finite number of seconds")
    if seconds < 0 or (seconds == 0 and not allow_zero):
        raise ValueError(f"{name} must be {'>= 0' if allow_zero else '> 0'}, got {seconds!r}")
