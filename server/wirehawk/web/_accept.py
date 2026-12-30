"""What the server logs when it cannot accept connections."""

from __future__ import annotations

import errno
import functools
import logging
import os
from collections.abc import Callable

from .config import ServerLimits

# Here, not when it is needed: then no file can be opened any more, that of the module neither.
try:
    import resource
except ImportError:  # Windows
    resource = None  # type: ignore[assignment]

__all__ = ["accept_failure_logger"]

log = logging.getLogger("wirehawk.web")


def accept_failure_logger(limits: ServerLimits) -> Callable[[int, int], None]:
    """The callback of the native server: it must not refer to the server."""
    return functools.partial(_log_failure, limits.max_connections)


def _open_files() -> str:
    return "" if resource is None else f", now {resource.getrlimit(resource.RLIMIT_NOFILE)[0]}"


def _log_failure(max_connections: int, code: int, count: int) -> None:
    advice = ""
    if code == errno.EMFILE:
        limit = (
            f"ServerLimits.max_connections ({max_connections})" if max_connections else "ServerLimits.max_connections"
        )
        advice = (
            f" This process has too many files and sockets open: raise its limit (`ulimit -n`{_open_files()}), or set "
            f"{limit} well below it."
        )
    log.warning(
        "cannot accept new connections, they have to wait: %s (%d time(s) since the last warning).%s",
        os.strerror(code),
        count,
        advice,
    )
