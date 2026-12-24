"""Repeated request and callback errors, logged without flooding the log."""

from __future__ import annotations

import logging
import time
from collections.abc import Callable

__all__ = ["ERROR_INTERVAL", "_ErrorRateLimit"]

log = logging.getLogger("wirehawk.web")

#: At most one error per callback and this many seconds.
ERROR_INTERVAL = 60.0


class _ErrorRateLimit:
    """Logs at most one error per interval, with the number of errors in between."""

    __slots__ = ("clock", "interval", "next_report", "source", "suppressed")

    def __init__(
        self,
        interval: float,
        clock: Callable[[], float] = time.monotonic,
        *,
        source: str = "the access log formatter, line dropped",
    ) -> None:
        self.clock = clock
        self.interval = interval
        self.source = source
        self.next_report = float("-inf")
        self.suppressed = 0

    def due(self) -> int | None:
        """How many failures were suppressed before this one; ``None``: suppress this one, too."""
        # Unlocked: racing handler threads can at worst log one extra report or miscount.
        now = self.clock()
        if now < self.next_report:
            self.suppressed += 1
            return None
        self.next_report = now + self.interval
        suppressed, self.suppressed = self.suppressed, 0
        return suppressed

    def report(self, exc: Exception) -> None:
        suppressed = self.due()
        if suppressed is None:
            return
        more = f" ({suppressed} more failure(s) suppressed)" if suppressed else ""
        log.error("Error in %s%s", self.source, more, exc_info=exc)
