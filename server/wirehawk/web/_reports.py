"""What a running server reports to its application on its event loop."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

from .refusals import RefusalReporter
from .security import SecurityEventQueue

if TYPE_CHECKING:
    from .app import Application
    from .config import ServerConfig


class Reports:
    """Of one server (an application can have several): the refusals, and the events for an ``async def`` callback."""

    __slots__ = ("events", "refusals")

    def __init__(self, refusals: RefusalReporter | None, events: SecurityEventQueue | None) -> None:
        self.refusals = refusals
        self.events = events

    @classmethod
    def of(cls, app: Application, config: ServerConfig, loop: asyncio.AbstractEventLoop) -> Reports | None:
        """``None`` if the application asked for neither."""
        refusals = None if app.refusals is None else RefusalReporter(app.refusals, config)
        events = app._security_events
        queue = SecurityEventQueue(events, loop) if events is not None and events.is_async else None
        return None if refusals is None and queue is None else cls(refusals, queue)

    def start(self, loop: asyncio.AbstractEventLoop) -> None:
        """On the thread of the loop."""
        if self.refusals is not None:
            self.refusals.start(loop)

    async def stop(self, timeout: float, cancel_wait: float) -> None:
        """On the loop: hand over the rest. ``timeout`` is for the security events that wait."""
        # No `finally`: the loop may be closed meanwhile, and nothing may run after that.
        try:
            if self.events is not None:
                await self.events.stop(timeout, cancel_wait)
        except asyncio.CancelledError:
            if self.refusals is not None:
                await self.refusals.stop()
            raise
        if self.refusals is not None:
            await self.refusals.stop()

    def runs(self, task: asyncio.Task[Any]) -> bool:
        """Is ``task`` a call that :meth:`stop` waits for?"""
        return (self.refusals is not None and task is self.refusals.task) or (
            self.events is not None and task is self.events.runner.task
        )

    def abandon(self) -> None:
        """The loop was closed: let go of the calls, for which a ``stop()`` may have waited."""
        if self.refusals is not None:
            self.refusals.task = None
        if self.events is not None:
            self.events.waiting.clear()
            self.events.runner.abandon()
