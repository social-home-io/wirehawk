"""Runs ``async def`` callbacks on an event loop, woken from any thread."""

from __future__ import annotations

import asyncio
import contextvars
import threading
from collections.abc import Callable, Coroutine
from typing import Any


class CallbackRunner:
    """Awaits what ``take()`` returns on ``loop``, one call at a time, until it returns ``None``.

    ``take`` runs on the loop. Whoever has something new for it calls :meth:`wake` afterwards.
    """

    __slots__ = ("cancelled", "closed", "context", "idle", "lock", "loop", "scheduled", "take", "task")

    def __init__(
        self,
        loop: asyncio.AbstractEventLoop,
        take: Callable[[], Coroutine[Any, Any, None] | None],
        cancelled: Callable[[], None],
    ) -> None:
        self.loop = loop
        self.take = take
        #: Called when a call ended as cancelled, but not by :meth:`close`.
        self.cancelled = cancelled
        # Not that of the caller of wake(): the callback serves many requests, and must see none of them.
        self.context = contextvars.copy_context()
        self.lock = threading.Lock()
        #: Whether a call runs or is about to. Under the lock.
        self.scheduled = False
        self.closed = False
        #: The call that runs.
        self.task: asyncio.Task[None] | None = None
        #: What :meth:`drain` waits for.
        self.idle: asyncio.Future[None] | None = None

    def wake(self) -> None:
        """On any thread. Raises ``RuntimeError`` if the loop is closed."""
        with self.lock:
            if self.loop.is_closed():  # maybe during a call, which then never ends
                raise RuntimeError("the event loop of the callback is closed")
            if self.scheduled:
                return
            self.scheduled = True
        try:
            self.loop.call_soon_threadsafe(self._next, context=self.context)
        except RuntimeError:
            self.scheduled = False
            raise

    def _next(self) -> None:
        self.task = None
        with self.lock:
            call = None if self.closed else self.take()
            if call is None:
                self.scheduled = False
        if call is not None:
            # A task for each call: a cancelled one takes no other with it.
            self.task = self.loop.create_task(call, context=self.context.copy())
            self.task.add_done_callback(self._done, context=self.context)
        elif self.idle is not None and not self.idle.done():
            self.idle.set_result(None)

    def _done(self, task: asyncio.Task[None]) -> None:
        if task.cancelled() and not self.closed:
            self.cancelled()
        self._next()

    async def drain(self, timeout: float) -> None:
        """On the loop: wait until nothing is left, up to ``timeout`` seconds."""
        if self.scheduled:
            self.idle = self.loop.create_future()
            await asyncio.wait({self.idle}, timeout=timeout)

    async def close(self, cancel_wait: float) -> None:
        """On the loop: take no more, cancel the call that runs, and wait up to ``cancel_wait`` seconds for its end."""
        self.closed = True
        if self.task is not None and not self.task.done():
            self.task.cancel()
            await asyncio.wait({self.task}, timeout=cancel_wait)

    def abandon(self) -> None:
        """The loop was closed: nothing here goes on. Lets go of what may wait for it."""
        self.closed = True
        self.task = self.idle = None
