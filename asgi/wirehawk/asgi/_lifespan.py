"""The ``lifespan`` protocol: an ASGI application learns that the server starts and stops."""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Final

from wirehawk.web import Application

from ._config import Lifespan
from ._types import ASGIApp, Message

__all__ = ["LifespanRunner"]

log = logging.getLogger("wirehawk.asgi")

#: Seconds for the application to return after ``lifespan.shutdown.complete``, before it is cancelled.
_RETURN_TIMEOUT: Final = 1.0


class _Run:
    """One call of the application with the lifespan scope, in a task of its own.

    One task for startup and shutdown: what an application enters in the one,
    such as a task group, it has to leave in the same task.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.users = 0
        self.state: dict[str, Any] = {}
        self._app = app
        self._inbox: asyncio.Queue[Message] = asyncio.Queue()
        loop = asyncio.get_running_loop()
        self._started: asyncio.Future[None] = loop.create_future()
        self._stopped: asyncio.Future[None] = loop.create_future()
        self._task: asyncio.Task[None] | None = None
        self.supported = True

    async def start(self, mode: Lifespan) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._main(mode), name="wirehawk-asgi-lifespan")
            self._inbox.put_nowait({"type": "lifespan.startup"})
        await asyncio.shield(self._started)

    async def stop(self) -> None:
        task = self._task
        assert task is not None  # startup() made it with this object
        try:
            if not task.done() and self._started.done() and self._started.exception() is None:
                self._inbox.put_nowait({"type": "lifespan.shutdown"})
                await self._stopped
                await asyncio.wait([task], timeout=_RETURN_TIMEOUT)
        finally:
            task.cancel()
            await asyncio.wait([task])

    async def _main(self, mode: Lifespan) -> None:
        scope = {"type": "lifespan", "asgi": {"version": "3.0", "spec_version": "2.0"}, "state": self.state}
        error: Exception | None = None
        try:
            await self._app(scope, self._inbox.get, self._send)
        except Exception as exc:
            error = exc
        except asyncio.CancelledError:
            self._started.cancel()
            self._stopped.cancel()
            raise
        if not self._started.done():
            self.supported = False
            if mode is Lifespan.ON:
                failed = RuntimeError("the ASGI application doesn't support the lifespan protocol (lifespan=ON)")
                failed.__cause__ = error
                self._started.set_exception(failed)
            else:
                if error is None:
                    log.debug("The ASGI application doesn't support the lifespan protocol")
                else:  # which most raise that don't, but so does a startup with a bug
                    log.info(
                        "Serving without lifespan: the ASGI application raised %s: %s (lifespan=ON makes it an error)",
                        type(error).__name__,
                        error,
                    )
                    log.debug("The error of the lifespan", exc_info=error)
                self._started.set_result(None)
        elif not self._stopped.done():
            if error is not None and self._started.exception() is None:
                log.error("The ASGI application's lifespan failed", exc_info=error)
            self._stopped.set_result(None)

    async def _send(self, message: Message) -> None:
        kind = message["type"]
        outcome = self._started if kind.startswith("lifespan.startup.") else self._stopped
        if outcome.done():
            raise RuntimeError(f"unexpected ASGI message {kind!r}")
        match kind:
            case "lifespan.startup.complete" | "lifespan.shutdown.complete":
                outcome.set_result(None)
            case "lifespan.startup.failed" | "lifespan.shutdown.failed":
                what = "start" if outcome is self._started else "shut down"
                text = message.get("message") or "no reason given"
                outcome.set_exception(RuntimeError(f"the ASGI application failed to {what}: {text}"))
            case _:
                raise RuntimeError(f"unexpected ASGI message {kind!r} during the lifespan")


class LifespanRunner:
    """Runs the lifespan of one application once per event loop, however many mounts and servers of it are there."""

    def __init__(self, app: ASGIApp, mode: Lifespan) -> None:
        self.app = app
        self.mode = mode
        self._runs: dict[asyncio.AbstractEventLoop, _Run] = {}

    async def startup(self, _app: Application) -> None:
        loop = asyncio.get_running_loop()
        run = self._runs.get(loop)
        if run is None:
            run = self._runs[loop] = _Run(self.app)
        run.users += 1
        await run.start(self.mode)  # if this fails, the server runs the cleanup hooks as well

    async def cleanup(self, _app: Application) -> None:
        """Nothing if the startup never came that far, or failed."""
        loop = asyncio.get_running_loop()
        run = self._runs.get(loop)
        if run is None:
            return
        run.users -= 1
        if run.users:
            return
        del self._runs[loop]
        await run.stop()

    def state(self) -> dict[str, Any] | None:
        """What the application put into ``scope["state"]`` at its start, as a copy for one request."""
        run = self._runs.get(asyncio.get_running_loop())
        return dict(run.state) if run is not None and run.supported else None
