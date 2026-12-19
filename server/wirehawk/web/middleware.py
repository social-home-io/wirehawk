"""Middleware: wraps the handler chain (``async def mw(request, handler)`` or a :class:`Middleware`)."""

from __future__ import annotations

import inspect
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, TypeAlias

from .response import StreamResponse

if TYPE_CHECKING:
    from .request import Request, SyncRequest

__all__ = [
    "AsyncHandler",
    "AsyncMiddlewareFunc",
    "Middleware",
    "MiddlewareFunc",
    "SyncHandler",
    "SyncMiddleware",
    "SyncMiddlewareFunc",
    "is_async_middleware",
]

#: The rest of the chain, as an async middleware sees it.
AsyncHandler: TypeAlias = "Callable[[Request], Awaitable[StreamResponse]]"
#: The rest of the chain, as a blocking middleware sees it.
SyncHandler: TypeAlias = "Callable[[SyncRequest], StreamResponse]"
#: ``async def mw(request: Request, handler: AsyncHandler) -> StreamResponse``
AsyncMiddlewareFunc: TypeAlias = "Callable[[Request, AsyncHandler], Awaitable[StreamResponse]]"
#: ``def mw(request: SyncRequest, handler: SyncHandler) -> StreamResponse`` (threaded mode)
SyncMiddlewareFunc: TypeAlias = "Callable[[SyncRequest, SyncHandler], StreamResponse]"
#: Anything ``Application(middlewares=...)`` accepts. The chain passes
#: ``handler`` by keyword, so the parameter must be named ``handler``.
MiddlewareFunc: TypeAlias = "AsyncMiddlewareFunc | SyncMiddlewareFunc"


class Middleware(ABC):
    """Async middleware (runs on the event loop; for ``async`` and ``sync`` handlers in async mode)."""

    @abstractmethod
    async def __call__(self, request: Request, handler: AsyncHandler) -> StreamResponse: ...


class SyncMiddleware(ABC):
    """Blocking middleware (threaded execution mode)."""

    @abstractmethod
    def __call__(self, request: SyncRequest, handler: SyncHandler) -> StreamResponse: ...


def is_async_middleware(mw: MiddlewareFunc) -> bool:
    if isinstance(mw, Middleware):
        return True
    if isinstance(mw, SyncMiddleware):
        return False
    call = mw if inspect.isroutine(mw) else getattr(mw, "__call__", mw)  # noqa: B004
    return inspect.iscoroutinefunction(call)
