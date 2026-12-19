"""Middleware: wraps the handler chain (``async def mw(request, handler)`` or a :class:`Middleware`)."""

from __future__ import annotations

import inspect
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable
from typing import Any

from .response import StreamResponse

__all__ = ["AsyncHandler", "Middleware", "MiddlewareFunc", "SyncHandler", "SyncMiddleware", "is_async_middleware"]

AsyncHandler = Callable[[Any], Awaitable[StreamResponse]]
SyncHandler = Callable[[Any], StreamResponse]
MiddlewareFunc = Callable[[Any, Any], Any]


class Middleware(ABC):
    """Async middleware (runs on the event loop; for ``async`` and ``sync`` handlers in async mode)."""

    @abstractmethod
    async def __call__(self, request: Any, handler: AsyncHandler) -> StreamResponse: ...


class SyncMiddleware(ABC):
    """Blocking middleware (threaded execution mode)."""

    @abstractmethod
    def __call__(self, request: Any, handler: SyncHandler) -> StreamResponse: ...


def is_async_middleware(mw: MiddlewareFunc) -> bool:
    if isinstance(mw, Middleware):
        return True
    if isinstance(mw, SyncMiddleware):
        return False
    call = mw if inspect.isroutine(mw) else getattr(mw, "__call__", mw)  # noqa: B004
    return inspect.iscoroutinefunction(call)
