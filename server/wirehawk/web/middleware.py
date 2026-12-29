"""Middleware: wraps the handler chain (``async def mw(request, handler)`` or an :class:`AsyncMiddleware`)."""

from __future__ import annotations

import inspect
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any, Self, TypeAlias

from .response import StreamResponse

if TYPE_CHECKING:
    from .request import AsyncRequest, SyncRequest

__all__ = [
    "AsyncHandler",
    "AsyncMiddleware",
    "AsyncMiddlewareFunc",
    "Middleware",
    "MiddlewareFunc",
    "SyncHandler",
    "SyncMiddleware",
    "SyncMiddlewareFunc",
]

#: The rest of the chain, as an async middleware sees it.
AsyncHandler: TypeAlias = "Callable[[AsyncRequest], Awaitable[StreamResponse]]"
#: The rest of the chain, as a blocking middleware sees it.
SyncHandler: TypeAlias = "Callable[[SyncRequest], StreamResponse]"
#: ``async def mw(request: AsyncRequest, handler: AsyncHandler) -> StreamResponse``
AsyncMiddlewareFunc: TypeAlias = "Callable[[AsyncRequest, AsyncHandler], Awaitable[StreamResponse]]"
#: ``def mw(request: SyncRequest, handler: SyncHandler) -> StreamResponse`` (threaded mode)
SyncMiddlewareFunc: TypeAlias = "Callable[[SyncRequest, SyncHandler], StreamResponse]"
#: Anything ``Application(middlewares=..., guarded_middlewares=...)`` accepts. The chain passes
#: ``handler`` by keyword, so the parameter must be named ``handler``.
MiddlewareFunc: TypeAlias = "AsyncMiddlewareFunc | SyncMiddlewareFunc"


class Middleware:
    """The common base of :class:`AsyncMiddleware` and :class:`SyncMiddleware`.

    Middleware classes subclass ``AsyncMiddleware`` (``async def
    __call__``, the ``AUTO`` execution mode) or ``SyncMiddleware``
    (``def __call__``, the ``THREADED`` mode). ``Middleware`` declares no
    ``__call__`` itself; use it in ``isinstance`` checks and annotations
    that accept either class. It cannot be instantiated.
    """

    __slots__ = ()

    def __new__(cls, *args: Any, **kwargs: Any) -> Self:
        if cls is Middleware:
            raise TypeError(
                "Middleware is the common base of the two middleware forms; subclass AsyncMiddleware "
                "(async def __call__) or SyncMiddleware (def __call__)"
            )
        return super().__new__(cls)


class AsyncMiddleware(Middleware, ABC):
    """Async middleware (runs on the event loop; for ``async`` and ``sync`` handlers in the ``AUTO`` mode)."""

    @abstractmethod
    async def __call__(self, request: AsyncRequest, handler: AsyncHandler) -> StreamResponse: ...


class SyncMiddleware(Middleware, ABC):
    """Blocking middleware (threaded execution mode)."""

    @abstractmethod
    def __call__(self, request: SyncRequest, handler: SyncHandler) -> StreamResponse: ...


def _is_async_middleware(mw: MiddlewareFunc) -> bool:
    if isinstance(mw, AsyncMiddleware):
        return True
    if isinstance(mw, SyncMiddleware):
        return False
    call = mw if inspect.isroutine(mw) else getattr(mw, "__call__", mw)  # noqa: B004
    return inspect.iscoroutinefunction(call)
