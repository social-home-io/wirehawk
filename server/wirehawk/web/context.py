"""``current_request()``: the request that the running code handles."""

from __future__ import annotations

from collections.abc import Callable
from contextvars import Context, ContextVar, Token
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .request import Request, SyncRequest

__all__ = ["current_request"]


class RequestScope:
    """What the context variable holds: the request, until it is over.

    A background task keeps a copy of the context it was started in, for as
    long as it runs. The indirection takes the request out of all copies.
    """

    __slots__ = ("request",)

    def __init__(self, request: Request) -> None:
        self.request: Request | None = request


request_scope: ContextVar[RequestScope | None] = ContextVar("wirehawk_request_scope", default=None)


def current_request() -> Request:
    """The request that the running code handles; needs ``Application(request_context=True)``.

    It is the object the running code was called with: an
    :class:`AsyncRequest` in ``async def`` handlers, middlewares and guards, a
    :class:`SyncRequest` in plain ones.

    Raises :class:`RuntimeError` outside a request. That includes a
    background task whose request is over.
    """
    scope = request_scope.get()
    request = scope.request if scope is not None else None
    if request is None:
        raise RuntimeError(
            "no current request: this code runs outside a request or after its end, "
            "or the application was created without request_context=True"
        )
    return request


def enter_request(request: Request) -> Token[RequestScope | None]:
    """Make ``request`` the current one of this context, until its exchange is over (``_dispatch._release``)."""
    scope = request._channel.scope = RequestScope(request)
    return request_scope.set(scope)


_MISSING = object()


def take_over(context: Context) -> None:
    """Set here what code has set in ``context``, a copy of the caller's one that it ran in on another thread."""
    for var, value in context.items():
        if var is not request_scope and var.get(_MISSING) is not value:  # that one ended with the call
            var.set(value)


def call_with_request[R](function: Callable[[SyncRequest], R], request: SyncRequest) -> R:
    """Call blocking code in a context of its own (``Context.run``), with ``request`` current until it returns."""
    scope = RequestScope(request)
    request_scope.set(scope)
    try:
        return function(request)
    finally:
        scope.request = None
