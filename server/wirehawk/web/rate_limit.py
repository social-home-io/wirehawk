"""Limits on how often routes are called: the ``rate_limit`` option of a route or an application."""

from __future__ import annotations

import inspect
import math
from collections.abc import Awaitable, Callable, Collection, Hashable
from dataclasses import KW_ONLY, dataclass, field
from enum import Enum, StrEnum
from typing import TYPE_CHECKING, Any, TypeAlias, cast

from ._fields import is_async_callable
from .exceptions import HTTPException, HTTPTooManyRequests
from .response import StreamResponse
from .throttle import RateLimiter, _stored

if TYPE_CHECKING:
    from .auth import AuthConfig
    from .request import AsyncRequest, Request, SyncRequest

__all__ = ["RateLimit", "RateLimitKey"]

#: A principal's name up to this length is kept as it is. A digest, as of other text, takes longer than the counting.
_SHORT = 64
#: In front of such a name: an object with a hash of its own never equals plain text, as with a :class:`RateLimiter`.
_NAME = object()


class RateLimitKey(StrEnum):
    """What a :class:`RateLimit` counts requests by."""

    #: The principal that the route's ``auth`` config verified, else :attr:`Request.client_network`.
    #: Counted when the login has verified it, before ``authorize``: what that refuses uses up the budget too.
    PRINCIPAL = "principal"
    #: :attr:`Request.client_network`. Counted before the signed link and the login are checked, so it
    #: also limits how often they are.
    CLIENT = "client"


@dataclass(frozen=True, slots=True, eq=False)
class RateLimit:
    """At most ``limit`` requests per key in any ``window`` seconds, for the routes that have it.

    >>> joins = RateLimit(20, 60)  # per principal, or per client network without one
    >>> @app.post("/api/spaces/{id}/join-requests", rate_limit=joins)
    ... async def join(request): ...

    Routes with the same object share one count, others don't. A request above the
    limit is answered with 429 and ``Retry-After``, doesn't reach the handler and
    doesn't count.

    It counts in the memory of this process, as :class:`RateLimiter` does.
    """

    #: How many requests. A function without arguments that returns it, called for each request, is for a
    #: limit that changes: a plain ``def`` that doesn't wait.
    limit: int | Callable[[], int]
    #: In seconds.
    window: float
    _: KW_ONLY
    #: What to count by. A function returns the key of a request (``None``: its ``client_network``). It is
    #: called between ``verify`` and ``authorize``: a plain ``def`` that doesn't wait. A key has to compare
    #: by its value, and one that is always the same makes one count for all.
    key: RateLimitKey | Callable[[Any], Hashable] = RateLimitKey.PRINCIPAL
    #: Makes the answer to a request above the limit, from the request and the seconds to wait: ``async def``
    #: next to ``async def`` handlers, plain ``def`` next to plain ones. It gets a request of its handler's form.
    #: A plain one next to an ``async def`` handler runs on the event loop, so it must not wait; an ``async def``
    #: one always gets an :class:`AsyncRequest`. ``Retry-After`` is added if the response has none.
    #: ``None``: a 429 as plain text.
    refusal: (
        Callable[[AsyncRequest, int], Awaitable[StreamResponse | HTTPException]]
        | Callable[[AsyncRequest, int], StreamResponse | HTTPException]
        | Callable[[SyncRequest, int], StreamResponse | HTTPException]
        | None
    ) = None
    #: How many keys to remember. Beyond that, the key that is counted next takes the place of another,
    #: see :class:`RateLimiter`.
    max_keys: int = 50_000
    _limiter: RateLimiter = field(init=False, repr=False)
    #: Whether ``refusal`` is ``async def``.
    _awaits: bool = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if callable(self.limit) and is_async_callable(self.limit):
            raise TypeError("limit must be an int or a plain def: nothing would await an async def")
        if isinstance(self.key, str) and not isinstance(self.key, RateLimitKey):
            raise TypeError(f"key must be a RateLimitKey or a function, got {self.key!r}")
        if not isinstance(self.key, RateLimitKey):
            if not callable(self.key):
                raise TypeError(f"key must be a RateLimitKey or a function, got {type(self.key).__name__}")
            if is_async_callable(self.key):
                raise TypeError("key must be a plain def: nothing would await an async def")
        if self.refusal is not None and not callable(self.refusal):
            raise TypeError(f"refusal must be callable, got {type(self.refusal).__name__}")
        # A limit that changes is passed with each hit.
        limit = 1 if callable(self.limit) else self.limit
        limiter = RateLimiter(limit, self.window, max_keys=self.max_keys)
        object.__setattr__(self, "_limiter", limiter)
        object.__setattr__(self, "_awaits", is_async_callable(self.refusal))

    def _current(self) -> int:
        """The limit now, checked if a function returned it."""
        if not callable(self.limit):
            return self.limit
        limit = self.limit()
        if limit is None:
            raise TypeError("RateLimit.limit returned None, expected an int")
        return self._limiter._limit(limit)

    def _key(self, request: Request, auth: AuthConfig[Any] | None) -> Hashable:
        """What ``request`` counts for, as the limiter stores it. ``auth``: the config that verified it, if any did."""
        by = self.key
        if by is RateLimitKey.PRINCIPAL:
            principal = None if auth is None else request.get(auth.principal)
            if principal is None:
                return _stored(request.client_network)
            # With the kind of principal: a user and a device can have the same number.
            of = cast("AuthConfig[Any]", auth).principal
            if (
                isinstance(principal, str)
                and type(principal).__hash__ is str.__hash__
                and str.__len__(principal) <= _SHORT  # not what a subclass says
            ):
                return of, _NAME, str.__str__(principal)  # plain text also of a subclass, which equals it
            return of, _stored(_checked(principal, "the principal"))
        if by is RateLimitKey.CLIENT:
            return _stored(request.client_network)
        key = cast("Callable[[Request], Hashable]", by)(request)
        return _stored(request.client_network if key is None else _checked(key, "what RateLimit.key returned"))

    def _refuse(self, request: SyncRequest, wait: float) -> StreamResponse:
        """The answer of a plain ``refusal``, or without one an :class:`HTTPTooManyRequests`, which is raised."""
        seconds = max(1, math.ceil(wait))
        return _response(request, self._ask(request, seconds), seconds)

    async def _refuse_async(self, request: AsyncRequest, wait: float) -> StreamResponse:
        seconds = max(1, math.ceil(wait))
        answer = self._ask(request, seconds)
        return _response(request, await answer if self._awaits else answer, seconds)

    def _ask(self, request: Request, seconds: int) -> Any:
        if self.refusal is None:
            raise HTTPTooManyRequests(headers={"Retry-After": str(seconds)})
        return cast("Callable[[Request, int], Any]", self.refusal)(request, seconds)


def _response(request: Request, answer: object, seconds: int) -> StreamResponse:
    if isinstance(answer, HTTPException):
        answer = answer.to_response()
    if not isinstance(answer, StreamResponse):
        if inspect.iscoroutine(answer):  # of a plain def: nobody awaits it
            answer.close()
        raise TypeError(f"RateLimit.refusal returned {type(answer).__name__}, expected a Response")
    if not request._channel.started and "Retry-After" not in answer.headers:
        answer.headers["Retry-After"] = str(seconds)
    return answer


def _checked(key: Hashable, what: str, *, inside: bool = False) -> Hashable:
    """Refuse a key that would never be seen again, so that nothing would be limited."""
    kind = type(key)
    if kind.__hash__ is tuple.__hash__:  # of which each value counts
        for value in tuple.__iter__(cast("tuple[Hashable, ...]", key)):
            if value is not None:
                _checked(value, what, inside=True)
        return key
    where = "a value in " if inside else ""
    if kind.__hash__ is None:
        raise TypeError(
            f"{where}{what} is not hashable ({kind.__name__}): return a value such as its id from RateLimit(key=...)"
        )
    if (kind.__eq__ is object.__eq__ and not isinstance(key, (Enum, type))) or key != key:  # noqa: PLR0124 - NaN
        if inspect.iscoroutine(key):
            key.close()
        raise TypeError(
            f"{where}{what} doesn't compare by its value ({kind.__name__}), so each request may count for a new key: "
            "return a value such as its id from RateLimit(key=...)"
        )
    return key


#: The ``rate_limit`` of a route or an application. ``None``: none.
RateLimitOption: TypeAlias = RateLimit | Collection[RateLimit] | None


class Limits:
    """The limits of a route, by when they are counted."""

    __slots__ = ("after", "all", "awaits", "before")

    def __init__(self, limits: tuple[RateLimit, ...]) -> None:
        self.all = limits
        #: Before the signed link and the login.
        self.before = tuple(limit for limit in limits if limit.key is RateLimitKey.CLIENT)
        #: After ``verify``, before ``authorize`` and the body.
        self.after = tuple(limit for limit in limits if limit.key is not RateLimitKey.CLIENT)
        #: Whether an answer may have to be awaited.
        self.awaits = any(limit._awaits for limit in limits)


def check_rate_limit(value: object) -> Limits | None:
    """Validate a ``rate_limit`` option (``None``: no limit)."""
    if value is None:
        return None
    limits = (value,) if isinstance(value, RateLimit) else value
    if isinstance(limits, (str, bytes)) or not isinstance(limits, Collection):
        raise TypeError(f"rate_limit must be a RateLimit, a collection of them or None, got {type(value).__name__}")
    limits = tuple(limits)
    for limit in limits:
        if not isinstance(limit, RateLimit):
            raise TypeError(f"rate_limit: expected a RateLimit, got {type(limit).__name__}")
    if not limits:
        raise ValueError("rate_limit must not be empty: pass None for a route without a limit")
    if len(set(limits)) != len(limits):
        raise ValueError("rate_limit has the same RateLimit twice: each request would count twice")
    return Limits(limits)


def count(
    limits: tuple[RateLimit, ...], request: Request, auth: AuthConfig[Any] | None
) -> tuple[RateLimit, float] | None:
    """Count ``request`` for all ``limits``, or for none: then the one that refuses it, and the seconds to wait."""
    if len(limits) == 1:  # as most: nothing to take back
        limit = limits[0]
        wait = limit._limiter._hit_stored(limit._key(request, auth), limit._current())[0]
        return (limit, wait) if wait else None
    counted: list[tuple[RateLimiter, Hashable, float]] = []
    refused: tuple[RateLimit, float] | None = None
    passed = False
    try:
        for limit in limits:
            limiter, key = limit._limiter, limit._key(request, auth)
            if refused is not None:  # neither may this one refuse the request that comes after the wait
                refused = refused[0], max(refused[1], limiter._wait_of(key, limit._current()))
                continue
            wait, hit = limiter._hit_stored(key, limit._current())
            if wait:
                refused = limit, wait
            else:
                counted.append((limiter, key, hit))
        passed = refused is None
    finally:  # also if a function of the application raises
        if not passed:
            for limiter, key, hit in counted:
                limiter._undo_stored(key, hit)
    return refused
