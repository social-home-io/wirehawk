"""Limits on how often routes are called: the ``rate_limit`` option of a route or an application."""

from __future__ import annotations

import functools
import inspect
import math
from collections.abc import Awaitable, Callable, Collection, Hashable, Iterable
from dataclasses import KW_ONLY, dataclass, field
from enum import Enum, StrEnum
from typing import TYPE_CHECKING, Any, TypeAlias, cast, final

from ._fields import is_async_callable
from ._forwarded import RawAddress, client_network
from .exceptions import HTTPException, HTTPTooManyRequests
from .response import StreamResponse
from .throttle import RateLimiter, _stored

if TYPE_CHECKING:
    from .auth import AuthConfig, CheckedNetworks, NetworksOption
    from .request import AsyncRequest, Request, SyncRequest

__all__ = ["RateLimit", "RateLimitKey", "RateLimitTier", "RateLimitTiers"]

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
                return _client(request)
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
            return _client(request)
        key = cast("Callable[[Request], Hashable]", by)(request)
        return _client(request) if key is None else _stored(_checked(key, "what RateLimit.key returned"))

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


@dataclass(frozen=True, slots=True)
class RateLimitTier:
    """Callers with a limit of their own, in :class:`RateLimitTiers`. All conditions that are set have to hold."""

    #: ``None``: no limit for these callers.
    limit: RateLimit | None
    _: KW_ONLY
    #: Only clients whose :attr:`Request.client_ip` is in one of these. ``None``: clients anywhere.
    networks: NetworksOption = None
    #: Only callers with a principal that ``verify`` of the route's ``auth`` config returned. Never on routes with
    #: ``AuthPolicy.PUBLIC``, where nobody is asked.
    authenticated: bool = False
    _networks: CheckedNetworks | None = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        from .auth import check_networks  # import cycle

        _check_limit("limit", self.limit)
        if not isinstance(self.authenticated, bool):
            raise TypeError(f"authenticated must be a bool, got {type(self.authenticated).__name__}")
        if self.networks is None and not self.authenticated:
            raise ValueError(
                "a RateLimitTier without networks or authenticated fits every caller: "
                "pass its limit as the default of RateLimitTiers"
            )
        object.__setattr__(self, "_networks", check_networks(self.networks))

    def _covers(self, other: RateLimitTier) -> bool:
        """Whether every caller that ``other`` fits is one of this tier's, whatever a ``NetworkList`` holds."""
        if self.authenticated and not other.authenticated:
            return False
        mine, theirs = self._networks, other._networks
        if mine is None or mine is theirs:
            return True
        if not isinstance(mine, tuple) or not isinstance(theirs, tuple):
            return False
        return all(any(net.network_address in own and net.prefixlen >= own.prefixlen for own in mine) for net in theirs)


@dataclass(frozen=True, slots=True, eq=False)
class RateLimitTiers:
    """Different limits for different callers: the first of ``tiers`` that fits counts, and no other.

    >>> home = RateLimitTier(RateLimit(6000, 60), networks=["192.168.0.0/16", "fd00::/8"])
    >>> users = RateLimitTier(RateLimit(600, 60), authenticated=True)
    >>> app = Application(auth=auth, rate_limit=RateLimitTiers([home, users], default=RateLimit(60, 60)))

    Each limit has a count of its own. They count between ``verify`` and ``authorize``, or
    before the login if all have ``RateLimitKey.CLIENT``.
    """

    #: In the order in which they are tried.
    tiers: Collection[RateLimitTier]
    #: For all other callers. ``None``: no limit.
    default: RateLimit | None
    #: Each limit once.
    _limits: tuple[RateLimit, ...] = field(init=False, repr=False)
    #: Whether they count before the login.
    _before: bool = field(init=False, repr=False)
    #: ``networks``, ``authenticated`` and ``limit`` of each tier, for the dispatcher.
    _rules: tuple[tuple[CheckedNetworks | None, bool, RateLimit | None], ...] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if isinstance(self.tiers, (str, bytes)) or not isinstance(self.tiers, Collection):
            raise TypeError(f"tiers must be a collection of RateLimitTier, got {type(self.tiers).__name__}")
        tiers = tuple(self.tiers)
        for tier in tiers:
            if not isinstance(tier, RateLimitTier):
                raise TypeError(f"tiers: expected a RateLimitTier, got {type(tier).__name__}")
        _check_limit("default", self.default)
        if not tiers:
            raise ValueError("RateLimitTiers without tiers: pass the RateLimit itself")
        for n, tier in enumerate(tiers):
            for m, earlier in enumerate(tiers[:n]):
                if earlier._covers(tier):
                    raise ValueError(f"tier {n + 1} can never apply: tier {m + 1} before it fits all its callers")
        limits = tuple(
            dict.fromkeys(limit for limit in (*(tier.limit for tier in tiers), self.default) if limit is not None)
        )
        if not limits:
            raise ValueError(
                "RateLimitTiers limits nobody: give a tier or default a RateLimit, or pass rate_limit=None"
            )
        first = [limit.key is RateLimitKey.CLIENT for limit in limits]
        if any(first) and any(tier.authenticated for tier in tiers):
            raise ValueError(
                "RateLimitKey.CLIENT counts before the login, when nobody is authenticated yet: with an "
                "authenticated tier, use the default key, which counts callers without a principal by client network"
            )
        if any(first) and not all(first):
            raise ValueError(
                "the limits of RateLimitTiers must all have RateLimitKey.CLIENT (counted before the login) or none "
                "of them: put the others into a second RateLimitTiers"
            )
        object.__setattr__(self, "tiers", tiers)
        object.__setattr__(self, "_limits", limits)
        object.__setattr__(self, "_before", first[0])
        object.__setattr__(self, "_rules", tuple((tier._networks, tier.authenticated, tier.limit) for tier in tiers))


def _check_limit(name: str, limit: object) -> None:
    if limit is not None and not isinstance(limit, RateLimit):
        raise TypeError(f"{name} must be a RateLimit or None (no limit), got {type(limit).__name__}")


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


def _client(request: Request) -> Hashable:
    """:attr:`Request.client_network` as the limiter stores it."""
    return _stored_client(request._client_address(), request._config.limits.client_ipv6_prefix)


@functools.lru_cache(maxsize=1024)
def _stored_client(address: RawAddress, ipv6_prefix: int) -> Hashable:
    return _stored(client_network(address, ipv6_prefix))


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
RateLimitOption: TypeAlias = RateLimit | RateLimitTiers | Collection[RateLimit | RateLimitTiers] | None


@final
class Tiered(tuple[RateLimit | RateLimitTiers, ...]):
    """Limits that are counted at the same time, with :class:`RateLimitTiers` among them: the caller decides which."""

    __slots__ = ()


class Limits:
    """The limits of a route, by when they are counted."""

    __slots__ = ("after", "all", "authenticated", "awaits", "before")

    def __init__(self, entries: tuple[RateLimit | RateLimitTiers, ...], limits: list[RateLimit]) -> None:
        self.all = entries
        #: Before the signed link and the login.
        self.before = _phase(entry for entry in entries if _counts_before(entry))
        #: After ``verify``, before ``authorize`` and the body.
        self.after = _phase(entry for entry in entries if not _counts_before(entry))
        #: Whether an answer may have to be awaited.
        self.awaits = any(limit._awaits for limit in limits)
        #: Whether a tier is for authenticated callers.
        self.authenticated = any(
            tier.authenticated for entry in entries if isinstance(entry, RateLimitTiers) for tier in entry.tiers
        )


def _counts_before(entry: RateLimit | RateLimitTiers) -> bool:
    return entry._before if isinstance(entry, RateLimitTiers) else entry.key is RateLimitKey.CLIENT


def _phase(entries: Iterable[RateLimit | RateLimitTiers]) -> tuple[RateLimit, ...] | Tiered:
    found = tuple(entries)
    if any(isinstance(entry, RateLimitTiers) for entry in found):
        return Tiered(found)
    return cast("tuple[RateLimit, ...]", found)  # as most: nothing to choose


def check_rate_limit(value: object) -> Limits | None:
    """Validate a ``rate_limit`` option (``None``: no limit)."""
    if value is None:
        return None
    entries = (value,) if isinstance(value, (RateLimit, RateLimitTiers)) else value
    if isinstance(entries, (str, bytes)) or not isinstance(entries, Collection):
        raise TypeError(
            f"rate_limit must be a RateLimit, RateLimitTiers, a collection of them or None, got {type(value).__name__}"
        )
    entries = tuple(entries)
    limits: list[RateLimit] = []
    for entry in entries:
        if not isinstance(entry, (RateLimit, RateLimitTiers)):
            raise TypeError(f"rate_limit: expected a RateLimit or RateLimitTiers, got {type(entry).__name__}")
        limits += (entry,) if isinstance(entry, RateLimit) else entry._limits
    if not limits:
        raise ValueError("rate_limit must not be empty: pass None for a route without a limit")
    if len(set(limits)) != len(limits):
        raise ValueError("rate_limit has the same RateLimit twice: each request would count twice")
    return Limits(entries, limits)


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
