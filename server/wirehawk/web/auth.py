"""Route guards: who may call a route. The application verifies credentials and decides on permissions."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Collection, Hashable
from dataclasses import dataclass, field
from ipaddress import IPv4Network, IPv6Network
from typing import TYPE_CHECKING, Any, TypeAlias, cast

from ._fields import is_async_callable, is_token, valid_field_value
from .exceptions import HTTPException, HTTPForbidden, HTTPUnauthorized
from .keys import RequestKey
from .security import SecurityEventKind, SecurityEventOutcome, SecurityEventReason, emit

if TYPE_CHECKING:
    from .login import LoginAttempt
    from .request import AsyncRequest, Request, SyncRequest

__all__ = ["AuthConfig", "LoginCredentials", "NetworkList"]


class NetworkList:
    """Networks that can be replaced while the server runs, for ``networks`` of routes and :class:`Application`.

    All routes that were given the same object use its current networks. An
    empty one lets nobody pass. Async and sync code on any thread may use it.

    >>> lan = NetworkList(["192.168.0.0/16"])
    >>> app = Application(networks=lan)
    >>> lan.replace(["192.168.0.0/16", "fd00::/8"])
    """

    __slots__ = ("_networks",)

    def __init__(self, networks: Collection[str | IPv4Network | IPv6Network] = ()) -> None:
        self.replace(networks)

    @property
    def networks(self) -> tuple[IPv4Network | IPv6Network, ...]:
        """The current networks, IPv4-mapped ones as IPv4."""
        return self._networks

    def replace(self, networks: Collection[str | IPv4Network | IPv6Network]) -> None:
        """Use ``networks`` instead of all current ones, from the next check on.

        A check sees either the old ones or the new ones, never a mix. If one
        is invalid, the error is raised and the current ones stay.
        """
        self._networks = _parse_networks(networks)  # one assignment: nobody sees a part of it

    def __repr__(self) -> str:
        return f"NetworkList({[str(network) for network in self._networks]})"


#: The ``networks`` of a route or an application: networks and addresses, or ``None`` if it has none of its own.
NetworksOption: TypeAlias = NetworkList | Collection[str | IPv4Network | IPv6Network] | None

#: The same once it is checked.
CheckedNetworks: TypeAlias = NetworkList | tuple[IPv4Network | IPv6Network, ...]


@dataclass(frozen=True, slots=True)
class LoginCredentials:
    """What a request presents to log in with, as ``AuthConfig.identify`` returns it before they are verified."""

    #: The key to count failed attempts by, in one spelling per account and not only for those
    #: that exist. ``None``: the credentials name none, such as an API key, and only the client
    #: network is limited.
    account: Hashable | None = None

    def __post_init__(self) -> None:
        try:
            hash(self.account)
        except TypeError:
            raise TypeError(f"account must be hashable, got {type(self.account).__name__}") from None


@dataclass(frozen=True, slots=True, kw_only=True)
class AuthConfig[P]:
    """Protects every route that is not ``public`` (``Application(auth=...)``).

    The guard runs right before the handler of the route that was resolved,
    so after the middlewares, a 404 or 405, and the answers to CORS
    preflights. :attr:`verify` and :attr:`authorize` are both ``async def``
    or both plain ``def``. Plain functions run on worker threads. The
    threaded execution mode needs plain ones. A function for
    :attr:`challenges` is written like them, or as a plain ``def`` that
    doesn't wait next to ``async def`` ones.
    """

    #: Where handlers find what :attr:`verify` returned: ``request[principal]``.
    principal: RequestKey[P]
    #: Returns who makes the request, or ``None`` without valid credentials (answered with 401).
    verify: Callable[[AsyncRequest], Awaitable[P | None]] | Callable[[SyncRequest], P | None]
    #: ``WWW-Authenticate`` values of the 401, such as ``'Bearer realm="api"'``: at least one. Or a
    #: function that returns them for the request it is called with, if they differ between
    #: requests: ``async def`` next to an ``async def`` :attr:`verify`, plain ``def`` next to a
    #: plain one. A plain ``def`` that doesn't wait also fits an ``async def`` :attr:`verify`, and
    #: runs on the event loop then. It is called for each 401 of the guard, where :attr:`verify`
    #: runs. What it returns is checked like fixed values. Whatever it raises is the answer
    #: instead: an HTTP error as it is, anything else as a 500.
    challenges: (
        Collection[str]
        | Callable[[AsyncRequest], Awaitable[Collection[str]]]
        | Callable[[AsyncRequest], Collection[str]]
        | Callable[[SyncRequest], Collection[str]]
    )
    #: Whether the principal has the route's ``permissions`` (``False``: 403).
    #: Called only for routes that have some, which need it.
    authorize: (
        Callable[[AsyncRequest, P, frozenset[str]], Awaitable[bool]]
        | Callable[[SyncRequest, P, frozenset[str]], bool]
        | None
    ) = None
    #: What the request presents, before :attr:`verify` looks at it: :class:`LoginCredentials`, or
    #: ``None`` if it has no credentials (answered with 401, and :attr:`verify` is not called).
    #: With it, wirehawk runs ``request.login_attempt(credentials.account)`` around :attr:`verify`
    #: and reports the outcome: ``None`` from :attr:`verify` is a failed login, a principal a
    #: successful one, and anything else (an exception, a cancellation) counts as neither. It needs
    #: ``Application(login_protection=...)``. Always a plain ``def`` that only reads the request:
    #: it runs before the attempt is reserved, on the event loop if :attr:`verify` is ``async def``.
    identify: Callable[[Request], LoginCredentials | None] | None = None
    #: Whether the two functions are ``async def``.
    _is_async: bool = field(init=False, repr=False, compare=False)
    #: :attr:`challenges` if it is a function, and whether that is ``async def``.
    _make_challenges: Callable[[Any], Any] | None = field(init=False, repr=False, compare=False)
    _challenges_async: bool = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not isinstance(self.principal, RequestKey):
            raise TypeError(f"principal must be a RequestKey, got {type(self.principal).__name__}")
        if not callable(self.verify):
            raise TypeError(f"verify must be callable, got {type(self.verify).__name__}")
        object.__setattr__(self, "_is_async", is_async_callable(self.verify))
        if self.authorize is not None:
            if not callable(self.authorize):
                raise TypeError(f"authorize must be callable, got {type(self.authorize).__name__}")
            if is_async_callable(self.authorize) is not self._is_async:
                raise TypeError("verify and authorize must both be async def or both plain def")
        if self.identify is not None:
            if not callable(self.identify):
                raise TypeError(f"identify must be callable, got {type(self.identify).__name__}")
            if is_async_callable(self.identify):
                raise TypeError(
                    "identify must be a plain def, also next to an async def verify: it only reads what the "
                    "request presents, and whatever needs await belongs in verify"
                )
        made = self.challenges if callable(self.challenges) else None
        object.__setattr__(self, "_make_challenges", made)
        object.__setattr__(self, "_challenges_async", made is not None and is_async_callable(made))
        if made is None:
            fixed = _check_challenges("challenges", self.challenges, show_values=True)
            object.__setattr__(self, "challenges", fixed)
        elif self._challenges_async and not self._is_async:
            raise TypeError(
                "challenges must be a plain def next to a plain def verify: an async def needs an async def verify"
            )

    async def _check_async(self, request: AsyncRequest, permissions: frozenset[str]) -> None:
        """Let ``request`` pass with its principal stored, or raise."""
        verify = cast("Callable[[AsyncRequest], Awaitable[P | None]]", self.verify)
        try:
            principal: P | None = None
            if self.identify is None:
                principal = self._accept(request, await verify(request))
            elif (attempt := self._attempt(request)) is not None:
                with attempt:
                    principal = self._settle(request, attempt, await verify(request))
            if principal is None:
                # Outside of the attempt, which is settled: waiting for the challenges can't change it.
                made = self._make_challenges
                if made is None:
                    raise _unauthorized(cast("tuple[str, ...]", self.challenges))
                result = made(request)
                raise _unauthorized(_made_challenges(await result if self._challenges_async else result))
        except Exception as exc:
            _emit_refusal(request, SecurityEventKind.AUTHENTICATION, exc)
            raise
        emit(request, SecurityEventKind.AUTHENTICATION, SecurityEventOutcome.ALLOWED, SecurityEventReason.VERIFIED)
        if permissions:
            authorize = cast("Callable[[AsyncRequest, P, frozenset[str]], Awaitable[bool]]", self.authorize)
            try:
                _require(await authorize(request, principal, permissions))
            except Exception as exc:
                _emit_refusal(request, SecurityEventKind.AUTHORIZATION, exc)
                raise
            emit(request, SecurityEventKind.AUTHORIZATION, SecurityEventOutcome.ALLOWED, SecurityEventReason.PERMITTED)

    def _check_sync(self, request: SyncRequest, permissions: frozenset[str]) -> None:
        verify = cast("Callable[[SyncRequest], P | None]", self.verify)
        try:
            principal: P | None = None
            if self.identify is None:
                principal = self._accept(request, verify(request))
            elif (attempt := self._attempt(request)) is not None:
                with attempt:
                    principal = self._settle(request, attempt, verify(request))
            if principal is None:
                made = self._make_challenges
                if made is None:
                    raise _unauthorized(cast("tuple[str, ...]", self.challenges))
                raise _unauthorized(_made_challenges(made(request)))
        except Exception as exc:
            _emit_refusal(request, SecurityEventKind.AUTHENTICATION, exc)
            raise
        emit(request, SecurityEventKind.AUTHENTICATION, SecurityEventOutcome.ALLOWED, SecurityEventReason.VERIFIED)
        if permissions:
            authorize = cast("Callable[[SyncRequest, P, frozenset[str]], bool]", self.authorize)
            try:
                _require(authorize(request, principal, permissions))
            except Exception as exc:
                _emit_refusal(request, SecurityEventKind.AUTHORIZATION, exc)
                raise
            emit(request, SecurityEventKind.AUTHORIZATION, SecurityEventOutcome.ALLOWED, SecurityEventReason.PERMITTED)

    def _attempt(self, request: Request) -> LoginAttempt | None:
        """The attempt to verify what ``request`` presents in; ``None`` if that is nothing."""
        credentials = cast("Callable[[Request], LoginCredentials | None]", self.identify)(request)
        if credentials is None:
            return None
        if not isinstance(credentials, LoginCredentials):
            raise _wrong_result("identify", credentials, "LoginCredentials or None")
        attempt = request.login_attempt(credentials.account)
        attempt._managed = True
        return attempt

    def _settle(self, request: Request, attempt: LoginAttempt, principal: P | None) -> P | None:
        """Report what ``verify`` returned. What is neither a principal nor ``None`` raises, and counts as neither."""
        if principal is None:
            attempt.failed()
            return None
        principal = self._accept(request, principal)
        attempt.succeeded()
        return principal

    def _accept(self, request: Request, principal: P | None) -> P | None:
        """Store the principal that ``verify`` returned; ``None`` stays ``None``, for the 401 of the caller."""
        from .response import StreamResponse  # import cycle

        if principal is None:
            return None
        # Mistakes that would let everybody in: a forgotten await, or an error or a verdict instead of a principal.
        if isinstance(principal, (bool, HTTPException, StreamResponse)) or inspect.isawaitable(principal):
            raise _wrong_result("verify", principal, "the principal or None")
        request[self.principal] = principal
        return principal


def _unauthorized(challenges: tuple[str, ...]) -> HTTPUnauthorized:
    """The 401 of the guard, with values that are checked."""
    return HTTPUnauthorized(headers=[("WWW-Authenticate", challenge) for challenge in challenges])


def _made_challenges(made: object) -> tuple[str, ...]:
    """Check what a function for ``challenges`` returned for a request: none may leave unchecked."""
    if inspect.isawaitable(made):  # a plain def that returned a coroutine, or an async def one of its own
        raise _wrong_result("challenges", made, "a collection of strings")
    return _check_challenges("the result of AuthConfig.challenges", made, show_values=False)


def _check_challenges(name: str, challenges: object, *, show_values: bool) -> tuple[str, ...]:
    """Validate ``WWW-Authenticate`` values and return them.

    ``show_values``: whether an error may quote a value. Fixed ones are the
    application's own. Those made for a request may hold what a client sent,
    which doesn't belong in a log.
    """
    if isinstance(challenges, (str, bytes)) or not isinstance(challenges, Collection):
        raise TypeError(f"{name} must be a collection of strings, got {type(challenges).__name__}")
    values = tuple(challenges)  # read once: what is checked is what is sent
    if not values:
        raise ValueError(f"{name} must not be empty: a 401 response needs a WWW-Authenticate header")
    for index, challenge in enumerate(values):
        if not isinstance(challenge, str):
            raise TypeError(f"{name}: expected a string, got {type(challenge).__name__}")
        if not is_token(challenge.partition(" ")[0]) or not valid_field_value(challenge, ascii_only=True):
            which = repr(challenge) if show_values else f"value {index}"
            raise ValueError(f"{name}: {which} is not a scheme with optional parameters")
    return values


def _require(allowed: object) -> None:
    if not isinstance(allowed, bool):  # a coroutine is true, too
        raise _wrong_result("authorize", allowed, "a bool")
    if not allowed:
        raise HTTPForbidden()


def _emit_refusal(request: Request, kind: SecurityEventKind, exc: Exception) -> None:
    """Report what kept the request from its handler: a verdict, also as an HTTP error of its own, or a failure."""
    if not isinstance(exc, HTTPException) or exc.status >= 500:
        emit(request, kind, SecurityEventOutcome.ERROR, SecurityEventReason.CHECK_FAILED)
    elif kind is SecurityEventKind.AUTHENTICATION and isinstance(exc, HTTPUnauthorized):
        emit(request, kind, SecurityEventOutcome.DENIED, SecurityEventReason.UNAUTHENTICATED)
    elif kind is SecurityEventKind.AUTHORIZATION and isinstance(exc, HTTPForbidden):
        emit(request, kind, SecurityEventOutcome.DENIED, SecurityEventReason.FORBIDDEN)
    else:
        emit(request, kind, SecurityEventOutcome.DENIED, SecurityEventReason.REFUSED)


def _wrong_result(name: str, result: Any, expected: str) -> TypeError:
    if inspect.iscoroutine(result):
        result.close()
    return TypeError(f"AuthConfig.{name} returned {type(result).__name__}, expected {expected}")


def check_auth(value: object) -> None:
    """Validate an ``auth`` option (``None``: not set)."""
    if value is not None and not isinstance(value, AuthConfig):
        raise TypeError(f"auth must be an AuthConfig, got {type(value).__name__}")


def check_access(public: object, permissions: object) -> frozenset[str]:
    """Validate the ``public`` and ``permissions`` of a route; returns the permissions."""
    if not isinstance(public, bool):
        raise TypeError(f"public must be a bool, got {type(public).__name__}")
    if isinstance(permissions, (str, bytes)) or not isinstance(permissions, Collection):
        raise TypeError(f"permissions must be a collection of strings, got {type(permissions).__name__}")
    for permission in permissions:
        if not isinstance(permission, str):
            raise TypeError(f"permissions: expected a string, got {type(permission).__name__}")
        if not permission:
            raise ValueError("permissions: empty name")
    if public and permissions:
        raise ValueError("a public route cannot have permissions")
    return frozenset(permissions)


def _parse_networks(networks: Collection[str | IPv4Network | IPv6Network]) -> tuple[IPv4Network | IPv6Network, ...]:
    from .config import networks as parse_networks  # import cycle

    if isinstance(networks, (str, bytes)) or not isinstance(networks, Collection):
        raise TypeError(f"networks must be a collection of networks, got {type(networks).__name__}")
    return parse_networks("networks", tuple(networks))


def check_networks(networks: NetworksOption) -> CheckedNetworks | None:
    """Validate a ``networks`` option; returns fixed ones parsed, IPv4-mapped ones as IPv4."""
    if networks is None or isinstance(networks, NetworkList):
        return networks
    parsed = _parse_networks(networks)
    if not parsed:
        raise ValueError("networks must not be empty: nobody could pass (to allow that, use a NetworkList)")
    return parsed
