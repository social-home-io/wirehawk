"""Route guards: who may call a route. The application verifies credentials and decides on permissions."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Collection, Hashable
from dataclasses import dataclass, field
from enum import StrEnum
from ipaddress import IPv4Network, IPv6Network
from typing import TYPE_CHECKING, Any, TypeAlias, cast

from ._fields import is_async_callable, is_token, valid_field_value
from ._networks import FixedNetworks
from .exceptions import HTTPException, HTTPForbidden, HTTPUnauthorized
from .keys import RequestKey
from .security import SecurityEventKind, SecurityEventOutcome, SecurityEventReason, emit

if TYPE_CHECKING:
    from .login import LoginAttempt
    from .request import AsyncRequest, Request, SyncRequest

__all__ = [
    "AuthConfig",
    "AuthPolicy",
    "CredentialSource",
    "CredentialStatus",
    "Identity",
    "LoginCredentials",
    "NetworkList",
]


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
        self._networks = parse_networks("networks", networks)  # one assignment: nobody sees a part of it

    def __repr__(self) -> str:
        return f"NetworkList({[str(network) for network in self._networks]})"


#: The ``networks`` of a route or an application: networks and addresses, or ``None`` if it has none of its own.
NetworksOption: TypeAlias = NetworkList | Collection[str | IPv4Network | IPv6Network] | None

#: The same once it is checked.
CheckedNetworks: TypeAlias = NetworkList | FixedNetworks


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


class AuthPolicy(StrEnum):
    """What a route asks of the application's :class:`AuthConfig`: its ``auth_policy``."""

    #: Only with a principal, and with the route's ``permissions``. The default.
    REQUIRED = "required"
    #: With or without one: the handler sees what became of the credentials (:meth:`AuthConfig.identity`)
    #: and decides. Wrong credentials still count as a failed login.
    OPTIONAL = "optional"
    #: Nothing is verified: the route needs no credentials.
    PUBLIC = "public"


class CredentialStatus(StrEnum):
    """What became of the credentials of a request: :attr:`Identity.status`."""

    #: The request presented none: no ``identify`` returned credentials.
    ABSENT = "absent"
    #: It presented some, and no ``verify`` that was asked accepted them.
    REJECTED = "rejected"
    #: A ``verify`` returned the principal.
    ACCEPTED = "accepted"


@dataclass(frozen=True, slots=True)
class Identity[P]:
    """Who makes a request, if anybody was verified: what :meth:`AuthConfig.identity` returns."""

    status: CredentialStatus
    #: Who it is, with :attr:`CredentialStatus.ACCEPTED`. Otherwise ``None``.
    principal: P | None = None


#: The two without a principal. Private objects: no ``verify`` can return them.
_ABSENT: Identity[Any] = Identity(CredentialStatus.ABSENT)
_REJECTED: Identity[Any] = Identity(CredentialStatus.REJECTED)
#: Where the guard keeps the identity of a request to an optional route, when there is no principal.
_IDENTITY: RequestKey[Identity[Any]] = RequestKey("wirehawk.identity")

_AsyncVerify: TypeAlias = "Callable[[AsyncRequest], Awaitable[Any]]"
_SyncVerify: TypeAlias = "Callable[[SyncRequest], Any]"
_Identify: TypeAlias = (
    "Callable[[AsyncRequest], Awaitable[LoginCredentials | None]] | Callable[[AsyncRequest], LoginCredentials | None]"
    " | Callable[[SyncRequest], LoginCredentials | None]"
)


@dataclass(frozen=True, slots=True, kw_only=True)
class CredentialSource[P]:
    """Another place a request can carry credentials, for ``AuthConfig(fallbacks=...)``.

    Such as a signed query next to the bearer token that :attr:`AuthConfig.verify` checks.
    """

    #: As :attr:`AuthConfig.verify`, and written like it: ``async def`` or a plain ``def``.
    verify: Callable[[AsyncRequest], Awaitable[P | None]] | Callable[[SyncRequest], P | None]
    #: As :attr:`AuthConfig.identify`: whether the request presents credentials of this kind.
    #: All sources of a config have it, or none.
    identify: _Identify | None = None

    def __post_init__(self) -> None:
        _check_source("CredentialSource", self.verify, self.identify)


def _check_source(owner: str, verify: object, identify: object) -> None:
    if not callable(verify):
        raise TypeError(f"{owner}.verify must be callable, got {type(verify).__name__}")
    if identify is not None:
        if not callable(identify):
            raise TypeError(f"{owner}.identify must be callable, got {type(identify).__name__}")
        if is_async_callable(identify) and not is_async_callable(verify):
            raise TypeError(
                f"{owner}.identify must be a plain def next to a plain def verify: "
                "an async def needs an async def verify"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class AuthConfig[P]:
    """Protects every route without :attr:`AuthPolicy.PUBLIC` (``Application(auth=...)``).

    The guard runs right before the handler of the route that was resolved,
    so after the middlewares, a 404 or 405, and the answers to CORS
    preflights. :attr:`verify` and :attr:`authorize` are both ``async def``
    or both plain ``def``. Plain functions run on worker threads. The
    threaded execution mode needs plain ones. :attr:`identify` and a function
    for :attr:`challenges` are written like them, or as a plain ``def`` that doesn't wait next to ``async def`` ones.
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
    #: ``Application(login_protection=...)``. It is ``async def`` next to an ``async def``
    #: :attr:`verify`, for example to read an account from the body, and plain ``def`` next to a
    #: plain one. A plain ``def`` that doesn't wait also fits an ``async def`` :attr:`verify`, and
    #: runs on the event loop then. No limit applies before it returns: it only reads the request.
    identify: _Identify | None = None
    #: Other credentials a request may present instead, tried in this order after :attr:`verify`.
    #: The first principal that one of them returns is the principal of the request. The request
    #: is one login attempt, whatever the number of sources: it failed if all that were asked
    #: returned ``None``. With :attr:`identify`, each source needs one, and only those that say
    #: the request presents their credentials are asked.
    fallbacks: Collection[CredentialSource[P]] = ()
    #: Whether the functions are ``async def``.
    _is_async: bool = field(init=False, repr=False, compare=False)
    #: :attr:`challenges` if it is a function, and whether that is ``async def``.
    _make_challenges: Callable[[Any], Any] | None = field(init=False, repr=False, compare=False)
    _challenges_async: bool = field(init=False, repr=False, compare=False)
    #: ``verify`` of every source, in order.
    _verifiers: tuple[Any, ...] = field(init=False, repr=False, compare=False)
    #: ``identify``, whether that is ``async def``, and ``verify`` of every source, if they have
    #: ``identify``. Otherwise empty.
    _managed: tuple[tuple[Callable[[Any], Any], bool, Any], ...] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not isinstance(self.principal, RequestKey):
            raise TypeError(f"principal must be a RequestKey, got {type(self.principal).__name__}")
        _check_source("AuthConfig", self.verify, self.identify)
        object.__setattr__(self, "_is_async", is_async_callable(self.verify))
        fallbacks = self.fallbacks
        if isinstance(fallbacks, (str, bytes)) or not isinstance(fallbacks, Collection):
            raise TypeError(f"fallbacks must be a collection of CredentialSource, got {type(fallbacks).__name__}")
        fallbacks = tuple(fallbacks)
        for source in fallbacks:
            if not isinstance(source, CredentialSource):
                raise TypeError(f"fallbacks: expected a CredentialSource, got {type(source).__name__}")
            if is_async_callable(source.verify) is not self._is_async:
                raise TypeError("verify of the config and of its fallbacks must all be async def or all plain def")
            if (source.identify is None) is not (self.identify is None):
                raise ValueError(
                    "identify must be set for the config and all its fallbacks, or for none: otherwise a wrong "
                    "credential of one source would be counted and that of another not"
                )
        object.__setattr__(self, "fallbacks", fallbacks)
        object.__setattr__(self, "_verifiers", (self.verify, *(source.verify for source in fallbacks)))
        sources = ((self.identify, self.verify), *((source.identify, source.verify) for source in fallbacks))
        managed = tuple((i, is_async_callable(i), verify) for i, verify in sources if i is not None)
        object.__setattr__(self, "_managed", managed)
        if self.authorize is not None:
            if not callable(self.authorize):
                raise TypeError(f"authorize must be callable, got {type(self.authorize).__name__}")
            if is_async_callable(self.authorize) is not self._is_async:
                raise TypeError("verify and authorize must both be async def or both plain def")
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

    def identity(self, request: Request) -> Identity[P]:
        """What became of the credentials of ``request``: absent, rejected, or accepted with the principal.

        For handlers of routes with :attr:`AuthPolicy.OPTIONAL`, and of those that need a principal. A
        :class:`LookupError` where nothing was verified: on a public route, or before the guard ran.
        """
        principal = request.get(self.principal)
        if principal is not None:
            return Identity(CredentialStatus.ACCEPTED, principal)
        found = request.get(_IDENTITY)
        if found is None:
            raise LookupError(
                "the credentials of this request were not verified: its route is public, or the guard has not "
                "run yet (it runs after the middlewares, right before the handler)"
            )
        return found

    async def _authenticate_async(self, request: AsyncRequest, optional: bool) -> None:
        """Let ``request`` pass with its principal stored, or raise. ``optional``: also without a principal."""
        try:
            found = await self._verify_async(request)
            if found is _ABSENT or found is _REJECTED:
                if not optional:
                    # Outside of the attempt, which is settled: waiting for the challenges can't change it.
                    made = self._make_challenges
                    if made is None:
                        raise _unauthorized(cast("tuple[str, ...]", self.challenges))
                    result = made(request)
                    raise _unauthorized(_made_challenges(await result if self._challenges_async else result))
                request[_IDENTITY] = found
        except Exception as exc:
            _emit_refusal(request, SecurityEventKind.AUTHENTICATION, exc)
            raise
        if found is _ABSENT or found is _REJECTED:
            emit(request, SecurityEventKind.AUTHENTICATION, SecurityEventOutcome.ALLOWED, SecurityEventReason.ANONYMOUS)
            return
        emit(request, SecurityEventKind.AUTHENTICATION, SecurityEventOutcome.ALLOWED, SecurityEventReason.VERIFIED)

    async def _authorize_async(self, request: AsyncRequest, permissions: frozenset[str]) -> None:
        """Let the principal of an authenticated ``request`` pass, or raise."""
        authorize = cast("Callable[[AsyncRequest, P, frozenset[str]], Awaitable[bool]]", self.authorize)
        try:
            _require(await authorize(request, request[self.principal], permissions))
        except Exception as exc:
            _emit_refusal(request, SecurityEventKind.AUTHORIZATION, exc)
            raise
        emit(request, SecurityEventKind.AUTHORIZATION, SecurityEventOutcome.ALLOWED, SecurityEventReason.PERMITTED)

    def _authenticate_sync(self, request: SyncRequest, optional: bool) -> None:
        try:
            found = self._verify_sync(request)
            if found is _ABSENT or found is _REJECTED:
                if not optional:
                    made = self._make_challenges
                    if made is None:
                        raise _unauthorized(cast("tuple[str, ...]", self.challenges))
                    raise _unauthorized(_made_challenges(made(request)))
                request[_IDENTITY] = found
        except Exception as exc:
            _emit_refusal(request, SecurityEventKind.AUTHENTICATION, exc)
            raise
        if found is _ABSENT or found is _REJECTED:
            emit(request, SecurityEventKind.AUTHENTICATION, SecurityEventOutcome.ALLOWED, SecurityEventReason.ANONYMOUS)
            return
        emit(request, SecurityEventKind.AUTHENTICATION, SecurityEventOutcome.ALLOWED, SecurityEventReason.VERIFIED)

    def _authorize_sync(self, request: SyncRequest, permissions: frozenset[str]) -> None:
        authorize = cast("Callable[[SyncRequest, P, frozenset[str]], bool]", self.authorize)
        try:
            _require(authorize(request, request[self.principal], permissions))
        except Exception as exc:
            _emit_refusal(request, SecurityEventKind.AUTHORIZATION, exc)
            raise
        emit(request, SecurityEventKind.AUTHORIZATION, SecurityEventOutcome.ALLOWED, SecurityEventReason.PERMITTED)

    async def _verify_async(self, request: AsyncRequest) -> Any:
        """The principal, stored, or one of ``_ABSENT`` and ``_REJECTED``. One login attempt for all sources."""
        verify: _AsyncVerify
        if not self._managed:
            for verify in self._verifiers:
                if (result := await verify(request)) is not None:
                    return self._accept(request, result)
            return _ABSENT  # or rejected: nothing tells them apart without identify
        # Every identify is asked before anything is reserved, see _attempt().
        presented = [
            (await identify(request) if is_async else identify(request), verify)
            for identify, is_async, verify in self._managed
        ]
        verifiers, attempt = self._attempt(request, presented)
        if attempt is None:
            return _ABSENT
        with attempt:
            for verify in verifiers:
                if (result := await verify(request)) is not None:
                    # What is no principal raises, and counts as neither outcome.
                    principal = self._accept(request, result)
                    attempt.succeeded()
                    return principal
            attempt.failed()
        return _REJECTED

    def _verify_sync(self, request: SyncRequest) -> Any:
        verify: _SyncVerify
        if not self._managed:
            for verify in self._verifiers:
                if (result := verify(request)) is not None:
                    return self._accept(request, result)
            return _ABSENT
        verifiers, attempt = self._attempt(request, [(i(request), verify) for i, _, verify in self._managed])
        if attempt is None:
            return _ABSENT
        with attempt:
            for verify in verifiers:
                if (result := verify(request)) is not None:
                    principal = self._accept(request, result)
                    attempt.succeeded()
                    return principal
            attempt.failed()
        return _REJECTED

    def _attempt(self, request: Request, presented: list[tuple[Any, Any]]) -> tuple[list[Any], LoginAttempt | None]:
        """Whom to ask about what ``request`` presents, and the attempt to do it in (``None``: it presents nothing).

        ``presented``: what each ``identify`` returned, and the ``verify`` next to it. All are asked
        before anything is reserved: the attempt counts for each account they name, so that
        credentials of one source don't keep the guesses at another from being counted.
        """
        verifiers: list[Any] = []
        accounts: list[Hashable] = []
        for credentials, verify in presented:
            if credentials is None:
                continue
            if not isinstance(credentials, LoginCredentials):
                raise _wrong_result("identify", credentials, "LoginCredentials or None")
            verifiers.append(verify)
            if credentials.account is not None:
                accounts.append(credentials.account)
        if not verifiers:
            return verifiers, None
        attempt = request.login_attempt(accounts[0] if accounts else None)
        if len(accounts) > 1:
            attempt._accounts = tuple(dict.fromkeys(accounts))
        attempt._managed = True
        return verifiers, attempt

    def _accept(self, request: Request, principal: P) -> P:
        from .response import StreamResponse  # import cycle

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


def check_access(permissions: object, auth_policy: object) -> frozenset[str]:
    """Validate the access options of a route; returns the permissions."""
    if not isinstance(auth_policy, AuthPolicy):
        raise TypeError(
            "auth_policy must be an AuthPolicy (AuthPolicy.REQUIRED, AuthPolicy.OPTIONAL or AuthPolicy.PUBLIC), "
            f"got {type(auth_policy).__name__}"
        )
    if isinstance(permissions, (str, bytes)) or not isinstance(permissions, Collection):
        raise TypeError(f"permissions must be a collection of strings, got {type(permissions).__name__}")
    for permission in permissions:
        if not isinstance(permission, str):
            raise TypeError(f"permissions: expected a string, got {type(permission).__name__}")
        if not permission:
            raise ValueError("permissions: empty name")
    if permissions and auth_policy is AuthPolicy.PUBLIC:
        raise ValueError("a public route cannot have permissions")
    if permissions and auth_policy is AuthPolicy.OPTIONAL:
        raise ValueError(
            "a route with AuthPolicy.OPTIONAL cannot have permissions: requests without a principal reach its "
            "handler, and nothing would check them for those. Check them in the handler with "
            "AuthConfig.identity(request), or register a route of its own that requires the login"
        )
    return frozenset(permissions)


def parse_networks(name: str, networks: Collection[str | IPv4Network | IPv6Network]) -> FixedNetworks:
    """The networks of the option ``name``, IPv4-mapped ones as IPv4."""
    from .config import networks as parse  # import cycle

    if isinstance(networks, (str, bytes)) or not isinstance(networks, Collection):
        raise TypeError(f"{name} must be a collection of networks, got {type(networks).__name__}")
    return FixedNetworks(parse(name, tuple(networks)))


def check_networks(networks: NetworksOption) -> CheckedNetworks | None:
    """Validate a ``networks`` option; returns fixed ones parsed, IPv4-mapped ones as IPv4."""
    if networks is None or isinstance(networks, (NetworkList, FixedNetworks)):
        return networks  # routes of one table share the answers
    parsed = parse_networks("networks", networks)
    if not parsed:
        raise ValueError("networks must not be empty: nobody could pass (to allow that, use a NetworkList)")
    return parsed
