"""Brute-force protection for logins: :class:`LoginProtection` combines ``RateLimiter`` and ``BanList``."""

from __future__ import annotations

import math
import threading
from collections.abc import Hashable
from typing import TYPE_CHECKING, Self

from .exceptions import HTTPForbidden, HTTPTooManyRequests
from .security import SecurityEventKind, SecurityEventOutcome, SecurityEventReason, emit
from .throttle import BanList, RateLimiter, _is_refused

if TYPE_CHECKING:
    from types import TracebackType

    from .request import Request

__all__ = ["LoginAttempt", "LoginProtection"]


class LoginProtection:
    """Limits failed logins per client network and per account, and bans networks that go on.

    ``networks`` and ``accounts`` count attempts, ``bans`` collects a strike for
    each failure. Open an :meth:`attempt` around the verification, and report
    its outcome:

    >>> protection = LoginProtection(
    ...     networks=RateLimiter(20, 15 * 60), accounts=RateLimiter(5, 15 * 60), bans=BanList(strikes=30)
    ... )
    >>> with protection.attempt(request, user) as attempt:
    ...     if not await check_password(user, password):  # or without await
    ...         attempt.failed()
    ...         raise HTTPUnauthorized()
    ...     attempt.succeeded()

    A ban applies to the attempts. For the other routes, add an
    :class:`AsyncBanMiddleware` or :class:`SyncBanMiddleware` with the same
    ``bans``. Nothing here blocks or is awaited, and any thread may use it.
    """

    __slots__ = ("_lock", "accounts", "bans", "networks")

    def __init__(self, *, networks: RateLimiter, accounts: RateLimiter, bans: BanList) -> None:
        self.networks = networks
        self.accounts = accounts
        self.bans = bans
        self._lock = threading.Lock()

    def attempt(self, request: Request, account: Hashable | None) -> LoginAttempt:
        """One verification of credentials, as a context manager.

        ``account`` is the key to count by, in one spelling per account and not
        only for those that exist. ``None``: the credentials name none, such as
        an API key, and only the network is limited.
        """
        return LoginAttempt(self, request, account)


class LoginAttempt:
    """A verification under way, made by :meth:`LoginProtection.attempt`.

    Entering the block reserves an attempt for the network and the account. It
    raises :class:`HTTPTooManyRequests` with ``Retry-After`` if one of them has
    none left, and :class:`HTTPForbidden` if the client is banned. Then nothing
    is counted.

    Only :meth:`failed` counts. A block that ends without an outcome, also by an
    exception or a cancellation, gives the attempt back.
    """

    __slots__ = ("_account", "_network", "_protection", "_request", "_reserved", "_state")

    def __init__(self, protection: LoginProtection, request: Request, account: Hashable | None) -> None:
        self._protection = protection
        self._request = request
        self._network = request.client_network
        self._account = account
        self._state = "new"  # -> "open" -> "settled"
        self._reserved: list[tuple[RateLimiter, Hashable, float]] = []

    def failed(self) -> bool:
        """The credentials were checked and are wrong: keep the attempt, and strike the network.

        True if that got the network banned: the moment to log or notify.
        """
        self._settle()
        banned = self._protection.bans.strike(self._network)
        emit(
            self._request,
            SecurityEventKind.AUTHENTICATION,
            SecurityEventOutcome.DENIED,
            SecurityEventReason.LOGIN_FAILED,
        )
        if banned:
            emit(
                self._request,
                SecurityEventKind.BAN,
                SecurityEventOutcome.IMPOSED,
                SecurityEventReason.TOO_MANY_FAILURES,
            )
        return banned

    def succeeded(self) -> None:
        """The credentials are right: give this attempt back. Failures before it stay."""
        self._settle()
        self._give_back()
        emit(
            self._request,
            SecurityEventKind.AUTHENTICATION,
            SecurityEventOutcome.ALLOWED,
            SecurityEventReason.LOGIN_SUCCEEDED,
        )

    def __enter__(self) -> Self:
        with self._protection._lock:
            if self._state != "new":
                raise RuntimeError("a LoginAttempt can be entered only once; call attempt() for each verification")
            banned = _is_refused(self._protection.bans, self._request)
            if not banned:
                wait, limit = self._reserve()
                if not wait:
                    self._state = "open"
                    return self
        # Without the lock: the callback for the events may take its time, or use the protection.
        if banned:
            emit(self._request, SecurityEventKind.BAN, SecurityEventOutcome.DENIED, SecurityEventReason.BANNED)
            raise HTTPForbidden()
        emit(self._request, SecurityEventKind.THROTTLING, SecurityEventOutcome.DENIED, limit)
        raise HTTPTooManyRequests(headers={"Retry-After": str(math.ceil(wait))})

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        with self._protection._lock:
            undecided = self._state == "open"
            self._state = "settled"
        if undecided:
            self._give_back()

    def _reserve(self) -> tuple[float, SecurityEventReason]:
        """Count the attempt for both and return 0, or for none and return the seconds until both have one left.

        Also which of the limits was reached, the network's if both were.
        """
        networks, accounts = self._protection.networks, self._protection.accounts
        hash(self._account)  # raises before anything is reserved
        # The network first: one that is used up must not fill ``accounts`` with new keys.
        wait, hit = networks._reserve(self._network, networks.limit)
        if wait:
            if self._account is not None:
                wait = max(wait, accounts.retry_after(self._account))
            return wait, SecurityEventReason.NETWORK_LIMIT
        self._reserved.append((networks, self._network, hit))
        if self._account is None:
            return 0.0, SecurityEventReason.NETWORK_LIMIT
        wait, hit = accounts._reserve(self._account, accounts.limit)
        if wait:
            self._give_back()
        else:
            self._reserved.append((accounts, self._account, hit))
        return wait, SecurityEventReason.ACCOUNT_LIMIT

    def _settle(self) -> None:
        with self._protection._lock:
            if self._state == "new":
                raise RuntimeError("the attempt has not begun; use 'with protection.attempt(...) as attempt:'")
            if self._state == "settled":
                raise RuntimeError("the attempt is over: it takes one outcome, inside its block")
            self._state = "settled"

    def _give_back(self) -> None:
        while self._reserved:
            limiter, key, hit = self._reserved.pop()
            limiter._take_back(key, hit)
