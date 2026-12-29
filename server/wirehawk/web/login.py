"""Brute-force protection for logins: :class:`LoginProtection` combines ``RateLimiter`` and ``BanList``."""

from __future__ import annotations

import math
import threading
from collections.abc import Hashable
from enum import StrEnum
from typing import TYPE_CHECKING, Final, Self

from .exceptions import HTTPForbidden, HTTPTooManyRequests
from .known_devices import KnownDevices
from .security import SecurityEventKind, SecurityEventOutcome, SecurityEventReason, emit
from .throttle import BanList, RateLimiter, _is_refused, _strike

if TYPE_CHECKING:
    from types import TracebackType

    from .request import Request
    from .response import StreamResponse

__all__ = ["BanScope", "LoginAttempt", "LoginProtection"]

#: In the keys of a known device and of all those of an account, so that no account of the application equals one.
_DEVICE: Final = object()
_DEVICES: Final = object()
#: How many times the attempts of one device those of an account have together. Every login makes a new one, so
#: whoever knew the password once may have many, and must not get to guess the next one with all of them.
_ALL_DEVICES = 5


class BanScope(StrEnum):
    """Where the bans of an application's :class:`LoginProtection` are enforced."""

    #: Every request of a banned client is refused with a 403, before the middlewares and the route.
    APPLICATION = "application"
    #: Only login attempts are refused. Other routes are served, unless a ban middleware of yours refuses them.
    LOGIN = "login"


class LoginProtection:
    """Limits failed logins per client network and per account, and optionally bans networks that go on.

    ``networks`` and ``accounts`` count attempts. With ``bans``, each failure
    is a strike for the network. Give it to the application, open an attempt
    around the verification, and report its outcome:

    >>> app = Application(
    ...     login_protection=LoginProtection(
    ...         networks=RateLimiter(20, 15 * 60), accounts=RateLimiter(5, 15 * 60), bans=BanList(strikes=30)
    ...     )
    ... )
    >>> with request.login_attempt(user) as attempt:
    ...     if not await check_password(user, password):  # or without await
    ...         attempt.failed()
    ...         raise HTTPUnauthorized()
    ...     attempt.succeeded()

    ``ban_scope`` says where the application refuses banned clients:
    :attr:`BanScope.APPLICATION` (the default with ``bans``) on every route,
    without a ban middleware, or :attr:`BanScope.LOGIN` for attempts only. It
    needs ``bans``.

    ``known_devices`` gives browsers that logged in to an account before
    attempts of their own there, so that strangers can't use them up: see
    :class:`KnownDevices`.

    ``clear_account_on_success=True`` lets a success clear the failures that the
    same person made before it: those of the account, or of the known device
    that the attempt came from. Those of the network stay. :meth:`clear_account`
    clears an account with all its devices, such as after a password reset.

    Without an application, :meth:`attempt` does the same as
    ``request.login_attempt()``, and a ban applies to the attempts: for other
    routes, add an :class:`AsyncBanMiddleware` or :class:`SyncBanMiddleware`
    with the same ``bans``. Nothing here blocks or is awaited, and any thread
    may use it. Everything is counted in the memory of this process.
    """

    __slots__ = (
        "_ban_scope",
        "_bans",
        "_clear_account_on_success",
        "_known_devices",
        "_lock",
        "_managed",
        "accounts",
        "networks",
    )

    def __init__(
        self,
        *,
        networks: RateLimiter,
        accounts: RateLimiter,
        bans: BanList | None = None,
        ban_scope: BanScope | None = None,
        known_devices: KnownDevices | None = None,
        clear_account_on_success: bool = False,
    ) -> None:
        for name, limiter in (("networks", networks), ("accounts", accounts)):
            if not isinstance(limiter, RateLimiter):
                raise TypeError(f"{name} must be a RateLimiter, not {type(limiter).__name__}")
        if bans is not None and not isinstance(bans, BanList):
            raise TypeError(f"bans must be a BanList or None, not {type(bans).__name__}")
        if ban_scope is not None and not isinstance(ban_scope, BanScope):
            raise TypeError(
                f"ban_scope must be a BanScope (BanScope.APPLICATION or BanScope.LOGIN), not {type(ban_scope).__name__}"
            )
        if bans is None and ban_scope is not None:
            raise ValueError("ban_scope needs bans: pass bans=BanList(...), or leave ban_scope out to only limit")
        if known_devices is not None and not isinstance(known_devices, KnownDevices):
            raise TypeError(f"known_devices must be a KnownDevices or None, not {type(known_devices).__name__}")
        if not isinstance(clear_account_on_success, bool):
            raise TypeError(f"clear_account_on_success must be a bool, not {type(clear_account_on_success).__name__}")
        self.networks = networks
        self.accounts = accounts
        self._known_devices = known_devices
        self._clear_account_on_success = clear_account_on_success
        self._bans = bans
        self._ban_scope = BanScope.APPLICATION if bans is not None and ban_scope is None else ban_scope
        self._lock = threading.Lock()
        #: ``id()`` of the requests whose attempt ``AuthConfig.identify`` opened, while ``verify`` runs.
        self._managed: set[int] = set()

    @property
    def bans(self) -> BanList | None:
        """The shared ban list. Change its entries with ban() and unban()."""
        return self._bans

    @property
    def ban_scope(self) -> BanScope | None:
        """Where an application that owns this protection refuses banned clients; ``None``: there are no bans."""
        return self._ban_scope

    @property
    def known_devices(self) -> KnownDevices | None:
        """What marks the devices that have attempts of their own; ``None``: none have."""
        return self._known_devices

    @property
    def clear_account_on_success(self) -> bool:
        """Whether a success clears the failures of the account, or of the known device, before it."""
        return self._clear_account_on_success

    def clear_account(self, account: Hashable) -> None:
        """Forget the failures of ``account``, also those of all its known devices: it has all attempts again.

        For a password reset, or an administrator who lets somebody in. The
        limit per network and the bans stay, and so do the cookies of the
        devices. It looks at every key of ``accounts``, so it isn't for each login.
        """
        if account is None:
            raise TypeError("clear_account() needs the account that the attempts were opened with, not None")
        self.accounts.reset(account)
        self.accounts.reset((_DEVICES, account))
        self.accounts._reset_group(_DEVICE, account)

    def attempt(self, request: Request, account: Hashable | None) -> LoginAttempt:
        """One verification of credentials, as a context manager.

        ``account`` is the key to count by, in one spelling per account and not
        only for those that exist. ``None``: the credentials name none, such as
        an API key, and only the network is limited.
        """
        if self._managed and id(request) in self._managed:
            raise RuntimeError(
                "AuthConfig.identify already runs the login attempt of this request around verify: return the "
                "principal or None there, without login_attempt() or attempt() (or leave identify out to do it "
                "yourself)"
            )
        return LoginAttempt(self, request, account)


class LoginAttempt:
    """A verification under way, made by :meth:`LoginProtection.attempt`.

    Entering the block reserves an attempt for the network and the account. It
    raises :class:`HTTPTooManyRequests` with ``Retry-After`` if one of them has
    none left, and :class:`HTTPForbidden` if the protection has bans and the
    client is banned. Then nothing is counted. With
    ``KnownDevices(network_limit=False)``, an attempt from a known device
    reserves none for the network.

    Only :meth:`failed` counts. A block that ends without an outcome, also by an
    exception or a cancellation, gives the attempt back.
    """

    __slots__ = (
        "_accounts",
        "_clears",
        "_managed",
        "_network",
        "_protection",
        "_request",
        "_reserved",
        "_state",
        "_succeeded",
    )

    def __init__(self, protection: LoginProtection, request: Request, account: Hashable | None) -> None:
        self._protection = protection
        self._request = request
        self._network = request.client_network
        #: The keys to count by. ``AuthConfig`` sets several, if its credential sources name more than one.
        self._accounts: tuple[Hashable, ...] = () if account is None else (account,)
        #: Set by ``AuthConfig``: no other attempt for the request may begin inside the block.
        self._managed = False
        #: The key in ``accounts`` that a success clears.
        self._clears: Hashable | None = None
        self._state = "new"  # -> "open" -> "settled"
        self._succeeded = False
        self._reserved: list[tuple[RateLimiter, Hashable, float]] = []

    def failed(self) -> bool:
        """The credentials were checked and are wrong: keep the attempt, and strike the network if there are bans.

        True if that got the network banned: the moment to log or notify.
        """
        self._settle()
        kind, reason = SecurityEventKind.AUTHENTICATION, SecurityEventReason.LOGIN_FAILED
        bans = self._protection.bans
        if bans is None:
            emit(self._request, kind, SecurityEventOutcome.DENIED, reason)
            return False
        return _strike(bans, self._request, self._network, kind, reason)

    def succeeded(self) -> None:
        """The credentials are right: give this attempt back.

        Failures before it stay, or with ``LoginProtection(clear_account_on_success=True)``
        only those of the network.
        """
        self._settle()
        self._succeeded = True
        self._give_back()
        if self._clears is not None:
            self._protection.accounts.reset(self._clears)
        emit(
            self._request,
            SecurityEventKind.AUTHENTICATION,
            SecurityEventOutcome.ALLOWED,
            SecurityEventReason.LOGIN_SUCCEEDED,
        )

    def remember(self, response: StreamResponse) -> None:
        """Make the client a known device of the account, with a cookie on ``response``: see :class:`KnownDevices`.

        After :meth:`succeeded`, also when the block has ended. If the login
        has a second factor, call it on the attempt for that.
        """
        from .response import StreamResponse  # import cycle

        devices = self._protection.known_devices
        if devices is None:
            raise RuntimeError("remember() needs LoginProtection(known_devices=KnownDevices(...))")
        if not self._succeeded:
            raise RuntimeError("remember() is for a login that was right: call it after succeeded()")
        if not self._accounts:
            raise RuntimeError("the attempt names no account that the device could be known for")
        if not isinstance(response, StreamResponse):
            raise TypeError(f"remember() needs the response, not {type(response).__name__}")
        for account in self._accounts:
            devices._remember(self._request, response, account)

    def __enter__(self) -> Self:
        keys, network = self._keys()
        with self._protection._lock:
            if self._state != "new":
                raise RuntimeError("a LoginAttempt can be entered only once; call attempt() for each verification")
            bans = self._protection.bans
            # Also after the application refused banned clients: the ban may have begun since.
            banned = bans is not None and _is_refused(bans, self._request)
            if not banned:
                wait, limit = self._reserve(keys, network)
                if not wait:
                    self._state = "open"
                    if self._managed:
                        self._protection._managed.add(id(self._request))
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
            if self._managed:
                self._protection._managed.discard(id(self._request))
        if undecided:
            self._give_back()

    def _keys(self) -> tuple[list[tuple[Hashable, int]], bool]:
        """What to count by in ``accounts``, and the limit of each. A known device has attempts of its own.

        Also whether to count for the network: ``KnownDevices.network_limit``, for a device that all accounts know.
        """
        hash(self._accounts)  # raises before anything is reserved
        limit, devices = self._protection.accounts.limit, self._protection.known_devices
        keys: list[tuple[Hashable, int]] = []
        network = devices is None or devices.network_limit or not self._accounts
        for account in self._accounts:
            device = None if devices is None else devices._find(self._request, account)
            if device is None:
                keys.append((account, limit))
                network = True
            else:
                keys += (((_DEVICE, account, device), limit), ((_DEVICES, account), limit * _ALL_DEVICES))
        # Not for a guard: it checks the credentials of every request, so a client that polls would keep clearing the
        # guesses of others. It may also name several accounts, and doesn't tell whose credentials were right.
        if self._protection.clear_account_on_success and not self._managed and keys:
            self._clears = keys[0][0]
        return keys, network

    def _reserve(self, keys: list[tuple[Hashable, int]], network: bool) -> tuple[float, SecurityEventReason]:
        """Count the attempt for both and return 0, or for none and return the seconds until both have one left.

        Also which of the limits was reached, the network's if both were. ``network=False`` leaves that one out.
        """
        networks, accounts = self._protection.networks, self._protection.accounts
        # The network first: one that is used up must not fill ``accounts`` with new keys.
        if network:
            wait, hit = networks._reserve(self._network, networks.limit)
            if wait:
                for key, limit in keys:
                    wait = max(wait, accounts.retry_after(key, limit))
                return wait, SecurityEventReason.NETWORK_LIMIT
            self._reserved.append((networks, self._network, hit))
        for key, limit in keys:
            wait, hit = accounts._reserve(key, limit)
            if wait:
                self._give_back()
                if len(keys) > 1:
                    for remaining, its_limit in keys:
                        wait = max(wait, accounts.retry_after(remaining, its_limit))
                return wait, SecurityEventReason.ACCOUNT_LIMIT
            self._reserved.append((accounts, key, hit))
        return 0.0, SecurityEventReason.ACCOUNT_LIMIT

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
