"""Limits per client: :class:`RateLimiter`, :class:`BanList` and the middlewares that enforce bans."""

from __future__ import annotations

import heapq
import math
import threading
import time
from array import array
from collections import OrderedDict
from collections.abc import Callable, Hashable, Sequence
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from typing import TYPE_CHECKING, Any, Self, TypeAlias, cast

from .config import networks
from .exceptions import HTTPForbidden
from .middleware import AsyncHandler, AsyncMiddleware, Middleware, SyncHandler, SyncMiddleware
from .response import StreamResponse

if TYPE_CHECKING:
    from .request import AsyncRequest, Request, SyncRequest

__all__ = ["AsyncBanMiddleware", "BanList", "BanMiddleware", "RateLimiter", "SyncBanMiddleware"]

_Address: TypeAlias = IPv4Address | IPv6Address
_Network: TypeAlias = IPv4Network | IPv6Network


def _seconds(name: str, value: float, *, finite: bool = True) -> None:
    if not value > 0 or (finite and math.isinf(value)):
        raise ValueError(f"{name} must be a {'finite ' if finite else ''}number of seconds > 0, got {value!r}")


def _count(name: str, value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int, not {type(value).__name__}")
    if value < 1:
        raise ValueError(f"{name} must be >= 1, got {value!r}")


class RateLimiter:
    """At most ``limit`` hits per key in any ``window`` seconds.

    Call :meth:`hit` when an attempt starts: 0 lets it pass, anything else is
    the number of seconds to wait. For a limit on failures only, count every
    attempt first, then take it back with :meth:`refund` or :meth:`reset` when
    it succeeded. Parallel attempts can't slip through that way.

    >>> attempts = RateLimiter(10, 15 * 60)
    >>> if wait := attempts.hit(request.client_network):
    ...     raise HTTPTooManyRequests(headers={"Retry-After": str(math.ceil(wait))})

    It keeps up to ``limit`` timestamps for each of up to ``max_keys`` keys, in
    the memory of this process. Beyond ``max_keys`` it forgets the key hit
    longest ago, and one that is used up only if all are. The methods never
    block, and any thread may call them.
    """

    __slots__ = ("_clock", "_free", "_lock", "_used_up", "limit", "max_keys", "window")

    def __init__(
        self, limit: int, window: float, *, max_keys: int = 50_000, clock: Callable[[], float] = time.monotonic
    ) -> None:
        _count("limit", limit)
        _count("max_keys", max_keys)
        _seconds("window", window)
        self.limit = limit
        self.window = window
        self.max_keys = max_keys
        self._clock = clock
        self._lock = threading.Lock()
        # The times of each key's hits, oldest first; keys by their last hit. A
        # key with ``limit`` of them is in the second table, for the eviction.
        self._free: OrderedDict[Hashable, array[float]] = OrderedDict()
        self._used_up: OrderedDict[Hashable, array[float]] = OrderedDict()

    def hit(self, key: Hashable) -> float:
        """Count a hit and return 0, or return the seconds to wait and count nothing."""
        with self._lock:
            now = self._clock()
            times = self._live(key, now)
            if times is not None and len(times) >= self.limit:
                return self.window - (now - times[0])
            if times is None:
                self._make_room(now)
                times = array("d")
            else:
                del self._free[key]
            times.append(now)
            (self._used_up if len(times) >= self.limit else self._free)[key] = times
            return 0.0

    def retry_after(self, key: Hashable) -> float:
        """What :meth:`hit` would return, without counting a hit."""
        with self._lock:
            now = self._clock()
            times = self._live(key, now)
            return self.window - (now - times[0]) if times is not None and len(times) >= self.limit else 0.0

    def refund(self, key: Hashable) -> None:
        """Take back the newest hit of ``key``, if there is one."""
        with self._lock:
            times = self._live(key, self._clock())
            if times is None:
                return
            times.pop()
            table = self._free if key in self._free else self._used_up
            if not times:
                del table[key]
            elif table is self._used_up:
                self._free[key] = self._used_up.pop(key)

    def reset(self, key: Hashable) -> None:
        """Forget all hits of ``key``."""
        with self._lock:
            self._free.pop(key, None)
            self._used_up.pop(key, None)

    def _live(self, key: Hashable, now: float) -> array[float] | None:
        """The hits of ``key`` in the window, ``None`` if there are none."""
        times = self._free.get(key)
        used_up = times is None
        if times is None:
            times = self._used_up.get(key)
            if times is None:
                return None
        expired = 0
        while expired < len(times) and now - times[expired] >= self.window:
            expired += 1
        if expired:
            del times[:expired]
            if used_up:
                del self._used_up[key]
                if times:
                    self._free[key] = times
            elif not times:
                del self._free[key]
        return times or None

    def _make_room(self, now: float) -> None:
        for table in (self._free, self._used_up):
            for _ in range(2):  # more than one per new key: the tables shrink again after a flood
                if table and now - next(iter(table.values()))[-1] >= self.window:
                    table.popitem(last=False)
        if len(self._free) + len(self._used_up) >= self.max_keys:
            (self._free or self._used_up).popitem(last=False)


class BanList:
    """Clients that are refused for a while; :class:`AsyncBanMiddleware` and :class:`SyncBanMiddleware` enforce it.

    :meth:`strike` records a failure, such as a wrong password: ``strikes`` of
    them in ``window`` seconds ban the client for ``duration`` seconds.
    :meth:`ban` does it at once. Pass ``request.client_network`` as the client:
    an IPv6 client could collect its strikes on many addresses. Don't clear
    strikes when a login succeeds, or anyone with an account can do so between
    guesses at others.

    Clients in ``exempt`` are never banned. By default that is this machine: a
    local reverse proxy that is missing in ``ServerConfig.trusted_proxies``
    stands for everybody. An exempt address keeps the whole network around it
    from being banned by strikes.

    At most ``max_bans`` are kept, in the memory of this process: beyond that
    the ban that ends first goes. The methods never block, and any thread may
    call them.
    """

    __slots__ = (
        "_bans",
        "_clock",
        "_expiry",
        "_lock",
        "_order",
        "_sizes",
        "_strikes",
        "duration",
        "exempt",
        "max_bans",
    )

    def __init__(
        self,
        *,
        strikes: int = 10,
        window: float = 600.0,
        duration: float = 3600.0,
        exempt: Sequence[str | IPv4Network | IPv6Network] = ("127.0.0.0/8", "::1"),
        max_bans: int = 50_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        _count("strikes", strikes)
        _count("max_bans", max_bans)
        _seconds("duration", duration, finite=False)
        self._strikes = RateLimiter(strikes, window, max_keys=max_bans, clock=clock)
        self.duration = duration
        self.exempt = networks("exempt", exempt)
        self.max_bans = max_bans
        self._clock = clock
        self._lock = threading.Lock()
        self._bans: dict[_Network, float] = {}  # -> when it ends
        #: How many bans there are per (IP version, prefix length): the networks an address may be found in.
        self._sizes: dict[tuple[int, int], int] = {}
        # The bans by their end. Entries whose end isn't the one in _bans are stale.
        self._expiry: list[tuple[float, int, _Network]] = []
        self._order = 0  # breaks ties: IPv4 and IPv6 networks don't compare

    def strike(self, client: str | _Address | _Network) -> bool:
        """Record a failure. True if it got the client banned: the moment to log, notify or save it."""
        network = _client(client)
        if self._exempts(network):
            return False
        with self._lock:
            now = self._clock()
            if self._end(network, now) is not None:
                return False  # a request that was under way when the ban began
            self._strikes.hit(network)
            if not self._strikes.retry_after(network):
                return False
            self._strikes.reset(network)
            self._add(network, now + self.duration, now)
            return True

    def ban(self, client: str | _Address | _Network, duration: float | None = None) -> None:
        """Ban a client or a network now, for ``duration`` seconds (``math.inf``: until :meth:`unban`).

        ``None`` is the list's ``duration``. It replaces a ban of the same network.
        """
        network = _client(client)
        if duration is None:
            duration = self.duration
        _seconds("duration", duration, finite=False)
        with self._lock:
            now = self._clock()
            self._add(network, now + duration, now)

    def unban(self, client: str | _Address | _Network) -> bool:
        """End a ban and forget the strikes. False if exactly this client or network was not banned."""
        network = _client(client)
        self._strikes.reset(network)
        with self._lock:
            self._purge(self._clock())
            return self._remove(network)

    def is_banned(self, client: str | _Address | _Network) -> bool:
        """Whether a client is banned, itself or as part of a banned network."""
        if not self._bans and isinstance(client, (IPv4Address, IPv6Address)):
            return False  # the middlewares ask for every request
        network = _client(client)
        with self._lock:
            banned = self._end(network, self._clock()) is not None
        return banned and not self._exempts(network)

    def active(self) -> dict[IPv4Network | IPv6Network, float]:
        """The bans and the seconds left of each. To restore them later, pass each pair to :meth:`ban`."""
        with self._lock:
            now = self._clock()
            self._purge(now)
            return {network: end - now for network, end in self._bans.items()}

    def _exempts(self, network: _Network) -> bool:
        # overlaps(): the client network of ::1 is ::/64.
        return any(network.version == other.version and network.overlaps(other) for other in self.exempt)

    def _end(self, network: _Network, now: float) -> float | None:
        """When the ban of ``network`` or of one around it ends, ``None`` if there is none."""
        self._purge(now)
        for version, prefix in self._sizes:
            if version == network.version and prefix <= network.prefixlen:
                end = self._bans.get(network.supernet(new_prefix=prefix))
                if end is not None:
                    return end
        return None

    def _add(self, network: _Network, end: float, now: float) -> None:
        self._purge(now)
        self._remove(network)
        while len(self._bans) >= self.max_bans:
            first_end, _, first = heapq.heappop(self._expiry)
            if self._bans.get(first) == first_end:
                self._remove(first)
        self._bans[network] = end
        size = (network.version, network.prefixlen)
        self._sizes[size] = self._sizes.get(size, 0) + 1
        if len(self._expiry) > 2 * len(self._bans) + 64:  # mostly stale: bans that were replaced or lifted
            self._expiry = [entry for entry in self._expiry if self._bans.get(entry[2]) == entry[0]]
            heapq.heapify(self._expiry)
        self._order += 1
        heapq.heappush(self._expiry, (end, self._order, network))

    def _remove(self, network: _Network) -> bool:
        if self._bans.pop(network, None) is None:
            return False
        size = (network.version, network.prefixlen)
        self._sizes[size] -= 1
        if not self._sizes[size]:
            del self._sizes[size]
        return True

    def _purge(self, now: float) -> None:
        while self._expiry and self._expiry[0][0] <= now:
            end, _, network = heapq.heappop(self._expiry)
            if self._bans.get(network) == end:
                self._remove(network)


def _client(value: str | _Address | _Network) -> _Network:
    if isinstance(value, IPv4Network):
        return value
    if isinstance(value, IPv6Address):
        value = value.ipv4_mapped or IPv6Network((int(value), 128))  # without its zone
    if isinstance(value, IPv4Address):
        return IPv4Network((int(value), 32))
    return networks("client", (value,))[0]


class BanMiddleware(Middleware):
    """The common base of :class:`AsyncBanMiddleware` and :class:`SyncBanMiddleware`."""

    __slots__ = ("bans",)

    def __new__(cls, *args: Any, **kwargs: Any) -> Self:
        if cls is BanMiddleware:
            raise TypeError(
                "BanMiddleware is the common base of the two forms; use AsyncBanMiddleware "
                "or, in the threaded mode, SyncBanMiddleware"
            )
        return super().__new__(cls)

    def __init__(self, bans: BanList) -> None:
        self.bans = bans

    def _check(self, request: Request) -> None:
        # The address, not client_network: a ban may be smaller than that.
        ip = request.client_ip
        if self.bans.is_banned(ip) and not self._is_proxy(ip, request):
            raise HTTPForbidden()

    @staticmethod
    def _is_proxy(ip: _Address, request: Request) -> bool:
        """The client is unknown and a trusted proxy stands for it, and for everybody else in the same case."""
        return any(ip in network for network in cast("Sequence[_Network]", request.app.config.trusted_proxies))


class AsyncBanMiddleware(BanMiddleware, AsyncMiddleware):
    """Answers 403 to the clients in ``bans``. Put it first in ``Application(middlewares=...)``.

    >>> bans = BanList(strikes=10)
    >>> app = Application(middlewares=[AsyncBanMiddleware(bans)])
    """

    __slots__ = ()

    async def __call__(self, request: AsyncRequest, handler: AsyncHandler) -> StreamResponse:
        self._check(request)
        return await handler(request)


class SyncBanMiddleware(BanMiddleware, SyncMiddleware):
    """Answers 403 to the clients in ``bans``: the blocking form, for the threaded mode."""

    __slots__ = ()

    def __call__(self, request: SyncRequest, handler: SyncHandler) -> StreamResponse:
        self._check(request)
        return handler(request)
