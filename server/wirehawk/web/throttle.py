"""Limits per client: :class:`RateLimiter`, :class:`BanList` and the middlewares that enforce bans."""

from __future__ import annotations

import asyncio
import heapq
import logging
import math
import secrets
import threading
import time
from array import array
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Coroutine, Hashable, Iterator, Sequence
from dataclasses import dataclass
from enum import StrEnum
from hashlib import blake2b
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_network
from itertools import pairwise
from typing import TYPE_CHECKING, Any, Self, TypeAlias, cast

from ._callbacks import CallbackRunner
from ._fields import is_async_callable
from .active import ActiveRequests
from .config import networks
from .exceptions import HTTPForbidden
from .middleware import AsyncHandler, AsyncMiddleware, Middleware, SyncHandler, SyncMiddleware
from .request import Request
from .response import StreamResponse
from .security import SecurityEventKind, SecurityEventOutcome, SecurityEventReason, emit

if TYPE_CHECKING:
    from .request import AsyncRequest, SyncRequest

__all__ = [
    "AsyncBanMiddleware",
    "BanList",
    "BanMiddleware",
    "RateLimiter",
    "SyncBanMiddleware",
    "WhenFull",
    "WiderBan",
]

log = logging.getLogger("wirehawk.web")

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


#: Of this process: nobody who sees a digest can try names against it.
_DIGEST_KEY = secrets.token_bytes(32)

#: In front of the numbers of a network, so that no key of an application equals them.
_IPV4, _IPV6 = object(), object()


def _stored(key: Hashable) -> Hashable:
    """What a table keeps for ``key``: a digest in place of text and bytes, also inside tuples.

    They often come from the client, so they could be of any length, or a password typed into the
    wrong field.
    """
    # A subclass with a hash of its own, such as one that ignores case, has its own idea of equal keys.
    # Others, such as a named tuple, equal the plain value.
    kind = type(key)
    if isinstance(key, IPv4Network) and kind.__hash__ is IPv4Network.__hash__:  # its own hash is slow
        return _IPV4, int(key.network_address), key.prefixlen
    if isinstance(key, IPv6Network) and kind.__hash__ is IPv6Network.__hash__:
        address = key.network_address
        return _IPV6, int(address), key.prefixlen, address.scope_id
    if isinstance(key, tuple) and kind.__hash__ is tuple.__hash__:
        return tuple(map(_stored, tuple.__iter__(key)))  # not what a subclass iterates
    if isinstance(key, str) and kind.__hash__ is str.__hash__:
        return blake2b(key.encode("utf-8", "surrogatepass"), digest_size=16, key=_DIGEST_KEY, person=b"str").digest()
    if isinstance(key, bytes) and kind.__hash__ is bytes.__hash__:
        return blake2b(key, digest_size=16, key=_DIGEST_KEY, person=b"bytes").digest()
    return key


#: So many hits of a key are moved at no cost worth mentioning.
_FEW_HITS = 256


class _Hits:
    """The hits of a key, oldest first, and the limit it was last held to."""

    __slots__ = ("first", "limit", "times")

    def __init__(self) -> None:
        self.times = array("d")
        #: Where those in the window begin: the ones before are only taken out in large pieces.
        self.first = 0
        self.limit = 0

    @property
    def frees(self) -> float | None:
        """The hit that has to leave the window before the next one passes, ``None`` if the key isn't used up."""
        over = len(self.times) - self.limit
        return self.times[over] if over >= self.first else None

    def expire(self, first: int) -> None:
        """Those before ``first`` left the window. If there are many, moving the others for each one takes long."""
        if len(self.times) <= _FEW_HITS or 4 * first >= len(self.times):
            del self.times[:first]
            first = 0
        self.first = first


class WhenFull(StrEnum):
    """What a :class:`RateLimiter` does with a new key when all of its ``max_keys`` keys are used up."""

    #: It forgets the key hit longest ago, which can then try again before its time.
    FORGET = "forget"
    #: It refuses the new key until one of the others isn't used up any more.
    REFUSE = "refuse"


class RateLimiter:
    """At most ``limit`` hits per key in any ``window`` seconds.

    Call :meth:`hit` when an attempt starts: 0 lets it pass, anything else is
    the number of seconds to wait. For a limit on failures only, count every
    attempt first, then take it back with :meth:`refund` or :meth:`reset` when
    it succeeded. Parallel attempts can't slip through that way.

    >>> attempts = RateLimiter(10, 15 * 60)
    >>> if wait := attempts.hit(request.client_network):
    ...     raise HTTPTooManyRequests(headers={"Retry-After": str(math.ceil(wait))})

    It keeps up to ``limit`` timestamps (the largest one used), and for a while up to a third more, for
    each of up to ``max_keys`` keys, in the memory of this process. Of keys that are text or bytes, also inside a tuple,
    it keeps a digest only, so they take the same memory however long they are. Beyond ``max_keys`` it
    forgets the key hit longest ago that isn't used up. If all are, ``when_full`` decides:
    :attr:`WhenFull.FORGET` the one hit longest ago, or :attr:`WhenFull.REFUSE`
    new keys until one isn't, so that no key is let go before its time. A key is used up by the
    limit of the last call that refused it or counted a hit. The methods never
    block, and any thread may call them.
    """

    __slots__ = (
        "_clock",
        "_free",
        "_frees",
        "_lock",
        "_now",
        "_order",
        "_used_up",
        "_when_full",
        "limit",
        "max_keys",
        "window",
    )

    def __init__(
        self,
        limit: int,
        window: float,
        *,
        max_keys: int = 50_000,
        when_full: WhenFull = WhenFull.FORGET,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        _count("limit", limit)
        _count("max_keys", max_keys)
        _seconds("window", window)
        if not isinstance(when_full, WhenFull):
            raise TypeError(
                f"when_full must be a WhenFull (WhenFull.FORGET or WhenFull.REFUSE), not {type(when_full).__name__}"
            )
        self.limit = limit
        self.window = window
        self.max_keys = max_keys
        self._when_full = when_full
        self._clock = clock
        self._now = -math.inf
        self._lock = threading.Lock()
        # Keys by their last hit. One that is used up is in the second table, for the eviction.
        self._free: OrderedDict[Hashable, _Hits] = OrderedDict()
        self._used_up: OrderedDict[Hashable, _Hits] = OrderedDict()
        # The used-up keys by the hit that frees them. Entries with another one are stale.
        self._frees: list[tuple[float, int, Hashable]] = []
        self._order = 0  # breaks ties: keys don't compare

    @property
    def when_full(self) -> WhenFull:
        return self._when_full

    def hit(self, key: Hashable, limit: int | None = None) -> float:
        """Count a hit and return 0, or return the seconds to wait and count nothing.

        ``limit`` replaces that of the limiter for this call, for one that
        changes: the hits counted before stay.
        """
        return self._reserve(key, self._limit(limit))[0]

    def retry_after(self, key: Hashable, limit: int | None = None) -> float:
        """What :meth:`hit` would return, without counting a hit."""
        return self._wait_of(_stored(key), self._limit(limit))

    def _wait_of(self, key: Hashable, limit: int) -> float:
        """:meth:`retry_after` for a key as it is stored."""
        with self._lock:
            now = self._time()
            hits = self._live(key, now)
            if hits is None:
                return self._until_one_frees(now) if self._when_full is WhenFull.REFUSE else 0.0
            return self._over(key, hits, limit, now)

    def refund(self, key: Hashable) -> None:
        """Take back the newest hit of ``key``, if there is one."""
        self._take_back(key)

    def reset(self, key: Hashable) -> None:
        """Forget all hits of ``key``."""
        key = _stored(key)
        with self._lock:
            self._forget(key)

    def _reset_group(self, *first: Hashable) -> None:
        """Forget all hits of the keys that are tuples with ``first`` in front. It looks at every key."""
        group = _stored(first)
        with self._lock:
            for table in (self._free, self._used_up):
                for key in [key for key in table if type(key) is tuple and key[: len(first)] == group]:
                    del table[key]

    def _reserve(self, key: Hashable, limit: int) -> tuple[float, float]:
        """:meth:`hit`, and the time of the hit for :meth:`_take_back`."""
        return self._hit_stored(_stored(key), limit)

    def _hit_stored(self, key: Hashable, limit: int) -> tuple[float, float]:
        """:meth:`_reserve` for a key as it is stored."""
        with self._lock:
            now = self._time()
            hits = self._live(key, now)
            if hits is None:
                wait = self._until_one_frees(now)
                if wait and self._when_full is WhenFull.REFUSE:
                    return wait, now
                self._make_room(now)
                hits = _Hits()
            elif wait := self._over(key, hits, limit, now):
                return wait, now
            hits.times.append(now)
            hits.limit = limit
            self._file(key, hits)
            return 0.0, now

    def _take_back(self, key: Hashable, hit: float | None = None) -> None:
        """Take back the hit of that time, unless it is gone already; ``None``: the newest."""
        self._undo_stored(_stored(key), hit)

    def _undo_stored(self, key: Hashable, hit: float | None) -> None:
        """:meth:`_take_back` for a key as it is stored."""
        with self._lock:
            hits = self._live(key, self._time())
            if hits is None:
                return
            if hit is None:
                hits.times.pop()
            elif hit >= hits.times[hits.first] and hit in hits.times:
                hits.times.remove(hit)
            if len(hits.times) == hits.first:
                self._forget(key)
            elif key in self._used_up:
                self._file(key, hits)

    def _limit(self, limit: int | None) -> int:
        if limit is None:
            return self.limit
        _count("limit", limit)
        return limit

    def _time(self) -> float:
        """The clock, but never backwards: the hits have to be in order."""
        self._now = max(self._now, self._clock())
        return self._now

    def _over(self, key: Hashable, hits: _Hits, limit: int, now: float) -> float:
        """The seconds until a key has fewer hits than ``limit``, 0 if it has. If not, it is held to that limit."""
        over = len(hits.times) - limit
        if over < hits.first:
            return 0.0
        if hits.limit != limit:
            hits.limit = limit
            self._file(key, hits)
        return self._until(hits.times[over], now)

    def _until(self, hit: float, now: float) -> float:
        """The seconds until ``hit`` leaves the window."""
        return self.window - (now - hit)

    def _forget(self, key: Hashable) -> None:
        self._free.pop(key, None)
        self._used_up.pop(key, None)

    def _file(self, key: Hashable, hits: _Hits) -> None:
        """Put a key into the table it belongs to, as the one hit last."""
        frees = hits.frees
        if frees is None and key in self._free:  # as most are
            self._free.move_to_end(key)
            return
        self._forget(key)
        if frees is None:
            self._free[key] = hits
            return
        self._used_up[key] = hits
        self._order += 1
        heapq.heappush(self._frees, (frees, self._order, key))
        if len(self._frees) > 2 * len(self._used_up) + 64:  # mostly stale or double
            self._frees = [
                (hits.frees, n, key) for n, (key, hits) in enumerate(self._used_up.items()) if hits.frees is not None
            ]
            heapq.heapify(self._frees)
            self._order = len(self._frees)

    def _is_current(self, entry: tuple[float, int, Hashable]) -> bool:
        hits = self._used_up.get(entry[2])
        return hits is not None and hits.frees == entry[0]

    def _live(self, key: Hashable, now: float) -> _Hits | None:
        """The hits of ``key`` in the window, ``None`` if there are none."""
        hits = self._free.get(key) or self._used_up.get(key)
        if hits is None:
            return None
        times, first = hits.times, hits.first
        while first < len(times) and now - times[first] >= self.window:
            first += 1
        if first != hits.first:
            if first == len(times):
                self._forget(key)
                return None
            hits.expire(first)
            if hits.frees is None and key in self._used_up:
                self._file(key, hits)
        return hits

    def _until_one_frees(self, now: float) -> float:
        """The seconds until one key isn't used up, if the table is full of keys that are, else 0."""
        while len(self._used_up) >= self.max_keys:  # else there is room, or a key to forget
            entry = self._frees[0]
            if now - entry[0] < self.window and self._is_current(entry):
                return self._until(entry[0], now)
            heapq.heappop(self._frees)
            self._live(entry[2], now)  # moves a key that isn't used up any more
        return 0.0

    def _make_room(self, now: float) -> None:
        for table in (self._free, self._used_up):
            for _ in range(2):  # more than one per new key: the tables shrink again after a flood
                if table and now - next(iter(table.values())).times[-1] >= self.window:
                    table.popitem(last=False)
        if len(self._free) + len(self._used_up) >= self.max_keys:
            (self._free or self._used_up).popitem(last=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class WiderBan:
    """One step of ``BanList(widen=...)``: when to ban a larger network whole."""

    #: The IP version, 4 or 6.
    version: int
    #: The size of the larger network: below 32 for IPv4 and below 64 for IPv6.
    prefix: int
    #: This many networks inside it, banned by strikes at the same time, get it banned.
    bans: int

    def __post_init__(self) -> None:
        if self.version not in (4, 6):
            raise ValueError(f"version must be 4 or 6, got {self.version!r}")
        _count("prefix", self.prefix)
        if self.prefix >= _CLIENT_PREFIX[self.version]:
            raise ValueError(
                f"prefix must be below {_CLIENT_PREFIX[self.version]} for IPv{self.version}, got {self.prefix!r}"
            )
        _count("bans", self.bans)
        if self.bans < 2:
            raise ValueError(f"bans must be >= 2, got {self.bans!r}")


#: By IP version: the network that is one client at most.
_CLIENT_PREFIX = {4: 32, 6: 64}

#: ``BanList(widen=True)``.
_WIDEN = (
    WiderBan(version=6, prefix=56, bans=4),
    WiderBan(version=6, prefix=48, bans=16),
    WiderBan(version=4, prefix=24, bans=8),
)

#: Loopback, private, shared (RFC 6598) and link-local networks. Their clients don't change networks at will, and the
#: administrator may be one of them.
_LOCAL: tuple[_Network, ...] = tuple(
    map(
        ip_network,
        (
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "::1",
            "fc00::/7",
            "fe80::/10",
        ),
    )
)


def _steps(widen: bool | Sequence[WiderBan]) -> tuple[WiderBan, ...]:
    """The steps from the smaller to the larger networks."""
    if isinstance(widen, bool):
        return _WIDEN if widen else ()
    if isinstance(widen, (str, bytes)) or not isinstance(widen, Sequence):
        raise TypeError(f"widen must be a bool or a sequence of WiderBan, not {type(widen).__name__}")
    if not widen:
        raise ValueError("widen is empty: list a WiderBan, or pass False")
    for step in widen:
        if not isinstance(step, WiderBan):
            raise TypeError(f"widen: expected a WiderBan, got {type(step).__name__}")
    steps = sorted(widen, key=lambda step: (step.version, -step.prefix))
    for smaller, larger in pairwise(steps):
        if smaller.version != larger.version:
            continue
        if smaller.prefix == larger.prefix:
            raise ValueError(f"widen has two steps for IPv{larger.version} /{larger.prefix}")
        if smaller.bans >= larger.bans:
            raise ValueError(
                f"widen: a /{larger.prefix} has to take more bans than the /{smaller.prefix} inside it, "
                f"got {larger.bans} and {smaller.bans}"
            )
    return tuple(steps)


_CHANGE_ERROR = "error in BanList.on_change; the change to the bans stays"


class _ChangeRunner:
    """Calls an ``async def`` :attr:`BanList.on_change` on its event loop: once for all changes that wait."""

    __slots__ = ("hook", "pending", "runner")

    def __init__(self, hook: Callable[[], Awaitable[object]], loop: asyncio.AbstractEventLoop) -> None:
        self.hook = hook
        self.pending = False
        self.runner = CallbackRunner(loop, self._take, self._cancelled)

    def __call__(self) -> None:
        """On any thread: the bans have changed."""
        self.pending = True
        self.runner.wake()

    def _take(self) -> Coroutine[Any, Any, None] | None:
        if not self.pending:
            return None
        self.pending = False  # before the call: a change made meanwhile is one more
        return self._call()

    async def _call(self) -> None:
        try:
            await self.hook()
        except Exception:
            log.exception(_CHANGE_ERROR)

    def _cancelled(self) -> None:
        log.error("BanList.on_change was cancelled; the change to the bans stays")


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

    ``widen=True`` bans a larger network whole while strikes have many networks
    inside it banned: an IPv6 ``/56`` for 4 of them and a ``/48`` for 16, an
    IPv4 ``/24`` for 8 addresses. Pass :class:`WiderBan` objects for other
    steps. Networks with an ``exempt`` address and local ones are never banned
    that way.

    A ban refuses new requests. With ``end_requests=True`` it also ends those
    of the client that are running, WebSockets included, as
    :meth:`ActiveRequests.close` does: all that a ban middleware, or an
    application with :attr:`BanScope.APPLICATION`, has checked by this list. Pass
    ``keep=request`` to :meth:`strike` and :meth:`ban` for the request that is
    to be answered nevertheless.

    At most ``max_bans`` are kept, in the memory of this process: beyond that
    the ban that ends first goes. The methods never block, and any thread may
    call them.

    To store the bans, set :attr:`on_change` and save :meth:`active` when it is
    called.
    """

    __slots__ = (
        "_bans",
        "_clock",
        "_expiry",
        "_inside",
        "_lock",
        "_on_change",
        "_order",
        "_running",
        "_sizes",
        "_strikes",
        "_struck",
        "_widen",
        "_widened",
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
        widen: bool | Sequence[WiderBan] = False,
        end_requests: bool = False,
        clock: Callable[[], float] = time.monotonic,
        on_change: Callable[[], object] | None = None,
    ) -> None:
        _count("strikes", strikes)
        _count("max_bans", max_bans)
        _seconds("duration", duration, finite=False)
        if not isinstance(end_requests, bool):
            raise TypeError(f"end_requests must be a bool, not {type(end_requests).__name__}")
        #: The running requests by the client's address, (IP version, number); None: end_requests is off.
        self._running = ActiveRequests() if end_requests else None
        self._strikes = RateLimiter(strikes, window, max_keys=max_bans, clock=clock)
        self.duration = duration
        self.exempt = networks("exempt", exempt)
        self.max_bans = max_bans
        self._widen = _steps(widen)
        #: The bans that count for ``widen``: by strikes, of a whole client.
        self._struck: set[_Network] = set()
        #: How many of them are inside a larger network, of the sizes in ``widen``.
        self._inside: dict[_Network, int] = {}
        #: The bans that ``widen`` made -> the client whose ban led to it; None once ban() replaced it.
        self._widened: dict[_Network, _Network | None] = {}
        self._clock = clock
        self._lock = threading.Lock()
        self._bans: dict[_Network, float] = {}  # -> when it ends
        #: The bans again, to find an address in: (IP version, prefix length) -> the first bits -> when it ends.
        self._sizes: dict[tuple[int, int], dict[int, float]] = {}
        # The bans by their end. Entries whose end isn't the one in _bans are stale.
        self._expiry: list[tuple[float, int, _Network]] = []
        self._order = 0  # breaks ties: IPv4 and IPv6 networks don't compare
        self._on_change: Callable[[], object] | _ChangeRunner | None = None
        self.on_change = on_change

    @property
    def widen(self) -> tuple[WiderBan, ...]:
        """The steps to larger networks, from the smaller to the larger ones; empty: off."""
        return self._widen

    @property
    def end_requests(self) -> bool:
        """Whether a ban also ends the running requests of the client."""
        return self._running is not None

    @property
    def on_change(self) -> Callable[[], object] | None:
        """Called without arguments after a ban began, was replaced or was lifted, not when one expires.

        An ``async def`` runs on the event loop on which it was set, so set it in
        an ``on_startup`` hook; elsewhere, that is a ``RuntimeError``. Any thread
        may change the list. There is one call at a time, and all changes made
        while it runs are one more call.

        A plain ``def`` runs in the thread of the :meth:`strike`, :meth:`ban` or
        :meth:`unban` that made the change, before that returns: on the event
        loop for ``async def`` handlers. So it must not block; have it wake up
        whatever saves :meth:`active`. Several threads may call it at once.

        Both may use the list, but a change made in it calls it again. An
        exception is logged, and the change stays.
        """
        hook = self._on_change
        return hook.hook if isinstance(hook, _ChangeRunner) else hook

    @on_change.setter
    def on_change(self, hook: Callable[[], object] | None) -> None:
        if hook is not None and not callable(hook):
            raise TypeError(f"on_change must be callable or None, not {type(hook).__name__}")
        new: Callable[[], object] | _ChangeRunner | None = hook
        if hook is not None and is_async_callable(hook):
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                raise RuntimeError(
                    "an async def on_change runs on the event loop on which it is set, and none is running here: "
                    "set BanList.on_change in an on_startup hook of the application"
                ) from None
            new = _ChangeRunner(cast("Callable[[], Awaitable[object]]", hook), loop)
        old, self._on_change = self._on_change, new
        if isinstance(old, _ChangeRunner):
            old.runner.closed = True  # a call that runs already goes on

    def strike(self, client: str | _Address | _Network, *, keep: Request | None = None) -> bool:
        """Record a failure. True if it got the client banned: the moment to log, notify or save it.

        ``keep``: with ``end_requests``, the request that a ban doesn't end, so that it gets its answer.
        """
        _check_keep(keep)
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
            wider, count = self._count_struck(network) if self._widen else (None, 0)
            if wider is not None:
                self._add(wider, now + self.duration, now)
                self._widened[wider] = network
        self._began(wider or network, keep)
        if wider is not None:
            log.warning("Banned %s: %d networks inside it are banned", wider, count)
        return True

    def _widened_by(self, client: _Network) -> _Network | None:
        """The larger network that the ban of ``client`` got banned as well."""
        if not self._widened:
            return None
        with self._lock:
            return next((wider for wider, cause in self._widened.items() if cause == client), None)

    def _count_struck(self, network: _Network) -> tuple[_Network | None, int]:
        """Count a new ban; returns the largest network that has enough of them now, and how many."""
        if network.prefixlen > _CLIENT_PREFIX[network.version]:
            return None, 0  # one client has many of these
        self._struck.add(network)
        reached: tuple[_Network | None, int] = None, 0
        for step, wider in self._wider(network):
            count = self._inside[wider] = self._inside.get(wider, 0) + 1
            if count >= step.bans and not self._exempts(wider) and not _is_local(wider):
                reached = wider, count
        return reached

    def _wider(self, network: _Network) -> Iterator[tuple[WiderBan, _Network]]:
        """The larger networks around ``network`` that ``widen`` has a step for."""
        for step in self._widen:
            if step.version == network.version and step.prefix < network.prefixlen:
                yield step, network.supernet(new_prefix=step.prefix)

    def ban(
        self, client: str | _Address | _Network, duration: float | None = None, *, keep: Request | None = None
    ) -> None:
        """Ban a client or a network now, for ``duration`` seconds (``math.inf``: until :meth:`unban`).

        ``None`` is the list's ``duration``. It replaces a ban of the same network.
        ``keep``: with ``end_requests``, the request that it doesn't end, such as the administrator's.
        """
        _check_keep(keep)
        network = _client(client)
        if duration is None:
            duration = self.duration
        _seconds("duration", duration, finite=False)
        with self._lock:
            now = self._clock()
            self._purge(now)
            widened = network in self._widened
            self._add(network, now + duration, now)
            if widened:  # it still stands for those inside: unban() lifts them, too
                self._widened[network] = None
        self._began(network, keep)

    def unban(self, client: str | _Address | _Network) -> bool:
        """End a ban and forget the strikes. False if exactly this client or network was not banned.

        For a network that ``widen`` banned, it also ends the bans inside it, except for those by :meth:`ban`.
        """
        network = _client(client)
        self._strikes.reset(network)
        with self._lock:
            self._purge(self._clock())
            if network in self._widened:
                automatic = (*self._struck, *(n for n, cause in self._widened.items() if cause is not None))
                for ban in [n for n in automatic if n != network and _within(n, network)]:
                    self._remove(ban)
            lifted = self._remove(network)
        if lifted:
            self._changed()
        return lifted

    def is_banned(self, client: str | _Address | _Network) -> bool:
        """Whether a client is banned, itself or as part of a banned network."""
        if isinstance(client, (IPv4Address, IPv6Address)):  # the middlewares ask for every request
            if not self._bans:
                return False
            version, number, length = client.version, int(client), client.max_prefixlen
            if version == 6 and number >> 32 == 0xFFFF:  # an IPv4-mapped one
                version, number, length = 4, number & 0xFFFFFFFF, 32
            with self._lock:
                banned = self._find(version, number, length, self._clock()) is not None
            return banned and not self._exempts(_client(client))
        network = _client(client)
        with self._lock:
            banned = self._end(network, self._clock()) is not None
        return banned and not self._exempts(network)

    def active(self) -> dict[IPv4Network | IPv6Network, float]:
        """The bans and the seconds left of each, as a copy. To restore them later, pass each pair to :meth:`ban`.

        For a restart, save the time of day each one ends (``time.time()`` plus the seconds left).
        """
        with self._lock:
            now = self._clock()
            self._purge(now)
            return {network: end - now for network, end in self._bans.items()}

    def _began(self, network: _Network, keep: Request | None) -> None:
        """A ban is in force: no request that isn't in ``_running`` yet gets past it. Without the lock."""
        try:
            if self._running is not None:
                version, bits = network.version, network.max_prefixlen - network.prefixlen
                prefix = int(network.network_address) >> bits
                clients = [
                    key
                    for key in cast("list[tuple[int, int]]", self._running._keys())
                    if key[0] == version and key[1] >> bits == prefix and not self._exempts(_single(*key))
                ]
                if clients:
                    self._running.close(*clients, keep=keep)
        finally:
            self._changed()

    def _note(self, request: Request) -> None:
        """``request`` ends with a ban of its client. Before the bans are checked: a ban that begins now finds it."""
        assert self._running is not None
        ip = request.client_ip
        if not _is_proxy(ip, request):
            if isinstance(ip, IPv6Address):
                ip = ip.ipv4_mapped or ip
            self._running.add(request, (ip.version, int(ip)))

    def _changed(self) -> None:
        """Tell the application. Never with the lock held: the hook may use the list."""
        hook = self._on_change
        if hook is None:
            return
        try:
            hook()
        except Exception:
            log.exception(_CHANGE_ERROR)

    def _exempts(self, network: _Network) -> bool:
        # overlaps(): the client network of ::1 is ::/64.
        return any(network.version == other.version and network.overlaps(other) for other in self.exempt)

    def _end(self, network: _Network, now: float) -> float | None:
        """When the ban of ``network`` or of one around it ends, ``None`` if there is none."""
        (version, length), bits = _place(network)
        return self._find(version, bits, length, now)

    def _find(self, version: int, bits: int, length: int, now: float) -> float | None:
        """:meth:`_end` of the network with the first ``length`` bits ``bits``."""
        self._purge(now)
        for (banned_version, prefix), ends in self._sizes.items():
            if banned_version == version and prefix <= length:
                end = ends.get(bits >> (length - prefix))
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
        size, bits = _place(network)
        self._sizes.setdefault(size, {})[bits] = end
        if len(self._expiry) > 2 * len(self._bans) + 64:  # mostly stale: bans that were replaced or lifted
            self._expiry = [entry for entry in self._expiry if self._bans.get(entry[2]) == entry[0]]
            heapq.heapify(self._expiry)
        self._order += 1
        heapq.heappush(self._expiry, (end, self._order, network))

    def _remove(self, network: _Network) -> bool:
        if self._bans.pop(network, None) is None:
            return False
        size, bits = _place(network)
        del self._sizes[size][bits]
        if not self._sizes[size]:
            del self._sizes[size]
        if self._widen:
            self._widened.pop(network, None)
            if network in self._struck:
                self._struck.remove(network)
                for _, wider in self._wider(network):
                    self._inside[wider] -= 1
                    if not self._inside[wider]:
                        del self._inside[wider]
        return True

    def _purge(self, now: float) -> None:
        while self._expiry and self._expiry[0][0] <= now:
            end, _, network = heapq.heappop(self._expiry)
            if self._bans.get(network) == end:
                self._remove(network)


def _place(network: _Network) -> tuple[tuple[int, int], int]:
    """Where a ban of ``network`` is in ``BanList._sizes``."""
    bits = int(network.network_address) >> (network.max_prefixlen - network.prefixlen)
    return (network.version, network.prefixlen), bits


def _within(network: _Network, other: _Network) -> bool:
    return network.version == other.version and network.subnet_of(other)  # type: ignore[arg-type]


def _is_local(network: _Network) -> bool:
    return any(network.version == local.version and network.overlaps(local) for local in _LOCAL)


def _client(value: str | _Address | _Network) -> _Network:
    if isinstance(value, IPv4Network):
        return value
    if isinstance(value, IPv6Address):
        value = value.ipv4_mapped or IPv6Network((int(value), 128))  # without its zone
    if isinstance(value, IPv4Address):
        return IPv4Network((int(value), 32))
    return networks("client", (value,))[0]


def _check_keep(keep: object) -> None:
    if keep is not None and not isinstance(keep, Request):
        raise TypeError(f"keep must be a Request or None, not {type(keep).__name__}")


def _single(version: int, address: int) -> _Network:
    return IPv4Network((address, 32)) if version == 4 else IPv6Network((address, 128))


def _bars(bans: BanList, request: Request) -> bool:
    """The check of every request, once each: whether the client is banned."""
    if bans._running is not None:
        bans._note(request)
    # No ban at all is the usual case: then the client's address isn't worked out. A subclass may know more.
    asked = bool(bans._bans) or type(bans).is_banned is not BanList.is_banned
    return asked and _is_refused(bans, request)


def _is_refused(bans: BanList, request: Request) -> bool:
    # The address, not client_network: a ban may be smaller than that.
    ip = request.client_ip
    return bans.is_banned(ip) and not _is_proxy(ip, request)


def _refuse_banned(bans: BanList, request: Request) -> None:
    if _bars(bans, request):
        emit(request, SecurityEventKind.BAN, SecurityEventOutcome.DENIED, SecurityEventReason.BANNED)
        raise HTTPForbidden()


def _strike(
    bans: BanList,
    request: Request,
    network: _Network,
    kind: SecurityEventKind,
    reason: SecurityEventReason,
    *,
    decoy: str | None = None,
) -> bool:
    """Strike the client of ``request``, which still gets its answer, and report that and the ban it may cause."""
    # A subclass from before end_requests may have a strike() without keep.
    banned = bans.strike(network, keep=request) if bans.end_requests else bans.strike(network)
    emit(request, kind, SecurityEventOutcome.DENIED, reason, decoy=decoy)
    if banned:
        imposed = SecurityEventOutcome.IMPOSED
        emit(request, SecurityEventKind.BAN, imposed, SecurityEventReason.TOO_MANY_FAILURES)
        if (wider := bans._widened_by(network)) is not None:
            emit(request, SecurityEventKind.BAN, imposed, SecurityEventReason.MANY_BANS, wider)
    return banned


def _is_proxy(ip: _Address, request: Request) -> bool:
    """The client is unknown and a trusted proxy stands for it, and for everybody else in the same case."""
    return any(ip in network for network in cast("Sequence[_Network]", request._config.trusted_proxies))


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


class AsyncBanMiddleware(BanMiddleware, AsyncMiddleware):
    """Answers 403 to the clients in ``bans``. Put it first in ``Application(middlewares=...)``.

    >>> bans = BanList(strikes=10)
    >>> app = Application(middlewares=[AsyncBanMiddleware(bans)])
    """

    __slots__ = ()

    async def __call__(self, request: AsyncRequest, handler: AsyncHandler) -> StreamResponse:
        _refuse_banned(self.bans, request)
        return await handler(request)


class SyncBanMiddleware(BanMiddleware, SyncMiddleware):
    """Answers 403 to the clients in ``bans``: the blocking form, for the threaded mode."""

    __slots__ = ()

    def __call__(self, request: SyncRequest, handler: SyncHandler) -> StreamResponse:
        _refuse_banned(self.bans, request)
        return handler(request)
