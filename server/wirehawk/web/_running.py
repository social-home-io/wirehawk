"""The running requests of each client (``ServerLimits.max_requests_per_client``)."""

from __future__ import annotations

import threading
from functools import partial
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from typing import TYPE_CHECKING, cast

from .config import ServerConfig
from .listener import UNIX_PEER

if TYPE_CHECKING:
    from .request import Request

__all__ = ["RunningRequests"]


class RunningRequests:
    """Counts the running requests of each client, on any thread, and refuses more than the limit."""

    __slots__ = ("_exempt", "_host_bits", "_lock", "counts", "limit")

    def __init__(self, config: ServerConfig) -> None:
        self.limit = config.limits.max_requests_per_client
        #: Only clients with running requests: by the 4 bytes of an IPv4 address, or by the IPv6 network
        #: as 16 bytes. Not by numbers: clients choose those, and could make the keys collide.
        self.counts: dict[bytes, int] = {}
        self._lock = threading.Lock()
        self._host_bits = 128 - config.limits.client_ipv6_prefix
        exempt = (*config.limits.exempt_clients, *config.trusted_proxies)
        self._exempt = cast("tuple[IPv4Network | IPv6Network, ...]", exempt)  # ServerConfig has converted them

    def enter(self, request: Request) -> bool:
        """Count ``request`` until its channel is released; ``False``: its client has reached the limit."""
        ip = request.client_ip
        is_v4 = isinstance(ip, IPv4Address)
        # First for IPv6, where others share the key: a request without a limit must not take their places.
        if not is_v4 and self._is_exempt(ip, request):
            return True
        key = ip.packed if isinstance(ip, IPv4Address) else (int(ip) >> self._host_bits).to_bytes(16)
        counts, lock = self.counts, self._lock
        with lock:
            count = counts.get(key, 0)
            if count < self.limit:
                counts[key] = count + 1
                request._channel.leave = partial(self._leave, key)
                return True
        # An IPv4 client is alone with its key: only now does it matter.
        return is_v4 and self._is_exempt(ip, request)

    def _leave(self, key: bytes) -> None:
        with self._lock:
            count = self.counts[key] - 1
            if count:
                self.counts[key] = count
            else:
                del self.counts[key]

    def _is_exempt(self, ip: IPv4Address | IPv6Address, request: Request) -> bool:
        # All clients of a Unix domain socket have the same address: it says nothing about one of them.
        if request._channel.exchange.remote[0] == UNIX_PEER and ip == IPv6Address(UNIX_PEER):
            return True
        return any(ip in network for network in self._exempt)
