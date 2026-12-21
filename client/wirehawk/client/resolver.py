"""The opt-in native (c-ares) DNS resolver: ``ClientConfig(resolver=NativeResolver())``.

By default a client resolves names with the system's ``getaddrinfo`` on a
thread, which cannot be interrupted: a name whose DNS server never answers
holds that thread until the C library gives up. :class:`NativeResolver`
switches the client to `c-ares <https://c-ares.org>`_, driven by the
client's own native I/O threads: no lookup thread at all, every lookup ends
when its connect timeout expires, when it is cancelled, or when the client
is closed, and a lookup nobody waits for any more stops querying.

It applies to everything the client resolves: request and WebSocket
connects, HTTP/3, proxy host names and, with ``address_filter``, the
per-request lookups whose answers the filter vets (and which
``dns_cache_ttl`` caches). Python is not called per lookup. The
documentation (``docs/destinations.md``) lists how it differs from the
system resolver.
"""

from __future__ import annotations

import ipaddress
import math
from collections.abc import Sequence
from dataclasses import dataclass

from wirehawk import _core

__all__ = ["NativeResolver"]

#: Most nameservers a :class:`NativeResolver` takes.
MAX_NAMESERVERS = 32
#: Largest per-attempt ``timeout`` (seconds) and ``tries``.
MAX_TIMEOUT = 300.0
MAX_TRIES = 16
#: Longest nameserver entry (characters), as the core accepts it.
MAX_NAMESERVER_LENGTH = 64


def _check_nameserver(value: object) -> str:
    """``value`` if it is a numeric nameserver (``ip``, ``ip:port``, ``[ipv6]`` or ``[ipv6]:port``)."""
    if not isinstance(value, str):
        raise TypeError(f"nameservers must be strings, not {type(value).__name__}")
    if len(value) > MAX_NAMESERVER_LENGTH:
        raise ValueError(
            f"invalid nameserver {value[:MAX_NAMESERVER_LENGTH]!r}...: longer than {MAX_NAMESERVER_LENGTH} characters"
        )
    host, port = value, ""
    if value.startswith("["):
        host, sep, rest = value[1:].partition("]")
        if not sep or (rest and (not rest.startswith(":") or len(rest) == 1)):
            raise ValueError(f"invalid nameserver {value!r}")
        port = rest[1:]
    elif value.count(":") == 1:
        host, _, port = value.partition(":")
        if not port:
            raise ValueError(f"invalid nameserver {value!r}")
    if "%" in host:
        raise ValueError(f"invalid nameserver {value!r}: scoped IPv6 addresses are not supported")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        raise ValueError(f"invalid nameserver {value!r}: not an IP address (host names are not accepted)") from None
    if port and not (port.isascii() and port.isdigit() and 0 < int(port) <= 65535):
        raise ValueError(f"invalid nameserver {value!r}: bad port")
    return value


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeResolver:
    """Resolve names natively with c-ares (pass as ``ClientConfig.resolver``).

    >>> SyncClient(resolver=NativeResolver())
    >>> AsyncClient(resolver=NativeResolver(nameservers=["9.9.9.9", "[2620:fe::fe]:53"]), address_filter=...)

    It serves both client forms: the same object works with
    :class:`~wirehawk.client.SyncClient` and :class:`~wirehawk.client.AsyncClient`
    (the lookups run on the native I/O threads either way; only the waiting
    differs), so its name carries no ``Async``/``Sync`` prefix. It plays the
    role of aiohttp's aiodns-based resolver (also c-ares).
    """

    #: Nameservers to query, as IP addresses with an optional port
    #: (``"192.0.2.53"``, ``"192.0.2.53:5353"``, ``"2001:db8::53"``,
    #: ``"[2001:db8::53]:5353"``); ``None``: the system's (``/etc/resolv.conf``;
    #: on macOS the system DNS configuration).
    nameservers: Sequence[str] | None = None
    #: Seconds to wait for an answer before retrying a query (per attempt);
    #: ``None``: the system's (resolv.conf ``options timeout``, else 2 s).
    #: The connect timeout bounds the whole lookup either way.
    timeout: float | None = None
    #: Attempts per query and nameserver; ``None``: the system's
    #: (resolv.conf ``options attempts``, else 3).
    tries: int | None = None
    #: ``True``: spread queries over the nameservers (resolv.conf
    #: ``options rotate``); ``False``: as the system configuration says.
    rotate: bool = False

    def __post_init__(self) -> None:
        ns = self.nameservers
        if ns is not None:
            if isinstance(ns, (str, bytes)) or not isinstance(ns, Sequence):
                raise TypeError("nameservers must be a sequence of strings (or None)")
            servers = tuple(_check_nameserver(s) for s in ns)
            if not servers:
                raise ValueError("nameservers must not be empty (None: the system's)")
            if len(servers) > MAX_NAMESERVERS:
                raise ValueError(f"at most {MAX_NAMESERVERS} nameservers")
            object.__setattr__(self, "nameservers", servers)
        t = self.timeout
        if t is not None and (
            isinstance(t, bool)
            or not isinstance(t, (int, float))
            or not math.isfinite(t)
            or not 0.001 <= t <= MAX_TIMEOUT
        ):
            raise ValueError(f"timeout must be None or a number of seconds in [0.001, {MAX_TIMEOUT:g}], not {t!r}")
        n = self.tries
        if n is not None and (isinstance(n, bool) or not isinstance(n, int) or not 1 <= n <= MAX_TRIES):
            raise ValueError(f"tries must be None or an int in [1, {MAX_TRIES}], not {n!r}")
        if not isinstance(self.rotate, bool):
            raise TypeError(f"rotate must be a bool, not {type(self.rotate).__name__}")

    def to_native(self) -> _core.DnsOptions:
        """The native resolver options (``PoolOptions.dns``)."""
        o = _core.DnsOptions()
        o.enabled = True
        o.nameservers = list(self.nameservers or ())
        o.timeout_ms = round(self.timeout * 1000) if self.timeout is not None else 0
        o.tries = self.tries or 0
        o.rotate = self.rotate
        return o
