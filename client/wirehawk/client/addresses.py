"""Outbound address vetting and DNS pinning (an SSRF guard).

With ``ClientConfig(address_filter=...)`` and/or ``ClientConfig(resolver=...)``
the client resolves every request's host itself before connecting: through
``resolver`` when given, else the same native system resolver a connect
uses; an IP-literal host is taken as is. Each address is normalised
(:func:`normalize_address`) and put through ``address_filter(host, address,
port)`` on the calling thread (the event loop for :class:`AsyncClient`),
never on a native I/O thread. The request is then *pinned* to the addresses
that passed: the native connect dials exactly those (Happy Eyeballs between
them), with no second DNS lookup, so a DNS answer that changes between the
check and the connect (DNS rebinding) is never used. TLS SNI, certificate
verification and the ``Host`` header keep using the host name.

The same happens for every redirect hop, every connect retry, WebSocket
handshakes and HTTP/3. A pooled connection is only reused by a request
whose own vetting allowed the address that connection is connected to.
The system resolver caches answers briefly (see ``_dns``); the filter runs
on every request regardless.
"""

from __future__ import annotations

import inspect
import ipaddress
from collections.abc import Awaitable, Callable, Iterable
from enum import IntEnum
from typing import TypeAlias

from wirehawk.exceptions import AddressBlockedError, ConnectError

__all__ = [
    "AddressFilter",
    "IPAddress",
    "Resolver",
    "ResolverResult",
    "is_public_address",
    "normalize_address",
    "public_address_only",
]

IPAddress: TypeAlias = ipaddress.IPv4Address | ipaddress.IPv6Address
#: ``address_filter(host, address, port)``: return ``True`` (exactly) to allow
#: connecting to ``address`` for a request to ``host:port``. Anything else,
#: an exception included, refuses it. May be a coroutine function for
#: :class:`~wirehawk.client.AsyncClient`.
AddressFilter: TypeAlias = Callable[[str, IPAddress, int], bool | Awaitable[bool]]
ResolverResult: TypeAlias = Iterable[IPAddress | str]
#: ``resolver(host, port)``: the addresses to connect to for ``host``
#: (``ipaddress`` objects or numeric strings, in preference order). May be a
#: coroutine function for :class:`~wirehawk.client.AsyncClient`. Raise
#: ``OSError`` when the name does not resolve.
Resolver: TypeAlias = Callable[[str, int], ResolverResult | Awaitable[ResolverResult]]

#: Most addresses vetted (and pinned) per host; the rest of a longer answer is ignored.
MAX_ADDRESSES = 64

_NAT64 = ipaddress.IPv6Network("64:ff9b::/96")  # RFC 6052 well-known prefix


def normalize_address(value: IPAddress | str) -> IPAddress:
    """``value`` as the address the client connects to.

    An IPv4-mapped IPv6 address (``::ffff:127.0.0.1``) becomes the IPv4
    address it is (the connect goes there, as IPv4). Other IPv6 forms that
    embed an IPv4 address (NAT64 ``64:ff9b::/96``, 6to4, Teredo,
    IPv4-compatible ``::a.b.c.d``) are real IPv6 destinations and stay
    IPv6; :func:`is_public_address` judges them by the embedded address
    too. An IPv6 scope id (``fe80::1%eth0``) is kept.
    """
    ip = value if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)) else ipaddress.ip_address(value)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def is_public_address(address: IPAddress) -> bool:
    """``True`` only for a globally routable unicast address.

    Refuses loopback, private (RFC 1918, ULA ``fc00::/7``), link-local
    (``169.254/16`` incl. cloud metadata, ``fe80::/10``), site-local,
    CGNAT ``100.64/10``, multicast, unspecified (``0.0.0.0``, ``::``),
    broadcast, reserved, documentation and benchmarking ranges (anything
    :attr:`~ipaddress.IPv4Address.is_global` refuses), any address with an
    IPv6 scope id, and IPv6 forms that embed a non-public IPv4 address:
    IPv4-mapped, IPv4-compatible, NAT64, 6to4 and Teredo. Only the
    well-known NAT64 prefix ``64:ff9b::/96`` is judged by its IPv4 part (so
    NAT64 networks keep working); network-specific NAT64 prefixes are not
    recognised.
    """
    ip = normalize_address(address)
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.scope_id is not None:
            return False
        if ip in _NAT64:
            return is_public_address(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        if ip.is_site_local:
            return False
        embedded = ip.sixtofour if ip.sixtofour is not None else (ip.teredo[1] if ip.teredo is not None else None)
        if embedded is not None and not is_public_address(embedded):
            return False
    return bool(
        ip.is_global
        and not ip.is_multicast
        and not ip.is_unspecified
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_private
        and not ip.is_reserved
    )


def public_address_only(host: str, address: IPAddress, port: int) -> bool:
    """An ``address_filter`` that allows public addresses only (:func:`is_public_address`).

    >>> SyncClient(address_filter=public_address_only)
    """
    return is_public_address(address)


# ---------------------------------------------------------------- internals
class AddressZone(IntEnum):
    """From where an address can be reached. The higher, the more public."""

    LOOPBACK = 0
    PRIVATE = 1
    PUBLIC = 2


def address_zone(address: IPAddress) -> AddressZone:
    """The zone of ``address``. ``PRIVATE`` is all that is neither loopback nor public, such as link-local."""
    ip = normalize_address(address)
    if is_public_address(ip):
        return AddressZone.PUBLIC
    if isinstance(ip, ipaddress.IPv6Address) and ip in _NAT64:
        return address_zone(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    # Unspecified: a connect to it reaches the local host on Linux.
    return AddressZone.LOOPBACK if ip.is_loopback or ip.is_unspecified else AddressZone.PRIVATE


def literal_address(host: str) -> IPAddress | None:
    """The address an IP-literal URL host names (canonical, as the URL parser left it), else ``None``."""
    try:
        return normalize_address(host)
    except ValueError:
        return None


def check_resolver_result(host: str, result: object) -> list[IPAddress]:
    """Normalise what a resolver returned; ``ConnectError`` for nothing or a non-address."""
    if isinstance(result, (str, bytes)) or not isinstance(result, Iterable):
        raise TypeError(f"resolver must return an iterable of addresses, not {type(result).__name__}")
    out: list[IPAddress] = []
    for value in result:
        if len(out) >= MAX_ADDRESSES:
            break
        if not isinstance(value, (str, ipaddress.IPv4Address, ipaddress.IPv6Address)):
            raise ConnectError(f"cannot resolve {host}: resolver returned an invalid address ({type(value).__name__})")
        try:
            out.append(normalize_address(value))
        except ValueError:
            raise ConnectError(f"cannot resolve {host}: resolver returned an invalid address") from None
    if not out:
        raise ConnectError(f"cannot resolve {host}: no addresses")
    return out


def vet(host: str, port: int, candidates: Iterable[IPAddress], address_filter: AddressFilter | None) -> list[str]:
    """The candidates ``address_filter`` allows, as numeric strings for the native pin (order kept, no duplicates).

    Raises :class:`~wirehawk.AddressBlockedError` when none passes or the filter raises.
    """
    unique = _unique(candidates)
    if address_filter is None:
        return [str(a) for a in unique]
    answers: list[object] = []
    try:
        for address in unique:
            ok = address_filter(host, address, port)
            if inspect.isawaitable(ok):  # refused at construction for coroutine functions
                if inspect.iscoroutine(ok):
                    ok.close()
                raise TypeError("an async address_filter needs AsyncClient; SyncClient calls it synchronously")
            answers.append(ok)
    except Exception as exc:
        # Fail closed and surface the error: nothing is connected to.
        raise AddressBlockedError(host, port, tuple(unique)) from exc
    return _allowed(host, port, unique, answers)


async def vet_async(
    host: str, port: int, candidates: Iterable[IPAddress], address_filter: AddressFilter | None
) -> list[str]:
    """:func:`vet`, which awaits what ``address_filter`` returns if it has to. One address after the other."""
    unique = _unique(candidates)
    if address_filter is None:
        return [str(a) for a in unique]
    answers: list[object] = []
    try:
        for address in unique:
            ok = address_filter(host, address, port)
            answers.append(await ok if inspect.isawaitable(ok) else ok)
    except Exception as exc:
        raise AddressBlockedError(host, port, tuple(unique)) from exc
    return _allowed(host, port, unique, answers)


def _unique(candidates: Iterable[IPAddress]) -> list[IPAddress]:
    return list(dict.fromkeys(candidates))[:MAX_ADDRESSES]


def _allowed(host: str, port: int, addresses: list[IPAddress], answers: list[object]) -> list[str]:
    allowed = [str(address) for address, ok in zip(addresses, answers, strict=True) if ok is True]
    if not allowed:
        raise AddressBlockedError(host, port, tuple(addresses))
    return allowed
