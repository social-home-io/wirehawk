"""The client's address and the public origin behind trusted reverse proxies (``X-Forwarded-*``)."""

from __future__ import annotations

import functools
import re
from collections.abc import Iterable, Sequence
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address
from typing import TypeAlias

from wirehawk import _core
from wirehawk._origin import HOST, canonical_origin
from wirehawk.exceptions import InvalidURL
from wirehawk.http import URL, Headers

__all__ = [
    "PLAIN_HOST",
    "RawAddress",
    "client_address",
    "forwarded_host",
    "forwarded_scheme",
    "forwarding_error",
    "origin_of",
    "pack_networks",
    "parse_origin",
    "peer_ip",
    "scan_client",
    "to_ip",
]

#: A client's address as the core has it, which is quick to look up: the text of a peer, or what a trusted
#: proxy said, IPv4 as a number and IPv6 as 16 bytes.
RawAddress: TypeAlias = str | int | bytes

#: Those the URL parser never refuses or changes but for letter case: no IDNA
#: label, no last label that could be a number (IPv4), and an ordinary port.
PLAIN_HOST = re.compile(
    r"(?![^:]*xn--)(?:[a-z0-9_-]+\.)*[a-z][a-z0-9_-]*(?::[1-9][0-9]{0,3})?", re.IGNORECASE | re.ASCII
)
#: Some proxies name a WebSocket handshake's scheme ``ws`` or ``wss``.
_SCHEMES = {"http": "http", "https": "https", "ws": "http", "wss": "https"}


@functools.lru_cache(maxsize=1024)
def peer_ip(peer: str) -> IPv4Address | IPv6Address:
    """The address of a connection's peer without its zone, an IPv4-mapped one as IPv4."""
    ip = ip_address(peer)  # no ValueError: the server records every peer's address when it accepts the connection
    if isinstance(ip, IPv4Address):
        return ip
    return ip.ipv4_mapped or (IPv6Address(int(ip)) if ip.scope_id else ip)


def to_ip(address: RawAddress) -> IPv4Address | IPv6Address:
    if isinstance(address, str):
        return peer_ip(address)
    return IPv4Address(address) if isinstance(address, int) else IPv6Address(address)


@functools.lru_cache(maxsize=1024)
def client_network(address: RawAddress, ipv6_prefix: int) -> IPv4Network | IPv6Network:
    """What a client counts by: its IPv4 address, or the IPv6 network of that size around it."""
    ip = to_ip(address)
    if isinstance(ip, IPv4Address):
        return IPv4Network(int(ip))
    # From numbers: ipaddress would write addresses out as text and parse them again.
    host_bits = 128 - ipv6_prefix
    return IPv6Network((int(ip) >> host_bits << host_bits, ipv6_prefix))


def pack_networks(networks: Iterable[IPv4Network | IPv6Network]) -> bytes:
    """``networks`` as ``_core.scan_forwarded`` takes them."""
    return b"".join(bytes((n.version, n.prefixlen)) + n.network_address.packed.ljust(16, b"\0") for n in networks)


def client_address(peer: str, headers: Headers, trusted: bytes, hops: int | None) -> RawAddress:
    """The first address that is no trusted proxy, seen from this server, or the one ``hops`` proxies away.

    ``trusted``: of :func:`pack_networks`. The headers are read on every call,
    as a middleware may have changed them.
    """
    return scan_client(peer, headers, trusted, hops)[0]


def scan_client(peer: str, headers: Headers, trusted: bytes, hops: int | None) -> tuple[RawAddress, bool]:
    """:func:`client_address`, and whether there are forwarding headers although the peer is no trusted proxy."""
    address, _, believed, refused, _, _ = _core.scan_forwarded(headers.raw(), peer, trusted, hops, False)
    return address, refused and not believed


def forwarded_scheme(values: Sequence[str]) -> str | None:
    """The scheme in the lines of ``X-Forwarded-Proto``; ``None`` unless they are one known scheme."""
    return _SCHEMES.get(values[0].lower()) if len(values) == 1 else None


def forwarded_host(values: Sequence[str]) -> str | None:
    """The host and port in the lines of ``X-Forwarded-Host``; ``None`` unless they are one canonical host.

    Of a list, or of several lines, nobody can say which proxy wrote what.
    """
    if len(values) != 1:
        return None
    if PLAIN_HOST.fullmatch(values[0]):
        return values[0]
    if not HOST.fullmatch(values[0]):
        return None
    try:
        URL.parse(f"http://{values[0]}", strict=True)
    except InvalidURL:
        return None
    return values[0]


def forwarding_error(peer: str, headers: Headers, trusted: bytes, hops: int | None, origin: bool) -> str | None:
    """What ``ServerConfig.strict_forwarded`` refuses a request for; ``None``: nothing.

    One of a few fixed texts, safe to send and to log: they never quote the
    request. ``trusted``: of :func:`pack_networks`; ``origin``:
    ``ServerConfig.forwarded_origin``.
    """
    _, passed, believed, refused, protos, hosts = _core.scan_forwarded(headers.raw(), peer, trusted, hops, True)
    if not believed:
        # The fields that a ProxyResponse drops from such a peer, too.
        return "forwarding header from a peer that is no trusted proxy" if refused else None
    if refused:
        return "malformed X-Forwarded-For"
    if hops is not None and passed < hops:
        return "the request passed fewer proxies than expected"
    if origin:
        if protos and forwarded_scheme(protos) is None:
            return "invalid X-Forwarded-Proto"
        if hosts and forwarded_host(hosts) is None:
            return "invalid X-Forwarded-Host"
    return None


def origin_of(url: URL) -> str:
    """``scheme://host[:port]``, as browsers write it in ``Origin``."""
    return f"{url.scheme}://{url.netloc}"


def parse_origin(text: str) -> str:
    """The canonical form of a server's own origin; :class:`ValueError` if ``text`` is more or less than one."""
    if text.partition("://")[0].lower() not in ("http", "https"):
        raise ValueError("expected http(s)://host[:port]")
    return canonical_origin(text)
