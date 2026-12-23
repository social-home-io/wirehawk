"""The client's address behind trusted reverse proxies (``X-Forwarded-For``)."""

from __future__ import annotations

import functools
from collections.abc import Sequence
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address

__all__ = ["client_ip", "peer_ip"]


def _parse(text: str) -> IPv4Address | IPv6Address | None:
    """An address without its zone, an IPv4-mapped one as IPv4; ``None`` if it is none."""
    try:
        ip = ip_address(text)
    except ValueError:
        return None
    if isinstance(ip, IPv4Address):
        return ip
    return ip.ipv4_mapped or (IPv6Address(int(ip)) if ip.scope_id else ip)


def _parse_entry(entry: str) -> IPv4Address | IPv6Address | None:
    """An entry of the header: an address, or as some proxies write it ``IPv4:port`` or ``[IPv6]:port``."""
    entry = entry.strip(" \t")
    if entry.startswith("["):
        host, bracket, port = entry[1:].partition("]")
        if not bracket or ":" not in host or (port and not port.startswith(":")):
            return None
        port = port[1:] if port else "0"
    elif entry.count(":") == 1:
        host, _, port = entry.partition(":")
    else:
        return _parse(entry)
    return _parse(host) if port.isascii() and port.isdigit() and len(port) <= 5 else None


@functools.lru_cache(maxsize=1024)
def peer_ip(peer: str) -> IPv4Address | IPv6Address:
    """The address of a connection's peer."""
    ip = _parse(peer)
    if ip is None:  # the server records every peer's address when it accepts the connection
        raise ValueError(f"not an IP address: {peer!r}")
    return ip


def client_ip(
    peer: str, forwarded: Sequence[str], trusted: Sequence[IPv4Network | IPv6Network], hops: int | None = None
) -> IPv4Address | IPv6Address:
    """The first address that is no trusted proxy, seen from this server, or the one ``hops`` proxies away.

    Each proxy appends the address it was called from, so only the right end
    of the list is reliable: everything left of the first untrusted address is
    what that client claimed.
    """
    ip = peer_ip(peer)
    if not forwarded or not any(ip in network for network in trusted):
        return ip
    # Several header lines are one list (RFC 9110, section 5.3).
    for n, entry in enumerate(reversed(",".join(forwarded).split(",")), 1):
        hop = _parse_entry(entry)
        if hop is None:
            break  # nothing beyond it can be trusted: the last proxy stands for the client
        ip = hop
        if n == hops or not any(ip in network for network in trusted):
            break
    return ip
