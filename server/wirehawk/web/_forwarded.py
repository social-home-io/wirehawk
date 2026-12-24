"""The client's address and the public origin behind trusted reverse proxies (``X-Forwarded-*``)."""

from __future__ import annotations

import functools
import re
from collections.abc import Sequence
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address

from wirehawk.exceptions import InvalidURL
from wirehawk.http import URL, Headers

__all__ = [
    "client_ip",
    "forwarded_host",
    "forwarded_scheme",
    "forwarding_error",
    "origin_of",
    "parse_origin",
    "passed_hops",
    "peer_ip",
]

#: A host name, an IPv4 address or an IPv6 one in brackets, and a port. The URL
#: parser allows more in a host ("'", ";", ","); no public host name needs it.
_HOST = re.compile(r"(?:[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\.?|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?")
#: Some proxies name a WebSocket handshake's scheme ``ws`` or ``wss``.
_SCHEMES = {"http": "http", "https": "https", "ws": "http", "wss": "https"}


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
    """The first address that is no trusted proxy, seen from this server, or the one ``hops`` proxies away."""
    return _walk(peer, forwarded, trusted, hops)[0]


def passed_hops(
    peer: str, forwarded: Sequence[str], trusted: Sequence[IPv4Network | IPv6Network], hops: int | None = None
) -> int:
    """How many proxies the client of :func:`client_ip` is away (0: it is the peer), at most ``hops``."""
    return _walk(peer, forwarded, trusted, hops)[1]


def _walk(
    peer: str, forwarded: Sequence[str], trusted: Sequence[IPv4Network | IPv6Network], hops: int | None
) -> tuple[IPv4Address | IPv6Address, int]:
    """The client's address and its distance.

    Each proxy appends the address it was called from, so only the right end
    of the list is reliable: everything left of the first untrusted address is
    what that client claimed.
    """
    ip = peer_ip(peer)
    if not forwarded or not any(ip in network for network in trusted):
        return ip, 0
    passed = 0
    # Several header lines are one list (RFC 9110, section 5.3).
    for n, entry in enumerate(reversed(",".join(forwarded).split(",")), 1):
        hop = _parse_entry(entry)
        if hop is None:
            break  # nothing beyond it can be trusted: the last proxy stands for the client
        ip, passed = hop, n
        if n == hops or not any(ip in network for network in trusted):
            break
    return ip, passed


def forwarded_scheme(values: Sequence[str]) -> str | None:
    """The scheme in the lines of ``X-Forwarded-Proto``; ``None`` unless they are one known scheme."""
    return _SCHEMES.get(values[0].lower()) if len(values) == 1 else None


def forwarded_host(values: Sequence[str]) -> str | None:
    """The host and port in the lines of ``X-Forwarded-Host``; ``None`` unless they are one canonical host.

    Of a list, or of several lines, nobody can say which proxy wrote what.
    """
    if len(values) != 1 or not _HOST.fullmatch(values[0]):
        return None
    try:
        URL.parse(f"http://{values[0]}", strict=True)
    except InvalidURL:
        return None
    return values[0]


def forwarding_error(
    peer: str, headers: Headers, trusted: Sequence[IPv4Network | IPv6Network], hops: int | None, origin: bool
) -> str | None:
    """What ``ServerConfig.strict_forwarded`` refuses a request for; ``None``: nothing.

    One of a few fixed texts, safe to send and to log: they never quote the
    request. ``origin``: ``ServerConfig.forwarded_origin``.
    """
    ip = peer_ip(peer)
    if not any(ip in network for network in trusted):
        # The fields that a ProxyResponse drops from such a peer, too.
        if any(
            name in ("forwarded", "x-real-ip") or name.startswith("x-forwarded-") for name in map(str.lower, headers)
        ):
            return "forwarding header from a peer that is no trusted proxy"
        return None
    chain = headers.get_all("x-forwarded-for")
    if chain and any(_parse_entry(entry) is None for entry in ",".join(chain).split(",")):
        return "malformed X-Forwarded-For"
    if hops is not None and passed_hops(peer, chain, trusted, hops) < hops:
        return "the request passed fewer proxies than expected"
    if origin:
        protos = headers.get_all("x-forwarded-proto")
        if protos and forwarded_scheme(protos) is None:
            return "invalid X-Forwarded-Proto"
        hosts = headers.get_all("x-forwarded-host")
        if hosts and forwarded_host(hosts) is None:
            return "invalid X-Forwarded-Host"
    return None


def origin_of(url: URL) -> str:
    """``scheme://host[:port]``, as browsers write it in ``Origin``."""
    return f"{url.scheme}://{url.netloc}"


def parse_origin(text: str) -> str:
    """The canonical form of a configured origin; :class:`ValueError` if ``text`` is more or less than one."""
    url = URL.parse(text, strict=True)  # its error is a ValueError that hides credentials
    _, _, rest = text.partition("://")
    if url.scheme not in ("http", "https") or rest.partition("/")[2] or "?" in rest or "#" in rest:
        raise ValueError("expected http(s)://host[:port] without path, query and fragment")
    if not _HOST.fullmatch(url.netloc):
        raise ValueError("invalid host name")
    return origin_of(url)
