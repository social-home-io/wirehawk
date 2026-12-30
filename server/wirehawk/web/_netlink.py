"""The network interfaces, addresses and routes of a Linux machine, read from the kernel (rtnetlink(7)).

Reading needs no privileges, also in a container.
"""

from __future__ import annotations

import errno
import os
import socket
import struct
from collections.abc import Iterator
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address, ip_network
from typing import Final

__all__ = ["Address", "Interfaces", "Link", "Route", "Watch", "read_interfaces"]

_NLMSG_ERROR: Final = 2
_NLMSG_DONE: Final = 3
_NLMSG_OVERRUN: Final = 4
_NLM_F_REQUEST: Final = 0x1
_NLM_F_DUMP_INTR: Final = 0x10
_NLM_F_DUMP: Final = 0x300
_RTM_NEWLINK, _RTM_GETLINK = 16, 18
_RTM_NEWADDR, _RTM_GETADDR = 20, 22
_RTM_NEWROUTE, _RTM_GETROUTE = 24, 26
_IFLA_IFNAME, _IFLA_LINKINFO, _IFLA_INFO_KIND = 3, 18, 1
_IFA_ADDRESS, _IFA_LOCAL = 1, 2
_RTA_DST, _RTA_OIF, _RTA_GATEWAY, _RTA_MULTIPATH, _RTA_TABLE, _RTA_VIA, _RTA_ENCAP = 1, 4, 5, 9, 15, 18, 22
_RT_TABLE_MAIN: Final = 254
_RTN_UNICAST: Final = 1
#: RTMGRP_LINK, _IPV4_IFADDR, _IPV4_ROUTE, _IPV6_IFADDR and _IPV6_ROUTE.
_GROUPS: Final = 0x1 | 0x10 | 0x40 | 0x100 | 0x400
#: Flags and options of an attribute's type.
_TYPE_MASK: Final = 0x3FFF
#: The kernel answers from memory. Without an answer in this many seconds something is wrong.
_TIMEOUT: Final = 1.0
#: How often a list is asked for again that changed while the kernel sent it.
_TRIES: Final = 5

_HEADER = struct.Struct("=IHHII")
_ATTRIBUTE = struct.Struct("=HH")
_LINK = struct.Struct("=BxHiII")
_ADDRESS = struct.Struct("=BBBBI")
_ROUTE = struct.Struct("=BBBBBBBBI")
_NEXT_HOP = struct.Struct("=HBBi")
_INT = struct.Struct("=i")
_FAMILIES: Final = {socket.AF_INET: 4, socket.AF_INET6: 16}


@dataclass(frozen=True, slots=True, kw_only=True)
class Link:
    """A network interface."""

    index: int
    name: str
    #: ``ARPHRD_*``: 1 is Ethernet, also for Wi-Fi.
    type: int
    #: Of a virtual one, such as ``bridge``, ``veth`` or ``wireguard``; ``None``: a physical one.
    kind: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class Address:
    """An address of the machine."""

    link: int
    ip: IPv4Address | IPv6Address


@dataclass(frozen=True, slots=True, kw_only=True)
class Route:
    """A unicast route of the main table."""

    network: IPv4Network | IPv6Network
    #: The interfaces it leads to: several of a multipath route.
    links: tuple[int, ...]
    #: Whether the addresses are reached through a router. Otherwise they are on the link itself.
    routed: bool


@dataclass(frozen=True, slots=True, kw_only=True)
class Interfaces:
    """All of them at one moment."""

    links: tuple[Link, ...] = field(default=())
    addresses: tuple[Address, ...] = field(default=())
    routes: tuple[Route, ...] = field(default=())


def _bad() -> OSError:
    return OSError(errno.EBADMSG, "malformed answer of the kernel (netlink)")


def _attributes(data: memoryview) -> dict[int, memoryview]:
    found: dict[int, memoryview] = {}
    at = 0
    while at + _ATTRIBUTE.size <= len(data):
        length, kind = _ATTRIBUTE.unpack_from(data, at)
        if length < _ATTRIBUTE.size or at + length > len(data):
            raise _bad()
        found[kind & _TYPE_MASK] = data[at + _ATTRIBUTE.size : at + length]
        at += (length + 3) & ~3
    return found


def _text(data: memoryview) -> str:
    text = bytes(data).rstrip(b"\0").decode("utf-8", "replace")
    return "".join(c if c.isprintable() else "?" for c in text)  # it goes into the log


def _messages(data: bytes) -> Iterator[tuple[int, int, int, memoryview]]:
    """Type, flags, sequence number and body of each message in a datagram."""
    view, at = memoryview(data), 0
    while at + _HEADER.size <= len(view):
        length, kind, flags, sequence, _port = _HEADER.unpack_from(view, at)
        if length < _HEADER.size or at + length > len(view):
            raise _bad()
        yield kind, flags, sequence, view[at + _HEADER.size : at + length]
        at += (length + 3) & ~3


def parse_link(body: memoryview) -> Link:
    _family, kind, index, _flags, _change = _LINK.unpack_from(body)
    attributes = _attributes(body[_LINK.size :])
    info = _attributes(attributes[_IFLA_LINKINFO]) if _IFLA_LINKINFO in attributes else {}
    return Link(
        index=index,
        name=_text(attributes[_IFLA_IFNAME]),
        type=kind,
        kind=_text(info[_IFLA_INFO_KIND]) if _IFLA_INFO_KIND in info else None,
    )


def parse_address(body: memoryview) -> Address | None:
    family, _prefix, _flags, _scope, index = _ADDRESS.unpack_from(body)
    if family not in _FAMILIES:
        return None
    attributes = _attributes(body[_ADDRESS.size :])
    # On a point-to-point link ADDRESS is that of the peer.
    raw = attributes.get(_IFA_LOCAL, attributes.get(_IFA_ADDRESS))
    return None if raw is None else Address(link=index, ip=ip_address(bytes(raw)))


def parse_route(body: memoryview) -> Route | None:
    """``None`` for all but unicast routes of the main table."""
    family, prefix, _src, _tos, table, _protocol, _scope, kind, _flags = _ROUTE.unpack_from(body)
    if family not in _FAMILIES or kind != _RTN_UNICAST:
        return None
    attributes = _attributes(body[_ROUTE.size :])
    if _RTA_TABLE in attributes:
        (table,) = _INT.unpack(attributes[_RTA_TABLE])
    if table != _RT_TABLE_MAIN:
        return None
    routed = not attributes.keys().isdisjoint((_RTA_GATEWAY, _RTA_VIA, _RTA_ENCAP))  # the last: into a tunnel
    links = [*_INT.unpack(attributes[_RTA_OIF])] if _RTA_OIF in attributes else []
    if _RTA_MULTIPATH in attributes:
        hops, at = attributes[_RTA_MULTIPATH], 0
        routed = True  # of these only the default route matters, which nobody takes for on-link
        while at + _NEXT_HOP.size <= len(hops):
            length, _hop_flags, _weight, index = _NEXT_HOP.unpack_from(hops, at)
            if length < _NEXT_HOP.size:
                raise _bad()
            links.append(index)
            at += (length + 3) & ~3
    raw = bytes(attributes[_RTA_DST]) if _RTA_DST in attributes else bytes(_FAMILIES[family])
    return Route(network=ip_network((raw, prefix), strict=False), links=tuple(links), routed=routed)


def _dump(sock: socket.socket, request: int, answer: int, sequence: int) -> list[memoryview] | None:
    """The bodies of all ``answer`` messages; ``None``: the list changed meanwhile and may have gaps."""
    body = bytes(_LINK.size)  # the longest of the three; all zero: every family
    header = _HEADER.pack(_HEADER.size + len(body), request, _NLM_F_REQUEST | _NLM_F_DUMP, sequence, 0)
    sock.send(header + body)
    bodies: list[memoryview] = []
    whole = True
    while True:
        data, _, flags, sender = sock.recvmsg(1 << 16)
        if sender[0] != 0:
            continue  # not from the kernel
        if flags & socket.MSG_TRUNC or not data:
            raise _bad()
        for kind, message_flags, number, content in _messages(data):
            if number != sequence:
                continue  # the rest of a list that was given up
            if message_flags & _NLM_F_DUMP_INTR:
                whole = False
            if kind == _NLMSG_DONE:
                return bodies if whole else None
            if kind == _NLMSG_ERROR:
                (code,) = _INT.unpack_from(content)
                raise OSError(-code, os.strerror(-code))
            if kind == _NLMSG_OVERRUN:
                raise OSError(errno.ENOBUFS, os.strerror(errno.ENOBUFS))
            if kind == answer:
                bodies.append(content)


def _open() -> socket.socket:
    return socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)


def read_interfaces() -> Interfaces:
    """Ask the kernel for all of them. ``OSError`` if that fails."""
    with _open() as sock:
        sock.settimeout(_TIMEOUT)
        sequence = 0

        def read(request: int, answer: int) -> list[memoryview]:
            nonlocal sequence
            for _ in range(_TRIES):
                sequence += 1
                if (bodies := _dump(sock, request, answer, sequence)) is not None:
                    return bodies
            raise OSError(errno.EAGAIN, "the network interfaces change all the time")

        try:
            return Interfaces(
                links=tuple(parse_link(body) for body in read(_RTM_GETLINK, _RTM_NEWLINK)),
                addresses=tuple(a for b in read(_RTM_GETADDR, _RTM_NEWADDR) if (a := parse_address(b)) is not None),
                routes=tuple(r for b in read(_RTM_GETROUTE, _RTM_NEWROUTE) if (r := parse_route(b)) is not None),
            )
        except (struct.error, KeyError, ValueError) as exc:
            raise _bad() from exc


class Watch:
    """Tells whether an interface, address or route changed since the last question."""

    __slots__ = ("_sock",)

    def __init__(self) -> None:
        self._sock = _open()
        try:
            self._sock.setblocking(False)
            self._sock.bind((0, _GROUPS))
        except BaseException:
            self._sock.close()
            raise

    def changed(self) -> bool:
        """Never blocks. ``OSError``: use a new one."""
        changed = False
        while True:
            try:
                if not self._sock.recv(1):  # each call takes a whole message; what it says doesn't matter
                    raise _bad()
            except BlockingIOError:
                return changed
            except OSError as exc:
                if exc.errno != errno.ENOBUFS:  # that: more than fit, some are lost
                    raise
            changed = True

    def close(self) -> None:
        self._sock.close()

    def __del__(self) -> None:
        if hasattr(self, "_sock"):  # not if the system has no such socket
            self._sock.close()
