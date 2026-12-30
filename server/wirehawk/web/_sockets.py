"""The addresses of the listeners, and the sockets that a supervisor opens for its worker processes."""

from __future__ import annotations

import contextlib
import errno
import os
import socket
from typing import TYPE_CHECKING

from wirehawk import BindError

from .config import ip_version

if TYPE_CHECKING:
    from .config import ListenConfig, ServerConfig

__all__ = ["WorkerSockets", "listen_addresses"]


def listen_addresses(host: str, *, ipv6_only: bool) -> list[str]:
    """The IP addresses of a :attr:`ListenConfig.host`: itself, all interfaces, or all a name resolves to."""
    if not host:
        return ["::"] if ipv6_only else ["::", "0.0.0.0"]
    if ip_version(host):
        return [host]
    family = socket.AF_INET6 if ipv6_only else socket.AF_UNSPEC
    try:
        found = socket.getaddrinfo(host, None, family, socket.SOCK_STREAM)
    except (OSError, UnicodeError) as exc:  # UnicodeError: not a host name at all
        # The resolver's own codes (EAI_*) are no errno values and share numbers with them.
        raise BindError(errno.EADDRNOTAVAIL, f"cannot resolve listen host {host}: {exc}") from exc
    return [str(sockaddr[0]) for *_, sockaddr in found]


class WorkerSockets:
    """The UDP sockets of the HTTP/3 listeners: one per address for each worker slot.

    All sockets of an address share it (``SO_REUSEPORT``), and the kernel
    picks one for a datagram by its position among them. When one closes,
    another takes its position, and gets the datagrams of connections that it
    doesn't know. So the supervisor keeps the sockets open from the first
    ``fork()`` to the end, and the next worker of a slot goes on with the same
    ones. Only those of a slot that is given up close: nobody would read them.

    A TCP connection stays with its worker, so each worker opens its own TCP
    sockets, when it is ready for connections. If the supervisor held these,
    too, connections would wait for a worker that is only starting. It just
    checks that they can be bound: :class:`~wirehawk.BindError` if not.
    """

    __slots__ = ("addresses", "slots")

    def __init__(self, config: ServerConfig) -> None:
        #: Of each listener with HTTP/3, by its index: the worker must not look a name up again.
        self.addresses: dict[int, list[str]] = {}
        #: Per slot, the sockets by listener: one per address, or ``None`` if the machine doesn't have it.
        self.slots: list[dict[int, list[socket.socket | None]]] = [{} for _ in range(config.workers.processes)]
        try:
            for index, spec in enumerate(config.listen):
                self._open(index, spec)
        except BaseException:
            self.close()
            raise

    def _open(self, index: int, spec: ListenConfig) -> None:
        addresses = list(dict.fromkeys(listen_addresses(spec.host, ipv6_only=spec.ipv6_only)))
        v6_only = spec.ipv6_only or len(addresses) > 1  # as the native server does it
        if spec.http3:
            self.addresses[index] = addresses
            for slot in self.slots:
                slot[index] = []
        missing: BindError | None = None
        found = False
        for address in addresses:
            # Without SO_REUSEPORT first: a program that would share the port is in the way as well.
            alone = not spec.reuse_port
            try:
                _bind(address, spec.port, socket.SOCK_STREAM, v6_only, reuse_port=not alone).close()
                if spec.http3 and alone:
                    _bind(address, spec.port, socket.SOCK_DGRAM, v6_only, reuse_port=False).close()
            except BindError as exc:
                if exc.errno not in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
                    raise
                missing = exc
                if spec.http3:
                    for slot in self.slots:
                        slot[index].append(None)
                continue
            found = True
            if spec.http3:
                for slot in self.slots:
                    slot[index].append(_bind(address, spec.port, socket.SOCK_DGRAM, v6_only, reuse_port=True))
        if missing is not None and not found:
            raise missing

    def of(self, slot: int, index: int) -> tuple[list[str], list[int]]:
        """The addresses of a listener and the sockets for them (-1: none); both are empty without HTTP/3."""
        sockets = self.slots[slot].get(index, [])
        return self.addresses.get(index, []), [-1 if s is None else s.fileno() for s in sockets]

    def keep_only(self, slot: int) -> None:
        """In the worker of ``slot``: a socket of another one must be able to close."""
        for other in range(len(self.slots)):
            if other != slot:
                self.close_slot(other)

    def close_slot(self, slot: int) -> None:
        for sockets in self.slots[slot].values():
            for s in sockets:
                if s is not None:
                    s.close()

    def close(self) -> None:
        for slot in range(len(self.slots)):
            self.close_slot(slot)


def _bind(address: str, port: int, kind: socket.SocketKind, v6_only: bool, *, reuse_port: bool) -> socket.socket:
    """A bound socket, with the options of the native server's."""
    v6 = ip_version(address) == 6
    s: socket.socket | None = None
    try:
        s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, kind)
        # Two UDP sockets that both have it get the same port on Linux: not in a check for one that is free.
        if kind is socket.SOCK_STREAM or reuse_port:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if reuse_port:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        if v6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, v6_only)
        s.bind((address, port))
    except OSError as exc:
        if s is not None:
            with contextlib.suppress(OSError):
                s.close()
        code = exc.errno or errno.EADDRNOTAVAIL
        raise BindError(code, f"bind {address}:{port}: {os.strerror(code)}") from None
    return s
