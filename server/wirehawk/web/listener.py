"""Which listener a request came in on, and Unix domain socket listeners."""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

__all__ = ["IP_LISTENER", "UNIX_PEER", "Listener", "ListenerKind", "UnixListenConfig"]

#: What stands for the peer of a Unix domain socket connection wherever an IP
#: address is expected (``request.remote_address``, ``request.client_ip``): the
#: unspecified IPv6 address. No TCP connection has it.
UNIX_PEER: Final = "::"

#: listen(2) takes a C int.
_MAX_BACKLOG: Final = 2**31 - 1


class ListenerKind(StrEnum):
    """The kind of socket a :class:`Listener` accepts connections on."""

    #: A TCP or QUIC socket on an IP address (``ServerConfig.listen``).
    IP = "ip"
    #: A Unix domain socket (``start_unix_listener()``).
    UNIX = "unix"


@dataclass(frozen=True, slots=True, kw_only=True)
class Listener:
    """The listener that accepted a request's connection: :attr:`Request.listener <wirehawk.web.Request.listener>`.

    The server records it when it accepts the connection. Nothing the client
    sends changes it: no header, no address and no proxy setting.

    A Unix domain socket listener is the object that ``start_unix_listener()``
    returned, so ``request.listener is that_listener`` tells its requests from
    all others. The listeners of ``ServerConfig.listen`` share one
    ``Listener`` of the kind :attr:`ListenerKind.IP`.
    """

    kind: ListenerKind
    #: The socket file of a Unix domain socket listener; ``None`` for the others.
    path: str | None = None

    def __str__(self) -> str:
        return f"unix:{self.path}" if self.kind is ListenerKind.UNIX else self.kind.value


#: The listener of every request that came in over TCP or QUIC.
IP_LISTENER: Final = Listener(kind=ListenerKind.IP)


@dataclass(frozen=True, slots=True, kw_only=True)
class UnixListenConfig:
    """A Unix domain socket to listen on: plaintext HTTP/1.1, and HTTP/2 with prior knowledge.

    For ``AsyncServer.start_unix_listener()`` and
    ``SyncServer.start_unix_listener()``. The server creates the socket file
    and removes it when the listener stops. Who may connect is decided by the
    file's permissions and those of its directory, so put it in a directory
    that only the service can write to.
    """

    #: The socket file, as an absolute path. Its directory must exist. A file
    #: that is there already is an error, unless it is a socket that nobody
    #: listens on any more and that belongs to this user (left by a process
    #: that crashed): that one is replaced.
    path: str | os.PathLike[str]
    #: The permission bits of the socket file. Connecting needs write
    #: permission: ``0o600`` is this user only, ``0o660`` this user and
    #: :attr:`group`, ``0o666`` everybody who can reach the directory.
    mode: int = 0o600
    #: The group that gets the socket file, as a name or an id (for a reverse
    #: proxy that runs as another user). ``None``: the process's own. The
    #: process must be a member of the group, or root.
    group: str | int | None = None
    #: How many connections may wait to be accepted, from 1 to 2147483647 (a C
    #: ``int``). The system caps it (``net.core.somaxconn`` on Linux).
    backlog: int = 1024

    def __post_init__(self) -> None:
        path = os.fspath(self.path)
        if not isinstance(path, str):
            raise TypeError(f"UnixListenConfig.path must be a str or a path object, not {type(path).__name__}")
        if not os.path.isabs(path) or "\0" in path:
            raise ValueError(f"UnixListenConfig.path must be an absolute path: {path!r}")
        object.__setattr__(self, "path", path)
        if isinstance(self.mode, bool) or not isinstance(self.mode, int) or self.mode & ~0o777:
            raise ValueError(f"UnixListenConfig.mode must be permission bits such as 0o660, got {self.mode!r}")
        if not self.mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH):
            raise ValueError(
                f"UnixListenConfig.mode {self.mode:#o} lets nobody connect: connecting needs write permission (0o600)"
            )
        if isinstance(self.group, bool) or (isinstance(self.group, int) and not 0 <= self.group < 2**32 - 1):
            raise ValueError(f"UnixListenConfig.group must be a group name or id, got {self.group!r}")
        if self.group is not None and not isinstance(self.group, (str, int)):
            raise TypeError(f"UnixListenConfig.group must be a str, an int or None, not {type(self.group).__name__}")
        if isinstance(self.group, str) and not self.group:
            raise ValueError("UnixListenConfig.group must not be empty (None keeps the process's group)")
        if isinstance(self.backlog, bool) or not isinstance(self.backlog, int):
            raise TypeError(f"UnixListenConfig.backlog must be an int, not {type(self.backlog).__name__}")
        if not 1 <= self.backlog <= _MAX_BACKLOG:
            raise ValueError(f"UnixListenConfig.backlog must be between 1 and {_MAX_BACKLOG}, got {self.backlog!r}")

    def _group_id(self) -> int | None:
        """The id of :attr:`group`; ``ValueError`` if the system has no group of that name."""
        if self.group is None or isinstance(self.group, int):
            return self.group
        import grp  # not on every platform; only needed for a group name

        try:
            return grp.getgrnam(self.group).gr_gid
        except KeyError:
            raise ValueError(f"UnixListenConfig.group: the system has no group {self.group!r}") from None
