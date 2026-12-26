"""Which listener a request came in on, and the listeners a running server gets: Unix domain socket and adopted."""

from __future__ import annotations

import asyncio
import os
import stat
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Final, Self, cast

from wirehawk import _core
from wirehawk._checks import check_server_tls
from wirehawk.tls import TLSConfig

__all__ = [
    "IP_LISTENER",
    "UNIX_PEER",
    "AdoptedListenConfig",
    "AdoptedStream",
    "AsyncAdoptedStream",
    "Listener",
    "ListenerKind",
    "SyncAdoptedStream",
    "UnixListenConfig",
]

#: What stands for the peer of a Unix domain socket connection wherever an IP
#: address is expected (``request.remote_address``, ``request.client_ip``): the
#: unspecified IPv6 address. No TCP connection has it.
UNIX_PEER: Final = "::"

#: listen(2) takes a C int.
_MAX_BACKLOG: Final = 2**31 - 1


class ListenerKind(StrEnum):
    """Where the connections of a :class:`Listener` come from."""

    #: A TCP or QUIC socket on an IP address (``ServerConfig.listen``).
    IP = "ip"
    #: A Unix domain socket (``start_unix_listener()``).
    UNIX = "unix"
    #: No socket of its own: the application hands it connected sockets
    #: (``start_adopted_listener()``, ``adopt_connection()``).
    ADOPTED = "adopted"


@dataclass(frozen=True, slots=True, kw_only=True)
class Listener:
    """The listener a request's connection belongs to: :attr:`Request.listener <wirehawk.web.Request.listener>`.

    The server records it when it accepts the connection, or is handed it.
    Nothing the client sends changes it: no header, no address and no proxy
    setting.

    A Unix domain socket listener is the object that ``start_unix_listener()``
    returned, and an adopted one the object that ``start_adopted_listener()``
    returned, so ``request.listener is that_listener`` tells its requests from
    all others. The listeners of ``ServerConfig.listen`` share one
    ``Listener`` of the kind :attr:`ListenerKind.IP`.
    """

    kind: ListenerKind
    #: The socket file of a Unix domain socket listener; ``None`` for the others.
    path: str | None = None
    #: The name of an adopted listener (``AdoptedListenConfig.name``); ``None`` for the others.
    name: str | None = None
    #: Set by the server that runs the listener: what :meth:`connector_host` asks. No part of the value.
    _connector_host: Callable[[Listener], object] | None = field(default=None, init=False, repr=False, compare=False)

    def __str__(self) -> str:
        if self.kind is ListenerKind.UNIX:
            return f"unix:{self.path}"
        if self.kind is ListenerKind.ADOPTED:
            return f"adopted:{self.name}"
        return self.kind.value

    def connector_host(self) -> object:
        """What a connector plugin attaches to: a capsule for this adopted listener.

        A connector plugin is a native extension that brings connections into
        the server which do not arrive on a socket, such as the channels of a
        tunnel. Pass the result to the plugin, which attaches itself to the
        listener through the C interface of ``wirehawk/connector.h``. Python
        code has no other use for it. See :doc:`/connectors`.

        The same in both forms: it neither blocks nor waits, and may be called
        from any thread and any number of times. The capsule keeps neither the
        listener nor the server alive, and a plugin that attaches through it
        after the listener has stopped is refused.

        ``RuntimeError`` unless this is the object that
        ``start_adopted_listener()`` returned and that listener still runs.
        """
        if self.kind is not ListenerKind.ADOPTED or self._connector_host is None:
            raise RuntimeError(
                f"{self} is not a running adopted listener: connector_host() is for the Listener that "
                "start_adopted_listener() returned"
            )
        return self._connector_host(self)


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


@dataclass(frozen=True, slots=True, kw_only=True)
class AdoptedListenConfig:
    """A listener without a socket: the application hands it connected stream sockets, one per connection.

    For ``AsyncServer.start_adopted_listener()`` and
    ``SyncServer.start_adopted_listener()``. It is for connections that reach
    the process in another way than a socket the server could listen on, such
    as the channels of a tunnel: each is bridged to a ``socket.socketpair()``
    whose other end goes to ``adopt_connection()``, with the address that
    stands for its peer.
    """

    #: What the listener is called in logs and in ``str(listener)``
    #: (``adopted:<name>``), and :attr:`Listener.name` of its requests. Not
    #: empty, printable, and not the name of another adopted listener that
    #: runs on the same server.
    name: str
    #: The server ends TLS on the adopted sockets with this certificate, as a
    #: TLS listener of ``ServerConfig.listen`` does: HTTP/2 or HTTP/1.1 by
    #: ALPN, client certificates, SNI and the handshake timeout included.
    #: ``reload_tls()`` reads its files again. ``None``: plaintext HTTP/1.1,
    #: and HTTP/2 with prior knowledge (``HTTP2Config.cleartext``).
    tls: TLSConfig | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.name, str):
            raise TypeError(f"AdoptedListenConfig.name must be a str, not {type(self.name).__name__}")
        if not self.name:
            raise ValueError("AdoptedListenConfig.name must not be empty")
        if not self.name.isprintable():
            raise ValueError(f"AdoptedListenConfig.name must be printable (it is written to logs): {self.name!r}")
        if self.tls is None:
            return
        if not isinstance(self.tls, TLSConfig):
            raise TypeError(f"AdoptedListenConfig.tls must be a TLSConfig or None, not {type(self.tls).__name__}")
        if not self.tls.has_identity:
            raise ValueError("server TLS needs a certificate (cert_file/key_file or pkcs12)")
        check_server_tls(self.tls)


class AdoptedStream:
    """A connection of an adopted listener that has no socket: its bytes pass through memory.

    The base of :class:`AsyncAdoptedStream` and :class:`SyncAdoptedStream`
    with what does not depend on the form; ``adopt_stream()`` of the server
    returns one of the two. Use it in annotations that accept either.
    """

    __slots__ = ("_listener", "_remote_address")

    def __init__(self, listener: Listener, remote_address: str) -> None:
        if type(self) is AdoptedStream:
            raise TypeError(
                "AdoptedStream is the base of AsyncAdoptedStream and SyncAdoptedStream: "
                "AsyncServer.adopt_stream() and SyncServer.adopt_stream() return them"
            )
        self._listener = listener
        self._remote_address = remote_address

    @property
    def listener(self) -> Listener:
        """The adopted listener the connection belongs to."""
        return self._listener

    @property
    def remote_address(self) -> str:
        """The address that stands for the peer, as given to ``adopt_stream()``."""
        return self._remote_address

    @property
    def closed(self) -> bool:
        """True once the connection has ended, from either side, or was refused."""
        return self._ended()

    def _ended(self) -> bool:
        raise NotImplementedError  # pragma: no cover - both forms have their own

    def __repr__(self) -> str:
        return f"<{type(self).__name__} {self._remote_address} on {self._listener.name!r}>"


#: What the server calls on the transport of an async stream.
_TRANSPORT_METHODS = ("write", "pause_reading", "resume_reading", "close", "abort")


class AsyncAdoptedStream(AdoptedStream, asyncio.Protocol):
    """The ``asyncio`` form: an :class:`asyncio.Protocol` for the transport that carries the peer's bytes.

    :meth:`AsyncServer.adopt_stream() <wirehawk.web.AsyncServer.adopt_stream>`
    returns it. Whoever owns the byte stream (a tunnel's channel) connects it
    like any protocol: ``connection_made(transport)`` once, then
    ``data_received()``, ``eof_received()``, ``pause_writing()`` /
    ``resume_writing()`` and ``connection_lost()``. The server uses
    ``transport.write()``, ``pause_reading()`` / ``resume_reading()`` and,
    when it is done with the connection, ``close()`` (``abort()`` if it gave
    up in the middle of a response whose end the peer could not tell
    otherwise). Every call, in both directions, is on the thread of the event
    loop that awaited ``adopt_stream()``, and the connection is served there.
    """

    __slots__ = ("__weakref__", "_closed", "_loop", "_native", "_open", "data_received")

    def __init__(
        self,
        listener: Listener,
        remote_address: str,
        loop: asyncio.AbstractEventLoop,
        open_native: Callable[[AsyncAdoptedStream, asyncio.Transport], _core.LoopStream | None],
    ) -> None:
        super().__init__(listener, remote_address)
        self._loop = loop
        self._open = open_native
        self._native: _core.LoopStream | None = None
        self._closed = False
        # The attribute of the instance, so that the bytes go to the native connection without a frame in between.
        # A transport that looked it up before connection_made() (uvloop's do) keeps this one, which passes them on.
        self.data_received = self._early  # type: ignore[method-assign]

    def _ended(self) -> bool:
        return self._closed or (self._native is not None and self._native.ended)

    def _early(self, data: bytes) -> None:
        if self._native is not None:
            self._native.feed(data)
        elif not self._closed:
            raise RuntimeError("data_received() before connection_made()")

    def _ignore(self, data: bytes) -> None:
        pass

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        """Serve the connection: from now on it counts for the server's limits.

        A connection that a limit refuses, or whose listener or server
        stopped meanwhile, is closed at once (``transport.close()``), as an
        accepted one would be. ``RuntimeError`` on another thread than the
        event loop's that awaited ``adopt_stream()``, or when called twice;
        ``TypeError`` for what is no transport. It need not derive from
        :class:`asyncio.Transport` (uvloop's don't), but has the methods
        that the server calls.
        """
        if self._native is not None or self._closed:
            raise RuntimeError("connection_made() was called already")
        if asyncio._get_running_loop() is not self._loop:
            raise RuntimeError(
                "connection_made() belongs on the event loop that awaited adopt_stream(): the connection is "
                "served on that loop's thread"
            )
        for name in _TRANSPORT_METHODS:
            if not callable(getattr(transport, name, None)):
                raise TypeError(
                    f"connection_made() takes an asyncio transport, not {type(transport).__name__}: it has no {name}()"
                )
        native = self._open(self, cast("asyncio.Transport", transport))
        if native is None:
            self._closed = True
            self.data_received = self._ignore  # type: ignore[method-assign]
            transport.close()
            return
        self._native = native
        self.data_received = native.feed  # type: ignore[method-assign]

    def eof_received(self) -> bool:
        if self._native is not None:
            self._native.eof()
        return True  # the transport stays open for the response; the server closes it

    def pause_writing(self) -> None:
        if self._native is not None:
            self._native.pause(True)

    def resume_writing(self) -> None:
        if self._native is not None:
            self._native.pause(False)

    def connection_lost(self, exc: Exception | None) -> None:
        native, self._native = self._native, None
        self._closed = True
        self.data_received = self._ignore  # type: ignore[method-assign]
        if native is not None:
            native.lost()


class SyncAdoptedStream(AdoptedStream):
    """The blocking form: the two ends of the peer's byte stream as blocking calls.

    :meth:`SyncServer.adopt_stream() <wirehawk.web.SyncServer.adopt_stream>`
    returns it, connected. :meth:`write` hands the server what the peer
    sent, :meth:`read` returns what the peer shall get; one thread may read
    while another writes. :meth:`close`, the stop of the listener and the
    stop of the server release both from any thread. A context manager that
    closes on exit. The connection is served on an I/O thread of the server.
    """

    __slots__ = ("_native",)

    def __init__(self, listener: Listener, remote_address: str, native: _core.BlockingStream | None) -> None:
        super().__init__(listener, remote_address)
        #: None: a connection limit refused it.
        self._native = native

    def _ended(self) -> bool:
        return self._native is None or self._native.ended

    def read(self) -> bytes:
        """Wait for the next bytes for the peer, in order, as many as there are.

        ``b""`` once the connection has ended and everything was read: the
        server closed it, :meth:`close` was called, or the listener or the
        server stopped. ``ConnectionResetError`` instead if the server gave
        the connection up in the middle of a response whose end the peer
        could not tell otherwise: what was read is not all of it.

        The server stops writing while about 256 KiB wait to be read: its
        write timeout then runs, as for a socket whose peer does not read.
        """
        if self._native is None:
            return b""
        return self._native.read()

    def write(self, data: bytes | bytearray | memoryview) -> None:
        """Hand the server what the peer sent.

        Waits while the connection has enough input that it has not read
        (about 256 KiB); the handler's pace is the peer's. ``BrokenPipeError``
        once the connection has ended.
        """
        if self._native is None:
            raise BrokenPipeError("the connection has ended")
        self._native.write(data if isinstance(data, bytes) else bytes(data))

    def write_eof(self) -> None:
        """The peer sends no more; it still takes the response (HTTP/1.1; an HTTP/2 connection ends with it).

        Nothing if the connection has ended.
        """
        if self._native is not None:
            self._native.write_eof()

    def close(self) -> None:
        """The peer is gone: end the connection and release :meth:`read` and :meth:`write`. Idempotent."""
        if self._native is not None:
            self._native.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
