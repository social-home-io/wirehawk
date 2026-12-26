"""The classes of ``wirehawk.plugins.snitun``: configuration, and the connector in both forms."""

from __future__ import annotations

import asyncio
import contextlib
import math
import os
import re
import threading
import time
import warnings
import weakref
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from ipaddress import IPv4Network, IPv6Network, ip_address
from types import TracebackType
from typing import ClassVar, NamedTuple, Self

from wirehawk.web import Listener

from . import _native

#: The largest timeout the native side takes: its clock counts milliseconds in 32 bits.
_MAX_TIMEOUT = 2_000_000.0
#: A host name: labels of letters, digits, "-" and "_" that neither begin nor end with "-".
_HOST_NAME = re.compile(r"(?!-)[A-Za-z0-9_-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9_-]{1,63}(?<!-))*\.?")


def _is_host(host: object) -> bool:
    if not isinstance(host, str) or not 1 <= len(host) <= 253:
        return False
    if _HOST_NAME.fullmatch(host):
        return True
    try:
        ip_address(host)
    except ValueError:
        return False
    return True


class AccessListAction(StrEnum):
    """What the networks of an :class:`AccessList` mean."""

    #: Only callers from the listed networks are admitted.
    ALLOW = "allow"
    #: Callers from the listed networks are refused, all others admitted.
    BLOCK = "block"


@dataclass(frozen=True, slots=True, kw_only=True)
class AccessList:
    """Which callers of the tunnel may reach the server, by the address the tunnel declares for them.

    An IPv4 caller is compared with IPv4 networks only and an IPv6 caller with
    IPv6 networks only; an IPv4-mapped IPv6 address counts as its IPv4 address.
    With ``ALLOW`` and no network nobody is admitted.
    """

    action: AccessListAction = AccessListAction.ALLOW
    networks: tuple[IPv4Network | IPv6Network, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.action, AccessListAction):
            raise TypeError(f"AccessList.action must be an AccessListAction, not {type(self.action).__name__}")
        if not isinstance(self.networks, tuple) or not all(
            isinstance(network, IPv4Network | IPv6Network) for network in self.networks
        ):
            raise TypeError(
                "AccessList.networks must be a tuple of ipaddress.IPv4Network and IPv6Network objects "
                '(ipaddress.ip_network("203.0.113.0/24"))'
            )

    def _packed(self) -> bytes:
        """18 bytes a network: family, prefix length, address (what ``_native.set_access_list`` reads)."""
        return b"".join(
            bytes((network.version, network.prefixlen)) + network.network_address.packed.ljust(16, b"\0")
            for network in self.networks
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class SniTunConfig:
    """Where the SniTun server is, and who may come through the tunnel."""

    #: Name or IP address of the SniTun server, alone: no scheme, no port, no brackets. The wirehawk
    #: server resolves a name without blocking.
    host: str
    port: int = 443
    #: Seconds for one ``connect()``: resolving, connecting and the handshake together.
    connect_timeout: float = 30.0
    #: ``None``: every caller is admitted. ``set_access_list()`` replaces it while the connector lives.
    access_list: AccessList | None = None

    def __post_init__(self) -> None:
        if not _is_host(self.host):
            raise ValueError(
                "SniTunConfig.host must be a host name of at most 253 characters (an internationalized name in "
                'its xn-- form) or an IP address, without a scheme, a port or brackets: "tunnel.example"; the '
                "port is SniTunConfig.port"
            )
        if isinstance(self.port, bool) or not isinstance(self.port, int) or not 1 <= self.port <= 65535:
            raise ValueError("SniTunConfig.port must be between 1 and 65535")
        timeout = self.connect_timeout
        if isinstance(timeout, bool) or not isinstance(timeout, int | float) or not 0.001 <= timeout <= _MAX_TIMEOUT:
            raise ValueError(f"SniTunConfig.connect_timeout must be between 0.001 and {_MAX_TIMEOUT:.0f} seconds")
        if self.access_list is not None and not isinstance(self.access_list, AccessList):
            raise TypeError("SniTunConfig.access_list must be an AccessList or None")


@dataclass(frozen=True, slots=True, kw_only=True)
class SniTunCredentials:
    """What the service that manages the SniTun server issued for one tunnel.

    The token is opaque to the connector. It names the cipher the server will
    use; the connector speaks ``aes-cbc`` and no other, so the token must have
    been issued for that. None of the three values appears in ``repr()``.
    """

    #: The Fernet token as received (it begins with ``gA``), at most 2048 bytes.
    token: bytes = field(repr=False)
    #: 32 bytes.
    aes_key: bytes = field(repr=False)
    #: 16 bytes.
    aes_iv: bytes = field(repr=False)
    #: 0, 1 or 2: the version the token was issued for.
    protocol_version: int = 0

    def __post_init__(self) -> None:
        for name, size in (("token", None), ("aes_key", 32), ("aes_iv", 16)):
            value = getattr(self, name)
            if not isinstance(value, bytes):
                raise TypeError(f"SniTunCredentials.{name} must be bytes, not {type(value).__name__}")
            if size is not None and len(value) != size:
                raise ValueError(f"SniTunCredentials.{name} must be {size} bytes, not {len(value)}")
        if not self.token.startswith(b"gA") or len(self.token) > 2048:
            raise ValueError("SniTunCredentials.token must be a Fernet token (it begins with gA) of at most 2048 bytes")
        if isinstance(self.protocol_version, bool) or self.protocol_version not in (0, 1, 2):
            raise ValueError("SniTunCredentials.protocol_version must be 0, 1 or 2")


@dataclass(frozen=True, slots=True, kw_only=True)
class SniTunStats:
    """Counters of a connector, over all its tunnels. ``channels_open`` is the number at this moment.

    A channel is one caller's connection through the tunnel.
    """

    channels_open: int
    channels_opened: int
    #: Refused by the access list, for want of an address (an IPv6 caller on protocol version 0 or 1),
    #: or because the tunnel had 1024 channels.
    refused_access: int
    #: Refused by the server's limits (``ServerLimits.max_connections``, ``max_connections_per_client``).
    refused_limit: int
    #: Refused because the caller's address is inside ``trusted_proxies`` or ``exempt_clients``, or is loopback.
    refused_address: int
    #: Refused because the listener was closing.
    refused_closing: int
    #: Bytes of the callers' connections, as the tunnel carried them (with TLS: records).
    bytes_received: int
    bytes_sent: int


class SniTunConnectFailure(StrEnum):
    """Why :meth:`connect` failed: :attr:`SniTunConnectError.reason`."""

    #: The server's name did not resolve.
    RESOLVE = "resolve"
    #: No TCP connection.
    CONNECT = "connect"
    #: Not connected and through the handshake within ``SniTunConfig.connect_timeout``.
    TIMEOUT = "timeout"
    #: The server closed the connection during the handshake: a token it cannot read, an expired one, or
    #: the wrong key. The protocol does not say which.
    REJECTED = "rejected"
    #: The server sent something the protocol forbids.
    PROTOCOL_ERROR = "protocol_error"
    #: ``disconnect()`` or ``close()`` was called, or the listener closed, while the attempt ran.
    STOPPED = "stopped"
    #: The server's crypto library failed, or the system had no memory for the tunnel.
    INTERNAL_ERROR = "internal_error"


class SniTunDisconnectReason(StrEnum):
    """Why a tunnel that was up ended: what :meth:`wait_disconnected` returns."""

    #: ``disconnect()`` or ``close()`` was called.
    STOPPED = "stopped"
    #: The listener was closed or the server stopped. The connector is closed with it.
    LISTENER_CLOSED = "listener_closed"
    #: The server closed the connection, or the connection failed.
    CONNECTION_LOST = "connection_lost"
    #: The server answered no ping, or took no data, for 90 seconds.
    PING_TIMEOUT = "ping_timeout"
    #: The server sent something the protocol forbids.
    PROTOCOL_ERROR = "protocol_error"
    #: The server's crypto library failed, or the system had no memory for the tunnel.
    INTERNAL_ERROR = "internal_error"


class SniTunConnectError(ConnectionError):
    """:meth:`connect` did not get a tunnel. :attr:`reason` says why."""

    def __init__(self, reason: SniTunConnectFailure, target: str) -> None:
        super().__init__(f"no SniTun tunnel to {target}: {reason.value}")
        self.reason = reason
        self._target = target

    def __reduce__(self) -> tuple[type[SniTunConnectError], tuple[SniTunConnectFailure, str]]:
        return type(self), (self.reason, self._target)


# snitun::errc, whose numbers are part of that library's API, and the two values of tunnel.hpp.
_STOPPED = 10
_CONNECT_FAILURES = {
    1: SniTunConnectFailure.RESOLVE,
    2: SniTunConnectFailure.CONNECT,
    3: SniTunConnectFailure.TIMEOUT,
    6: SniTunConnectFailure.REJECTED,
    9: SniTunConnectFailure.PROTOCOL_ERROR,
    _STOPPED: SniTunConnectFailure.STOPPED,
    _native.LISTENER_CLOSED: SniTunConnectFailure.STOPPED,
}
_DISCONNECT_REASONS = {
    7: SniTunDisconnectReason.CONNECTION_LOST,
    8: SniTunDisconnectReason.PING_TIMEOUT,
    9: SniTunDisconnectReason.PROTOCOL_ERROR,
    _STOPPED: SniTunDisconnectReason.STOPPED,
    _native.LISTENER_CLOSED: SniTunDisconnectReason.LISTENER_CLOSED,
}


class _Phase(IntEnum):
    IDLE = 0
    CONNECTING = 1
    CONNECTED = 2
    CLOSED = 3


class _State(NamedTuple):
    """What the native side tells (``whsnitun::State``). ``serial`` grows with every change."""

    serial: int
    phase: int
    attempt: int
    connect_error: int
    disconnects: int
    disconnect_reason: int


class SniTunConnector:
    """The common base of :class:`AsyncSniTunConnector` and :class:`SyncSniTunConnector`.

    It holds what does not depend on the form: the configuration and what can
    be read without waiting. Use it in annotations that take either form.
    """

    _WAKE_FD: ClassVar[bool] = False

    def __init__(self, listener: Listener, config: SniTunConfig) -> None:
        if type(self) is SniTunConnector:
            raise TypeError(
                "SniTunConnector is the common base of the two forms; use AsyncSniTunConnector (asyncio: "
                "await connector.connect(...)) or SyncSniTunConnector (blocking: connector.connect(...))"
            )
        if not isinstance(config, SniTunConfig):
            raise TypeError(f"config must be a SniTunConfig, not {type(config).__name__}")
        #: The adopted listener whose requests are the tunnel's (``request.listener is connector.listener``).
        self.listener = listener
        self.config = config
        self._target = f"{config.host}:{config.port}"
        self._pid = os.getpid()
        self._busy = False  # a connect() call has not returned yet
        self._stopping = 0  # the attempt that a connect() which was cancelled or interrupted asked to stop
        self._access_list: AccessList | None = None
        self._handle = _native.attach(listener.connector_host(), self._WAKE_FD)
        if config.access_list is not None:
            self.set_access_list(config.access_list)

    def __repr__(self) -> str:
        phase = _Phase(self._state().phase).name.lower() if self._mine() else "of another process"
        return f"<{type(self).__name__} {self._target} on {self.listener} {phase}>"

    def __del__(self) -> None:
        # A finalizer may run on any thread and at any time: it only says what was forgotten. The
        # native handle goes with this object and ends the tunnel and the attachment.
        try:
            if self._mine() and _native.state(self._handle)[1] != _Phase.CLOSED:
                warnings.warn(f"unclosed {self!r}", ResourceWarning, source=self, stacklevel=1)
        except Exception:  # a connector that was never made whole, or the interpreter is going
            pass

    def _mine(self) -> bool:
        """False in the child of a ``fork()``: the tunnel, the server and its threads are the parent's."""
        return os.getpid() == self._pid

    def _own(self) -> None:
        if not self._mine():
            raise RuntimeError(
                f"this {type(self).__name__} belongs to the process that made it: after a fork() the child "
                "makes a server, a listener and a connector of its own"
            )

    def _state(self) -> _State:
        self._own()
        return _State(*_native.state(self._handle))

    @property
    def connected(self) -> bool:
        """Whether a tunnel is up."""
        return self._state().phase == _Phase.CONNECTED

    @property
    def closed(self) -> bool:
        """Whether the connector is at its end: ``close()`` was called, or its listener has closed.

        In the child of a ``fork()`` it is: the tunnel stayed with the parent.
        """
        return not self._mine() or self._state().phase == _Phase.CLOSED

    @property
    def stats(self) -> SniTunStats:
        """A snapshot of the counters. It neither blocks nor waits."""
        self._own()
        values = _native.counters(self._handle)
        return SniTunStats(
            channels_open=values[0],
            channels_opened=values[1],
            refused_access=values[2],
            refused_limit=values[3],
            refused_address=values[4],
            refused_closing=values[5],
            bytes_received=values[6],
            bytes_sent=values[7],
        )

    @property
    def access_list(self) -> AccessList | None:
        """The list in force: ``SniTunConfig.access_list`` until :meth:`set_access_list` replaced it."""
        return self._access_list

    def set_access_list(self, access_list: AccessList | None) -> None:
        """Replace the whole access list. ``None``: every caller is admitted.

        It applies to callers that arrive from now on, in this tunnel and in
        every later one; a caller that was admitted stays. The same in both
        forms: the call hands the list to the server's I/O thread and does not
        wait.
        """
        self._own()
        if access_list is not None and not isinstance(access_list, AccessList):
            raise TypeError(f"access_list must be an AccessList or None, not {type(access_list).__name__}")
        if access_list is None:
            result = _native.set_access_list(self._handle, -1, b"")
        else:
            action = 0 if access_list.action is AccessListAction.ALLOW else 1
            result = _native.set_access_list(self._handle, action, access_list._packed())
        if result == _native.NO_MEMORY:
            raise MemoryError
        # On a closed connector there is nothing left to admit anyone to: the list is recorded all the same.
        self._access_list = access_list

    def _enter(self, credentials: SniTunCredentials) -> None:
        """``connect()`` begins: from here to its ``finally`` no other one may."""
        self._own()
        if not isinstance(credentials, SniTunCredentials):
            raise TypeError(f"credentials must be SniTunCredentials, not {type(credentials).__name__}")
        if self._busy:
            raise RuntimeError(f"{type(self).__name__}.connect() is already running")
        self._busy = True

    def _ending(self, state: _State) -> bool:
        """Whether the attempt that an earlier ``connect()`` asked to stop is still on its way out."""
        return state.attempt == self._stopping and state.phase in (_Phase.CONNECTING, _Phase.CONNECTED)

    def _begin(self, credentials: SniTunCredentials) -> int:
        """Start a connect attempt; its number."""
        result = _native.connect(
            self._handle,
            self.config.host,
            self.config.port,
            max(1, math.ceil(self.config.connect_timeout * 1000)),
            credentials.token,
            credentials.aes_key,
            credentials.aes_iv,
            credentials.protocol_version,
        )
        if result > 0:
            return result
        if result == _native.BUSY:
            raise RuntimeError(f"{type(self).__name__} is connected already: disconnect() first")
        if result == _native.CLOSED:
            raise RuntimeError(f"{type(self).__name__} is closed: its listener has closed, or close() was called")
        if result == _native.NO_MEMORY:
            raise MemoryError
        raise ValueError(f"the SniTun session refuses these credentials or {self._target}")  # pragma: no cover

    def _pending(self, state: _State, attempt: int) -> bool:
        return state.attempt == attempt and state.phase == _Phase.CONNECTING

    def _connect_result(self, state: _State) -> None:
        """Raise what the attempt that just ended failed with, if it failed."""
        if state.connect_error == 0:
            return  # the tunnel is up, or was up and is gone again: wait_disconnected() says why
        if state.connect_error == _native.NO_TLS:
            raise RuntimeError(
                f"listener {self.listener} does not end TLS: what a SniTun server forwards is the caller's TLS "
                "connection, so start the listener with AdoptedListenConfig(tls=...)"
            )
        reason = _CONNECT_FAILURES.get(state.connect_error, SniTunConnectFailure.INTERNAL_ERROR)
        raise SniTunConnectError(reason, self._target)

    def _stop(self, attempt: int) -> None:
        """Ask the I/O thread to end this attempt, or the tunnel that came of it, and no later one."""
        if _native.disconnect(self._handle, attempt) == _native.NO_MEMORY:
            raise MemoryError

    def _abandon(self, attempt: int) -> None:
        """``connect()`` was cancelled or interrupted: its attempt ends, and the next ``connect()`` waits for that."""
        self._stopping = attempt
        self._stop(attempt)

    def _live(self, state: _State, attempt: int) -> bool:
        """Whether the attempt or tunnel ``disconnect()`` saw is still there."""
        return state.attempt == attempt and state.phase in (_Phase.CONNECTING, _Phase.CONNECTED)

    def _last_disconnect(self, state: _State) -> SniTunDisconnectReason:
        return _DISCONNECT_REASONS.get(state.disconnect_reason, SniTunDisconnectReason.INTERNAL_ERROR)

    def _never_connected(self, state: _State) -> RuntimeError:
        if state.phase == _Phase.CLOSED:
            return RuntimeError(f"{type(self).__name__} is closed and never had a tunnel")
        return RuntimeError(f"{type(self).__name__} has had no tunnel yet: connect() first")


def _remaining(deadline: float | None) -> float | None:
    """Seconds until ``deadline``; ``TimeoutError`` when it has passed."""
    if deadline is None:
        return None
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError
    return left


def _deadline(timeout: float | None) -> float | None:
    if timeout is None:
        return None
    if isinstance(timeout, bool) or not isinstance(timeout, int | float) or not 0 <= timeout <= _MAX_TIMEOUT:
        raise ValueError(f"timeout must be None or between 0 and {_MAX_TIMEOUT:.0f} seconds")
    return time.monotonic() + timeout


def _wake(connector: weakref.ref[AsyncSniTunConnector]) -> None:
    """The loop's reader of the wake pipe. It holds the connector weakly: one that is dropped goes."""
    alive = connector()
    if alive is not None:
        alive._wake()


def _drop_reader(loop: asyncio.AbstractEventLoop, fd: int) -> None:
    if not loop.is_closed():
        loop.remove_reader(fd)
    os.close(fd)


class AsyncSniTunConnector(SniTunConnector):
    """The connector for ``asyncio`` code. It belongs to the event loop that first awaits one of its methods."""

    _WAKE_FD = True

    def __init__(self, listener: Listener, config: SniTunConfig) -> None:
        self._loop: asyncio.AbstractEventLoop | None = None
        self._fd = -1
        self._released = False  # close() was called here
        self._waiters: set[asyncio.Future[None]] = set()
        super().__init__(listener, config)

    def __del__(self) -> None:
        super().__del__()
        with contextlib.suppress(Exception):  # as in the base
            self._unwatch()

    def _watch(self) -> asyncio.AbstractEventLoop:
        self._own()
        loop = asyncio.get_running_loop()
        if self._loop is None and not self._released:
            # The native side writes a byte to a pipe with every change of its state, from the server's
            # I/O thread and without the GIL. A copy of the read end is this object's to close.
            self._fd = os.dup(_native.fileno(self._handle))
            loop.add_reader(self._fd, _wake, weakref.ref(self))
            self._loop = loop
        elif self._loop is not None and self._loop is not loop and not self._loop.is_closed():
            raise RuntimeError(
                f"this {type(self).__name__} belongs to another event loop: call it there "
                "(asyncio.run_coroutine_threadsafe() from another thread)"
            )
        return loop

    def _unwatch(self) -> None:
        fd, self._fd = getattr(self, "_fd", -1), -1
        loop = getattr(self, "_loop", None)
        if fd < 0 or not self._mine():  # in a fork's child the descriptor goes with the process
            return
        here = asyncio._get_running_loop() is loop
        if loop is None or loop.is_closed():
            os.close(fd)
        elif here:
            _drop_reader(loop, fd)
        else:
            # From a finalizer on another thread: the loop's reader is the loop's to remove.
            try:
                loop.call_soon_threadsafe(_drop_reader, loop, fd)
            except RuntimeError:  # closed meanwhile
                os.close(fd)

    def _wake(self) -> None:
        with contextlib.suppress(BlockingIOError):  # the loop said readable; a second byte says no more
            os.read(self._fd, 4096)
        self._release_waiters()

    def _release_waiters(self) -> None:
        waiters, self._waiters = self._waiters, set()
        for waiter in waiters:
            if not waiter.done():
                waiter.set_result(None)

    async def _changed(self, state: _State, deadline: float | None = None) -> _State:
        """The state once it is no longer ``state``."""
        loop = self._watch()
        while True:
            now = self._state()
            if now.serial != state.serial:
                return now
            if self._fd < 0:  # pragma: no cover - close() changes the state, so nobody waits after it
                raise RuntimeError(f"{type(self).__name__} is closed")
            waiter: asyncio.Future[None] = loop.create_future()
            self._waiters.add(waiter)
            try:
                async with asyncio.timeout(_remaining(deadline)):
                    await waiter
            finally:
                self._waiters.discard(waiter)

    async def connect(self, credentials: SniTunCredentials) -> None:
        """Connect to the SniTun server and bring the tunnel up.

        :class:`SniTunConnectError` if there is no tunnel in the end;
        ``RuntimeError`` while a tunnel is up or another ``connect()`` runs, on
        a closed connector, and for a listener without TLS. Cancelling the call
        ends the attempt, and a ``connect()`` that follows waits until it has
        ended.

        The protocol has no message that says "accepted". A server that drops
        the tunnel right after the handshake, as one does for a wrong key, may
        therefore be seen here as a failed attempt (``REJECTED``) or as a tunnel
        that came up and was lost at once: :meth:`wait_disconnected` then
        returns ``CONNECTION_LOST`` without waiting.
        """
        self._watch()
        self._enter(credentials)
        try:
            state = self._state()
            while self._ending(state):
                state = await self._changed(state)
            attempt = self._begin(credentials)
            try:
                state = self._state()
                while self._pending(state, attempt):
                    state = await self._changed(state)
            except BaseException:
                self._abandon(attempt)
                raise
        finally:
            self._busy = False
        self._connect_result(state)

    async def disconnect(self) -> None:
        """End the tunnel at once, with every caller's connection in it. Nothing happens without a tunnel.

        A ``connect()`` that runs meanwhile fails with ``STOPPED``. Open
        requests are cut: to let them finish, stop the listener with a grace
        period instead, which ends the connector with it.

        It returns when the tunnel or the attempt it found is over, whatever
        another task connects next.
        """
        self._watch()
        state = self._state()
        seen = state.attempt
        if self._live(state, seen):
            self._stop(seen)
        while self._live(state, seen):
            state = await self._changed(state)

    async def wait_disconnected(self, timeout: float | None = None) -> SniTunDisconnectReason:
        """Wait until the tunnel is down, and say why it ended.

        Without a tunnel it returns the reason of the last one at once.
        ``RuntimeError`` if there never was one; ``TimeoutError`` after
        ``timeout`` seconds. Any number of callers may wait, and cancelling one
        does not disconnect.
        """
        self._watch()
        deadline = _deadline(timeout)
        state = self._state()
        if state.phase == _Phase.CONNECTED:
            seen = state.disconnects
            while state.disconnects == seen:
                state = await self._changed(state, deadline)
        elif state.disconnects == 0:
            raise self._never_connected(state)
        return self._last_disconnect(state)

    async def close(self) -> None:
        """End the tunnel as :meth:`disconnect` does and give up the listener. Any number of times.

        A closed connector cannot connect again: make a new one. The listener
        stays the application's to stop.
        """
        if not self._mine():
            return  # the child of a fork() has nothing to end: the tunnel is the parent's
        if self._loop is not None:
            self._watch()  # only on its loop: the waiters and the reader below are that loop's
        _native.close(self._handle)
        self._released = True
        self._release_waiters()
        self._unwatch()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        await self.close()


class SyncSniTunConnector(SniTunConnector):
    """The connector for blocking code. Its methods may be called from any thread."""

    def __init__(self, listener: Listener, config: SniTunConfig) -> None:
        self._lock = threading.Lock()
        super().__init__(listener, config)

    def _changed(self, state: _State, deadline: float | None = None) -> _State:
        """The state once it is no longer ``state``."""
        # Only Python's main thread handles signals: there the native wait is cut into pieces, so that
        # Ctrl-C ends it.
        main = threading.current_thread() is threading.main_thread()
        while True:
            left = _remaining(deadline)
            _native.wait(self._handle, state.serial, -1 if left is None else math.ceil(left * 1000), main)
            now = self._state()
            if now.serial != state.serial:
                return now

    def connect(self, credentials: SniTunCredentials) -> None:
        """Connect to the SniTun server and bring the tunnel up.

        :class:`SniTunConnectError` if there is no tunnel in the end;
        ``RuntimeError`` while a tunnel is up or another ``connect()`` runs, on
        a closed connector, and for a listener without TLS. An exception that
        interrupts the call (``KeyboardInterrupt``) ends the attempt, and a
        ``connect()`` that follows waits until it has ended.

        The protocol has no message that says "accepted". A server that drops
        the tunnel right after the handshake, as one does for a wrong key, may
        therefore be seen here as a failed attempt (``REJECTED``) or as a tunnel
        that came up and was lost at once: :meth:`wait_disconnected` then
        returns ``CONNECTION_LOST`` without waiting.
        """
        with self._lock:
            self._enter(credentials)
        try:
            state = self._state()
            while self._ending(state):
                state = self._changed(state)
            attempt = self._begin(credentials)
            try:
                state = self._state()
                while self._pending(state, attempt):
                    state = self._changed(state)
            except BaseException:
                self._abandon(attempt)
                raise
        finally:
            self._busy = False
        self._connect_result(state)

    def disconnect(self) -> None:
        """End the tunnel at once, with every caller's connection in it. Nothing happens without a tunnel.

        A ``connect()`` that runs meanwhile fails with ``STOPPED``. Open
        requests are cut: to let them finish, stop the listener with a grace
        period instead, which ends the connector with it.

        It returns when the tunnel or the attempt it found is over, whatever
        another thread connects next.
        """
        state = self._state()
        seen = state.attempt
        if self._live(state, seen):
            self._stop(seen)
        while self._live(state, seen):
            state = self._changed(state)

    def wait_disconnected(self, timeout: float | None = None) -> SniTunDisconnectReason:
        """Wait until the tunnel is down, and say why it ended.

        Without a tunnel it returns the reason of the last one at once.
        ``RuntimeError`` if there never was one; ``TimeoutError`` after
        ``timeout`` seconds. Any number of threads may wait.
        """
        deadline = _deadline(timeout)
        state = self._state()
        if state.phase == _Phase.CONNECTED:
            seen = state.disconnects
            while state.disconnects == seen:
                state = self._changed(state, deadline)
        elif state.disconnects == 0:
            raise self._never_connected(state)
        return self._last_disconnect(state)

    def close(self) -> None:
        """End the tunnel as :meth:`disconnect` does and give up the listener. Any number of times.

        A closed connector cannot connect again: make a new one. The listener
        stays the application's to stop.
        """
        if not self._mine():
            return  # the child of a fork() has nothing to end: the tunnel is the parent's
        _native.close(self._handle)

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        self.close()
