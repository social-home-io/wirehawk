"""The API of ``wirehawk.plugins.snitun`` that needs no SniTun server: configuration, errors, the end.

Both forms and both execution modes, through the rig of ``snitun_testing.py``.
``test_snitun_connector.py`` has the tunnel itself.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import signal
import socket
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import FrozenInstanceError
from ipaddress import ip_network

import pytest
from snitun_testing import DEADLINE, Rig, wait_until
from wirehawk.plugins import snitun
from wirehawk.plugins.snitun import (
    AccessList,
    AccessListAction,
    AsyncSniTunConnector,
    SniTunConfig,
    SniTunConnectError,
    SniTunConnectFailure,
    SniTunConnector,
    SniTunCredentials,
    SniTunDisconnectReason,
    SniTunStats,
    SyncSniTunConnector,
    _connector,
)
from wirehawk.web.listener import IP_LISTENER

CREDENTIALS = SniTunCredentials(token=b"gA" + b"x" * 98, aes_key=b"k" * 32, aes_iv=b"i" * 16, protocol_version=1)


def test_public_names() -> None:
    assert sorted(snitun.__all__) == [
        "AccessList",
        "AccessListAction",
        "AsyncSniTunConnector",
        "SniTunConfig",
        "SniTunConnectError",
        "SniTunConnectFailure",
        "SniTunConnector",
        "SniTunCredentials",
        "SniTunDisconnectReason",
        "SniTunStats",
        "SyncSniTunConnector",
    ]
    # One class per form, with the same public methods, and a base that has none of them.
    public = {name for name in vars(AsyncSniTunConnector) if not name.startswith("_")}
    assert public == {name for name in vars(SyncSniTunConnector) if not name.startswith("_")}
    assert public == {"connect", "disconnect", "wait_disconnected", "close"}
    assert not public & set(vars(SniTunConnector))
    for name in public:
        assert asyncio.iscoroutinefunction(getattr(AsyncSniTunConnector, name))
        assert not asyncio.iscoroutinefunction(getattr(SyncSniTunConnector, name))
    for member in (*SniTunConnectFailure, *SniTunDisconnectReason, *AccessListAction):
        assert member.name == member.value.upper()


def test_configuration_is_checked() -> None:
    config = SniTunConfig(host="tunnel.example")
    assert (config.port, config.connect_timeout, config.access_list) == (443, 30.0, None)
    with pytest.raises(FrozenInstanceError):
        config.port = 1  # type: ignore[misc]
    with pytest.raises(TypeError):
        SniTunConfig("tunnel.example")  # type: ignore[call-arg]
    for bad in (
        {"host": ""},
        {"host": "x" * 254},
        {"host": b"tunnel.example"},
        {"host": "tunnel\0.example"},
        {"host": "t\u00fcnnel.example"},
        {"host": "h", "port": 0},
        {"host": "h", "port": 65536},
        {"host": "h", "port": True},
        {"host": "h", "connect_timeout": 0},
        {"host": "h", "connect_timeout": float("nan")},
        {"host": "h", "connect_timeout": float("inf")},
        {"host": "h", "connect_timeout": "3"},
    ):
        with pytest.raises(ValueError, match="SniTunConfig"):
            SniTunConfig(**bad)
    with pytest.raises(TypeError, match="AccessList or None"):
        SniTunConfig(host="h", access_list=("10.0.0.0/8",))  # type: ignore[arg-type]

    assert AccessList() == AccessList(action=AccessListAction.ALLOW, networks=())
    with pytest.raises(TypeError, match="AccessListAction"):
        AccessList(action="allow")  # type: ignore[arg-type]
    for networks in (["10.0.0.0/8"], ("10.0.0.0/8",), [ip_network("10.0.0.0/8")]):
        with pytest.raises(TypeError, match="ip_network"):
            AccessList(networks=networks)  # type: ignore[arg-type]
    packed = AccessList(networks=(ip_network("10.1.0.0/16"), ip_network("2001:db8::/32")))._packed()
    assert packed == bytes([4, 16, 10, 1]) + bytes(14) + bytes([6, 32, 0x20, 0x01, 0x0D, 0xB8]) + bytes(12)


def test_credentials_are_checked_and_never_shown() -> None:
    assert repr(CREDENTIALS) == "SniTunCredentials(protocol_version=1)"
    assert SniTunCredentials(token=b"gA", aes_key=bytes(32), aes_iv=bytes(16)).protocol_version == 0
    good = {"token": b"gAAAA", "aes_key": bytes(32), "aes_iv": bytes(16)}
    for name, value, error in (
        ("token", "gAAAA", TypeError),
        ("token", b"hAAAA", ValueError),
        ("token", b"gA" + bytes(2047), ValueError),
        ("aes_key", bytes(31), ValueError),
        ("aes_key", bytearray(32), TypeError),
        ("aes_iv", bytes(17), ValueError),
        ("protocol_version", 3, ValueError),
        ("protocol_version", -1, ValueError),
        ("protocol_version", True, ValueError),
    ):
        with pytest.raises(error, match=f"SniTunCredentials.{name}"):
            SniTunCredentials(**{**good, name: value})  # type: ignore[arg-type]


def test_the_base_is_not_a_connector(rig: Callable[..., Rig]) -> None:
    server = rig()
    with pytest.raises(TypeError, match=r"AsyncSniTunConnector .* or SyncSniTunConnector"):
        SniTunConnector(server.listener, SniTunConfig(host="h"))
    with pytest.raises(TypeError, match="SniTunConfig"):
        server.form(server.listener, {"host": "h"})
    # Only the Listener of a running adopted listener has a connector host.
    with pytest.raises(RuntimeError, match="not a running adopted listener"):
        server.form(IP_LISTENER, SniTunConfig(host="h"))


def test_a_new_connector(rig: Callable[..., Rig]) -> None:
    server = rig()
    allowed = AccessList(networks=(ip_network("192.0.2.0/24"),))
    connector = server.connector(host="127.0.0.1", port=9, access_list=allowed)
    assert isinstance(connector, server.form) and isinstance(connector, SniTunConnector)
    assert (connector.listener, connector.config.port, connector.access_list) == (server.listener, 9, allowed)
    assert (connector.connected, connector.closed) == (False, False)
    assert connector.stats == SniTunStats(
        channels_open=0,
        channels_opened=0,
        refused_access=0,
        refused_limit=0,
        refused_address=0,
        refused_closing=0,
        bytes_received=0,
        bytes_sent=0,
    )
    assert repr(connector) == f"<{server.form.__name__} 127.0.0.1:9 on adopted:tunnel idle>"
    with pytest.raises(RuntimeError, match="no tunnel yet"):
        server.call(connector, "wait_disconnected")
    server.call(connector, "disconnect")  # nothing to do
    with pytest.raises(TypeError, match="AccessList or None"):
        connector.set_access_list(["192.0.2.0/24"])  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="SniTunCredentials"):
        server.call(connector, "connect", (b"gA", bytes(32), bytes(16)))
    for timeout in (-1, float("nan"), "1", True):
        with pytest.raises(ValueError, match="timeout"):
            server.call(connector, "wait_disconnected", timeout)

    server.call(connector, "close")
    server.call(connector, "close")
    assert (connector.connected, connector.closed) == (False, True)
    assert repr(connector).endswith("closed>")
    with pytest.raises(RuntimeError, match="is closed"):
        server.call(connector, "connect", CREDENTIALS)
    server.call(connector, "disconnect")
    connector.set_access_list(None)
    assert connector.access_list is None


def test_several_connectors_and_listeners(rig: Callable[..., Rig]) -> None:
    server = rig()
    other = server.start_listener("other")
    connectors = [server.connector(host="127.0.0.1", port=9, listener=listener) for listener in (None, None, other)]
    assert [c.listener for c in connectors] == [server.listener, server.listener, other]
    # Stopping a listener closes its connectors and no others.
    server.stop_listener(other)
    assert wait_until(lambda: connectors[2].closed)
    assert not connectors[0].closed and not connectors[1].closed
    with pytest.raises(RuntimeError, match="not a running adopted listener"):
        server.connector(host="127.0.0.1", port=9, listener=other)
    server.stop_server()
    assert wait_until(lambda: connectors[0].closed and connectors[1].closed)
    with pytest.raises(RuntimeError, match="no tunnel yet"):
        server.call(connectors[0], "wait_disconnected")


def test_context_manager(rig: Callable[..., Rig]) -> None:
    server = rig()
    connector = server.connector(host="127.0.0.1", port=9)
    if isinstance(connector, SyncSniTunConnector):
        with connector as entered:
            assert entered is connector and not connector.closed
    else:

        async def use() -> None:
            assert isinstance(connector, AsyncSniTunConnector)
            async with connector as entered:
                assert entered is connector and not connector.closed

        server.submit(use()).result(DEADLINE)
    assert connector.closed


def test_a_listener_without_tls_is_refused(rig: Callable[..., Rig]) -> None:
    server = rig()
    plain = server.start_listener("plain", tls=False)
    connector = server.connector(host="127.0.0.1", port=9, listener=plain)
    with pytest.raises(RuntimeError, match=r"adopted:plain does not end TLS.*AdoptedListenConfig\(tls="):
        server.call(connector, "connect", CREDENTIALS)
    assert not connector.connected and not connector.closed


@pytest.fixture
def mute() -> Iterator[socket.socket]:
    """A TCP server that takes connections and says nothing: no SniTun server, but something to wait for."""
    listening = socket.create_server(("127.0.0.1", 0))
    listening.settimeout(0.02)  # closing a socket does not wake an accept() on it
    accepted: list[socket.socket] = []
    done = threading.Event()

    def accept() -> None:
        while not done.is_set():
            with contextlib.suppress(OSError):
                accepted.append(listening.accept()[0])

    thread = threading.Thread(target=accept, daemon=True)
    thread.start()
    yield listening
    done.set()
    thread.join(DEADLINE)
    listening.close()
    for sock in accepted:
        sock.close()


def failure(server: Rig, connector: SniTunConnector) -> SniTunConnectFailure:
    with pytest.raises(SniTunConnectError) as failed:
        server.call(connector, "connect", CREDENTIALS)
    assert not connector.connected and not connector.closed
    return failed.value.reason


def test_connect_failures(rig: Callable[..., Rig], mute: socket.socket) -> None:
    server = rig()
    free = socket.create_server(("127.0.0.1", 0))
    port = free.getsockname()[1]
    free.close()
    refusing = server.connector(host="127.0.0.1", port=port)
    assert failure(server, refusing) is SniTunConnectFailure.CONNECT
    assert failure(server, refusing) is SniTunConnectFailure.CONNECT  # and again: nothing is left of an attempt

    # One limit for resolving, connecting and the handshake together.
    silent = server.connector(host="127.0.0.1", port=mute.getsockname()[1], connect_timeout=0.3)
    started = time.monotonic()
    assert failure(server, silent) is SniTunConnectFailure.TIMEOUT
    assert 0.25 <= time.monotonic() - started < 5

    unknown = server.connector(host="no-such-host.invalid", port=443, connect_timeout=5)
    assert failure(server, unknown) in (SniTunConnectFailure.RESOLVE, SniTunConnectFailure.TIMEOUT)
    with pytest.raises(RuntimeError, match="no tunnel yet"):
        server.call(unknown, "wait_disconnected")


def test_one_connect_at_a_time_and_disconnect_ends_it(rig: Callable[..., Rig], mute: socket.socket) -> None:
    server = rig()
    connector = server.connector(host="127.0.0.1", port=mute.getsockname()[1])
    pending = server.begin(connector, "connect", CREDENTIALS)
    assert wait_until(lambda: "connecting" in repr(connector))
    with pytest.raises(RuntimeError, match="already running"):
        server.call(connector, "connect", CREDENTIALS)
    assert not connector.connected
    server.call(connector, "disconnect")
    with pytest.raises(SniTunConnectError) as failed:
        pending()
    assert failed.value.reason is SniTunConnectFailure.STOPPED
    assert "idle" in repr(connector)

    # close() and a stop of the listener end an attempt in the same way.
    for end in ("close", "stop_listener"):
        listener = server.start_listener(end)
        connector = server.connector(host="127.0.0.1", port=mute.getsockname()[1], listener=listener)
        pending = server.begin(connector, "connect", CREDENTIALS)
        assert wait_until(lambda c=connector: "connecting" in repr(c))
        if end == "close":
            server.call(connector, "close")
        else:
            server.stop_listener(listener)
        with pytest.raises(SniTunConnectError) as failed:
            pending()
        assert failed.value.reason is SniTunConnectFailure.STOPPED
        assert connector.closed


def test_cancelling_connect_ends_the_attempt(rig: Callable[..., Rig], mute: socket.socket) -> None:
    server = rig()
    connector = server.connector(host="127.0.0.1", port=mute.getsockname()[1])
    if not isinstance(connector, AsyncSniTunConnector):
        pytest.skip("cancellation is asyncio's; a blocking connect() ends with disconnect() from another thread")

    async def cancel() -> None:
        task = asyncio.ensure_future(connector.connect(CREDENTIALS))
        await asyncio.sleep(0.05)
        assert "connecting" in repr(connector)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    server.submit(cancel()).result(DEADLINE)
    assert wait_until(lambda: "idle" in repr(connector))
    with pytest.raises(SniTunConnectError):  # the attempt is over: a new one may start
        server.call(
            server.connector(host="127.0.0.1", port=mute.getsockname()[1], connect_timeout=0.1), "connect", CREDENTIALS
        )


def test_an_exception_in_a_blocking_connect_ends_the_attempt(
    rig: Callable[..., Rig], mute: socket.socket, monkeypatch: pytest.MonkeyPatch
) -> None:
    """What Ctrl-C does to a blocking ``connect()``: the attempt does not go on behind the caller's back."""
    server = rig()
    connector = server.connector(host="127.0.0.1", port=mute.getsockname()[1])
    if not isinstance(connector, SyncSniTunConnector):
        pytest.skip("an awaited connect() is cancelled: test_cancelling_connect_ends_the_attempt")

    class Interrupt(BaseException):
        pass

    def interrupted(*args: object) -> None:
        raise Interrupt

    native = _connector._native
    with monkeypatch.context() as patch:
        patch.setattr(native, "wait", interrupted)
        with pytest.raises(Interrupt):
            connector.connect(CREDENTIALS)
    assert wait_until(lambda: "idle" in repr(connector))
    pending = server.begin(connector, "connect", CREDENTIALS)  # the attempt is over: a new one may start
    assert wait_until(lambda: "connecting" in repr(connector))
    connector.disconnect()
    with pytest.raises(SniTunConnectError):
        pending()


def test_no_memory_is_a_memory_error(
    rig: Callable[..., Rig], mute: socket.socket, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = rig()
    connector = server.connector(host="127.0.0.1", port=mute.getsockname()[1])
    native = _connector._native
    with monkeypatch.context() as patch:
        patch.setattr(native, "set_access_list", lambda *args: native.NO_MEMORY)
        patch.setattr(native, "connect", lambda *args: native.NO_MEMORY)
        with pytest.raises(MemoryError):
            connector.set_access_list(AccessList())
        assert connector.access_list is None
        with pytest.raises(MemoryError):
            server.call(connector, "connect", CREDENTIALS)
    pending = server.begin(connector, "connect", CREDENTIALS)  # neither left anything behind
    assert wait_until(lambda: "connecting" in repr(connector))
    with monkeypatch.context() as patch:
        patch.setattr(native, "disconnect", lambda *args: native.NO_MEMORY)
        with pytest.raises(MemoryError):
            server.call(connector, "disconnect")
    server.call(connector, "disconnect")
    with pytest.raises(SniTunConnectError):
        pending()


def test_an_async_connector_belongs_to_one_loop(rig: Callable[..., Rig]) -> None:
    server = rig()
    connector = server.connector(host="127.0.0.1", port=9)
    if not isinstance(connector, AsyncSniTunConnector):
        pytest.skip("the blocking form has no loop")
    server.call(connector, "disconnect")  # binds it to the rig's loop

    async def elsewhere() -> None:
        with pytest.raises(RuntimeError, match="another event loop"):
            await connector.connect(CREDENTIALS)

    asyncio.run(elsewhere())


@pytest.mark.filterwarnings("ignore:This process .* is multi-threaded:DeprecationWarning")
def test_a_forked_child_has_no_connector(rig: Callable[..., Rig]) -> None:
    if not hasattr(os, "fork"):
        pytest.skip("needs fork()")
    server = rig()
    connector = server.connector(host="127.0.0.1", port=9)
    read, write = os.pipe()
    pid = os.fork()
    if pid == 0:
        # The child: report and leave without running the parent's cleanup.
        try:
            seen = []
            for use in (lambda: connector.connected, lambda: connector.stats, lambda: connector.set_access_list(None)):
                try:
                    use()
                    seen.append("ok")
                except RuntimeError as exc:
                    seen.append("fork" if "fork()" in str(exc) else str(exc))
            os.write(write, ",".join(seen).encode())
        finally:
            os._exit(0)
    os.close(write)
    try:
        # The child gets less time than the test: it must be gone before the test's timeout.
        deadline = time.monotonic() + 5
        while os.waitpid(pid, os.WNOHANG) == (0, 0):
            if time.monotonic() >= deadline:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
                pytest.fail("the child did not end")
            time.sleep(0.01)
        assert os.read(read, 100) == b"fork,fork,fork"
    finally:
        os.close(read)
    assert not connector.closed  # the parent's is untouched
