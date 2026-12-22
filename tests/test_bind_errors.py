"""A failed bind raises BindError: an OSError with errno and strerror, and a WirehawkError (both server forms)."""

from __future__ import annotations

import errno
import os
import socket
from collections.abc import Iterator

import pytest
from wirehawk import BindError, InvalidRequestError, WirehawkError
from wirehawk.web import (
    Application,
    AsyncServer,
    ExecutionConfig,
    ExecutionMode,
    ListenConfig,
    ServerConfig,
    SyncServer,
    run_app,
)

MODES = [ExecutionMode.AUTO, ExecutionMode.THREADED]


@pytest.fixture
def busy_port() -> Iterator[int]:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        yield s.getsockname()[1]


def _config(host: str, port: int, mode: ExecutionMode = ExecutionMode.AUTO) -> ServerConfig:
    return ServerConfig(listen=(ListenConfig(host=host, port=port),), execution=ExecutionConfig(mode=mode))


def _check(exc: OSError, code: int, where: str) -> None:
    assert type(exc) is BindError
    assert isinstance(exc, WirehawkError)
    assert not isinstance(exc, ValueError)
    assert exc.errno == code
    assert exc.strerror == f"bind {where}: {os.strerror(code)}"


@pytest.mark.parametrize("mode", MODES)
async def test_async_server_port_in_use(busy_port: int, mode: ExecutionMode) -> None:
    server = AsyncServer(Application(), _config("127.0.0.1", busy_port, mode))
    with pytest.raises(OSError) as info:
        await server.start()
    _check(info.value, errno.EADDRINUSE, f"127.0.0.1:{busy_port}")
    assert not server.running


@pytest.mark.parametrize("mode", MODES)
def test_sync_server_port_in_use(busy_port: int, mode: ExecutionMode) -> None:
    server = SyncServer(Application(), _config("127.0.0.1", busy_port, mode))
    with pytest.raises(OSError) as info:
        server.start()
    _check(info.value, errno.EADDRINUSE, f"127.0.0.1:{busy_port}")
    assert not server.running


def test_run_app_port_in_use(busy_port: int) -> None:
    with pytest.raises(OSError) as info:
        run_app(Application(), port=busy_port)
    _check(info.value, errno.EADDRINUSE, f"127.0.0.1:{busy_port}")


def test_errno_tells_the_causes_apart() -> None:
    server = SyncServer(Application(), _config("192.0.2.1", 0))  # TEST-NET-1: not an address of this host
    with pytest.raises(OSError) as info:
        server.start()
    _check(info.value, errno.EADDRNOTAVAIL, "192.0.2.1:0")


def test_server_starts_once_the_port_is_free() -> None:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        port = s.getsockname()[1]
        server = SyncServer(Application(), _config("127.0.0.1", port))
        with pytest.raises(BindError):
            server.start()
    server.start()
    try:
        assert server.addresses[0].port == port
    finally:
        server.stop()


def test_unresolvable_host_stays_a_configuration_error() -> None:
    server = SyncServer(Application(), _config("no such host", 0))
    with pytest.raises(InvalidRequestError, match="cannot resolve listen host"):
        server.start()
