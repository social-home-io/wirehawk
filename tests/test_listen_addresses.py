"""``ListenConfig.host``: every address of a name, all interfaces, ``ipv6_only``; both server forms."""

from __future__ import annotations

import errno
import logging
import shutil
import socket
import ssl
from collections.abc import Iterator
from contextlib import ExitStack, closing, contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from wirehawk import BindError, InvalidRequestError, TransportError, _core
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient, Timeout
from wirehawk.tls import TLSConfig
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncServer,
    ExecutionConfig,
    ExecutionMode,
    ListenConfig,
    Response,
    ServerConfig,
    SyncRequest,
    SyncServer,
)


def _has_ipv6() -> bool:
    try:
        with socket.socket(socket.AF_INET6) as s:
            s.bind(("::1", 0))
    except OSError:
        return False
    return True


needs_ipv6 = pytest.mark.skipif(not _has_ipv6(), reason="this machine has no IPv6 loopback address")
MODES = [ExecutionMode.AUTO, ExecutionMode.THREADED]
MISSING = "192.0.2.1"  # TEST-NET-1: not an address of this machine


@pytest.fixture
def names(monkeypatch: pytest.MonkeyPatch) -> Iterator[dict[str, list[str]]]:
    """Addresses of host names, for the server only."""
    table: dict[str, list[str]] = {}
    real = socket.getaddrinfo

    def getaddrinfo(host: Any, port: Any, family: int = 0, type: int = 0, *args: Any, **kwargs: Any) -> Any:
        if host not in table:
            return real(host, port, family, type, *args, **kwargs)
        found = [a for a in table[host] if not family or (family == socket.AF_INET6) == (":" in a)]
        if not found:
            raise socket.gaierror(socket.EAI_NONAME, "no address")
        return [(socket.AF_INET6 if ":" in a else socket.AF_INET, type, 6, "", (a, 0)) for a in found]

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    yield table


def make_app(mode: ExecutionMode = ExecutionMode.AUTO) -> Application:
    app = Application()
    if mode is ExecutionMode.AUTO:

        @app.get("/")
        async def index(request: AsyncRequest) -> Response:
            assert request.remote_address is not None
            return Response(text=request.remote_address.host)
    else:

        @app.get("/")
        def sync_index(request: SyncRequest) -> Response:
            assert request.remote_address is not None
            return Response(text=request.remote_address.host)

    return app


def config(*listen: ListenConfig, mode: ExecutionMode = ExecutionMode.AUTO) -> ServerConfig:
    return ServerConfig(listen=listen, execution=ExecutionConfig(mode=mode))


@contextmanager
def running(cfg: ServerConfig) -> Iterator[SyncServer]:
    server = SyncServer(make_app(cfg.execution.mode), cfg)
    server.start()
    try:
        yield server
    finally:
        server.stop()


def accepts(address: str, port: int) -> bool:
    try:
        socket.create_connection((address, port), timeout=5).close()
    except OSError:
        return False
    return True


@contextmanager
def reserved_ipv4_port() -> Iterator[int]:
    """A port nothing listens on over IPv4: no parallel test can take it, nor can a server bind it.

    Over IPv6 it may be taken: start the server through ``retry_port_in_use``.
    """
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        yield s.getsockname()[1]


@contextmanager
def reserved_ipv4_quic_port() -> Iterator[int]:
    """The same for TCP and UDP: a server that starts on this port left IPv4 alone for both."""
    for _ in range(16):
        with reserved_ipv4_port() as port, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            try:
                udp.bind(("127.0.0.1", port))
            except OSError:  # another test has it
                continue
            yield port
            return
    raise AssertionError("no port that is free for TCP and UDP")


@needs_ipv6
@pytest.mark.parametrize("mode", MODES)
def test_sync_server_binds_every_address_of_a_name(names, mode: ExecutionMode) -> None:
    names["both.test"] = ["::1", "127.0.0.1", "::1"]
    with running(config(ListenConfig(host="both.test", port=0), mode=mode)) as server:
        (address,) = server.addresses
        assert address.host == "both.test"
        with SyncClient(config=ClientConfig(trust_env=False)) as client:
            assert client.get(f"http://127.0.0.1:{address.port}/").text == "127.0.0.1"
            assert client.get(f"http://[::1]:{address.port}/").text == "::1"
    assert not accepts("127.0.0.1", address.port)
    assert not accepts("::1", address.port)


@needs_ipv6
@pytest.mark.parametrize("mode", MODES)
async def test_async_server_binds_every_address_of_a_name(names, mode: ExecutionMode) -> None:
    names["both.test"] = ["::1", "127.0.0.1"]
    server = AsyncServer(make_app(mode), config(ListenConfig(host="both.test", port=0), mode=mode))
    await server.start()
    try:
        port = server.addresses[0].port
        async with AsyncClient(config=ClientConfig(trust_env=False)) as client:
            assert (await client.get(f"http://127.0.0.1:{port}/")).text == "127.0.0.1"
            assert (await client.get(f"http://[::1]:{port}/")).text == "::1"
    finally:
        await server.stop()


def test_localhost_takes_every_address_it_resolves_to() -> None:
    found = {info[4][0] for info in socket.getaddrinfo("localhost", None, type=socket.SOCK_STREAM)}
    with running(config(ListenConfig(host="localhost", port=0))) as server:
        for address in found - (set() if _has_ipv6() else {"::1"}):
            assert accepts(str(address), server.addresses[0].port), address


def test_an_address_the_machine_lacks_is_skipped(names, caplog: pytest.LogCaptureFixture) -> None:
    names["partly.test"] = [MISSING, "127.0.0.1"]
    with (
        caplog.at_level(logging.WARNING, "wirehawk.web"),
        running(config(ListenConfig(host="partly.test", port=0))) as server,
    ):
        assert accepts("127.0.0.1", server.addresses[0].port)
    assert [r.getMessage() for r in caplog.records] == [
        f"not listening on {MISSING} (partly.test): this machine does not have the address"
    ]


def test_no_address_left_is_an_error(names) -> None:
    names["gone.test"] = [MISSING, "192.0.2.2"]
    with pytest.raises(BindError) as info:
        SyncServer(make_app(), config(ListenConfig(host="gone.test", port=0))).start()
    assert info.value.errno == errno.EADDRNOTAVAIL


@needs_ipv6
def test_a_busy_address_fails_the_start_and_frees_the_others(retry_port_in_use, names) -> None:
    names["both.test"] = ["::1", "127.0.0.1"]

    def setup(stack: ExitStack) -> tuple[int, BindError]:
        port = stack.enter_context(closing(socket.create_server(("127.0.0.1", 0)))).getsockname()[1]
        server = SyncServer(make_app(), config(ListenConfig(host="both.test", port=port)))
        stack.callback(server.stop)
        with pytest.raises(BindError) as info:
            server.start()
        if f"bind ::1:{port}" in str(info.value):  # a parallel test has the port there
            raise info.value
        return port, info.value

    with retry_port_in_use(setup) as (port, error):
        assert f"bind 127.0.0.1:{port}" in str(error)
        assert error.errno == errno.EADDRINUSE
        assert not accepts("::1", port)


@needs_ipv6
@pytest.mark.parametrize(("host", "ipv4_client"), [("", "127.0.0.1"), ("::", "::ffff:127.0.0.1")])
def test_all_interfaces(host: str, ipv4_client: str) -> None:
    with running(config(ListenConfig(host=host, port=0))) as server:
        (address,) = server.addresses
        assert address.url == f"http://[::]:{address.port}"
        with SyncClient(config=ClientConfig(trust_env=False)) as client:
            assert client.get(f"http://127.0.0.1:{address.port}/").text == ipv4_client
            assert client.get(f"http://[::1]:{address.port}/").text == "::1"


@needs_ipv6
@pytest.mark.parametrize("host", ["", "::"])
def test_ipv6_only_wildcard(retry_port_in_use, host: str) -> None:
    def setup(stack: ExitStack) -> int:
        port = stack.enter_context(reserved_ipv4_port())
        stack.enter_context(running(config(ListenConfig(host=host, port=port, ipv6_only=True))))
        return port

    with retry_port_in_use(setup) as port:
        assert accepts("::1", port)
        assert not accepts("127.0.0.1", port)


@needs_ipv6
@pytest.mark.parametrize("ipv6_only", [True, False])
def test_ipv6_only_covers_http3(retry_port_in_use, pki, ipv6_only: bool) -> None:
    cfg = ClientConfig(
        trust_env=False,
        http3=True,
        http_version=HTTPVersion.HTTP_3,
        tls=TLSConfig(verify=False, check_hostname=False),
        timeout=Timeout(connect=1),
    )
    listen = ListenConfig(host="::", port=0, tls=pki.server_tls(), http3=True, ipv6_only=ipv6_only)

    def setup(stack: ExitStack) -> SyncServer:
        reserved = stack.enter_context(reserved_ipv4_quic_port())
        return stack.enter_context(running(config(replace(listen, port=reserved))))

    # With port 0 the server itself finds a port that is free everywhere: no retry may hide a failure.
    with retry_port_in_use(setup) if ipv6_only else running(config(listen)) as server, SyncClient(config=cfg) as client:
        port = server.addresses[0].port
        assert client.get(f"https://[::1]:{port}/").text == "::1"
        assert accepts("127.0.0.1", port) is not ipv6_only
        if ipv6_only:
            with pytest.raises(TransportError):
                client.get(f"https://127.0.0.1:{port}/")
        else:
            assert client.get(f"https://127.0.0.1:{port}/").text == "127.0.0.1"


@needs_ipv6
def test_ipv6_only_address(retry_port_in_use, pki) -> None:
    def setup(stack: ExitStack) -> int:
        port = stack.enter_context(reserved_ipv4_quic_port())
        listen = ListenConfig(host="::1", port=port, tls=pki.server_tls(), http3=True, ipv6_only=True)
        stack.enter_context(running(config(listen)))
        return port

    with retry_port_in_use(setup) as port:
        assert accepts("::1", port)
        assert not accepts("127.0.0.1", port)


@needs_ipv6
def test_ipv6_only_name(retry_port_in_use, names) -> None:
    names["both.test"] = ["127.0.0.1", "::1"]

    def setup(stack: ExitStack) -> int:
        port = stack.enter_context(reserved_ipv4_port())
        stack.enter_context(running(config(ListenConfig(host="both.test", port=port, ipv6_only=True))))
        return port

    with retry_port_in_use(setup) as port:
        assert accepts("::1", port)
        assert not accepts("127.0.0.1", port)


def test_ipv6_only_name_without_ipv6(names) -> None:
    names["v4.test"] = ["127.0.0.1"]
    with pytest.raises(InvalidRequestError, match=r"cannot resolve listen host v4\.test"):
        SyncServer(make_app(), config(ListenConfig(host="v4.test", port=0, ipv6_only=True))).start()


def test_ipv6_only_refuses_an_ipv4_address() -> None:
    with pytest.raises(ValueError, match=r"ipv6_only: 0\.0\.0\.0 is an IPv4 address"):
        ListenConfig(host="0.0.0.0", ipv6_only=True)


class _NoIPv6:
    """The native server of a machine without IPv6."""

    def __init__(self, *args: Any) -> None:
        self._native = _core_server(*args)

    def listen(self, addresses: list[str], *args: Any, **kwargs: Any) -> tuple[int, list[str]]:
        ipv4 = [a for a in addresses if ":" not in a]
        port, skipped = self._native.listen(ipv4, *args, **kwargs)
        return port, [a for a in addresses if a not in ipv4] + skipped

    def __getattr__(self, name: str) -> Any:
        return getattr(self._native, name)


_core_server = _core.Server


def test_empty_host_without_ipv6(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    monkeypatch.setattr(_core, "Server", _NoIPv6)
    with running(config(ListenConfig(host="", port=0))) as server:
        assert server.addresses[0].host == "0.0.0.0"
        assert accepts("127.0.0.1", server.addresses[0].port)
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


def _certificate(address: str, port: int) -> bytes:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((address, port), timeout=5) as raw, ctx.wrap_socket(raw) as s:
        return s.getpeercert(binary_form=True) or b""


@needs_ipv6
def test_http3_and_certificate_reload_on_every_address(names, pki, tmp_path: Path) -> None:
    names["both.test"] = ["::1", "127.0.0.1"]
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    shutil.copy(pki.other_cert, cert)
    shutil.copy(pki.other_key, key)
    cfg = config(
        ListenConfig(host="both.test", port=0, tls=TLSConfig(cert_file=cert, key_file=key), http3=True),
        ListenConfig(host="127.0.0.1", port=0),
    )
    client_cfg = ClientConfig(trust_env=False, http3=True, http_version=HTTPVersion.HTTP_3, tls=pki.client_tls())
    with running(cfg) as server:
        secure, plain = server.addresses
        assert accepts("127.0.0.1", plain.port)
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as udp, pytest.raises(OSError) as info:
            udp.bind(("::1", secure.port))
        assert info.value.errno == errno.EADDRINUSE  # the QUIC listener has it
        old = _certificate("::1", secure.port)
        assert _certificate("127.0.0.1", secure.port) == old
        shutil.copy(pki.server_cert, cert)
        shutil.copy(pki.server_key, key)
        server.reload_tls()
        new = _certificate("::1", secure.port)
        assert new != old
        assert _certificate("127.0.0.1", secure.port) == new
        with SyncClient(config=client_cfg) as client:
            r = client.get(f"https://127.0.0.1:{secure.port}/")
            assert r.text == "127.0.0.1"
