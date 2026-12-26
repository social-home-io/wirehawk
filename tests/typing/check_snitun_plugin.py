"""Static typing checks for the SniTun connector plugin, sync and async (mypy, not pytest)."""

from __future__ import annotations

from ipaddress import IPv4Network, IPv6Network, ip_network
from typing import assert_type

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
)
from wirehawk.web.listener import Listener

allow = AccessList(action=AccessListAction.BLOCK, networks=(ip_network("203.0.113.0/24"),))
assert_type(allow.networks, tuple[IPv4Network | IPv6Network, ...])
AccessList(AccessListAction.ALLOW)  # type: ignore[call-arg]
AccessList(action="allow")  # type: ignore[arg-type]
AccessList(networks=["203.0.113.0/24"])  # type: ignore[arg-type]

config = SniTunConfig(host="tunnel.example", port=443, connect_timeout=10.0, access_list=allow)
assert_type(config.access_list, AccessList | None)
SniTunConfig()  # type: ignore[call-arg]
SniTunConfig("tunnel.example")  # type: ignore[call-arg]
config.host = "other.example"  # type: ignore[misc]

credentials = SniTunCredentials(token=b"gAAAAA", aes_key=bytes(32), aes_iv=bytes(16), protocol_version=2)
assert_type(credentials.protocol_version, int)
SniTunCredentials(token="gAAAAA", aes_key=bytes(32), aes_iv=bytes(16))  # type: ignore[arg-type]


def shared(connector: SniTunConnector) -> None:
    """The base takes either form: nothing here waits."""
    assert_type(connector.listener, Listener)
    assert_type(connector.config, SniTunConfig)
    assert_type(connector.connected, bool)
    assert_type(connector.closed, bool)
    assert_type(connector.stats, SniTunStats)
    assert_type(connector.stats.refused_limit, int)
    assert_type(connector.access_list, AccessList | None)
    assert_type(connector.set_access_list(None), None)
    connector.connect(credentials)  # type: ignore[attr-defined]


async def async_form(listener: Listener) -> None:
    async with AsyncSniTunConnector(listener, config) as connector:
        assert_type(connector, AsyncSniTunConnector)
        shared(connector)
        try:
            assert_type(await connector.connect(credentials), None)
        except SniTunConnectError as err:
            assert_type(err.reason, SniTunConnectFailure)
        assert_type(await connector.wait_disconnected(), SniTunDisconnectReason)
        assert_type(await connector.wait_disconnected(timeout=5.0), SniTunDisconnectReason)
        assert_type(await connector.disconnect(), None)
        assert_type(await connector.close(), None)
        await connector.connect()  # type: ignore[call-arg]


def sync_form(listener: Listener) -> None:
    with SyncSniTunConnector(listener, config) as connector:
        assert_type(connector, SyncSniTunConnector)
        shared(connector)
        try:
            assert_type(connector.connect(credentials), None)
        except SniTunConnectError as err:
            assert_type(err.reason, SniTunConnectFailure)
        assert_type(connector.wait_disconnected(), SniTunDisconnectReason)
        assert_type(connector.wait_disconnected(timeout=5.0), SniTunDisconnectReason)
        assert_type(connector.disconnect(), None)
        assert_type(connector.close(), None)
        connector.connect()  # type: ignore[call-arg]
