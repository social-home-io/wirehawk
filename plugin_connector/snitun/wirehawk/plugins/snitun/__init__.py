"""SniTun connector for wirehawk servers (distribution ``wirehawk-plugin-snitun``).

The connector connects out to a SniTun server and serves the callers that come
through the tunnel on an adopted listener of a wirehawk server: TLS, HTTP and
WebSockets as on a socket, on the server's I/O thread and without Python on the
way of a byte. See :doc:`/snitun`.
"""

from __future__ import annotations

from ._connector import (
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

__all__ = [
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
