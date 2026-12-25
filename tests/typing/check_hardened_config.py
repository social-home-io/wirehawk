"""The hardened defaults are a ServerConfig with the same typed fields; both servers take it."""

from __future__ import annotations

from dataclasses import replace
from typing import assert_type

from wirehawk.web import (
    Application,
    AsyncServer,
    ClientDisconnect,
    HardenedServerConfig,
    SecurityHeadersConfig,
    ServerConfig,
    ServerLimits,
    SyncServer,
    WebSocketConfig,
)


def configure() -> tuple[AsyncServer, SyncServer]:
    config = HardenedServerConfig(
        limits=ServerLimits(max_body_size=0),
        websocket=WebSocketConfig(allowed_origins=["https://app.example"]),
        security_headers=None,
        strict_paths=False,
        trusted_proxies=["192.0.2.1"],
    )
    base: ServerConfig = config
    assert_type(config.security_headers, SecurityHeadersConfig | None)
    assert_type(replace(config, debug=False), HardenedServerConfig)
    HardenedServerConfig(strict_paths="yes")  # type: ignore[arg-type]
    HardenedServerConfig(strict_path=True)  # type: ignore[call-arg]
    assert_type(config.client_disconnect, ClientDisconnect)
    assert_type(ServerConfig(client_disconnect=ClientDisconnect.CANCEL).client_disconnect, ClientDisconnect)
    ServerConfig(client_disconnect=True)  # type: ignore[arg-type]
    ServerConfig(client_disconnect="cancel")  # type: ignore[arg-type]
    app = Application(config=base)
    return AsyncServer(app, config), SyncServer(app, config)
