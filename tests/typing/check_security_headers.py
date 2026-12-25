"""The security header preset takes only the framing policies browsers know; both servers take it."""

from __future__ import annotations

from typing import assert_type

from wirehawk.web import (
    Application,
    AsyncServer,
    FrameOptions,
    SecurityHeadersConfig,
    ServerConfig,
    SyncServer,
)


def configure() -> tuple[AsyncServer, SyncServer]:
    preset = SecurityHeadersConfig(frame_options=FrameOptions.SAMEORIGIN)
    assert_type(preset.frame_options, FrameOptions | None)
    SecurityHeadersConfig(frame_options=None)
    SecurityHeadersConfig(frame_options="DENY")  # type: ignore[arg-type]
    config = ServerConfig(security_headers=preset)
    ServerConfig(security_headers=True)  # type: ignore[arg-type]
    app = Application(config=config)
    return AsyncServer(app), SyncServer(app)
