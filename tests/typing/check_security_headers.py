"""The security header preset takes only the framing and referrer policies browsers know; both servers take it."""

from __future__ import annotations

from typing import assert_type

from wirehawk.web import (
    Application,
    AsyncServer,
    FrameOptions,
    HSTSConfig,
    ReferrerPolicy,
    SecurityHeadersConfig,
    ServerConfig,
    SyncServer,
)


def configure() -> tuple[AsyncServer, SyncServer]:
    preset = SecurityHeadersConfig(frame_options=FrameOptions.SAMEORIGIN)
    assert_type(preset.frame_options, FrameOptions | None)
    SecurityHeadersConfig(frame_options=None)
    SecurityHeadersConfig(frame_options="DENY")  # type: ignore[arg-type]
    SecurityHeadersConfig(
        referrer_policy=ReferrerPolicy.SAME_ORIGIN,
        permissions_policy="camera=(self)",
        content_security_policy="default-src 'self'",
        hsts=HSTSConfig(max_age=300),
        extra={"X-XSS-Protection": "0"},
    )
    SecurityHeadersConfig(referrer_policy=None, extra=[("X-XSS-Protection", "0")])
    SecurityHeadersConfig(referrer_policy="same-origin")  # type: ignore[arg-type]
    SecurityHeadersConfig(hsts=300)  # type: ignore[arg-type]
    SecurityHeadersConfig(_plain=())  # type: ignore[call-arg]
    config = ServerConfig(security_headers=preset)
    ServerConfig(security_headers=True)  # type: ignore[arg-type]
    app = Application(config=config)
    return AsyncServer(app), SyncServer(app)
