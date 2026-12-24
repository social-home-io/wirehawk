"""``ServerConfig.strict_forwarded`` is a plain ``bool``, for both request forms alike."""

from __future__ import annotations

from typing import assert_type

from wirehawk.web import ServerConfig


def configure() -> None:
    config = ServerConfig(trusted_proxies=["10.0.0.0/8"], proxy_hops=1, strict_forwarded=True)
    assert_type(config.strict_forwarded, bool)
    ServerConfig(strict_forwarded="yes")  # type: ignore[arg-type]
