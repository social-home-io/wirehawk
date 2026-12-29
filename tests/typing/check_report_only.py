"""Static typing checks for ``ServerConfig(report_only=...)`` (mypy --strict, not pytest)."""

from collections.abc import Collection
from typing import assert_type

from wirehawk.web import HardenedServerConfig, SecurityPolicy, ServerConfig

config = ServerConfig(allowed_hosts=["app.example"], report_only=[SecurityPolicy.ALLOWED_HOSTS])
assert_type(config.report_only, Collection[SecurityPolicy])
HardenedServerConfig(allowed_hosts=["app.example"], report_only={SecurityPolicy.ALLOWED_HOSTS})
ServerConfig(allowed_hosts=["app.example"], report_only=["allowed_hosts"])  # type: ignore[list-item]
