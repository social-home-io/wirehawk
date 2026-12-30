"""Static typing checks for ``Application.protection_report()`` (mypy --strict, not pytest)."""

from __future__ import annotations

from ipaddress import IPv4Network, IPv6Network
from typing import assert_type

from wirehawk.web import (
    Application,
    AuthPolicy,
    CORSConfig,
    CrossSite,
    HardenedServerConfig,
    PlainHTTP,
    ProtectionReport,
    RouteProtection,
    SignatureKind,
)

app = Application()
report = assert_type(app.protection_report(), ProtectionReport)
app.protection_report(HardenedServerConfig())
assert_type(report.routes, tuple[RouteProtection, ...])
assert_type(report.cross_site_trusted_origins, tuple[str, ...] | None)
assert_type(report.websocket_origins, tuple[str, ...] | None)
assert_type(report.to_json(), str)
for route in report:
    assert_type(route, RouteProtection)
    assert_type(route.file_tree, bool)
    assert_type(route.auth_policy, AuthPolicy)
    assert_type(route.permissions, tuple[str, ...])
    assert_type(route.networks, tuple[IPv4Network | IPv6Network, ...] | None)
    assert_type(route.plain_http, PlainHTTP | tuple[IPv4Network | IPv6Network, ...])
    assert_type(route.signed, SignatureKind | None)
    assert_type(route.cross_site, CrossSite)
    assert_type(route.cors, CORSConfig | None)
    assert_type(route.max_body_size, int | None)
app.protection_report({})  # type: ignore[arg-type]
