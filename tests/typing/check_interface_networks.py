"""Static typing checks for ``InterfaceNetworks`` (mypy --strict, not pytest)."""

from __future__ import annotations

from ipaddress import IPv4Network, IPv6Network
from typing import assert_type

from wirehawk.web import Application, InterfaceNetwork, InterfaceNetworks, NetworkList, RateLimit, RateLimitTier

home = InterfaceNetworks(["10.8.0.0/24", IPv6Network("fd00::/8")], interfaces=["eth0"], public=True)
shared: NetworkList = home
assert_type(home.networks, tuple[IPv4Network | IPv6Network, ...])
assert_type(home.fixed, tuple[IPv4Network | IPv6Network, ...])
assert_type(home.found, tuple[InterfaceNetwork, ...])
assert_type(home.found[0].interface, str)
assert_type(home.found[0].network, IPv4Network | IPv6Network)
home.replace(["10.0.0.0/8"])
home.refresh()
home.found = ()  # type: ignore[misc]
InterfaceNetworks([], ["eth0"])  # type: ignore[call-arg]
Application(networks=home, plain_http=home)
RateLimitTier(RateLimit(1, 60), networks=home)
