"""Static typing checks for the client address filter / resolver API (mypy --strict, not pytest)."""

from __future__ import annotations

import ipaddress

from wirehawk import AddressBlockedError
from wirehawk.client import (
    AddressFilter,
    AsyncClient,
    ClientConfig,
    IPAddress,
    RedirectConfig,
    RedirectZones,
    Resolver,
    SyncClient,
    is_public_address,
    normalize_address,
    public_address_only,
)


def only_v4(host: str, address: IPAddress, port: int) -> bool:
    return isinstance(address, ipaddress.IPv4Address) and is_public_address(address) and port == 443


def static(host: str, port: int) -> list[str]:
    return ["203.0.113.7"]


async def dns(host: str, port: int) -> list[IPAddress]:
    return [normalize_address("::ffff:203.0.113.7")]


f: AddressFilter = public_address_only
r: Resolver = dns
with SyncClient(address_filter=only_v4, resolver=static) as c:
    try:
        c.get("https://example.com")
    except AddressBlockedError as exc:
        hosts: str = exc.host
        refused: tuple[IPAddress, ...] = exc.addresses

cfg = ClientConfig(address_filter=f, resolver=r)


async def allowed_in_db(host: str, address: IPAddress, port: int) -> bool:
    return False


async def no_bool(host: str, address: IPAddress, port: int) -> str:
    return host


AsyncClient(address_filter=allowed_in_db)
AsyncClient(address_filter=no_bool)  # type: ignore[arg-type]


async def main() -> None:
    async with AsyncClient(config=cfg) as ac:
        await ac.get("https://example.com")
        ac.clear_dns_cache()
        ac.clear_dns_cache("example.com")


cached = ClientConfig(address_filter=f, dns_cache_ttl=30.0)
uncached = ClientConfig(address_filter=f, dns_cache_ttl=None)
with SyncClient(config=cached) as cc:
    cc.clear_dns_cache(host="example.com")

zones = ClientConfig(redirects=RedirectConfig(zones=RedirectZones.NO_MORE_PRIVATE))
SyncClient(redirects=RedirectConfig(max_redirects=3, zones=RedirectZones.ANY))
AsyncClient(config=zones)
RedirectConfig(zones="no-more-private")  # type: ignore[arg-type]
