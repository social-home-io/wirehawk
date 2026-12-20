"""Static typing checks for the client address filter / resolver API (mypy --strict, not pytest)."""

from __future__ import annotations

import ipaddress

from wirehawk import AddressBlockedError
from wirehawk.client import (
    AddressFilter,
    AsyncClient,
    Client,
    ClientConfig,
    IPAddress,
    Resolver,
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
with Client(address_filter=only_v4, resolver=static) as c:
    try:
        c.get("https://example.com")
    except AddressBlockedError as exc:
        hosts: str = exc.host
        refused: tuple[IPAddress, ...] = exc.addresses

cfg = ClientConfig(address_filter=f, resolver=r)


async def main() -> None:
    async with AsyncClient(config=cfg) as ac:
        await ac.get("https://example.com")
