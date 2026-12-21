"""Static typing checks for the native DNS resolver API (mypy --strict, not pytest)."""

from __future__ import annotations

import wirehawk
from wirehawk.client import AsyncClient, ClientConfig, NativeResolver, SyncClient, public_address_only

default = NativeResolver()
custom = NativeResolver(nameservers=["192.0.2.53", "[2001:db8::53]:5353"], timeout=1.5, tries=2, rotate=True)
servers = custom.nameservers
timeout: float | None = custom.timeout
tries: int | None = custom.tries
rotate: bool = custom.rotate
top_level: type[NativeResolver] = wirehawk.NativeResolver

# The same object on both clients (sync/async parity), with or without a filter.
with SyncClient(resolver=default) as c:
    c.get("https://example.com")
    c.clear_dns_cache()

cfg = ClientConfig(resolver=custom, address_filter=public_address_only, dns_cache_ttl=30.0)


async def main() -> None:
    async with AsyncClient(config=cfg) as ac:
        await ac.get("https://example.com")
        ac.clear_dns_cache("example.com")
    async with AsyncClient(resolver=NativeResolver(nameservers=("192.0.2.53",))) as plain:
        await plain.get("https://example.com")
