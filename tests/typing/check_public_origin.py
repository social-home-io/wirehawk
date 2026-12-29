"""The public origin has the same types in both request forms and in their base."""

from __future__ import annotations

from collections.abc import Collection
from typing import assert_type

from wirehawk.http import URL
from wirehawk.web import AsyncRequest, HostGroup, Request, ServerConfig, SyncRequest


def configure() -> None:
    config = ServerConfig(public_origin="https://app.example")
    assert_type(config.public_origin, str | None)
    assert_type(ServerConfig(allowed_hosts=["app.example"]).allowed_hosts, Collection[str | HostGroup] | None)
    ServerConfig(allowed_hosts=[HostGroup.IP_ADDRESSES])
    ServerConfig(allowed_hosts={"app.example"})
    ServerConfig(allowed_hosts=[1])  # type: ignore[list-item]
    assert_type(config.forwarded_origin, bool)
    ServerConfig(trusted_proxies=["10.0.0.0/8"], forwarded_origin=True)
    ServerConfig(public_origin=URL.parse("https://app.example"))  # type: ignore[arg-type]


def both(request: Request) -> None:
    assert_type(request.public_origin, str)
    assert_type(request.public_url, URL)


async def handler(request: AsyncRequest) -> None:
    assert_type(request.public_origin, str)
    assert_type(request.public_url, URL)


def sync_handler(request: SyncRequest) -> None:
    assert_type(request.public_origin, str)
    assert_type(request.public_url, URL)
