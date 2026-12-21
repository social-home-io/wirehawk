"""Types of the pytest fixture factories, for annotating tests.

>>> async def test_hello(wirehawk_async_client: WirehawkAsyncClientFactory) -> None:
...     client = await wirehawk_async_client(app)
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, TypedDict, Unpack

if TYPE_CHECKING:
    from collections.abc import Mapping

    from wirehawk.client import AuthInput, ClientConfig, ClientOptions
    from wirehawk.tls import TLSConfig
    from wirehawk.web import Application, ExecutionMode, ServerConfig

    from .server import AsyncTestClient, AsyncTestServer, SyncTestClient, SyncTestServer

__all__ = [
    "ServerOptions",
    "WirehawkAsyncClientFactory",
    "WirehawkAsyncServerFactory",
    "WirehawkSyncClientFactory",
    "WirehawkSyncServerFactory",
]


class ServerOptions(TypedDict, total=False):
    """Keyword options of :class:`~wirehawk.testing.AsyncTestServer` and :class:`~wirehawk.testing.SyncTestServer`."""

    config: ServerConfig | None
    tls: TLSConfig | None
    http3: bool
    mode: ExecutionMode | None
    host: str
    port: int


class WirehawkAsyncServerFactory(Protocol):
    """The ``wirehawk_async_server`` fixture: ``server = await wirehawk_async_server(app, tls=..., mode=...)``."""

    async def __call__(self, app: Application, **kwargs: Unpack[ServerOptions]) -> AsyncTestServer: ...


class WirehawkSyncServerFactory(Protocol):
    """The ``wirehawk_sync_server`` fixture: ``server = wirehawk_sync_server(app, tls=..., mode=...)``."""

    def __call__(self, app: Application, **kwargs: Unpack[ServerOptions]) -> SyncTestServer: ...


class WirehawkAsyncClientFactory(Protocol):
    """The ``wirehawk_async_client`` fixture: ``client = await wirehawk_async_client(app_or_server, **options)``."""

    async def __call__(
        self,
        app: Application | AsyncTestServer,
        *,
        server_kwargs: ServerOptions | None = None,
        config: ClientConfig | None = None,
        auth: AuthInput = None,
        cookies: Mapping[str, str] | None = None,
        **kwargs: Unpack[ClientOptions],
    ) -> AsyncTestClient: ...


class WirehawkSyncClientFactory(Protocol):
    """The ``wirehawk_sync_client`` fixture: ``client = wirehawk_sync_client(app_or_server, **client_options)``."""

    def __call__(
        self,
        app: Application | SyncTestServer,
        *,
        server_kwargs: ServerOptions | None = None,
        config: ClientConfig | None = None,
        auth: AuthInput = None,
        cookies: Mapping[str, str] | None = None,
        **kwargs: Unpack[ClientOptions],
    ) -> SyncTestClient: ...
