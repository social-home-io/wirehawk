"""Types of the pytest fixture factories, for annotating tests.

>>> async def test_hello(wirehawk_client: WirehawkClientFactory) -> None:
...     client = await wirehawk_client(app)
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, TypedDict, Unpack

if TYPE_CHECKING:
    from collections.abc import Mapping

    from wirehawk.client import AuthInput, ClientConfig, ClientOptions
    from wirehawk.tls import TLSConfig
    from wirehawk.web import Application, ExecutionMode, ServerConfig

    from .server import SyncTestClient, TestClient, TestServer

__all__ = [
    "ServerOptions",
    "WirehawkClientFactory",
    "WirehawkServerFactory",
    "WirehawkSyncClientFactory",
]


class ServerOptions(TypedDict, total=False):
    """Keyword options of :class:`~wirehawk.testing.TestServer`."""

    config: ServerConfig | None
    tls: TLSConfig | None
    http3: bool
    mode: ExecutionMode | None
    host: str
    port: int


class WirehawkServerFactory(Protocol):
    """The ``wirehawk_server`` fixture: ``server = await wirehawk_server(app, tls=..., mode=...)``."""

    async def __call__(self, app: Application, **kwargs: Unpack[ServerOptions]) -> TestServer: ...


class WirehawkClientFactory(Protocol):
    """The ``wirehawk_client`` fixture: ``client = await wirehawk_client(app_or_server, **client_options)``."""

    async def __call__(
        self,
        app: Application | TestServer,
        *,
        server_kwargs: ServerOptions | None = None,
        config: ClientConfig | None = None,
        auth: AuthInput = None,
        cookies: Mapping[str, str] | None = None,
        **kwargs: Unpack[ClientOptions],
    ) -> TestClient: ...


class WirehawkSyncClientFactory(Protocol):
    """The ``wirehawk_sync_client`` fixture: ``client = wirehawk_sync_client(app_or_server, **client_options)``."""

    def __call__(
        self,
        app: Application | TestServer,
        *,
        server_kwargs: ServerOptions | None = None,
        config: ClientConfig | None = None,
        auth: AuthInput = None,
        cookies: Mapping[str, str] | None = None,
        **kwargs: Unpack[ClientOptions],
    ) -> SyncTestClient: ...
