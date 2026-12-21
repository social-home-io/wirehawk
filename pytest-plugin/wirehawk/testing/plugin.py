"""pytest plugin: wirehawk fixtures (registered through the ``pytest11`` entry point ``wirehawk``).

Fixtures
--------
``wirehawk_async_server``  async factory: ``server = await wirehawk_async_server(app, **server_options)``
``wirehawk_sync_server``   sync factory:  ``server = wirehawk_sync_server(app, **server_options)``
``wirehawk_async_client``  async factory: ``client = await wirehawk_async_client(app_or_server, **client_options)``
``wirehawk_sync_client``   sync factory:  ``client = wirehawk_sync_client(app_or_server, **client_options)``
``wirehawk_unused_port``   ``port = wirehawk_unused_port()``
``wirehawk_mock``          an active :class:`~wirehawk.testing.MockRouter`

Everything created through a fixture is closed at teardown. The async
fixtures use pytest-asyncio (``@pytest.mark.asyncio`` or ``asyncio_mode = auto``).

Marker
------
``@pytest.mark.wirehawk_mock(assert_all_called=False, assert_all_matched=False, passthrough=[...],
passthrough_loopback=True)`` configures ``wirehawk_mock`` for one test (or a
module/class via ``pytestmark``).
"""

from __future__ import annotations

import socket
from collections.abc import AsyncIterator, Callable, Generator, Iterator
from typing import TYPE_CHECKING, Any, Unpack

import pytest
import pytest_asyncio

from .factories import (
    ServerOptions,
    WirehawkAsyncClientFactory,
    WirehawkAsyncServerFactory,
    WirehawkSyncClientFactory,
    WirehawkSyncServerFactory,
)
from .mock import MockRouter

if TYPE_CHECKING:
    from collections.abc import Mapping

    from wirehawk.client import AuthInput, ClientConfig, ClientOptions
    from wirehawk.web import Application

    from .server import AsyncTestClient, AsyncTestServer, SyncTestClient, SyncTestServer, TestServer

__all__ = [
    "wirehawk_async_client",
    "wirehawk_async_server",
    "wirehawk_mock",
    "wirehawk_sync_client",
    "wirehawk_sync_server",
    "wirehawk_unused_port",
]


_REPORTS = pytest.StashKey[dict[str, pytest.TestReport]]()


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "wirehawk_mock(assert_all_called=True, assert_all_matched=True, passthrough=(), passthrough_loopback=True): "
        "options of the wirehawk_mock fixture",
    )


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_runtest_makereport(
    item: pytest.Item, call: pytest.CallInfo[None]
) -> Generator[None, pytest.TestReport, pytest.TestReport]:
    report = yield
    item.stash.setdefault(_REPORTS, {})[report.when] = report
    return report


def _test_failed(node: pytest.Item) -> bool:
    reports = node.stash.get(_REPORTS, {})
    return any(r.failed for r in reports.values())


def _unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture
def wirehawk_unused_port() -> Callable[[], int]:
    """A function returning a currently free TCP port on 127.0.0.1."""
    return _unused_port


@pytest_asyncio.fixture
async def wirehawk_async_server() -> AsyncIterator[WirehawkAsyncServerFactory]:
    """Factory starting an :class:`~wirehawk.testing.AsyncTestServer` from the test's event loop.

    ``server = await wirehawk_async_server(app, tls=..., http3=..., mode=..., config=...)``
    """
    from .server import AsyncTestServer

    servers: list[AsyncTestServer] = []

    async def factory(app: Application, **kwargs: Unpack[ServerOptions]) -> AsyncTestServer:
        server = AsyncTestServer(app, **kwargs)
        await server.start()
        servers.append(server)
        return server

    try:
        yield factory
    finally:
        for server in reversed(servers):
            await server.close()


@pytest.fixture
def wirehawk_sync_server() -> Iterator[WirehawkSyncServerFactory]:
    """Factory starting a :class:`~wirehawk.testing.SyncTestServer` from a plain (blocking) test.

    ``server = wirehawk_sync_server(app, tls=..., http3=..., mode=..., config=...)``
    """
    from .server import SyncTestServer

    servers: list[SyncTestServer] = []

    def factory(app: Application, **kwargs: Unpack[ServerOptions]) -> SyncTestServer:
        server = SyncTestServer(app, **kwargs)
        server.start()
        servers.append(server)
        return server

    try:
        yield factory
    finally:
        for server in reversed(servers):
            server.close()


@pytest_asyncio.fixture
async def wirehawk_async_client() -> AsyncIterator[WirehawkAsyncClientFactory]:
    """Factory for an :class:`~wirehawk.testing.AsyncTestClient` (like ``aiohttp_client``).

    ``client = await wirehawk_async_client(app_or_async_test_server, server_kwargs={...}, **client_kwargs)``
    """
    from .server import AsyncTestClient, AsyncTestServer  # clear ImportError without wirehawk-server

    clients: list[AsyncTestClient] = []

    async def factory(
        app: Application | AsyncTestServer,
        *,
        server_kwargs: ServerOptions | None = None,
        config: ClientConfig | None = None,
        auth: AuthInput = None,
        cookies: Mapping[str, str] | None = None,
        **kwargs: Unpack[ClientOptions],
    ) -> AsyncTestClient:
        server = _test_server(app, AsyncTestServer, server_kwargs, "wirehawk_async_client", "wirehawk_sync_client")
        client = AsyncTestClient(server, config=config, auth=auth, cookies=cookies, **kwargs)
        await client.start()
        clients.append(client)
        return client

    try:
        yield factory
    finally:
        for client in reversed(clients):
            await client.close()


@pytest.fixture
def wirehawk_sync_client() -> Iterator[WirehawkSyncClientFactory]:
    """Factory for a blocking :class:`~wirehawk.testing.SyncTestClient` (server on background threads).

    ``client = wirehawk_sync_client(app_or_sync_test_server, server_kwargs={...}, **client_kwargs)``
    """
    from .server import SyncTestClient, SyncTestServer  # clear ImportError without wirehawk-server

    clients: list[SyncTestClient] = []

    def factory(
        app: Application | SyncTestServer,
        *,
        server_kwargs: ServerOptions | None = None,
        config: ClientConfig | None = None,
        auth: AuthInput = None,
        cookies: Mapping[str, str] | None = None,
        **kwargs: Unpack[ClientOptions],
    ) -> SyncTestClient:
        server = _test_server(app, SyncTestServer, server_kwargs, "wirehawk_sync_client", "wirehawk_async_client")
        client = SyncTestClient(server, config=config, auth=auth, cookies=cookies, **kwargs)
        client.start()
        clients.append(client)
        return client

    try:
        yield factory
    finally:
        for client in reversed(clients):
            client.close()


def _test_server[S: TestServer](
    app: Application | TestServer, form: type[S], server_kwargs: ServerOptions | None, fixture: str, other: str
) -> S:
    """The test server a client fixture drives: ``app`` itself, or a new one of ``form`` for an Application."""
    from wirehawk.web import Application

    from .server import _article

    if isinstance(app, Application):
        return form(app, **(server_kwargs or {}))
    if not isinstance(app, form):
        raise TypeError(
            f"{fixture} needs an Application or {_article(form.__name__)}, got {type(app).__name__}; "
            f"use {other} for {_article(type(app).__name__)}"
        )
    if server_kwargs:
        raise TypeError("server_kwargs only apply when passing an Application")
    return app


@pytest.fixture
def wirehawk_mock(request: pytest.FixtureRequest) -> Iterator[MockRouter]:
    """Intercept all wirehawk client requests during the test (see :class:`~wirehawk.testing.MockRouter`).

    At teardown, unless the test failed already, every registered route must
    have been called (opt out: ``@pytest.mark.wirehawk_mock(assert_all_called=False)``)
    and no request may have gone unmatched, even when the code under test
    caught the :class:`~wirehawk.testing.UnmatchedRequestError` (opt out:
    ``assert_all_matched=False``).
    """
    options: dict[str, Any] = {}
    for marker in reversed(list(request.node.iter_markers("wirehawk_mock"))):
        if marker.args:
            raise TypeError("@pytest.mark.wirehawk_mock takes keyword arguments only")
        options.update(marker.kwargs)  # closest marker wins
    router = MockRouter(**options)
    router.start()
    try:
        yield router
    finally:
        router.stop()
    if not _test_failed(request.node):
        router.verify()
