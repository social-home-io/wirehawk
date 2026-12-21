"""Running an :class:`~wirehawk.web.Application` in tests (modelled on ``aiohttp.test_utils``).

* :class:`AsyncTestServer` serves an application on ``127.0.0.1`` and an
  ephemeral port from asyncio code (``await server.start()``);
  :class:`SyncTestServer` does the same from blocking code
  (``server.start()``, for plain sync tests). :class:`TestServer` is their
  common base.
* :class:`AsyncTestClient` is an :class:`~wirehawk.client.AsyncClient` whose
  ``base_url`` is an ``AsyncTestServer``: ``await client.get("/path")``.
  :class:`SyncTestClient` is the blocking :class:`~wirehawk.client.SyncClient`
  counterpart, bound to a ``SyncTestServer``. :class:`TestClient` is their
  common base.

Both forms support both execution modes: ``AUTO`` (async and blocking
handlers) and ``THREADED`` (blocking handlers on native threads).
"""

from __future__ import annotations

import threading
from collections.abc import Mapping
from dataclasses import replace
from types import TracebackType
from typing import Any, ClassVar, Self, Unpack

from wirehawk.client import AsyncClient, AuthInput, Client, ClientConfig, ClientOptions, SyncClient
from wirehawk.http import URL
from wirehawk.tls import TLSConfig

try:
    from wirehawk.web import (
        Application,
        AsyncServer,
        BoundAddress,
        ExecutionMode,
        ListenConfig,
        Server,
        ServerConfig,
        SyncServer,
    )
except ImportError as exc:  # pragma: no cover - exercised only without wirehawk-server
    raise ImportError(
        "wirehawk.testing server helpers (AsyncTestServer, SyncTestServer, AsyncTestClient, SyncTestClient and "
        "the wirehawk_async_server / wirehawk_sync_server / wirehawk_async_client / wirehawk_sync_client "
        'fixtures) need the wirehawk server: pip install wirehawk-server  (or "wirehawk[server]")'
    ) from exc

__all__ = ["AsyncTestClient", "AsyncTestServer", "SyncTestClient", "SyncTestServer", "TestClient", "TestServer"]

#: Seconds SyncTestServer.start() waits for the startup hooks before it cancels them.
_START_TIMEOUT = 30.0


class TestServer:
    """The common base of :class:`AsyncTestServer` and :class:`SyncTestServer`.

    Serves ``app`` on ``host`` (default ``127.0.0.1``) and a free port.
    ``config`` defaults to ``app.config``; its ``listen`` addresses are
    replaced by one test listener (``tls`` and ``http3`` apply to it).
    ``mode`` overrides ``config.execution.mode``.

    It holds the configuration and the address of the running server
    (:attr:`base_url`, :meth:`url`, ...). ``start()`` and ``close()`` (and
    the context manager) are awaited on ``AsyncTestServer`` and block on
    ``SyncTestServer``, so they live only there. Use ``TestServer`` in
    annotations that accept either form; it cannot be instantiated itself.
    """

    __test__ = False  # not a pytest test class

    def __init__(
        self,
        app: Application,
        *,
        config: ServerConfig | None = None,
        tls: TLSConfig | None = None,
        http3: bool = False,
        mode: ExecutionMode | None = None,
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        if type(self) is TestServer:
            raise TypeError(
                "TestServer is the common base of the two test server forms; use AsyncTestServer "
                "(await server.start()) or SyncTestServer (server.start())"
            )
        base = config or app.config
        changes: dict[str, Any] = {"listen": (ListenConfig(host=host, port=port, tls=tls, http3=http3),)}
        if mode is not None:
            changes["execution"] = replace(base.execution, mode=mode)
        self.app = app
        self.config: ServerConfig = replace(base, **changes)
        #: The running server (``None`` while not started).
        self.server: Server | None = None
        #: Makes the started check and claiming the server one step (SyncTestServer: several threads).
        self._lock = threading.Lock()

    # ------------------------------------------------------------ addresses
    @property
    def started(self) -> bool:
        return self.server is not None and self.server.running

    @property
    def threaded(self) -> bool:
        return self.config.execution.mode is ExecutionMode.THREADED

    @property
    def address(self) -> BoundAddress:
        """The bound listener (``host``, actual ``port``, ``scheme``, ``url``)."""
        if self.server is None or not self.server.addresses:
            raise RuntimeError(f"{type(self).__name__} is not started")
        return self.server.addresses[0]

    @property
    def host(self) -> str:
        return self.address.host

    @property
    def port(self) -> int:
        return self.address.port

    @property
    def scheme(self) -> str:
        return self.address.scheme

    @property
    def base_url(self) -> str:
        """``scheme://host:port`` of the running server."""
        return self.address.url

    def url(self, path: str = "") -> str:
        """Absolute URL for ``path`` on this server (``server.url("/users?page=2")``)."""
        if path and not path.startswith("/"):
            path = "/" + path
        return self.base_url + path

    def _claim(self) -> None:
        if self.server is not None:
            raise RuntimeError(f"{type(self).__name__} already started")

    def __repr__(self) -> str:
        where = self.base_url if self.started else "not started"
        return f"<{type(self).__name__} {where} mode={self.config.execution.mode.value}>"


class AsyncTestServer(TestServer):
    """A :class:`TestServer` driven from asyncio code: ``await start()``, ``await close()``, ``async with``.

    It runs an :class:`~wirehawk.web.AsyncServer`: in ``AUTO`` mode on the
    test's event loop, in ``THREADED`` mode on native threads.

    >>> async with AsyncTestServer(app) as server:
    ...     async with AsyncClient() as c:
    ...         r = await c.get(server.url("/hello"))
    """

    server: AsyncServer | None

    async def start(self) -> None:
        """Start serving."""
        self._claim()
        server = self.server = AsyncServer(self.app, self.config)
        try:
            await server.start()
        except BaseException:
            self.server = None
            raise

    async def close(self) -> None:
        """Stop the server (idempotent)."""
        server, self.server = self.server, None
        if server is not None:
            await server.stop()

    async def __aenter__(self) -> Self:
        await self.start()
        return self

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        await self.close()


class SyncTestServer(TestServer):
    """A :class:`TestServer` driven from blocking code: ``start()``, ``close()``, ``with``.

    It runs a :class:`~wirehawk.web.SyncServer`: in ``AUTO`` mode on its own
    event loop thread, in ``THREADED`` mode on native threads.

    >>> with SyncTestServer(app) as server, SyncClient() as c:
    ...     r = c.get(server.url("/hello"))
    """

    server: SyncServer | None

    def start(self) -> None:
        """Start serving (returns once the server accepts connections).

        Startup hooks still running after 30 seconds are cancelled, and the
        start fails with ``TimeoutError``.
        """
        with self._lock:
            self._claim()
            server = self.server = SyncServer(self.app, self.config)
        server._start_timeout = _START_TIMEOUT
        try:
            server.start()
        except BaseException:
            self.server = None
            raise

    def close(self) -> None:
        """Stop the server (idempotent)."""
        server, self.server = self.server, None
        if server is not None:
            server.stop()

    def __enter__(self) -> Self:
        self.start()
        return self

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        self.close()


def _article(name: str) -> str:
    """``name`` with its indefinite article (``an AsyncTestServer``, ``a SyncTestServer``)."""
    return f"{'an' if name[:1] in 'AEIOU' else 'a'} {name}"


def _client_options(kwargs: ClientOptions) -> ClientOptions:
    kwargs.setdefault("trust_env", False)  # never route test traffic through HTTP(S)_PROXY
    return kwargs


class TestClient(Client):
    """The common base of :class:`AsyncTestClient` and :class:`SyncTestClient`: a client bound to a test server.

    Relative URLs go to :attr:`server`; keyword arguments are client options
    (e.g. ``verify=`` for a TLS test server). It adds :attr:`server`,
    :attr:`app` and :meth:`url` to the form-neutral :class:`~wirehawk.client.Client`
    base. ``AsyncTestClient`` is also an :class:`~wirehawk.client.AsyncClient`,
    ``SyncTestClient`` a :class:`~wirehawk.client.SyncClient`. Use
    ``TestClient`` in annotations that accept either form; it cannot be
    instantiated itself.
    """

    __test__ = False  # not a pytest test class
    #: Requests of test clients are never intercepted by ``wirehawk_mock``.
    _wirehawk_mock_bypass: ClassVar[bool] = True
    #: The test server form this client drives (set by the two subclasses).
    _server_class: ClassVar[type[TestServer]]
    _other_client: ClassVar[str]

    def __init__(
        self,
        server: TestServer | Application,
        *,
        config: ClientConfig | None = None,
        auth: AuthInput = None,
        cookies: Mapping[str, str] | None = None,
        **kwargs: Unpack[ClientOptions],
    ) -> None:
        if type(self) is TestClient:
            raise TypeError(
                "TestClient is the common base of the two test client forms; use AsyncTestClient "
                "(with an AsyncTestServer) or SyncTestClient (with a SyncTestServer)"
            )
        if isinstance(server, Application):
            server = self._server_class(server)
        elif not isinstance(server, self._server_class):
            raise TypeError(
                f"{type(self).__name__} needs {_article(self._server_class.__name__)} (or an Application), got "
                f"{type(server).__name__}; use {self._other_client} for {_article(type(server).__name__)}"
            )
        super().__init__(config, auth=auth, cookies=cookies, **_client_options(kwargs))
        self.server: TestServer = server
        self._owns_server = False

    @property
    def app(self) -> Application:
        return self.server.app

    def url(self, path: str = "") -> str:
        return self.server.url(path)

    def __repr__(self) -> str:
        return f"<{type(self).__name__} {self.server!r}>"


class AsyncTestClient(TestClient, AsyncClient):
    """An :class:`~wirehawk.client.AsyncClient` bound to an :class:`AsyncTestServer`.

    Relative URLs go to the server; ``await client.websocket("/ws")`` works too.
    Keyword arguments are :class:`~wirehawk.client.AsyncClient` options
    (e.g. ``verify=`` for a TLS test server). :meth:`start` starts the
    server unless it runs already; :meth:`close` stops it if :meth:`start` started it.

    >>> async with AsyncTestClient(AsyncTestServer(app)) as client:
    ...     r = await client.get("/hello")
    """

    _server_class: ClassVar[type[TestServer]] = AsyncTestServer
    _other_client: ClassVar[str] = "SyncTestClient"
    server: AsyncTestServer

    def __init__(
        self,
        server: AsyncTestServer | Application,
        *,
        config: ClientConfig | None = None,
        auth: AuthInput = None,
        cookies: Mapping[str, str] | None = None,
        **kwargs: Unpack[ClientOptions],
    ) -> None:
        super().__init__(server, config=config, auth=auth, cookies=cookies, **kwargs)

    async def start(self) -> None:
        if not self.server.started:
            await self.server.start()
            self._owns_server = True
        self.base_url = URL.parse(self.server.base_url)

    async def close(self) -> None:
        """Close the client's connections, then stop the server if this client started it."""
        await super().close()
        if self._owns_server:
            self._owns_server = False
            await self.server.close()

    async def __aenter__(self) -> Self:
        await self.start()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()


class SyncTestClient(TestClient, SyncClient):
    """A blocking :class:`~wirehawk.client.SyncClient` bound to a :class:`SyncTestServer`.

    The server runs on background threads, so plain (non-async) tests can use it.

    >>> with SyncTestClient(app) as client:
    ...     assert client.get("/hello").status_code == 200
    """

    _server_class: ClassVar[type[TestServer]] = SyncTestServer
    _other_client: ClassVar[str] = "AsyncTestClient"
    server: SyncTestServer

    def __init__(
        self,
        server: SyncTestServer | Application,
        *,
        config: ClientConfig | None = None,
        auth: AuthInput = None,
        cookies: Mapping[str, str] | None = None,
        **kwargs: Unpack[ClientOptions],
    ) -> None:
        super().__init__(server, config=config, auth=auth, cookies=cookies, **kwargs)

    def start(self) -> None:
        if not self.server.started:
            self.server.start()
            self._owns_server = True
        self.base_url = URL.parse(self.server.base_url)

    def close(self) -> None:
        """Close the client's connections, then stop the server if this client started it."""
        super().close()
        if self._owns_server:
            self._owns_server = False
            self.server.close()

    def __enter__(self) -> Self:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
