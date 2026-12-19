"""Running an :class:`~wirehawk.web.Application` in tests (modelled on ``aiohttp.test_utils``).

* :class:`TestServer` serves an application on ``127.0.0.1`` and an
  ephemeral port, either on the running event loop (``await server.start()``)
  or on a background thread (``server.start_sync()``, for plain sync tests).
* :class:`TestClient` is an :class:`~wirehawk.client.AsyncClient` whose
  ``base_url`` is the server: ``await client.get("/path")``.
* :class:`SyncTestClient` is the blocking :class:`~wirehawk.client.Client`
  counterpart.

Both execution modes are supported: ``AUTO`` (async and blocking handlers)
and ``THREADED`` (blocking handlers on native threads, no event loop).
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Mapping
from dataclasses import replace
from types import TracebackType
from typing import Any, ClassVar, Self, Unpack

from wirehawk.client import AsyncClient, AuthInput, Client, ClientConfig, ClientOptions
from wirehawk.http import URL
from wirehawk.tls import TLSConfig

try:
    from wirehawk.web import Application, BoundAddress, ExecutionMode, ListenConfig, Server, ServerConfig
except ImportError as exc:  # pragma: no cover - exercised only without wirehawk-server
    raise ImportError(
        "wirehawk.testing server helpers (TestServer, TestClient, SyncTestClient and the "
        "wirehawk_server / wirehawk_client / wirehawk_sync_client fixtures) need the wirehawk server: "
        'pip install wirehawk-server  (or "wirehawk[server]")'
    ) from exc

__all__ = ["SyncTestClient", "TestClient", "TestServer"]

_START_TIMEOUT = 30.0


class TestServer:
    """Serves ``app`` on ``host`` (default ``127.0.0.1``) and a free port.

    ``config`` defaults to ``app.config``; its ``listen`` addresses are
    replaced by one test listener (``tls`` and ``http3`` apply to it).
    ``mode`` overrides ``config.execution.mode``.

    >>> async with TestServer(app) as server:
    ...     async with AsyncClient() as c:
    ...         r = await c.get(server.url("/hello"))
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
        base = config or app.config
        changes: dict[str, Any] = {"listen": (ListenConfig(host=host, port=port, tls=tls, http3=http3),)}
        if mode is not None:
            changes["execution"] = replace(base.execution, mode=mode)
        self.app = app
        self.config: ServerConfig = replace(base, **changes)
        self.server: Server | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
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
            raise RuntimeError("TestServer is not started")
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

    # ------------------------------------------------------------ async lifecycle
    async def start(self) -> None:
        """Start serving: on the running loop (``AUTO``), or on native threads (``THREADED``)."""
        with self._lock:
            if self.server is not None:
                raise RuntimeError("TestServer already started")
            server = self.server = Server(self.app, self.config)
        try:
            if self.threaded:
                await asyncio.to_thread(server.start_threaded)
            else:
                await server.start()
        except BaseException:
            self.server = None
            raise

    async def close(self) -> None:
        """Stop the server (idempotent). Works whichever way it was started."""
        if self._thread is not None:
            await asyncio.to_thread(self.close_sync)
            return
        server, self.server = self.server, None
        if server is None:
            return
        if self.threaded:
            await asyncio.to_thread(server.stop_threaded)
        else:
            await server.stop()

    async def __aenter__(self) -> Self:
        await self.start()
        return self

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        await self.close()

    # ------------------------------------------------------------ blocking lifecycle
    def start_sync(self) -> None:
        """Start serving from blocking code: on a background event loop thread (or native threads)."""
        with self._lock:
            if self.server is not None:
                raise RuntimeError("TestServer already started")
            server = self.server = Server(self.app, self.config)
        if self.threaded:
            try:
                server.start_threaded()
            except BaseException:
                self.server = None
                raise
            return
        ready = threading.Event()
        error: list[BaseException] = []
        loop = asyncio.new_event_loop()

        def run() -> None:
            asyncio.set_event_loop(loop)
            try:
                loop.run_until_complete(server.start())
            except BaseException as exc:
                error.append(exc)
                ready.set()
                loop.close()
                return
            ready.set()
            try:
                loop.run_forever()
            finally:
                loop.run_until_complete(loop.shutdown_asyncgens())
                loop.close()

        thread = threading.Thread(target=run, name="wirehawk-test-server", daemon=True)
        thread.start()
        if not ready.wait(_START_TIMEOUT):
            raise TimeoutError("TestServer did not start in time")
        if error:
            thread.join(_START_TIMEOUT)
            self.server = None
            raise error[0]
        self._loop, self._thread = loop, thread

    def close_sync(self) -> None:
        """Stop a server started with :meth:`start_sync` (idempotent)."""
        server, self.server = self.server, None
        loop, thread = self._loop, self._thread
        self._loop = self._thread = None
        if server is None:
            return
        if loop is None or thread is None:
            if not self.threaded:
                self.server = server
                raise RuntimeError("TestServer was started with 'await start()': stop it with 'await close()'")
            server.stop_threaded()
            return
        try:
            asyncio.run_coroutine_threadsafe(server.stop(), loop).result(_START_TIMEOUT)
        finally:
            loop.call_soon_threadsafe(loop.stop)
            thread.join(_START_TIMEOUT)

    def __enter__(self) -> Self:
        self.start_sync()
        return self

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        self.close_sync()

    def __repr__(self) -> str:
        where = self.base_url if self.started else "not started"
        return f"<TestServer {where} mode={self.config.execution.mode.value}>"


def _client_options(kwargs: ClientOptions) -> ClientOptions:
    kwargs.setdefault("trust_env", False)  # never route test traffic through HTTP(S)_PROXY
    return kwargs


class TestClient(AsyncClient):
    """An :class:`~wirehawk.client.AsyncClient` bound to a :class:`TestServer`.

    Relative URLs go to the server; ``await client.websocket("/ws")`` works too.
    Keyword arguments are :class:`~wirehawk.client.AsyncClient` options
    (e.g. ``verify=`` for a TLS test server). :meth:`start` starts the
    server unless it runs already; :meth:`close` stops it if :meth:`start` started it.

    >>> async with TestClient(TestServer(app)) as client:
    ...     r = await client.get("/hello")
    """

    __test__ = False
    #: Requests of test clients are never intercepted by ``wirehawk_mock``.
    _wirehawk_mock_bypass: ClassVar[bool] = True

    def __init__(
        self,
        server: TestServer | Application,
        *,
        config: ClientConfig | None = None,
        auth: AuthInput = None,
        cookies: Mapping[str, str] | None = None,
        **kwargs: Unpack[ClientOptions],
    ) -> None:
        if isinstance(server, Application):
            server = TestServer(server)
        super().__init__(config, auth=auth, cookies=cookies, **_client_options(kwargs))
        self.server = server
        self._owns_server = False

    @property
    def app(self) -> Application:
        return self.server.app

    def url(self, path: str = "") -> str:
        return self.server.url(path)

    async def start(self) -> None:
        if not self.server.started:
            await self.server.start()
            self._owns_server = True
        self.base_url = URL.parse(self.server.base_url)

    async def aclose(self) -> None:
        """Close the client's connections, then stop the server if this client started it."""
        await super().aclose()
        if self._owns_server:
            self._owns_server = False
            await self.server.close()

    async def close(self) -> None:
        """Alias of :meth:`aclose`."""
        await self.aclose()

    async def __aenter__(self) -> Self:
        await self.start()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    def __repr__(self) -> str:
        return f"<TestClient {self.server!r}>"


class SyncTestClient(Client):
    """A blocking :class:`~wirehawk.client.Client` bound to a :class:`TestServer`.

    The server runs on a background thread, so plain (non-async) tests can use it.

    >>> with SyncTestClient(app) as client:
    ...     assert client.get("/hello").status_code == 200
    """

    __test__ = False
    _wirehawk_mock_bypass: ClassVar[bool] = True

    def __init__(
        self,
        server: TestServer | Application,
        *,
        config: ClientConfig | None = None,
        auth: AuthInput = None,
        cookies: Mapping[str, str] | None = None,
        **kwargs: Unpack[ClientOptions],
    ) -> None:
        if isinstance(server, Application):
            server = TestServer(server)
        super().__init__(config, auth=auth, cookies=cookies, **_client_options(kwargs))
        self.server = server
        self._owns_server = False

    @property
    def app(self) -> Application:
        return self.server.app

    def url(self, path: str = "") -> str:
        return self.server.url(path)

    def start(self) -> None:
        if not self.server.started:
            self.server.start_sync()
            self._owns_server = True
        self.base_url = URL.parse(self.server.base_url)

    def close(self) -> None:
        """Close the client's connections, then stop the server if this client started it."""
        super().close()
        if self._owns_server:
            self._owns_server = False
            self.server.close_sync()

    def __enter__(self) -> Self:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"<SyncTestClient {self.server!r}>"
