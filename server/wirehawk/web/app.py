"""The :class:`Application`: routes, middlewares, lifecycle hooks and shared state."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Collection, Iterable
from ipaddress import IPv4Network, IPv6Network
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypeVar, cast, overload

from ._prepare import ResponsePrepareHook
from .auth import AuthConfig, NetworkList, NetworksOption, check_auth, check_networks
from .config import ServerConfig
from .cors import CORSConfig, check_cors
from .keys import AppKey, AppState
from .listener import Listener
from .login import LoginProtection
from .middleware import MiddlewareFunc
from .routing import Handler, Route, RouteDecorators, RouteDef, Router
from .security import SecurityEvent, SecurityEvents
from .static import StaticFiles
from .view import View

if TYPE_CHECKING:
    from ._prepare import ResponsePrepare
    from .server import AsyncServer, SyncServer
    from .signed_links import SignedLinks

__all__ = ["Application", "LifecycleHook", "ResponsePrepareHook"]

LifecycleHook = Callable[["Application"], Awaitable[None] | None]

T = TypeVar("T")


class Application(RouteDecorators):
    """A web application.

    Handlers may be ``async def`` (receive :class:`~wirehawk.web.AsyncRequest`)
    or plain ``def`` (receive :class:`~wirehawk.web.SyncRequest`).

    Shared state lives in :attr:`state` (a ``dict``); ``app[key]`` item
    access is a shortcut for ``app.state[key]``. Keys are :class:`AppKey`
    objects (typed: ``app[DB]`` is a ``Database``) or plain strings. The
    application is not a mapping: ``app.get(path)`` is the GET route
    decorator, so the typed getter is ``app.state.get(key, default)``.

    >>> app = Application()
    >>> @app.get("/hello/{name}")
    ... async def hello(request):
    ...     return Response(text=f"hello {request.match_info['name']}")
    >>> app.run()
    """

    def __init__(
        self,
        *,
        config: ServerConfig | None = None,
        middlewares: Iterable[MiddlewareFunc] = (),
        cors: CORSConfig | None = None,
        auth: AuthConfig[Any] | None = None,
        networks: NetworksOption = None,
        login_protection: LoginProtection | None = None,
        on_security_event: Callable[[SecurityEvent], None] | None = None,
        request_context: bool = False,
    ) -> None:
        check_cors(cors)
        check_auth(auth)
        if login_protection is not None and not isinstance(login_protection, LoginProtection):
            raise TypeError(
                f"login_protection must be a LoginProtection or None, not {type(login_protection).__name__}"
            )
        if auth is not None and auth.identify is not None and login_protection is None:
            raise ValueError(
                "AuthConfig.identify needs Application(login_protection=LoginProtection(...)): it counts the "
                "attempts that identify opens around verify (or leave identify out)"
            )
        if not isinstance(request_context, bool):
            raise TypeError(f"request_context must be a bool, got {type(request_context).__name__}")
        self._cors = cors
        self._auth = auth
        self._networks = check_networks(networks)
        self._login_protection = login_protection
        #: The Unix listeners that served this application, by Exchange.listener (Request.listener reads it).
        #: Entries stay: a handler may ask after its listener stopped, and the ids are never used twice.
        self._listeners: dict[int, Listener] = {}
        self._security_events = None if on_security_event is None else SecurityEvents(on_security_event)
        self._request_context = request_context
        self.config = config or ServerConfig()
        self.router = Router()
        self.middlewares: list[MiddlewareFunc] = list(middlewares)
        self.on_startup: list[LifecycleHook] = []
        self.on_shutdown: list[LifecycleHook] = []
        self.on_cleanup: list[LifecycleHook] = []
        #: Called with ``(request, response)`` right before every response's
        #: status line and headers are sent; may change headers, cookies,
        #: status and (``Response``) body. ``async def`` or plain ``def``, in
        #: both execution modes. Read when the server starts, after the
        #: ``on_startup`` hooks ran; one running server per application.
        self.on_response_prepare: list[ResponsePrepareHook] = []
        #: Set by the running server (cleared when it stops): the hooks and
        #: compression applied before each head.
        self._response_prepare: ResponsePrepare | None = None
        self._state: dict[Any, Any] = AppState()
        self._frozen = False

    @property
    def cors(self) -> CORSConfig | None:
        """Which other web origins may read responses (``None``: no CORS); a route's ``cors`` replaces it."""
        return self._cors

    @property
    def auth(self) -> AuthConfig[Any] | None:
        """Who may call the routes that are not ``public`` (``None``: no route needs a login)."""
        return self._auth

    @property
    def networks(self) -> NetworkList | tuple[IPv4Network | IPv6Network, ...] | None:
        """Which clients may call the routes without ``networks`` of their own, ``public`` or not (``None``: all).

        By :attr:`Request.client_ip`. A route's ``networks`` replace them:
        ``["0.0.0.0/0", "::/0"]`` opens it to every address.
        """
        return self._networks

    @property
    def login_protection(self) -> LoginProtection | None:
        """What :meth:`Request.login_attempt` counts by (``None``: the application limits no logins).

        With ``bans`` and :attr:`BanScope.APPLICATION`, its default, the
        application refuses banned clients on every route with a 403.
        """
        return self._login_protection

    @property
    def on_security_event(self) -> Callable[[SecurityEvent], None] | None:
        """Called with each :class:`SecurityEvent` (``None``: nothing is reported).

        A plain ``def``, called where the decision is made: on the event loop or
        a worker thread, so it must not block. An ``Exception`` it raises is
        logged and changes nothing about the request.
        """
        return None if self._security_events is None else self._security_events.callback

    @property
    def request_context(self) -> bool:
        """Whether :func:`~wirehawk.web.current_request` finds the requests of this application."""
        return self._request_context

    @property
    def state(self) -> AppState:
        """Application-wide shared state (database pools, caches, ...), keyed by :class:`AppKey` or ``str``.

        A ``dict`` (:class:`AppState` only adds typing: ``state.get(DB)`` is
        a ``Database | None``). Assigning another ``dict`` stores it as is.
        """
        return cast(AppState, self._state)

    @state.setter
    def state(self, value: dict[Any, Any]) -> None:
        self._state = value

    # ------------------------------------------------------------ state shortcuts (app[DB] = ...)
    @overload
    def __getitem__(self, key: AppKey[T]) -> T: ...
    @overload
    def __getitem__(self, key: str) -> Any: ...
    def __getitem__(self, key: str | AppKey[Any]) -> Any:
        return self._state[key]

    @overload
    def __setitem__(self, key: AppKey[T], value: T) -> None: ...
    @overload
    def __setitem__(self, key: str, value: Any) -> None: ...
    def __setitem__(self, key: str | AppKey[Any], value: Any) -> None:
        self._state[key] = value

    def __delitem__(self, key: str | AppKey[Any]) -> None:
        del self._state[key]

    def __contains__(self, key: object) -> bool:
        return key in self._state

    # Not a container to iterate: without this, the __getitem__ above would
    # make iter(app) silently try app[0], app[1], ...
    __iter__ = None

    # ------------------------------------------------------------ routes
    def add_route(
        self,
        method: str,
        path: str,
        handler: Handler,
        *,
        name: str | None = None,
        max_body_size: int | None = None,
        body_read_timeout: float | None = None,
        write_timeout: float | None = None,
        cors: CORSConfig | None = None,
        public: bool = False,
        permissions: Collection[str] = (),
        networks: NetworksOption = None,
        signed: SignedLinks | None = None,
    ) -> Route:
        """Register ``handler``; ``max_body_size`` caps the route's request bodies.

        ``None`` (the default) keeps the server's ``ServerLimits.max_body_size``;
        0 means unlimited. The cap may be higher or lower than the server's.

        ``body_read_timeout`` and ``write_timeout`` (seconds) replace the
        server's ``ServerTimeouts.body_read`` and ``ServerTimeouts.write`` for
        the route; a request or response may set its own
        (:meth:`Request.set_body_read_timeout`, :attr:`StreamResponse.write_timeout`).

        ``cors`` replaces the application's :attr:`cors` for the route.

        If the application has an :attr:`auth` config, a ``public`` route needs
        no credentials, and ``permissions`` are what the caller must have.

        ``networks``: only clients whose :attr:`Request.client_ip` is in one of
        them may call the route, ``public`` or not. A :class:`NetworkList` can
        change at runtime. ``None``: the application's :attr:`networks`.

        ``signed`` also requires a valid link of these
        :class:`~wirehawk.web.SignedLinks`, on ``public`` routes too: without
        one, the answer is 403 and the handler doesn't run. It is for ``GET``,
        ``HEAD`` and views without other methods.
        """
        return self.router.add_route(
            method,
            path,
            handler,
            name=name,
            max_body_size=max_body_size,
            body_read_timeout=body_read_timeout,
            write_timeout=write_timeout,
            cors=cors,
            public=public,
            permissions=permissions,
            networks=networks,
            signed=signed,
        )

    def add_view(
        self,
        path: str,
        view: type[View],
        *,
        name: str | None = None,
        max_body_size: int | None = None,
        body_read_timeout: float | None = None,
        write_timeout: float | None = None,
        cors: CORSConfig | None = None,
        public: bool = False,
        permissions: Collection[str] = (),
        networks: NetworksOption = None,
        signed: SignedLinks | None = None,
    ) -> Route:
        """Route every method at ``path`` to a :class:`~wirehawk.web.AsyncView` or :class:`~wirehawk.web.SyncView`."""
        return self.router.add_view(
            path,
            view,
            name=name,
            max_body_size=max_body_size,
            body_read_timeout=body_read_timeout,
            write_timeout=write_timeout,
            cors=cors,
            public=public,
            permissions=permissions,
            networks=networks,
            signed=signed,
        )

    def add_routes(self, routes: Iterable[RouteDef]) -> None:
        for r in routes:
            self.add_route(
                r.method,
                r.path,
                r.handler,
                name=r.name,
                max_body_size=r.max_body_size,
                body_read_timeout=r.body_read_timeout,
                write_timeout=r.write_timeout,
                cors=r.cors,
                public=r.public,
                permissions=r.permissions,
                networks=r.networks,
                signed=r.signed,
            )

    def _register(
        self,
        method: str,
        path: str,
        handler: Handler,
        name: str | None,
        *,
        max_body_size: int | None = None,
        body_read_timeout: float | None = None,
        write_timeout: float | None = None,
        cors: CORSConfig | None = None,
        public: bool = False,
        permissions: Collection[str] = (),
        networks: NetworksOption = None,
        signed: SignedLinks | None = None,
    ) -> None:
        self.add_route(
            method,
            path,
            handler,
            name=name,
            max_body_size=max_body_size,
            body_read_timeout=body_read_timeout,
            write_timeout=write_timeout,
            cors=cors,
            public=public,
            permissions=permissions,
            networks=networks,
            signed=signed,
        )

    def add_static(
        self,
        prefix: str,
        directory: str | Path,
        *,
        name: str | None = None,
        show_hidden: bool = False,
        follow_symlinks: bool = False,
        index: str | None = "index.html",
        chunk_size: int | None = None,
        write_timeout: float | None = None,
        cors: CORSConfig | None = None,
        public: bool = False,
        permissions: Collection[str] = (),
        networks: NetworksOption = None,
        signed: SignedLinks | None = None,
    ) -> Route:
        """Serve files below ``directory`` at ``prefix/...`` (options: see :class:`StaticFiles`).

        ``write_timeout``, ``cors``, ``public``, ``permissions``, ``networks`` and
        ``signed`` as in :meth:`add_route`.
        """
        files = StaticFiles(
            Path(directory),
            show_hidden=show_hidden,
            follow_symlinks=follow_symlinks,
            index=index,
            chunk_size=chunk_size,
        )
        return self.router.add(
            Route(
                "GET",
                "/" + prefix.strip("/"),
                files,
                name,
                prefix=True,
                write_timeout=write_timeout,
                cors=cors,
                public=public,
                permissions=permissions,
                networks=networks,
                signed=signed,
            )
        )

    def url_for(self, name: str, **params: str) -> str:
        return self.router.named(name).url_for(**params)

    # ------------------------------------------------------------ lifecycle
    def freeze(self) -> None:
        if not self._frozen:
            self._frozen = True
            self.router.freeze()

    @property
    def frozen(self) -> bool:
        return self._frozen

    async def startup(self) -> None:
        await self._run_hooks(self.on_startup)

    async def shutdown(self) -> None:
        await self._run_hooks(self.on_shutdown)

    async def cleanup(self) -> None:
        await self._run_hooks(reversed(self.on_cleanup))

    async def _run_hooks(self, hooks: Iterable[LifecycleHook]) -> None:
        for hook in hooks:
            result = hook(self)
            if inspect.isawaitable(result):
                await result

    # ------------------------------------------------------------ serving
    def make_async_server(self, config: ServerConfig | None = None) -> AsyncServer:
        """An :class:`~wirehawk.web.AsyncServer` for this application (``config`` replaces :attr:`config`)."""
        from .server import AsyncServer

        return AsyncServer(self, config)

    def make_sync_server(self, config: ServerConfig | None = None) -> SyncServer:
        """A :class:`~wirehawk.web.SyncServer` for this application (``config`` replaces :attr:`config`)."""
        from .server import SyncServer

        return SyncServer(self, config)

    def run(self, config: ServerConfig | None = None) -> None:
        """Serve until SIGINT/SIGTERM (blocking; ``self.make_sync_server(config).run()``).

        The process entry point: it forks worker processes when
        ``WorkersConfig.processes > 1``. From asyncio code, use
        ``await self.make_async_server(config).run()``.
        """
        self.make_sync_server(config).run()
