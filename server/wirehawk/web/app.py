"""The :class:`Application`: routes, middlewares, lifecycle hooks and shared state."""

from __future__ import annotations

import asyncio
import inspect
import logging
from collections.abc import Awaitable, Callable, Iterable
from ipaddress import IPv4Network, IPv6Network
from typing import TYPE_CHECKING, Any, TypeVar, cast, overload

from ._prepare import ResponsePrepareHook
from .auth import AuthConfig, NetworkList, NetworksOption, check_auth, check_networks
from .config import ServerConfig
from .cors import CORSConfig, check_cors
from .cross_site import CrossSiteConfig, check_cross_site
from .decoys import Decoys
from .keys import AppKey, AppState
from .login import LoginProtection
from .middleware import MiddlewareFunc
from .plain_http import PlainHTTP, PlainHTTPOption, check_plain_http
from .rate_limit import RateLimit, RateLimitOption, RateLimitTiers, check_rate_limit
from .refusals import RefusalConfig, check_refusals
from .routing import Route, RouteMethods, Router, RouteUpdate
from .security import SecurityEvent, SecurityEvents
from .throttle import BanList

if TYPE_CHECKING:
    from ._prepare import ResponsePrepare
    from .protection import ProtectionReport
    from .server import AsyncServer, SyncServer

__all__ = ["Application", "LifecycleHook", "ResponsePrepareHook"]

log = logging.getLogger("wirehawk.web")

LifecycleHook = Callable[["Application"], Awaitable[None] | None]

T = TypeVar("T")


class Application(RouteMethods):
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
        on_security_event: Callable[[SecurityEvent], Awaitable[None] | None] | None = None,
        request_context: bool = False,
        runtime_routes: bool = False,
        cross_site: CrossSiteConfig | None = None,
        refusals: RefusalConfig | None = None,
        rate_limit: RateLimitOption = None,
        plain_http: PlainHTTPOption = PlainHTTP.ALLOW,
    ) -> None:
        check_cors(cors)
        check_cross_site(cross_site)
        check_auth(auth)
        check_refusals(refusals)
        if login_protection is not None and not isinstance(login_protection, LoginProtection):
            raise TypeError(
                f"login_protection must be a LoginProtection or None, not {type(login_protection).__name__}"
            )
        if auth is not None and auth._managed and login_protection is None:
            raise ValueError(
                "AuthConfig.identify needs Application(login_protection=LoginProtection(...)): it counts the "
                "attempts that identify opens around verify (or leave identify out)"
            )
        if not isinstance(request_context, bool):
            raise TypeError(f"request_context must be a bool, got {type(request_context).__name__}")
        self._cors = cors
        self._least_io_threads = 2  # that serve, unless there are fewer CPUs (IoThreadScaling.ADAPTIVE)
        self._cross_site = cross_site
        self._auth = auth
        self._networks = check_networks(networks)
        self._plain_http = check_plain_http(plain_http)
        self._login_protection = login_protection
        self._security_events = None if on_security_event is None else SecurityEvents(on_security_event)
        self._refusals = refusals
        self._request_context = request_context
        self._limits = check_rate_limit(rate_limit)
        self.config = config or ServerConfig()
        self.router = Router(runtime_routes=runtime_routes)
        self.middlewares: list[MiddlewareFunc] = list(middlewares)
        self.on_startup: list[LifecycleHook] = []
        self.on_shutdown: list[LifecycleHook] = []
        self.on_cleanup: list[LifecycleHook] = []
        #: Called with ``(request, response)`` right before every response's
        #: status line and headers are sent; may change headers, cookies,
        #: status and (``Response``) body. ``async def`` or plain ``def``, in
        #: both execution modes. Read when the server starts, after the
        #: ``on_startup`` hooks ran.
        self.on_response_prepare: list[ResponsePrepareHook] = []
        #: The hooks and compression of the server started last (cleared when it stops), for mocked
        #: requests: those of a server have its own.
        self._response_prepare: ResponsePrepare | None = None
        self._state: dict[Any, Any] = AppState()
        self._decoys: Decoys | None = None
        self._frozen = False

    @property
    def cors(self) -> CORSConfig | None:
        """Which other web origins may read responses (``None``: no CORS); a route's ``cors`` replaces it."""
        return self._cors

    @property
    def cross_site(self) -> CrossSiteConfig | None:
        """Refuses requests that other sites make a browser send (``None``: it doesn't check).

        Not on routes with ``CrossSite.ALLOW``.
        """
        return self._cross_site

    @property
    def auth(self) -> AuthConfig[Any] | None:
        """Who may call the routes without ``AuthPolicy.PUBLIC`` (``None``: no route needs a login)."""
        return self._auth

    @property
    def networks(self) -> NetworkList | tuple[IPv4Network | IPv6Network, ...] | None:
        """Which clients may call the routes without ``networks`` of their own (``None``: all).

        By :attr:`Request.client_ip`. A route's ``networks`` replace them:
        ``["0.0.0.0/0", "::/0"]`` opens it to every address. Others get a 403 also
        where no route matches.
        """
        return self._networks

    @property
    def plain_http(self) -> PlainHTTP | NetworkList | tuple[IPv4Network | IPv6Network, ...]:
        """What becomes of requests over plain HTTP, for the routes without ``plain_http`` of their own.

        With networks, clients with a :attr:`Request.client_ip` in one of them may use it, and for
        others it is ``PlainHTTP.REDIRECT``. That also holds where no route matches.
        """
        return self._plain_http

    @property
    def login_protection(self) -> LoginProtection | None:
        """What :meth:`Request.login_attempt` counts by (``None``: the application limits no logins).

        With ``bans`` and :attr:`BanScope.APPLICATION`, its default, the
        application refuses banned clients on every route with a 403.
        """
        return self._login_protection

    @property
    def on_security_event(self) -> Callable[[SecurityEvent], Awaitable[None] | None] | None:
        """Called with each :class:`SecurityEvent` (``None``: nothing is reported).

        A plain ``def`` is called where the decision is made: on the event loop
        or a worker thread, so it must not block. An ``async def`` runs on the
        server's event loop, or on that of the lifecycle hooks in ``THREADED``
        mode, one call at a time, and no request waits for it. An ``Exception``
        is logged and changes nothing about the request.
        """
        return None if self._security_events is None else self._security_events.callback

    @property
    def refusals(self) -> RefusalConfig | None:
        """Reports what the server refuses before a handler runs (``None``: nothing is counted)."""
        return self._refusals

    @property
    def rate_limit(self) -> tuple[RateLimit | RateLimitTiers, ...]:
        """The limits of the routes that have no ``rate_limit`` of their own, which share their counts (empty: none).

        A route's ``rate_limit`` replaces them: ``None`` for no limit.
        """
        return () if self._limits is None else self._limits.all

    @property
    def request_context(self) -> bool:
        """Whether :func:`~wirehawk.web.current_request` finds the requests of this application."""
        return self._request_context

    @property
    def runtime_routes(self) -> bool:
        """Whether routes can be added and removed while the server runs (:meth:`update_routes`).

        ``False``, the default: the routes are fixed once the server started.
        """
        return self.router.runtime_routes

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
    def _add(self, route: Route) -> Route:
        return self.router.add(route)

    def add_decoys(self, paths: Iterable[str], *, bans: BanList) -> None:
        """Count requests for ``paths``, which only scanners ask for, towards a ban of the client.

        >>> bans = BanList(strikes=3)
        >>> app = Application(middlewares=[AsyncBanMiddleware(bans)])
        >>> app.add_decoys(["/.env", "/wp-login.php"], bans=bans)

        Each request with any method is a strike in ``bans``, a security event, and
        gets the ordinary 404 of an unknown path. What a web page may have
        made a browser send is reported, but no strike: a request with
        ``Accept-Language``, ``Origin``, ``Referer`` or ``Sec-Fetch-Site``.

        The paths are written as in ``request.path``, without patterns. The server
        doesn't start with a decoy that a route answers. Add them before that.
        """
        if self._frozen:
            raise RuntimeError("add_decoys() was called after the server started")
        decoys = self._decoys or Decoys()
        decoys.add(paths, bans)
        self._decoys = decoys

    def update_routes(self) -> RouteUpdate:
        """Add and remove routes in one step: ``with app.update_routes() as update:`` (see :class:`RouteUpdate`).

        Before the server starts, for every application. While it runs, only
        with ``Application(runtime_routes=True)``: otherwise a ``RuntimeError``.
        """
        return self.router.update_routes()

    def url_for(self, name: str, **params: str) -> str:
        return self.router.named(name).url_for(**params)

    def protection_report(self, config: ServerConfig | None = None) -> ProtectionReport:
        """What the server checks before each route's handler runs, after all defaults.

        For a review, or a test that compares it with an approved copy. It
        covers the routes registered so far. ``config`` is that of the server
        if it has one of its own, as in :meth:`run`; by default :attr:`config`.
        """
        from .protection import make_report  # import cycle

        return make_report(self, self.config if config is None else config)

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
        await self._run_all_hooks("on_shutdown", self.on_shutdown)

    async def cleanup(self) -> None:
        await self._run_all_hooks("on_cleanup", reversed(self.on_cleanup))

    async def _run_hooks(self, hooks: Iterable[LifecycleHook]) -> None:
        for hook in hooks:
            result = hook(self)
            if inspect.isawaitable(result):
                await result

    async def _run_all_hooks(self, name: str, hooks: Iterable[LifecycleHook]) -> None:
        """Run every hook, also after one that failed: each may release something of its own.

        A cancellation of the caller ends them, though.
        """
        errors: list[Exception] = []
        task = asyncio.current_task()
        cancelled = task.cancelling() if task is not None else 0
        for hook in hooks:
            try:
                await self._run_hooks((hook,))
            except Exception as exc:
                errors.append(exc)
                # The hook may have raised this in place of the CancelledError, which won't come again.
                if task is not None and task.cancelling() > cancelled:
                    break
            except BaseException:
                for error in errors:  # nobody gets to see them otherwise
                    log.error("Error in an %s hook", name, exc_info=error)
                raise
        if len(errors) == 1:
            raise errors[0]
        if errors:
            raise ExceptionGroup(f"{len(errors)} {name} hooks failed", errors)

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
