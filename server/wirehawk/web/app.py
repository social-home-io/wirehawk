"""The :class:`Application`: routes, middlewares, lifecycle hooks and shared state."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Iterable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .config import ServerConfig
from .middleware import MiddlewareFunc
from .routing import Handler, Route, Router, RouteTableDef
from .static import StaticFiles

if TYPE_CHECKING:
    from .server import Server

__all__ = ["Application", "LifecycleHook"]

LifecycleHook = Callable[["Application"], Awaitable[None] | None]


class Application:
    """A web application.

    Handlers may be ``async def`` (receive :class:`~wirehawk.web.Request`)
    or plain ``def`` (receive :class:`~wirehawk.web.SyncRequest`).

    Shared state lives in :attr:`state` (a plain ``dict``); ``app["db"]``
    item access is a shortcut for ``app.state["db"]``. The application is not
    a mapping: ``app.get(path)`` is the GET route decorator.

    >>> app = Application()
    >>> @app.get("/hello/{name}")
    ... async def hello(request):
    ...     return Response(text=f"hello {request.match_info['name']}")
    >>> app.run()
    """

    def __init__(self, *, config: ServerConfig | None = None, middlewares: Iterable[MiddlewareFunc] = ()) -> None:
        self.config = config or ServerConfig()
        self.router = Router()
        self.middlewares: list[MiddlewareFunc] = list(middlewares)
        self.on_startup: list[LifecycleHook] = []
        self.on_shutdown: list[LifecycleHook] = []
        self.on_cleanup: list[LifecycleHook] = []
        #: Application-wide shared state (database pools, caches, ...).
        self.state: dict[str, Any] = {}
        self._frozen = False

    # ------------------------------------------------------------ state shortcuts (app["db"] = ...)
    def __getitem__(self, key: str) -> Any:
        return self.state[key]

    def __setitem__(self, key: str, value: Any) -> None:
        self.state[key] = value

    def __delitem__(self, key: str) -> None:
        del self.state[key]

    def __contains__(self, key: object) -> bool:
        return key in self.state

    # Not a container to iterate: without this, the __getitem__ above would
    # make iter(app) silently try app[0], app[1], ...
    __iter__ = None

    # ------------------------------------------------------------ routes
    def add_route(self, method: str, path: str, handler: Handler, *, name: str | None = None) -> Route:
        return self.router.add_route(method, path, handler, name=name)

    def add_routes(self, routes: RouteTableDef | Iterable[Any]) -> None:
        for r in routes:
            self.add_route(r.method, r.path, r.handler, name=r.name)

    def route(self, method: str, path: str, *, name: str | None = None) -> Callable[[Handler], Handler]:
        def decorator(handler: Handler) -> Handler:
            self.add_route(method, path, handler, name=name)
            return handler

        return decorator

    def get(self, path: str, **kw: Any) -> Callable[[Handler], Handler]:
        return self.route("GET", path, **kw)

    def post(self, path: str, **kw: Any) -> Callable[[Handler], Handler]:
        return self.route("POST", path, **kw)

    def put(self, path: str, **kw: Any) -> Callable[[Handler], Handler]:
        return self.route("PUT", path, **kw)

    def patch(self, path: str, **kw: Any) -> Callable[[Handler], Handler]:
        return self.route("PATCH", path, **kw)

    def delete(self, path: str, **kw: Any) -> Callable[[Handler], Handler]:
        return self.route("DELETE", path, **kw)

    def websocket(self, path: str, **kw: Any) -> Callable[[Handler], Handler]:
        """Route for WebSocket handlers (GET upgrades and HTTP/2-3 extended CONNECT)."""

        def decorator(handler: Handler) -> Handler:
            self.add_route("GET", path, handler, **kw)
            self.add_route("CONNECT", path, handler)
            return handler

        return decorator

    def add_static(self, prefix: str, directory: str | Path, *, name: str | None = None, **options: Any) -> Route:
        """Serve files below ``directory`` at ``prefix/...`` (see :class:`StaticFiles`)."""
        files = StaticFiles(Path(directory), **options)
        return self.router.add(Route("GET", "/" + prefix.strip("/"), files, name, prefix=True))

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
    def make_server(self, config: ServerConfig | None = None) -> Server:
        from .server import Server

        return Server(self, config)

    def run(self, config: ServerConfig | None = None) -> None:
        """Serve until SIGINT/SIGTERM (blocking)."""
        self.make_server(config).run()
