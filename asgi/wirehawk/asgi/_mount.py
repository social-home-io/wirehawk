"""An ASGI application as routes of a wirehawk application."""

from __future__ import annotations

import inspect
import re
import weakref
from types import MethodType
from typing import Any, Final, Unpack

from wirehawk.web import Application, AsyncRequest, HTTPNotFound, RouteOptions, StreamResponse

from ._config import ASGIConfig, Lifespan
from ._http import HTTPExchange
from ._lifespan import LifespanRunner
from ._scope import connection_scope
from ._types import ASGIApp
from ._websocket import WebSocketExchange

__all__ = ["mount_asgi"]

_ENCODED_SLASH: Final = re.compile("%2f", re.IGNORECASE)
_ASGI_HTTP: Final = {"version": "3.0", "spec_version": "2.3"}
_ASGI_WEBSOCKET: Final = {"version": "3.0", "spec_version": "2.4"}  # sending after the end raises an OSError


#: The lifespans of the ASGI applications that are mounted in an application, those that are ``OFF`` included.
_lifespans: weakref.WeakKeyDictionary[Application, list[LifespanRunner]] = weakref.WeakKeyDictionary()


def _same(one: ASGIApp, other: ASGIApp) -> bool:
    """Not ``==``: two applications may compare equal and are two all the same."""
    if isinstance(one, MethodType) and isinstance(other, MethodType):  # a new object each time it is looked up
        return one.__self__ is other.__self__ and one.__func__ is other.__func__
    return one is other


def _lifespan(app: Application, asgi_app: ASGIApp, mode: Lifespan) -> LifespanRunner:
    """The one of ``asgi_app``, however often it is mounted in ``app``; a new one is not in ``_lifespans`` yet."""
    for runner in _lifespans.get(app, ()):
        if _same(runner.app, asgi_app):
            if runner.mode is not mode:
                raise ValueError(
                    f"the ASGI application is mounted with lifespan={runner.mode.name} already, "
                    f"and can't have lifespan={mode.name} here: it has one lifespan for all its mounts"
                )
            return runner
    return LifespanRunner(asgi_app, mode)


class _Mount:
    """One ASGI application under one path."""

    def __init__(self, asgi_app: ASGIApp, prefix: str, config: ASGIConfig, lifespan: LifespanRunner | None) -> None:
        self._app = asgi_app
        self._prefix = prefix
        self._root_path = config.root_path
        self._lifespan = lifespan

    def _check_path(self, request: AsyncRequest) -> None:
        """404 for an encoded slash that hides the path of another route.

        It is no separator for the router, but it is one for the application, which routes by the decoded
        path: it would serve what another route, or another mount, answers or protects.
        """
        # In the routes that led here: they may have changed since.
        routes = request._routes if request._routes is not None else request.app.router
        route = routes.resolve(request.method, request.path).route
        if route is None or route.handler != self.handle:
            raise HTTPNotFound()

    async def handle(self, request: AsyncRequest) -> StreamResponse | None:
        if "%" in request.raw_path and _ENCODED_SLASH.search(request.raw_path) is not None:
            self._check_path(request)
        scope = connection_scope(request, self._root_path, self._prefix)
        if request.is_websocket and request.method in ("GET", "CONNECT"):
            scope["type"] = "websocket"
            scope["asgi"] = _ASGI_WEBSOCKET.copy()
            scope["scheme"] = "wss" if scope["scheme"] == "https" else "ws"
            offered = request.headers.get_all("sec-websocket-protocol")
            scope["subprotocols"] = [name for value in offered for part in value.split(",") if (name := part.strip())]
            scope["extensions"] = {"websocket.http.response": {}}
            self._add_state(scope)
            return await WebSocketExchange(request).run(self._app, scope)
        scope["type"] = "http"
        scope["asgi"] = _ASGI_HTTP.copy()
        scope["method"] = request.method
        self._add_state(scope)
        return await HTTPExchange(request).run(self._app, scope)

    def _add_state(self, scope: dict[str, Any]) -> None:
        if self._lifespan is not None and (state := self._lifespan.state()) is not None:
            scope["state"] = state


def mount_asgi(
    app: Application,
    asgi_app: ASGIApp,
    path: str = "/",
    *,
    config: ASGIConfig | None = None,
    **options: Unpack[RouteOptions],
) -> None:
    """Serve ``asgi_app`` under ``path`` of ``app``, next to the routes, middlewares and other mounts it has.

    >>> app = Application(config=HardenedServerConfig())
    >>> mount_asgi(app, fastapi_app, "/api", max_body_size=10 * 2**20)

    Routes registered before win over the mount, those after it don't. The
    application finds ``path`` in its ``root_path``. ``options`` are those of
    any route (:meth:`Application.route <wirehawk.web.Application.route>`) and
    hold for all its requests.

    Not in threaded mode: an ASGI application needs an event loop, so the
    server refuses to start there.
    """
    if inspect.isclass(asgi_app):
        raise TypeError(f"mount_asgi() needs an ASGI application, not the class {asgi_app.__name__}: create it first")
    if not callable(asgi_app):
        raise TypeError(f"mount_asgi() needs an ASGI application, not {type(asgi_app).__name__}")
    if not path.startswith("/"):
        raise ValueError(f"path must start with '/', got {path!r}")
    prefix = path.rstrip("/")
    if "{" in prefix or "%" in prefix or not prefix.isascii():
        raise ValueError(f"path must be plain ASCII text without parameters, got {path!r}")
    config = config or ASGIConfig()
    lifespan = _lifespan(app, asgi_app, config.lifespan)
    told = lifespan.mode is not Lifespan.OFF
    mount = _Mount(asgi_app, prefix, config, lifespan if told else None)
    if prefix:
        app.add_route("*", prefix, mount.handle, **options)
    app.add_route("*", prefix + "/{path:.*}", mount.handle, **options)
    if lifespan not in (known := _lifespans.setdefault(app, [])):
        known.append(lifespan)
        if told:
            app.on_startup.append(lifespan.startup)
            app.on_cleanup.append(lifespan.cleanup)
