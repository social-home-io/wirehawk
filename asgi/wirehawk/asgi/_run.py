"""A server for one ASGI application, from Python."""

from __future__ import annotations

import importlib
import importlib.util
import inspect
from typing import cast

from wirehawk.web import Application, ServerConfig

from ._config import ASGIConfig
from ._mount import mount_asgi
from ._types import ASGIApp, Receive, Scope, Send

__all__ = ["AppNotFoundError", "load_app", "run_asgi"]


class AppNotFoundError(ImportError):
    """A name that stands for no ASGI application. The application's own errors are never this."""


def _check_module(name: str) -> None:
    try:
        found = importlib.util.find_spec(name) is not None
    except ModuleNotFoundError as exc:
        if exc.name is None or not (name + ".").startswith(exc.name + "."):
            raise  # a module that a parent package needs
        found = False
    if not found:
        raise AppNotFoundError(f"no module {name!r}", name=name)


def load_app(target: str, *, factory: bool = False) -> ASGIApp:
    """The application that ``"package.module:name"`` stands for; with ``factory`` what calling it returns.

    :class:`AppNotFoundError`: there is none. An error inside the module is raised as it is.
    """
    module_name, colon, path = target.partition(":")
    if not (module_name and colon and path):
        raise AppNotFoundError(f"{target!r} is not of the form 'module:app'")
    _check_module(module_name)
    found: object = importlib.import_module(module_name)
    for name in path.split("."):
        try:
            found = getattr(found, name)
        except AttributeError:
            raise AppNotFoundError(f"{module_name!r} has no {path!r}", name=module_name) from None
    if factory:
        if not callable(found):
            raise AppNotFoundError(f"{target!r} is no factory: it can't be called")
        found = found()
    if inspect.isclass(found) or not callable(found):
        raise AppNotFoundError(f"{target!r} is no ASGI application, but {found!r}")
    return cast("ASGIApp", found)


class _Imported:
    """An application that each worker process imports for itself, when it starts.

    Imported before the fork, its threads, connections and locks would be
    the supervisor's.
    """

    def __init__(self, target: str, factory: bool) -> None:
        self._target = target
        self._factory = factory
        self._app: ASGIApp | None = None

    def load(self, _app: Application) -> None:
        if self._app is None:
            self._app = load_app(self._target, factory=self._factory)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        assert self._app is not None  # load() is a startup hook
        await self._app(scope, receive, send)


def run_asgi(
    asgi_app: ASGIApp | str,
    *,
    factory: bool = False,
    config: ASGIConfig | None = None,
    server_config: ServerConfig | None = None,
) -> None:
    """Serve an ASGI application and nothing else until SIGINT or SIGTERM (blocking).

    ``asgi_app`` can be its name, ``"package.module:app"``, or with
    ``factory=True`` that of a function that makes it. With several worker
    processes each one imports it then, which is what an application with
    threads or connections of its own needs.

    >>> run_asgi("shop.main:app", server_config=HardenedServerConfig(workers=WorkersConfig(processes=4)))

    To serve more than that, :func:`mount_asgi` it. From asyncio code do that
    as well, with an :class:`~wirehawk.web.AsyncServer`.
    """
    app = Application(config=server_config)
    if isinstance(asgi_app, str):
        if app.config.workers.processes > 1:
            _check_module(asgi_app.partition(":")[0])  # better here than in every worker
            imported = _Imported(asgi_app, factory)
            app.on_startup.append(imported.load)
            asgi_app = imported
        else:
            asgi_app = load_app(asgi_app, factory=factory)
    elif factory:
        raise TypeError("factory=True goes with the name of a factory: call it yourself, or pass 'module:name'")
    mount_asgi(app, asgi_app, config=config)
    app.run()
