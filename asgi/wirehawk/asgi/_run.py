"""A server for one ASGI application, from Python."""

from __future__ import annotations

import importlib
import importlib.util
import inspect
import os
import sys
import traceback
from collections.abc import Callable
from typing import Final, cast

from wirehawk.web import Application, ServerConfig

from ._config import ASGIConfig
from ._mount import mount_asgi
from ._types import ASGIApp, Receive, Scope, Send

__all__ = ["AppImportError", "AppNotFoundError", "load_app", "run_asgi"]

_NOT_FOUND: Final = 3  # exit status of the process that checks the name


class AppNotFoundError(ImportError):
    """A name that stands for no ASGI application. The application's own errors are never this."""


class AppImportError(ImportError):
    """The application failed when it was tried out for the worker processes. Its own error is on ``stderr``."""


def _check_module(name: str) -> None:
    try:
        found = importlib.util.find_spec(name) is not None
    except ModuleNotFoundError as exc:
        if exc.name is None or not (name + ".").startswith(exc.name + "."):
            raise  # a module that a parent package needs
        found = False
    if not found:
        raise AppNotFoundError(f"no module {name!r}", name=name)


def _takes(function: Callable[..., object], *args: object) -> bool:
    try:
        signature = inspect.signature(function)
    except (TypeError, ValueError):  # it has none, such as one in C: the call will tell
        return True
    try:
        signature.bind(*args)
    except TypeError:
        return False
    return True


def _check_app(target: str, found: object) -> ASGIApp:
    if inspect.isclass(found) or not callable(found):
        raise AppNotFoundError(f"{target!r} is no ASGI application, but {found!r}")
    if not _takes(found, {}, None, None):
        raise AppNotFoundError(f"{target!r} does not take (scope, receive, send). Is it a factory?")
    return cast("ASGIApp", found)


def _find(target: str, factory: bool) -> object:
    """What the name stands for: an application, or the factory of one. Not called yet."""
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
    if not factory:
        return _check_app(target, found)
    if not callable(found):
        raise AppNotFoundError(f"{target!r} is no factory: it can't be called")
    if not _takes(found):
        raise AppNotFoundError(f"{target!r} is no factory: it needs arguments")
    return found


def load_app(target: str, *, factory: bool = False) -> ASGIApp:
    """The application that ``"package.module:name"`` stands for; with ``factory`` what calling it returns.

    :class:`AppNotFoundError`: there is none. An error inside the module is raised as it is.
    """
    found = _find(target, factory)
    return _check_app(target, cast("Callable[[], object]", found)()) if factory else cast("ASGIApp", found)


def _try_out(target: str, factory: bool, tell: int) -> None:  # pragma: no cover - ends with os._exit()
    """In a process of its own: whether the name stands for something. Never returns."""
    status = 1
    try:
        _find(target, factory)
        status = 0
    except AppNotFoundError as exc:
        os.write(tell, str(exc).encode("utf-8", "replace")[:4096])
        status = _NOT_FOUND
    except BaseException:
        traceback.print_exc()
    finally:
        try:
            sys.stdout.flush()
            sys.stderr.flush()
        finally:
            os._exit(status)  # waits for no thread of the application, runs nothing of the parent's


def _check_apart(target: str, factory: bool) -> None:
    """Find a wrong name before the workers do, each of them again and again.

    Another process does it: what is imported in this one, if only the package
    around the module, the workers would share.
    """
    if not hasattr(os, "fork"):
        return  # no workers either: the server says so
    sys.stdout.flush()
    sys.stderr.flush()
    read, write = os.pipe()
    try:
        try:
            pid = os.fork()
            if pid == 0:
                _try_out(target, factory, write)
        finally:
            os.close(write)
        status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
        if status == _NOT_FOUND:
            raise AppNotFoundError(os.read(read, 4096).decode())
    finally:
        os.close(read)
    if status < 0:
        raise AppImportError(f"{target!r} can't be imported: the process that tried ended with signal {-status}")
    if status:
        raise AppImportError(f"{target!r} can't be imported: see the error above")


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
    threads or connections of its own needs. One more process imports it
    before, to find a mistake in the name or the module:
    :class:`AppNotFoundError` or :class:`AppImportError`.

    >>> run_asgi("shop.main:app", server_config=HardenedServerConfig(workers=WorkersConfig(processes=4)))

    To serve more than that, :func:`mount_asgi` it. From asyncio code do that
    as well, with an :class:`~wirehawk.web.AsyncServer`.
    """
    app = Application(config=server_config)
    if isinstance(asgi_app, str):
        if app.config.workers.processes > 1:
            _check_apart(asgi_app, factory)
            imported = _Imported(asgi_app, factory)
            app.on_startup.append(imported.load)
            asgi_app = imported
        else:
            asgi_app = load_app(asgi_app, factory=factory)
    elif factory:
        raise TypeError("factory=True goes with the name of a factory: call it yourself, or pass 'module:name'")
    mount_asgi(app, asgi_app, config=config)
    app.run()
