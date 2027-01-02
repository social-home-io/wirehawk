"""What the packages for applications with another interface (ASGI, WSGI) share to serve one from its name.

Not public: for the packages that are released together with the server.
"""

from __future__ import annotations

import argparse
import contextlib
import importlib
import importlib.util
import inspect
import logging
import os
import signal
import sys
import threading
import traceback
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any, Final, cast

from wirehawk.exceptions import BindError, TLSError
from wirehawk.tls import TLSConfig

from .app import Application
from .config import AccessLogConfig, ExecutionConfig, HardenedServerConfig, ListenConfig, ServerConfig, WorkersConfig

__all__ = [
    "AppImportError",
    "AppNotFoundError",
    "Imported",
    "Interface",
    "add_server_options",
    "load_app",
    "prepare_app",
    "run_command",
    "server_config",
]

_NOT_FOUND: Final = 3  # exit status of the process that checks the name
#: What ends this process, and with it the one that checks the name.
_ENDS: Final = tuple(getattr(signal, name) for name in ("SIGINT", "SIGTERM", "SIGHUP") if hasattr(signal, name))


@dataclass(frozen=True, slots=True, kw_only=True)
class Interface:
    """What an application is called with."""

    name: str  # such as "ASGI"
    arguments: tuple[str, ...]
    #: What an object is in place of such an application; ``None``: it can be one, by all but its arguments.
    mistaken: Callable[[object], str | None]


class AppNotFoundError(ImportError):
    """A name that stands for no such application. The application's own errors are never this."""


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
        signature = inspect.signature(function, follow_wrapped=False)
    except (TypeError, ValueError):  # it has none, such as one in C: the call will tell
        return True
    try:
        signature.bind(*args)
    except TypeError:
        return False
    return True


def _check_app(target: str, interface: Interface, found: object) -> object:
    if (mistaken := interface.mistaken(found)) is not None:
        raise AppNotFoundError(f"{target!r} is no {interface.name} application, but {mistaken}")
    if not _takes(cast("Callable[..., object]", found), *interface.arguments):
        raise AppNotFoundError(f"{target!r} does not take ({', '.join(interface.arguments)}). Is it a factory?")
    return found


def _find(target: str, interface: Interface, factory: bool) -> object:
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
        return _check_app(target, interface, found)
    if not callable(found):
        raise AppNotFoundError(f"{target!r} is no factory: it can't be called")
    if not _takes(found):
        raise AppNotFoundError(f"{target!r} is no factory: it needs arguments")
    return found


def load_app(target: str, interface: Interface, *, factory: bool = False) -> object:
    """The application that ``"package.module:name"`` stands for; with ``factory`` what calling it returns.

    :class:`AppNotFoundError`: there is none. An error inside the module is raised as it is.
    """
    found = _find(target, interface, factory)
    return _check_app(target, interface, cast("Callable[[], object]", found)()) if factory else found


def _try_out(  # pragma: no cover - ends with os._exit()
    target: str, interface: Interface, factory: bool, tell: int, held: set[int]
) -> None:
    """In a process of its own: whether the name stands for something. Never returns.

    ``held``: the signals that were blocked before the fork.
    """
    status = 1
    try:
        for number in _ENDS:
            if signal.getsignal(number) is not signal.SIG_IGN:
                signal.signal(number, signal.SIG_DFL)  # no traceback next to the parent's own end
        signal.pthread_sigmask(signal.SIG_SETMASK, held)
        load_app(target, interface, factory=factory)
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


@contextlib.contextmanager
def _ending(children: list[int]) -> Iterator[None]:
    """Take the ``children`` along if this process is told to end while it waits for them."""

    def stop(number: int, _frame: object) -> None:
        raise SystemExit(128 + number)

    ours = []
    if threading.current_thread() is threading.main_thread():
        for number in _ENDS[1:]:
            if signal.getsignal(number) is signal.SIG_DFL:  # a handler of the program keeps its say
                signal.signal(number, stop)
                ours.append(number)
    try:
        yield
    except BaseException:
        for pid in children:
            with contextlib.suppress(ProcessLookupError, ChildProcessError):  # it ended just now
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
        raise
    finally:
        for number in ours:
            signal.signal(number, signal.SIG_DFL)


def _check_apart(target: str, interface: Interface, factory: bool) -> None:
    """Find a wrong name, or an application that fails, before the workers do, each of them again and again.

    Another process does it: what is imported in this one, if only the package
    around the module, the workers would share.
    """
    if not hasattr(os, "fork"):
        return  # no workers either: the server says so
    sys.stdout.flush()
    sys.stderr.flush()
    read, write = os.pipe()
    try:
        children: list[int] = []
        with _ending(children):
            # Held back until the process is known: a signal in between would leave it behind.
            held: set[int] = set(signal.pthread_sigmask(signal.SIG_BLOCK, _ENDS))
            try:
                pid = os.fork()
                if pid == 0:
                    _try_out(target, interface, factory, write, held)
                children.append(pid)
            finally:
                os.close(write)
                signal.pthread_sigmask(signal.SIG_SETMASK, held)
            status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
            children.clear()
        if status == _NOT_FOUND and (told := os.read(read, 4096)):
            raise AppNotFoundError(told.decode("utf-8", "replace"))
    finally:
        os.close(read)
    if status < 0:
        raise AppImportError(f"{target!r} can't be imported: the process that tried ended with signal {-status}")
    if status == 1:
        raise AppImportError(f"{target!r} can't be imported: see the error above")
    if status:
        raise AppImportError(f"{target!r} can't be imported: the process that tried ended with status {status}")


class Imported[App]:
    """An application that each worker process imports for itself, when it starts.

    Imported before the fork, its threads, connections and locks would be
    the supervisor's. A subclass calls :attr:`app`.
    """

    def __init__(self, target: str, interface: Interface, factory: bool) -> None:
        self._target = target
        self._interface = interface
        self._factory = factory
        self._app: App | None = None

    @property
    def app(self) -> App:
        assert self._app is not None  # load() is a startup hook
        return self._app

    def load(self, _app: Application) -> None:
        if self._app is None:
            self._app = cast("App", load_app(self._target, self._interface, factory=self._factory))


def prepare_app[App](
    app: Application, target: App | str, interface: Interface, imported: type[Imported[App]], *, factory: bool
) -> App:
    """The application to mount in ``app``: ``target``, or what this name stands for.

    With several worker processes that is an ``imported``, and the name has been tried out.
    """
    if not isinstance(target, str):
        if factory:
            raise TypeError("factory=True goes with the name of a factory: call it yourself, or pass 'module:name'")
        return target
    if app.config.workers.processes > 1:
        _check_apart(target, interface, factory)
        later = imported(target, interface, factory)
        app.on_startup.append(later.load)
        return cast("App", later)
    return cast("App", load_app(target, interface, factory=factory))


# ------------------------------------------------------------ the command line
def add_server_options(parser: argparse.ArgumentParser) -> None:
    """The name of the application, and the options that every server has."""
    add = parser.add_argument
    add("app", help="the application as module:name, such as shop.main:app")
    add("--factory", action="store_true", help="the name is that of a function that returns the application")
    add("--host", default="127.0.0.1", help="address to listen on (default: %(default)s)")
    add("--port", type=int, default=8000, help="port to listen on, 0 for a free one (default: %(default)s)")
    add("--tls-cert", metavar="FILE", help="certificate chain (PEM): serve HTTPS, with HTTP/2")
    add("--tls-key", metavar="FILE", help="its private key (PEM)")
    add("--http3", action="store_true", help="serve HTTP/3 as well (needs --tls-cert)")
    add("--workers", type=int, default=1, metavar="N", help="processes that share the port (default: %(default)s)")
    add(
        "--trusted-proxy",
        action="append",
        default=[],
        metavar="NETWORK",
        help="address or network of a reverse proxy whose X-Forwarded-For and -Proto are believed; repeatable",
    )
    add("--hardened", action="store_true", help="stricter defaults for the internet (HardenedServerConfig)")
    add("--log-level", choices=["debug", "info", "warning", "error"], default="info", help="(default: %(default)s)")


def server_config(args: argparse.Namespace, *, execution: ExecutionConfig, access_log: bool) -> ServerConfig:
    """What the options of :func:`add_server_options` ask for. ``ValueError``: they can't be right."""
    if (args.tls_cert is None) is not (args.tls_key is None):
        raise ValueError("--tls-cert and --tls-key go together")
    if args.http3 and args.tls_cert is None:
        raise ValueError("--http3 needs --tls-cert and --tls-key")
    tls = None if args.tls_cert is None else TLSConfig(cert_file=args.tls_cert, key_file=args.tls_key)
    settings: dict[str, Any] = {
        "listen": [ListenConfig(host=args.host, port=args.port, tls=tls, http3=args.http3)],
        "execution": execution,
        "workers": WorkersConfig(processes=args.workers),
        "access_log": AccessLogConfig(enabled=access_log),
        "trusted_proxies": args.trusted_proxy,
        "forwarded_origin": bool(args.trusted_proxy),
    }
    config = HardenedServerConfig(**settings) if args.hardened else ServerConfig(**settings)
    if tls is not None:
        config.build_tls(config.listen[0])  # files that are wrong are better found here than in every worker
    return config


def run_command(parser: argparse.ArgumentParser, args: argparse.Namespace, run: Callable[[], None]) -> None:
    """``run`` the server as a program: it exits with status 1 and one line if it can't start."""
    logging.basicConfig(level=args.log_level.upper(), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    if (here := os.getcwd()) not in sys.path:  # the script's own folder is there in its place
        sys.path.insert(0, here)
    try:
        run()
    except (AppImportError, AppNotFoundError, BindError, TLSError) as exc:  # others need their traceback
        sys.exit(f"{parser.prog}: {exc}")
    except KeyboardInterrupt:  # before the server has its own way to stop
        sys.exit(128 + signal.SIGINT)
