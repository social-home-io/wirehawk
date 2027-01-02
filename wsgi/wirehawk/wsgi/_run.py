"""A server for one WSGI application, from Python."""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING, Any, Final

from wirehawk.web import AccessLogConfig, Application, ExecutionConfig, ExecutionMode, ServerConfig
from wirehawk.web._launch import AppImportError, AppNotFoundError, Imported, Interface, prepare_app

from ._config import WSGIConfig
from ._mount import mistaken, mount_wsgi

if TYPE_CHECKING:
    from wsgiref.types import StartResponse, WSGIApplication

__all__ = ["WSGI", "AppImportError", "AppNotFoundError", "run_wsgi"]

WSGI: Final = Interface(name="WSGI", arguments=("environ", "start_response"), mistaken=mistaken)


class _Imported(Imported["WSGIApplication"]):
    def __call__(self, environ: dict[str, Any], start_response: StartResponse) -> Iterable[bytes]:
        return self.app(environ, start_response)


def run_wsgi(
    wsgi_app: WSGIApplication | str,
    *,
    factory: bool = False,
    config: WSGIConfig | None = None,
    server_config: ServerConfig | None = None,
) -> None:
    """Serve a WSGI application and nothing else until SIGINT or SIGTERM (blocking).

    ``wsgi_app`` can be its name, ``"package.module:app"``, or with
    ``factory=True`` that of a function that makes it. With several worker
    processes each one imports it then, which is what an application with
    threads or connections of its own needs. One more process imports it
    before, to find a mistake in the name or the application:
    :class:`AppNotFoundError` or :class:`AppImportError`.

    Without a ``server_config`` the server has no event loop
    (``ExecutionMode.THREADED``), which is the fastest way for a WSGI
    application. A ``server_config`` has to ask for that itself: its default
    is ``ExecutionMode.AUTO``.

    >>> run_wsgi("shop.wsgi:application")

    To serve more than that, :func:`mount_wsgi` it.
    """
    if server_config is None:
        server_config = ServerConfig(
            execution=ExecutionConfig(mode=ExecutionMode.THREADED), access_log=AccessLogConfig(enabled=False)
        )
    app = Application(config=server_config)
    # Python is the limit here, sooner than with handlers of wirehawk's own: one thread for the network does,
    # and gives Python fewer interruptions, until there is more for it to do.
    app._least_io_threads = 1
    mount_wsgi(app, prepare_app(app, wsgi_app, WSGI, _Imported, factory=factory), config=config)
    app.run()
