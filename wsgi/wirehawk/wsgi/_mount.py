"""A WSGI application as routes of a wirehawk application."""

from __future__ import annotations

import inspect
import sys
from typing import TYPE_CHECKING, Any, Final, Unpack, cast

from wirehawk.web import Application, HTTPRequestEntityTooLarge, RouteOptions, ServerConfig, StreamResponse
from wirehawk.web._gateway import Gateway, GatewayCall, serve_wsgi

from ._config import WSGIConfig
from ._exchange import Exchange
from ._files import FileWrapper, InputStream

if TYPE_CHECKING:
    from wsgiref.types import WSGIApplication

__all__ = ["mistaken", "mount_wsgi"]


_OF_REQUESTS: Final = (
    "REQUEST_METHOD",
    "SERVER_PROTOCOL",
    "QUERY_STRING",
    "REQUEST_URI",
    "PATH_INFO",
    "SERVER_NAME",
    "SERVER_PORT",
    "wsgi.url_scheme",
    "wsgi.errors",
    "wsgi.input",
)


class _Mount(Gateway):
    """One WSGI application under one path."""

    def __init__(self, wsgi_app: WSGIApplication, prefix: str, config: WSGIConfig) -> None:
        self._app = wsgi_app
        self._prefix = prefix
        self._before = config.script_name
        #: What the requests of a server have in common, with the config that it is made from.
        self._common: tuple[ServerConfig | None, dict[str, Any]] = None, {}

    def _environ_base(self, call: GatewayCall) -> dict[str, Any]:
        config = call.config
        made_from, common = self._common
        if made_from is not config:
            common = {
                # Set for each request. Here, so that the copies have room for them.
                **dict.fromkeys(_OF_REQUESTS),
                "SCRIPT_NAME": self._before + self._prefix,
                "GATEWAY_INTERFACE": "CGI/1.1",
                "SERVER_SOFTWARE": "wirehawk",
                "wsgi.version": (1, 0),
                "wsgi.multithread": config.execution.resolved_handler_threads > 1,
                "wsgi.multiprocess": call.processes > 1,
                "wsgi.run_once": False,
                "wsgi.input_terminated": True,  # it ends with the body: nobody has to count
                "wsgi.file_wrapper": FileWrapper,
            }
            self._common = config, common
        return common

    def answer(self, call: GatewayCall) -> StreamResponse | None:
        common = self._environ_base(call)
        if (exchange := call.direct) is not None:
            response = serve_wsgi(exchange, self._app, common, len(self._prefix), call, Exchange)
            if response is not NotImplemented:
                return cast("StreamResponse | None", response)
        environ = common.copy()
        environ["wsgi.url_scheme"] = scheme = call.scheme
        has_body = call.add_cgi_variables(environ, self._prefix, scheme)
        environ["SCRIPT_NAME"] = common["SCRIPT_NAME"]
        environ["wsgi.errors"] = sys.stderr
        environ["wsgi.input"] = body = InputStream(call)
        if has_body:
            if call.too_large:  # known already: the application has nothing to do with it
                raise HTTPRequestEntityTooLarge()
            if "CONTENT_LENGTH" not in environ and (length := body.collected()) is not None:
                environ["CONTENT_LENGTH"] = str(length)
        return Exchange(call, body=body).run(self._app, environ)


def mistaken(found: object) -> str | None:
    """What ``found`` is in place of a WSGI application; ``None``: it can be one."""
    if inspect.isclass(found):  # one whose instances are the response, as in PEP 3333, or a framework's own
        return None if hasattr(found, "__iter__") else f"the class {found.__name__}: create it first"
    if not callable(found):
        return repr(found)
    for function in (found, getattr(found, "__call__", None)):  # noqa: B004
        if inspect.iscoroutinefunction(function) or inspect.isasyncgenfunction(function):
            return "an async one: for ASGI there is wirehawk.asgi"
    return None


def mount_wsgi(
    app: Application,
    wsgi_app: WSGIApplication,
    path: str = "/",
    *,
    config: WSGIConfig | None = None,
    **options: Unpack[RouteOptions],
) -> None:
    """Serve ``wsgi_app`` under ``path`` of ``app``, next to the routes, middlewares and other mounts it has.

    >>> app = Application(config=HardenedServerConfig())
    >>> mount_wsgi(app, flask_app, "/shop", max_body_size=10 * 2**20)

    Routes registered before win over the mount, those after it don't. The
    application finds ``path`` in its ``SCRIPT_NAME``. ``options`` are those of
    any route (:meth:`Application.route <wirehawk.web.Application.route>`) and
    hold for all its requests.

    The application runs in the threads for ``def`` handlers
    (``ExecutionConfig.handler_threads``), in every execution mode.
    """
    if (wrong := mistaken(wsgi_app)) is not None:
        raise TypeError(f"mount_wsgi() needs a WSGI application, not {wrong}")
    if not path.startswith("/"):
        raise ValueError(f"path must start with '/', got {path!r}")
    prefix = path.rstrip("/")
    if "{" in prefix or "%" in prefix or not prefix.isascii():
        raise ValueError(f"path must be plain ASCII text without parameters, got {path!r}")
    mount = _Mount(wsgi_app, prefix, config or WSGIConfig())
    if prefix:
        app.add_route("*", prefix, mount, **options)
    app.add_route("*", prefix + "/{path:.*}", mount, **options)
