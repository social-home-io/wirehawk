"""A server for one ASGI application, from Python."""

from __future__ import annotations

import inspect
from typing import Final

from wirehawk.web import Application, ServerConfig
from wirehawk.web._launch import AppImportError, AppNotFoundError, Imported, Interface, prepare_app

from ._config import ASGIConfig
from ._mount import mount_asgi
from ._types import ASGIApp, Receive, Scope, Send

__all__ = ["ASGI", "AppImportError", "AppNotFoundError", "run_asgi"]


def _mistaken(found: object) -> str | None:
    return repr(found) if inspect.isclass(found) or not callable(found) else None


ASGI: Final = Interface(name="ASGI", arguments=("scope", "receive", "send"), mistaken=_mistaken)


class _Imported(Imported[ASGIApp]):
    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        await self.app(scope, receive, send)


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
    before, to find a mistake in the name or the application:
    :class:`AppNotFoundError` or :class:`AppImportError`.

    >>> run_asgi("shop.main:app", server_config=HardenedServerConfig(workers=WorkersConfig(processes=4)))

    To serve more than that, :func:`mount_asgi` it. From asyncio code do that
    as well, with an :class:`~wirehawk.web.AsyncServer`.
    """
    app = Application(config=server_config)
    mount_asgi(app, prepare_app(app, asgi_app, ASGI, _Imported, factory=factory), config=config)
    app.run()
