"""Runs ASGI applications, such as those of FastAPI, Starlette, Django and Quart, on the wirehawk web server.

>>> from wirehawk.asgi import mount_asgi
>>> from wirehawk.web import Application
>>> app = Application()
>>> mount_asgi(app, asgi_app)
>>> app.run()

From a shell: ``wirehawk-asgi module:app``.
"""

from __future__ import annotations

from ._config import ASGIConfig, Lifespan
from ._mount import mount_asgi
from ._run import AppImportError, AppNotFoundError, run_asgi
from ._types import ASGIApp, Message, Receive, Scope, Send

__all__ = [
    "AppImportError",
    "AppNotFoundError",
    "ASGIApp",
    "ASGIConfig",
    "Lifespan",
    "Message",
    "Receive",
    "Scope",
    "Send",
    "mount_asgi",
    "run_asgi",
]
