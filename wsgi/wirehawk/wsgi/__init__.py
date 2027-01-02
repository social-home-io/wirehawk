"""Runs WSGI applications, such as those of Flask, Django, Pyramid and Bottle, on the wirehawk web server.

>>> from wirehawk.wsgi import mount_wsgi
>>> from wirehawk.web import Application
>>> app = Application()
>>> mount_wsgi(app, flask_app)
>>> app.run()

From a shell: ``wirehawk-wsgi module:app``.
"""

from __future__ import annotations

from ._config import WSGIConfig
from ._mount import mount_wsgi
from ._run import AppImportError, AppNotFoundError, run_wsgi

__all__ = ["AppImportError", "AppNotFoundError", "WSGIConfig", "mount_wsgi", "run_wsgi"]
