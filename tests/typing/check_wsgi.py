"""Static typing checks for ``wirehawk.wsgi`` (mypy --strict, not pytest)."""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING, Any, assert_type

from wirehawk.web import Application, AsyncRequest, ServerConfig, SyncRequest
from wirehawk.wsgi import WSGIConfig, mount_wsgi, run_wsgi

if TYPE_CHECKING:
    from wsgiref.types import StartResponse, WSGIApplication


def function(environ: dict[str, Any], start_response: StartResponse) -> Iterable[bytes]:
    start_response("200 OK", [("Content-Type", "text/plain")])
    return [b""]


class Framework:
    def __call__(self, environ: dict[str, Any], start_response: StartResponse) -> Iterable[bytes]:
        return function(environ, start_response)


async def asgi(scope: Any, receive: Any, send: Any) -> None: ...


def mounts(app: Application, either: WSGIApplication) -> None:
    mount_wsgi(app, function)
    mount_wsgi(app, Framework(), "/shop", config=WSGIConfig(script_name="/x"))
    mount_wsgi(app, either, max_body_size=1, networks=["192.0.2.0/24"])
    mount_wsgi(app, asgi)  # type: ignore[arg-type]
    mount_wsgi(app, "module:app")  # type: ignore[arg-type]
    mount_wsgi(app, either, max_body_size="1")  # type: ignore[arg-type]
    mount_wsgi(app, either, speed=1)  # type: ignore[call-arg]
    run_wsgi(function)
    run_wsgi("module:app", factory=True, config=WSGIConfig(), server_config=ServerConfig())
    run_wsgi(function, port=1)  # type: ignore[call-arg]
    WSGIConfig("/shop")  # type: ignore[call-arg]


def variables(a: AsyncRequest, s: SyncRequest) -> None:
    assert_type(a.cgi_variables(), dict[str, Any])
    assert_type(s.cgi_variables("/shop"), dict[str, Any])
