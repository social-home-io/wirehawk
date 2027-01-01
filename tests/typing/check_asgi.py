"""Static typing checks for ``wirehawk.asgi`` (mypy --strict, not pytest)."""

from __future__ import annotations

from wirehawk.asgi import ASGIApp, ASGIConfig, Lifespan, Receive, Scope, Send, mount_asgi, run_asgi
from wirehawk.web import Application, ServerConfig


async def function(scope: Scope, receive: Receive, send: Send) -> None:
    message = await receive()
    await send({"type": "http.response.body", "body": message["body"]})


class Framework:
    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None: ...


def mounts(app: Application, either: ASGIApp) -> None:
    mount_asgi(app, function)
    mount_asgi(app, Framework(), "/api", config=ASGIConfig(root_path="/shop", lifespan=Lifespan.OFF))
    mount_asgi(app, either, max_body_size=1, networks=["192.0.2.0/24"])
    mount_asgi(app, "module:app")  # type: ignore[arg-type]
    mount_asgi(app, either, max_body_size="1")  # type: ignore[arg-type]
    mount_asgi(app, either, speed=1)  # type: ignore[call-arg]
    run_asgi(function)
    run_asgi("module:app", factory=True, config=ASGIConfig(), server_config=ServerConfig())
    run_asgi(function, port=1)  # type: ignore[call-arg]
    ASGIConfig("/shop")  # type: ignore[call-arg]
