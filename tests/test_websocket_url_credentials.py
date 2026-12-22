"""Credentials in a WebSocket URL are not sent: only ``headers=`` authenticates the handshake, in both client forms."""

from __future__ import annotations

import base64

import pytest
from wirehawk.client import AsyncClient, ClientConfig, SyncClient
from wirehawk.web import Application, AsyncRequest

MARK = "MARKER"  # part of every dummy secret below
Form = type[SyncClient] | type[AsyncClient]


def make_app() -> Application:
    app = Application()

    @app.websocket("/ws")
    async def head(request: AsyncRequest) -> None:
        """Send back what the handshake request held."""
        ws = await request.websocket()
        await ws.send_json({"target": request.path_qs, "headers": [list(item) for item in request.headers.raw()]})
        await ws.close()

    return app


async def _handshake(form: Form, config: ClientConfig, url: str, headers: dict[str, str] | None) -> dict[str, object]:
    if issubclass(form, SyncClient):
        with form(config) as client, client.websocket(url, headers=headers) as ws:
            return ws.receive_json(timeout=5)
    async with form(config) as client, await client.websocket(url, headers=headers) as ws:
        return await ws.receive_json(timeout=5)


@pytest.mark.parametrize("form", [SyncClient, AsyncClient])
@pytest.mark.parametrize("scheme", ["ws", "http", "wss", "https"])
@pytest.mark.parametrize("userinfo", [f"user:{MARK}", MARK, f":{MARK}"])
@pytest.mark.parametrize("explicit", [None, "Bearer explicit"])
async def test_only_an_explicit_authorization_is_sent(
    serve, pki, form: Form, scheme: str, userinfo: str, explicit: str | None
) -> None:
    secure = scheme in ("wss", "https")
    config = ClientConfig(trust_env=False, tls=pki.client_tls())
    with serve(make_app(), tls=pki.server_tls() if secure else None) as srv:
        authority = srv.url().partition("://")[2]  # 127.0.0.1:port
        assert authority.startswith("127.0.0.1:")
        headers = {"Authorization": explicit} if explicit else None
        seen = await _handshake(form, config, f"{scheme}://{userinfo}@{authority}/ws?q=1", headers)
    received = [(name.lower(), value) for name, value in seen["headers"]]
    assert [value for name, value in received if name == "host"] == [authority]
    assert [value for name, value in received if name == "authorization"] == ([explicit] if explicit else [])
    assert seen["target"] == "/ws?q=1"
    shown = repr(seen)
    assert MARK not in shown and base64.b64encode(userinfo.encode()).decode() not in shown
