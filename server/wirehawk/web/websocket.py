"""Server-side WebSocket handshake (RFC 6455; RFC 8441/9220 over HTTP/2 and HTTP/3)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from wirehawk import _core
from wirehawk.websocket import WebSocketConfig

from .exceptions import HTTPBadRequest, HTTPForbidden

if TYPE_CHECKING:
    from .request import BaseRequest

__all__ = ["WebSocketHandshake"]


@dataclass(frozen=True, slots=True)
class WebSocketHandshake:
    """The negotiated result of a client's WebSocket opening handshake."""

    response_headers: list[tuple[str, str]]
    options: _core.WsOptions
    subprotocol: str | None
    extensions: str

    @staticmethod
    def is_request(request: BaseRequest) -> bool:
        ex = request._channel.exchange
        if ex.method == "CONNECT":
            return ex.protocol.lower() == "websocket"
        return ex.upgrade and request.headers.get("upgrade", "").lower() == "websocket"

    @classmethod
    def negotiate(
        cls,
        request: BaseRequest,
        subprotocols: Sequence[str],
        config: WebSocketConfig,
        extra_headers: Mapping[str, str] | None,
    ) -> WebSocketHandshake:
        ex = request._channel.exchange
        h = request.headers
        out: list[tuple[str, str]] = []
        if ex.method == "CONNECT":  # extended CONNECT: response is 200, no accept key
            if ex.protocol.lower() != "websocket":
                raise HTTPBadRequest(text="not a WebSocket CONNECT request")
        else:
            if ex.method != "GET" or not cls.is_request(request):
                raise HTTPBadRequest(text="not a WebSocket upgrade request")
            if "upgrade" not in h.get("connection", "").lower():
                raise HTTPBadRequest(text="missing 'Connection: Upgrade'")
            key = h.get("sec-websocket-key", "")
            if len(h.get_all("sec-websocket-key")) != 1 or not _core.ws_valid_key(key):
                raise HTTPBadRequest(text="invalid Sec-WebSocket-Key")
            out.append(("Sec-WebSocket-Accept", _core.ws_accept_key(key)))
        if h.get("sec-websocket-version", "").strip() != "13":
            raise HTTPBadRequest(text="unsupported WebSocket version", headers={"Sec-WebSocket-Version": "13"})
        if config.allowed_origins is not None:
            origins = h.get_all("origin")
            if len(origins) > 1 or not config.origin_allowed(origins[0] if origins else None):
                raise HTTPForbidden(text="WebSocket origin not allowed")

        subprotocol = None
        if subprotocols:
            offered = [p.strip() for v in h.get_all("sec-websocket-protocol") for p in v.split(",") if p.strip()]
            subprotocol = next((p for p in subprotocols if p in offered), None)
            if subprotocol:
                out.append(("Sec-WebSocket-Protocol", subprotocol))

        options = config.to_native()
        options.compress = False
        extensions = ""
        offer = ", ".join(h.get_all("sec-websocket-extensions"))
        if config.compression and offer:
            ok, response, negotiated = _core.ws_negotiate_deflate(offer, config.to_native())
            if ok:
                options = negotiated
                extensions = response
                out.append(("Sec-WebSocket-Extensions", response))
        for k, v in (extra_headers or {}).items():
            out.append((k, v))
        return cls(out, options, subprotocol, extensions)
