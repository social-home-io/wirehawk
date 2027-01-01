"""Server-side WebSocket handshake (RFC 6455; RFC 8441/9220 over HTTP/2 and HTTP/3)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

from wirehawk import _core
from wirehawk.http import Headers, HeadersInput
from wirehawk.websocket import WebSocketConfig

from .exceptions import HTTPBadRequest, HTTPForbidden
from .refusals import RefusalReason

if TYPE_CHECKING:
    from .request import Request

__all__ = ["WebSocketHandshake"]

#: Headers of the handshake's answer that only the server can give. In lower case.
_NEGOTIATED: Final = frozenset({"sec-websocket-accept", "sec-websocket-protocol", "sec-websocket-extensions"})


@dataclass(frozen=True, slots=True)
class WebSocketHandshake:
    """The negotiated result of a client's WebSocket opening handshake."""

    response_headers: list[tuple[str, str]]
    options: _core.WsOptions
    subprotocol: str | None
    extensions: str

    @staticmethod
    def is_request(request: Request) -> bool:
        ex = request._channel.exchange
        if ex.method == "CONNECT":
            return ex.protocol.lower() == "websocket"
        return ex.upgrade and request.headers.get("upgrade", "").lower() == "websocket"

    @classmethod
    def is_opening(cls, request: Request) -> bool:
        """Whether a handler could accept a WebSocket for ``request``."""
        return request._channel.exchange.method in ("GET", "CONNECT") and cls.is_request(request)

    @classmethod
    def negotiate(
        cls,
        request: Request,
        subprotocols: Sequence[str],
        config: WebSocketConfig | None,
        extra_headers: HeadersInput,
    ) -> WebSocketHandshake:
        """Check the client's handshake and prepare the answer.

        ``config``: that of this WebSocket, if it isn't the application's.
        """
        default = request._config.websocket
        config = config or default
        # A config that says nothing about origins, but raises a limit, must not open the server to every site.
        # Each setting is taken over on its own.
        origin_check = default if config.allowed_origins is None else config
        require_origin = default.require_origin if config.require_origin is None else config.require_origin
        extra = Headers(extra_headers).multi_items()
        for name, _ in extra:  # first: a mistake of the handler shows with every client
            if name.lower() in _NEGOTIATED:
                raise ValueError(f"headers= can't have {name}: the server negotiates it")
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
        cls._check_origin(request, origin_check, bool(require_origin))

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
        out += extra
        return cls(out, options, subprotocol, extensions)

    @staticmethod
    def _check_origin(request: Request, config: WebSocketConfig, required: bool) -> None:
        """Refuse the handshake unless ``config.allowed_origins`` allows its ``Origin``."""
        origins = request.headers.get_all("origin")
        if required and not (origins and origins[0].strip()):
            raise _origin_refused(request, "WebSocket handshake without Origin")
        allowed = config.allowed_origins
        if allowed is not None and "*" in allowed:
            allowed = None
        if len(origins) > 1 and (required or allowed is not None):
            raise _origin_refused(request, "WebSocket origin not allowed")
        if allowed is None or not origins or config.origin_allowed(origins[0]):
            return
        # Only now: reading the public origin fails (400) if the proxy's headers are ambiguous.
        if "same-origin" in allowed and config.origin_allowed(origins[0], public_origin=request.public_origin):
            return
        raise _origin_refused(request, "WebSocket origin not allowed")


def _origin_refused(request: Request, text: str) -> HTTPForbidden:
    if (reports := request._channel.reports) is not None and reports.refusals is not None:
        reports.refusals.count(RefusalReason.WEBSOCKET_ORIGIN, str(request.client_ip))
    return HTTPForbidden(text=text)
