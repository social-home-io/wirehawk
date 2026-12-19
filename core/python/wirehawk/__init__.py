"""wirehawk: fast HTTP/1.1, HTTP/2, HTTP/3 and WebSocket client and server.

Distributions:

* ``wirehawk-core``   native engine + shared types (this package root)
* ``wirehawk-client`` :mod:`wirehawk.client` (requests-like sync/async client)
* ``wirehawk-server`` :mod:`wirehawk.web` (aiohttp-like sync/async server)
* ``wirehawk``        everything
"""

from __future__ import annotations

# Sub-packages (client/web) ship in separate distributions; merge their
# directories into this package's search path.
from pkgutil import extend_path

__path__ = extend_path(__path__, __name__)

from importlib import import_module  # noqa: E402
from typing import TYPE_CHECKING, Any  # noqa: E402

from . import _core  # noqa: E402
from ._version import __version__  # noqa: E402
from .exceptions import (  # noqa: E402
    ConnectError,
    ConnectionClosedError,
    ConnectTimeout,
    DecodingError,
    InvalidRequestError,
    PayloadTooLargeError,
    PoolTimeout,
    ProtocolError,
    ProxyError,
    ReadTimeout,
    RequestCancelledError,
    TimeoutException,
    TLSError,
    TransportError,
    WebSocketClosed,
    WebSocketError,
    WirehawkError,
    WriteTimeout,
    error_from_native,
)
from .http import URL, Headers  # noqa: E402
from .tls import ClientAuth, TLSConfig, TLSInfo, TLSVersion  # noqa: E402
from .websocket import WebSocketConfig, WSMessage, WSMsgType  # noqa: E402

_core.set_error_factory(error_from_native)

if TYPE_CHECKING:
    from .client import (
        AsyncClient,
        Client,
        ClientConfig,
        HTTPStatusError,
        Limits,
        ProxyConfig,
        Response,
        Timeout,
        delete,
        get,
        head,
        options,
        patch,
        post,
        put,
        request,
        stream,
        websocket_connect,
    )

_CLIENT_EXPORTS = frozenset({
    "AsyncClient", "Client", "ClientConfig", "HTTPStatusError", "Limits", "ProxyConfig",
    "Response", "Timeout", "BasicAuth", "BearerAuth", "DigestAuth", "HTTPVersion",
    "delete", "get", "head", "options", "patch", "post", "put", "request", "stream",
    "websocket_connect",
})


def __getattr__(name: str) -> Any:
    if name in _CLIENT_EXPORTS:
        try:
            client = import_module(".client", __name__)
        except ImportError as exc:  # pragma: no cover - depends on install
            raise AttributeError(
                f"wirehawk.{name} requires the client: pip install 'wirehawk[client]'"
            ) from exc
        return getattr(client, name)
    raise AttributeError(f"module 'wirehawk' has no attribute {name!r}")


__all__ = [
    "URL",
    "ClientAuth",
    "ConnectError",
    "ConnectTimeout",
    "ConnectionClosedError",
    "DecodingError",
    "Headers",
    "InvalidRequestError",
    "PayloadTooLargeError",
    "PoolTimeout",
    "ProtocolError",
    "ProxyError",
    "ReadTimeout",
    "RequestCancelledError",
    "TLSConfig",
    "TLSError",
    "TLSInfo",
    "TLSVersion",
    "TimeoutException",
    "TransportError",
    "WSMessage",
    "WSMsgType",
    "WebSocketClosed",
    "WebSocketConfig",
    "WebSocketError",
    "WirehawkError",
    "WriteTimeout",
    "__version__",
    *sorted(_CLIENT_EXPORTS),
]
