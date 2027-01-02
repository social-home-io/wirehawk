"""wirehawk: fast HTTP/1.1, HTTP/2, HTTP/3 and WebSocket client and server.

Distributions:

* ``wirehawk-core``   native engine + shared types (this package root)
* ``wirehawk-client`` :mod:`wirehawk.client` (requests-like sync/async client)
* ``wirehawk-server`` :mod:`wirehawk.web` (aiohttp-like sync/async server)
* ``wirehawk-asgi``   :mod:`wirehawk.asgi` (runs ASGI applications on the server)
* ``wirehawk-wsgi``   :mod:`wirehawk.wsgi` (runs WSGI applications on the server)
* ``wirehawk``        core + client (``pip install wirehawk``); the server is
  the ``wirehawk[server]`` extra

The client API is re-exported here lazily (``wirehawk.get(...)``,
``wirehawk.SyncClient``); the server lives in :mod:`wirehawk.web`.
"""

from __future__ import annotations

# Sub-packages (client/web) ship in separate distributions; merge their
# directories into this package's search path.
from pkgutil import extend_path

__path__ = extend_path(__path__, __name__)

from http import HTTPMethod
from importlib import import_module
from typing import TYPE_CHECKING, Any

from . import _core as _core  # explicit re-export: sub-packages use `from wirehawk import _core`
from ._version import __version__
from .exceptions import (
    AddressBlockedError,
    BindError,
    ConnectError,
    ConnectionClosedError,
    ConnectTimeout,
    DecodingError,
    InvalidRequestError,
    InvalidURL,
    PayloadTooLargeError,
    PoolTimeout,
    ProtocolError,
    ProxyError,
    ReadTimeout,
    RequestCancelledError,
    TimeoutException,
    TLSError,
    TotalTimeout,
    TransportError,
    WebSocketClosed,
    WebSocketError,
    WebSocketHandshakeError,
    WebSocketLimitError,
    WirehawkError,
    WriteTimeout,
    error_from_native,
)
from .http import URL, Headers
from .tls import ClientAuth, TLSConfig, TLSInfo, TLSVersion
from .websocket import WebSocket, WebSocketConfig, WSMessage, WSMsgType

_core.set_error_factory(error_from_native)

if TYPE_CHECKING:
    from .client import (  # re-exported lazily via __getattr__ (listed in __all__)
        USE_CLIENT_DEFAULT,
        AddressFilter,
        AsyncClient,
        AsyncResponse,
        AsyncWebSocket,
        Auth,
        AuthInput,
        BasicAuth,
        BearerAuth,
        Client,
        ClientConfig,
        ClientOptions,
        ConnectionPool,
        ConnectionPoolOptions,
        Cookie,
        CookieJar,
        DigestAuth,
        FunctionAuth,
        HTTPStatusError,
        HTTPVersion,
        IPAddress,
        Limits,
        NativeResolver,
        ProxyConfig,
        RedirectConfig,
        RedirectZones,
        Request,
        RequestKwargs,
        Resolver,
        ResolverResult,
        Response,
        ResponseNotRead,
        RetryConfig,
        StreamClosed,
        StreamConsumed,
        SyncClient,
        SyncResponse,
        SyncWebSocket,
        Timeout,
        TooManyRedirects,
        adelete,
        aget,
        ahead,
        aoptions,
        apatch,
        apost,
        aput,
        arequest,
        astream,
        awebsocket_connect,
        delete,
        get,
        head,
        is_public_address,
        normalize_address,
        options,
        patch,
        post,
        public_address_only,
        put,
        request,
        stream,
        websocket_connect,
    )

#: ``wirehawk.client.__all__`` minus the names this module defines itself
#: (``HTTPMethod``, ``TLSConfig``, ``WebSocket``, ``WebSocketConfig``); imported on first access.
_CLIENT_EXPORTS = frozenset(
    {
        "USE_CLIENT_DEFAULT",
        "AddressFilter",
        "AsyncClient",
        "AsyncResponse",
        "AsyncWebSocket",
        "Auth",
        "AuthInput",
        "BasicAuth",
        "BearerAuth",
        "Client",
        "ClientConfig",
        "ClientOptions",
        "ConnectionPool",
        "ConnectionPoolOptions",
        "Cookie",
        "CookieJar",
        "DigestAuth",
        "FunctionAuth",
        "HTTPStatusError",
        "HTTPVersion",
        "IPAddress",
        "Limits",
        "NativeResolver",
        "ProxyConfig",
        "RedirectConfig",
        "RedirectZones",
        "Request",
        "RequestKwargs",
        "Resolver",
        "ResolverResult",
        "Response",
        "ResponseNotRead",
        "RetryConfig",
        "StreamClosed",
        "StreamConsumed",
        "SyncClient",
        "SyncResponse",
        "SyncWebSocket",
        "Timeout",
        "TooManyRedirects",
        "adelete",
        "aget",
        "ahead",
        "aoptions",
        "apatch",
        "apost",
        "aput",
        "arequest",
        "astream",
        "awebsocket_connect",
        "delete",
        "get",
        "head",
        "is_public_address",
        "normalize_address",
        "options",
        "patch",
        "post",
        "public_address_only",
        "put",
        "request",
        "stream",
        "websocket_connect",
    }
)


if not TYPE_CHECKING:
    # Hidden from type checkers: they see the explicit imports above, so a
    # misspelt ``wirehawk.<name>`` is an error instead of ``Any``.
    def __getattr__(name: str) -> Any:
        if name in _CLIENT_EXPORTS:
            try:
                client = import_module(".client", __name__)
            except ImportError as exc:  # pragma: no cover - depends on install
                raise AttributeError(
                    f"wirehawk.{name} requires the client: pip install wirehawk (or wirehawk-client)"
                ) from exc
            return getattr(client, name)
        raise AttributeError(f"module 'wirehawk' has no attribute {name!r}")


# A literal list (no ``*sorted(_CLIENT_EXPORTS)``) so type checkers can read it.
__all__ = [
    "URL",
    "AddressBlockedError",
    "BindError",
    "ClientAuth",
    "ConnectError",
    "ConnectTimeout",
    "ConnectionClosedError",
    "DecodingError",
    "HTTPMethod",
    "Headers",
    "InvalidRequestError",
    "InvalidURL",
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
    "TotalTimeout",
    "TransportError",
    "WSMessage",
    "WSMsgType",
    "WebSocket",
    "WebSocketClosed",
    "WebSocketConfig",
    "WebSocketError",
    "WebSocketHandshakeError",
    "WebSocketLimitError",
    "WirehawkError",
    "WriteTimeout",
    "__version__",
    "USE_CLIENT_DEFAULT",
    "AddressFilter",
    "AsyncClient",
    "AsyncResponse",
    "AsyncWebSocket",
    "Auth",
    "AuthInput",
    "BasicAuth",
    "BearerAuth",
    "Client",
    "ClientConfig",
    "ClientOptions",
    "ConnectionPool",
    "ConnectionPoolOptions",
    "Cookie",
    "CookieJar",
    "DigestAuth",
    "FunctionAuth",
    "HTTPStatusError",
    "HTTPVersion",
    "IPAddress",
    "Limits",
    "NativeResolver",
    "ProxyConfig",
    "RedirectConfig",
    "RedirectZones",
    "Request",
    "RequestKwargs",
    "Resolver",
    "ResolverResult",
    "Response",
    "ResponseNotRead",
    "RetryConfig",
    "StreamClosed",
    "StreamConsumed",
    "SyncClient",
    "SyncResponse",
    "SyncWebSocket",
    "Timeout",
    "TooManyRedirects",
    "adelete",
    "aget",
    "ahead",
    "aoptions",
    "apatch",
    "apost",
    "aput",
    "arequest",
    "astream",
    "awebsocket_connect",
    "delete",
    "get",
    "head",
    "is_public_address",
    "normalize_address",
    "options",
    "patch",
    "post",
    "public_address_only",
    "put",
    "request",
    "stream",
    "websocket_connect",
]
