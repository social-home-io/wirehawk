"""wirehawk HTTP client: requests-style sync and async APIs over HTTP/1.1, HTTP/2 and HTTP/3."""

from wirehawk import HTTPMethod
from wirehawk.tls import TLSConfig
from wirehawk.websocket import AsyncWebSocket, SyncWebSocket, WebSocket, WebSocketConfig

from ._base import USE_CLIENT_DEFAULT, AuthInput, Client, ClientOptions, RequestKwargs
from ._pool import ConnectionPool, ConnectionPoolOptions
from .addresses import (
    AddressFilter,
    IPAddress,
    Resolver,
    ResolverResult,
    is_public_address,
    normalize_address,
    public_address_only,
)
from .api import close, delete, get, head, options, patch, post, put, request, stream, websocket_connect
from .async_api import (
    aclose,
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
)
from .async_client import AsyncClient
from .auth import Auth, BasicAuth, BearerAuth, DigestAuth, FunctionAuth
from .config import ClientConfig, HTTPVersion, Limits, ProxyConfig, RedirectConfig, RetryConfig, Timeout
from .cookies import Cookie, CookieJar
from .models import (
    AsyncResponse,
    HTTPStatusError,
    Request,
    Response,
    ResponseNotRead,
    StreamClosed,
    StreamConsumed,
    SyncResponse,
    TooManyRedirects,
)
from .resolver import NativeResolver
from .sync_client import SyncClient

__all__ = [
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
    "HTTPMethod",
    "HTTPStatusError",
    "HTTPVersion",
    "IPAddress",
    "Limits",
    "NativeResolver",
    "ProxyConfig",
    "RedirectConfig",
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
    "TLSConfig",
    "Timeout",
    "TooManyRedirects",
    "WebSocket",
    "WebSocketConfig",
    "aclose",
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
    "close",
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
