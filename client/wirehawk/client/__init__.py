"""wirehawk HTTP client: requests-style sync and async APIs over HTTP/1.1, HTTP/2 and HTTP/3."""

from wirehawk.tls import TLSConfig
from wirehawk.websocket import AsyncWebSocket, SyncWebSocket, WebSocketConfig

from ._base import USE_CLIENT_DEFAULT, AuthInput, ClientOptions, RequestKwargs
from .addresses import (
    AddressFilter,
    IPAddress,
    Resolver,
    ResolverResult,
    is_public_address,
    normalize_address,
    public_address_only,
)
from .api import delete, get, head, options, patch, post, put, request, stream, websocket_connect
from .async_client import AsyncClient
from .auth import Auth, BasicAuth, BearerAuth, DigestAuth, FunctionAuth
from .config import ClientConfig, HTTPVersion, Limits, ProxyConfig, RedirectConfig, RetryConfig, Timeout
from .cookies import Cookie, CookieJar
from .models import (
    HTTPStatusError,
    Request,
    Response,
    ResponseNotRead,
    StreamClosed,
    StreamConsumed,
    TooManyRedirects,
)
from .resolver import AsyncResolver
from .sync_client import Client

__all__ = [
    "USE_CLIENT_DEFAULT",
    "AddressFilter",
    "AsyncClient",
    "AsyncResolver",
    "AsyncWebSocket",
    "Auth",
    "AuthInput",
    "BasicAuth",
    "BearerAuth",
    "Client",
    "ClientConfig",
    "ClientOptions",
    "Cookie",
    "CookieJar",
    "DigestAuth",
    "FunctionAuth",
    "HTTPStatusError",
    "HTTPVersion",
    "IPAddress",
    "Limits",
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
    "SyncWebSocket",
    "TLSConfig",
    "Timeout",
    "TooManyRedirects",
    "WebSocketConfig",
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
