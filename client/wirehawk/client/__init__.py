"""wirehawk HTTP client: requests-style sync and async APIs over HTTP/1.1, HTTP/2 and HTTP/3."""

from wirehawk.tls import TLSConfig
from wirehawk.websocket import AsyncWebSocket, SyncWebSocket, WebSocketConfig

from ._base import USE_CLIENT_DEFAULT
from .api import delete, get, head, options, patch, post, put, request, stream, websocket_connect
from .async_client import AsyncClient
from .auth import Auth, BasicAuth, BearerAuth, DigestAuth, FunctionAuth
from .config import ClientConfig, HTTPVersion, Limits, ProxyConfig, RedirectConfig, RetryConfig, Timeout
from .cookies import Cookie, CookieJar
from .models import HTTPStatusError, Request, Response, TooManyRedirects
from .sync_client import Client

__all__ = [
    "USE_CLIENT_DEFAULT",
    "AsyncClient",
    "AsyncWebSocket",
    "Auth",
    "BasicAuth",
    "BearerAuth",
    "Client",
    "ClientConfig",
    "Cookie",
    "CookieJar",
    "DigestAuth",
    "FunctionAuth",
    "HTTPStatusError",
    "HTTPVersion",
    "Limits",
    "ProxyConfig",
    "RedirectConfig",
    "Request",
    "Response",
    "RetryConfig",
    "SyncWebSocket",
    "TLSConfig",
    "Timeout",
    "TooManyRedirects",
    "WebSocketConfig",
    "delete",
    "get",
    "head",
    "options",
    "patch",
    "post",
    "put",
    "request",
    "stream",
    "websocket_connect",
]
