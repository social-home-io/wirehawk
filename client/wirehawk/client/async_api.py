"""Async convenience functions sharing one process-wide AsyncClient."""

from __future__ import annotations

import atexit
import threading
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from typing import ClassVar, Unpack

from wirehawk._runtime import on_fork_child
from wirehawk.http import URL, HeadersInput
from wirehawk.websocket import AsyncWebSocket, WebSocketConfig

from ._base import USE_CLIENT_DEFAULT, RequestKwargs, TimeoutArg
from .async_client import AsyncClient
from .models import AsyncResponse

__all__ = [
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
]


class DefaultAsyncClient:
    """Owns the lazily created shared client used by the module functions."""

    _lock: ClassVar[threading.Lock] = threading.Lock()
    _client: ClassVar[AsyncClient | None] = None

    @classmethod
    def get(cls) -> AsyncClient:
        client = cls._client
        if client is None:
            with cls._lock:
                client = cls._client
                if client is None:
                    client = AsyncClient._for_helpers()
                    atexit.register(cls._close_at_exit)
                    cls._client = client
        return client

    @classmethod
    def _after_fork(cls) -> None:
        # The lock may have been held by a parent thread; the parent's client
        # itself was reset by the client fork hook (it keeps working too).
        cls._lock = threading.Lock()

    @classmethod
    def _close_at_exit(cls) -> None:
        if cls._client is not None:
            cls._client._release_at_exit()


on_fork_child(DefaultAsyncClient._after_fork)


async def arequest(method: str, url: str | URL, **kwargs: Unpack[RequestKwargs]) -> AsyncResponse:
    return await DefaultAsyncClient.get().request(method, url, **kwargs)


@asynccontextmanager
async def astream(method: str, url: str | URL, **kwargs: Unpack[RequestKwargs]) -> AsyncIterator[AsyncResponse]:
    async with DefaultAsyncClient.get().stream(method, url, **kwargs) as r:
        yield r


async def aget(url: str | URL, **kwargs: Unpack[RequestKwargs]) -> AsyncResponse:
    return await arequest("GET", url, **kwargs)


async def ahead(url: str | URL, **kwargs: Unpack[RequestKwargs]) -> AsyncResponse:
    return await arequest("HEAD", url, **kwargs)


async def aoptions(url: str | URL, **kwargs: Unpack[RequestKwargs]) -> AsyncResponse:
    return await arequest("OPTIONS", url, **kwargs)


async def adelete(url: str | URL, **kwargs: Unpack[RequestKwargs]) -> AsyncResponse:
    return await arequest("DELETE", url, **kwargs)


async def apost(url: str | URL, **kwargs: Unpack[RequestKwargs]) -> AsyncResponse:
    return await arequest("POST", url, **kwargs)


async def aput(url: str | URL, **kwargs: Unpack[RequestKwargs]) -> AsyncResponse:
    return await arequest("PUT", url, **kwargs)


async def apatch(url: str | URL, **kwargs: Unpack[RequestKwargs]) -> AsyncResponse:
    return await arequest("PATCH", url, **kwargs)


async def awebsocket_connect(
    url: str | URL,
    *,
    headers: HeadersInput = None,
    subprotocols: Sequence[str] = (),
    config: WebSocketConfig | None = None,
    timeout: TimeoutArg = USE_CLIENT_DEFAULT,
) -> AsyncWebSocket:
    """Open a WebSocket on the shared async client."""
    return await DefaultAsyncClient.get().websocket(
        url, headers=headers, subprotocols=subprotocols, config=config, timeout=timeout
    )
