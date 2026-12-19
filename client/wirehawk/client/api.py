"""Module-level convenience functions (``wirehawk.get(...)``).

Each call uses a process-wide shared :class:`Client` so connections are
reused between calls. Use your own :class:`Client` for custom settings.
"""

from __future__ import annotations

import atexit
import threading
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from typing import ClassVar, Unpack

from wirehawk._runtime import on_fork_child
from wirehawk.http import URL, HeadersInput
from wirehawk.websocket import SyncWebSocket, WebSocketConfig

from ._base import USE_CLIENT_DEFAULT, RequestKwargs, TimeoutArg
from .models import Response
from .sync_client import Client

__all__ = [
    "DefaultClient",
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


class DefaultClient:
    """Owns the lazily created shared client used by the module functions."""

    _lock: ClassVar[threading.Lock] = threading.Lock()
    _client: ClassVar[Client | None] = None
    _atexit_registered: ClassVar[bool] = False

    @classmethod
    def get(cls) -> Client:
        client = cls._client
        if client is None or client.is_closed:
            with cls._lock:
                if cls._client is None or cls._client.is_closed:
                    cls._client = Client()
                    if not cls._atexit_registered:  # once, however often the client is recreated
                        cls._atexit_registered = True
                        atexit.register(cls.close)
                client = cls._client
        return client

    @classmethod
    def _after_fork(cls) -> None:
        # The lock may have been held by a parent thread; the parent's client
        # itself was reset by the client fork hook (it keeps working too).
        cls._lock = threading.Lock()

    @classmethod
    def close(cls) -> None:
        with cls._lock:
            if cls._client is not None:
                cls._client.close()
                cls._client = None


on_fork_child(DefaultClient._after_fork)


def request(method: str, url: str | URL, **kwargs: Unpack[RequestKwargs]) -> Response:
    return DefaultClient.get().request(method, url, **kwargs)


@contextmanager
def stream(method: str, url: str | URL, **kwargs: Unpack[RequestKwargs]) -> Iterator[Response]:
    with DefaultClient.get().stream(method, url, **kwargs) as r:
        yield r


def get(url: str | URL, **kwargs: Unpack[RequestKwargs]) -> Response:
    return request("GET", url, **kwargs)


def head(url: str | URL, **kwargs: Unpack[RequestKwargs]) -> Response:
    return request("HEAD", url, **kwargs)


def options(url: str | URL, **kwargs: Unpack[RequestKwargs]) -> Response:
    return request("OPTIONS", url, **kwargs)


def delete(url: str | URL, **kwargs: Unpack[RequestKwargs]) -> Response:
    return request("DELETE", url, **kwargs)


def post(url: str | URL, **kwargs: Unpack[RequestKwargs]) -> Response:
    return request("POST", url, **kwargs)


def put(url: str | URL, **kwargs: Unpack[RequestKwargs]) -> Response:
    return request("PUT", url, **kwargs)


def patch(url: str | URL, **kwargs: Unpack[RequestKwargs]) -> Response:
    return request("PATCH", url, **kwargs)


def websocket_connect(
    url: str | URL,
    *,
    headers: HeadersInput = None,
    subprotocols: Sequence[str] = (),
    config: WebSocketConfig | None = None,
    timeout: TimeoutArg = USE_CLIENT_DEFAULT,
) -> SyncWebSocket:
    """:meth:`Client.websocket` on the shared client (same arguments).

    Not called ``websocket``: :mod:`wirehawk.websocket` is a module.
    """
    return DefaultClient.get().websocket(
        url, headers=headers, subprotocols=subprotocols, config=config, timeout=timeout
    )
