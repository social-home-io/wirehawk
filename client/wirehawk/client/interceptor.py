"""Process-wide request interception: the seam used by test doubles.

An installed :class:`RequestInterceptor` sees every request that a
:class:`~wirehawk.client.SyncClient` or :class:`~wirehawk.client.AsyncClient`
is about to hand to the network (after redirects, auth and cookies were
applied, once per hop). It either declines (the request goes to the network
as usual) or produces the response itself. The client then wraps that
response exactly like a network one, so redirects, the auth flow, the
cookie jar, connect retries and ``raise_for_status`` behave unchanged.

``wirehawk.testing.MockRouter`` (the ``pytest-wirehawk`` distribution) is
the intended user; most code never touches this module. The hook costs one
attribute check per request while nothing is installed.

WebSocket connections are not intercepted.
"""

from __future__ import annotations

import threading
from collections.abc import Awaitable, Iterator
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from .models import Request

__all__ = ["NativeResponseLike", "RequestInterceptor", "active_interceptor", "install_interceptor"]


@runtime_checkable
class NativeResponseLike(Protocol):
    """What an interceptor returns: the interface of the native response.

    ``version`` is ``"1.1"``, ``"2"`` or ``"3"``. ``headers`` is a list of
    ``(name, value)`` pairs. ``stream`` is ``None`` when the body is complete
    (``take_body()`` returns it), otherwise an object with ``read_sync()``
    (blocking: next chunk, ``b""`` at the end), ``read(bridge, future)``
    (async: resolve ``future`` with the next chunk) and ``cancel()``.
    ``tls`` is ``None`` for plaintext; ``remote`` is ``(host, port)``.
    """

    @property
    def status(self) -> int: ...
    @property
    def version(self) -> str: ...
    @property
    def headers(self) -> list[tuple[str, str]]: ...
    @property
    def stream(self) -> Any: ...
    @property
    def tls(self) -> Any: ...
    @property
    def remote(self) -> tuple[str, int]: ...

    def has_header(self, name: str) -> bool: ...

    def take_body(self) -> bytes: ...


class RequestInterceptor(Protocol):
    """Decides about, and answers, outgoing client requests."""

    def _intercepts(self, client: object, request: Request) -> bool:
        """``False`` sends the request to the network unchanged."""
        ...

    def _send_sync(self, client: object, request: Request, stream: bool) -> NativeResponseLike:
        """Answer a request from a blocking :class:`~wirehawk.client.SyncClient` (may raise)."""
        ...

    def _send_async(self, client: object, request: Request, stream: bool) -> Awaitable[NativeResponseLike]:
        """Answer a request from an :class:`~wirehawk.client.AsyncClient` (may raise)."""
        ...


class _State:
    __slots__ = ("active",)

    def __init__(self) -> None:
        self.active: RequestInterceptor | None = None


_state = _State()
_lock = threading.Lock()


def active_interceptor() -> RequestInterceptor | None:
    """The installed interceptor, if any."""
    return _state.active


@contextmanager
def install_interceptor(interceptor: RequestInterceptor) -> Iterator[RequestInterceptor]:
    """Install ``interceptor`` for every client in the process while the block runs.

    Installations nest: leaving the block restores the previous interceptor.
    """
    with _lock:
        previous = _state.active
        _state.active = interceptor
    try:
        yield interceptor
    finally:
        with _lock:
            _state.active = previous
