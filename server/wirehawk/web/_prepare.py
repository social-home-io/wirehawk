"""The last step before a response's head is sent: ``on_response_prepare`` hooks, then compression."""

from __future__ import annotations

import asyncio
import inspect
import re
from collections.abc import Awaitable, Callable, Coroutine
from typing import TYPE_CHECKING, Any, TypeAlias

from .compression import ResponseCompressor
from .response import Response

if TYPE_CHECKING:
    from .app import Application
    from .request import BaseRequest, Request, SyncRequest
    from .response import StreamResponse

__all__ = ["ResponsePrepare", "ResponsePrepareHook"]

#: ``async def hook(request, response) -> None`` or a plain ``def`` (see
#: :attr:`Application.on_response_prepare <wirehawk.web.Application.on_response_prepare>`).
ResponsePrepareHook: TypeAlias = "Callable[[BaseRequest, StreamResponse], Awaitable[None] | None]"

#: RFC 9110 5.1 token (a field name) and 5.5 field value: no CR, LF or NUL.
_TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_BAD_VALUE = re.compile(r"[\r\n\0]")


def _validate(response: StreamResponse) -> None:
    """Refuse a head the hooks left invalid (CR/LF/NUL, bad names): never send it half-mutated."""
    for name, value in response.headers.multi_items():
        if not isinstance(name, str) or not _TOKEN.fullmatch(name):
            raise ValueError(f"on_response_prepare hook set an invalid header name: {name!r}")
        if not isinstance(value, str) or _BAD_VALUE.search(value):
            raise ValueError(f"on_response_prepare hook set an invalid value for header {name!r}")
    if not isinstance(response.reason, str) or _BAD_VALUE.search(response.reason):
        raise ValueError("on_response_prepare hook set an invalid reason phrase")
    if not isinstance(response.status, int) or not 200 <= response.status <= 999:
        raise ValueError(f"on_response_prepare hook set an invalid status: {response.status!r}")


class ResponsePrepare:
    """What every response of a running application goes through right before its head is sent.

    Built by the dispatcher when the server starts; ``None`` on the
    application when there are neither hooks nor compression, so plain
    applications pay nothing per response.
    """

    __slots__ = ("compressor", "hooks", "loop")

    def __init__(
        self,
        hooks: tuple[ResponsePrepareHook, ...],
        compressor: ResponseCompressor | None,
        loop: asyncio.AbstractEventLoop | None,
    ) -> None:
        self.hooks = hooks
        self.compressor = compressor
        #: Where async hooks of responses sent from worker threads run: the
        #: server's loop (async mode) or the lifecycle hook loop (threaded mode).
        self.loop = loop

    @classmethod
    def install(cls, app: Application, loop: asyncio.AbstractEventLoop | None) -> ResponsePrepare | None:
        """Snapshot ``app.on_response_prepare`` (and the compression config) onto ``app``."""
        config = app.config.compression
        compressor = ResponseCompressor(config) if config.enabled else None
        hooks = tuple(app.on_response_prepare)
        prep = cls(hooks, compressor, loop) if hooks or compressor is not None else None
        app._response_prepare = prep
        return prep

    def _compress(self, request: BaseRequest, response: StreamResponse) -> None:
        if self.compressor is not None and type(response) is Response:
            self.compressor.apply(response, request.headers.get("accept-encoding"))

    async def run_async(self, request: Request, response: StreamResponse) -> None:
        """Run the hooks on the event loop (plain hooks are called directly), then compress."""
        if self.hooks:
            for hook in self.hooks:
                result = hook(request, response)
                if result is not None and inspect.isawaitable(result):
                    await result
            _validate(response)
        self._compress(request, response)

    def run_sync(self, request: SyncRequest, response: StreamResponse) -> None:
        """Run the hooks in a worker thread; async hooks run on :attr:`loop` while it waits."""
        if self.hooks:
            for hook in self.hooks:
                result = hook(request, response)
                if result is not None and inspect.isawaitable(result):
                    self._wait(result)
            _validate(response)
        self._compress(request, response)

    def _wait(self, awaitable: Awaitable[Any]) -> None:
        coro: Coroutine[Any, Any, Any] = awaitable if inspect.iscoroutine(awaitable) else _await(awaitable)
        loop = self.loop
        if loop is None or not loop.is_running():  # stopped (shutdown past the grace period): never block forever
            coro.close()
            raise RuntimeError("no running event loop for an async on_response_prepare hook")
        asyncio.run_coroutine_threadsafe(coro, loop).result()


async def _await(awaitable: Awaitable[Any]) -> Any:
    return await awaitable
