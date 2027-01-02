"""The last step before a response's head is sent: ``on_response_prepare`` hooks, then compression."""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextvars
import inspect
from collections.abc import Awaitable, Callable, Coroutine
from typing import TYPE_CHECKING, Any, TypeAlias

from ._fields import is_token, valid_field_value, valid_reason
from .compression import ResponseCompressor
from .response import Response

if TYPE_CHECKING:
    from .app import Application
    from .config import ServerConfig
    from .request import AsyncRequest, Request, SyncRequest
    from .response import CodedBody, StreamResponse

__all__ = ["ResponsePrepare", "ResponsePrepareHook"]

#: ``async def hook(request, response) -> None`` or a plain ``def`` (see
#: :attr:`Application.on_response_prepare <wirehawk.web.Application.on_response_prepare>`).
ResponsePrepareHook: TypeAlias = "Callable[[Request, StreamResponse], Awaitable[None] | None]"


def _validate(response: StreamResponse, before: set[tuple[str, str]], reason_before: str, status_before: int) -> None:
    """Refuse a head the hooks left invalid: never send it half-mutated.

    Only fields the hooks added or changed are checked (``before``: the
    fields as the handler left them), so registering a hook does not change
    what a handler may send.
    """
    for item in response.headers.multi_items():
        if item in before:
            continue
        name, value = item
        if not is_token(name):
            raise ValueError(f"on_response_prepare hook set an invalid header name: {name!r}")
        if not valid_field_value(value):
            raise ValueError(f"on_response_prepare hook set an invalid value for header {name!r}")
    reason = response.reason
    if reason != reason_before and not valid_reason(reason):
        raise ValueError("on_response_prepare hook set an invalid reason phrase")
    if status_before == 101:  # a ProxyResponse: the upstream has accepted a WebSocket
        if response.status != 101:
            raise ValueError("on_response_prepare hook changed the status of a WebSocket")
        return
    if not isinstance(response.status, int) or not 200 <= response.status <= 999:
        raise ValueError(f"on_response_prepare hook set an invalid status: {response.status!r}")


class HookCancelled(asyncio.CancelledError):
    """An async hook was cancelled while a worker waited for its result."""


class ResponsePrepare:
    """What every response of a running application goes through right before its head is sent.

    Built by the dispatcher when the server starts; ``None`` when there are neither hooks nor compression, so plain
    applications pay nothing per response.
    """

    __slots__ = ("compressor", "hooks", "loop", "stopping", "tasks")

    def __init__(
        self,
        hooks: tuple[ResponsePrepareHook, ...],
        compressor: ResponseCompressor | None,
        loop: asyncio.AbstractEventLoop | None,
        tasks: set[asyncio.Task[None]],
    ) -> None:
        self.hooks = hooks
        self.compressor = compressor
        #: Where async hooks of responses sent from worker threads run: the
        #: server's loop (async mode) or the lifecycle hook loop (threaded mode).
        self.loop = loop
        #: The server's handler tasks: async hooks run for worker threads are
        #: tracked there, so shutdown waits for them (grace period) and then cancels them.
        self.tasks = tasks
        #: Set once shutdown cancels hook tasks: worker threads get an error instead of a new task.
        self.stopping = False

    @classmethod
    def install(
        cls,
        app: Application,
        config: ServerConfig,
        loop: asyncio.AbstractEventLoop | None,
        tasks: set[asyncio.Task[None]],
    ) -> ResponsePrepare | None:
        """Snapshot ``app.on_response_prepare`` and the compression of ``config``, for the server being started.

        That server passes it on with each request. On ``app`` it is for
        requests without a server (mocked ones), until :meth:`uninstall`.
        """
        compressor = ResponseCompressor(config.compression) if config.compression.enabled else None
        hooks = tuple(app.on_response_prepare)
        prep = cls(hooks, compressor, loop, tasks) if hooks or compressor is not None else None
        app._response_prepare = prep
        return prep

    @staticmethod
    def uninstall(app: Application, prep: ResponsePrepare | None) -> None:
        if app._response_prepare is prep:
            app._response_prepare = None

    def _compress(self, request: Request, response: StreamResponse) -> CodedBody | None:
        if self.compressor is not None and type(response) is Response:
            return self.compressor.apply(response, request.headers.get("accept-encoding"))
        return None

    async def run_async(self, request: AsyncRequest, response: StreamResponse) -> CodedBody | None:
        """Run the hooks on the event loop (plain hooks are called directly), then compress."""
        if self.hooks:
            before, reason_before = set(response.headers.multi_items()), response.reason
            status_before = response.status
            for hook in self.hooks:
                result = hook(request, response)
                if result is not None and inspect.isawaitable(result):
                    await result
            _validate(response, before, reason_before, status_before)
        return self._compress(request, response)

    def run_sync(self, request: SyncRequest, response: StreamResponse) -> CodedBody | None:
        """Run the hooks in a worker thread; async hooks run on :attr:`loop` while it waits."""
        if self.hooks:
            before, reason_before = set(response.headers.multi_items()), response.reason
            status_before = response.status
            for hook in self.hooks:
                result = hook(request, response)
                if result is not None and inspect.isawaitable(result):
                    self._wait(result)
            _validate(response, before, reason_before, status_before)
        return self._compress(request, response)

    def _wait(self, awaitable: Awaitable[Any]) -> None:
        coro: Coroutine[Any, Any, Any] = awaitable if inspect.iscoroutine(awaitable) else _await(awaitable)
        loop = self.loop
        if loop is None or self.stopping or not loop.is_running():  # shutdown past the grace period: never block
            coro.close()
            raise RuntimeError(
                "async on_response_prepare hook refused: the server is stopping (or its loop is not running)"
            )
        if _running_loop() is loop:  # blocking here would wait for this very thread: never completes
            coro.close()
            raise RuntimeError(
                "async on_response_prepare hook refused: a blocking send (SyncStreamResponse.prepare() with a "
                "SyncRequest) runs on the event loop thread the hook needs; use AsyncStreamResponse and await "
                "prepare() with an AsyncRequest there"
            )
        # The hook sees the worker's context variables (JSON codec, the handler's own vars).
        ctx = contextvars.copy_context()
        try:
            asyncio.run_coroutine_threadsafe(self._tracked(coro, ctx), loop).result()
        except concurrent.futures.CancelledError:
            raise HookCancelled from None

    async def _tracked(self, coro: Coroutine[Any, Any, Any], ctx: contextvars.Context) -> None:
        """Runs on the loop: a handler task the server waits for and cancels at shutdown."""
        task = asyncio.current_task()
        assert task is not None
        self.tasks.add(task)
        try:
            await asyncio.get_running_loop().create_task(coro, context=ctx)
        finally:
            self.tasks.discard(task)
            del task  # it holds the hook's error, whose traceback holds this frame


def _running_loop() -> asyncio.AbstractEventLoop | None:
    try:
        return asyncio.get_running_loop()
    except RuntimeError:
        return None


async def _await(awaitable: Awaitable[Any]) -> Any:
    return await awaitable
