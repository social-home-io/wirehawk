"""A cancelled receive/read keeps the native operation's result for the next call.

The native side completes futures on the loop thread; these tests drive the
Python wrappers with fake natives so the interleavings are deterministic.
"""

from __future__ import annotations

import asyncio
import gc
from collections.abc import Awaitable, Callable
from typing import Any

import pytest
from wirehawk.web._channel import AsyncChannel
from wirehawk.websocket import AsyncWebSocket, WSMsgType


class FakeNative:
    """Records the futures the wrapper hands to the native side."""

    closed = False
    ended = False
    close_code = 0

    def __init__(self) -> None:
        self.futs: list[asyncio.Future[Any]] = []

    def take(self) -> None:
        """No message waits already."""

    def receive(self, bridge: object, fut: asyncio.Future[Any]) -> None:
        self.futs.append(fut)

    def read(self, bridge: object, fut: asyncio.Future[Any]) -> None:
        self.futs.append(fut)


class FakeBridge:
    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self.loop = loop
        self.native = object()


Reader = Callable[[], Awaitable[Any]]


async def _text(read: Reader) -> Any:
    return (await read()).data


def _ws(native: FakeNative) -> tuple[Reader, Any, Any]:
    """(read returning the delivered value, native result, expected value)."""
    ws = AsyncWebSocket(native, FakeBridge(asyncio.get_running_loop()))  # type: ignore[arg-type]
    return (lambda: _text(ws.receive)), (int(WSMsgType.TEXT), "one", 0, ""), "one"


def _channel(native: FakeNative) -> tuple[Reader, Any, Any]:
    ch = AsyncChannel(native, FakeBridge(asyncio.get_running_loop()))  # type: ignore[arg-type]
    return ch.read, b"chunk-1", b"chunk-1"


KINDS = pytest.mark.parametrize("make", [_ws, _channel], ids=["websocket", "channel"])


@KINDS
@pytest.mark.parametrize("ticks", [0, 1], ids=["same-tick", "outer-done"])
async def test_result_and_cancel_in_same_tick_keeps_message(make: Any, ticks: int) -> None:
    native = FakeNative()
    read, raw, expected = make(native)
    task = asyncio.ensure_future(read())
    await asyncio.sleep(0)
    assert len(native.futs) == 1
    native.futs[0].set_result(raw)  # the native completion ...
    for _ in range(ticks):
        await asyncio.sleep(0)
    task.cancel()  # ... and e.g. a wait_for timeout in the same iteration
    with pytest.raises(asyncio.CancelledError):
        await task
    # The undelivered result goes to the next call; no second native read.
    assert await asyncio.wait_for(read(), 1) == expected
    assert len(native.futs) == 1


@KINDS
async def test_cancel_before_completion_does_not_cancel_native(make: Any) -> None:
    """Fails without the shield: cancelling the caller would cancel the native future."""
    native = FakeNative()
    read, raw, expected = make(native)
    task = asyncio.ensure_future(read())
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert not native.futs[0].cancelled()
    native.futs[0].set_result(raw)
    assert await asyncio.wait_for(read(), 1) == expected
    assert len(native.futs) == 1


@KINDS
async def test_error_after_the_caller_left_is_not_logged(make: Any) -> None:
    """The read fails later, e.g. because the handler answered without the body."""
    logged: list[dict[str, Any]] = []
    asyncio.get_running_loop().set_exception_handler(lambda _loop, context: logged.append(context))
    native = FakeNative()
    read, _raw, _expected = make(native)
    for _ in range(3):  # later calls wait for the same native read
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(read(), 0.01)
    assert len(native.futs) == 1
    assert len(native.futs[0]._callbacks) == 1  # polling with a timeout must not pile them up
    native.futs[0].set_exception(OSError("reset"))
    await asyncio.sleep(0)
    del read, native
    gc.collect()
    await asyncio.sleep(0)
    assert logged == []


@KINDS
async def test_error_reaches_caller_once(make: Any) -> None:
    native = FakeNative()
    read, _raw, _expected = make(native)
    task = asyncio.ensure_future(read())
    await asyncio.sleep(0)
    native.futs[0].set_exception(OSError("reset"))
    with pytest.raises(OSError, match="reset"):
        await task
    nxt = asyncio.ensure_future(read())
    await asyncio.sleep(0)
    assert len(native.futs) == 2  # a fresh native read, the error was consumed
    nxt.cancel()


@KINDS
async def test_cancelled_native_future_is_dropped(make: Any) -> None:
    native = FakeNative()
    read, _raw, _expected = make(native)
    task = asyncio.ensure_future(read())
    await asyncio.sleep(0)
    native.futs[0].cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    nxt = asyncio.ensure_future(read())
    await asyncio.sleep(0)
    assert len(native.futs) == 2
    nxt.cancel()


@KINDS
@pytest.mark.parametrize("ticks", [0, 1], ids=["same-tick", "outer-done"])
@pytest.mark.parametrize("call_again", [False, True], ids=["no-further-call", "next-call"])
async def test_error_and_cancel_in_same_tick_is_not_logged(make: Any, ticks: int, call_again: bool) -> None:
    """An error the cancelled caller never saw is not reported as "never retrieved";
    a further call still gets it."""
    loop = asyncio.get_running_loop()
    logged: list[dict[str, Any]] = []
    loop.set_exception_handler(lambda _loop, context: logged.append(context))
    try:
        native = FakeNative()
        read, _raw, _expected = make(native)
        task = asyncio.ensure_future(read())
        await asyncio.sleep(0)
        native.futs[0].set_exception(OSError("reset"))
        for _ in range(ticks):
            await asyncio.sleep(0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        if call_again:
            with pytest.raises(OSError, match="reset"):
                await asyncio.wait_for(read(), 1)
            assert len(native.futs) == 1
        del task, read, native
        gc.collect()
        await asyncio.sleep(0)
    finally:
        loop.set_exception_handler(None)
    assert [c["message"] for c in logged] == []
